//! Shard-internal unit tests for Windows ConPTY pumping and Kitty named image sources.

#[cfg(all(test, windows))]
mod win_shard_tests {
    use apack_core::marks::MarksMode;
    use apack_core::vt::VtEngine;
    use apack_os::pty::{PtySpawnConfig, spawn_pty};
    use apack_os::pty_windows::ConPtyBridge;
    use apack_proto::types::{CellPos, CellPx, CellSpan, GridSize, ResizePolicy};
    use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine, ImageStore};
    use apack_wal::{RecordingRegistry, WalConfig, WalReaper};

    use super::super::*;
    use crate::shard_windows::{
        WIN_CONPTY_DRAIN_TIMEOUT, WIN_TAIL_BYTES, apply_win_write_result, drain_conpty_quantum,
        drain_windows_pty_writes, finish_or_begin_win_exit_drain, is_win_write_would_block, maybe_wait_win_mailbox,
    };

    #[test]
    fn win_shard_helpers_and_drain_windows_ptys_cover_pause_quantum_and_eof() {
        // 1. is_win_write_would_block, and a tail read takes all that a bridge can have queued
        assert_eq!(WIN_TAIL_BYTES, 16 * 65_536);
        assert!(is_win_write_would_block(&apack_os::OsError::io(
            "test",
            std::io::Error::from(std::io::ErrorKind::WouldBlock),
        )));
        assert!(!is_win_write_would_block(&apack_os::OsError::io(
            "test",
            std::io::Error::from(std::io::ErrorKind::BrokenPipe),
        )));

        // 2. maybe_wait_win_mailbox skips wait when exhausted_quantum == true, waits when false
        let mb = Arc::new(Mutex::new(ShardMailboxState::default()));
        let cv = Arc::new(Condvar::new());
        let t_skip = Instant::now();
        maybe_wait_win_mailbox(true, &mb, &cv, Duration::from_secs(2));
        assert!(t_skip.elapsed() < Duration::from_millis(200));

        let t_wait = Instant::now();
        maybe_wait_win_mailbox(false, &mb, &cv, Duration::from_millis(40));
        assert!(t_wait.elapsed() >= Duration::from_millis(20));

        // 3. ShardRunner::drain_windows_ptys with 0 sessions returns false
        let (rtx, _rrx) = mpsc::channel();
        let mut runner = ShardRunner {
            shard_idx: 0,
            shared: ShardShared {
                image_store: Arc::new(Mutex::new(ImageStore::default())),
                wal_registry: RecordingRegistry::new(),
                wal_reaper: WalReaper::new(),
                wal_config: WalConfig::default(),
                idle_compress_after: Duration::from_secs(60),
                kill_escalate_after: Duration::from_secs(1),
                engine_abi_hash: [0u8; 32],
            },
            reactor_tx: rtx,
            wake_reactor: Arc::new(|| {}),
            mailbox: Arc::clone(&mb),
            load: Arc::new(AtomicUsize::new(0)),
            telemetry: Arc::new(ShardTelemetryAtomics::default()),
            self_wake: ShardWake::Cond(Arc::clone(&mb), Arc::clone(&cv)),
            fg_tx: None,
            fg_worker: None,
            fg_inflight: HashSet::new(),
            fg_pending: HashSet::new(),
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            inflight_drained: Arc::new(|| {}),
            sessions: HashMap::new(),
            cond: Arc::clone(&cv),
            total_pty_bytes: 0,
            scrollbacks: HashMap::new(),
            turn: 0,
            running: true,
            tearing_down_all: false,
            detached_before_attach: HashSet::new(),
            handling: None,
            openings: Default::default(),
        };
        assert!(!runner.drain_windows_ptys(1));

        // 4. Two real ConPTY sessions: paused_id stays paused while live_id exhausts budget=1.
        let make_session = |sid: SessionId, cmd: &str, paused: bool| {
            let cfg = PtySpawnConfig {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                shell: Some(String::from("cmd.exe")),
                args: vec![String::from("/C"), cmd.to_owned()],
                env: Vec::new(),
                unset: Vec::new(),
                cwd: None,
            };
            let spawned = spawn_pty(&cfg).expect("spawn conpty");
            let bridge = ConPtyBridge::start(spawned.master, || {}).expect("start bridge");
            let mut vt_cfg = GhosttyConfig::new(cfg.size);
            vt_cfg.cell_px = cfg.cell_px;
            vt_cfg.scrollback_lines = 100;
            let engine = GhosttyEngine::new(vt_cfg).expect("ghostty");
            let machine = SessionMachine::new(sid, engine, ResizePolicy::LatestActive, MarksMode::Claimed, cfg.cell_px);
            LiveSession {
                machine,
                pty: Some(LivePty::Windows { bridge, eof: false, write_broken: false }),
                child: Some(spawned.child),
                killer: Some(spawned.killer),
                tree: spawned.tree,
                pid: None,
                kept: false,
                rewound: false,
                created_ms: 0,
                wal: None,
                wal_has_segment: false,
                wal_stage: Default::default(),
                pending_wal_rollover: false,
                wal_images_gen: 0,
                wal_written_blobs: HashMap::new(),
                wal_blob_retry_needed: false,
                wal_keyframe: Default::default(),
                rewind_reader: None,
                rewind_at_ms: 0,
                last_activity: Instant::now(),
                compressed_idle: false,
                paused_by_stream: paused,
                paused_by_raw_flow: false,
                paused_by_pty_inflight: false,
                pty_inflight: Arc::new(AtomicUsize::new(0)),
                ending: None,
                view_slot_free: HashSet::new(),
                raw: Default::default(),
                image_scanner: None,
                image_worker: None,
                image_ticket: 0,
                pending_image: None,
                pending_image_feed: None,
                pending_image_tail: Vec::new(),
                reaped_exit: None,
                tail_drained: false,
                exit_drain: None,
                wait_holds: HashMap::new(),
                vt_budget: VtBudget::default(),
                vt_backlog: Vec::new(),
                replay: None,
            }
        };

        let paused_id = SessionId::new(1).unwrap();
        let live_id = SessionId::new(2).unwrap();
        runner.sessions.insert(paused_id, make_session(paused_id, "echo WIN_PAUSED_ONLY", true));

        // While only paused_id is present, drain_windows_ptys must ingest zero bytes and return false.
        for _ in 0..15 {
            assert!(!runner.drain_windows_ptys(PTY_READ_QUANTUM_BYTES));
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(runner.total_pty_bytes, 0, "paused ConPTY session must not be drained at all");

        // Now add live_id (unpaused) and verify budget=1 exhausts while paused_id stays unread.
        runner.sessions.insert(live_id, make_session(live_id, "echo WIN_LIVE_ONLY && set /p _x=", false));

        let mut saw_exhausted = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            runner.turn += 1;
            runner.feed_vt_backlogs();
            if runner.drain_windows_ptys(1) {
                saw_exhausted = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_exhausted, "unpaused ConPTY session must exhaust budget=1");
        let full_span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 23, col: 79 } };
        let paused_text = runner.sessions[&paused_id].machine.vt().text_of(full_span, 4096);
        assert!(!paused_text.contains("WIN_PAUSED_ONLY"), "paused ConPTY must not be drained: {paused_text:?}");

        // Unpause paused_id and drain until its marker appears, plus test drain_conpty_quantum EOF.
        runner.sessions.get_mut(&paused_id).unwrap().paused_by_stream = false;
        let mut saw_paused_after = false;
        let deadline2 = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline2 {
            runner.turn += 1;
            runner.feed_vt_backlogs();
            let _ = runner.drain_windows_ptys(PTY_READ_QUANTUM_BYTES);
            if runner.sessions[&paused_id].machine.vt().text_of(full_span, 4096).contains("WIN_PAUSED_ONLY") {
                saw_paused_after = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_paused_after, "unpaused ConPTY must drain its output");

        // Audit-10 #10: an unpaused Windows session (`eof == false`) skipped solely due to
        // `vt_budget.exhausted(turn)` must make `drain_windows_ptys` return `true` so the shard
        // spins immediately instead of sleeping 2-5s while ready output/EOF sits in `output_rx`.
        for sess in runner.sessions.values_mut() {
            sess.vt_backlog.clear();
        }
        runner.turn = 99;
        for sess in runner.sessions.values_mut() {
            sess.vt_budget.enter(99);
            sess.vt_budget.charge(Duration::from_millis(20));
        }
        if let Some(LivePty::Windows { eof, .. }) = runner.sessions.get_mut(&paused_id).unwrap().pty.as_mut() {
            *eof = true;
        }
        if let Some(LivePty::Windows { eof, .. }) = runner.sessions.get_mut(&live_id).unwrap().pty.as_mut() {
            *eof = false;
        }
        assert!(
            runner.drain_windows_ptys(PTY_READ_QUANTUM_BYTES),
            "Windows session deferred by vt_budget with eof=false must signal exhausted=true"
        );
        for sess in runner.sessions.values_mut() {
            if let Some(LivePty::Windows { eof, .. }) = sess.pty.as_mut() {
                *eof = true;
            }
        }
        assert!(
            !runner.drain_windows_ptys(PTY_READ_QUANTUM_BYTES),
            "Windows session deferred by vt_budget with eof=true must signal exhausted=false"
        );
        if let Some(LivePty::Windows { eof, .. }) = runner.sessions.get_mut(&live_id).unwrap().pty.as_mut() {
            *eof = false;
        }
        runner.turn = 100;

        // The drain of an exited session's output has its whole time again after a turn that read some and
        // after one that could not read; a turn that found none leaves it be.
        let before = Instant::now();
        let deadline_after_turn = |runner: &mut ShardRunner| {
            runner.sessions.get_mut(&live_id).unwrap().exit_drain =
                Some(ExitDrainState { code: Some(0), signal: None, deadline: before });
            runner.turn += 1;
            let had = runner.total_pty_bytes;
            let _ = runner.drain_windows_ptys(PTY_READ_QUANTUM_BYTES);
            let deadline =
                runner.sessions.get_mut(&live_id).unwrap().exit_drain.take().expect("still draining").deadline;
            (deadline, runner.total_pty_bytes != had)
        };
        let whole = |deadline: Instant| deadline >= before + WIN_CONPTY_DRAIN_TIMEOUT;
        let give_up = Instant::now() + Duration::from_secs(10);
        // `set /p` echoes what is typed.
        if let Some(LivePty::Windows { bridge, .. }) = &runner.sessions[&live_id].pty {
            bridge.write(b"x".to_vec()).expect("type");
        }
        loop {
            runner.feed_vt_backlogs();
            let (deadline, read) = deadline_after_turn(&mut runner);
            if read {
                assert!(whole(deadline));
                break;
            }
            assert!(Instant::now() < give_up, "nothing was echoed");
            std::thread::sleep(Duration::from_millis(10));
        }
        loop {
            runner.feed_vt_backlogs();
            let may_read = runner.sessions[&live_id].vt_backlog.is_empty();
            let (deadline, read) = deadline_after_turn(&mut runner);
            if may_read && !read {
                assert_eq!(deadline, before);
                break;
            }
            assert!(Instant::now() < give_up, "the output never ends");
        }
        runner.sessions.get_mut(&live_id).unwrap().vt_backlog = b"waits".to_vec();
        let (deadline, read) = deadline_after_turn(&mut runner);
        assert!(!read && whole(deadline));
        runner.sessions.get_mut(&live_id).unwrap().vt_backlog.clear();

        // Direct `begin_win_exit_drain` + `drain_conpty_quantum` check for (true, false) EOF and
        // (false, false) empty using live_id's already-active bridge (no 3rd ConPTY spawn or DSR wait).
        let mut live_sess = runner.sessions.remove(&live_id).expect("live session");
        assert!(live_sess.tree.is_some(), "Windows PTY spawn must attach JobGuard via pinned handle");
        // Verify `drain_windows_pty_writes` loops across multiple 64 KiB chunks in a single call
        // while staying below `ConPtyBridge::MAX_INPUT_QUEUE_BYTES` (256 KiB).
        let multi_chunk = vec![b'a'; 70_000];
        live_sess.machine.enqueue_pty_reply(&multi_chunk, &mut Vec::new());
        assert_eq!(live_sess.machine.pty_write_len(), multi_chunk.len());
        drain_windows_pty_writes(&mut live_sess);
        assert_eq!(
            live_sess.machine.pty_write_len(),
            0,
            "drain_windows_pty_writes must drain multiple 64 KiB chunks in one call"
        );
        if let Some(mut killer) = live_sess.killer.take() {
            let _ = killer.kill();
        }
        if let Some(mut child) = live_sess.child.take() {
            let _ = child.wait();
        }
        let drain_now = Instant::now();
        live_sess.paused_by_stream = true;
        live_sess.paused_by_raw_flow = true;
        live_sess.paused_by_pty_inflight = true;
        assert_eq!(finish_or_begin_win_exit_drain(&mut live_sess, (Some(42), None), drain_now), None);
        assert!(live_sess.tree.is_none(), "the tree is let go of when its leader has exited");
        assert!(!live_sess.paused_by_stream);
        assert!(!live_sess.paused_by_raw_flow);
        assert!(!live_sess.paused_by_pty_inflight);
        let drain_state = live_sess.exit_drain.as_ref().expect("exit_drain set");
        assert_eq!(drain_state.code, Some(42));
        assert_eq!(drain_state.deadline, drain_now + WIN_CONPTY_DRAIN_TIMEOUT);
        let Some(LivePty::Windows { bridge, .. }) = live_sess.pty.take() else {
            panic!("expected Windows LivePty");
        };
        // Verify rewound (`pty: None`) session does not consume queued writes.
        live_sess.machine.on_pty_output(
            b"\x1b[6n",
            TimestampMs::from_millis(1),
            apack_core::time::WallMs::from_millis(1),
            &mut Vec::new(),
        );
        let rewound_pending = live_sess.machine.pty_write_len();
        assert!(rewound_pending > 0);
        drain_windows_pty_writes(&mut live_sess);
        assert_eq!(live_sess.machine.pty_write_len(), rewound_pending);
        live_sess.machine.consume_pty_write(rewound_pending);
        // Verify WouldBlock retains bytes without latching write_broken, while closed/broken ConPTY
        // bridge latches `write_broken = true`.
        live_sess.pty = Some(LivePty::Windows { bridge, eof: false, write_broken: false });
        live_sess.machine.on_pty_output(
            b"\x1b[6n",
            TimestampMs::from_millis(2),
            apack_core::time::WallMs::from_millis(2),
            &mut Vec::new(),
        );
        let pending_before = live_sess.machine.pty_write_len();
        assert!(!apply_win_write_result(
            &mut live_sess,
            pending_before,
            Err(apack_os::OsError::io("full", std::io::Error::from(std::io::ErrorKind::WouldBlock))),
        ));
        assert_eq!(live_sess.machine.pty_write_len(), pending_before);
        assert!(matches!(live_sess.pty, Some(LivePty::Windows { write_broken: false, .. })));
        drain_windows_pty_writes(&mut live_sess);
        assert!(matches!(live_sess.pty, Some(LivePty::Windows { write_broken: true, .. })));
        let Some(LivePty::Windows { bridge, .. }) = live_sess.pty.take() else {
            panic!("expected Windows LivePty");
        };
        assert_eq!(finish_or_begin_win_exit_drain(&mut live_sess, (Some(0), None), drain_now), Some((Some(0), None)));
        let mut saw_eof = false;
        let deadline3 = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline3 {
            let (eof, exhausted) = drain_conpty_quantum(&bridge, PTY_READ_QUANTUM_BYTES, |_| {});
            if eof {
                assert!(!exhausted);
                saw_eof = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(saw_eof, "begin_win_exit_drain must close ConPTY master so drain_conpty_quantum observes EOF");
        assert_eq!(drain_conpty_quantum(&bridge, PTY_READ_QUANTUM_BYTES, |_| {}), (false, false));

        // Clean up remaining test session.
        runner.force_drop_session(paused_id);
    }
}

#[cfg(test)]
mod image_source_shard_tests {
    use apack_core::marks::MarksMode;
    use apack_core::vt::VtEngine;
    use apack_os::image_sources::{Quiet as ImageQuiet, encoded};
    #[cfg(unix)]
    use apack_os::pty::{PtySpawnConfig, spawn_pty};
    use apack_proto::messages::ClientMsg;
    use apack_proto::types::Confirmed;
    use apack_proto::types::{CellPos, CellPx, CellSpan, GridSize, ResizePolicy};
    use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine, ImageStore};
    use apack_wal::{RecordingRegistry, WalConfig, WalReaper};

    use super::super::images::{ImageRefusal, PendingImageLoad};
    use super::super::*;

    mod recording;

    fn make_test_runner() -> (ShardRunner, mpsc::Receiver<ReactorEvent>) {
        let mb = Arc::new(Mutex::new(ShardMailboxState::default()));
        #[cfg(unix)]
        let (poller, self_wake) = {
            let p = PtyPoller::new().expect("poller");
            let w = ShardWake::Poller(p.waker());
            (p, w)
        };
        #[cfg(windows)]
        let (cond, self_wake) = {
            let cv = Arc::new(Condvar::new());
            let w = ShardWake::Cond(Arc::clone(&mb), Arc::clone(&cv));
            (cv, w)
        };
        let (rtx, rrx) = mpsc::channel();
        let runner = ShardRunner {
            shard_idx: 0,
            shared: ShardShared {
                image_store: Arc::new(Mutex::new(ImageStore::default())),
                wal_registry: RecordingRegistry::new(),
                wal_reaper: WalReaper::new(),
                wal_config: WalConfig::default(),
                idle_compress_after: Duration::from_secs(60),
                kill_escalate_after: Duration::from_secs(1),
                engine_abi_hash: [0u8; 32],
            },
            reactor_tx: rtx,
            wake_reactor: Arc::new(|| {}),
            mailbox: mb,
            load: Arc::new(AtomicUsize::new(0)),
            telemetry: Arc::new(ShardTelemetryAtomics::default()),
            self_wake,
            fg_tx: None,
            fg_worker: None,
            fg_inflight: HashSet::new(),
            fg_pending: HashSet::new(),
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            inflight_drained: Arc::new(|| {}),
            sessions: HashMap::new(),
            #[cfg(unix)]
            poller,
            #[cfg(unix)]
            token_to_session: HashMap::new(),
            #[cfg(windows)]
            cond,
            #[cfg(unix)]
            read_buf: vec![0u8; PTY_READ_BUF_BYTES],
            #[cfg(unix)]
            write_scratch: Vec::new(),
            total_pty_bytes: 0,
            scrollbacks: HashMap::new(),
            turn: 0,
            running: true,
            tearing_down_all: false,
            detached_before_attach: HashSet::new(),
            handling: None,
            openings: Default::default(),
            #[cfg(unix)]
            terminals_checked: Instant::now(),
        };
        (runner, rrx)
    }

    fn insert_image_session(runner: &mut ShardRunner, sid: SessionId, image_files: bool) {
        insert_session_with_scrollback(runner, sid, image_files, 100);
    }

    fn insert_session_with_scrollback(runner: &mut ShardRunner, sid: SessionId, image_files: bool, scrollback: usize) {
        let size = GridSize::new(80, 24).unwrap();
        let cell_px = CellPx { width: 8, height: 16 };
        let mut vt_cfg = GhosttyConfig::new(size);
        vt_cfg.cell_px = cell_px;
        vt_cfg.scrollback_lines = scrollback;
        vt_cfg.image_store = Some(Arc::clone(&runner.shared.image_store));
        let engine = GhosttyEngine::new(vt_cfg).expect("ghostty");
        let machine = SessionMachine::new(sid, engine, ResizePolicy::LatestActive, MarksMode::Claimed, cell_px);
        let (image_scanner, image_worker) = if image_files {
            (Some(ImageScanner::default()), Some(Arc::new(ImageWorker::default())))
        } else {
            (None, None)
        };
        runner.sessions.insert(
            sid,
            LiveSession {
                machine,
                pty: None,
                child: None,
                killer: None,
                tree: None,
                pid: None,
                kept: false,
                rewound: false,
                created_ms: 0,
                wal: None,
                wal_has_segment: false,
                wal_stage: Default::default(),
                pending_wal_rollover: false,
                wal_images_gen: 0,
                wal_written_blobs: HashMap::new(),
                wal_blob_retry_needed: false,
                wal_keyframe: Default::default(),
                rewind_reader: None,
                rewind_at_ms: 0,
                last_activity: Instant::now(),
                compressed_idle: false,
                paused_by_stream: false,
                paused_by_raw_flow: false,
                paused_by_pty_inflight: false,
                pty_inflight: Arc::new(AtomicUsize::new(0)),
                ending: None,
                view_slot_free: HashSet::new(),
                raw: Default::default(),
                image_scanner,
                image_worker,
                image_ticket: 0,
                pending_image: None,
                pending_image_feed: None,
                pending_image_tail: Vec::new(),
                reaped_exit: None,
                tail_drained: false,
                exit_drain: None,
                wait_holds: HashMap::new(),
                vt_budget: VtBudget::default(),
                vt_backlog: Vec::new(),
                replay: None,
            },
        );
    }

    /// Ingests `bytes` in a turn of its own, then feeds what the VT budget left over in the turns
    /// after, as the run loop would, until all is fed or the session's reads pause.
    fn ingest_over_turns(runner: &mut ShardRunner, sid: SessionId, bytes: &[u8]) {
        runner.turn += 1;
        runner.ingest_pty_bytes(sid, bytes);
        while runner.sessions.get(&sid).is_some_and(|s| !s.vt_backlog.is_empty() && !s.is_pty_paused()) {
            runner.turn += 1;
            runner.feed_vt_backlogs();
        }
    }

    fn wait_and_drain_image(runner: &mut ShardRunner, sid: SessionId) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            runner.turn += 1;
            runner.drain_mailbox();
            runner.feed_pending_images();
            runner.feed_vt_backlogs();
            if runner.sessions.get(&sid).is_none_or(|s| s.pending_image.is_none() && s.pending_image_feed.is_none()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("timed out waiting for off-shard image load");
    }

    fn drain_pty_reply_text(runner: &mut ShardRunner, sid: SessionId) -> String {
        let sess = runner.sessions.get_mut(&sid).expect("session");
        let mut out = Vec::new();
        while sess.machine.pty_write_len() != 0 {
            let mut chunk = Vec::new();
            sess.machine.peek_pty_write(4096, &mut chunk);
            let n = chunk.len();
            out.extend_from_slice(&chunk);
            sess.machine.consume_pty_write(n);
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn attach_raw(runner: &mut ShardRunner, sid: SessionId, conn: ConnId, att: StreamAttachmentId, extra_flags: u8) {
        use apack_proto::types::SubFlags;
        runner.handle_attach(
            sid,
            conn,
            RequestId::from_raw(1),
            NonZeroStreamId::new(1).unwrap(),
            att,
            SubFlags::from_bits(SubFlags::RAW_OUTPUT | extra_flags).unwrap(),
            None,
            false,
            None,
        );
    }

    #[test]
    fn final_state_under_pressure() {
        use super::super::protocol::{PTY_INFLIGHT_SESSION_HIGH_WATER, PTY_INFLIGHT_SHARD_HIGH_WATER};
        use apack_proto::types::SubFlags;

        // Hold real raw output in the reactor channel, either on the exiting session or
        // on enough sessions on other connections to fill the shared shard allowance.
        for limit in [0, PTY_INFLIGHT_SESSION_HIGH_WATER, PTY_INFLIGHT_SHARD_HIGH_WATER] {
            for early in [false, true] {
                let (mut runner, rx) = make_test_runner();
                let sid = SessionId::new(1).unwrap();
                insert_image_session(&mut runner, sid, false);
                let conn = ConnId::new(1).unwrap();
                let stream = NonZeroStreamId::new(1).unwrap();
                let att = StreamAttachmentId::new(1).unwrap();
                attach_raw(&mut runner, sid, conn, att, SubFlags::VIEW | SubFlags::EVENTS);
                let mut effects = vec![];
                runner.sessions.get_mut(&sid).unwrap().machine.handle_stream_msg(
                    (conn, stream),
                    att,
                    RequestId::from_raw(2),
                    apack_proto::messages::ClientMsg::SetSearch { query: "needle".into(), case_sensitive: true },
                    &mut effects,
                );
                runner.apply_effects(sid, effects);
                ingest_over_turns(&mut runner, sid, b"\x1b]133;A\x07\x1b]133;C\x07needle");
                while rx.try_recv().is_ok() {}

                let chunk = vec![0; 64 * 1024];
                for n in 0..limit / PTY_INFLIGHT_SESSION_HIGH_WATER {
                    let source = if limit == PTY_INFLIGHT_SHARD_HIGH_WATER {
                        let id = n as u64 + 2;
                        let other = SessionId::new(id).unwrap();
                        insert_image_session(&mut runner, other, false);
                        attach_raw(
                            &mut runner,
                            other,
                            ConnId::new(id).unwrap(),
                            StreamAttachmentId::new(id).unwrap(),
                            0,
                        );
                        other
                    } else {
                        sid
                    };
                    for _ in 0..PTY_INFLIGHT_SESSION_HIGH_WATER / chunk.len() {
                        ingest_over_turns(&mut runner, source, &chunk);
                    }
                }
                assert_eq!(runner.pty_inflight.load(Ordering::Acquire), limit);
                runner.end_session(sid, End::Kill);
                ingest_over_turns(&mut runner, sid, b" final");
                let drain = || {
                    let mut seen = Vec::new();
                    for ev in rx.try_iter() {
                        match ev {
                            ReactorEvent::PublishRawOutput { session, bytes, .. }
                                if session == sid && bytes == b" final" =>
                            {
                                seen.push("raw")
                            }
                            ReactorEvent::RawOutputDropped { conn: c, stream_id, attachment_id, bytes } => {
                                assert_eq!((c, stream_id, attachment_id, bytes), (conn, stream, att, 6));
                                seen.push("drop");
                            }
                            ReactorEvent::PushEvent { msg: BrokerMsg::SearchDelta { added, .. }, .. } => {
                                assert_eq!(added.len(), 1);
                                seen.push("delta");
                            }
                            ReactorEvent::PushEvent { msg: BrokerMsg::SearchMatches { matches, .. }, .. } => {
                                assert_eq!(matches.len(), 1);
                                seen.push("matches");
                            }
                            ReactorEvent::PushEvent { msg: BrokerMsg::CommandFinished(_), .. } => seen.push("finished"),
                            ReactorEvent::PushEvent { msg: BrokerMsg::Exited { .. }, .. } => seen.push("exited"),
                            ReactorEvent::FinalView { view, .. } => {
                                assert_eq!(view.frames()[0].rows[0].text, "needle final");
                                seen.push("frame");
                            }
                            ReactorEvent::SessionEnded { .. } => seen.push("ended"),
                            _ => {}
                        }
                    }
                    seen
                };
                let mut seen = Vec::new();
                if early {
                    // A search update already shed at its timer needs a full replacement even
                    // if the reactor drains every credit before the actual exit.
                    let mut effects = Vec::new();
                    runner
                        .sessions
                        .get_mut(&sid)
                        .unwrap()
                        .machine
                        .poll_timers(now_monotonic_ms().saturating_add(5000), &mut effects);
                    runner.apply_effects(sid, effects);
                    seen = drain();
                    assert_eq!(runner.pty_inflight.load(Ordering::Acquire), 0);
                    if limit != 0 {
                        assert!(seen.is_empty(), "still shedding before exit: {seen:?}");
                    }
                }
                runner.finish_and_remove_session(sid, Some(0), None);
                seen.extend(drain());
                let expected = if limit == 0 {
                    ["raw", "delta", "finished", "frame", "exited", "ended"]
                } else {
                    [if early { "matches" } else { "delta" }, "finished", "frame", "exited", "drop", "ended"]
                };
                assert_eq!(seen, expected, "limit={limit} early={early}");
            }
        }
    }

    #[test]
    fn raw_loss_under_pressure_is_one_tail_per_attachment() {
        use super::super::protocol::PTY_INFLIGHT_SESSION_HIGH_WATER;
        let (mut runner, rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let stream = NonZeroStreamId::new(1).unwrap();
        let first = ConnId::new(1).unwrap();
        let second = ConnId::new(2).unwrap();
        let att = |id| StreamAttachmentId::new(id).unwrap();
        attach_raw(&mut runner, sid, first, att(1), 0);
        attach_raw(&mut runner, sid, second, att(2), 0);
        runner.publish_pty_output(sid, &vec![0; PTY_INFLIGHT_SESSION_HIGH_WATER]);
        runner.sessions.get_mut(&sid).unwrap().reaped_exit = Some((Some(0), None));
        runner.publish_pty_output(sid, b"missing");
        runner.detach(sid, second, stream, att(2));
        attach_raw(&mut runner, sid, second, att(3), 0);
        for ev in rx.try_iter() {
            match ev {
                ReactorEvent::PublishRawOutput { bytes, .. } => {
                    assert_eq!(bytes.len(), PTY_INFLIGHT_SESSION_HIGH_WATER)
                }
                ReactorEvent::RawOutputDropped { .. } => panic!("premature notice"),
                _ => {}
            }
        }
        // On natural exit try_reap_session takes reaped_exit before draining the PTY tail.
        // The credit is now free too. Resuming here could join an incomplete UTF-8
        // prefix to bytes after the gap. Keep counting instead, even on a forced drop.
        assert_eq!(runner.pty_inflight.load(Ordering::Acquire), 0);
        runner.sessions.get_mut(&sid).unwrap().reaped_exit.take();
        assert!(!runner.sessions[&sid].is_draining_exit());
        runner.publish_pty_output(sid, b"x");
        runner.publish_pty_output(sid, b"yz");
        attach_raw(&mut runner, sid, ConnId::new(3).unwrap(), att(4), 0);
        runner.force_drop_session(sid);
        let mut losses = Vec::new();
        for ev in rx.try_iter() {
            match ev {
                ReactorEvent::RawOutputDropped { conn, stream_id, attachment_id, bytes } => {
                    losses.push((conn, stream_id, attachment_id, bytes));
                }
                ReactorEvent::PublishRawOutput { .. } => panic!("resumed inside a dropped tail"),
                _ => {}
            }
        }
        assert_eq!(losses.len(), 2);
        assert!(losses.contains(&(first, stream, att(1), 10)));
        assert!(losses.contains(&(second, stream, att(3), 3)));
    }

    #[test]
    fn shard_image_sources_cover_file_query_refusals_ordering_and_cancel() {
        // 1. `should_forward_probe_reply` truth table.
        assert!(should_forward_probe_reply("\x1b_Gi=1;OK\x1b\\", ImageQuiet::No));
        assert!(should_forward_probe_reply("\x1b_Gi=1;EINVAL: bad\x1b\\", ImageQuiet::No));
        assert!(!should_forward_probe_reply("\x1b_Gi=1;OK\x1b\\", ImageQuiet::Ok));
        assert!(should_forward_probe_reply("\x1b_Gi=1;EINVAL: bad\x1b\\", ImageQuiet::Ok));
        assert!(!should_forward_probe_reply("\x1b_Gi=1;OK\x1b\\", ImageQuiet::Failures));
        assert!(!should_forward_probe_reply("\x1b_Gi=1;EINVAL: bad\x1b\\", ImageQuiet::Failures));

        let dir = tempfile::tempdir().expect("tempdir");
        let img_path = dir.path().join("px.rgba");
        let pixels: Vec<u8> =
            vec![0xaa, 0x11, 0x22, 0xff, 0x33, 0x44, 0x55, 0xff, 0x66, 0x77, 0x88, 0xff, 0x99, 0xbb, 0xcc, 0xff];
        std::fs::write(&img_path, &pixels).expect("write rgba");
        let b64_ok = String::from_utf8(encoded(img_path.to_string_lossy().as_bytes())).unwrap();
        let b64_missing =
            String::from_utf8(encoded(dir.path().join("missing.rgba").to_string_lossy().as_bytes())).unwrap();

        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, true);

        // 2. Askable `t=f` load + inline trailing bytes + queued follow-up chunk while `pending_image` is active.
        let apc1 = format!("\x1b_Ga=T,f=32,s=2,v=2,i=7,t=f;{b64_ok}\x1b\\TAIL_ONE ");
        ingest_over_turns(&mut runner, sid, apc1.as_bytes());
        assert!(runner.sessions[&sid].is_pty_paused(), "pending_image must pause PTY reads");
        ingest_over_turns(&mut runner, sid, b"TAIL_TWO");
        wait_and_drain_image(&mut runner, sid);
        assert!(!runner.sessions[&sid].is_pty_paused());
        assert_eq!(runner.total_pty_bytes as usize, apc1.len() + b"TAIL_TWO".len());
        while let Ok(ev) = rrx.try_recv() {
            assert!(
                !matches!(ev, ReactorEvent::PublishRawOutput { .. }),
                "must not publish raw output when no raw subscribers are active"
            );
        }

        let images = runner.sessions[&sid].machine.vt().images();
        assert_eq!(images.len(), 1, "expected 1 placed image, got {images:?}");
        assert_eq!(images[0].pixel_size, [2, 2]);
        let blob_chunk = runner.shared.image_store.lock().unwrap().get_chunk(images[0].blob, 0, 1024).expect("blob");
        assert_eq!(blob_chunk.encoding, apack_proto::types::ImageEncoding::Png);
        assert!(blob_chunk.data.starts_with(b"\x89PNG\r\n\x1a\n"), "expected PNG blob");
        assert!(blob_chunk.data.windows(8).any(|w| w == &pixels[..8]));
        assert!(blob_chunk.data.windows(8).any(|w| w == &pixels[8..]));

        let full_span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 23, col: 79 } };
        let screen_text = runner.sessions[&sid].machine.vt().text_of(full_span, 4096);
        assert!(screen_text.contains("TAIL_ONE TAIL_TWO"), "inline ordering broken: {screen_text:?}");
        let reply1 = drain_pty_reply_text(&mut runner, sid);
        assert!(reply1.contains("i=7;OK"), "expected OK reply for i=7, got {reply1:?}");

        // 3. `a=q` query (`query_bytes().is_some()`) succeeds with OK reply and adds no placement.
        let apc_q = format!("\x1b_Ga=q,f=32,s=2,v=2,i=8,t=f;{b64_ok}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_q.as_bytes());
        wait_and_drain_image(&mut runner, sid);
        let reply_q = drain_pty_reply_text(&mut runner, sid);
        assert!(reply_q.contains("i=8;OK"), "expected query OK reply, got {reply_q:?}");
        assert_eq!(runner.sessions[&sid].machine.vt().images().len(), 1);

        // 4. Unaskable `read_unasked()` (`!askable()`, `a=T`) succeeds AND failing unaskable hits `ByCore`.
        let apc_unasked_ok = format!("\x1b_Ga=T,f=32,s=2,v=2,t=f;{b64_ok}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_unasked_ok.as_bytes());
        wait_and_drain_image(&mut runner, sid);
        assert_eq!(runner.sessions[&sid].machine.vt().images().len(), 2);
        let apc_unasked_fail = format!("\x1b_Ga=T,f=32,s=2,v=2,t=f;{b64_missing}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_unasked_fail.as_bytes());
        wait_and_drain_image(&mut runner, sid);
        assert_eq!(runner.sessions[&sid].machine.vt().images().len(), 2);

        // 5. Refused askable loads: `q=0` emits `EINVAL: invalid data`, `q=2` suppresses reply.
        let apc_fail_loud = format!("\x1b_Ga=T,f=32,s=2,v=2,i=9,q=0,t=f;{b64_missing}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_fail_loud.as_bytes());
        wait_and_drain_image(&mut runner, sid);
        let reply_fail_loud = drain_pty_reply_text(&mut runner, sid);
        assert!(reply_fail_loud.contains("i=9;EINVAL: invalid data"), "got {reply_fail_loud:?}");

        let apc_fail_quiet = format!("\x1b_Ga=T,f=32,s=2,v=2,i=10,q=2,t=f;{b64_missing}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_fail_quiet.as_bytes());
        wait_and_drain_image(&mut runner, sid);
        assert!(drain_pty_reply_text(&mut runner, sid).is_empty(), "q=2 must suppress refusal reply");

        // 6. Invalid-key askable probe (`f=99`) is answered directly without off-shard read, and
        //    `!askable && !read_unasked` (`a=q` without `i`/`I`) feeds refusal cleanly without stalling.
        let apc_bad_fmt = format!("\x1b_Ga=T,f=99,s=2,v=2,i=11,q=0,t=f;{b64_ok}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_bad_fmt.as_bytes());
        assert!(runner.sessions[&sid].pending_image.is_none());
        let reply_bad_fmt = drain_pty_reply_text(&mut runner, sid);
        assert!(reply_bad_fmt.contains("i=11;"), "expected core error reply, got {reply_bad_fmt:?}");

        let apc_unask_q = format!("\x1b_Ga=q,f=32,s=2,v=2,t=f;{b64_ok}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_unask_q.as_bytes());
        assert!(runner.sessions[&sid].pending_image.is_none());

        // 7. Non-named inline `t=d` passthrough still works when `image_files == true`.
        let inline_b64 = String::from_utf8(encoded(&pixels)).unwrap();
        let apc_inline = format!("\x1b_Ga=T,f=32,s=2,v=2,i=12,t=d;{inline_b64}\x1b\\");
        ingest_over_turns(&mut runner, sid, apc_inline.as_bytes());
        assert!(runner.sessions[&sid].pending_image.is_none());
        assert_eq!(runner.sessions[&sid].machine.vt().images().len(), 3);
        let _ = drain_pty_reply_text(&mut runner, sid);

        // 8. Platform security refusals: Windows NTFS junction / UNC / pipe; Unix `/dev/null` symlink.
        #[cfg(windows)]
        {
            let target_dir = dir.path().join("real-target");
            std::fs::create_dir(&target_dir).expect("mkdir target");
            std::fs::write(target_dir.join("secret.rgba"), &pixels).expect("write target");
            let junction_dir = dir.path().join("junc");
            let st = std::process::Command::new("cmd.exe")
                .args(["/C", "mklink", "/J"])
                .arg(&junction_dir)
                .arg(&target_dir)
                .status()
                .expect("mklink");
            assert!(st.success(), "mklink /J failed");
            for (idx, bad) in [
                junction_dir.join("secret.rgba").to_string_lossy().into_owned(),
                String::from(r"\\127.0.0.1\share\x.rgba"),
                String::from(r"\\.\pipe\apack-refused-pipe"),
            ]
            .into_iter()
            .enumerate()
            {
                let b64 = String::from_utf8(encoded(bad.as_bytes())).unwrap();
                let id = 40 + idx;
                ingest_over_turns(
                    &mut runner,
                    sid,
                    format!("\x1b_Ga=T,f=32,s=2,v=2,i={id},t=f;{b64}\x1b\\").as_bytes(),
                );
                wait_and_drain_image(&mut runner, sid);
                let reply = drain_pty_reply_text(&mut runner, sid);
                assert!(reply.contains("EINVAL: invalid data"), "expected refusal for {bad:?}, got {reply:?}");
            }
            assert_eq!(runner.sessions[&sid].machine.vt().images().len(), 3);
        }

        // 9. Stale ticket rejection + `None` (timeout/circuit-breaker) refusal + `end_session` cancel.
        {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            sess.image_ticket = 500;
            sess.pending_image = Some(PendingImageLoad {
                ticket: 500,
                refusal: ImageRefusal::Said {
                    reply: String::from("\x1b_Gi=77;EINVAL: invalid data\x1b\\"),
                    quiet: ImageQuiet::No,
                },
            });
            sess.pending_image_tail = b"\x1b\\AFTER_TIMEOUT".to_vec();
        }
        // Stale ticket 499 must be ignored completely.
        runner.handle_image_source_loaded(sid, 499, None);
        assert!(runner.sessions[&sid].pending_image.is_some());
        // Matching ticket 500 with `None` emits refusal reply and drains tail cleanly.
        runner.handle_image_source_loaded(sid, 500, None);
        assert!(runner.sessions[&sid].pending_image.is_none());
        let timeout_reply = drain_pty_reply_text(&mut runner, sid);
        assert!(timeout_reply.contains("i=77;EINVAL: invalid data"), "got {timeout_reply:?}");
        ingest_over_turns(&mut runner, sid, b"");
        assert!(runner.sessions[&sid].machine.vt().text_of(full_span, 4096).contains("AFTER_TIMEOUT"));

        // Explicit termination clears pending_image, image_scanner, and tail immediately AND aborts
        // any open APC in `libghostty-vt` via CAN (0x18) so subsequent teardown text still renders!
        ingest_over_turns(&mut runner, sid, b"\x1b_Ga=T,f=32,s=2,v=2,t=f;L2E=");
        assert!(runner.sessions[&sid].image_scanner.as_ref().is_some_and(ImageScanner::reading));
        runner.end_session(sid, End::Kill);
        {
            let sess = &runner.sessions[&sid];
            assert!(sess.pending_image.is_none());
            assert!(sess.image_scanner.is_none());
            assert!(sess.pending_image_tail.is_empty());
        }
        ingest_over_turns(&mut runner, sid, b"TEARDOWN_AFTER_SCAN");
        assert!(runner.sessions[&sid].machine.vt().text_of(full_span, 4096).contains("TEARDOWN_AFTER_SCAN"));

        // Also verify CAN abort when `pending_image.is_some()` (with scanner NOT mid-read).
        let sid2 = SessionId::new(2).unwrap();
        insert_image_session(&mut runner, sid2, true);
        {
            let sess = runner.sessions.get_mut(&sid2).unwrap();
            let mut evs = Vec::new();
            sess.machine.vt_mut().feed(b"\x1b_", &mut evs);
            sess.image_ticket = 600;
            sess.pending_image = Some(PendingImageLoad {
                ticket: 600,
                refusal: ImageRefusal::Said {
                    reply: String::from("\x1b_Gi=88;EINVAL: invalid data\x1b\\"),
                    quiet: ImageQuiet::No,
                },
            });
            sess.pending_image_tail = b"\x1b\\BUFFERED_".to_vec();
        }
        runner.end_session(sid2, End::Kill);
        {
            let sess = &runner.sessions[&sid2];
            assert!(sess.pending_image.is_none());
            assert!(sess.image_scanner.is_none());
            assert!(sess.pending_image_tail.is_empty());
            assert_ne!(sess.image_ticket, 600);
        }
        ingest_over_turns(&mut runner, sid2, b"TEARDOWN_AFTER_PENDING");
        assert!(
            runner.sessions[&sid2].machine.vt().text_of(full_span, 4096).contains("BUFFERED_TEARDOWN_AFTER_PENDING")
        );

        // Direct check of `drain_tail_pty_bytes` on a real Unix PTY master (no poller reads first).
        #[cfg(unix)]
        {
            let sid3 = SessionId::new(3).unwrap();
            insert_image_session(&mut runner, sid3, false);
            let pty_cfg = PtySpawnConfig {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                shell: Some(String::from("/bin/sh")),
                args: vec![String::from("-c"), String::from("printf 'DRAIN_TAIL_UNIT_OK'")],
                env: Vec::new(),
                unset: Vec::new(),
                cwd: None,
            };
            let mut spawned = spawn_pty(&pty_cfg).expect("spawn pty");
            runner.sessions.get_mut(&sid3).unwrap().pty = Some(LivePty::Unix {
                master: spawned.master,
                token: PollToken(sid3.get()),
                eof: false,
                write_broken: false,
            });
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline {
                runner.drain_tail_pty_bytes(sid3);
                if runner.sessions[&sid3].machine.vt().text_of(full_span, 4096).contains("DRAIN_TAIL_UNIT_OK") {
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(runner.sessions[&sid3].machine.vt().text_of(full_span, 4096).contains("DRAIN_TAIL_UNIT_OK"));
            runner.sessions.get_mut(&sid3).unwrap().pty = None;
            let _ = spawned.child.wait();
        }
    }

    #[test]
    fn shard_fg_inflight_gating_attachment_isolation_and_raw_inflight_backpressure() {
        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(10).unwrap();
        insert_image_session(&mut runner, sid, false);

        // 1. Batched per-session fg_inflight gating + multi-slot preservation (`B1`) + Full backpressure retry (`M2`)
        //    + H5 live-table bounding (cleared/evicted IDs never accumulate in `fg_pending`):
        let (fg_tx, fg_rx) = mpsc::sync_channel::<FgVerifyReq>(1);
        runner.fg_tx = Some(fg_tx);
        // Dispatch slot-a immediately via OSC 7501 -> enters fg_tx (capacity 1, now FULL!).
        ingest_over_turns(&mut runner, sid, b"\x1b]7501;id=slot-a:state=working:app=app-a\x07");
        assert!(runner.fg_inflight.contains(&sid));

        // While sid is in flight, emit root "" + "slot-b" (updated twice) + "slot-c" + an ephemeral
        // "slot-gone" that is immediately cleared: NONE of the live slots overwrite each other, and
        // "slot-gone" must NOT be dispatched!
        ingest_over_turns(
            &mut runner,
            sid,
            b"\x1b]7501;state=working:app=claude\x07\
              \x1b]7501;id=slot-b:state=working:app=old\x07\
              \x1b]7501;id=slot-b:state=working:app=new\x07\
              \x1b]7501;id=slot-c:state=working:app=cargo\x07\
              \x1b]7501;id=slot-gone:state=working:app=ephemeral\x07\
              \x1b]7501;id=slot-gone:state=clear\x07",
        );

        // Second session while fg_tx is FULL must stay in fg_pending (NEVER degrade to Confirmed::Unknown)!
        let sid2 = SessionId::new(11).unwrap();
        insert_image_session(&mut runner, sid2, false);
        ingest_over_turns(&mut runner, sid2, b"\x1b]7501;state=working:app=codex\x07");
        assert!(runner.fg_pending.contains(&sid2), "Full fg_tx must retain pending session instead of faking Unknown");
        assert!(runner.mailbox.lock().unwrap().is_empty(), "Full fg_tx must NOT queue fallback Unknown");

        // Drain slot-a from fg_rx:
        let first = fg_rx.try_recv().expect("first fg verify queued");
        assert_eq!(first.session_id, sid);
        assert_eq!(first.items.len(), 1);
        assert_eq!(first.items[0].0, "slot-a");
        assert_eq!(first.items[0].2, "app-a");
        let slot_a_changed = first.items[0].1;

        // Local fallback completion (from_worker: false) must NOT clear fg_inflight!
        runner.handle_cmd(ShardCmd::ForegroundVerified { session_id: sid, results: vec![], from_worker: false }, None);
        assert!(runner.fg_inflight.contains(&sid));

        // Worker completion (from_worker: true) frees sid's slot AND flushes BOTH sid's live pending
        // items AND sid2!
        let (fg_tx2, fg_rx2) = mpsc::sync_channel::<FgVerifyReq>(4);
        runner.fg_tx = Some(fg_tx2);
        runner.handle_cmd(
            ShardCmd::ForegroundVerified {
                session_id: sid,
                results: vec![(String::from("slot-a"), slot_a_changed, Confirmed::Unknown)],
                from_worker: true,
            },
            None,
        );
        let mut dispatched = Vec::new();
        while let Ok(req) = fg_rx2.try_recv() {
            dispatched.push(req);
        }
        let sid_batch = dispatched.iter().find(|r| r.session_id == sid).expect("sid batch flushed");
        let sid_pairs: Vec<(&str, &str)> =
            sid_batch.items.iter().map(|(id, _, app)| (id.as_str(), app.as_str())).collect();
        assert_eq!(
            sid_pairs,
            vec![("", "claude"), ("slot-b", "new"), ("slot-c", "cargo")],
            "all distinct live status slots (including root) must be verified in one batch, excluding cleared slot-gone"
        );
        let sid2_batch = dispatched.iter().find(|r| r.session_id == sid2).expect("backlogged sid2 flushed");
        let sid2_pairs: Vec<(&str, &str)> =
            sid2_batch.items.iter().map(|(id, _, app)| (id.as_str(), app.as_str())).collect();
        assert_eq!(sid2_pairs, vec![("", "codex")]);

        // Complete both batches cleanly.
        let sid_results: Vec<_> =
            sid_batch.items.iter().map(|(id, ch, _)| (id.clone(), *ch, Confirmed::Unknown)).collect();
        let sid2_results: Vec<_> =
            sid2_batch.items.iter().map(|(id, ch, _)| (id.clone(), *ch, Confirmed::Unknown)).collect();
        runner.handle_cmd(
            ShardCmd::ForegroundVerified { session_id: sid, results: sid_results, from_worker: true },
            None,
        );
        runner.handle_cmd(
            ShardCmd::ForegroundVerified { session_id: sid2, results: sid2_results, from_worker: true },
            None,
        );
        assert!(!runner.fg_inflight.contains(&sid));
        assert!(!runner.fg_inflight.contains(&sid2));

        // Disconnected / absent fg_tx resolves via mailbox fallback (from_worker: false) so waits never deadlock!
        drop(fg_rx2);
        ingest_over_turns(&mut runner, sid, b"\x1b]7501;state=working:app=sh\x07");
        let fb = runner.mailbox.lock().unwrap().pop_front().expect("disconnected fg_tx queues fallback").0;
        assert!(matches!(
            fb,
            ShardCmd::ForegroundVerified { session_id, ref results, from_worker: false }
            if session_id == sid && results.len() == 1 && results[0].0.is_empty() && results[0].2 == Confirmed::Unknown
        ));
        runner.fg_tx = None;
        runner.sessions.remove(&sid2);

        // 2. Stale StreamAttachmentId on Detach / ViewSlotFree / StreamMsg cannot affect newer attachment (`B2`):
        let conn = ConnId::new(1).unwrap();
        let st = apack_proto::types::NonZeroStreamId::new(1).unwrap();
        let a1 = StreamAttachmentId::new(1).unwrap();
        let a2 = StreamAttachmentId::new(2).unwrap();
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(1),
                stream_id: st,
                attachment_id: a1,
                flags: apack_proto::types::SubFlags::from_bits(
                    apack_proto::types::SubFlags::VIEW | apack_proto::types::SubFlags::RAW_OUTPUT,
                )
                .unwrap(),
                initial_viewport: None,
            },
            None,
        );
        // Re-attach same (conn, st) with a2 (simulating Detach + Re-Attach on same session)
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(2),
                stream_id: st,
                attachment_id: a2,
                flags: apack_proto::types::SubFlags::from_bits(
                    apack_proto::types::SubFlags::VIEW | apack_proto::types::SubFlags::RAW_OUTPUT,
                )
                .unwrap(),
                initial_viewport: None,
            },
            None,
        );
        // Consume a2's initial view slot, then send stale ViewSlotFree(a1) and stale Detach(a1)
        runner.sessions.get_mut(&sid).unwrap().view_slot_free.remove(&a2);
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid, conn, stream_id: st, attachment_id: a1, force_full_sync: false },
            None,
        );
        assert!(!runner.sessions[&sid].view_slot_free.contains(&a1));
        assert!(!runner.sessions[&sid].view_slot_free.contains(&a2));
        runner.handle_cmd(ShardCmd::Detach { session_id: sid, conn, stream_id: st, attachment_id: a1 }, None);
        assert_eq!(runner.sessions[&sid].machine.attachment_of((conn, st)), Some(a2));

        // Matching ViewSlotFree(a2) re-arms a2!
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid, conn, stream_id: st, attachment_id: a2, force_full_sync: false },
            None,
        );
        assert!(runner.sessions[&sid].view_slot_free.contains(&a2));

        // 3. PublishRawOutput in-flight backpressure pauses PTY at high-water and resumes via PtyInflightDrained / Tier 2 (`H6`):
        while rrx.try_recv().is_ok() {}
        // Small chunk below high-water must NOT pause PTY!
        ingest_over_turns(&mut runner, sid, b"small");
        assert!(!runner.sessions[&sid].paused_by_pty_inflight, "small chunk must not pause PTY");
        // Dropping each event releases any in-flight credit it carries.
        while rrx.try_recv().is_ok() {}

        // Live session hitting high-water pauses PTY, stays paused under PtyInflightDrained & Tier 2 while still >= high-water,
        // and resumes once counters drop below cap!
        let big_chunk = vec![b'X'; protocol::PTY_INFLIGHT_SESSION_HIGH_WATER];
        ingest_over_turns(&mut runner, sid, &big_chunk);
        assert!(runner.sessions[&sid].paused_by_pty_inflight, "must pause PTY at raw high-water");
        assert!(runner.sessions[&sid].is_pty_paused());
        runner.handle_cmd(ShardCmd::PtyInflightDrained, None);
        assert!(runner.sessions[&sid].paused_by_pty_inflight, "must stay paused while inflight >= high-water");
        runner.run_tier2(TimestampMs::from_millis(5));
        assert!(runner.sessions[&sid].paused_by_pty_inflight, "Tier 2 must not unpause while inflight >= high-water");

        let (mut raw_bytes, mut raw_credit) = (0, 0);
        while let Ok(ev) = rrx.try_recv() {
            if let ReactorEvent::PublishRawOutput { session, bytes, credit } = ev {
                assert_eq!(session, sid);
                assert_eq!(credit.bytes(), bytes.len());
                raw_bytes += bytes.len();
                raw_credit += credit.bytes();
            }
        }
        assert_eq!((raw_bytes, raw_credit), (big_chunk.len(), big_chunk.len()));
        runner.handle_cmd(ShardCmd::PtyInflightDrained, None);
        assert!(!runner.sessions[&sid].paused_by_pty_inflight, "PtyInflightDrained must unpause PTY");

        // Also verify Tier 2 safety net unpauses if counter dropped below cap.
        runner.sessions.get_mut(&sid).unwrap().paused_by_pty_inflight = true;
        runner.run_tier2(TimestampMs::from_millis(10));
        assert!(!runner.sessions[&sid].paused_by_pty_inflight, "Tier 2 must unpause drained raw inflight");

        // Ending is irreversible. A high-water chunk now must NOT pause the PTY
        // (prevents ttydrain deadlock), and the shed suffix lasts through teardown.
        runner.end_session(sid, End::HangUp);
        ingest_over_turns(&mut runner, sid, &big_chunk);
        assert!(!runner.sessions[&sid].paused_by_pty_inflight, "terminating session must not pause PTY");
        assert_ne!(runner.sessions[&sid].raw.shed, 0);

        // Once all affected attachments leave, a fresh subscriber can receive an
        // uninterrupted tail if the pressure has cleared.
        while rrx.try_recv().is_ok() {}
        runner.detach(sid, conn, st, a2);
        attach_raw(&mut runner, sid, conn, StreamAttachmentId::new(3).unwrap(), 0);
        ingest_over_turns(&mut runner, sid, b"tail");
        assert!(rrx.try_iter().any(|e| matches!(e, ReactorEvent::PublishRawOutput { bytes, .. } if bytes == b"tail")));
    }

    #[test]
    fn exit_drains_every_dense_row_before_exited_even_without_a_free_slot() {
        use apack_proto::types::{NonZeroStreamId, SubFlags};

        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(100).unwrap();
        insert_image_session(&mut runner, sid, false);
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid,
                conn: ConnId::new(1).unwrap(),
                req_id: RequestId::from_raw(1),
                stream_id: NonZeroStreamId::new(1).unwrap(),
                attachment_id: StreamAttachmentId::new(77).unwrap(),
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
            },
            None,
        );
        while rrx.try_recv().is_ok() {}

        // One run per character pushes this legal grid past the frame cap. Keep the initial
        // frame outstanding and change the grid behind it so no old rows can fill in the gaps.
        let vt = runner.sessions.get_mut(&sid).unwrap().machine.vt_mut();
        let mut events = Vec::new();
        vt.resize(GridSize::new(1000, 1000).unwrap(), CellPx::default(), &mut events);
        let line = "\x1b[31mX\x1b[32mX".repeat(499) + "\r\n";
        for _ in 0..999 {
            vt.feed(line.as_bytes(), &mut events);
        }
        vt.feed(b"FINAL", &mut events);
        runner.finish_and_remove_session(sid, Some(0), None);

        let mut lines = 0;
        let mut exited = false;
        for event in rrx.try_iter() {
            match event {
                ReactorEvent::FinalView { view, .. } => {
                    assert!(!exited);
                    assert_eq!(view.frames().len(), 2);
                    for frame in view.frames() {
                        assert_eq!(frame.full_sync, lines == 0);
                        assert_eq!(frame.palette.is_some(), lines == 0);
                        assert_eq!(frame.scroll_delta, 0);
                        assert!(
                            apack_core::broker::estimate_frame_encoded_bytes(frame)
                                <= apack_core::broker::MAX_WIRE_FRAME_BYTES
                        );
                        for row in &frame.rows {
                            assert_eq!(row.line, lines);
                            if lines == 999 {
                                assert_eq!(row.text, "FINAL");
                            } else {
                                assert_eq!(row.runs.len(), 998);
                            }
                            lines += 1;
                        }
                    }
                }
                ReactorEvent::PushEvent { msg: BrokerMsg::Exited { .. }, .. } => {
                    assert_eq!(lines, 1000);
                    exited = true;
                }
                _ => {}
            }
        }
        assert!(exited);
    }

    #[test]
    fn exit_flush_forces_full_sync_when_view_slot_inflight_while_live_respects_slot() {
        use apack_proto::types::{NonZeroStreamId, SubFlags};

        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(100).unwrap();
        let conn = ConnId::new(1).unwrap();
        let stream_id = NonZeroStreamId::new(1).unwrap();
        let att = StreamAttachmentId::new(77).unwrap();
        insert_image_session(&mut runner, sid, false);
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(1),
                stream_id,
                attachment_id: att,
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
            },
            None,
        );
        // Drain initial Attached + Frame(seq=1); `view_slot_free` is now EMPTY (simulating in-flight token).
        let mut init_frames = 0usize;
        while let Ok(ev) = rrx.try_recv() {
            assert!(!matches!(ev, ReactorEvent::FinalView { .. }));
            if let ReactorEvent::PublishFrame { .. } = ev {
                init_frames += 1;
            }
        }
        assert_eq!(init_frames, 1);
        assert!(!runner.sessions[&sid].view_slot_free.contains(&att));

        // While live, new PTY output must NOT bypass `view_slot_free` (no duplicate in-flight frame).
        runner.ingest_pty_bytes(sid, b"LIVE_HELD\r\n");
        let live_frames: Vec<_> = std::iter::from_fn(|| rrx.try_recv().ok())
            .filter(|e| matches!(e, ReactorEvent::PublishFrame { .. }))
            .collect();
        assert!(live_frames.is_empty(), "live session must respect view_slot_free");

        // ViewSlotFree with `force_full_sync = true` must force a self-contained full_sync frame.
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid, conn, stream_id, attachment_id: att, force_full_sync: true },
            None,
        );
        let forced_frames: Vec<_> = std::iter::from_fn(|| rrx.try_recv().ok())
            .filter_map(|e| match e {
                ReactorEvent::PublishFrame { frame, .. } => Some(frame),
                ReactorEvent::FinalView { .. } => panic!("live full_sync sent as final"),
                _ => None,
            })
            .collect();
        assert_eq!(forced_frames.len(), 1);
        assert!(forced_frames[0].full_sync, "force_full_sync ViewSlotFree must emit full_sync=true");

        // On exit, final dirty view MUST flush strictly BEFORE Exited as a self-contained full_sync=true final_frame!
        ingest_over_turns(&mut runner, sid, b"\x1b[?2026hEXIT_FINAL\r\n");
        runner.finish_and_remove_session(sid, Some(0), None);
        let events: Vec<_> = std::iter::from_fn(|| rrx.try_recv().ok()).collect();
        let frame_pos = events.iter().position(|e| {
            matches!(
                e,
                ReactorEvent::FinalView { view, .. }
                    if view.frames()[0].full_sync && view.frames()[0].rows.iter().any(|r| r.text.contains("EXIT_FINAL"))
            )
        });
        let exit_pos =
            events.iter().position(|e| matches!(e, ReactorEvent::PushEvent { msg: BrokerMsg::Exited { .. }, .. }));
        assert!(frame_pos.is_some(), "expected full_sync final frame containing EXIT_FINAL");
        assert!(exit_pos.is_some(), "expected Exited message");
        assert!(frame_pos.unwrap() < exit_pos.unwrap(), "final frame must precede Exited");

        // Also verify exiting while `view_slot_free` IS free still forces `full_sync = true` & `final_frame = true`.
        let sid2 = SessionId::new(101).unwrap();
        let att2 = StreamAttachmentId::new(78).unwrap();
        insert_image_session(&mut runner, sid2, false);
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid2,
                conn,
                req_id: RequestId::from_raw(2),
                stream_id,
                attachment_id: att2,
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
            },
            None,
        );
        while rrx.try_recv().is_ok() {}
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid2, conn, stream_id, attachment_id: att2, force_full_sync: false },
            None,
        );
        assert!(runner.sessions[&sid2].view_slot_free.contains(&att2));
        runner.ingest_pty_bytes(sid2, b"\x1b[?2026hFREE_SLOT_FINAL\r\n");
        runner.finish_and_remove_session(sid2, Some(0), None);
        let events2: Vec<_> = std::iter::from_fn(|| rrx.try_recv().ok()).collect();
        assert!(
            events2.iter().any(|e| matches!(
                e,
                ReactorEvent::FinalView { view, .. }
                    if view.frames()[0].full_sync && view.frames()[0].rows.iter().any(|r| r.text.contains("FREE_SLOT_FINAL"))
            )),
            "final exit frame must force full_sync=true even when view_slot_free was free"
        );
    }

    #[test]
    fn pr5_review_fixes_visual_fallback_sanitization_virtual_blobs_and_multichunk_tf_wal() {
        use apack_proto::types::{CursorShape, CursorState, PackedRow, PackedRun, ViewModes};
        use apack_wal::{Keyframe, SeekSlice, VisualKeyframe, WalConfig, WalReader, WalRecord, WalWorker, WalWriter};

        // 1. `apply_visual_fallback` (`H1`): hostile C0/C1 escapes in PackedRow.text cannot lock up VT
        //    or disable alt-screen; `col_start` indentation preserved; truncated FLAG_WRAPPED does NOT collapse rows!
        let size = GridSize::new(20, 4).unwrap();
        let cell_px = CellPx { width: 8, height: 16 };
        let visual = VisualKeyframe {
            size,
            cell_px,
            active_alt_screen: true,
            cursor: CursorState { col: 3, row: 2, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes { alt_screen: true, ..ViewModes::default() },
            palette: Default::default(),
            primary_rows: vec![
                PackedRow {
                    line: 0,
                    text: String::from("\x1b]HOSTILE\u{009d}P0"),
                    runs: vec![PackedRun {
                        col_start: 2,
                        col_len: 10,
                        byte_offset: 0,
                        byte_len: "\x1b]HOSTILE\u{009d}P0".len() as u32,
                        style_idx: 0,
                        link_idx: 0,
                        flags: 0,
                    }],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: PackedRow::FLAG_WRAPPED, // end_col=12 < cols=20 -> must NOT collapse next row!
                },
                PackedRow {
                    line: 1,
                    text: String::from("01234567890123456789"),
                    runs: vec![PackedRun {
                        col_start: 0,
                        col_len: 20,
                        byte_offset: 0,
                        byte_len: 20,
                        style_idx: 0,
                        link_idx: 0,
                        flags: 0,
                    }],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: PackedRow::FLAG_WRAPPED, // full 20-col wrapped row -> MUST soft-wrap into row 2!
                },
                PackedRow {
                    line: 2,
                    text: String::from("P2_CONT_FULL_20_COLS"),
                    runs: vec![PackedRun {
                        col_start: 0,
                        col_len: 20,
                        byte_offset: 0,
                        byte_len: 20,
                        style_idx: 0,
                        link_idx: 0,
                        flags: 0,
                    }],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0, // full 20-col row WITHOUT FLAG_WRAPPED -> must hard-break (NOT soft-wrap)!
                },
                PackedRow {
                    line: 3,
                    text: String::from("P3_HARD"),
                    runs: vec![],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0,
                },
            ],
            alt_rows: vec![
                PackedRow {
                    line: 0,
                    text: String::from("\x1b[?1049lALT0"),
                    runs: vec![],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0,
                },
                PackedRow {
                    line: 1,
                    text: String::from("ALT1"),
                    runs: vec![],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0,
                },
                PackedRow {
                    line: 2,
                    text: String::new(),
                    runs: vec![],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0,
                },
                // Bottom alt row (row 3 of 4-row grid) with wide chars + overlong run must NOT wrap/scroll ALT0 off!
                PackedRow {
                    line: 3,
                    text: "中".repeat(20),
                    runs: vec![PackedRun {
                        col_start: 0,
                        col_len: 1,
                        byte_offset: 0,
                        byte_len: ("中".repeat(20)).len() as u32,
                        style_idx: 0,
                        link_idx: 0,
                        flags: 0,
                    }],
                    styles: vec![],
                    links: vec![],
                    pieces: vec![],
                    flags: 0,
                },
            ],
            images: vec![],
            primary_cursor: None,
            primary_images: vec![],
            marks_key: None,
            marks_last_seq: 0,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: None,
            host_name: String::from("mac.before.example"),
            commands: vec![],
        };
        let slice = SeekSlice {
            segment_id: 1,
            keyframe_at_ms: 0,
            keyframe: Keyframe { visual, engine: None },
            tail_records: vec![],
        };
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let mut eng = crate::shard::replay::build_keyframe_engine(&slice, &[0u8; 32], &store, 100).unwrap();
        assert!(eng.at_ground(), "sanitized visual fallback must end cleanly at ground state");
        assert!(eng.meta().modes.alt_screen, "hostile \\x1b[?1049l in row text must NOT exit alt screen");
        assert_eq!((eng.meta().cursor.row, eng.meta().cursor.col), (2, 3));
        let mut alt_out = Vec::new();
        eng.extract_viewport_rows(&[0, 1], &mut alt_out);
        assert!(alt_out[0].text.contains("ALT0") && alt_out[1].text.contains("ALT1"));
        // Switch back to primary screen to verify col_start indentation + non-collapsed P1_NEXT row!
        let mut ev_pri = Vec::new();
        eng.feed(b"\x1b[?1049l", &mut ev_pri);
        let mut pri_out = Vec::new();
        eng.extract_viewport_rows(&[0, 1, 2, 3], &mut pri_out);
        assert_eq!(
            eng.text_of(
                apack_proto::types::CellSpan {
                    start: apack_proto::types::CellPos { line: 0, col: 2 },
                    end: apack_proto::types::CellPos { line: 0, col: 11 },
                },
                64
            ),
            "]HOSTILEP0",
            "col_start indentation must place text at exact column 2"
        );
        assert_eq!(pri_out[0].flags & PackedRow::FLAG_WRAPPED, 0, "truncated FLAG_WRAPPED must NOT soft-wrap row 0");
        assert!(pri_out[1].text.contains("01234567890123456789"));
        assert_ne!(pri_out[1].flags & PackedRow::FLAG_WRAPPED, 0, "full-width FLAG_WRAPPED row must soft-wrap");
        assert!(pri_out[2].text.contains("P2_CONT"));
        assert_eq!(pri_out[2].flags & PackedRow::FLAG_WRAPPED, 0);
        assert!(pri_out[3].text.contains("P3_HARD"));
        // A replay takes the directories of the machine it was recorded on for its own, as the session did.
        let mut ev_cwd = Vec::new();
        eng.feed(b"\x1b]7;file://mac.before.example/a%20b\x07", &mut ev_cwd);
        assert_eq!(ev_cwd, [apack_core::vt::VtEvent::Cwd(String::from("/a b"))]);

        // Direct unit check on `split_st_ground_chunk` (both leading ST and mid-chunk ST + no-ST).
        assert_eq!(
            crate::shard::images::split_st_ground_chunk(b"\x1b\\\x1b_Gm=0;AA=="),
            Some((&b"\x1b\\"[..], &b"\x1b_Gm=0;AA=="[..]))
        );
        assert_eq!(
            crate::shard::images::split_st_ground_chunk(b"Ga=t\x1b\\\x1b_Grest"),
            Some((&b"Ga=t\x1b\\"[..], &b"\x1b_Grest"[..]))
        );
        assert_eq!(crate::shard::images::split_st_ground_chunk(b"no-terminator"), None);

        // Adversarial `reconstruct_visual_row` bounds: unclamped `col_start = u16::MAX`, overlapping/OOB runs,
        // multiplicative run-slice amplification, control-char column suppression, and runs-empty `cols` + byte budget!
        let hostile_amplified = PackedRow {
            line: 0,
            text: "A".repeat(32),
            runs: vec![
                // Valid run at col 1 (len 4) -> " AAAA" (5 bytes, cur_col = 5)
                PackedRun {
                    col_start: 1,
                    col_len: 4,
                    byte_offset: 0,
                    byte_len: 4,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Overlapping/out-of-order run (col_start 3 < cur_col 5) -> MUST be skipped!
                PackedRun {
                    col_start: 3,
                    col_len: 4,
                    byte_offset: 0,
                    byte_len: 4,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Unclamped col_start = u16::MAX (>= cols=10) -> MUST be skipped!
                PackedRun {
                    col_start: u16::MAX,
                    col_len: 4,
                    byte_offset: 0,
                    byte_len: 4,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Out-of-bounds byte slice -> MUST be skipped!
                PackedRun {
                    col_start: 6,
                    col_len: 2,
                    byte_offset: 99,
                    byte_len: 4,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Valid run hitting exact `max_bytes = 8` budget during padding/text -> stops cleanly at <= 8 bytes!
                PackedRun {
                    col_start: 6,
                    col_len: 4,
                    byte_offset: 0,
                    byte_len: 4,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
            ],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        let (out_cap, end_col_cap) = crate::shard::visual::reconstruct_visual_row(&hostile_amplified, 10, 8);
        assert_eq!(out_cap, " AAAA AA");
        assert!(out_cap.len() <= 8);
        assert_eq!(end_col_cap, 6);
        // Padding itself exceeding `max_bytes` breaks cleanly without exceeding budget:
        let pad_overflow = PackedRow {
            line: 0,
            text: String::from("Z"),
            runs: vec![PackedRun {
                col_start: 9,
                col_len: 1,
                byte_offset: 0,
                byte_len: 1,
                style_idx: 0,
                link_idx: 0,
                flags: 0,
            }],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&pad_overflow, 10, 4), (String::new(), 0));
        // Exact padding fit (`pad == max_bytes`) succeeds (kills `>` -> `>=`):
        let pad_exact = PackedRow {
            line: 0,
            text: String::new(),
            runs: vec![PackedRun {
                col_start: 4,
                col_len: 0,
                byte_offset: 0,
                byte_len: 0,
                style_idx: 0,
                link_idx: 0,
                flags: 0,
            }],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&pad_exact, 10, 4), (String::from("    "), 4));
        // Control chars stripped inside a run still advance `cur_col` (rejecting overlapping runs & aligning
        // subsequent padding) while returning `end_col == 0` so wrap suppression never misfires, AND total
        // scanned control bytes count toward `max_bytes` (defeating control-only CPU amplification DoS)!
        let ctrl_multi_row = PackedRow {
            line: 0,
            text: String::from("ab\x07cdXYZ"),
            runs: vec![
                // Run 0 at col 0, len 5 -> emits "abcd", advances cur_col to 5!
                PackedRun {
                    col_start: 0,
                    col_len: 5,
                    byte_offset: 0,
                    byte_len: 5,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Overlapping run at col 0 (< cur_col 5) -> MUST be skipped!
                PackedRun {
                    col_start: 0,
                    col_len: 5,
                    byte_offset: 0,
                    byte_len: 5,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                // Run 2 at col 5 (== cur_col 5) -> NO spurious 5-space padding, emits "XYZ"!
                PackedRun {
                    col_start: 5,
                    col_len: 3,
                    byte_offset: 5,
                    byte_len: 3,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
            ],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&ctrl_multi_row, 10, 64), (String::from("abcdXYZ"), 0));
        // Control-only slices count against `max_bytes`, stopping before trailing run past budget:
        let ctrl_budget_row = PackedRow {
            line: 0,
            text: String::from("\x00\x00\x00\x00\x00OK"),
            runs: vec![
                PackedRun {
                    col_start: 0,
                    col_len: 1,
                    byte_offset: 0,
                    byte_len: 5,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
                PackedRun {
                    col_start: 1,
                    col_len: 2,
                    byte_offset: 5,
                    byte_len: 2,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                },
            ],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&ctrl_budget_row, 10, 4), (String::new(), 0));
        // Runs-empty row truncated strictly to `cols` AND scanned `max_bytes` (including control bytes!):
        let long_plain = PackedRow {
            line: 0,
            text: "é".repeat(20), // 2 bytes per char
            runs: vec![],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&long_plain, 5, 64).0.chars().count(), 5);
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&long_plain, 20, 4).0.len(), 4);
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&long_plain, 20, 5).0.len(), 4);
        let plain_ctrl_budget = PackedRow {
            line: 0,
            text: String::from("\x00\x00\x00\x00\x00OK"),
            runs: vec![],
            styles: vec![],
            links: vec![],
            pieces: vec![],
            flags: 0,
        };
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&plain_ctrl_budget, 20, 4).0, "");
        assert_eq!(crate::shard::visual::reconstruct_visual_row(&plain_ctrl_budget, 20, 7).0, "OK");

        // 2. Virtual `U=1` Kitty image persisted via `active_image_blobs` even after `ImageStore` eviction (`H2` + `H3`),
        //    WAL retry leaves `wal_images_gen` unlatched when `write_blob` fails, and `hydrate_slice_blobs` loads it!
        let dir = tempfile::tempdir().unwrap();
        let wal_dir = dir.path().join("virt-wal");
        let (mut runner, _rrx) = make_test_runner();
        let sid = SessionId::new(42).unwrap();
        insert_image_session(&mut runner, sid, true);
        {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            let writer = WalWriter::open_or_create(
                &wal_dir,
                [0x42; 16],
                1_000,
                WalConfig { max_non_ground_bytes: 8_192, ..WalConfig::default() },
                runner.shared.wal_registry.clone(),
            )
            .unwrap();
            let kf = crate::shard::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
            let wal = WalWorker::spawn(writer).unwrap();
            assert!(wal.start_segment(1_000, kf));
            sess.wal = Some(wal);
            sess.wal_has_segment = true;
        }
        let virt_png = apack_vt_ghostty::encode_png_rgba(2, 2, &[77u8; 16]).unwrap();
        let virt_b64 = String::from_utf8(apack_os::image_sources::encoded(&virt_png)).unwrap();
        let virt_seq = format!(
            "\x1b_Ga=T,U=1,f=100,i=21,p=1,c=1,r=1,q=2;{virt_b64}\x1b\\\x1b[38;2;0;0;21;58;2;0;0;1m\u{10EEEE}\x1b[0m"
        );
        {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            let mut evs = Vec::new();
            sess.machine.vt_mut().feed(virt_seq.as_bytes(), &mut evs);
            let blobs = sess.machine.vt().active_image_blobs();
            assert_eq!(blobs.len(), 1, "active_image_blobs must include virtual U=1 images");
            *runner.shared.image_store.lock().unwrap() = ImageStore::default();
            assert!(runner.shared.image_store.lock().unwrap().get_blob(blobs[0]).is_none());
            crate::shard::replay::sync_wal_image_blobs(sess, &runner.shared.image_store);
            assert!(sess.wal_written_blobs.contains_key(&blobs[0]));
            assert_eq!(sess.wal_images_gen, sess.machine.vt().generations().images);
            let kf2 = crate::shard::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
            assert!(kf2.referenced_blobs().contains(&blobs[0]), "keyframe referenced_blobs must include virtual piece");
            if let Some(wal) = sess.wal.take() {
                let _ = wal.seal();
                let _ = wal.shutdown();
            }
            let reader = WalReader::open(&wal_dir, &runner.shared.wal_registry).unwrap();
            let fresh_store = Arc::new(Mutex::new(ImageStore::default()));
            let fake_slice = SeekSlice { segment_id: 1, keyframe_at_ms: 1_000, keyframe: kf2, tail_records: vec![] };
            crate::shard::replay::hydrate_slice_blobs(&reader, &fake_slice, &fresh_store);
            assert!(
                fresh_store.lock().unwrap().get_blob(blobs[0]).is_some(),
                "hydrate_slice_blobs must hydrate virtual U=1 blobs from <dir>/blobs/"
            );
        }

        // 3. Multi-chunk `t=f` image exceeding `max_non_ground_bytes` (1.5 MiB) writes without
        //    `NonGroundCap` AND never leaks the host file path into WAL (`H4`)!
        let tf_wal_dir = dir.path().join("tf-wal");
        let secret_file = dir.path().join("SUPER_SECRET_HOST_PATH_PR5.raw");
        // 1.6 MiB raw RGBA (800x512x4) -> 3 chunks (~2.18 MiB base64 > 1.5 MiB max_non_ground_bytes!).
        let big_rgba = vec![0x5Au8; 800 * 512 * 4];
        std::fs::write(&secret_file, &big_rgba).unwrap();
        let sid_tf = SessionId::new(43).unwrap();
        insert_image_session(&mut runner, sid_tf, true);
        {
            let sess = runner.sessions.get_mut(&sid_tf).unwrap();
            let writer = WalWriter::open_or_create(
                &tf_wal_dir,
                [0x43; 16],
                1_000,
                WalConfig { max_non_ground_bytes: 1_500_000, ..WalConfig::default() },
                runner.shared.wal_registry.clone(),
            )
            .unwrap();
            let kf = crate::shard::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
            let wal = WalWorker::spawn(writer).unwrap();
            assert!(wal.start_segment(1_000, kf));
            sess.wal = Some(wal);
            sess.wal_has_segment = true;
        }
        let secret_b64 =
            String::from_utf8(apack_os::image_sources::encoded(secret_file.as_os_str().as_encoded_bytes())).unwrap();
        let tf_apc = format!("\x1b_Ga=T,f=32,s=800,v=512,i=30,t=f,q=2;{secret_b64}\x1b\\AFTER_TF");
        runner.ingest_pty_bytes(sid_tf, tf_apc.as_bytes());
        wait_and_drain_image(&mut runner, sid_tf);
        assert!(runner.sessions[&sid_tf].pending_image.is_none());
        assert!(runner.sessions[&sid_tf].pending_image_feed.is_none());
        assert_eq!(runner.sessions[&sid_tf].machine.vt().images().len(), 1);
        if let Some(wal) = runner.sessions.get_mut(&sid_tf).unwrap().wal.take() {
            let _ = wal.seal();
            let _ = wal.shutdown();
        }
        let tf_reader = WalReader::open(&tf_wal_dir, &runner.shared.wal_registry).unwrap();
        let tf_slice = tf_reader.latest_segment_records().unwrap().unwrap();
        assert!(
            !tf_slice.tail_records.iter().any(|r| matches!(r.record, WalRecord::Gap { .. })),
            "multi-chunk t=f exceeding max_non_ground_bytes must NOT trigger NonGroundCap Gap!"
        );
        let all_wal_out: Vec<u8> = tf_slice
            .tail_records
            .iter()
            .filter_map(|r| match &r.record {
                WalRecord::Output(b) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect();
        let all_wal_str = String::from_utf8_lossy(&all_wal_out);
        assert!(
            !all_wal_str.contains(&secret_b64) && !all_wal_str.contains("SUPER_SECRET_HOST_PATH_PR5"),
            "WAL must NEVER leak raw intercepted t=f host paths"
        );

        // 4. `take_ready_exit_drain` (`M10` 2-phase ConPTY drain helper) & `ShardCmd::TeardownSession` (`H12`):
        let base = Instant::now();
        let mut drain =
            Some(super::super::ExitDrainState { code: Some(7), signal: None, deadline: base + Duration::from_secs(2) });
        assert_eq!(super::super::lifecycle::take_ready_exit_drain(&mut drain, false, base), None);
        assert!(drain.is_some());
        assert_eq!(
            super::super::lifecycle::take_ready_exit_drain(&mut drain, false, base + Duration::from_secs(2)),
            Some((Some(7), None))
        );
        assert!(drain.is_none());
        let mut drain_eof =
            Some(super::super::ExitDrainState { code: Some(0), signal: None, deadline: base + Duration::from_secs(2) });
        assert_eq!(super::super::lifecycle::take_ready_exit_drain(&mut drain_eof, true, base), Some((Some(0), None)));

        // 5. `is_pty_paused`, `compute_wait_timeout` & `run_tier2` cover `exit_drain.is_some()`
        //    and `ending.is_some()` when `child` is `None` (post-reap ConPTY drain state).
        let sid_drain = SessionId::new(44).unwrap();
        insert_image_session(&mut runner, sid_drain, false);
        {
            let sess = runner.sessions.get_mut(&sid_drain).unwrap();
            sess.paused_by_stream = true;
            assert!(sess.is_pty_paused());
            sess.ending = Some(Ending::new(End::HangUp, Instant::now()));
            assert!(!sess.is_pty_paused(), "an ending must override flow-control pause");
            sess.ending = None;
            assert!(sess.is_pty_paused());
            sess.exit_drain = Some(super::super::ExitDrainState {
                code: Some(9),
                signal: None,
                deadline: Instant::now() + Duration::from_secs(1),
            });
            assert!(!sess.is_pty_paused(), "exit_drain must override flow-control pause");
            sess.paused_by_stream = false;
        }
        // What earlier parts fed and a slow machine left in a VT backlog asks for the next turn at once
        // (wait 0); it is fed first, so the clamp is what the wait is measured against.
        for _ in 0..10_000 {
            if runner.sessions.values().all(|s| s.vt_backlog.is_empty()) {
                break;
            }
            runner.turn += 1;
            runner.feed_vt_backlogs();
        }
        assert!(runner.sessions.values().all(|s| s.vt_backlog.is_empty()), "the backlogs are fed out");
        let wait_t = runner.compute_wait_timeout(TimestampMs::from_millis(2_000));
        assert_eq!(
            wait_t, TERMINATE_POLL_INTERVAL,
            "exit_drain must clamp shard wait timeout to TERMINATE_POLL_INTERVAL, got {wait_t:?}"
        );
        runner.sessions.get_mut(&sid_drain).unwrap().exit_drain =
            Some(super::super::ExitDrainState { code: Some(9), signal: None, deadline: Instant::now() });
        runner.run_tier2(TimestampMs::from_millis(2_000));
        assert!(
            !runner.sessions.contains_key(&sid_drain),
            "run_tier2 must finalize and remove a session whose exit_drain deadline elapsed"
        );
    }

    #[test]
    fn pr4_shard_wal_failed_detach_blob_gated_rollover_seal_and_atomic_tf_overflow() {
        use apack_wal::{GapReason, WalReader, WalRecord, WalWorker, WalWriter};

        // 0. Exact boundary checks for `leading_st_len` and `WalStage`.
        assert_eq!(super::super::images::leading_st_len(b"\x1b\\rest"), 2);
        assert_eq!(super::super::images::leading_st_len(b"\x9crest"), 1);
        assert_eq!(super::super::images::leading_st_len(b"plain"), 0);
        // A batch recorded whole sheds past its cap, not at it, and keeps counting what it shed.
        let mut stage = super::super::WalStage { cap: Some(100), ..Default::default() };
        stage.push(&[b'a'; 60], false);
        stage.push(&[b'b'; 40], true);
        assert!(!stage.shed);
        assert_eq!(stage.chunks, vec![(vec![b'a'; 60], false), (vec![b'b'; 40], true)]);
        stage.push(b"c", true);
        assert!(stage.shed && stage.chunks.is_empty());
        stage.push(&[b'd'; 99], true);
        assert_eq!(stage.bytes, 200);
        assert!(stage.chunks.is_empty());
        // Without a cap nothing is shed, and chunks with the same ground state are joined.
        let mut stage = super::super::WalStage::default();
        stage.push(&[b'a'; 300], true);
        stage.push(b"", false);
        stage.push(b"b", true);
        stage.push(b"c", false);
        assert_eq!(stage.chunks.len(), 2);
        assert_eq!((stage.chunks[0].0.len(), stage.chunks[1].0.as_slice()), (301, b"c".as_slice()));

        let (mut runner, _rrx) = make_test_runner();
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. A recording that cannot be written keeps its worker, and costs its session nothing until the
        //    worker asks for a keyframe: none is captured, and no blob is loaded.
        let sid_fail = SessionId::new(71).unwrap();
        insert_image_session(&mut runner, sid_fail, false);
        let failed = failed_wal(&runner, &tmp.path().join("failed-wal"));
        {
            let sess = runner.sessions.get_mut(&sid_fail).unwrap();
            sess.wal = Some(failed);
            sess.wal_has_segment = true;
            sess.pending_wal_rollover = true;
            sess.wal_blob_retry_needed = true;
            crate::shard::replay::flush_wal_rollover_and_blobs(
                sess,
                200,
                true,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
            );
            assert!(sess.pending_wal_rollover, "no keyframe was given to it");
            assert!(sess.wal_blob_retry_needed, "nor any blob");
        }
        runner.apply_effects_inner(
            sid_fail,
            vec![apack_core::session::SessionEffect::ResizePty {
                size: GridSize::new(90, 30).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
            }],
            false,
            None,
        );
        assert!(runner.sessions[&sid_fail].wal.as_ref().unwrap().is_failed());

        // 2. Blob-gated rollover & seal refusal when an active blob cannot be persisted, plus
        //    `wal_has_segment == false` deferral (must not brick WAL on output/resize) & idle timeout clamp.
        let sid_gate = SessionId::new(72).unwrap();
        insert_image_session(&mut runner, sid_gate, false);
        let gate_dir = tmp.path().join("blob-gated-wal");
        let gate_w = WalWriter::open_or_create(
            &gate_dir,
            [0x73; 16],
            100,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let gate_h = WalWorker::spawn(gate_w).unwrap();
        {
            let sess = runner.sessions.get_mut(&sid_gate).unwrap();
            sess.compressed_idle = true;
            sess.pending_wal_rollover = true;
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(10)),
            Duration::from_secs(5),
            "pending_wal_rollover without wal must not clamp wait timeout"
        );
        {
            let sess = runner.sessions.get_mut(&sid_gate).unwrap();
            sess.wal = Some(gate_h);
            sess.pending_wal_rollover = false;
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(10)),
            Duration::from_secs(5),
            "live wal without pending_wal_rollover must not clamp wait timeout"
        );
        // With `wal_has_segment == false`, output & resize must NOT send records before segment 0 starts!
        runner.sessions.get_mut(&sid_gate).unwrap().pending_wal_rollover = true;
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(10)),
            TERMINATE_POLL_INTERVAL,
            "pending_wal_rollover with live wal must clamp idle shard wait timeout to TERMINATE_POLL_INTERVAL"
        );
        runner.apply_effects_inner(
            sid_gate,
            vec![apack_core::session::SessionEffect::ResizePty {
                size: GridSize::new(82, 25).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
            }],
            false,
            None,
        );
        {
            let sess = runner.sessions.get_mut(&sid_gate).unwrap();
            // Now let `maybe_rollover_wal` start segment 0 cleanly.
            crate::shard::replay::maybe_rollover_wal(
                sess,
                100,
                true,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
            );
            assert!(sess.wal_has_segment, "maybe_rollover_wal must start segment 0 and set wal_has_segment");
            assert!(!sess.pending_wal_rollover);
            sess.wal.as_ref().unwrap().flush_barrier().unwrap();
            assert!(!sess.wal.as_ref().unwrap().is_failed(), "ResizePty while !wal_has_segment must not brick WAL");

            // Place a real inline 1x1 RGBA Kitty image into VT, then simulate an unpersistable blob
            // (empty ImageStore + image deleted from VT's rehydration? Actually easier: remove the
            // active image blob from an unrelated store passed to `maybe_rollover_wal` while leaving
            // `sess.machine` with `wal_images_gen != cur_gen` via a small closed/unpersisted check).
            let b64_px = String::from_utf8(encoded(&[0xffu8, 0x00, 0x00, 0xff])).unwrap();
            let seq = format!("\x1b_Ga=T,f=32,s=1,v=1,i=72,q=2;{b64_px}\x1b\\");
            sess.machine.on_pty_output(
                seq.as_bytes(),
                TimestampMs::from_millis(10),
                apack_core::time::WallMs::from_millis(10),
                &mut Vec::new(),
            );
            assert_ne!(sess.wal_images_gen, sess.machine.vt().generations().images);
            // Simulate transient WAL backlog saturation (`write_blob` returns `false`):
            // `wal_images_gen` MUST NOT advance so rollover stays deferred until backlog drains!
            sess.pending_wal_rollover = true;
            crate::shard::replay::sync_wal_image_blobs_with(
                sess,
                &runner.shared.image_store,
                apack_wal::MAX_BLOB_FILE_BYTES,
                |_wal, _enc, _bytes| false,
            );
            assert!(sess.pending_wal_rollover, "rollover must stay pending while blob write is transiently backlogged");
            assert_ne!(sess.wal_images_gen, sess.machine.vt().generations().images);
            assert!(sess.wal_written_blobs.is_empty());

            // Now with the real image store & WAL writer, `maybe_rollover_wal` persists the blob and rolls over cleanly!
            crate::shard::replay::maybe_rollover_wal(
                sess,
                200,
                true,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
            );
            assert!(!sess.pending_wal_rollover, "once active blob persists, rollover succeeds");
            assert_eq!(sess.wal_images_gen, sess.machine.vt().generations().images);
        }
        // Exercise `ResizePty` effect against a live WAL (verifies `!detach_failed_wal && wal_has_segment`).
        runner.apply_effects_inner(
            sid_gate,
            vec![apack_core::session::SessionEffect::ResizePty {
                size: GridSize::new(90, 30).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
            }],
            false,
            None,
        );
        runner.finish_and_remove_session(sid_gate, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));
        let gate_reader = WalReader::open(&gate_dir, &runner.shared.wal_registry).unwrap();
        assert_eq!(gate_reader.segments().len(), 2, "rollover created segment 2 after persisting blob");
        assert!(gate_reader.segments()[1].sealed, "segment 2 sealed cleanly once active blobs persisted");
        let gate_slice = gate_reader.latest_segment_records().unwrap().unwrap();
        assert!(
            gate_slice.tail_records.iter().any(|r| matches!(r.record, WalRecord::Resize { .. })),
            "ResizePty on live WAL must persist WalRecord::Resize"
        );
        for blob in gate_slice.keyframe.referenced_blobs() {
            assert!(
                gate_reader.read_blob(blob, apack_proto::types::ImageEncoding::Png).is_ok(),
                "every blob referenced by keyframe must exist in <dir>/blobs/"
            );
        }
        drop(gate_reader);

        // 2a. Idle `tick_timers` + `compute_wait_timeout` + `close_session_wal` must all honor
        // asynchronous `WalHandle::rollover_needed()` even when `sess.pending_wal_rollover == false`
        // (regression for post-burst idle sessions never rolling over before exit).
        let sid_async_roll = SessionId::new(79).unwrap();
        insert_image_session(&mut runner, sid_async_roll, false);
        let async_dir = tmp.path().join("async-idle-rollover");
        let async_cfg = WalConfig { segment_target_bytes: apack_wal::MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
        let aw = WalWriter::open_or_create(&async_dir, [0x79; 16], 100, async_cfg, runner.shared.wal_registry.clone())
            .unwrap();
        let ah = WalWorker::spawn(aw).unwrap();
        {
            let sess = runner.sessions.get_mut(&sid_async_roll).unwrap();
            sess.wal = Some(ah);
            sess.compressed_idle = true;
            sess.pending_wal_rollover = true;
            crate::shard::replay::maybe_rollover_wal(
                sess,
                100,
                true,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
            );
            assert!(sess.wal_has_segment && !sess.pending_wal_rollover);
            let wal = sess.wal.as_ref().unwrap();
            assert!(wal.write_output(110, vec![b'x'; 5_000], true));
            wal.flush_barrier().unwrap();
            assert!(wal.rollover_needed(), "worker must signal rollover_needed after crossing target");
            assert!(!sess.pending_wal_rollover);
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(10)),
            TERMINATE_POLL_INTERVAL,
            "async wal.rollover_needed() must clamp idle shard wait timeout even when pending_wal_rollover is false"
        );
        // M4: Non-ground idle session with rollover_needed/pending_wal_rollover MUST NOT spin at 50 Hz!
        {
            let sess = runner.sessions.get_mut(&sid_async_roll).unwrap();
            sess.machine.on_pty_output(
                b"\x1b[",
                TimestampMs::from_millis(12),
                apack_core::time::WallMs::from_millis(12),
                &mut Vec::new(),
            );
            assert!(!sess.machine.vt().at_ground(), "unterminated CSI leaves VT non-ground");
            sess.compressed_idle = true;
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(12)),
            Duration::from_secs(5),
            "non-ground idle session must not clamp wait timeout to TERMINATE_POLL_INTERVAL"
        );
        {
            let sess = runner.sessions.get_mut(&sid_async_roll).unwrap();
            sess.machine.on_pty_output(
                b"0m",
                TimestampMs::from_millis(13),
                apack_core::time::WallMs::from_millis(13),
                &mut Vec::new(),
            );
            assert!(sess.machine.vt().at_ground(), "completing CSI returns VT to ground");
            sess.compressed_idle = true;
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(13)),
            TERMINATE_POLL_INTERVAL,
            "returning to ground restores TERMINATE_POLL_INTERVAL rollover wakeup"
        );
        runner.run_tier2(TimestampMs::from_millis(20));
        {
            let sess = runner.sessions.get_mut(&sid_async_roll).unwrap();
            let wal = sess.wal.as_ref().unwrap();
            wal.flush_barrier().unwrap();
            assert!(!wal.rollover_needed(), "idle tick_timers must consume rollover_needed and roll over");
            assert!(!sess.pending_wal_rollover);
            // Trigger a second async rollover_needed right before close_session_wal with pending_wal_rollover == false.
            assert!(wal.write_output(120, vec![b'y'; 5_000], true));
            wal.flush_barrier().unwrap();
            assert!(wal.rollover_needed());
        }
        runner.finish_and_remove_session(sid_async_roll, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));
        let async_reader = WalReader::open(&async_dir, &runner.shared.wal_registry).unwrap();
        assert_eq!(
            async_reader.segments().len(),
            3,
            "initial segment + idle tick_timers rollover + close_session_wal rollover = 3 sealed segments"
        );
        assert!(async_reader.segments().iter().all(|s| s.sealed));
        drop(async_reader);

        // M4 + M5: Failed WAL never clamps wait timeout, and backlogged WAL short-circuits
        // `maybe_rollover_wal_with` BEFORE invoking `capture_keyframe`.
        let sid_m5 = SessionId::new(80).unwrap();
        insert_image_session(&mut runner, sid_m5, false);
        let m5_fh = failed_wal(&runner, &tmp.path().join("m4-failed-timeout"));
        {
            let sess = runner.sessions.get_mut(&sid_m5).unwrap();
            sess.wal = Some(m5_fh);
            sess.compressed_idle = true;
            sess.pending_wal_rollover = true;
        }
        assert_eq!(
            runner.compute_wait_timeout(TimestampMs::from_millis(10)),
            Duration::from_secs(5),
            "failed WAL must not clamp idle wait timeout"
        );
        let m5_ok_dir = tmp.path().join("m5-preflight-skip");
        let m5_ow = WalWriter::open_or_create(
            &m5_ok_dir,
            [0x81; 16],
            100,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let m5_oh = WalWorker::spawn(m5_ow).unwrap();
        {
            let sess = runner.sessions.get_mut(&sid_m5).unwrap();
            let old = sess.wal.take().unwrap();
            runner.shared.wal_reaper.close_async(old);
            sess.wal = Some(m5_oh);
            sess.pending_wal_rollover = true;
            let mut captured = false;
            crate::shard::replay::maybe_rollover_wal_with(
                sess,
                150,
                true,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
                |_| false,
                |m, h| {
                    captured = true;
                    crate::shard::replay::capture(m, h)
                },
            );
            assert!(!captured, "backlogged WAL must short-circuit before calling capture_keyframe");
            assert!(sess.pending_wal_rollover, "rollover must remain pending while WAL is backlogged");
        }
        runner.finish_and_remove_session(sid_m5, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));

        // 2b. Verify `close_session_wal_with` bundles unsent blobs via `start_segment_on_close_with_blobs`
        //     even when `write_blob` hits transient backlog (`Round-3 #12`), persisting the blob and
        //     sealing both segments cleanly.
        let sid_unsealed = SessionId::new(74).unwrap();
        insert_image_session(&mut runner, sid_unsealed, false);
        let unsealed_dir = tmp.path().join("unsealed-blob-gate");
        let uw = WalWriter::open_or_create(
            &unsealed_dir,
            [0x76; 16],
            100,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let uh = WalWorker::spawn(uw).unwrap();
        let bundled_blob = {
            let sess = runner.sessions.get_mut(&sid_unsealed).unwrap();
            let kf0 = crate::shard::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
            assert!(uh.start_segment(100, kf0));
            uh.flush_barrier().unwrap();
            sess.wal = Some(uh);
            sess.wal_has_segment = true;
            let b64_px = String::from_utf8(encoded(&[0x00u8, 0xff, 0x00, 0xff])).unwrap();
            let seq = format!("\x1b_Ga=T,f=32,s=1,v=1,i=74,c=1,r=1,q=2;{b64_px}\x1b\\");
            sess.machine.on_pty_output(
                seq.as_bytes(),
                TimestampMs::from_millis(10),
                apack_core::time::WallMs::from_millis(10),
                &mut Vec::new(),
            );
            let blob = sess.machine.vt().active_image_blobs()[0];
            sess.pending_wal_rollover = true;
            crate::shard::replay::close_session_wal_with(
                sess,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
                &runner.shared.wal_reaper,
                |_wal, _enc, _bytes| false,
            );
            blob
        };
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));
        let unsealed_reader = WalReader::open(&unsealed_dir, &runner.shared.wal_registry).unwrap();
        assert_eq!(
            unsealed_reader.segments().len(),
            2,
            "close must commit terminal segment bundling unsent blobs under write_blob backlog"
        );
        assert!(unsealed_reader.segments().iter().all(|s| s.sealed), "every segment is sealed on close");
        assert!(
            unsealed_reader.read_blob(bundled_blob, apack_proto::types::ImageEncoding::Png).is_ok(),
            "terminal close must persist unsent blob via start_segment_on_close_with_blobs"
        );
        drop(unsealed_reader);

        // 2c. Verify a resolved `t=f` load while `wal_has_segment == false` never writes to WAL or bricks it.
        let sid_noseg = SessionId::new(75).unwrap();
        insert_image_session(&mut runner, sid_noseg, true);
        let noseg_dir = tmp.path().join("tf-no-segment");
        let nsw = WalWriter::open_or_create(
            &noseg_dir,
            [0x77; 16],
            100,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let nsh = WalWorker::spawn(nsw).unwrap();
        runner.sessions.get_mut(&sid_noseg).unwrap().wal = Some(nsh);
        let noseg_img = tmp.path().join("noseg.rgba");
        std::fs::write(&noseg_img, [0x11u8; 16]).unwrap();
        let noseg_b64 = String::from_utf8(encoded(noseg_img.to_string_lossy().as_bytes())).unwrap();
        let noseg_cmd = format!("\x1b_Ga=T,f=32,s=2,v=2,i=75,t=f,q=2;{noseg_b64}\x1b\\");
        runner.ingest_pty_bytes(sid_noseg, noseg_cmd.as_bytes());
        wait_and_drain_image(&mut runner, sid_noseg);
        let ns_wal = runner.sessions[&sid_noseg].wal.as_ref().expect("WAL must not detach/fail");
        ns_wal.flush_barrier().unwrap();
        assert!(!ns_wal.is_failed(), "t=f load while wal_has_segment == false must not brick WalWorker");
        runner.finish_and_remove_session(sid_noseg, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));

        // 3. Short-lived multi-chunk resolved `t=f` exceeding `max_backlog_bytes` (with NO trailing
        //    bytes after `\x1b\\` and immediate exit without manual `flush_barrier`/`run_tier2`!):
        //    must shed inline APC atomically as ONE `BacklogOverflow` gap (ZERO partial `m=1`),
        //    still preserve the image in segment 2 via `start_segment_on_close`, and seal cleanly!
        let sid_tf = SessionId::new(73).unwrap();
        insert_image_session(&mut runner, sid_tf, true);
        let tf_dir = tmp.path().join("atomic-tf-overflow");
        let tf_cfg = WalConfig { max_backlog_bytes: 128, ..WalConfig::default() };
        let tf_w =
            WalWriter::open_or_create(&tf_dir, [0x74; 16], 100, tf_cfg, runner.shared.wal_registry.clone()).unwrap();
        let tf_h = WalWorker::spawn(tf_w).unwrap();
        {
            let sess = runner.sessions.get_mut(&sid_tf).unwrap();
            let kf0 = crate::shard::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
            assert!(tf_h.start_segment(100, kf0));
            tf_h.flush_barrier().unwrap();
            sess.wal = Some(tf_h);
            sess.wal_has_segment = true;
        }
        let img_path = tmp.path().join("tf_overflow.rgba");
        let pixels: Vec<u8> = (0..256).map(|i| (i & 0xFF) as u8).collect();
        std::fs::write(&img_path, &pixels).unwrap();
        let path_b64 = String::from_utf8(encoded(img_path.to_string_lossy().as_bytes())).unwrap();
        // End right at `\x1b\\` (no trailing text after ST) to verify `close_session_wal`'s
        // `start_segment_on_close` preserves the image on immediate exit without a manual flush!
        let cmd = format!("\x1b_Ga=T,f=32,s=8,v=8,i=73,t=f,q=2;{path_b64}\x1b\\");
        runner.ingest_pty_bytes(sid_tf, cmd.as_bytes());
        wait_and_drain_image(&mut runner, sid_tf);

        assert!(
            !runner.sessions[&sid_tf].machine.vt().images().is_empty(),
            "live VT must still receive resolved t=f image even when WAL sheds inline APC"
        );
        runner.finish_and_remove_session(sid_tf, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));

        let tf_reader = WalReader::open(&tf_dir, &runner.shared.wal_registry).unwrap();
        assert!(
            tf_reader.segments().len() >= 2,
            "immediate exit after atomic t=f overflow must commit rollover keyframe, got {} segments",
            tf_reader.segments().len()
        );
        let seg1_bytes = std::fs::read(tf_dir.join("seg-000001.apks")).unwrap();
        let seg1_scan = apack_wal::format::scan_segment(&seg1_bytes);
        assert!(
            seg1_scan.records.iter().any(|r| matches!(
                r.record,
                WalRecord::Gap { reason: GapReason::BacklogOverflow, dropped_bytes } if dropped_bytes > 128
            )),
            "expected BacklogOverflow gap in seg 1, got {:?}",
            seg1_scan.records
        );
        for rec in &seg1_scan.records {
            if let WalRecord::Output(bytes) = &rec.record {
                let s = String::from_utf8_lossy(bytes);
                assert!(!s.contains("m=1;"), "must never leave partial m=1 APC chunk in WAL: {s:?}");
            }
        }
        let latest = tf_reader.latest_segment_records().unwrap().unwrap();
        assert!(!latest.keyframe.visual.images.is_empty(), "rollover keyframe must preserve the resolved image");
        for blob in latest.keyframe.referenced_blobs() {
            assert!(tf_reader.read_blob(blob, apack_proto::types::ImageEncoding::Png).is_ok());
        }
    }

    #[test]
    fn pr114_round6_install_restored_engine_resets_idle_compression() {
        use apack_wal::{WalConfig, WalReader, WalWriter};
        let tmp = tempfile::tempdir().unwrap();
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(99).unwrap();
        insert_image_session(&mut runner, sid, false);

        // Record a minimal sealed WAL segment so we have a real SeekSlice to install.
        let rec_dir = tmp.path().join("seek-reset-idle");
        let mut writer = WalWriter::open_or_create(
            &rec_dir,
            [0x67; 16],
            100,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let kf = crate::shard::replay::capture_keyframe(&runner.sessions[&sid].machine, &runner.shared.engine_abi_hash);
        writer.start_segment_with_keyframe(100, &kf).unwrap();
        writer.seal_active().unwrap();
        drop(writer);

        let reader = WalReader::open(&rec_dir, &runner.shared.wal_registry).unwrap();
        let slice = reader.latest_segment_records().unwrap().unwrap();
        let fresh_engine = crate::shard::replay::build_keyframe_engine(
            &slice,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            crate::shard::DEFAULT_SCROLLBACK_LINES,
        )
        .unwrap();

        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.compressed_idle = true;
        let stale = Instant::now() - Duration::from_secs(60);
        sess.last_activity = stale;

        let mut fx = Vec::new();
        sess.install_restored_engine(fresh_engine, slice, None, true, &mut fx);
        assert!(!sess.compressed_idle, "installing a fresh restored engine must reset compressed_idle");
        assert!(sess.last_activity > stale, "installing a fresh restored engine must refresh last_activity");
    }

    /// Audit M1: Tier 0 runs lifecycle commands ahead of any client backlog, serves clients
    /// round-robin in bounded batches, and drops what a closed connection still has queued.
    #[test]
    fn audit_m1_tier0_runs_lifecycle_first_and_bounds_client_batches_fairly() {
        let (mut runner, rrx) = make_test_runner();
        let missing = SessionId::new(999).unwrap();
        let a = ConnId::new(1).unwrap();
        let b = ConnId::new(2).unwrap();
        let owns = |conn, n| ShardCmd::Owns {
            session_id: missing,
            conn,
            req_id: RequestId::from_raw(n),
            pid: SignalTarget::new(1234).unwrap(),
        };
        let replies_to = |rrx: &mpsc::Receiver<ReactorEvent>| -> Vec<ConnId> {
            std::iter::from_fn(|| rrx.try_recv().ok())
                .filter_map(|e| match e {
                    ReactorEvent::SendMsg { conn, .. } => Some(conn),
                    _ => None,
                })
                .collect()
        };

        {
            let mut mb = ShardMailboxState::default();
            assert!(mb.is_empty());
            mb.push_back(ShardCmd::PtyInflightDrained, None);
            assert!(!mb.is_empty(), "a priority command is something queued");
            let _ = mb.pop_front();
            mb.push_back(owns(a, 1), None);
            assert!(!mb.is_empty(), "a client command is something queued");
            let _ = mb.pop_front();
            assert!(mb.is_empty());
            // Taking one connection's commands leaves the others' reachable, in order.
            mb.push_back(owns(a, 2), None);
            mb.push_back(owns(b, 3), None);
            mb.push_back(owns(a, 4), None);
            assert_eq!(mb.take_client_commands(a).len(), 2);
            assert!(matches!(mb.pop_client(), Some((ShardCmd::Owns { conn, .. }, _)) if conn == b));
            assert!(mb.pop_client().is_none());
            assert!(mb.is_empty());

            // A client's `Kill` waits behind what it sent before, overtaking no request of its own,
            // and still runs once the client is gone.
            let kill = |conn, n| ShardCmd::Kill { session_id: missing, conn, req_id: RequestId::from_raw(n) };
            mb.push_back(owns(a, 5), None);
            mb.push_back(kill(a, 6), None);
            assert_eq!(mb.priority_len(), 0, "a client's Kill is in its own lane");
            assert!(
                matches!(mb.pop_front(), Some((ShardCmd::Owns { req_id, .. }, _)) if req_id == RequestId::from_raw(5))
            );
            assert!(
                matches!(mb.pop_front(), Some((ShardCmd::Kill { req_id, .. }, _)) if req_id == RequestId::from_raw(6))
            );
            mb.push_back(owns(a, 7), None);
            mb.push_back(kill(a, 8), None);
            assert_eq!(mb.take_client_commands(a).len(), 1, "what the client asked of a session outlives it");
            assert!(
                matches!(mb.pop_front(), Some((ShardCmd::Kill { req_id, .. }, _)) if req_id == RequestId::from_raw(8))
            );
            assert!(mb.is_empty());
        }

        // One connection's backlog of 1000 commands, then one command from another connection.
        {
            let mut mb = runner.mailbox.lock().unwrap();
            for n in 0..1000 {
                mb.push_back(owns(a, n), None);
            }
            mb.push_back(owns(b, 5000), None);
        }
        runner.drain_mailbox();
        let first_turn = replies_to(&rrx);
        assert!(
            !first_turn.is_empty() && first_turn.len() <= MAX_CLIENT_CMDS_PER_TURN,
            "{} commands in one turn",
            first_turn.len()
        );
        assert!(first_turn.contains(&b), "the second connection is served in the first turn, not behind the backlog");

        // A lifecycle command queued behind the backlog runs first in the next turn.
        runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
        runner.drain_mailbox();
        assert!(!runner.running, "Shutdown must run in the turn after it is queued");
        assert!(replies_to(&rrx).is_empty(), "no client command may run ahead of a queued Shutdown");

        // The connection closes: what it still has queued is dropped, a queued Spawn excepted.
        runner.running = true;
        {
            let mut mb = runner.mailbox.lock().unwrap();
            mb.push_back(
                ShardCmd::Spawn {
                    session_id: SessionId::new(7).unwrap(),
                    conn: a,
                    req_id: RequestId::from_raw(9000),
                    spec: Box::new(apack_proto::messages::SpawnSpec {
                        argv: vec![String::from("/nonexistent/apack-test-binary")],
                        cwd: None,
                        env: Vec::new(),
                        size: GridSize::new(80, 24).unwrap(),
                        cell_px: CellPx::default(),
                        scrollback_limit: 10,
                        marks_key: None,
                        resize_policy: ResizePolicy::LatestActive,
                        record_dir: None,
                        restore_from: None,
                        image_files: false,
                        kept: true,
                    }),
                },
                None,
            );
            mb.push_back(ShardCmd::CancelConnWaiters { conn: a }, None);
        }
        runner.drain_mailbox();
        finish_openings(&mut runner);
        let after_close: Vec<ReactorEvent> = std::iter::from_fn(|| rrx.try_recv().ok()).collect();
        assert!(
            !after_close.iter().any(|e| matches!(
                e,
                ReactorEvent::SendMsg { msg: BrokerMsg::Error { code: ErrorCode::NoSuchSession, .. }, .. }
            )),
            "a closed connection's queued requests must not run"
        );
        assert!(
            after_close.iter().any(|e| matches!(
                e,
                ReactorEvent::SpawnOrRewindFailed { .. } | ReactorEvent::SessionRegistered { .. }
            )),
            "a closed connection's queued Spawn still runs"
        );
        assert!(runner.mailbox.lock().unwrap().is_empty());
    }

    #[test]
    fn detaching_a_live_stream_retires_its_view_and_raw_subscriptions() {
        use apack_proto::types::{NonZeroStreamId, SubFlags};

        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let conn = ConnId::new(1).unwrap();
        let stream_id = NonZeroStreamId::new(1).unwrap();
        let attachment_id = StreamAttachmentId::new(5).unwrap();
        runner.handle_cmd(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(1),
                stream_id,
                attachment_id,
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT).unwrap(),
                initial_viewport: None,
            },
            None,
        );
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid, conn, stream_id, attachment_id, force_full_sync: false },
            None,
        );
        let sess = &runner.sessions[&sid];
        assert_eq!(sess.machine.attachment_of((conn, stream_id)), Some(attachment_id));
        assert!(sess.view_slot_free.contains(&attachment_id));
        assert!(sess.raw.active.contains_key(&attachment_id));

        runner.handle_cmd(ShardCmd::Detach { session_id: sid, conn, stream_id, attachment_id }, None);
        let sess = &runner.sessions[&sid];
        assert_eq!(sess.machine.attachment_of((conn, stream_id)), None);
        assert!(!sess.view_slot_free.contains(&attachment_id));
        assert!(!sess.raw.active.contains_key(&attachment_id));
    }

    /// Audit M1: a `Detach` (priority lane) that overtakes its own still-queued `Attach` (client
    /// lane) leaves the stream detached, and the `Attach` is still answered.
    #[test]
    fn audit_m1_detach_overtaking_its_attach_leaves_the_stream_detached() {
        use apack_proto::types::{NonZeroStreamId, SubFlags};

        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(30).unwrap();
        insert_image_session(&mut runner, sid, false);
        let conn = ConnId::new(1).unwrap();
        let stream_id = NonZeroStreamId::new(1).unwrap();
        let attachment_id = StreamAttachmentId::new(5).unwrap();
        {
            let mut mb = runner.mailbox.lock().unwrap();
            mb.push_back(
                ShardCmd::Attach {
                    session_id: sid,
                    conn,
                    req_id: RequestId::from_raw(1),
                    stream_id,
                    attachment_id,
                    flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
                    initial_viewport: None,
                },
                None,
            );
            mb.push_back(ShardCmd::Detach { session_id: sid, conn, stream_id, attachment_id }, None);
        }
        runner.drain_mailbox();
        let events: Vec<ReactorEvent> = std::iter::from_fn(|| rrx.try_recv().ok()).collect();
        assert!(
            events.iter().any(|e| matches!(e, ReactorEvent::SendMsg { msg: BrokerMsg::Attached { .. }, .. })),
            "the overtaken Attach is still answered"
        );
        let sess = &runner.sessions[&sid];
        assert_eq!(sess.machine.attachment_of((conn, stream_id)), None, "the stream must end up detached");
        assert!(!sess.view_slot_free.contains(&attachment_id));
        assert!(runner.detached_before_attach.is_empty());
    }

    /// Audit M1: a client batch always runs its first command, and stops once a priority command
    /// is waiting or the turn's time budget is spent.
    #[test]
    fn audit_m1_client_batch_stops_for_priority_work_and_the_time_budget() {
        let budget = Duration::from_millis(8);
        assert!(!client_batch_done(0, 1, budget * 10), "the first command of a turn always runs");
        assert!(!client_batch_done(5, 0, Duration::ZERO));
        assert!(client_batch_done(5, 1, Duration::ZERO), "priority work waiting ends the batch");
        assert!(client_batch_done(5, 0, budget), "the time budget ends the batch");
        assert!(!client_batch_done(5, 0, budget - Duration::from_millis(1)));
    }

    /// Audit M1/M3: a `Detach` for an attachment that is neither attached nor queued leaves no
    /// tombstone, and a closed connection's tombstones and wait holds go while others' stay.
    #[test]
    fn audit_m1_closed_connection_state_is_dropped_for_that_connection_only() {
        use apack_proto::types::NonZeroStreamId;

        let (mut runner, _rrx) = make_test_runner();
        let sid = SessionId::new(40).unwrap();
        insert_image_session(&mut runner, sid, false);
        let (a, b) = (ConnId::new(1).unwrap(), ConnId::new(2).unwrap());
        let stream_id = NonZeroStreamId::new(1).unwrap();
        runner.handle_cmd(
            ShardCmd::Detach {
                session_id: sid,
                conn: a,
                stream_id,
                attachment_id: StreamAttachmentId::new(9).unwrap(),
            },
            None,
        );
        assert!(runner.detached_before_attach.is_empty(), "nothing to overtake: no tombstone");

        // An overtaken `Attach` that is refused, since its session was killed, leaves none either.
        let att = |n| StreamAttachmentId::new(n).unwrap();
        runner.detached_before_attach.extend([(a, att(3)), (a, att(4))]);
        let owed = Owed::Attach { conn: a, stream_id, attachment_id: att(3), req_id: RequestId::from_raw(1) };
        runner.answer_refused(owed, None);
        assert_eq!(runner.detached_before_attach.drain().collect::<Vec<_>>(), vec![(a, att(4))]);

        runner.detached_before_attach.insert((a, att(1)));
        runner.detached_before_attach.insert((b, att(2)));
        let counter = Arc::new(AtomicUsize::new(0));
        let hold = || Arc::new(ShardCmdPermit::try_acquire(&counter, 10).unwrap());
        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.wait_holds.entry((a, RequestId::from_raw(1))).or_default().push_back(hold());
        sess.wait_holds.entry((b, RequestId::from_raw(2))).or_default().push_back(hold());
        runner.handle_cmd(ShardCmd::CancelConnWaiters { conn: a }, None);
        assert_eq!(runner.detached_before_attach.iter().copied().collect::<Vec<_>>(), vec![(b, att(2))]);
        let holds: Vec<_> = runner.sessions[&sid].wait_holds.keys().copied().collect();
        assert_eq!(holds, vec![(b, RequestId::from_raw(2))]);
        assert_eq!(counter.load(Ordering::SeqCst), 1, "the closed connection's hold is released");
    }

    /// Audit H4: only a `Kill` turns a hang-up into a kill. A second hang-up leaves it a hang-up (which
    /// spares the session's `setsid` jobs), and a hang-up after a kill leaves it a kill. The session
    /// has no process, so nothing is signalled.
    #[test]
    fn audit_h4_only_a_kill_turns_a_hang_up_into_a_kill() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let end_of = |runner: &ShardRunner| runner.sessions[&sid].ending.as_ref().map(|e| e.end);
        runner.end_session(sid, End::HangUp);
        assert_eq!(end_of(&runner), Some(End::HangUp));
        runner.end_session(sid, End::HangUp);
        assert_eq!(end_of(&runner), Some(End::HangUp), "a second hang-up is still a hang-up");
        runner.end_session(sid, End::Kill);
        assert_eq!(end_of(&runner), Some(End::Kill));
        runner.end_session(sid, End::HangUp);
        assert_eq!(end_of(&runner), Some(End::Kill), "a hang-up after a kill leaves it a kill");
    }

    /// Audit H4: what each tick of an ending does, by verb, over every combination of its inputs.
    #[test]
    fn audit_h4_ending_ticks_decide_waits_sweeps_and_finishes() {
        use super::super::lifecycle::{
            HangUpTick, KillTick, hang_up_tick, kill_tick, sweep_due, sweep_kills_leader_group, sweep_reach,
        };
        use apack_os::signal::Reach;

        // Windows: the leader still there is killed once, from the moment the grace is over.
        let (begun, grace) = (Instant::now(), Duration::from_secs(2));
        assert!(!sweep_due(begun, begun, grace, false));
        assert!(!sweep_due(begun, begun + grace - Duration::from_nanos(1), grace, false));
        assert!(sweep_due(begun, begun + grace, grace, false), "at the grace, not after it");
        assert!(sweep_due(begun, begun + grace * 3, grace, false));
        assert!(!sweep_due(begun, begun + grace, grace, true), "the sweep runs once");
        assert!(!sweep_due(begun + grace, begun, grace, false), "a clock read before the start is no time at all");

        // Hang-up: wait while the leader is there, sweep at the grace, finish when it has gone.
        assert_eq!(hang_up_tick(true, false), HangUpTick::Wait);
        assert_eq!(hang_up_tick(true, true), HangUpTick::SweepThenWait);
        assert_eq!(hang_up_tick(false, false), HangUpTick::Finish);
        assert_eq!(hang_up_tick(false, true), HangUpTick::Finish);

        let tick = |rescan, sweep, finish| KillTick { rescan, sweep, finish };
        // Kill, leader still there: wait, sweeping at the grace.
        assert_eq!(kill_tick(true, true, false, false), tick(false, false, false));
        assert_eq!(kill_tick(true, false, false, false), tick(false, false, false));
        assert_eq!(kill_tick(true, true, false, true), tick(false, true, false));
        assert_eq!(kill_tick(true, false, false, true), tick(false, true, false));
        // Leader gone, members still running: wait inside the grace, sweep at it, and look afterwards.
        assert_eq!(kill_tick(false, true, false, false), tick(false, false, false));
        assert_eq!(kill_tick(false, true, false, true), tick(false, true, false));
        // Leader gone, no member left: rescan; finish if the rescan finds nothing.
        assert_eq!(kill_tick(false, false, false, false), tick(true, false, true));
        assert_eq!(kill_tick(false, false, false, true), tick(true, false, true));
        assert_eq!(kill_tick(false, false, true, false), tick(true, false, false), "a late member is waited for");
        assert_eq!(kill_tick(false, false, true, true), tick(true, true, false));

        use super::super::lifecycle::kill_needs_rescan;
        assert!(kill_needs_rescan(false, false));
        assert!(!kill_needs_rescan(true, false));
        assert!(!kill_needs_rescan(false, true));

        assert_eq!(sweep_reach(true), Reach::Tree);
        assert_eq!(sweep_reach(false), Reach::Session);
        assert!(sweep_kills_leader_group(End::Kill, false));
        assert!(sweep_kills_leader_group(End::Kill, true));
        assert!(sweep_kills_leader_group(End::HangUp, true));
        assert!(!sweep_kills_leader_group(End::HangUp, false), "a hang-up never kills a group whose leader left");
    }

    /// After its sweep an ending waits for what was killed to go, for a moment. A leader still there then
    /// has its terminal closed on it, and is given up on if that does not end it either.
    #[test]
    fn an_ending_waits_a_bounded_time_for_what_its_sweep_killed() {
        use super::super::lifecycle::{EndingStep, HANG_UP_SETTLE, KILL_SETTLE, step_after_sweep};
        let just_under = |bound: Duration| bound - Duration::from_nanos(1);

        for since in [Duration::ZERO, just_under(KILL_SETTLE)] {
            assert_eq!(step_after_sweep(true, false, since, None), EndingStep::Wait);
            assert_eq!(step_after_sweep(false, true, since, None), EndingStep::Wait);
            assert_eq!(step_after_sweep(false, false, since, None), EndingStep::Reap, "nothing is left");
        }
        assert_eq!(step_after_sweep(false, true, KILL_SETTLE, None), EndingStep::Reap, "what is left is listed");
        assert_eq!(step_after_sweep(true, false, KILL_SETTLE, None), EndingStep::CloseTerminal);
        assert_eq!(step_after_sweep(true, true, KILL_SETTLE, None), EndingStep::CloseTerminal);
        let closed = |ago| step_after_sweep(true, true, KILL_SETTLE, Some(ago));
        assert_eq!(closed(Duration::ZERO), EndingStep::Wait);
        assert_eq!(closed(just_under(HANG_UP_SETTLE)), EndingStep::Wait);
        assert_eq!(closed(HANG_UP_SETTLE), EndingStep::Abandon);
        assert_eq!(step_after_sweep(false, false, KILL_SETTLE, Some(HANG_UP_SETTLE)), EndingStep::Reap);
        // A hang-up that got that far and became a kill starts over.
        assert_eq!(step_after_sweep(true, false, Duration::ZERO, Some(HANG_UP_SETTLE)), EndingStep::Wait);
    }

    /// Audit M1: joining a shard thread is bounded; a thread still running at the deadline is left.
    #[cfg(unix)]
    #[test]
    fn audit_m1_shard_join_is_bounded() {
        let (mut handle, _mailbox) = ShardHandle::dummy_for_test();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let exited = Arc::clone(&handle.exited);
        handle.thread = Some(std::thread::spawn(move || {
            let _exited = protocol::ExitedOnDrop(exited);
            let _ = release_rx.recv();
        }));
        let started = Instant::now();
        assert!(!handle.join_until(Instant::now() + Duration::from_millis(100)), "a stuck shard is not waited for");
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(handle.thread.is_none());
        drop(release_tx);

        let (mut handle, _mailbox) = ShardHandle::dummy_for_test();
        let exited = Arc::clone(&handle.exited);
        handle.thread = Some(std::thread::spawn(move || {
            let _exited = protocol::ExitedOnDrop(exited);
        }));
        assert!(handle.join_until(Instant::now() + Duration::from_secs(5)), "an exiting shard is joined");
    }

    /// Builds a valid RFC 1950/1951 dynamic-Huffman zlib stream of `uncompressed_len` zero bytes
    /// (~1,032x compression: 2 bits per 258 zero bytes, so 2.5 MiB fits in ~3.4 KiB base64).
    fn zlib_zeros(uncompressed_len: usize) -> Vec<u8> {
        fn put_bits(out: &mut Vec<u8>, acc: &mut u32, nbits: &mut u32, val: u32, count: u32) {
            *acc |= val << *nbits;
            *nbits += count;
            while *nbits >= 8 {
                out.push((*acc & 0xff) as u8);
                *acc >>= 8;
                *nbits -= 8;
            }
        }
        let mut out = vec![0x78u8, 0x01];
        let (mut acc, mut nbits) = (0u32, 0u32);
        put_bits(&mut out, &mut acc, &mut nbits, 1, 1); // BFINAL = 1
        put_bits(&mut out, &mut acc, &mut nbits, 2, 2); // BTYPE = 10 (dynamic Huffman)
        put_bits(&mut out, &mut acc, &mut nbits, 29, 5); // HLIT = 286 - 257
        put_bits(&mut out, &mut acc, &mut nbits, 0, 5); // HDIST = 1 - 1
        put_bits(&mut out, &mut acc, &mut nbits, 14, 4); // HCLEN = 18 - 4
        // Code-length alphabet order: 16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1.
        // Assign length 2 to symbols {0, 1, 2, 18} -> canonical reversed codes: 0->00, 1->10, 2->01, 18->11.
        for idx in 0..18usize {
            let clen = if matches!(idx, 2 | 3 | 15 | 17) { 2 } else { 0 };
            put_bits(&mut out, &mut acc, &mut nbits, clen, 3);
        }
        put_bits(&mut out, &mut acc, &mut nbits, 0b01, 2); // lit 0 -> len 2
        put_bits(&mut out, &mut acc, &mut nbits, 0b11, 2); // sym 18: 138 zeros
        put_bits(&mut out, &mut acc, &mut nbits, 138 - 11, 7);
        put_bits(&mut out, &mut acc, &mut nbits, 0b11, 2); // sym 18: 117 zeros (1..=255)
        put_bits(&mut out, &mut acc, &mut nbits, 117 - 11, 7);
        put_bits(&mut out, &mut acc, &mut nbits, 0b01, 2); // lit 256 (EOB) -> len 2
        put_bits(&mut out, &mut acc, &mut nbits, 0b11, 2); // sym 18: 28 zeros (257..=284)
        put_bits(&mut out, &mut acc, &mut nbits, 28 - 11, 7);
        put_bits(&mut out, &mut acc, &mut nbits, 0b10, 2); // lit 285 (len=258) -> len 1
        put_bits(&mut out, &mut acc, &mut nbits, 0b10, 2); // dist 0 (dist=1) -> len 1
        if uncompressed_len > 0 {
            put_bits(&mut out, &mut acc, &mut nbits, 0b01, 2); // literal 0 (code 10 reversed)
            let mut rem = uncompressed_len - 1;
            while rem >= 258 {
                put_bits(&mut out, &mut acc, &mut nbits, 0, 2); // len 258 (0) + dist 1 (0)
                rem -= 258;
            }
            while rem > 0 {
                put_bits(&mut out, &mut acc, &mut nbits, 0b01, 2); // literal 0
                rem -= 1;
            }
        }
        put_bits(&mut out, &mut acc, &mut nbits, 0b11, 2); // EOB 256 (code 11)
        if nbits > 0 {
            out.push((acc & 0xff) as u8);
        }
        let s1: u32 = 1;
        let s2: u32 = (1u64 + uncompressed_len as u64).rem_euclid(65521) as u32;
        let adler = (s2 << 16) | s1;
        out.extend_from_slice(&adler.to_be_bytes());
        out
    }

    /// A valid Kitty `o=z` zlib-compressed inline upload (`1024x2048` RGBA = 8 MiB uncompressed,
    /// ~10.8 KiB base64) whose zlib inflate on the closing ST slice costs `> VT_SLICE_TARGET`
    /// (500 µs) without relying on DECCOLM (which is stripped at the engine layer, Audit-8 M2).
    fn costly_vt_unit() -> Vec<u8> {
        let compressed = zlib_zeros(1024 * 2048 * 4);
        let b64 = encoded(&compressed);
        let mut out = b"\x1b_Ga=t,f=32,o=z,s=1024,v=2048,i=1,q=2;".to_vec();
        out.extend_from_slice(&b64);
        out.extend_from_slice(b"\x1b\\");
        out
    }

    fn costly_vt_storm(units: usize) -> Vec<u8> {
        let unit = costly_vt_unit();
        let mut out = Vec::with_capacity(unit.len() * units);
        for _ in 0..units {
            out.extend_from_slice(&unit);
        }
        out
    }

    /// What a `DECCOLM` sequence looks like (kept for slice escape-cap accounting tests).
    const DECCOLM_UNIT: &[u8] = b"\x1b[?40h\x1b[?3h\x1b[?3l";

    /// A session whose scrollback holds `lines` numbered lines, fed outside any turn's budget.
    fn insert_filled_session(runner: &mut ShardRunner, sid: SessionId, image_files: bool, lines: usize) {
        insert_session_with_scrollback(runner, sid, image_files, lines);
        let fill: Vec<u8> = (0..lines).flat_map(|i| format!("{i}\r\n").into_bytes()).collect();
        let sess = runner.sessions.get_mut(&sid).unwrap();
        let mut evs = Vec::new();
        sess.machine.vt_mut().feed(&fill, &mut evs);
    }

    fn cursor_text(runner: &ShardRunner, sid: SessionId) -> String {
        let vt = runner.sessions[&sid].machine.vt();
        let meta = vt.meta();
        let span = CellSpan {
            start: CellPos { line: meta.first_active_line, col: 0 },
            end: CellPos { line: meta.first_active_line + u64::from(meta.size.rows.get()) - 1, col: 79 },
        };
        vt.text_of(span, 1 << 16)
    }

    /// Audit B3: slices shrink to fit the target at the rate a costly slice showed, grow back
    /// doubling while cheap, and the budget pauses a session once per turn it is spent.
    #[test]
    fn audit_b3_vt_budget_sizes_slices_and_counts_paused_turns() {
        let target = VT_SLICE_TARGET;
        // A slice at exactly the target, or between half and the target, keeps its size, however
        // few bytes it took.
        assert_eq!(next_slice(1024, 1024, target), 1024);
        assert_eq!(next_slice(4096, 100, target), 4096);
        assert_eq!(next_slice(1024, 1024, target / 2), 1024);
        // Over the target: the bytes that fit the target at this slice's rate.
        assert_eq!(next_slice(4096, 4096, target * 4), 1024);
        assert_eq!(next_slice(4096, 100, target * 10), 10);
        assert_eq!(next_slice(4096, 1, target * 1000), 1, "a slice never shrinks below one byte");
        assert_eq!(next_slice(16, 4096, target * 2), 16, "shrinking never grows a slice");
        // Under half the target: doubles, up to the largest slice.
        assert_eq!(next_slice(1, 1, target / 4), 2);
        assert_eq!(next_slice(VT_SLICE_MAX_BYTES, 1, Duration::ZERO), VT_SLICE_MAX_BYTES);
        assert_eq!(next_slice(VT_SLICE_MAX_BYTES / 2 + 1, 1, Duration::ZERO), VT_SLICE_MAX_BYTES);

        let mut b = VtBudget::default();
        assert_eq!(b.slice(), VT_SLICE_MAX_BYTES);
        b.enter(1);
        assert_eq!(b.allowance(1), VT_SLICE_MAX_BYTES);
        b.charge_slice(4096, target * 4);
        assert_eq!((b.slices(), b.slice(), b.paused_turns()), (1, 1024, 0));
        assert!(!b.exhausted(1));
        // Spending the rest of the budget pauses the session for the turn, counted once.
        b.charge(VT_TURN_BUDGET);
        assert!(b.exhausted(1));
        assert_eq!((b.allowance(1), b.paused_turns()), (0, 1));
        b.charge(VT_TURN_BUDGET);
        assert_eq!(b.paused_turns(), 1, "a turn is counted paused once");
        assert!(!b.exhausted(2), "another turn has its own budget");
        // Entering the same turn again keeps what was spent in it.
        b.enter(1);
        assert!(b.exhausted(1));
        b.enter(2);
        assert_eq!((b.slices(), b.allowance(2)), (0, 1024));
        b.charge(VT_TURN_BUDGET - Duration::from_nanos(1));
        assert!(!b.exhausted(2));
        b.charge(Duration::from_nanos(1));
        assert!(b.exhausted(2));
        assert_eq!(b.paused_turns(), 2);
        // Spending exactly the budget pauses the turn; charging past it does not count it again.
        b.enter(3);
        b.charge(VT_TURN_BUDGET);
        assert_eq!(b.paused_turns(), 3);
        b.charge(Duration::from_nanos(1));
        assert_eq!(b.paused_turns(), 3, "a turn is counted paused once");
    }

    /// Audit B3: output that costs the VT engine more than a turn's budget pauses that session for
    /// the rest of the turn, keeping what it has not fed in order for the next turn, and is fed in
    /// full over later turns: the same terminal as feeding it at once.
    #[test]
    fn audit_b3_a_session_over_its_vt_budget_pauses_until_the_next_turn() {
        let (mut runner, _rx) = make_test_runner();
        let hostile = SessionId::new(1).unwrap();
        let reference = SessionId::new(2).unwrap();
        insert_filled_session(&mut runner, hostile, false, 10_000);
        insert_filled_session(&mut runner, reference, false, 10_000);

        // Each upload ends with an expensive inflate, followed by cheap slices of the next
        // upload. The slice size can grow back before the first turn ends.
        let mut storm = costly_vt_storm(32);
        storm.extend_from_slice(b"STORM_DONE");

        runner.turn = 1;
        runner.ingest_pty_bytes(hostile, &storm);
        let sess = &runner.sessions[&hostile];
        assert!(sess.vt_budget.exhausted(1), "the storm must spend the turn's budget");
        assert_eq!(sess.vt_budget.paused_turns(), 1);
        assert!(!sess.vt_backlog.is_empty(), "what the budget left unfed waits for the next turn");
        assert!(sess.vt_backlog.len() < storm.len(), "the turn fed part of the storm");
        assert!(!sess.may_read_pty(1), "its PTY is not read again this turn");
        let mut saw_shrink = sess.vt_budget.slice() < VT_SLICE_MAX_BYTES;

        // Output arriving while a backlog waits goes behind it.
        runner.ingest_pty_bytes(hostile, b"\r\nAFTER_STORM");
        assert!(runner.sessions[&hostile].vt_backlog.ends_with(b"AFTER_STORM"));

        let mut turns = 1u64;
        while !runner.sessions[&hostile].vt_backlog.is_empty() {
            turns += 1;
            assert!(turns < 1_000_000, "the backlog must drain");
            runner.turn = turns;
            let before = runner.sessions[&hostile].vt_backlog.len();
            runner.feed_vt_backlogs();
            let sess = &runner.sessions[&hostile];
            assert!(sess.vt_backlog.len() < before, "every turn feeds some of the backlog");
            assert!(sess.vt_budget.slices() >= 1);
            saw_shrink |= sess.vt_budget.slice() < VT_SLICE_MAX_BYTES;
        }
        assert!(saw_shrink, "costly slices shrink the next ones");
        assert!(runner.sessions[&hostile].vt_budget.paused_turns() >= 2, "later turns paused too");
        assert!(runner.sessions[&hostile].may_read_pty(turns + 1));

        let mut evs = Vec::new();
        let r = runner.sessions.get_mut(&reference).unwrap();
        r.machine.vt_mut().feed(&storm, &mut evs);
        r.machine.vt_mut().feed(b"\r\nAFTER_STORM", &mut evs);
        let paced = cursor_text(&runner, hostile);
        assert!(paced.contains("STORM_DONE") && paced.contains("AFTER_STORM"), "{paced:?}");
        assert_eq!(paced, cursor_text(&runner, reference), "paced feeding must leave the same screen");
    }

    /// Audit B3: cheap output that grows a session's slices back to their largest buys no costly
    /// slice. The `DECCOLM` storm after it is fed at most four sequences a slice, and a turn feeds
    /// only what its slices hold, round after round.
    #[test]
    fn audit_b3_cheap_output_buys_no_costly_slice() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_filled_session(&mut runner, sid, false, 10_000);
        // 1 KiB: one slice of it whole would be about 180 sequences, against the 4 a slice may hold.
        let storm: Vec<u8> = DECCOLM_UNIT.iter().copied().cycle().take(1024).collect();
        let mut turn = 0u64;
        for round in 0..3 {
            // Cheap output (and what is left of the last storm) until the slice is at its largest.
            loop {
                turn += 1;
                assert!(turn < 100_000, "round {round}: the slice must grow back");
                runner.turn = turn;
                runner.feed_vt_backlogs();
                let sess = &runner.sessions[&sid];
                if sess.vt_backlog.is_empty() && sess.vt_budget.slice() == VT_SLICE_MAX_BYTES {
                    break;
                }
                if sess.vt_backlog.is_empty() {
                    runner.ingest_pty_bytes(sid, &[b'a'; 64]);
                }
            }
            turn += 1;
            runner.turn = turn;
            runner.ingest_pty_bytes(sid, &storm);
            let sess = &runner.sessions[&sid];
            let fed = storm.len() - sess.vt_backlog.len();
            let escapes = storm[..fed].iter().filter(|&&b| b == 0x1b).count();
            let slices = sess.vt_budget.slices() as usize;
            assert!(slices >= 1, "round {round}");
            assert!(
                escapes <= slices * apack_vt_ghostty::MAX_FEED_SLICE_ESCAPES,
                "round {round}: {escapes} sequences fed in {slices} slices"
            );
        }
    }

    /// Audit B3: with `image_files`, the APC scanner path keeps to the same budget.
    #[test]
    fn audit_b3_the_image_scanner_path_keeps_to_the_vt_budget() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(3).unwrap();
        insert_filled_session(&mut runner, sid, true, 10_000);
        let unit = costly_vt_unit();
        let mut storm: Vec<u8> = Vec::new();
        for _ in 0..32 {
            storm.extend_from_slice(&unit);
            storm.extend_from_slice(b"\x1b_Gi=1,a=q,s=1,v=1,f=24,t=d;AAAA\x1b\\");
        }
        storm.extend_from_slice(b"SCANNED_DONE");
        runner.turn = 1;
        runner.ingest_pty_bytes(sid, &storm);
        assert!(runner.sessions[&sid].vt_budget.exhausted(1));
        assert!(!runner.sessions[&sid].vt_backlog.is_empty());
        let mut turn = 1;
        while !runner.sessions[&sid].vt_backlog.is_empty() {
            turn += 1;
            assert!(turn < 1_000_000);
            runner.turn = turn;
            runner.feed_vt_backlogs();
        }
        assert!(cursor_text(&runner, sid).contains("SCANNED_DONE"));
    }

    /// Audit B3: a session that exits while output it read still waits for VT budget ends only once
    /// that output is fed, so its last frame and its `Wait`s see everything it wrote.
    #[test]
    fn audit_b3_a_session_ends_only_once_its_vt_backlog_is_fed() {
        let (mut runner, rx) = make_test_runner();
        let sid = SessionId::new(4).unwrap();
        insert_filled_session(&mut runner, sid, false, 10_000);
        let mut storm = costly_vt_storm(32);
        storm.extend_from_slice(b"LAST_WORDS");
        runner.turn = 1;
        runner.ingest_pty_bytes(sid, &storm);
        assert!(!runner.sessions[&sid].vt_backlog.is_empty());

        // The child has been reaped; the session must not end while its backlog waits.
        runner.sessions.get_mut(&sid).unwrap().reaped_exit = Some((Some(0), None));
        runner.try_reap_session(sid);
        assert!(runner.sessions.contains_key(&sid), "the session ended with output still unfed");
        assert!(runner.sessions[&sid].reaped_exit.is_some(), "the exit is kept for when the backlog is fed");

        let mut turn = 1;
        loop {
            turn += 1;
            assert!(turn < 1_000_000);
            runner.turn = turn;
            runner.feed_vt_backlogs();
            if runner.sessions[&sid].vt_backlog.is_empty() {
                break;
            }
            runner.try_reap_session(sid);
            assert!(runner.sessions.contains_key(&sid), "the session ended with output still unfed");
        }
        assert!(cursor_text(&runner, sid).contains("LAST_WORDS"));
        runner.try_reap_session(sid);
        assert!(!runner.sessions.contains_key(&sid), "a session whose backlog is fed ends");
        assert!(
            std::iter::from_fn(|| rx.try_recv().ok()).any(|e| matches!(e, ReactorEvent::SessionEnded { .. })),
            "its end is reported"
        );
    }

    /// The shell's exit itself wakes the shard. Its PTY is taken out of the poller here, as if a job it
    /// left running held the terminal open, so nothing else can.
    #[cfg(unix)]
    #[test]
    fn a_shells_exit_wakes_its_shard_without_an_eof() {
        let (mut runner, rx) = make_test_runner();
        let sid = SessionId::new(8).unwrap();
        let spec = apack_proto::messages::SpawnSpec {
            argv: ["/bin/sh", "-c", "sleep 0.3; exit 7"].map(String::from).to_vec(),
            cwd: None,
            env: Vec::new(),
            size: GridSize::new(80, 24).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            scrollback_limit: 100,
            marks_key: None,
            resize_policy: ResizePolicy::LatestActive,
            record_dir: None,
            restore_from: None,
            image_files: false,
            kept: false,
        };
        runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
        finish_openings(&mut runner);
        let Some(LivePty::Unix { token, .. }) = runner.sessions[&sid].pty else {
            panic!("the shell did not start");
        };
        runner.poller.deregister(token).unwrap();
        // Takes the wake that handed the shell over.
        runner.poller.poll(&mut Vec::new(), Some(Duration::ZERO)).unwrap();
        runner.run_tier2(now_monotonic_ms());
        assert!(runner.sessions.contains_key(&sid), "it has not exited yet");

        let began = Instant::now();
        runner.poller.poll(&mut Vec::new(), Some(Duration::from_secs(15))).unwrap();
        assert!(began.elapsed() < Duration::from_secs(10), "nothing woke the shard");
        runner.run_tier2(now_monotonic_ms());
        assert!(!runner.sessions.contains_key(&sid), "the woken shard ends the session");
        assert!(rx.try_iter().any(|event| matches!(event, ReactorEvent::SessionEnded { session } if session == sid)));
    }

    /// A leader something else has reaped can never be waited for: its session ends, its status unknown,
    /// rather than being asked for on every turn from then on.
    #[test]
    fn a_shell_that_can_no_longer_be_waited_for_ends_its_session() {
        #[derive(Debug)]
        struct ReapedElsewhere;
        impl portable_pty::ChildKiller for ReapedElsewhere {
            fn kill(&mut self) -> std::io::Result<()> {
                panic!("its process ID may be another process's by now");
            }
            fn clone_killer(&self) -> Box<dyn portable_pty::ChildKiller + Send + Sync> {
                Box::new(Self)
            }
        }
        impl portable_pty::Child for ReapedElsewhere {
            fn try_wait(&mut self) -> std::io::Result<Option<portable_pty::ExitStatus>> {
                Err(std::io::Error::other("no child processes"))
            }
            fn wait(&mut self) -> std::io::Result<portable_pty::ExitStatus> {
                Err(std::io::Error::other("no child processes"))
            }
            fn process_id(&self) -> Option<u32> {
                None
            }
            #[cfg(windows)]
            fn as_raw_handle(&self) -> Option<std::os::windows::io::RawHandle> {
                None
            }
        }
        let (mut runner, rx) = make_test_runner();
        let (sid, conn) = (SessionId::new(9).unwrap(), ConnId::new(1).unwrap());
        insert_image_session(&mut runner, sid, false);
        attach_raw(&mut runner, sid, conn, StreamAttachmentId::new(1).unwrap(), apack_proto::types::SubFlags::EVENTS);
        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.child = Some(Box::new(ReapedElsewhere));
        sess.killer = Some(Box::new(ReapedElsewhere));
        runner.run_tier2(now_monotonic_ms());
        assert!(!runner.sessions.contains_key(&sid));
        let exits: Vec<_> = rx
            .try_iter()
            .filter_map(|event| match event {
                ReactorEvent::PushEvent { msg: BrokerMsg::Exited { exit_code, signal, .. }, .. } => {
                    Some((exit_code, signal))
                }
                _ => None,
            })
            .collect();
        assert_eq!(exits, [(None, None)]);
    }

    /// Audit B3: at exit, the PTY's tail is read only once the backlog is fed (so the backlog holds
    /// at most one tail), and a tail the turn has no budget for is fed before the session ends.
    #[cfg(unix)]
    #[test]
    fn audit_b3_the_exit_tail_waits_behind_the_vt_backlog_and_is_fed_before_the_end() {
        let (mut runner, _rx) = make_test_runner();
        // A child that has written its tail and waits (while this test runs) to be hung up.
        let attach_exited_tail = |runner: &mut ShardRunner, sid: SessionId| {
            let program = format!(
                r#"$| = 1; print "\e[?40h\e[?3h\e[?3l" x 32, "TAIL_WORDS"; for (1..60) {{ last unless kill 0, {}; sleep 1 }}"#,
                std::process::id()
            );
            let pty_cfg = PtySpawnConfig {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                shell: Some(String::from("/usr/bin/perl")),
                args: vec![String::from("-e"), program],
                env: Vec::new(),
                unset: Vec::new(),
                cwd: None,
            };
            let spawned = spawn_pty(&pty_cfg).expect("spawn pty");
            let mut poller = PtyPoller::new().unwrap();
            poller
                .register(
                    PollToken(1),
                    spawned.master.fd(),
                    apack_os::pty_poller::Interest { readable: true, writable: false },
                )
                .unwrap();
            let mut events = Vec::new();
            let _ = poller.poll(&mut events, Some(Duration::from_secs(10)));
            assert!(events.iter().any(|e| e.readable), "the child's tail must be waiting in the PTY");
            poller.deregister(PollToken(1)).unwrap();
            let sess = runner.sessions.get_mut(&sid).unwrap();
            sess.pty = Some(LivePty::Unix {
                master: spawned.master,
                token: PollToken(sid.get()),
                eof: false,
                write_broken: false,
            });
            sess.child = Some(spawned.child);
            sess.reaped_exit = Some((Some(0), None));
        };

        // A tail read when the turn's budget is spent waits in the backlog, and the session waits for it.
        let b = SessionId::new(5).unwrap();
        insert_filled_session(&mut runner, b, false, 10_000);
        attach_exited_tail(&mut runner, b);
        runner.turn = 1;
        runner.sessions.get_mut(&b).unwrap().vt_budget.enter(1);
        runner.sessions.get_mut(&b).unwrap().vt_budget.charge(VT_TURN_BUDGET);
        runner.try_reap_session(b);
        assert!(runner.sessions.contains_key(&b), "the session ended before its tail was fed");
        assert!(runner.sessions[&b].vt_backlog.ends_with(b"TAIL_WORDS"), "the tail waits in the backlog");

        // With a backlog waiting, the tail is not read at all yet.
        let a = SessionId::new(6).unwrap();
        insert_filled_session(&mut runner, a, false, 10_000);
        runner.turn = 2;
        let storm = costly_vt_storm(32);
        runner.ingest_pty_bytes(a, &storm);
        let waiting = runner.sessions[&a].vt_backlog.len();
        assert!(waiting != 0);
        attach_exited_tail(&mut runner, a);
        runner.try_reap_session(a);
        assert!(runner.sessions.contains_key(&a));
        assert_eq!(runner.sessions[&a].vt_backlog.len(), waiting, "the tail was read behind a waiting backlog");
        for sid in [a, b] {
            runner.sessions.get_mut(&sid).unwrap().pty = None;
        }
    }

    /// Audit B3: while any session has output waiting for VT budget, the next turn comes at once.
    #[test]
    fn audit_b3_a_waiting_vt_backlog_makes_the_next_turn_come_at_once() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(7).unwrap();
        insert_image_session(&mut runner, sid, false);
        let now = crate::now_monotonic_ms();
        assert!(runner.compute_wait_timeout(now) > Duration::ZERO);
        runner.sessions.get_mut(&sid).unwrap().vt_backlog = b"x".to_vec();
        assert_eq!(runner.compute_wait_timeout(now), Duration::ZERO);
        assert!(!runner.sessions[&sid].may_read_pty(runner.turn), "nothing is read behind a waiting backlog");

        // A session whose reads are paused does not have its backlog fed either, nor make the shard spin.
        runner.sessions.get_mut(&sid).unwrap().paused_by_stream = true;
        assert!(runner.compute_wait_timeout(now) > Duration::ZERO);
        runner.turn += 1;
        runner.feed_vt_backlogs();
        assert_eq!(runner.sessions[&sid].vt_backlog, b"x");
        runner.sessions.get_mut(&sid).unwrap().paused_by_stream = false;
        runner.feed_vt_backlogs();
        assert!(runner.sessions[&sid].vt_backlog.is_empty());
    }

    /// The keyframe a fresh 20x4 session captures, for recordings written by hand.
    fn blank_keyframe() -> apack_wal::Keyframe {
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.image_store = Some(Arc::new(Mutex::new(ImageStore::default())));
        let machine = SessionMachine::new(
            SessionId::new(99).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::ExplicitOverride,
            MarksMode::Claimed,
            CellPx::default(),
        );
        super::super::replay::capture_keyframe(&machine, &[0u8; 32])
    }

    /// The `at_ms` of every `Sought` (or `Rewound`) answer sent so far, in order.
    fn sent_offsets(rx: &mpsc::Receiver<ReactorEvent>) -> Vec<u64> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|ev| match ev {
                ReactorEvent::SendMsg { msg: BrokerMsg::Sought { at_ms }, .. }
                | ReactorEvent::SendMsg { msg: BrokerMsg::Rewound { at_ms, .. }, .. } => Some(at_ms),
                _ => None,
            })
            .collect()
    }

    /// Audit finding 16: a rewound session keeps its reader for its life but pins no segment of a
    /// recording still being written, so its budget eviction goes on; a seek to a moment evicted
    /// since lands on the oldest keyframe left, and says so.
    #[test]
    fn audit_t2_a_rewound_session_pins_nothing_and_a_seek_into_evicted_history_lands_on_what_is_left() {
        use apack_wal::WalWriter;
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        let reg = runner.shared.wal_registry.clone();
        let cfg = WalConfig {
            segment_target_bytes: 4096,
            budget_bytes: 64 * 1024,
            max_backlog_bytes: 1 << 20,
            max_non_ground_bytes: 1 << 20,
        };
        let kf = blank_keyframe();
        let mut w = WalWriter::open_or_create(&dir, [1; 16], 1_000, cfg, reg.clone()).unwrap();
        let mut at = 1_000u64;
        let segment = |w: &mut WalWriter, at: &mut u64| {
            w.start_segment_with_keyframe(*at, &kf).unwrap();
            let mut out = format!("AT{at}\r\n").into_bytes();
            out.resize(8 * 1024, b'.');
            w.record_output(*at + 1, &out, true).unwrap();
            *at += 100;
        };
        for _ in 0..3 {
            segment(&mut w, &mut at);
        }

        let (sid, conn) = (SessionId::new(50).unwrap(), ConnId::new(1).unwrap());
        rewind(&mut runner, sid, conn, RequestId::from_raw(1), dir.to_str().unwrap(), Some(0), None);
        assert_eq!(sent_offsets(&rx), vec![0]);
        assert!(runner.sessions[&sid].rewind_reader.is_some());
        let canonical = std::fs::canonicalize(&dir).unwrap();
        for id in 1..=3 {
            assert!(!reg.is_pinned(&canonical, id), "segment {id} pinned by a rewound session");
        }
        seek(&mut runner, sid, conn, RequestId::from_raw(2), 100, None);
        assert_eq!(sent_offsets(&rx), vec![100]);
        assert!(!reg.is_pinned(&canonical, 2), "a seek pins nothing once it is done");

        // The recording goes on, and its oldest segments are evicted while the session is open.
        for _ in 0..6 {
            segment(&mut w, &mut at);
        }
        let oldest_left = (1..=3u64).find(|id| dir.join(format!("seg-{id:06}.apks")).exists());
        assert!(!dir.join("seg-000001.apks").exists(), "the session's reader stopped eviction");
        let oldest_left = oldest_left.expect("an indexed segment is left");
        seek(&mut runner, sid, conn, RequestId::from_raw(3), 0, None);
        assert_eq!(
            sent_offsets(&rx),
            vec![(oldest_left - 1) * 100],
            "a seek into evicted history lands on the oldest keyframe left"
        );
    }

    /// Runs what the recordings being opened hand back, until every request for one is answered.
    fn finish_openings(runner: &mut ShardRunner) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while runner.openings.waiting() != 0 {
            assert!(Instant::now() < deadline, "an opened recording must be handed back");
            let next = runner.mailbox.lock().unwrap().pop_priority();
            match next {
                Some((cmd, permit)) => {
                    if let ShardCmd::RecordingOpened { opened: Ok(opened), .. } = &cmd {
                        assert!(format!("{opened:?}").starts_with("OpenedRecording::For"));
                    }
                    runner.handle_cmd(cmd, permit);
                }
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    }

    /// Rewinds the recording in `dir`, waiting for it to be opened.
    fn rewind(
        runner: &mut ShardRunner,
        sid: SessionId,
        conn: ConnId,
        req_id: RequestId,
        dir: &str,
        at_ms: Option<u64>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        runner.handle_rewind(sid, conn, req_id, dir.to_owned(), at_ms, permit);
        finish_openings(runner);
    }

    /// Seeks, and shows the moment read for it.
    fn seek(
        runner: &mut ShardRunner,
        sid: SessionId,
        conn: ConnId,
        req_id: RequestId,
        at_ms: u64,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        runner.handle_seek(sid, conn, req_id, at_ms, permit);
        finish_openings(runner);
    }

    /// Starts restoring `machine` from the end of the recording in `dir`, as `Spawn { restore_from }` does.
    #[allow(clippy::too_many_arguments)]
    fn restore_machine_from_dir(
        machine: &mut SessionMachine<GhosttyEngine>,
        dir: &std::path::Path,
        registry: &RecordingRegistry,
        abi_hash: &[u8; 32],
        image_store: &Arc<Mutex<ImageStore>>,
        scrollback_lines: usize,
        live_marks_key: Option<apack_proto::types::MarksKey>,
        target_size: GridSize,
        target_cell_px: CellPx,
    ) -> Result<Option<super::super::replay::PendingReplay>, String> {
        use super::super::replay::{read_latest, restore_machine};
        let Some(slice) = read_latest(dir, registry, image_store).map_err(|err| err.to_string())? else {
            return Ok(None);
        };
        restore_machine(
            machine,
            slice,
            abi_hash,
            image_store,
            scrollback_lines,
            live_marks_key,
            target_size,
            target_cell_px,
        )
        .map(Some)
        .map_err(|err| err.to_string())
    }

    fn recorded_spec(
        dir: Option<&std::path::Path>,
        restore: Option<&std::path::Path>,
    ) -> apack_proto::messages::SpawnSpec {
        let argv =
            if cfg!(windows) { ["cmd.exe", "/C", "ping -n 10 127.0.0.1 >nul"] } else { ["/bin/sh", "-c", "sleep 10"] };
        let named = |dir: &std::path::Path| dir.to_string_lossy().into_owned();
        apack_proto::messages::SpawnSpec {
            argv: argv.map(String::from).to_vec(),
            cwd: None,
            env: Vec::new(),
            size: GridSize::new(80, 24).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            scrollback_limit: 100,
            marks_key: None,
            resize_policy: ResizePolicy::LatestActive,
            record_dir: dir.map(named),
            restore_from: restore.map(named),
            image_files: false,
            kept: false,
        }
    }

    type Answers = Vec<(RequestId, Result<(), ErrorCode>)>;

    /// The errors and starts answered so far for `Spawn`s and `Rewind`s, by request, and how many of
    /// them the reactor was told have failed.
    fn answered(rx: &mpsc::Receiver<ReactorEvent>) -> (Answers, usize) {
        let (mut answers, mut failed) = (Vec::new(), 0);
        for event in rx.try_iter() {
            match event {
                ReactorEvent::SpawnOrRewindFailed { .. } => failed += 1,
                ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { code, .. }, .. } => {
                    answers.push((req_id, Err(code)));
                }
                ReactorEvent::SendMsg {
                    req_id, msg: BrokerMsg::Spawned { .. } | BrokerMsg::Rewound { .. }, ..
                } => {
                    answers.push((req_id, Ok(())));
                }
                _ => {}
            }
        }
        (answers, failed)
    }

    /// A recording of one segment in `dir` whose writer has finished with it but not yet let go of it,
    /// as on a slow disk. Dropping what is returned lets go.
    fn closing_recording(runner: &ShardRunner, dir: &std::path::Path) -> apack_wal::WriterClaim {
        let registry = &runner.shared.wal_registry;
        let mut writer =
            apack_wal::WalWriter::open_or_create(dir, [3; 16], 1_000, WalConfig::default(), registry.clone()).unwrap();
        writer.start_segment_with_keyframe(1_000, &blank_keyframe()).unwrap();
        writer.record_output(1_001, b"KEPT", true).unwrap();
        writer.seal_active().unwrap();
        drop(writer);
        let claim = registry.claim_writer(dir).unwrap();
        claim.mark_finishing();
        claim
    }

    /// A recording still being closed is waited for, but only by the requests that name it: the shard
    /// goes on running its other sessions meanwhile.
    #[test]
    fn a_recording_still_being_closed_holds_up_only_the_requests_that_name_it() {
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        let closing = closing_recording(&runner, &dir);
        let conn = ConnId::new(1).unwrap();
        let (rewound, restored, bystander) =
            (SessionId::new(31).unwrap(), SessionId::new(32).unwrap(), SessionId::new(33).unwrap());
        insert_image_session(&mut runner, bystander, false);

        let began = Instant::now();
        runner.handle_cmd(
            ShardCmd::Rewind {
                session_id: rewound,
                conn,
                req_id: RequestId::from_raw(1),
                record_dir: dir.to_string_lossy().into_owned(),
                at_ms: None,
            },
            None,
        );
        runner.handle_cmd(
            ShardCmd::Spawn {
                session_id: restored,
                conn,
                req_id: RequestId::from_raw(2),
                spec: Box::new(recorded_spec(Some(&dir), Some(&dir))),
            },
            None,
        );
        runner.ingest_pty_bytes(bystander, b"STILL_DRAWN");
        runner.drain_mailbox();
        assert!(cursor_text(&runner, bystander).contains("STILL_DRAWN"));
        assert!(began.elapsed() < Duration::from_secs(4), "the shard waited for the recording");
        assert_eq!(answered(&rx), (Vec::new(), 0), "neither can be answered yet");
        assert_eq!(runner.openings.waiting(), 2);

        drop(closing);
        finish_openings(&mut runner);
        let (mut answers, failed) = answered(&rx);
        answers.sort_by_key(|(req_id, _)| req_id.raw());
        assert_eq!(answers, [(RequestId::from_raw(1), Ok(())), (RequestId::from_raw(2), Ok(()))]);
        assert_eq!(failed, 0);
        finish_replays(&mut runner);
        for sid in [rewound, restored] {
            assert!(cursor_text(&runner, sid).contains("KEPT"), "{sid:?}");
        }
        assert!(runner.shared.wal_registry.is_claimed(&dir), "the new shell is recorded");
        runner.force_drop_session(restored);
    }

    /// Requests waiting for a recording when the broker shuts down, or the shard fails, are answered
    /// then, once each, and what is opened for them afterwards is let go of.
    #[test]
    fn requests_waiting_for_a_recording_are_refused_when_the_shard_ends() {
        for shutting_down in [true, false] {
            let (mut runner, rx) = make_test_runner();
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("rec");
            let closing = closing_recording(&runner, &dir);
            let registry = runner.shared.wal_registry.clone();
            runner.handle_cmd(
                ShardCmd::Spawn {
                    session_id: SessionId::new(41).unwrap(),
                    conn: ConnId::new(1).unwrap(),
                    req_id: RequestId::from_raw(1),
                    spec: Box::new(recorded_spec(Some(&dir), None)),
                },
                None,
            );
            assert_eq!(answered(&rx), (Vec::new(), 0));
            if shutting_down {
                runner.handle_cmd(ShardCmd::TeardownAll, None);
                assert_eq!(answered(&rx), (vec![(RequestId::from_raw(1), Err(ErrorCode::Busy))], 1));
            }
            drop(closing);
            let deadline = Instant::now() + Duration::from_secs(20);
            while runner.mailbox.lock().unwrap().is_empty() {
                assert!(Instant::now() < deadline, "what was opened is handed back all the same");
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(registry.is_claimed(&dir), "it was opened");
            if shutting_down {
                runner.drain_mailbox();
                assert_eq!(answered(&rx), (Vec::new(), 0), "answered only once");
            } else {
                runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
                runner.fail();
                assert_eq!(answered(&rx), (vec![(RequestId::from_raw(1), Err(ErrorCode::Busy))], 1));
            }
            assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(20)));
            assert!(!registry.is_claimed(&dir), "and let go of");
            assert!(runner.sessions.is_empty());
        }
    }

    /// However many recordings are asked for at once, a shard has a bounded number of threads opening
    /// them, and every request is answered. One given up while it waits takes no other's turn with it.
    #[test]
    fn recordings_past_the_most_opened_at_once_wait_their_turn() {
        use super::super::opening::MAX_OPENING;
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        let closing = closing_recording(&runner, &dir);
        let asked = MAX_OPENING as u32 + 3;
        for n in 1..=asked {
            let sid = SessionId::new(u64::from(n)).unwrap();
            let record_dir = dir.to_string_lossy().into_owned();
            runner.handle_rewind(sid, ConnId::new(1).unwrap(), RequestId::from_raw(n), record_dir, None, None);
        }
        assert_eq!(runner.openings.running(), MAX_OPENING);
        assert_eq!(runner.openings.waiting(), asked as usize);
        let given_up = SessionId::new(u64::from(asked - 1)).unwrap();
        runner.refuse_opening_of(given_up, (ErrorCode::NoSuchSession, String::from("no such session")));
        drop(closing);
        finish_openings(&mut runner);
        assert_eq!(runner.openings.running(), 0);
        let (mut answers, failed) = answered(&rx);
        answers.sort_by_key(|(req_id, _)| req_id.raw());
        let answer = |n| if n == asked - 1 { Err(ErrorCode::NoSuchSession) } else { Ok(()) };
        assert_eq!(answers, (1..=asked).map(|n| (RequestId::from_raw(n), answer(n))).collect::<Vec<_>>());
        assert_eq!(failed, 1);
    }

    /// Starts `argv`, and has it taken over as session `sid`.
    #[cfg(unix)]
    fn start_program(runner: &mut ShardRunner, sid: SessionId, argv: [&str; 3]) {
        let mut spec = recorded_spec(None, None);
        spec.argv = argv.map(String::from).to_vec();
        runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
        finish_openings(runner);
        assert!(runner.sessions.contains_key(&sid), "the program did not start");
    }

    /// Runs turns of the shard, as [`ShardRunner::run`] does, until `done` or the time is up; returns
    /// whether it was.
    #[cfg(unix)]
    fn run_until(runner: &mut ShardRunner, within: Duration, mut done: impl FnMut(&ShardRunner) -> bool) -> bool {
        let deadline = Instant::now() + within;
        let mut events = Vec::new();
        while !done(runner) {
            if Instant::now() >= deadline {
                return false;
            }
            runner.turn += 1;
            runner.drain_mailbox();
            runner.feed_vt_backlogs();
            let now = now_monotonic_ms();
            runner.run_tier2(now);
            events.clear();
            let timeout = runner.compute_wait_timeout(now).min(Duration::from_millis(100));
            runner.poller.poll(&mut events, Some(timeout)).unwrap();
            runner.handle_unix_poll_events(&events);
        }
        true
    }

    /// `true` while `pid` is a process that has not exited (a zombie has).
    #[cfg(unix)]
    fn process_runs(pid: u32) -> bool {
        let ps = std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap();
        let stat = String::from_utf8_lossy(&ps.stdout);
        !stat.trim().is_empty() && !stat.trim().starts_with('Z')
    }

    /// A program is started off the shard's thread. One that was started for a session refused meanwhile
    /// (the broker is shutting down) is ended: nobody could reach it.
    #[cfg(unix)]
    #[test]
    fn a_program_started_for_a_refused_session_is_ended() {
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("pid");
        let mut spec = recorded_spec(None, None);
        let script = format!("trap '' HUP; echo $$ > {}; sleep 60 & wait", pid_file.display());
        spec.argv = vec![String::from("/bin/sh"), String::from("-c"), script];
        let sid = SessionId::new(43).unwrap();
        runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
        assert!(runner.sessions.is_empty(), "the shard does not wait for it to start");
        assert_eq!(runner.openings.waiting(), 1);
        runner.handle_cmd(ShardCmd::TeardownAll, None);
        assert_eq!(answered(&rx), (vec![(RequestId::from_raw(1), Err(ErrorCode::Busy))], 1));

        let deadline = Instant::now() + Duration::from_secs(20);
        let pid = loop {
            assert!(Instant::now() < deadline, "the program was started all the same");
            if let Some(pid) = std::fs::read_to_string(&pid_file).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                break pid;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        while runner.mailbox.lock().unwrap().is_empty() {
            assert!(Instant::now() < deadline, "what was started is handed back");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(process_runs(pid));
        runner.drain_mailbox();
        assert!(runner.sessions.is_empty());
        while process_runs(pid) {
            assert!(Instant::now() < deadline, "the program outlived the session it was started for");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(answered(&rx), (Vec::new(), 0), "answered only once");
    }

    /// A shard that is stopping does not leave behind what its threads were still opening: the program one
    /// started is ended, and the recording directory it made is gone, before the shard's thread is.
    #[cfg(unix)]
    #[test]
    fn a_stopping_shard_ends_what_was_still_being_opened() {
        let (mut runner, _rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let pid_file = tmp.path().join("pid");
        let dir = tmp.path().join("rec");
        let mut spec = recorded_spec(Some(&dir), None);
        let script = format!("trap '' HUP; echo $$ > {}; sleep 60 & wait", pid_file.display());
        spec.argv = vec![String::from("/bin/sh"), String::from("-c"), script];
        let sid = SessionId::new(43).unwrap();
        runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
        runner.handle_cmd(ShardCmd::TeardownAll, None);
        assert_eq!(runner.openings.running(), 1);
        let deadline = Instant::now() + Duration::from_secs(20);
        let pid = loop {
            assert!(Instant::now() < deadline, "the program was started all the same");
            if let Some(pid) = std::fs::read_to_string(&pid_file).ok().and_then(|s| s.trim().parse::<u32>().ok()) {
                break pid;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        runner.end_openings();
        assert_eq!(runner.openings.running(), 0);
        assert!(runner.mailbox.lock().unwrap().is_empty());
        while process_runs(pid) {
            assert!(Instant::now() < deadline, "the program outlived the shard it was started by");
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(20)));
        assert!(!dir.exists(), "nothing was recorded in it");
    }

    /// A program that cannot be started is refused by name, and the reactor told which session it was.
    #[test]
    fn a_program_that_does_not_start_is_refused() {
        let (mut runner, rx) = make_test_runner();
        let mut spec = recorded_spec(None, None);
        spec.argv = vec![String::from("/nonexistent/apack-test-binary")];
        let sid = SessionId::new(44).unwrap();
        runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
        finish_openings(&mut runner);
        assert!(runner.sessions.is_empty());
        let events: Vec<ReactorEvent> = rx.try_iter().collect();
        assert!(
            matches!(
                &events[..],
                [
                    ReactorEvent::SpawnOrRewindFailed { session },
                    ReactorEvent::SendMsg { msg: BrokerMsg::Error { .. }, .. }
                ] if *session == sid
            ),
            "{events:?}"
        );
    }

    /// A recording of three segments, at 0, 100 and 200 ms, each saying so.
    fn recording_of_three(runner: &ShardRunner, dir: &std::path::Path) {
        let registry = runner.shared.wal_registry.clone();
        let mut writer =
            apack_wal::WalWriter::open_or_create(dir, [5; 16], 1_000, WalConfig::default(), registry).unwrap();
        for at in [0u64, 100, 200] {
            writer.start_segment_with_keyframe(1_000 + at, &blank_keyframe()).unwrap();
            writer.record_output(1_000 + at, format!("AT{at}").as_bytes(), true).unwrap();
        }
        writer.seal_active().unwrap();
    }

    /// A `Seek` is read for off the shard's thread. A later one of the same session replaces it, whether
    /// it is still being read for or not begun, and answers it at once; only the last is shown.
    #[test]
    fn a_later_seek_replaces_the_one_before_it() {
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        recording_of_three(&runner, &dir);
        let (sid, conn) = (SessionId::new(51).unwrap(), ConnId::new(1).unwrap());
        rewind(&mut runner, sid, conn, RequestId::from_raw(1), dir.to_str().unwrap(), Some(0), None);
        finish_replays(&mut runner);
        assert_eq!(sent_offsets(&rx), [0]);
        assert!(!runner.openings.seeking(sid));

        for (req, at_ms) in [(2, 0), (3, 200), (4, 100)] {
            runner.handle_cmd(ShardCmd::Seek { session_id: sid, conn, req_id: RequestId::from_raw(req), at_ms }, None);
            assert!(runner.openings.seeking(sid));
            assert_eq!((runner.openings.waiting(), runner.openings.running()), (1, 1));
        }
        let busy = Err(ErrorCode::Busy);
        assert_eq!(answered(&rx), (vec![(RequestId::from_raw(2), busy), (RequestId::from_raw(3), busy)], 0));
        finish_openings(&mut runner);
        finish_replays(&mut runner);
        assert_eq!(sent_offsets(&rx), [100], "only the last is answered with a moment");
        assert_eq!(runner.sessions[&sid].rewind_at_ms, 100);
        assert!(cursor_text(&runner, sid).contains("AT100"), "{:?}", cursor_text(&runner, sid));
        assert_eq!(runner.openings.running(), 0);
        assert!(!runner.openings.seeking(sid));
    }

    /// What reads a session waits for a seek asked for before it, as it does for the replay after it, and
    /// a session that ends meanwhile answers the seek.
    #[test]
    fn a_seek_holds_up_what_reads_its_session_and_is_answered_if_that_ends() {
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        recording_of_three(&runner, &dir);
        let (sid, conn) = (SessionId::new(52).unwrap(), ConnId::new(1).unwrap());
        rewind(&mut runner, sid, conn, RequestId::from_raw(1), dir.to_str().unwrap(), Some(0), None);
        finish_replays(&mut runner);
        let _ = rx.try_iter().count();

        runner.handle_seek(sid, conn, RequestId::from_raw(2), 100, None);
        runner.mailbox.lock().unwrap().push_back(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(3),
                stream_id: NonZeroStreamId::new(1).unwrap(),
                attachment_id: StreamAttachmentId::new(1).unwrap(),
                flags: apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
            },
            None,
        );
        assert!(
            runner.mailbox.lock().unwrap().pop_client_unblocked(|id| runner.openings.seeking(id)).is_none(),
            "the attach waits for the moment asked for before it"
        );
        runner
            .mailbox
            .lock()
            .unwrap()
            .push_back(ShardCmd::Kill { session_id: sid, conn, req_id: RequestId::from_raw(4) }, None);
        // Without what was read for the seek, which arrives in the priority lane.
        while let Some(next) = { runner.mailbox.lock().unwrap().pop_client_unblocked(|id| runner.openings.seeking(id)) }
        {
            match next {
                NextCmd::Run((cmd, permit)) => runner.handle_cmd(cmd, permit),
                NextCmd::Refuse((cmd, permit)) => runner.refuse(cmd, permit),
            }
        }
        assert!(!runner.sessions.contains_key(&sid));
        let gone = Err(ErrorCode::NoSuchSession);
        let (mut answers, _) = answered(&rx);
        answers.sort_by_key(|(req_id, _)| req_id.raw());
        assert_eq!(answers, [(RequestId::from_raw(2), gone), (RequestId::from_raw(3), gone)]);
        assert_eq!(runner.openings.waiting(), 0);

        // What was read for it is only closed again.
        let deadline = Instant::now() + Duration::from_secs(20);
        while runner.openings.running() != 0 {
            assert!(Instant::now() < deadline);
            runner.drain_mailbox();
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(answered(&rx), (Vec::new(), 0));
    }

    fn stream_msg(session: SessionId, conn: ConnId, attachment: u64, req: u32, msg: ClientMsg) -> ShardCmd {
        ShardCmd::StreamMsg {
            session_id: session,
            conn,
            stream_id: NonZeroStreamId::new(1).unwrap(),
            attachment_id: StreamAttachmentId::new(attachment).unwrap(),
            req_id: RequestId::from_raw(req),
            msg,
        }
    }

    fn detach_cmd(session: SessionId, conn: ConnId, attachment: u64) -> ShardCmd {
        ShardCmd::Detach {
            session_id: session,
            conn,
            stream_id: NonZeroStreamId::new(1).unwrap(),
            attachment_id: StreamAttachmentId::new(attachment).unwrap(),
        }
    }

    /// What a client typed before it let go of a stream reaches the program: the `Detach` waits behind that
    /// stream's input. It still overtakes everything else, and drops what the stream only asked to read.
    #[test]
    fn a_detach_waits_for_the_input_before_it_and_for_nothing_else() {
        let (session, other) = (SessionId::new(1).unwrap(), SessionId::new(2).unwrap());
        let (conn, neighbour) = (ConnId::new(1).unwrap(), ConnId::new(2).unwrap());
        let write = |attachment, text: &str| {
            stream_msg(session, conn, attachment, 0, ClientMsg::Write { data: text.as_bytes().to_vec() })
        };
        let query = |attachment, req| stream_msg(session, conn, attachment, req, ClientMsg::Commands);
        let drained = |mb: &mut ShardMailboxState| -> Vec<String> {
            std::iter::from_fn(|| mb.pop_front())
                .map(|(cmd, _)| match cmd {
                    ShardCmd::Detach { attachment_id, .. } => format!("detach {}", attachment_id.get()),
                    ShardCmd::StreamMsg { msg: ClientMsg::Write { data }, .. } => String::from_utf8(data).unwrap(),
                    ShardCmd::StreamMsg { attachment_id, req_id, .. } => {
                        format!("query {} {}", attachment_id.get(), req_id.raw())
                    }
                    ShardCmd::Owns { req_id, .. } => format!("owns {}", req_id.raw()),
                    cmd => panic!("{cmd:?}"),
                })
                .collect()
        };
        let owns = |req| ShardCmd::Owns {
            session_id: other,
            conn,
            req_id: RequestId::from_raw(req),
            pid: SignalTarget::new(1234).unwrap(),
        };

        // Behind its own last input, ahead of what follows that.
        let mut mb = ShardMailboxState::default();
        for cmd in [query(1, 1), write(1, "a"), query(1, 2), write(2, "x"), write(1, "b"), owns(3), query(2, 4)] {
            mb.push_back(cmd, None);
        }
        mb.push_back(detach_cmd(session, conn, 1), None);
        assert_eq!(mb.priority_len(), 0);
        mb.push_back(owns(5), None);
        assert_eq!(drained(&mut mb), ["a", "x", "b", "detach 1", "owns 3", "query 2 4", "owns 5"]);

        // With no input of its own waiting it goes first, whatever else is queued.
        let same_stream_elsewhere = stream_msg(session, neighbour, 1, 0, ClientMsg::Write { data: b"theirs".to_vec() });
        for cmd in [query(1, 1), write(2, "x"), same_stream_elsewhere] {
            mb.push_back(cmd, None);
        }
        mb.push_back(detach_cmd(session, conn, 1), None);
        assert_eq!(mb.priority_len(), 1);
        assert_eq!(drained(&mut mb), ["detach 1", "query 1 1", "theirs", "x"]);
    }

    /// A client that types and lets go of its stream in one go, or whose connection goes right after,
    /// leaves the program with what it typed and the session without the stream.
    #[test]
    fn input_sent_before_a_detach_reaches_the_program() {
        for hang_up in [false, true] {
            let (mut runner, _rx) = make_test_runner();
            let (sid, conn) = (SessionId::new(1).unwrap(), ConnId::new(1).unwrap());
            insert_image_session(&mut runner, sid, false);
            let stream = NonZeroStreamId::new(1).unwrap();
            runner.handle_attach(
                sid,
                conn,
                RequestId::from_raw(1),
                stream,
                StreamAttachmentId::new(1).unwrap(),
                apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::EVENTS).unwrap(),
                None,
                false,
                None,
            );
            {
                let mut mb = runner.mailbox.lock().unwrap();
                mb.push_back(stream_msg(sid, conn, 1, 0, ClientMsg::Write { data: b"exit\n".to_vec() }), None);
                mb.push_back(detach_cmd(sid, conn, 1), None);
                if hang_up {
                    mb.push_back(ShardCmd::CancelConnWaiters { conn }, None);
                }
            }
            runner.drain_mailbox();
            let sess = &runner.sessions[&sid];
            let mut typed = Vec::new();
            sess.machine.peek_pty_write(64, &mut typed);
            assert_eq!(typed, if hang_up { b"".as_slice() } else { b"exit\n" });
            assert!(sess.machine.attachment_of((conn, stream)).is_none(), "the stream is let go of either way");
        }
    }

    /// A `Kill` does not wait for a recording being replayed. What its client asked of the session before
    /// it, and still waits, is answered that the session is gone; what it asked of another is left alone.
    #[test]
    fn a_kill_overtakes_what_waits_for_a_replay() {
        let (session, other) = (SessionId::new(1).unwrap(), SessionId::new(2).unwrap());
        let conn = ConnId::new(1).unwrap();
        let kill = |session_id, req| ShardCmd::Kill { session_id, conn, req_id: RequestId::from_raw(req) };
        let query = |session, req| stream_msg(session, conn, 1, req, ClientMsg::Commands);
        let drained = |mb: &mut ShardMailboxState, replaying: &[SessionId]| -> Vec<(bool, u32)> {
            std::iter::from_fn(|| mb.pop_client_unblocked(|sid| replaying.contains(&sid)))
                .map(|next| {
                    let (run, (cmd, _)) = match next {
                        NextCmd::Run(entry) => (true, entry),
                        NextCmd::Refuse(entry) => (false, entry),
                    };
                    let (ShardCmd::Kill { req_id, .. }
                    | ShardCmd::StreamMsg { req_id, .. }
                    | ShardCmd::Owns { req_id, .. }) = cmd
                    else {
                        panic!("{cmd:?}");
                    };
                    (run, req_id.raw())
                })
                .collect()
        };
        let mut mb = ShardMailboxState::default();
        let owns = ShardCmd::Owns {
            session_id: session,
            conn,
            req_id: RequestId::from_raw(3),
            pid: SignalTarget::new(1234).unwrap(),
        };
        for cmd in [query(session, 1), query(other, 2), owns, kill(session, 4), query(session, 5)] {
            mb.push_back(cmd, None);
        }
        let replaying = [session, other];
        assert_eq!(drained(&mut mb, &replaying), [(false, 1), (true, 3), (true, 4)]);
        // `other` is still replaying, and what follows the kill is held until its session is gone.
        assert_eq!(drained(&mut mb, &[]), [(true, 2), (true, 5)]);
        assert!(mb.is_empty());

        // With nothing before it to wait for, a kill just runs.
        mb.push_back(kill(session, 6), None);
        mb.push_back(query(other, 7), None);
        assert_eq!(drained(&mut mb, &[other]), [(true, 6)]);
    }

    /// The shard answers what a `Kill` overtook, and ends the session.
    #[test]
    fn a_kill_ends_a_session_still_replaying() {
        let (mut runner, rx) = make_test_runner();
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        recording_of_three(&runner, &dir);
        let (sid, conn) = (SessionId::new(53).unwrap(), ConnId::new(1).unwrap());
        rewind(&mut runner, sid, conn, RequestId::from_raw(1), dir.to_str().unwrap(), None, None);
        assert!(runner.sessions[&sid].replay.is_some());
        let _ = rx.try_iter().count();
        {
            let mut mb = runner.mailbox.lock().unwrap();
            mb.push_back(stream_msg(sid, conn, 1, 2, ClientMsg::Commands), None);
            mb.push_back(ShardCmd::Kill { session_id: sid, conn, req_id: RequestId::from_raw(3) }, None);
        }
        runner.drain_mailbox();
        assert!(!runner.sessions.contains_key(&sid));
        assert_eq!(answered(&rx).0, [(RequestId::from_raw(2), Err(ErrorCode::NoSuchSession))]);
    }

    /// A request whose handling panics is answered, by the refusal its kind takes, and one that had been
    /// answered before the panic is not answered again.
    #[test]
    fn a_failing_shard_answers_the_request_it_was_handling() {
        let (session_id, conn) = (SessionId::new(1).unwrap(), ConnId::new(1).unwrap());
        let (stream_id, attachment_id) = (NonZeroStreamId::new(1).unwrap(), StreamAttachmentId::new(7).unwrap());
        let req_id = RequestId::from_raw(9);
        let flags = apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::EVENTS).unwrap();
        let spec = Box::new(recorded_spec(None, None));
        let record_dir = String::from("rec");
        let condition = apack_proto::types::WaitCondition::Idle;
        let pid = SignalTarget::new(1234).unwrap();
        let (signal, scope) = (apack_proto::types::SignalKind::Hup, apack_proto::types::SignalScope::Leader);
        let requests = [
            ShardCmd::Spawn { session_id, conn, req_id, spec },
            ShardCmd::Rewind { session_id, conn, req_id, record_dir, at_ms: None },
            ShardCmd::Attach { session_id, conn, req_id, stream_id, attachment_id, flags, initial_viewport: None },
            ShardCmd::Seek { session_id, conn, req_id, at_ms: 0 },
            ShardCmd::Kill { session_id, conn, req_id },
            ShardCmd::Signal { session_id, conn, req_id, signal, scope },
            ShardCmd::Owns { session_id, conn, req_id, pid },
            ShardCmd::SetKept { session_id, conn, req_id, kept: true },
            ShardCmd::Wait { session_id, conn, req_id, condition, timeout_ms: 1, hold: None },
            stream_msg(session_id, conn, 7, 9, ClientMsg::Commands),
            ShardCmd::ListSessions { list_id: 5, conn },
        ];
        for request in requests {
            let asked = format!("{request:?}");
            let (mut runner, rx) = make_test_runner();
            let owed = request.owed().unwrap_or_else(|| panic!("{asked} is answered"));
            runner.handling = Some((owed, None));
            runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
            runner.fail();
            let events: Vec<ReactorEvent> = rx.try_iter().collect();
            let refused = |want: ErrorCode, on: Option<StreamAttachmentId>| {
                events.iter().any(|event| {
                    matches!(
                        event,
                        ReactorEvent::SendMsg { conn: c, req_id: r, attachment, msg: BrokerMsg::Error { code, .. }, .. }
                            if (*c, *r, *code, *attachment) == (conn, req_id, want, on)
                    )
                })
            };
            let (want, extra) = match &request {
                ShardCmd::Spawn { .. } | ShardCmd::Rewind { .. } => (
                    refused(ErrorCode::Busy, None),
                    events.iter().any(|e| {
                        matches!(e, ReactorEvent::SpawnOrRewindFailed { session } if *session == session_id)
                    }),
                ),
                ShardCmd::Attach { .. } => (
                    refused(ErrorCode::NoSuchSession, None),
                    events.iter().any(|e| {
                        matches!(e, ReactorEvent::AttachRefused { conn: c, stream_id: s, attachment_id: a }
                            if (*c, *s, *a) == (conn, stream_id, attachment_id))
                    }),
                ),
                ShardCmd::StreamMsg { .. } => (refused(ErrorCode::NoSuchSession, Some(attachment_id)), true),
                ShardCmd::ListSessions { .. } => (
                    events.iter().any(|e| {
                        matches!(e, ReactorEvent::SessionListPart { list_id: 5, sessions, .. } if sessions.is_empty())
                    }),
                    true,
                ),
                _ => (refused(ErrorCode::NoSuchSession, None), true),
            };
            assert!(want && extra, "{asked}: {events:?}");
            assert_eq!(
                events.len(),
                if matches!(request, ShardCmd::Spawn { .. } | ShardCmd::Rewind { .. } | ShardCmd::Attach { .. }) {
                    2
                } else {
                    1
                },
                "{asked}: {events:?}"
            );

            // Once answered, however that was, nothing more is owed.
            let (mut runner, rx) = make_test_runner();
            runner.handling = Some((owed, None));
            runner.answer_refused(owed, None);
            assert!(runner.handling.is_none(), "{asked}");
            let _ = rx.try_iter().count();
        }
        // What nobody waits for an answer to is not owed one, and an answer to another request settles none.
        assert!(detach_cmd(session_id, conn, 7).owed().is_none());
        let (mut runner, _rx) = make_test_runner();
        for (other_conn, other_req) in [(ConnId::new(2).unwrap(), req_id), (conn, RequestId::from_raw(10))] {
            runner.handling = Some((Owed::Control { conn, req_id }, None));
            runner.send_no_such_session(other_conn, other_req, None);
            assert!(runner.handling.is_some());
        }
        runner.handling = Some((Owed::List { list_id: 5 }, None));
        runner.emit(ReactorEvent::SessionListPart { list_id: 6, sessions: Vec::new(), permit: None });
        assert!(runner.handling.is_some());
        runner.handling = Some((Owed::Start { session_id, conn, req_id }, None));
        runner.emit(ReactorEvent::SpawnOrRewindFailed { session: SessionId::new(2).unwrap() });
        assert!(runner.handling.is_some());
    }

    /// A session that is ending cannot be kept, nor given up again: it is as good as gone.
    #[test]
    fn keeping_a_session_that_is_ending_is_refused() {
        let (mut runner, rx) = make_test_runner();
        let (sid, conn) = (SessionId::new(1).unwrap(), ConnId::new(1).unwrap());
        insert_image_session(&mut runner, sid, false);
        let keep = |req, kept| ShardCmd::SetKept { session_id: sid, conn, req_id: RequestId::from_raw(req), kept };
        runner.handle_cmd(keep(1, true), None);
        assert!(runner.sessions[&sid].kept);
        runner.handle_cmd(keep(2, false), None);
        assert!(!runner.sessions[&sid].kept);
        assert_eq!(answered(&rx).0, []);
        runner.end_session(sid, End::HangUp);
        runner.handle_cmd(keep(3, true), None);
        assert!(!runner.sessions[&sid].kept);
        assert_eq!(answered(&rx).0, [(RequestId::from_raw(3), Err(ErrorCode::NoSuchSession))]);
    }

    /// A leader that a SIGKILL does not end (one running as another user) has its terminal closed on it.
    /// If it stays all the same, the session ends without it and lists it.
    #[cfg(unix)]
    #[test]
    fn a_leader_that_cannot_be_killed_is_given_up_on() {
        use super::super::lifecycle::{HANG_UP_SETTLE, KILL_SETTLE};
        for end in [End::HangUp, End::Kill] {
            let (mut runner, rx) = make_test_runner();
            runner.shared.kill_escalate_after = Duration::from_secs(60);
            let (sid, conn) = (SessionId::new(1).unwrap(), ConnId::new(1).unwrap());
            start_program(
                &mut runner,
                sid,
                ["/bin/sh", "-c", "trap '' HUP; echo READY; for i in 1 2 3 4 5 6 7 8 9; do sleep 1; done"],
            );
            assert!(run_until(&mut runner, Duration::from_secs(10), |r| cursor_text(r, sid).contains("READY")));
            runner.handle_attach(
                sid,
                conn,
                RequestId::from_raw(1),
                NonZeroStreamId::new(1).unwrap(),
                StreamAttachmentId::new(1).unwrap(),
                apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::EVENTS).unwrap(),
                None,
                false,
                None,
            );
            let leader = runner.sessions[&sid].pid.unwrap();
            runner.end_session(sid, end);
            assert!(runner.sessions[&sid].pty.is_some());

            // As if its grace had run out, and the sweep had been refused.
            let ending = runner.sessions.get_mut(&sid).unwrap().ending.as_mut().unwrap();
            ending.members.clear();
            ending.swept = Instant::now().checked_sub(KILL_SETTLE);
            ending.looked = Some(Instant::now() + Duration::from_secs(60));
            runner.try_reap_session(sid);
            assert!(runner.sessions[&sid].pty.is_none(), "its terminal is closed on it");
            runner.try_reap_session(sid);
            assert!(runner.sessions.contains_key(&sid), "and it is given time to go");
            let ending = runner.sessions.get_mut(&sid).unwrap().ending.as_mut().unwrap();
            ending.terminal_closed = Instant::now().checked_sub(HANG_UP_SETTLE);
            let _ = rx.try_iter().count();
            runner.try_reap_session(sid);
            assert!(!runner.sessions.contains_key(&sid));
            let survivors = rx.try_iter().find_map(|event| match event {
                ReactorEvent::PushEvent { msg: BrokerMsg::Exited { exit_code, signal, survivors }, .. } => {
                    assert_eq!((exit_code, signal), (None, None), "how it ended is not known");
                    Some(survivors)
                }
                _ => None,
            });
            assert_eq!(survivors.unwrap().first(), Some(&leader));
            assert!(process_runs(leader.pid() as u32));
            let _ = apack_os::signal::deliver_signal(
                leader.pid() as u32,
                apack_proto::types::SignalKind::Kill,
                apack_proto::types::SignalScope::Group,
            );
        }
    }

    /// A hang-up whose shell is still there when it is first looked at ends once the shell has gone.
    #[cfg(unix)]
    #[test]
    fn a_hang_up_ends_once_its_shell_has_gone() {
        use apack_os::signal::{ChildExitProbe, probe_child_exit_unreaped};
        let (mut runner, _rx) = make_test_runner();
        runner.shared.kill_escalate_after = Duration::from_secs(60);
        let sid = SessionId::new(1).unwrap();
        start_program(&mut runner, sid, ["/bin/sh", "-c", "trap '' HUP; echo READY; exec sleep 60"]);
        assert!(run_until(&mut runner, Duration::from_secs(10), |r| cursor_text(r, sid).contains("READY")));
        let leader = runner.sessions[&sid].pid.unwrap().pid() as u32;
        runner.end_session(sid, End::HangUp);
        runner.try_reap_session(sid);
        assert!(runner.sessions.contains_key(&sid) && process_runs(leader));

        let _ = apack_os::signal::deliver_signal(
            leader,
            apack_proto::types::SignalKind::Kill,
            apack_proto::types::SignalScope::Group,
        );
        while probe_child_exit_unreaped(leader) == ChildExitProbe::StillRunning {
            std::thread::sleep(Duration::from_millis(1));
        }
        runner.try_reap_session(sid);
        assert!(!runner.sessions.contains_key(&sid));
    }

    /// A stopping shard ends a session as its ending's grace running out does: hung up, a shell that still runs
    /// goes with its process group, though a job there ignores hang-ups; being killed, all that is found goes.
    #[cfg(unix)]
    #[test]
    fn a_session_dropped_at_once_takes_what_the_end_of_its_grace_would() {
        use apack_os::signal::{ChildExitProbe, deliver_signal, probe_child_exit_unreaped};
        use apack_proto::types::{SignalKind, SignalScope};
        // `set -m` gives the job a process group of its own.
        for (setup, end, shell_left, spared) in [
            ("", End::HangUp, false, false),
            ("", End::HangUp, true, true),
            ("set -m; ", End::HangUp, false, true),
            ("set -m; ", End::Kill, false, false),
        ] {
            let (mut runner, _rx) = make_test_runner();
            let sid = SessionId::new(1).unwrap();
            let program = format!("trap '' HUP; {setup}sleep 60 >/dev/null 2>&1 </dev/null & printf 'JOB%s.' $!; wait");
            start_program(&mut runner, sid, ["/bin/sh", "-c", &program]);
            let mut job = None;
            assert!(run_until(&mut runner, Duration::from_secs(10), |r| {
                let text = cursor_text(r, sid);
                job = text.split_once("JOB").and_then(|(_, rest)| rest.split_once('.')).map(|(pid, _)| pid.to_owned());
                job.is_some()
            }));
            let job: u32 = job.unwrap().parse().unwrap();
            let sess = runner.sessions.get_mut(&sid).unwrap();
            if shell_left {
                let shell = sess.pid.unwrap().pid() as u32;
                deliver_signal(shell, SignalKind::Kill, SignalScope::Leader).unwrap();
                while probe_child_exit_unreaped(shell) == ChildExitProbe::StillRunning {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            if end == End::Kill {
                sess.ending = Some(Ending::new(end, Instant::now()));
            }
            runner.force_drop_session(sid);
            let deadline = Instant::now() + Duration::from_millis(if spared { 200 } else { 5_000 });
            while process_runs(job) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(process_runs(job), spared, "{setup} {end:?} {shell_left}");
            if spared {
                deliver_signal(job, SignalKind::Kill, SignalScope::Leader).unwrap();
            }
        }
    }

    /// Terminals that were let go of are looked at every so often, however many turns the shard takes.
    #[cfg(unix)]
    #[test]
    fn let_go_terminals_are_not_looked_at_on_every_turn() {
        let (mut runner, _rx) = make_test_runner();
        let looked = runner.terminals_checked;
        runner.reopen_terminals(looked + TERMINAL_RECHECK - Duration::from_nanos(1));
        assert_eq!(runner.terminals_checked, looked);
        runner.reopen_terminals(looked + TERMINAL_RECHECK);
        assert_eq!(runner.terminals_checked, looked + TERMINAL_RECHECK);
    }

    /// Only a terminal that was let go of is read for having been opened again, and it only when the session may
    /// be read: one in use is the poller's.
    #[cfg(unix)]
    #[test]
    fn only_let_go_terminals_that_may_be_read_are_looked_at() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        start_program(&mut runner, sid, ["/bin/sh", "-c", "printf HERE; exec sleep 60"]);
        let Some(&LivePty::Unix { token, .. }) = runner.sessions[&sid].pty.as_ref() else { unreachable!() };
        // Until there is something to read, which is left unread.
        let mut events = Vec::new();
        while !events.iter().any(|e: &apack_os::pty_poller::PollEvent| e.token == token && e.readable) {
            events.clear();
            runner.poller.poll(&mut events, Some(Duration::from_secs(10))).unwrap();
        }
        for (let_go, paused, read) in [(false, false, false), (true, true, false), (true, false, true)] {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            sess.paused_by_stream = paused;
            let Some(LivePty::Unix { eof, .. }) = sess.pty.as_mut() else { unreachable!() };
            *eof = let_go;
            runner.reopen_terminals(runner.terminals_checked + TERMINAL_RECHECK);
            assert_eq!(cursor_text(&runner, sid).contains("HERE"), read, "let go {let_go}, paused {paused}");
        }
        runner.force_drop_session(sid);
    }

    /// A program can close its terminal and open it again later. What it writes then is read, though the
    /// shard does not look for it on every turn.
    #[cfg(unix)]
    #[test]
    fn a_terminal_opened_again_is_read_again() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        let let_go = |runner: &ShardRunner| matches!(&runner.sessions[&sid].pty, Some(LivePty::Unix { eof: true, .. }));
        // Not a shell: one opens `/dev/tty`, which on macOS keeps the terminal open for as long as it runs.
        let program = "use POSIX; my $tty = POSIX::ttyname(0); \
             open(STDIN, '<', '/dev/null'); open(STDOUT, '>', '/dev/null'); open(STDERR, '>', '/dev/null'); \
             select(undef, undef, undef, 0.5); open(T, '>', $tty); \
             syswrite(T, 'BACK'); sleep 2; syswrite(T, 'AGAIN'); sleep 20";
        start_program(&mut runner, sid, ["perl", "-e", program]);
        assert!(run_until(&mut runner, Duration::from_secs(10), let_go), "the program let go of its terminal");
        assert!(!runner.sessions[&sid].is_draining_exit(), "and still runs");
        runner.terminals_checked = Instant::now();
        let wait = runner.compute_wait_timeout(now_monotonic_ms());
        assert!(wait <= TERMINAL_RECHECK && wait > Duration::ZERO, "{wait:?}");
        // What it wrote is read even when the poller cannot take the terminal back yet.
        let Some(&LivePty::Unix { token, .. }) = runner.sessions[&sid].pty.as_ref() else { unreachable!() };
        let (elsewhere, _writer) = std::io::pipe().unwrap();
        runner
            .poller
            .register(token, std::os::fd::AsFd::as_fd(&elsewhere), apack_os::pty_poller::Interest::READ)
            .unwrap();
        assert!(run_until(&mut runner, Duration::from_secs(10), |r| cursor_text(r, sid).contains("BACK")));
        assert!(let_go(&runner));
        runner.poller.deregister(token).unwrap();
        assert!(run_until(&mut runner, Duration::from_secs(10), |r| !let_go(r)));
        // Read by the poller from here, as before.
        runner.terminals_checked = Instant::now() + Duration::from_secs(600);
        assert!(run_until(&mut runner, Duration::from_secs(10), |r| cursor_text(r, sid).contains("AGAIN")));
        assert!(runner.compute_wait_timeout(now_monotonic_ms()) > TERMINAL_RECHECK);
        runner.force_drop_session(sid);
    }

    /// A program that let go of its terminal can open it again for its last words, exiting by itself or told
    /// to. They are read, and it ends as it chose to.
    #[cfg(unix)]
    #[test]
    fn the_last_words_in_a_terminal_opened_again_are_read() {
        for told_to in [false, true] {
            let (mut runner, rx) = make_test_runner();
            runner.shared.kill_escalate_after = Duration::from_secs(10);
            let sid = SessionId::new(1).unwrap();
            let program = format!(
                "use POSIX; my $tty = POSIX::ttyname(0); \
                 $SIG{{HUP}} = sub {{ open(T, '>', $tty); syswrite(T, 'BYE'); POSIX::_exit(7) }}; \
                 open(STDIN, '<', '/dev/null'); open(STDOUT, '>', '/dev/null'); open(STDERR, '>', '/dev/null'); \
                 select(undef, undef, undef, {}); $SIG{{HUP}}->()",
                if told_to { "30" } else { "0.5" }
            );
            start_program(&mut runner, sid, ["perl", "-e", &program]);
            attach_raw(
                &mut runner,
                sid,
                ConnId::new(2).unwrap(),
                StreamAttachmentId::new(1).unwrap(),
                apack_proto::types::SubFlags::EVENTS,
            );
            let let_go = |r: &ShardRunner| matches!(&r.sessions[&sid].pty, Some(LivePty::Unix { eof: true, .. }));
            assert!(run_until(&mut runner, Duration::from_secs(10), let_go), "the program let go of its terminal");
            runner.terminals_checked = Instant::now();
            if told_to {
                runner.end_session(sid, End::HangUp);
            }
            assert!(run_until(&mut runner, Duration::from_secs(20), |r| !r.sessions.contains_key(&sid)));
            let (mut output, mut exits) = (Vec::new(), Vec::new());
            for event in rx.try_iter() {
                match event {
                    ReactorEvent::PublishRawOutput { bytes, .. } => output.extend_from_slice(&bytes),
                    ReactorEvent::PushEvent { msg: BrokerMsg::Exited { exit_code, signal, .. }, .. } => {
                        exits.push((exit_code, signal));
                    }
                    _ => {}
                }
            }
            assert_eq!(String::from_utf8_lossy(&output), "BYE", "told to: {told_to}");
            assert_eq!(exits, [(Some(7), None)], "told to: {told_to}");
        }
    }

    /// A session whose output nobody takes, or that is waiting for anything else to wake it, does not have
    /// the shard look at it again and again.
    #[test]
    fn a_paused_session_does_not_wake_its_shard() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        runner.sessions.get_mut(&sid).unwrap().compressed_idle = true;
        let now = TimestampMs::from_millis(0);
        assert_eq!(runner.compute_wait_timeout(now), Duration::from_secs(5));
        runner.sessions.get_mut(&sid).unwrap().paused_by_stream = true;
        assert!(runner.sessions[&sid].is_pty_paused());
        assert_eq!(runner.compute_wait_timeout(now), Duration::from_secs(5));
    }

    /// The memory a scrollback takes is measured when it may have changed, not on every turn.
    #[test]
    fn scrollback_is_measured_only_once_it_may_have_changed() {
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let reported = |runner: &ShardRunner| {
            runner.refresh_telemetry_atomics();
            runner.telemetry.scrollback_bytes.load(Ordering::Relaxed)
        };
        runner.run_tier2(TimestampMs::from_millis(0));
        let measured = runner.sessions[&sid].machine.vt().scrollback_bytes();
        assert!(measured > 0);
        assert_eq!(reported(&runner), measured);

        // A mark no measurement would give shows whether there was another.
        let mark = |runner: &mut ShardRunner| runner.scrollbacks.get_mut(&sid).unwrap().1 = 1;
        mark(&mut runner);
        runner.run_tier2(TimestampMs::from_millis(1));
        assert_eq!(reported(&runner), 1, "nothing changed");
        runner.ingest_pty_bytes(sid, b"more\r\n");
        runner.run_tier2(TimestampMs::from_millis(2));
        assert_eq!(reported(&runner), runner.sessions[&sid].machine.vt().scrollback_bytes());
        mark(&mut runner);
        runner.shared.idle_compress_after = Duration::ZERO;
        runner.run_tier2(TimestampMs::from_millis(3));
        assert_eq!(reported(&runner), runner.sessions[&sid].machine.vt().scrollback_bytes(), "it was compressed");
        runner.force_drop_session(sid);
        assert_eq!(reported(&runner), 0);
    }

    /// Runs turns until no session is replaying a recording; returns how many it took.
    fn finish_replays(runner: &mut ShardRunner) -> u64 {
        let mut turns = 0;
        while runner.sessions.values().any(|s| s.replay.is_some()) {
            turns += 1;
            assert!(turns < 1_000_000, "a replay must end");
            runner.turn += 1;
            runner.feed_replays();
        }
        turns
    }

    /// A recording in `dir` whose worker has died: it has failed, and will not ask to be tried again.
    fn failed_wal(runner: &ShardRunner, dir: &std::path::Path) -> apack_wal::WalHandle {
        let writer = apack_wal::WalWriter::open_or_create(
            dir,
            [9; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let died = std::sync::atomic::AtomicBool::new(false);
        let (dead_tx, dead_rx) = mpsc::channel();
        let wal = apack_wal::WalWorker::spawn_with_wake(writer, move || {
            assert!(died.swap(true, Ordering::Relaxed), "the worker dies the first time it wakes the shard");
            let _ = dead_tx.send(());
        })
        .unwrap();
        // Output without a segment to go in has the worker ask for a keyframe.
        assert!(wal.write_output(1_000, vec![0], true));
        dead_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert!(wal.is_failed());
        wal
    }

    /// Gives session `sid` a recording in `dir` with its first segment started.
    fn record_session(runner: &mut ShardRunner, sid: SessionId, dir: &std::path::Path, cfg: WalConfig) {
        let writer =
            apack_wal::WalWriter::open_or_create(dir, [9; 16], 1_000, cfg, runner.shared.wal_registry.clone()).unwrap();
        let wake = runner.self_wake.clone();
        let wal = apack_wal::WalWorker::spawn_with_wake(writer, move || wake.wake()).unwrap();
        let sess = runner.sessions.get_mut(&sid).unwrap();
        let kf = super::super::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
        assert!(wal.start_segment(1_000, kf));
        sess.wal = Some(wal);
        sess.wal_has_segment = true;
    }

    #[test]
    #[cfg(unix)]
    fn one_idle_rollover_for_a_burst_already_covered_by_the_keyframe() {
        let dir = tempfile::tempdir().unwrap();
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        record_session(&mut runner, sid, dir.path(), WalConfig::default());
        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.compressed_idle = true;
        // 3 MiB, all queued before the first response to any wake. NULs leave the VT unchanged.
        for n in 0..96 {
            assert!(sess.wal.as_ref().unwrap().write_output(1120 + n, vec![0; 32768], true));
        }
        assert!(runner.poller.poll(&mut Vec::new(), Some(Duration::from_secs(10))).unwrap());
        runner.run_tier2(TimestampMs::from_millis(1_220));
        let wal = runner.sessions[&sid].wal.as_ref().unwrap();
        wal.flush_barrier().unwrap();
        assert!(!wal.rollover_needed());
        assert!(!runner.poller.poll(&mut Vec::new(), Some(Duration::ZERO)).unwrap(), "no stale wake");
        runner.sessions.get_mut(&sid).unwrap().wal.take().unwrap().shutdown().unwrap();
        let reader = WalReader::open(dir.path(), &runner.shared.wal_registry).unwrap();
        assert_eq!(reader.segments().len(), 2);
    }

    #[test]
    fn rollover_after_the_idle_check_wakes_the_shard_once_per_request() {
        fn take_wake(runner: &mut ShardRunner) -> bool {
            #[cfg(unix)]
            {
                runner.poller.poll(&mut Vec::new(), Some(Duration::ZERO)).unwrap()
            }
            #[cfg(windows)]
            {
                std::mem::take(&mut runner.mailbox.lock().unwrap().woken)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let cfg = WalConfig { segment_target_bytes: apack_wal::MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
        record_session(&mut runner, sid, dir.path(), cfg);
        runner.sessions.get_mut(&sid).unwrap().compressed_idle = true;
        runner.sessions[&sid].wal.as_ref().unwrap().flush_barrier().unwrap();
        assert_eq!(runner.compute_wait_timeout(TimestampMs::from_millis(0)), Duration::from_secs(5));
        assert!(!take_wake(&mut runner));

        // Complete the worker's write between choosing that timeout and entering the poll.
        // Barriers make this order deterministic without sleeping or generating PTY traffic.
        let write = |runner: &mut ShardRunner, time| {
            let wal = runner.sessions[&sid].wal.as_ref().unwrap();
            assert!(wal.write_output(time, vec![b'x'; 4096], true));
            wal.flush_barrier().unwrap();
            assert!(wal.rollover_needed());
            take_wake(runner)
        };
        assert!(write(&mut runner, 1_001), "the first request must interrupt the poll");
        assert!(!write(&mut runner, 1_002), "the same pending request needs no second wake");

        runner.run_tier2(TimestampMs::from_millis(2));
        let wal = runner.sessions[&sid].wal.as_ref().unwrap();
        wal.flush_barrier().unwrap();
        assert!(!wal.rollover_needed());
        assert!(write(&mut runner, 1_003), "a new request must wake the shard again");
        runner.sessions.get_mut(&sid).unwrap().wal.take().unwrap().shutdown().unwrap();
        let reader = WalReader::open(dir.path(), &runner.shared.wal_registry).unwrap();
        assert_eq!(reader.segments().len(), 2);
    }

    /// The output records of `dir`'s latest segment, joined.
    fn recorded_output(runner: &ShardRunner, dir: &std::path::Path) -> Vec<u8> {
        let reader = WalReader::open(dir, &runner.shared.wal_registry).unwrap();
        let slice = reader.latest_segment_records().unwrap().unwrap();
        slice
            .tail_records
            .iter()
            .filter_map(|r| match &r.record {
                apack_wal::WalRecord::Output(b) => Some(b.as_slice()),
                _ => None,
            })
            .flatten()
            .copied()
            .collect()
    }

    #[test]
    fn cancelling_named_image_preserves_queued_output_before_exit() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("px.rgba");
        std::fs::write(&img, [0xaau8; 16]).unwrap();
        let b64 = String::from_utf8(encoded(img.to_string_lossy().as_bytes())).unwrap();
        for (end, suffix) in [(End::Kill, "\x1b\\TEXT"), (End::HangUp, "\x1b\\TEXT"), (End::Kill, "\x1b[32mTEXT")] {
            let (mut runner, rx) = make_test_runner();
            let sid = SessionId::new(1).unwrap();
            insert_image_session(&mut runner, sid, true);
            let rec = tempfile::tempdir().unwrap();
            record_session(&mut runner, sid, rec.path(), WalConfig::default());
            attach_raw(&mut runner, sid, ConnId::new(1).unwrap(), StreamAttachmentId::new(1).unwrap(), 0);
            let input = format!("\x1b_Ga=T,f=32,s=2,v=2,i=7,t=f;{b64}{suffix}");
            ingest_over_turns(&mut runner, sid, input.as_bytes());
            assert!(runner.sessions[&sid].pending_image.is_some());
            if end == End::HangUp {
                // Let the worker deliver the body, but cancel before Tier 1 can feed it.
                let deadline = Instant::now() + Duration::from_secs(5);
                while runner.sessions[&sid].pending_image.is_some() {
                    assert!(Instant::now() < deadline);
                    runner.drain_mailbox();
                    std::thread::sleep(Duration::from_millis(5));
                }
                assert!(runner.sessions[&sid].pending_image_feed.is_some());
            }
            runner.ingest_pty_bytes(sid, b"_QUEUED");
            let sess = runner.sessions.get_mut(&sid).unwrap();
            sess.vt_budget.charge(VT_TURN_BUDGET);
            sess.reaped_exit = Some((Some(0), None));
            runner.end_session(sid, end);
            assert!(runner.sessions.contains_key(&sid), "exit must wait for already-read bytes");
            runner.turn += 1;
            runner.feed_vt_backlogs();
            let text = cursor_text(&runner, sid);
            assert!(text.starts_with("TEXT_QUEUED"), "{text:?}");
            runner.try_reap_session(sid);
            assert!(!runner.sessions.contains_key(&sid));
            let raw: Vec<_> = rx
                .try_iter()
                .filter_map(|e| match e {
                    ReactorEvent::PublishRawOutput { bytes, .. } => Some(bytes),
                    _ => None,
                })
                .flatten()
                .collect();
            assert_eq!(raw, format!("{input}_QUEUED").as_bytes());
            assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));
            assert!(recorded_output(&runner, rec.path()).ends_with(b"TEXT_QUEUED"));
        }
    }

    /// Audit finding 28: a session killed while a Kitty file load is pending (the recording's last
    /// bytes then opened the command's APC) leaves a recording that holds what the engine was fed
    /// (the load's probe, then the CAN that ended the APC) and replays to ground: rewound, and
    /// restored into a new shell, it shows what the session wrote after the kill, if anything, and
    /// what the restored shell writes next.
    #[test]
    fn audit_m28_a_session_killed_during_a_file_load_replays_to_ground_and_shows_later_output() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("px.rgba");
        std::fs::write(&img, [0xaau8; 16]).unwrap();
        let b64 = String::from_utf8(encoded(img.to_string_lossy().as_bytes())).unwrap();
        let (mut runner, _rx) = make_test_runner();
        for (n, after_kill) in [(0u64, &b"AFTER_KILL\r\n"[..]), (1, &b""[..])] {
            let rec = tmp.path().join(format!("rec-{n}"));
            let sid = SessionId::new(80 + 3 * n).unwrap();
            insert_image_session(&mut runner, sid, true);
            record_session(&mut runner, sid, &rec, WalConfig::default());
            ingest_over_turns(&mut runner, sid, b"BEFORE\r\n");
            let load = format!("\x1b_Ga=T,f=32,s=2,v=2,i=7,t=f;{b64}\x1b\\");
            ingest_over_turns(&mut runner, sid, load.as_bytes());
            assert!(runner.sessions[&sid].pending_image.is_some(), "the load is pending");
            runner.end_session(sid, End::Kill);
            ingest_over_turns(&mut runner, sid, after_kill);
            assert!(runner.sessions[&sid].machine.vt().at_ground());
            runner.finish_and_remove_session(sid, None, Some(String::from("KILL")));
            assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));
            let mut fed_last = b";AA==\x1b\\\x1b_\x18".to_vec();
            fed_last.extend_from_slice(after_kill);
            assert!(
                recorded_output(&runner, &rec).ends_with(&fed_last),
                "the recording ends with the probe, the CAN, and what came after: {:?}",
                String::from_utf8_lossy(&recorded_output(&runner, &rec))
            );

            let rewound = SessionId::new(81 + 3 * n).unwrap();
            rewind(
                &mut runner,
                rewound,
                ConnId::new(1).unwrap(),
                RequestId::from_raw(1),
                rec.to_str().unwrap(),
                None,
                None,
            );
            finish_replays(&mut runner);
            assert!(runner.sessions[&rewound].machine.vt().at_ground(), "the rewound recording is left inside an APC");
            let text = cursor_text(&runner, rewound);
            assert!(text.contains("BEFORE"), "{text:?}");
            assert_eq!(text.contains("AFTER_KILL"), !after_kill.is_empty(), "{text:?}");

            // Restored into a new shell (`Spawn { restore_from }`): replayed, then the shell's output.
            let restored = SessionId::new(82 + 3 * n).unwrap();
            insert_image_session(&mut runner, restored, false);
            let sess = runner.sessions.get_mut(&restored).unwrap();
            sess.replay = restore_machine_from_dir(
                &mut sess.machine,
                &rec,
                &runner.shared.wal_registry,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
                100,
                None,
                GridSize::new(80, 24).unwrap(),
                CellPx { width: 8, height: 16 },
            )
            .unwrap();
            assert!(sess.replay.is_some());
            runner.ingest_pty_bytes(restored, b"NEW_SHELL");
            finish_replays(&mut runner);
            assert!(runner.sessions[&restored].machine.vt().at_ground(), "the restored session starts inside an APC");
            runner.turn += 1;
            runner.feed_vt_backlogs();
            let text = cursor_text(&runner, restored);
            assert!(text.contains("BEFORE") && text.contains("NEW_SHELL"), "{text:?}");
        }
    }

    /// A machine's name can change (it can follow the network), so a recording goes by the one its machine had: a
    /// directory reported under it is still a path when the recording is shown again. A shell started from one
    /// reports the name of now.
    #[test]
    fn a_recorded_directory_is_told_by_the_name_the_machine_had() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = tmp.path().join("rec");
        let (mut runner, _rx) = make_test_runner();
        let cwd = |runner: &ShardRunner, sid| runner.sessions[&sid].machine.cwd().map(str::to_owned);
        let report = |host: &str, dir: &str| format!("\x1b]7;file://{host}/{dir}\x07").into_bytes();
        let (before, now) = ("mac.before.example", apack_os::host_name());

        let sid = SessionId::new(90).unwrap();
        insert_image_session(&mut runner, sid, true);
        runner.sessions.get_mut(&sid).unwrap().machine.vt_mut().set_host_name(String::from(before));
        record_session(&mut runner, sid, &rec, WalConfig::default());
        ingest_over_turns(&mut runner, sid, &report(before, "was%20here"));
        assert_eq!(cwd(&runner, sid).as_deref(), Some("/was here"));
        runner.finish_and_remove_session(sid, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));

        let rewound = SessionId::new(91).unwrap();
        let conn = ConnId::new(1).unwrap();
        rewind(&mut runner, rewound, conn, RequestId::from_raw(1), rec.to_str().unwrap(), None, None);
        finish_replays(&mut runner);
        assert_eq!(cwd(&runner, rewound).as_deref(), Some("/was here"));
        assert_eq!(runner.sessions[&rewound].machine.vt().host_name(), before);

        let restored = SessionId::new(92).unwrap();
        insert_image_session(&mut runner, restored, false);
        let sess = runner.sessions.get_mut(&restored).unwrap();
        sess.replay = restore_machine_from_dir(
            &mut sess.machine,
            &rec,
            &runner.shared.wal_registry,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            100,
            None,
            GridSize::new(80, 24).unwrap(),
            CellPx { width: 8, height: 16 },
        )
        .unwrap();
        finish_replays(&mut runner);
        assert_eq!(cwd(&runner, restored).as_deref(), Some("/was here"));
        ingest_over_turns(&mut runner, restored, &report(&now, "is%20here"));
        assert_eq!(cwd(&runner, restored).as_deref(), Some("/is here"));
        let elsewhere = format!("file://{before}/was%20here");
        ingest_over_turns(&mut runner, restored, &report(before, "was%20here"));
        assert_eq!(cwd(&runner, restored), Some(elsewhere));
        let sess = &runner.sessions[&restored];
        assert_eq!(capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash).visual.host_name, now);
    }

    /// Audit finding 28: every way output reaches a session's VT engine (PTY reads cut anywhere,
    /// inline images through the APC scanner, a resolved file load's body and its String
    /// Terminator, the probes of refused and unasked loads, a query's body) is recorded as it is fed,
    /// so a rewind of the recording shows the screen and images the live session showed.
    #[test]
    fn audit_m28_a_rewound_recording_shows_what_the_live_session_showed() {
        let tmp = tempfile::tempdir().unwrap();
        let img = tmp.path().join("px.rgba");
        std::fs::write(&img, [0x11u8, 0x22, 0x33, 0xff].repeat(4)).unwrap();
        let path = |p: &std::path::Path| String::from_utf8(encoded(p.to_string_lossy().as_bytes())).unwrap();
        let (ok, missing) = (path(&img), path(&tmp.path().join("missing.rgba")));
        let inline = encoded(&[0x44u8, 0x55, 0x66, 0xff].repeat(4));
        let mut output = b"TEXT_ONE\r\n".to_vec();
        output.extend(
            format!("\x1b_Ga=T,f=32,s=2,v=2,i=11,q=2;{}\x1b\\", String::from_utf8(inline).unwrap()).into_bytes(),
        );
        output.extend(format!("\x1b_Ga=T,f=32,s=2,v=2,i=12,t=f;{ok}\x1b\\LOADED\r\n").into_bytes());
        output.extend(format!("\x1b_Ga=T,f=32,s=2,v=2,i=13,t=f;{missing}\x1b\\REFUSED\r\n").into_bytes());
        output.extend(format!("\x1b_Ga=T,f=32,s=2,v=2,t=f;{missing}\x1b\\UNASKED\r\n").into_bytes());
        output.extend(format!("\x1b_Ga=q,f=32,s=2,v=2,i=14,t=f;{ok}\x1b\\QUERIED\r\n").into_bytes());
        output.extend(format!("\x1b_Ga=T,f=32,s=2,v=2,i=15,C=1,t=f;{ok}\x1b\\").into_bytes());
        output.extend_from_slice(b"END");

        let (mut runner, _rx) = make_test_runner();
        let rec = tmp.path().join("rec");
        let sid = SessionId::new(90).unwrap();
        insert_image_session(&mut runner, sid, true);
        record_session(&mut runner, sid, &rec, WalConfig::default());
        let mut seed = 0x51u64;
        let mut at = 0;
        while at < output.len() {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let n = (1 + (seed >> 33) as usize % 40).min(output.len() - at);
            runner.turn += 1;
            runner.ingest_pty_bytes(sid, &output[at..at + n]);
            at += n;
            wait_and_drain_image(&mut runner, sid);
            while runner.sessions.get(&sid).is_some_and(|s| !s.vt_backlog.is_empty()) {
                runner.turn += 1;
                runner.feed_vt_backlogs();
                wait_and_drain_image(&mut runner, sid);
            }
        }
        let live_text = cursor_text(&runner, sid);
        for word in ["TEXT_ONE", "LOADED", "REFUSED", "UNASKED", "QUERIED", "END"] {
            assert!(live_text.contains(word), "{word} missing live: {live_text:?}");
        }
        let live_images = runner.sessions[&sid].machine.vt().images();
        assert_eq!(live_images.len(), 3, "the inline image and the two loaded ones");
        let live_cursor = runner.sessions[&sid].machine.vt().meta().cursor;
        runner.finish_and_remove_session(sid, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));

        let rewound = SessionId::new(91).unwrap();
        rewind(
            &mut runner,
            rewound,
            ConnId::new(1).unwrap(),
            RequestId::from_raw(1),
            rec.to_str().unwrap(),
            None,
            None,
        );
        finish_replays(&mut runner);
        let vt = runner.sessions[&rewound].machine.vt();
        assert_eq!(cursor_text(&runner, rewound), live_text);
        assert_eq!(vt.images(), live_images);
        assert_eq!(vt.meta().cursor, live_cursor);
        assert!(vt.at_ground());
    }

    fn feed_recording(sess: &mut LiveSession, bytes: &[u8]) {
        sess.feed_vt(bytes, |machine, _, input| {
            machine.vt_mut().feed(input, &mut Vec::new());
            (input.len(), ())
        });
    }

    #[test]
    fn output_fed_before_the_first_keyframe_is_not_staged_for_replay() {
        let dir = tempfile::tempdir().unwrap();
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(1).unwrap();
        insert_image_session(&mut runner, sid, false);
        let writer = apack_wal::WalWriter::open_or_create(
            dir.path(),
            [9; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.wal = Some(apack_wal::WalWorker::spawn(writer).unwrap());
        assert!(!sess.wal_has_segment);
        feed_recording(sess, b"before");
        assert!(!sess.wal_stage.has_chunks(), "replaying these bytes would duplicate keyframe text");

        let kf = super::super::replay::capture_keyframe(&sess.machine, &runner.shared.engine_abi_hash);
        assert!(sess.wal.as_ref().unwrap().start_segment(1_000, kf));
        sess.wal_has_segment = true;
        feed_recording(sess, b"after");
        sess.flush_wal_output(1_001);
        let wal = sess.wal.take().unwrap();
        assert!(wal.seal());
        wal.shutdown().unwrap();
        assert_eq!(recorded_output(&runner, dir.path()), b"after");
    }

    /// Audit finding 28: a batch recorded whole holds at most the WAL's backlog cap while it is
    /// fed, then is recorded as a gap of its whole size, not cut part way.
    #[test]
    fn audit_m28_a_whole_batch_past_the_backlog_cap_is_a_gap_and_is_never_held_whole() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = tmp.path().join("rec");
        let (mut runner, _rx) = make_test_runner();
        let sid = SessionId::new(92).unwrap();
        insert_image_session(&mut runner, sid, false);
        record_session(&mut runner, sid, &rec, WalConfig { max_backlog_bytes: 256, ..WalConfig::default() });
        let sess = runner.sessions.get_mut(&sid).unwrap();
        sess.wal.as_ref().unwrap().flush_barrier().unwrap();
        sess.begin_whole_wal_batch();
        feed_recording(sess, &[b'a'; 200]);
        assert_eq!(sess.wal_stage.chunks.len(), 1);
        feed_recording(sess, &[b'b'; 100]);
        assert!(sess.wal_stage.chunks.is_empty(), "past the cap nothing is held");
        assert!(!sess.flush_wal_output_whole(10), "not recorded");
        sess.wal.as_ref().unwrap().flush_barrier().unwrap();
        sess.begin_whole_wal_batch();
        feed_recording(sess, &[b'c'; 50]);
        assert!(sess.flush_wal_output_whole(11), "within the cap it is recorded");
        let wal = sess.wal.take().unwrap();
        let _ = wal.seal();
        wal.shutdown().unwrap();
        let reader = WalReader::open(&rec, &runner.shared.wal_registry).unwrap();
        let records: Vec<_> =
            reader.latest_segment_records().unwrap().unwrap().tail_records.into_iter().map(|r| r.record).collect();
        assert_eq!(
            records,
            vec![
                apack_wal::WalRecord::Gap { dropped_bytes: 300, reason: apack_wal::GapReason::BacklogOverflow },
                apack_wal::WalRecord::Output(vec![b'c'; 50]),
            ]
        );
    }

    /// Audit B3: a replay ended part way, with the parser inside a sequence its record went on to
    /// finish, does not take the shell's next output as part of that sequence.
    #[test]
    fn audit_b3_an_abandoned_replay_leaves_the_parser_at_ground() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = tmp.path().join("rec");
        let (mut runner, _rx) = make_test_runner();
        let source = SessionId::new(70).unwrap();
        insert_image_session(&mut runner, source, false);
        let kf =
            super::super::replay::capture_keyframe(&runner.sessions[&source].machine, &runner.shared.engine_abi_hash);
        let mut writer = apack_wal::WalWriter::open_or_create(
            &rec,
            [7; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        writer.start_segment_with_keyframe(1_000, &kf).unwrap();
        writer.record_output(1_001, b"REPLAYED\r\n", true).unwrap();
        writer.seal_active().unwrap();
        drop(writer);

        let restored = SessionId::new(71).unwrap();
        insert_image_session(&mut runner, restored, false);
        let sess = runner.sessions.get_mut(&restored).unwrap();
        sess.replay = restore_machine_from_dir(
            &mut sess.machine,
            &rec,
            &runner.shared.wal_registry,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
            None,
            GridSize::new(80, 24).unwrap(),
            CellPx { width: 8, height: 16 },
        )
        .unwrap();
        assert!(sess.replay.is_some());
        // Where a turn's budget ran out: inside a CSI whose final byte the record held next.
        sess.machine.vt_mut().feed(b"\x1b[?3", &mut Vec::new());
        assert!(!sess.machine.vt().at_ground());
        runner.ingest_pty_bytes(restored, b"\r\nSHELL_SAYS_BYE");
        runner.end_session(restored, End::HangUp);
        assert!(runner.sessions[&restored].replay.is_none());
        runner.turn += 1;
        runner.feed_vt_backlogs();
        assert!(cursor_text(&runner, restored).contains("SHELL_SAYS_BYE"), "{:?}", cursor_text(&runner, restored));
    }

    /// Audit B3 (replay): a request that reads a session still replaying its recording waits at the
    /// head of its connection's lane until the replay is over, so it never sees the screen part way;
    /// what that connection sent after it waits behind it, and other connections carry on.
    #[test]
    fn audit_b3_a_request_on_a_replaying_session_waits_for_the_replay() {
        use apack_proto::types::{WaitCondition, WaitOutcome};
        let tmp = tempfile::tempdir().unwrap();
        let rec = tmp.path().join("rec");
        let (mut runner, rx) = make_test_runner();
        let source = SessionId::new(80).unwrap();
        insert_image_session(&mut runner, source, false);
        let kf =
            super::super::replay::capture_keyframe(&runner.sessions[&source].machine, &runner.shared.engine_abi_hash);
        let mut writer = apack_wal::WalWriter::open_or_create(
            &rec,
            [8; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        writer.start_segment_with_keyframe(1_000, &kf).unwrap();
        let fill: Vec<u8> = (0..3_000).flat_map(|i| format!("{i}\r\n").into_bytes()).collect();
        writer.record_output(1_001, &fill, true).unwrap();
        let storm: Vec<u8> = DECCOLM_UNIT.iter().copied().cycle().take(DECCOLM_UNIT.len() * 256).collect();
        writer.record_output(1_002, &storm, true).unwrap();
        writer.record_output(1_003, b"\r\nREPLAYED_END", true).unwrap();
        writer.seal_active().unwrap();
        drop(writer);

        let (a, b) = (ConnId::new(1).unwrap(), ConnId::new(2).unwrap());
        let rewound = SessionId::new(81).unwrap();
        rewind(&mut runner, rewound, a, RequestId::from_raw(1), rec.to_str().unwrap(), None, None);
        assert!(runner.sessions[&rewound].replay.is_some());
        let missing = SessionId::new(99).unwrap();
        let owns = |session_id, conn, n| ShardCmd::Owns {
            session_id,
            conn,
            req_id: RequestId::from_raw(n),
            pid: SignalTarget::new(1234).unwrap(),
        };
        {
            let mut mb = runner.mailbox.lock().unwrap();
            mb.push_back(
                ShardCmd::Wait {
                    session_id: rewound,
                    conn: a,
                    req_id: RequestId::from_raw(2),
                    condition: WaitCondition::Text(String::from("REPLAYED_END")),
                    timeout_ms: 0,
                    hold: None,
                },
                None,
            );
            // Same-session follow-up on `a` waits behind `Wait(rewound)`, while sibling-session
            // command on `a` (req 5) and other-connection command on `b` (req 4) proceed immediately!
            mb.push_back(owns(rewound, a, 3), None);
            mb.push_back(owns(missing, a, 5), None);
            mb.push_back(owns(missing, b, 4), None);
        }
        // Each turn: commands, then the replay's share of the VT budget.
        let mut answered: Vec<(RequestId, bool, BrokerMsg)> = Vec::new();
        for turn in 0..100_000u64 {
            runner.turn += 1;
            runner.drain_mailbox();
            let replaying = runner.sessions[&rewound].replay.is_some();
            while let Ok(ev) = rx.try_recv() {
                if let ReactorEvent::SendMsg { req_id, msg, .. } = ev
                    && req_id != RequestId::from_raw(1)
                {
                    answered.push((req_id, replaying, msg));
                }
            }
            if !replaying && runner.mailbox.lock().unwrap().is_empty() {
                break;
            }
            runner.feed_replays();
            assert!(turn < 99_999, "the replay must end");
        }
        let order: Vec<u32> = answered.iter().map(|(r, _, _)| r.raw()).collect();
        assert_eq!(order.len(), 4, "{order:?}");
        assert!(
            answered.iter().find(|(r, _, _)| r.raw() == 4).is_some_and(|(_, replaying, _)| *replaying),
            "another connection is answered while the replay runs"
        );
        assert!(
            answered.iter().find(|(r, _, _)| r.raw() == 5).is_some_and(|(_, replaying, _)| *replaying),
            "a sibling tab on the same connection is answered while the replay runs"
        );
        let pos = |n: u32| order.iter().position(|&r| r == n).unwrap();
        assert!(pos(2) < pos(3), "the same session's later request waits behind the held one: {order:?}");
        let (_, replaying, waited) = answered.iter().find(|(r, _, _)| r.raw() == 2).unwrap();
        assert!(!replaying, "the wait is answered once the replay is over");
        assert!(matches!(waited, BrokerMsg::Waited { outcome: WaitOutcome::Met }), "{waited:?}");
    }

    /// Stream 2's finding on replay: a recording whose records cost the VT engine far more than a
    /// turn's budget (a `DECCOLM` storm over a full scrollback, then a run of resizes, each a
    /// reflow) is replayed a slice at a time within the session's VT budget, by a `Rewind`, a
    /// `Seek`, and a restore alike: each turn feeds some of it and stops once the budget is spent,
    /// other sessions are fed in full meanwhile, and the screen is the one an unpaced replay gives.
    /// A restored session being ended stops replaying, and its shell's output follows at once.
    #[test]
    fn audit_b3_a_costly_recording_is_replayed_within_the_vt_budget() {
        let tmp = tempfile::tempdir().unwrap();
        let rec = tmp.path().join("rec");
        let (mut runner, _rx) = make_test_runner();
        let sibling = SessionId::new(60).unwrap();
        insert_image_session(&mut runner, sibling, false);
        let kf =
            super::super::replay::capture_keyframe(&runner.sessions[&sibling].machine, &runner.shared.engine_abi_hash);
        let mut writer = apack_wal::WalWriter::open_or_create(
            &rec,
            [6; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        writer.start_segment_with_keyframe(1_000, &kf).unwrap();
        let fill: Vec<u8> = (0..3_000).flat_map(|i| format!("{i}\r\n").into_bytes()).collect();
        writer.record_output(1_001, &fill, true).unwrap();
        // Each 24x24 Kitty upload costs > VT_SLICE_TARGET, so this single record is fed over
        // multiple turns a slice at a time.
        let mut storm = costly_vt_storm(48);
        storm.extend_from_slice(b"STORM_DONE\r\n");
        writer.record_output(1_002, &storm, true).unwrap();
        let resizes = 2..202usize;
        for n in resizes.clone() {
            let cols = if n % 2 == 0 { 100 } else { 80 };
            writer.record_resize(1_003, GridSize::new(cols, 24).unwrap(), CellPx { width: 8, height: 16 }).unwrap();
        }
        let key = apack_proto::types::MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
        writer.record_marks(1_004, Some(key), 9).unwrap();
        writer.record_output(1_004, b"AFTER_RESIZES", true).unwrap();
        writer.seal_active().unwrap();
        drop(writer);

        let reader = WalReader::open(&rec, &runner.shared.wal_registry).unwrap();
        let slice = reader.latest_segment_records().unwrap().unwrap();
        let reference = {
            let engine = super::super::replay::build_keyframe_engine(
                &slice,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
                DEFAULT_SCROLLBACK_LINES,
            )
            .unwrap();
            let mut machine = SessionMachine::new(
                SessionId::new(61).unwrap(),
                engine,
                ResizePolicy::ExplicitOverride,
                MarksMode::Claimed,
                CellPx::default(),
            );
            let fresh = super::super::replay::build_keyframe_engine(
                &slice,
                &runner.shared.engine_abi_hash,
                &runner.shared.image_store,
                DEFAULT_SCROLLBACK_LINES,
            )
            .unwrap();
            super::super::replay::restore_machine_from_slice(&mut machine, fresh, &slice, None, false, &mut Vec::new());
            let meta = machine.vt().meta();
            let span = CellSpan {
                start: CellPos { line: meta.first_active_line, col: 0 },
                end: CellPos { line: meta.first_active_line + u64::from(meta.size.rows.get()) - 1, col: 79 },
            };
            machine.vt().text_of(span, 1 << 16)
        };
        assert!(reference.contains("AFTER_RESIZES"), "{reference:?}");

        // Drives the replay of `sid` a turn at a time, feeding the sibling a read each turn; returns
        // the turns it took, those that ended inside the storm's record, and those that ended inside
        // the run of resizes.
        let drive = |runner: &mut ShardRunner, sid: SessionId| -> (u64, u64, u64) {
            let (mut turns, mut in_storm, mut in_resizes) = (0u64, 0u64, 0u64);
            while let Some(before) = runner.sessions[&sid].replay.as_ref().map(|r| r.fed()) {
                turns += 1;
                assert!(turns < 1_000_000, "the replay must end");
                runner.turn += 1;
                runner.feed_replays();
                runner.ingest_pty_bytes(sibling, b"SIBLING ");
                assert!(runner.sessions[&sibling].vt_backlog.is_empty(), "the sibling is fed in full");
                let sess = &runner.sessions[&sid];
                if let Some(after) = sess.replay.as_ref().map(|r| r.fed()) {
                    assert!(after > before, "every turn feeds some of the replay");
                    assert!(sess.vt_budget.exhausted(runner.turn), "a turn stops only once the budget is spent");
                    in_storm += u64::from(after.0 == 1 && after.1 > 0);
                    in_resizes += u64::from(resizes.contains(&after.0));
                }
            }
            (turns, in_storm, in_resizes)
        };

        let rewound = SessionId::new(62).unwrap();
        let conn = ConnId::new(1).unwrap();
        rewind(&mut runner, rewound, conn, RequestId::from_raw(1), rec.to_str().unwrap(), None, None);
        assert!(runner.sessions[&rewound].replay.is_some(), "a rewind replays in later turns");
        assert_eq!(runner.compute_wait_timeout(crate::now_monotonic_ms()), Duration::ZERO, "which come at once");
        let (turns, in_storm, in_resizes) = drive(&mut runner, rewound);
        assert!(turns >= 10, "{turns}");
        assert!(in_storm >= 5, "one record is fed over turns, a slice at a time: {in_storm}");
        assert!(in_resizes >= 2, "resizes are charged to the budget too: {in_resizes}");
        assert!(runner.sessions[&rewound].vt_budget.paused_turns() >= turns - 1);
        assert_eq!(cursor_text(&runner, rewound), reference);
        assert_eq!(runner.sessions[&rewound].machine.marks_key(), Some(key), "a rewind keeps the recording's marks");

        seek(&mut runner, rewound, conn, RequestId::from_raw(2), 5_000, None);
        assert!(runner.sessions[&rewound].replay.is_some(), "a seek replays in later turns");
        let (turns, _, _) = drive(&mut runner, rewound);
        assert!(turns >= 10, "{turns}");
        assert_eq!(cursor_text(&runner, rewound), reference);

        // Restored into a new shell: the shell's output waits behind the replay, and ending the
        // session ends the replay where it is.
        let restored = SessionId::new(63).unwrap();
        insert_image_session(&mut runner, restored, false);
        let sess = runner.sessions.get_mut(&restored).unwrap();
        sess.replay = restore_machine_from_dir(
            &mut sess.machine,
            &rec,
            &runner.shared.wal_registry,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
            None,
            GridSize::new(80, 24).unwrap(),
            CellPx { width: 8, height: 16 },
        )
        .unwrap();
        runner.ingest_pty_bytes(restored, b"\r\nSHELL_SAYS_BYE");
        runner.turn += 1;
        runner.feed_replays();
        assert!(runner.sessions[&restored].replay.is_some());
        assert_eq!(runner.sessions[&restored].vt_backlog, b"\r\nSHELL_SAYS_BYE", "the shell's output waits");
        runner.end_session(restored, End::HangUp);
        assert!(runner.sessions[&restored].replay.is_none(), "an ending session stops replaying");
        runner.turn += 1;
        runner.feed_vt_backlogs();
        assert!(cursor_text(&runner, restored).contains("SHELL_SAYS_BYE"));

        // A restored session recording itself takes its first keyframe once replayed, not part way,
        // and a shell that exits during the replay ends only after it.
        let recorded = SessionId::new(64).unwrap();
        let rec2 = tmp.path().join("rec2");
        insert_image_session(&mut runner, recorded, false);
        let writer = apack_wal::WalWriter::open_or_create(
            &rec2,
            [7; 16],
            1_000,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let sess = runner.sessions.get_mut(&recorded).unwrap();
        sess.wal = Some(apack_wal::WalWorker::spawn(writer).unwrap());
        sess.pending_wal_rollover = true;
        sess.replay = restore_machine_from_dir(
            &mut sess.machine,
            &rec,
            &runner.shared.wal_registry,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
            None,
            GridSize::new(90, 24).unwrap(),
            CellPx { width: 8, height: 16 },
        )
        .unwrap();
        sess.reaped_exit = Some((Some(0), None));
        runner.turn += 1;
        runner.feed_replays();
        runner.run_tier2(TimestampMs::from_millis(1));
        let sess = &runner.sessions[&recorded];
        assert!(sess.replay.is_some() && !sess.wal_has_segment, "no keyframe part way through a replay");
        runner.try_reap_session(recorded);
        assert!(runner.sessions.contains_key(&recorded), "the session ended part way through its replay");
        finish_replays(&mut runner);
        assert!(runner.sessions[&recorded].wal_has_segment, "the first keyframe is taken once replayed");
        let machine = &runner.sessions[&recorded].machine;
        assert_eq!(machine.current_size(), GridSize::new(90, 24).unwrap(), "then sized for the new shell");
        assert_eq!((machine.marks_key(), machine.marks_last_seq()), (None, 0), "and given its marks mode");
        runner.try_reap_session(recorded);
        assert!(!runner.sessions.contains_key(&recorded), "once replayed, the exited session ends");
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));
        let rewound = SessionId::new(65).unwrap();
        rewind(&mut runner, rewound, conn, RequestId::from_raw(3), rec2.to_str().unwrap(), None, None);
        finish_replays(&mut runner);
        assert!(cursor_text(&runner, rewound).contains("AFTER_RESIZES"), "{:?}", cursor_text(&runner, rewound));
    }

    /// Audit-7 follow-up (#3, #4, #7, #12, #13):
    /// - Split named-image ST flushes staged probe bytes even when `consumed == 0` (no `debug_assert!`).
    /// - `Wait` with `req_id == 0` (`RequestId::PUSH`) and duplicate `req_id` both release `wait_holds`.
    /// - Upgrading `HangUp -> Kill` after `swept == true` resets `swept = false`.
    /// - `force_drop_session` resolves pending `Wait`s and `fail()` reports in-flight spawn failures.
    /// - `ViewSlotFree` during an active `Seek` replay does not publish a half-replayed frame.
    #[test]
    fn audit7_broker_wait_holds_split_st_upgrade_fail_and_replay_view_slot() {
        let (mut runner, rrx) = make_test_runner();
        let conn = ConnId::new(1).unwrap();
        let sid = SessionId::new(77).unwrap();
        insert_image_session(&mut runner, sid, true);

        // 1. (#4) `Wait` with `req_id == RequestId::PUSH (0)` and duplicate `req_id` release holds.
        let counter = Arc::new(AtomicUsize::new(0));
        let make_hold = || Some(Arc::new(ShardCmdPermit::try_acquire(&counter, 8).unwrap()));
        runner.handle_cmd(
            ShardCmd::Wait {
                session_id: sid,
                conn,
                req_id: RequestId::PUSH,
                condition: apack_proto::types::WaitCondition::Text(String::from("PING")),
                timeout_ms: 5_000,
                hold: make_hold(),
            },
            None,
        );
        runner.handle_cmd(
            ShardCmd::Wait {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(5),
                condition: apack_proto::types::WaitCondition::Text(String::from("PING")),
                timeout_ms: 5_000,
                hold: make_hold(),
            },
            None,
        );
        runner.handle_cmd(
            ShardCmd::Wait {
                session_id: sid,
                conn,
                req_id: RequestId::from_raw(5),
                condition: apack_proto::types::WaitCondition::Text(String::from("OTHER")),
                timeout_ms: 5_000,
                hold: make_hold(),
            },
            None,
        );
        assert_eq!(counter.load(Ordering::SeqCst), 3);
        runner.ingest_pty_bytes(sid, b"PING\r\n");
        while let Ok(ev) = rrx.try_recv() {
            drop(ev);
        }
        assert_eq!(
            counter.load(Ordering::SeqCst),
            1,
            "both req_id==0 and first duplicate req_id==5 holds must be released, leaving only OTHER"
        );
        assert!(
            !runner.sessions[&sid].wait_holds.contains_key(&(conn, RequestId::PUSH)),
            "req_id==0 hold must not leak in wait_holds"
        );
        // A non-Waited/Error CONTROL reply (`BrokerMsg::Ok` via `apply_effects`) sharing `req_id=5`
        // must NOT pop the pending `Wait(req_id=5)` hold.
        runner.apply_effects(
            sid,
            vec![apack_core::session::SessionEffect::Send {
                conn,
                stream_id: apack_proto::types::StreamId::CONTROL,
                attachment: None,
                req_id: RequestId::from_raw(5),
                priority: apack_core::flow::OutboundPriority::Control,
                msg: BrokerMsg::Ok,
            }],
        );
        while rrx.try_recv().is_ok() {}
        assert_eq!(counter.load(Ordering::SeqCst), 1, "BrokerMsg::Ok on CONTROL must not pop Wait hold");

        // 2. (#12a) `force_drop_session` seals the WAL strictly before resolving pending `Wait`s
        //    and releases their holds.
        let tmp_drop = tempfile::tempdir().unwrap();
        let drop_rec_dir = tmp_drop.path().join("force_drop_wal");
        let drop_writer = apack_wal::WalWriter::open_or_create(
            &drop_rec_dir,
            [7; 16],
            1,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let drop_kf =
            super::super::replay::capture_keyframe(&runner.sessions[&sid].machine, &runner.shared.engine_abi_hash);
        let drop_wal = apack_wal::WalWorker::spawn(drop_writer).unwrap();
        assert!(drop_wal.start_segment(1_000, drop_kf));
        runner.sessions.get_mut(&sid).unwrap().wal = Some(drop_wal);
        runner.sessions.get_mut(&sid).unwrap().wal_has_segment = true;
        runner.force_drop_session(sid);
        let mut saw_waited = false;
        while let Ok(ev) = rrx.try_recv() {
            if let ReactorEvent::SendMsg { msg: BrokerMsg::Waited { .. }, .. } = ev {
                saw_waited = true;
            }
        }
        assert!(saw_waited, "force_drop_session must resolve pending Waiters");
        assert_eq!(counter.load(Ordering::SeqCst), 0, "force_drop_session must release remaining wait hold");
        assert!(!runner.sessions.contains_key(&sid), "force_drop_session must remove session");
        let drop_reader = apack_wal::WalReader::open(&drop_rec_dir, &runner.shared.wal_registry).unwrap();
        assert!(drop_reader.segments()[0].sealed, "force_drop_session must seal WAL before resolving Wait");

        // 3. (#3) Split named-image ST (`\x1b\\` in second chunk -> `consumed == 0`) must flush
        //    staged probe bytes so `begin_whole_wal_batch()` never hits `debug_assert!`.
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("split_st");
        let sid_img = SessionId::new(78).unwrap();
        insert_image_session(&mut runner, sid_img, true);
        let writer = apack_wal::WalWriter::open_or_create(
            &rec_dir,
            [9; 16],
            1,
            WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        runner.sessions.get_mut(&sid_img).unwrap().wal = Some(apack_wal::WalWorker::spawn(writer).unwrap());
        runner.sessions.get_mut(&sid_img).unwrap().wal_has_segment = true;
        runner.ingest_pty_bytes(sid_img, b"\x1b_Ga=T,f=32,s=1,v=1,i=7,t=f;L2E=");
        runner.ingest_pty_bytes(sid_img, b"\x1b\\");
        assert!(
            !runner.sessions[&sid_img].wal_stage.has_chunks(),
            "wal_stage must be flushed even when split ST returns consumed == 0"
        );
        runner.sessions.get_mut(&sid_img).unwrap().begin_whole_wal_batch();

        // 4. (#7) Upgrading `HangUp -> Kill` clears `swept` and restarts the grace, whether or not the
        //    hang-up's own grace had run out.
        let sid_end = SessionId::new(79).unwrap();
        insert_image_session(&mut runner, sid_end, false);
        runner.end_session(sid_end, End::HangUp);
        {
            let ending = runner.sessions.get_mut(&sid_end).unwrap().ending.as_mut().unwrap();
            ending.swept = Some(Instant::now());
            ending.since = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        }
        runner.end_session(sid_end, End::Kill);
        let ending = runner.sessions[&sid_end].ending.as_ref().unwrap();
        assert_eq!(ending.end, End::Kill);
        assert!(ending.swept.is_none(), "upgrading HangUp to Kill must clear swept so End::Kill sweeps members");
        assert!(
            ending.since.elapsed() < Duration::from_secs(2),
            "post-sweep HangUp -> Kill upgrade must restart grace clock (elapsed {:?})",
            ending.since.elapsed()
        );
        let sid_mid = SessionId::new(81).unwrap();
        insert_image_session(&mut runner, sid_mid, false);
        runner.end_session(sid_mid, End::HangUp);
        let earlier = Instant::now().checked_sub(Duration::from_secs(2)).unwrap();
        runner.sessions.get_mut(&sid_mid).unwrap().ending.as_mut().unwrap().since = earlier;
        runner.end_session(sid_mid, End::Kill);
        let mid_ending = runner.sessions[&sid_mid].ending.as_ref().unwrap();
        assert_eq!(mid_ending.end, End::Kill);
        assert!(mid_ending.since > earlier, "what a hang-up spared is given the whole grace from the kill");

        // 5. (#13) `ViewSlotFree` during active replay must not publish a half-replayed frame.
        let sid_rep = SessionId::new(80).unwrap();
        insert_image_session(&mut runner, sid_rep, false);
        let att = StreamAttachmentId::new(1).unwrap();
        let stream_id = NonZeroStreamId::new(1).unwrap();
        runner.handle_attach(
            sid_rep,
            conn,
            RequestId::from_raw(10),
            stream_id,
            att,
            apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::VIEW).unwrap(),
            None,
            false,
            None,
        );
        while rrx.try_recv().is_ok() {}
        let kf =
            super::super::replay::capture_keyframe(&runner.sessions[&sid_rep].machine, &runner.shared.engine_abi_hash);
        let fresh_engine = GhosttyEngine::new(GhosttyConfig::new(GridSize::new(20, 4).unwrap())).unwrap();
        let slice = apack_wal::SeekSlice {
            segment_id: 1,
            keyframe_at_ms: 1,
            keyframe: kf,
            tail_records: vec![apack_wal::TimedRecord {
                at_ms: 2,
                record: apack_wal::WalRecord::Output(b"REPLAYING".to_vec()),
            }],
        };
        let mut fx = Vec::new();
        runner.sessions.get_mut(&sid_rep).unwrap().install_restored_engine(fresh_engine, slice, None, false, &mut fx);
        while rrx.try_recv().is_ok() {}
        runner.handle_cmd(
            ShardCmd::ViewSlotFree { session_id: sid_rep, conn, stream_id, attachment_id: att, force_full_sync: false },
            None,
        );
        let mut published_mid_replay = false;
        while let Ok(ev) = rrx.try_recv() {
            if matches!(ev, ReactorEvent::PublishFrame { .. }) {
                published_mid_replay = true;
            }
        }
        assert!(!published_mid_replay, "ViewSlotFree must not publish a frame while replay is active");
        assert!(runner.sessions[&sid_rep].view_slot_free.contains(&att));

        // 6. (#12b) `fail()` while a `Spawn` is handled emits `SpawnOrRewindFailed` + error reply.
        let session_id = SessionId::new(82).unwrap();
        runner.handling = Some((Owed::Start { session_id, conn, req_id: RequestId::from_raw(99) }, None));
        runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
        runner.fail();
        let mut saw_spawn_failed = false;
        let mut saw_err = false;
        while let Ok(ev) = rrx.try_recv() {
            match ev {
                ReactorEvent::SpawnOrRewindFailed { session } => saw_spawn_failed |= session == session_id,
                ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { .. }, .. }
                    if req_id == RequestId::from_raw(99) =>
                {
                    saw_err = true;
                }
                _ => {}
            }
        }
        assert!(saw_spawn_failed && saw_err, "fail() must unblock in-flight Spawn/Rewind");
    }

    #[test]
    fn audit8_slice2_reaped_exit_unpause_draining_shed_fg_cap_paced_image_fail_and_l4() {
        // 1. H3: `reaped_exit` overrides flow-control pauses so `vt_backlog` always drains!
        let (mut runner, rrx) = make_test_runner();
        let sid_h3 = SessionId::new(101).unwrap();
        insert_image_session(&mut runner, sid_h3, false);
        {
            let sess = runner.sessions.get_mut(&sid_h3).unwrap();
            sess.paused_by_stream = true;
            sess.paused_by_raw_flow = true;
            sess.vt_backlog = b"FINAL_BACKLOG".to_vec();
            sess.reaped_exit = Some((Some(0), None));
            assert!(!sess.is_pty_paused(), "H3: reaped_exit must override flow-control pauses");
        }
        runner.try_reap_session(sid_h3);
        assert!(runner.sessions.contains_key(&sid_h3), "must wait until vt_backlog drains");
        assert!(!runner.sessions[&sid_h3].paused_by_stream);
        assert!(!runner.sessions[&sid_h3].paused_by_raw_flow);
        runner.turn += 1;
        runner.feed_vt_backlogs();
        assert!(runner.sessions[&sid_h3].vt_backlog.is_empty());
        assert!(cursor_text(&runner, sid_h3).contains("FINAL_BACKLOG"));
        runner.try_reap_session(sid_h3);
        assert!(!runner.sessions.contains_key(&sid_h3), "H3: session must finish once backlog drained");

        // 2. H4: Draining-exit session sheds excess raw output & non-terminal push events once
        //    watermark would be exceeded, never pausing healthy siblings, while delivering Exited!
        let sid_drain = SessionId::new(102).unwrap();
        let sid_sib = SessionId::new(103).unwrap();
        insert_image_session(&mut runner, sid_drain, false);
        insert_image_session(&mut runner, sid_sib, false);
        let conn = ConnId::new(1).unwrap();
        let st1 = NonZeroStreamId::new(1).unwrap();
        let att1 = StreamAttachmentId::new(1).unwrap();
        runner.handle_attach(
            sid_drain,
            conn,
            RequestId::from_raw(1),
            st1,
            att1,
            apack_proto::types::SubFlags::from_bits(
                apack_proto::types::SubFlags::RAW_OUTPUT | apack_proto::types::SubFlags::EVENTS,
            )
            .unwrap(),
            None,
            false,
            None,
        );
        while rrx.try_recv().is_ok() {}
        runner.sessions.get_mut(&sid_drain).unwrap().ending = Some(Ending::new(End::HangUp, Instant::now()));
        let chunk = vec![b'X'; 512 * 1024];
        for _ in 0..32 {
            runner.publish_pty_output(sid_drain, &chunk);
        }
        // Hold credits from reactor_rx so in-flight counter stays loaded.
        let mut raw_events = Vec::new();
        while let Ok(ev) = rrx.try_recv() {
            raw_events.push(ev);
        }
        assert!(
            runner.pty_inflight.load(Ordering::Acquire) <= super::super::protocol::PTY_INFLIGHT_SESSION_HIGH_WATER,
            "H4: draining session must shed excess raw output before blowing inflight high-water"
        );
        assert!(raw_events.len() < 32, "H4: excess raw chunks must have been shed");
        assert!(!runner.sessions[&sid_sib].paused_by_pty_inflight, "H4: sibling must not be paused");
        // Terminal `Exited` must STILL be delivered even when inflight is at high water!
        runner.finish_and_remove_session(sid_drain, Some(0), None);
        let mut saw_exited = false;
        while let Ok(ev) = rrx.try_recv() {
            if matches!(ev, ReactorEvent::PushEvent { msg: BrokerMsg::Exited { .. }, .. }) {
                saw_exited = true;
            }
        }
        assert!(saw_exited, "H4: terminal BrokerMsg::Exited must never be shed");
        drop(raw_events);

        // 3. H5: Spamming 600 unique OSC 7501 IDs while fg_inflight holds `sid_sib` keeps
        //    `fg_pending` O(sessions) and dispatches <= MAX_STATUSES live entries!
        let (fg_tx, fg_rx) = mpsc::sync_channel::<FgVerifyReq>(4);
        runner.fg_tx = Some(fg_tx);
        runner.fg_inflight.insert(sid_sib);
        for i in 0..600 {
            let seq = format!("\x1b]7501;id=spam-{i}:state=working:app=tool\x07");
            runner.ingest_pty_bytes(sid_sib, seq.as_bytes());
        }
        assert_eq!(runner.fg_pending.len(), 1, "H5: fg_pending stores only SessionId");
        runner
            .handle_cmd(ShardCmd::ForegroundVerified { session_id: sid_sib, results: vec![], from_worker: true }, None);
        let req = fg_rx.try_recv().expect("H5: batched live statuses dispatched");
        assert!(
            req.items.len() <= apack_proto::MAX_STATUSES,
            "H5: dispatched batch must be bounded by MAX_STATUSES, got {}",
            req.items.len()
        );
        runner.fg_tx = None;

        // 4. M4: Named-source `t=f` load installs `pending_image_feed` in Tier 0 and feeds
        //    incrementally in Tier 1 under `VtBudget`; `end_session` mid-feed cancels cleanly!
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("m4.rgba");
        // 8 MiB raw RGBA (~10.7 MiB base64) -> spans multiple 4 ms VT-budget turns!
        std::fs::write(&img, vec![0x33u8; 1024 * 2048 * 4]).unwrap();
        let b64 = String::from_utf8(encoded(img.to_string_lossy().as_bytes())).unwrap();
        let sid_m4 = SessionId::new(104).unwrap();
        insert_image_session(&mut runner, sid_m4, true);
        let apc = format!("\x1b_Ga=T,f=32,s=1024,v=2048,i=9,t=f,q=2;{b64}\x1b\\M4_TAIL");
        runner.ingest_pty_bytes(sid_m4, apc.as_bytes());
        let dl = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl {
            runner.drain_mailbox();
            if runner.sessions[&sid_m4].pending_image.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(
            runner.sessions[&sid_m4].pending_image_feed.is_some(),
            "M4: Tier 0 ImageSourceLoaded must queue pending_image_feed instead of blocking synchronously"
        );
        assert!(runner.sessions[&sid_m4].is_pty_paused(), "M4: PTY stays paused while pending_image_feed is active");
        assert_eq!(runner.compute_wait_timeout(crate::now_monotonic_ms()), Duration::ZERO);
        // Natural exit while `pending_image_feed.is_some()` (and `pending_image.is_none()`) must defer!
        runner.sessions.get_mut(&sid_m4).unwrap().reaped_exit = Some((Some(0), None));
        runner.try_reap_session(sid_m4);
        assert!(
            runner.sessions.contains_key(&sid_m4),
            "M4: try_reap_session must defer while pending_image_feed is active"
        );
        runner.sessions.get_mut(&sid_m4).unwrap().reaped_exit = None;
        // Feed one Tier-1 turn: must spend the 4 ms VT budget and pause mid-image (never feeding all 10.7 MiB at once)!
        runner.turn += 1;
        runner.feed_pending_images();
        assert!(
            runner.sessions[&sid_m4].vt_budget.exhausted(runner.turn),
            "M4: 8 MiB image must exhaust one 4 ms VT-budget turn"
        );
        assert!(
            runner.sessions[&sid_m4].pending_image_feed.is_some(),
            "M4: large image must pause mid-feed after exhausting VT budget"
        );
        runner.end_session(sid_m4, End::HangUp);
        assert!(runner.sessions[&sid_m4].pending_image_feed.is_none());
        assert!(
            !runner.sessions[&sid_m4].pending_wal_rollover,
            "M4: WAL-less end_session must not set pending_wal_rollover"
        );
        assert!(runner.sessions[&sid_m4].machine.vt().at_ground(), "M4: end_session mid-feed must send CAN");

        // Single-chunk 100 KiB `t=f` (~133 KiB base64 = 33 x 4 KiB slices): verify `pace_with`
        // charges every non-zero slice (`slices() >= 10`, vs `1` if `fed != 0` were inverted).
        let img_small = dir.path().join("m4-small.rgba");
        std::fs::write(&img_small, vec![0x44u8; 256 * 100 * 4]).unwrap();
        let b64_small = String::from_utf8(encoded(img_small.to_string_lossy().as_bytes())).unwrap();
        let sid_m4s = SessionId::new(107).unwrap();
        insert_image_session(&mut runner, sid_m4s, true);
        let apc_small = format!("\x1b_Ga=T,f=32,s=256,v=100,i=10,t=f,q=2;{b64_small}\x1b\\");
        runner.ingest_pty_bytes(sid_m4s, apc_small.as_bytes());
        let dl_s = Instant::now() + Duration::from_secs(5);
        while Instant::now() < dl_s {
            runner.drain_mailbox();
            if runner.sessions[&sid_m4s].pending_image.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let mut slices = 0;
        while runner.sessions[&sid_m4s].pending_image_feed.is_some() {
            runner.turn += 1;
            runner.feed_pending_images();
            slices += runner.sessions[&sid_m4s].vt_budget.slices();
        }
        assert!(slices >= 10, "M4: single-chunk 133 KiB base64 body must charge >= 10 slices, got {slices}");

        // 5. L4: Held connections waiting on a replaying session must NOT consume MAX_CLIENT_CMDS_PER_TURN!
        let sid_rep = SessionId::new(105).unwrap();
        insert_image_session(&mut runner, sid_rep, false);
        let kf =
            super::super::replay::capture_keyframe(&runner.sessions[&sid_rep].machine, &runner.shared.engine_abi_hash);
        let fresh_engine = GhosttyEngine::new(GhosttyConfig::new(GridSize::new(20, 4).unwrap())).unwrap();
        let slice = apack_wal::SeekSlice {
            segment_id: 1,
            keyframe_at_ms: 1,
            keyframe: kf,
            tail_records: vec![apack_wal::TimedRecord {
                at_ms: 2,
                record: apack_wal::WalRecord::Output(b"REPLAY".to_vec()),
            }],
        };
        runner.sessions.get_mut(&sid_rep).unwrap().install_restored_engine(
            fresh_engine,
            slice,
            None,
            false,
            &mut Vec::new(),
        );
        {
            let mut mb = runner.mailbox.lock().unwrap();
            for i in 1..=(super::super::MAX_CLIENT_CMDS_PER_TURN as u64 + 4) {
                let c = ConnId::new(100 + i).unwrap();
                mb.push_back(
                    ShardCmd::StreamMsg {
                        session_id: sid_rep,
                        conn: c,
                        stream_id: NonZeroStreamId::new(1).unwrap(),
                        attachment_id: StreamAttachmentId::new(1).unwrap(),
                        req_id: RequestId::from_raw(1),
                        msg: apack_proto::messages::ClientMsg::Commands,
                    },
                    None,
                );
            }
            let free_conn = ConnId::new(999).unwrap();
            mb.push_back(
                ShardCmd::SetKept { session_id: sid_sib, conn: free_conn, req_id: RequestId::from_raw(77), kept: true },
                None,
            );
        }
        while rrx.try_recv().is_ok() {}
        runner.drain_mailbox();
        let mut ran_free = false;
        while let Ok(ev) = rrx.try_recv() {
            if matches!(ev, ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Ok, .. } if req_id == RequestId::from_raw(77))
            {
                ran_free = true;
            }
        }
        assert!(ran_free, "L4: held connections must not starve an unheld client command");

        // 6. M5: `fail()` while handling a `ListSessions` emits an empty `SessionListPart` and cleans up rewound ones!
        let sid_rew = SessionId::new(106).unwrap();
        insert_image_session(&mut runner, sid_rew, false);
        runner.sessions.get_mut(&sid_rew).unwrap().rewound = true;
        runner.handling = Some((Owed::List { list_id: 555 }, None));
        runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
        while rrx.try_recv().is_ok() {}
        runner.fail();
        let mut saw_list_part = false;
        while let Ok(ev) = rrx.try_recv() {
            if matches!(ev, ReactorEvent::SessionListPart { list_id: 555, ref sessions, .. } if sessions.is_empty()) {
                saw_list_part = true;
            }
        }
        assert!(saw_list_part, "M5: fail() must answer the list so PendingList never hangs");
    }

    #[cfg(unix)]
    #[test]
    fn pr143_force_drop_session_sighups_background_session_pgrp_but_not_setsid() {
        let tmp = tempfile::tempdir().unwrap();
        let bg_marker = tmp.path().join("bg_hup");
        let bg_ready = tmp.path().join("bg_ready");
        let sid_marker = tmp.path().join("sid_hup");
        let sid_pid_file = tmp.path().join("sid_pid");

        let (mut runner, _rrx) = make_test_runner();
        let sid = SessionId::new(143).unwrap();
        let script = format!(
            "use POSIX; \
             my $bg = fork(); \
             if ($bg == 0) {{ \
               POSIX::setpgid(0, 0); \
               $SIG{{HUP}} = sub {{ open my $f, '>', '{}'; print $f 'HUP'; close $f; exit 0; }}; \
               open my $r, '>', '{}'; print $r $$; close $r; \
               sleep 30; exit 0; \
             }} \
             my $sd = fork(); \
             if ($sd == 0) {{ \
               POSIX::setsid(); \
               $SIG{{HUP}} = sub {{ open my $f, '>', '{}'; print $f 'HUP'; close $f; exit 0; }}; \
               open my $p, '>', '{}'; print $p $$; close $p; \
               sleep 30; exit 0; \
             }} \
             sleep 30;",
            bg_marker.display(),
            bg_ready.display(),
            sid_marker.display(),
            sid_pid_file.display()
        );
        runner.handle_cmd(
            ShardCmd::Spawn {
                session_id: sid,
                conn: ConnId::new(1).unwrap(),
                req_id: RequestId::from_raw(1),
                spec: Box::new(apack_proto::messages::SpawnSpec {
                    argv: vec!["perl".into(), "-e".into(), script],
                    cwd: None,
                    env: Vec::new(),
                    size: GridSize::new(80, 24).unwrap(),
                    cell_px: CellPx::default(),
                    scrollback_limit: 10,
                    marks_key: None,
                    resize_policy: ResizePolicy::LatestActive,
                    record_dir: None,
                    restore_from: None,
                    image_files: false,
                    kept: false,
                }),
            },
            None,
        );
        finish_openings(&mut runner);
        assert!(runner.sessions.contains_key(&sid));

        let read_pid =
            |path: &std::path::Path| -> Option<u32> { std::fs::read_to_string(path).ok()?.trim().parse::<u32>().ok() };
        let wait_dl = Instant::now() + Duration::from_secs(5);
        let (mut bg_pid, mut sid_pid) = (None, None);
        while (bg_pid.is_none() || sid_pid.is_none()) && Instant::now() < wait_dl {
            bg_pid = bg_pid.or_else(|| read_pid(&bg_ready));
            sid_pid = sid_pid.or_else(|| read_pid(&sid_pid_file));
            if bg_pid.is_none() || sid_pid.is_none() {
                std::thread::sleep(Duration::from_millis(15));
            }
        }
        let bg_pid = bg_pid.expect("bg helper child must write PID before force_drop_session");
        let sid_pid = sid_pid.expect("setsid helper child must write PID before force_drop_session");

        runner.force_drop_session(sid);

        let hup_dl = Instant::now() + Duration::from_secs(3);
        while !bg_marker.exists() && Instant::now() < hup_dl {
            std::thread::sleep(Duration::from_millis(15));
        }
        let bg_got_hup = bg_marker.exists();
        let sid_got_hup = sid_marker.exists();

        // Clean up both helper processes unconditionally so zero processes leak.
        let _ = apack_os::signal::deliver_signal(
            bg_pid,
            apack_proto::types::SignalKind::Kill,
            apack_proto::types::SignalScope::Leader,
        );
        let _ = apack_os::signal::deliver_signal(
            sid_pid,
            apack_proto::types::SignalKind::Kill,
            apack_proto::types::SignalScope::Leader,
        );

        assert!(bg_got_hup, "force_drop_session must SIGHUP background process group in the same PTY session");
        assert!(!sid_got_hup, "force_drop_session HangUp must NOT SIGHUP setsid() descendants outside the PTY session");
    }

    #[test]
    fn audit9_b3_m4_m5_m6_l4_exit_tail_query_split_st_restore_ground_rewound_ro_and_wal_retry() {
        use apack_core::session::{SessionMachine, StreamAttachmentId};
        use apack_core::time::{TimestampMs, WallMs};
        use apack_proto::types::{
            CellPos, CellSpan, ImageEncoding, KeyAction, KeyInput, NonZeroStreamId, PointerAction, PointerInput,
        };
        use apack_wal::WalWorker;

        // 1. M4: `leading_st_len` handles full 7-bit ST, C1 ST, and split leading ESC.
        assert_eq!(super::super::images::leading_st_len(b"\x1b\\rest"), 2);
        assert_eq!(super::super::images::leading_st_len(b"\x9crest"), 1);
        assert_eq!(super::super::images::leading_st_len(b"\x1b"), 1);
        assert_eq!(super::super::images::leading_st_len(b"\x1b[31m"), 1);
        assert_eq!(super::super::images::leading_st_len(b"plain"), 0);

        // M4 end-to-end (Review #22): `a=q` with split `\x1b` / `\\` and a >4 KiB payload closes
        // APC inside `feed_pending_images` (before `set_kitty_command_bytes(None)` and inside the
        // whole WAL batch) so reverting `images.rs:119` (`st_len` on `is_query`) fails immediately!
        let tmp = tempfile::tempdir().unwrap();
        let ok_file = tmp.path().join("q.rgba");
        // 64×64 RGBA = 16 KiB raw (> 4 KiB default Kitty APC cap) so `set_kitty_command_bytes`
        // must remain active through the closing `\x1b` inside `PendingImageFeed.st`.
        std::fs::write(&ok_file, vec![255u8; 64 * 64 * 4]).unwrap();
        let b64_ok = String::from_utf8(encoded(ok_file.to_string_lossy().as_bytes())).unwrap();
        let (mut runner, _rx) = make_test_runner();
        let sid_q = SessionId::new(201).unwrap();
        insert_image_session(&mut runner, sid_q, true);
        let q_wal_dir = tmp.path().join("m4_query_wal");
        record_session(&mut runner, sid_q, &q_wal_dir, WalConfig::default());
        let first_half = format!("\x1b_Ga=q,f=32,s=64,v=64,i=42,t=f;{b64_ok}\x1b");
        runner.ingest_pty_bytes(sid_q, first_half.as_bytes());
        wait_and_drain_image(&mut runner, sid_q);
        // Assert BEFORE feeding trailing `\\` that `feed_pending_images` already fed & WAL-recorded
        // the closing `\x1b` inside `PendingImageFeed.st` (whole batch, while `set_kitty_command_bytes`
        // was still raised above 4 KiB) and emitted `;OK\x1b\\` immediately!
        let mut reply_before_backslash = Vec::new();
        runner.sessions[&sid_q].machine.peek_pty_write(4096, &mut reply_before_backslash);
        assert!(
            String::from_utf8_lossy(&reply_before_backslash).contains(";OK\x1b\\"),
            "split ST >4 KiB a=q must emit OK reply inside feed_pending_images: {:?}",
            String::from_utf8_lossy(&reply_before_backslash)
        );
        runner.sessions[&sid_q].wal.as_ref().unwrap().flush_barrier().unwrap();
        let seg_records = apack_wal::WalReader::open(&q_wal_dir, &RecordingRegistry::new())
            .unwrap()
            .latest_segment_records()
            .unwrap()
            .unwrap()
            .tail_records;
        let has_batched_st = seg_records.iter().any(|r| {
            matches!(&r.record, apack_wal::WalRecord::Output(bytes)
                if bytes.len() > 4096 && bytes.ends_with(b"\x1b"))
        });
        assert!(has_batched_st, "M4: WAL whole-batch for >4 KiB a=q must include its closing ESC ST");
        // Feed the trailing `\\` in the next read (fresh turn so unoptimized builds don't defer to vt_backlog):
        runner.turn += 1;
        runner.ingest_pty_bytes(sid_q, b"\\AFTER_Q");
        assert!(runner.sessions[&sid_q].machine.vt().at_ground(), "split ST query must return to ground");
        assert!(cursor_text(&runner, sid_q).contains("AFTER_Q"));

        // 2. M5: Restoring from a recording ending inside an unclosed APC into a live session
        //    injects CAN so the new live shell starts at ground and renders output normally.
        let rec_dir = tmp.path().join("unclosed_apc");
        let sid_rec = SessionId::new(202).unwrap();
        insert_image_session(&mut runner, sid_rec, false);
        record_session(&mut runner, sid_rec, &rec_dir, WalConfig::default());
        runner.ingest_pty_bytes(sid_rec, b"BEFORE\r\n\x1b_Gunclosed_apc_body");
        assert!(!runner.sessions[&sid_rec].machine.vt().at_ground());
        runner.finish_and_remove_session(sid_rec, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));

        let sid_live = SessionId::new(203).unwrap();
        let size = GridSize::new(80, 24).unwrap();
        let mut cfg = apack_vt_ghostty::GhosttyConfig::new(size);
        cfg.image_store = Some(Arc::clone(&runner.shared.image_store));
        let engine = apack_vt_ghostty::GhosttyEngine::new(cfg).unwrap();
        let mut machine =
            SessionMachine::new(sid_live, engine, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
        let pending = restore_machine_from_dir(
            &mut machine,
            &rec_dir,
            &runner.shared.wal_registry,
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            100,
            None,
            size,
            CellPx::default(),
        )
        .expect("restore_machine_from_dir")
        .expect("pending replay");
        let mut fx = Vec::new();
        let mut sess_live = LiveSession {
            machine,
            pty: None,
            child: None,
            killer: None,
            tree: None,
            pid: None,
            kept: false,
            rewound: false,
            created_ms: 0,
            wal: None,
            wal_has_segment: false,
            wal_stage: Default::default(),
            pending_wal_rollover: false,
            wal_images_gen: 0,
            wal_written_blobs: HashMap::new(),
            wal_blob_retry_needed: false,
            wal_keyframe: Default::default(),
            rewind_reader: None,
            rewind_at_ms: 0,
            last_activity: Instant::now(),
            compressed_idle: false,
            paused_by_stream: false,
            paused_by_raw_flow: false,
            paused_by_pty_inflight: false,
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            ending: None,
            view_slot_free: HashSet::new(),
            raw: Default::default(),
            image_scanner: None,
            image_worker: None,
            image_ticket: 0,
            pending_image: None,
            pending_image_feed: None,
            pending_image_tail: Vec::new(),
            reaped_exit: None,
            tail_drained: false,
            exit_drain: None,
            wait_holds: HashMap::new(),
            vt_budget: super::super::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay: Some(pending),
        };
        let mut turn = 1u64;
        while !super::super::replay::feed_replay(&mut sess_live, turn, &mut fx) {
            turn += 1;
        }
        assert!(
            sess_live.machine.vt().at_ground(),
            "restored live session must be returned to ground even if recording ended inside APC"
        );
        sess_live.machine.on_pty_output(
            b"LIVE_SHELL_OK",
            TimestampMs::from_millis(10),
            WallMs::from_millis(10),
            &mut fx,
        );
        let span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 23, col: 79 } };
        assert!(sess_live.machine.vt().text_of(span, 4096).contains("LIVE_SHELL_OK"));

        // 3. M6: `is_mutating_stream_msg` classifies all 9 mutating commands and rejects them on rewound sessions.
        let mutating = [
            ClientMsg::ExplicitResize { size: GridSize::new(40, 10).unwrap(), cell_px: CellPx::default() },
            ClientMsg::Key(KeyInput {
                code: String::from("Enter"),
                action: KeyAction::Press,
                modifiers: 0,
                text: String::new(),
                unshifted_codepoint: 0,
                composed: false,
            }),
            ClientMsg::Text { text: String::from("hi") },
            ClientMsg::Pointer(PointerInput {
                action: PointerAction::Motion,
                button: 255,
                modifiers: 0,
                x_px: 0,
                y_px: 0,
                cell_px: CellPx::default(),
            }),
            ClientMsg::Focus { focused: true },
            ClientMsg::Paste { text: String::from("p"), allow_unsafe: false },
            ClientMsg::Write { data: vec![b'a'] },
            ClientMsg::Pause,
            ClientMsg::Resume,
        ];
        for m in &mutating {
            assert!(super::super::is_mutating_stream_msg(m), "expected mutating: {m:?}");
        }
        assert!(!super::super::is_mutating_stream_msg(&ClientMsg::Images));
        assert!(!super::super::is_mutating_stream_msg(&ClientMsg::Commands));

        let (mut r_ro, rx_ro) = make_test_runner();
        let sid_ro = SessionId::new(204).unwrap();
        insert_image_session(&mut r_ro, sid_ro, false);
        r_ro.sessions.get_mut(&sid_ro).unwrap().rewound = true;
        let conn_ro = ConnId::new(1).unwrap();
        let stream_ro = NonZeroStreamId::new(1).unwrap();
        let att_ro = StreamAttachmentId::new(1).unwrap();
        r_ro.handle_cmd(
            ShardCmd::StreamMsg {
                session_id: sid_ro,
                conn: conn_ro,
                stream_id: stream_ro,
                attachment_id: att_ro,
                req_id: RequestId::from_raw(77),
                msg: ClientMsg::ExplicitResize { size: GridSize::new(20, 5).unwrap(), cell_px: CellPx::default() },
            },
            None,
        );
        let mut saw_malformed = false;
        while let Ok(ev) = rx_ro.try_recv() {
            if let ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { code: ErrorCode::Malformed, .. }, .. } = ev
                && req_id == RequestId::from_raw(77)
            {
                saw_malformed = true;
            }
        }
        assert!(saw_malformed, "rewound session must reject ExplicitResize with ErrorCode::Malformed");
        assert_eq!(r_ro.sessions[&sid_ro].machine.vt().meta().size, GridSize::new(80, 24).unwrap());

        // 4. B3: `may_read_pty` returns `false` once `reaped_exit` or `tail_drained` is set.
        let s_b3 = r_ro.sessions.get_mut(&sid_ro).unwrap();
        assert!(s_b3.may_read_pty(1));
        s_b3.reaped_exit = Some((Some(0), None));
        assert!(!s_b3.may_read_pty(1), "may_read_pty must be false when reaped_exit is latched");
        s_b3.reaped_exit = None;
        s_b3.tail_drained = true;
        assert!(!s_b3.may_read_pty(1), "may_read_pty must be false after tail_drained");

        // 5. L4 & Review #6: Exact refused-blob tracking + async refusal/eviction recovery in shard!
        //    Reproduces the exact race: A (20 KiB) placed, B (20 KiB) placed (exceeds 32 KiB cap ->
        //    refused asynchronously), A deleted before worker finishes -> B MUST still be persisted
        //    into `<dir>/blobs/` on subsequent sync/close instead of being permanently dropped!
        let wal_dir = tmp.path().join("l4_wal");
        let cfg = WalConfig {
            segment_target_bytes: 4096,
            budget_bytes: 64 * 1024, // live_blob_cap = 32 KiB
            max_backlog_bytes: 1 << 20,
            max_non_ground_bytes: 1 << 20,
        };
        let writer = apack_wal::WalWriter::open_or_create(&wal_dir, [9; 16], 1, cfg, RecordingRegistry::new()).unwrap();
        let handle = WalWorker::spawn(writer).unwrap();
        assert_eq!(handle.take_refused_live_blobs(), apack_wal::RefusedLiveBlobs::Hashes(Vec::new()));
        assert!(!handle.take_live_blob_headroom_freed());
        let blob_a = vec![1u8; 24 * 1024];
        let blob_b = vec![2u8; 24 * 1024];
        let hash_b = apack_wal::blobs::hash_blob(&blob_b);
        let _ = handle.write_blob(ImageEncoding::Png, blob_a);
        let _ = handle.write_blob(ImageEncoding::Png, blob_b);
        handle.flush_barrier().unwrap();
        assert_eq!(
            handle.take_refused_live_blobs(),
            apack_wal::RefusedLiveBlobs::Hashes(vec![hash_b]),
            "LIVE_BLOB_REFUSAL must report ONLY the exact refused blob hash"
        );
        assert_eq!(
            handle.take_refused_live_blobs(),
            apack_wal::RefusedLiveBlobs::Hashes(Vec::new()),
            "take_refused_live_blobs() must drain atomically"
        );
        // Evicting A via set_live_blobs({B}) frees headroom and sets take_live_blob_headroom_freed().
        assert!(handle.set_live_blobs([hash_b]));
        handle.flush_barrier().unwrap();
        assert!(
            handle.take_live_blob_headroom_freed(),
            "evicting departing blob via retain_live_blobs must signal headroom_freed"
        );
        assert!(!handle.take_live_blob_headroom_freed());
        drop(handle);

        // End-to-end shard test: place two incompressible Kitty images A & B (> 16 KiB each,
        // budget_bytes = 64 KiB -> live_blob_cap = 32 KiB). Use `segment_target_bytes: 256 KiB`
        // so ingesting A + B does not trigger an asynchronous auto-rollover before our explicit
        // rollover / close assertions.
        // Case A: A is pinned by Segment 1's active keyframe; B is refused against Segment 1;
        // A is deleted; rollover (via `run_tier2`) AND `close_session_wal` MUST persist B after
        // sealing Segment 1 so Segment 2 never references a missing blob (#7, #21)!
        let shard_cfg = WalConfig { segment_target_bytes: 256 * 1024, ..cfg };
        let l4_shard_dir = tmp.path().join("l4_shard_wal");
        let sid_l4 = SessionId::new(209).unwrap();
        insert_image_session(&mut runner, sid_l4, false);
        record_session(&mut runner, sid_l4, &l4_shard_dir, shard_cfg);
        let make_noisy_rgba = |seed: u32| -> Vec<u8> {
            let mut s = seed;
            let mut px = vec![0u8; 80 * 80 * 4]; // 25.6 KiB raw -> ~20+ KiB incompressible PNG
            for chunk in px.as_chunks_mut::<4>().0 {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                chunk[0] = (s >> 24) as u8;
                chunk[1] = (s >> 16) as u8;
                chunk[2] = (s >> 8) as u8;
                chunk[3] = 255;
            }
            px
        };
        let b64_a = String::from_utf8(encoded(&make_noisy_rgba(11))).unwrap();
        let b64_b = String::from_utf8(encoded(&make_noisy_rgba(22))).unwrap();
        let ingest_all = |runner: &mut ShardRunner, sid: SessionId, bytes: &[u8]| {
            runner.turn = runner.turn.wrapping_add(1);
            runner.ingest_pty_bytes(sid, bytes);
            while !runner.sessions[&sid].vt_backlog.is_empty() {
                runner.turn = runner.turn.wrapping_add(1);
                runner.feed_vt_backlogs();
            }
        };
        let cmd_a = format!("\x1b_Ga=T,f=32,s=80,v=80,i=1,p=1,q=2,C=1;{b64_a}\x1b\\");
        let cmd_b = format!("\x1b_Ga=T,f=32,s=80,v=80,i=2,p=1,q=2,C=1;{b64_b}\x1b\\");
        ingest_all(&mut runner, sid_l4, cmd_a.as_bytes());
        // Force Segment 1 to commit with keyframe pinning A (`active.referenced_blobs = {A}`).
        runner.sessions.get_mut(&sid_l4).unwrap().pending_wal_rollover = true;
        runner.run_tier2(crate::now_monotonic_ms());
        runner.sessions[&sid_l4].wal.as_ref().unwrap().flush_barrier().unwrap();
        // Place B (refused against Segment 1's active keyframe {A}), then delete A.
        ingest_all(&mut runner, sid_l4, cmd_b.as_bytes());
        runner.sessions[&sid_l4].wal.as_ref().unwrap().flush_barrier().unwrap();
        let active_both = runner.sessions[&sid_l4].machine.vt().active_image_blobs();
        assert_eq!(active_both.len(), 2);
        ingest_all(&mut runner, sid_l4, b"\x1b_Ga=d,d=I,i=1,q=2\x1b\\");
        runner.sessions[&sid_l4].wal.as_ref().unwrap().flush_barrier().unwrap();
        let active_after = runner.sessions[&sid_l4].machine.vt().active_image_blobs();
        assert_eq!(active_after.len(), 1);
        let sole_live_hash = active_after[0];
        let blobs_dir = l4_shard_dir.join("blobs");
        let persisted_b = blobs_dir.join(apack_wal::blobs::blob_filename(sole_live_hash, ImageEncoding::Png));
        assert!(!persisted_b.is_file(), "B must still be refused while Segment 1 pins A");
        // Trigger rollover via `run_tier2`: StartSegment seals Seg 1 (freeing A) and writes B
        // BEFORE creating Seg 2 on disk!
        runner.sessions.get_mut(&sid_l4).unwrap().pending_wal_rollover = true;
        runner.run_tier2(crate::now_monotonic_ms());
        runner.sessions[&sid_l4].wal.as_ref().unwrap().flush_barrier().unwrap();
        assert!(
            persisted_b.is_file(),
            "rollover via run_tier2 must persist B after sealing Segment 1 (expected {:?})",
            persisted_b
        );
        // Case B (#7 on close): verify `close_session_wal` also persists B when Segment 1 pins A!
        let l4_close_dir = tmp.path().join("l4_close_wal");
        let sid_l4_close = SessionId::new(210).unwrap();
        insert_image_session(&mut runner, sid_l4_close, false);
        record_session(&mut runner, sid_l4_close, &l4_close_dir, shard_cfg);
        ingest_all(&mut runner, sid_l4_close, cmd_a.as_bytes());
        runner.sessions.get_mut(&sid_l4_close).unwrap().pending_wal_rollover = true;
        runner.run_tier2(crate::now_monotonic_ms());
        runner.sessions[&sid_l4_close].wal.as_ref().unwrap().flush_barrier().unwrap();
        ingest_all(&mut runner, sid_l4_close, cmd_b.as_bytes());
        runner.sessions[&sid_l4_close].wal.as_ref().unwrap().flush_barrier().unwrap();
        ingest_all(&mut runner, sid_l4_close, b"\x1b_Ga=d,d=I,i=1,q=2\x1b\\");
        runner.sessions[&sid_l4_close].wal.as_ref().unwrap().flush_barrier().unwrap();
        assert_eq!(runner.sessions[&sid_l4_close].machine.vt().active_image_blobs(), vec![sole_live_hash]);
        let close_b_path =
            l4_close_dir.join("blobs").join(apack_wal::blobs::blob_filename(sole_live_hash, ImageEncoding::Png));
        assert!(!close_b_path.is_file(), "B must still be absent before close_session_wal");
        runner.sessions.get_mut(&sid_l4_close).unwrap().pending_wal_rollover = true;
        super::super::replay::close_session_wal(
            runner.sessions.get_mut(&sid_l4_close).unwrap(),
            &runner.shared.engine_abi_hash,
            &runner.shared.image_store,
            &runner.shared.wal_reaper,
        );
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));
        assert!(
            close_b_path.is_file(),
            "close_session_wal must persist B via start_segment_on_close_with_blobs after sealing Seg 1"
        );
        // Case C (#13): transient backlog backpressure (`write_blob == false`) coinciding with
        // `headroom_freed` while `cur_gen == wal_images_gen` must set `wal_blob_retry_needed` so
        // the next `sync_wal_image_blobs` retries instead of short-circuiting permanently!
        // Isolate `sid_l4` so `compute_wait_timeout` reflects ONLY `sid_l4`'s idle/wakeup state.
        runner.sessions.retain(|&id, _| id == sid_l4);
        assert!(
            runner.compute_wait_timeout(crate::now_monotonic_ms()) > Duration::from_millis(20),
            "idle session with no pending rollover/headroom/retry must sleep > 20ms"
        );
        runner.sessions.get_mut(&sid_l4).unwrap().pending_wal_rollover = true;
        assert!(
            runner.compute_wait_timeout(crate::now_monotonic_ms()) <= Duration::from_millis(20),
            "idle shard must wake promptly when pending_wal_rollover is true"
        );
        runner.sessions.get_mut(&sid_l4).unwrap().pending_wal_rollover = false;
        // Stage a 4 KiB pending blob (fits alongside active ~20 KiB under 32 KiB cap) then evict
        // it via `set_live_blobs([sole_live_hash])` to trigger `headroom_freed = true`.
        runner.sessions.get_mut(&sid_l4).unwrap().wal_written_blobs.remove(&sole_live_hash);
        let wal_l4 = runner.sessions[&sid_l4].wal.as_ref().unwrap();
        assert!(wal_l4.write_blob(ImageEncoding::Png, vec![7u8; 4 * 1024]));
        assert!(wal_l4.set_live_blobs([sole_live_hash]));
        wal_l4.flush_barrier().unwrap();
        assert!(wal_l4.has_live_blob_headroom_freed(), "evicting 4 KiB pending blob must set headroom_freed");
        // Verify `compute_wait_timeout` wakes promptly (`<= 20ms`) when `has_live_blob_headroom_freed` is true.
        assert!(
            runner.compute_wait_timeout(crate::now_monotonic_ms()) <= Duration::from_millis(20),
            "idle shard must wake promptly when headroom_freed is pending"
        );
        // First sync consumes `headroom_freed` but simulates backlog full (`write_blob` -> false).
        super::super::replay::sync_wal_image_blobs_with(
            runner.sessions.get_mut(&sid_l4).unwrap(),
            &runner.shared.image_store,
            apack_wal::MAX_BLOB_FILE_BYTES,
            |_, _, _| false,
        );
        assert!(
            runner.sessions[&sid_l4].wal_blob_retry_needed,
            "failed persist under backlog must set wal_blob_retry_needed"
        );
        // Verify `compute_wait_timeout` STILL wakes promptly (`<= 20ms`) when only `wal_blob_retry_needed` is true.
        assert!(
            runner.compute_wait_timeout(crate::now_monotonic_ms()) <= Duration::from_millis(20),
            "idle shard must wake promptly when wal_blob_retry_needed is true"
        );
        // Next sync has `headroom_freed == false` AND `cur_gen == wal_images_gen`, yet MUST retry!
        let mut retried = false;
        super::super::replay::sync_wal_image_blobs_with(
            runner.sessions.get_mut(&sid_l4).unwrap(),
            &runner.shared.image_store,
            apack_wal::MAX_BLOB_FILE_BYTES,
            |wal, enc, bytes| {
                retried = true;
                wal.write_blob(enc, bytes)
            },
        );
        assert!(retried, "wal_blob_retry_needed must retry even when cur_gen == wal_images_gen and !headroom_freed");
        assert!(!runner.sessions[&sid_l4].wal_blob_retry_needed);
        assert!(
            runner.compute_wait_timeout(crate::now_monotonic_ms()) > Duration::from_millis(20),
            "once retry clears, idle shard must return to > 20ms sleep"
        );
        // Same-gen sync with `headroom_freed == false` and `!wal_blob_retry_needed` must short-circuit.
        let mut called_write = false;
        super::super::replay::sync_wal_image_blobs_with(
            runner.sessions.get_mut(&sid_l4).unwrap(),
            &runner.shared.image_store,
            apack_wal::MAX_BLOB_FILE_BYTES,
            |_, _, _| {
                called_write = true;
                true
            },
        );
        assert!(!called_write, "same-gen sync with headroom_freed=false must not re-enqueue blobs");
        // Verify #18: `SetCursorDefaults` is classified as mutating (rejected on read-only rewound sessions).
        assert!(is_mutating_stream_msg(&ClientMsg::SetCursorDefaults {
            shape: apack_proto::types::CursorShape::Block,
            blinking: true,
        }));

        // 6. Mutant kill for `replay.rs:692`: rewound recording (`then_live: None`) ending inside
        //    an unclosed APC must NOT inject CAN (only live restore does).
        let sid_rew_unclosed = SessionId::new(205).unwrap();
        rewind(&mut runner, sid_rew_unclosed, conn_ro, RequestId::from_raw(88), rec_dir.to_str().unwrap(), None, None);
        let mut t_rew = 1u64;
        while runner.sessions[&sid_rew_unclosed].replay.is_some() {
            t_rew += 1;
            runner.turn = t_rew;
            runner.feed_replays();
        }
        assert!(
            !runner.sessions[&sid_rew_unclosed].machine.vt().at_ground(),
            "rewound recording must preserve unclosed APC state without injecting CAN"
        );

        // 7. Mutant kill for `lifecycle.rs:305` (`close_session_pty`) and `B3` end-to-end:
        //    with a live process still holding the PTY slave open (simulating a surviving
        //    descendant) and `vt_budget` spent so tail bytes land in `vt_backlog`,
        //    `try_reap_session` drains tail once, sets `tail_drained`, AND immediately closes +
        //    deregisters the PTY master BEFORE deferring exit on `vt_backlog`.
        #[cfg(unix)]
        {
            let sid_pty = SessionId::new(206).unwrap();
            let pty_cfg = apack_os::pty::PtySpawnConfig {
                size,
                cell_px: CellPx::default(),
                shell: Some(String::from("/bin/sh")),
                args: vec![String::from("-c"), String::from("printf 'TAIL_BYTES'; sleep 30")],
                env: Vec::new(),
                unset: Vec::new(),
                cwd: None,
            };
            let mut spawned = apack_os::pty::spawn_pty(&pty_cfg).unwrap();
            let tok = apack_os::pty_poller::PollToken(sid_pty.get());
            runner.poller.register(tok, spawned.master.fd(), apack_os::pty_poller::Interest::READ).unwrap();
            runner.token_to_session.insert(tok, sid_pty);
            insert_image_session(&mut runner, sid_pty, false);
            {
                let s = runner.sessions.get_mut(&sid_pty).unwrap();
                s.pty = Some(super::super::LivePty::Unix {
                    master: spawned.master,
                    token: tok,
                    eof: false,
                    write_broken: false,
                });
                s.reaped_exit = Some((Some(0), None));
            }
            // Wait until the PTY master becomes readable so `drain_tail_pty_bytes` reads
            // non-empty bytes into `vt_backlog` when `vt_budget` is exhausted.
            let mut poll_evs: Vec<apack_os::pty_poller::PollEvent> = Vec::new();
            let poll_dl = Instant::now() + Duration::from_secs(2);
            while !poll_evs.iter().any(|e| e.token == tok) && Instant::now() < poll_dl {
                poll_evs.clear();
                let _ = runner.poller.poll(&mut poll_evs, Some(Duration::from_millis(50)));
            }
            runner.turn += 1;
            {
                let s = runner.sessions.get_mut(&sid_pty).unwrap();
                s.vt_budget.enter(runner.turn);
                s.vt_budget.charge(Duration::from_secs(1));
            }
            runner.try_reap_session(sid_pty);
            let s = runner.sessions.get(&sid_pty).expect("deferred on vt_backlog");
            assert!(s.tail_drained);
            assert!(!s.vt_backlog.is_empty(), "spent vt_budget must defer tail into vt_backlog");
            assert!(s.pty.is_none(), "close_session_pty must drop PTY master immediately after tail drain");
            assert!(!runner.token_to_session.contains_key(&tok), "close_session_pty must deregister poll token");
            runner.finish_and_remove_session(sid_pty, Some(0), None);
            let _ = spawned.killer.kill();
            let _ = spawned.child.wait();
        }

        // 8. Review #3 (`L1`): WAL replay of an incomplete `m=1` transfer followed by a failing `t=f`
        //    probe records `NAMED_PROBE_ABANDON`, so replay matches live VT (zero phantom image)!
        let l1_rec = tmp.path().join("l1_probe_wal");
        let sid_l1 = SessionId::new(207).unwrap();
        insert_image_session(&mut runner, sid_l1, true);
        record_session(&mut runner, sid_l1, &l1_rec, WalConfig::default());
        let missing_b64 =
            String::from_utf8(encoded(tmp.path().join("nope.rgba").to_string_lossy().as_bytes())).unwrap();
        runner.ingest_pty_bytes(sid_l1, b"\x1b_Ga=T,f=32,s=1,v=1,i=1,t=d,m=1;AQID\x1b\\");
        runner.ingest_pty_bytes(sid_l1, format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,t=f;{missing_b64}\x1b\\").as_bytes());
        wait_and_drain_image(&mut runner, sid_l1);
        assert!(runner.sessions[&sid_l1].machine.vt().images().is_empty(), "live VT must have 0 images");
        runner.finish_and_remove_session(sid_l1, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));

        let sid_l1_rew = SessionId::new(208).unwrap();
        rewind(&mut runner, sid_l1_rew, conn_ro, RequestId::from_raw(89), l1_rec.to_str().unwrap(), None, None);
        while runner.sessions[&sid_l1_rew].replay.is_some() {
            t_rew += 1;
            runner.turn = t_rew;
            runner.feed_replays();
        }
        assert!(
            runner.sessions[&sid_l1_rew].machine.vt().images().is_empty(),
            "replayed WAL must also abandon i=1 and show 0 phantom images"
        );

        // 9. Audit-10 #10: `LiveSession::deferred_by_vt_budget(turn)` is true iff `vt_budget` is
        //    exhausted and the session is otherwise eligible to read its PTY.
        let sid_def = SessionId::new(211).unwrap();
        insert_image_session(&mut runner, sid_def, false);
        {
            let sess = runner.sessions.get_mut(&sid_def).unwrap();
            assert!(!sess.deferred_by_vt_budget(1), "fresh budget is not deferred");
            sess.vt_budget.enter(1);
            sess.vt_budget.charge(Duration::from_millis(20));
            assert!(sess.deferred_by_vt_budget(1), "exhausted eligible session must report deferred");
            assert!(!sess.deferred_by_vt_budget(2), "next turn resets budget");
            sess.vt_backlog.push(b'x');
            assert!(!sess.deferred_by_vt_budget(1), "non-empty vt_backlog is not deferred-only");
            sess.vt_backlog.clear();
            sess.paused_by_stream = true;
            assert!(!sess.deferred_by_vt_budget(1), "paused PTY is not deferred");
            sess.paused_by_stream = false;
            sess.reaped_exit = Some((Some(0), None));
            assert!(!sess.deferred_by_vt_budget(1), "reaped session is not deferred");
            sess.reaped_exit = None;
            sess.tail_drained = true;
            assert!(!sess.deferred_by_vt_budget(1), "tail_drained session is not deferred");
        }

        // 10. Audit-10 #11: when a resolved named-source image is shed (`pending_wal_rollover = true`)
        //     with non-empty `pending_image_tail`, `feed_pending_images` rolls over the WAL BEFORE
        //     ingesting `tail` so `tail` lands in the fresh segment after the shed Gap!
        let sid_shed = SessionId::new(212).unwrap();
        let shed_rec = tmp.path().join("audit10_shed_tail_wal");
        insert_image_session(&mut runner, sid_shed, true);
        // `max_backlog_bytes = 80 KiB` (> ~66 KiB snapshot keyframe + tail, < ~87.4 KiB base64 of
        // a 128x128 RGBA image) so the resolved `t=f` image is shed via `WalRecord::Gap` while the
        // rollover keyframe + tail fit cleanly in the new segment.
        let small_wal_cfg = WalConfig { max_backlog_bytes: 80 * 1024, ..WalConfig::default() };
        record_session(&mut runner, sid_shed, &shed_rec, small_wal_cfg);
        runner.sessions[&sid_shed].wal.as_ref().unwrap().flush_barrier().unwrap();
        let big_file = tmp.path().join("big_rgba.bin");
        std::fs::write(&big_file, vec![0xffu8; 128 * 128 * 4]).unwrap();
        let big_b64 = String::from_utf8(encoded(big_file.to_string_lossy().as_bytes())).unwrap();
        let seq_with_tail = format!("\x1b_Ga=T,f=32,s=128,v=128,i=1,t=f,q=2,C=1;{big_b64}\x1b\\TAIL_IN_NEW_SEGMENT");
        runner.ingest_pty_bytes(sid_shed, seq_with_tail.as_bytes());
        wait_and_drain_image(&mut runner, sid_shed);
        while !runner.sessions[&sid_shed].vt_backlog.is_empty() {
            runner.turn += 1;
            runner.feed_vt_backlogs();
        }
        // Also verify `flush_wal_output` re-arms `pending_wal_rollover` when an oversized write_output chunk is shed.
        {
            let sess = runner.sessions.get_mut(&sid_shed).unwrap();
            sess.pending_wal_rollover = false;
            sess.wal_stage.chunks.push((vec![b'Z'; 96 * 1024], true));
            sess.flush_wal_output(999);
            assert!(sess.pending_wal_rollover, "shed write_output chunk must re-arm pending_wal_rollover");
            sess.pending_wal_rollover = false;
        }
        runner.finish_and_remove_session(sid_shed, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(5)));
        let shed_reader = WalReader::open(&shed_rec, &runner.shared.wal_registry).unwrap();
        assert!(
            shed_reader.segments().len() >= 2,
            "shed >max_backlog t=f image with non-empty tail must roll over before ingesting tail"
        );
        let tail_slice = shed_reader.latest_segment_records().unwrap().unwrap();
        assert!(
            tail_slice.tail_records.iter().any(|r| {
                matches!(&r.record, apack_wal::WalRecord::Output(bytes) if bytes.windows(19).any(|w| w == b"TAIL_IN_NEW_SEGMENT"))
            }),
            "rollover must happen BEFORE ingesting tail so TAIL_IN_NEW_SEGMENT is recorded as Output in the new segment"
        );
        let sid_shed_rew = SessionId::new(213).unwrap();
        rewind(
            &mut runner,
            sid_shed_rew,
            conn_ro,
            RequestId::from_raw(90),
            shed_rec.to_str().unwrap(),
            Some(u64::MAX),
            None,
        );
        while runner.sessions[&sid_shed_rew].replay.is_some() {
            t_rew += 1;
            runner.turn = t_rew;
            runner.feed_replays();
        }
        let vt_rew = runner.sessions[&sid_shed_rew].machine.vt();
        let meta_rew = vt_rew.meta();
        let replayed_tail = vt_rew.text_of(
            apack_proto::types::CellSpan {
                start: apack_proto::types::CellPos { line: meta_rew.oldest_line(), col: 0 },
                end: apack_proto::types::CellPos {
                    line: meta_rew.total_lines().saturating_sub(1),
                    col: meta_rew.size.cols.get().saturating_sub(1),
                },
            },
            1024,
        );
        assert!(
            replayed_tail.contains("TAIL_IN_NEW_SEGMENT"),
            "tail output after shed named-source image must survive WAL replay: {replayed_tail:?}"
        );
    }

    #[test]
    fn audit12_mailbox_view_slot_free_priority_and_per_session_replay_isolation() {
        let c1 = ConnId::new(1).unwrap();
        let s_replay = SessionId::new(10).unwrap();
        let s_live = SessionId::new(20).unwrap();
        let nz1 = NonZeroStreamId::new(1).unwrap();
        let nz2 = NonZeroStreamId::new(2).unwrap();
        let att1 = StreamAttachmentId::new(100).unwrap();

        // 1. `ViewSlotFree` rides `Lane::Priority` so reactor flow control never stalls behind client commands.
        let vsf = ShardCmd::ViewSlotFree {
            session_id: s_live,
            conn: c1,
            stream_id: nz2,
            attachment_id: att1,
            force_full_sync: false,
        };
        assert_eq!(vsf.lane(), super::super::protocol::Lane::Priority);

        // 2. Per-`(conn, session_id)` replay isolation: a command reading replaying `s_replay`
        //    holds later commands on `s_replay` in FIFO order while commands for sibling `s_live`
        //    on the same connection proceed immediately!
        let mut mb = ShardMailboxState::default();
        let owns = |n| ShardCmd::Owns {
            session_id: s_replay,
            conn: c1,
            req_id: RequestId::from_raw(n),
            pid: SignalTarget::new(1234).unwrap(),
        };
        mb.push_back(
            ShardCmd::StreamMsg {
                session_id: s_replay,
                conn: c1,
                stream_id: nz1,
                attachment_id: att1,
                req_id: RequestId::from_raw(1),
                msg: apack_proto::messages::ClientMsg::Commands,
            },
            None,
        );
        mb.push_back(owns(2), None);
        mb.push_back(
            ShardCmd::StreamMsg {
                session_id: s_live,
                conn: c1,
                stream_id: nz2,
                attachment_id: att1,
                req_id: RequestId::from_raw(3),
                msg: apack_proto::messages::ClientMsg::Focus { focused: true },
            },
            None,
        );
        // While `s_replay` is replaying, `s_live` runs immediately and `s_replay` commands stay queued in order.
        let run = |next: Option<NextCmd>| match next {
            Some(NextCmd::Run((cmd, _))) => Some(cmd),
            Some(NextCmd::Refuse((cmd, _))) => panic!("refused {cmd:?}"),
            None => None,
        };
        let first = run(mb.pop_client_unblocked(|sid| sid == s_replay)).expect("sibling tab must not be blocked");
        assert!(matches!(first, ShardCmd::StreamMsg { session_id, .. } if session_id == s_live));
        assert!(
            run(mb.pop_client_unblocked(|sid| sid == s_replay)).is_none(),
            "both s_replay commands must remain held while s_replay replays"
        );
        // Once `s_replay` finishes replaying, its queued commands drain in strict FIFO order.
        let second = run(mb.pop_client_unblocked(|_| false)).expect("the query is unblocked");
        assert!(matches!(second, ShardCmd::StreamMsg { session_id, .. } if session_id == s_replay));
        let third = run(mb.pop_client_unblocked(|_| false)).expect("Owns unblocked after it");
        assert!(matches!(third, ShardCmd::Owns { session_id, .. } if session_id == s_replay));
    }

    #[test]
    fn failed_shard_exits_on_queued_shutdown_without_a_second_wake() {
        let (mut runner, events) = make_test_runner();
        // The original wake can already have been consumed when the shard fails.
        // With Shutdown waiting in the mailbox, no sender owes us another wake.
        runner.mailbox.lock().unwrap().push_back(ShardCmd::Shutdown, None);
        let wake = runner.self_wake.clone();
        let handle = std::thread::spawn(move || {
            runner.fail();
            assert!(!runner.running);
        });

        // Dropping the runner disconnects its sole reactor sender. Rescue a
        // regression stuck in poll before joining, without making it pass.
        let ended = events.recv_timeout(Duration::from_secs(2));
        if matches!(ended, Err(mpsc::RecvTimeoutError::Timeout)) {
            wake.wake();
        }
        handle.join().unwrap();
        assert!(
            matches!(ended, Err(mpsc::RecvTimeoutError::Disconnected)),
            "unexpected wait after Shutdown: {ended:?}"
        );
    }

    #[test]
    fn fail_loop_stays_alive_across_multiple_refusals_until_shutdown() {
        let (mut runner, rrx) = make_test_runner();
        let mb = Arc::clone(&runner.mailbox);
        let wake = runner.self_wake.clone();

        let handle = std::thread::spawn(move || {
            runner.fail();
        });

        let conn = ConnId::new(1).unwrap();

        // The next request can race with the end of the current mailbox drain.
        mb.lock().unwrap().push_back(ShardCmd::ListSessions { list_id: 701, conn }, None);
        wake.wake();
        let ev1 = rrx.recv_timeout(Duration::from_secs(2)).expect("first refusal must arrive");
        assert!(
            matches!(ev1, ReactorEvent::SessionListPart { list_id: 701, ref sessions, .. } if sessions.is_empty()),
            "expected empty SessionListPart(701), got {ev1:?}"
        );

        // Send only once the first refusal has reached the reactor.
        mb.lock().unwrap().push_back(ShardCmd::ListSessions { list_id: 702, conn }, None);
        wake.wake();
        let ev2 = rrx.recv_timeout(Duration::from_secs(2)).expect("second refusal must arrive after idle wait");
        assert!(
            matches!(ev2, ReactorEvent::SessionListPart { list_id: 702, ref sessions, .. } if sessions.is_empty()),
            "expected empty SessionListPart(702), got {ev2:?}"
        );

        mb.lock().unwrap().push_back(ShardCmd::Shutdown, None);
        wake.wake();
        handle.join().expect("failed shard thread must exit cleanly on Shutdown");
    }

    #[test]
    fn audit13_wal_resize_and_marks_backpressure_arms_pending_wal_rollover() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec");
        let (mut runner, _rrx) = make_test_runner();
        let sid = SessionId::new(132).unwrap();
        insert_image_session(&mut runner, sid, false);

        let writer = apack_wal::WalWriter::open_or_create(
            &rec_dir,
            [0x13; 16],
            100,
            apack_wal::WalConfig::default(),
            runner.shared.wal_registry.clone(),
        )
        .unwrap();
        let wal = apack_wal::WalWorker::spawn(writer).unwrap();
        let new_size = GridSize::new(100, 30).unwrap();
        let cell_px = CellPx { width: 8, height: 16 };

        {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            sess.wal = Some(wal);
            sess.wal_has_segment = true;
            sess.pending_wal_rollover = false;

            // 1. Accepted `write_resize` leaves `pending_wal_rollover == false`; dropped (`false`) arms it.
            crate::shard::pty_io::record_wal_resize_with(sess, 101, new_size, cell_px, |_, _, _, _| true);
            assert!(!sess.pending_wal_rollover, "accepted write_resize must not arm rollover");
            crate::shard::pty_io::record_wal_resize_with(sess, 102, new_size, cell_px, |_, _, _, _| false);
            assert!(sess.pending_wal_rollover, "dropped wal.write_resize must arm pending_wal_rollover");

            // 2. When `wal_has_segment == false`, dropped `write_resize` / `write_marks` do not arm rollover.
            sess.pending_wal_rollover = false;
            sess.wal_has_segment = false;
            crate::shard::pty_io::record_wal_resize_with(sess, 103, new_size, cell_px, |_, _, _, _| false);
            assert!(!sess.pending_wal_rollover);

            // 3. `write_marks` backpressure when `marks_last_seq` advances arms `pending_wal_rollover`;
            //    unchanged `marks_last_seq` or accepted `write_marks` leaves it `false`.
            sess.wal_has_segment = true;
            let cur_seq = sess.machine.marks_last_seq();
            crate::shard::pty_io::record_wal_marks_with(sess, 104, cur_seq, |_, _, _, _| false);
            assert!(!sess.pending_wal_rollover, "unchanged marks_seq must not call write_marks or arm rollover");

            let prev_seq = cur_seq.wrapping_sub(1);
            crate::shard::pty_io::record_wal_marks_with(sess, 105, prev_seq, |_, _, _, _| true);
            assert!(!sess.pending_wal_rollover, "accepted write_marks must not arm rollover");

            crate::shard::pty_io::record_wal_marks_with(sess, 106, prev_seq, |_, _, _, _| false);
            assert!(sess.pending_wal_rollover, "dropped wal.write_marks must arm pending_wal_rollover");
            sess.pending_wal_rollover = false;
        }

        // Also exercise the live `apply_effects(ResizePty)` path so the real `WalHandle::write_resize` call stays covered.
        runner.apply_effects(sid, vec![apack_core::session::SessionEffect::ResizePty { size: new_size, cell_px }]);
        runner.finish_and_remove_session(sid, Some(0), None);
        assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(3)));
    }

    #[test]
    fn audit14_priority_detach_overtaking_attach_skips_resize_and_view_publish() {
        let (mut runner, rrx) = make_test_runner();
        let sid = SessionId::new(142).unwrap();
        insert_image_session(&mut runner, sid, false);
        let initial_size = runner.sessions[&sid].machine.current_size();
        assert_eq!((initial_size.cols.get(), initial_size.rows.get()), (80, 24));

        let conn = ConnId::new(1).unwrap();
        let stream_id = NonZeroStreamId::new(1).unwrap();
        let attachment_id = StreamAttachmentId::new(1).unwrap();
        let req_id = RequestId::from_raw(42);
        let big_viewport = apack_proto::types::ViewportHint {
            size: GridSize::new(120, 40).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            visible: true,
            focused: true,
        };

        // Enqueue Attach on client lane, then let priority Detach overtake it before Attach runs.
        runner.mailbox.lock().unwrap().push_back(
            ShardCmd::Attach {
                session_id: sid,
                conn,
                req_id,
                stream_id,
                attachment_id,
                flags: apack_proto::types::SubFlags::from_bits(
                    apack_proto::types::SubFlags::VIEW | apack_proto::types::SubFlags::RAW_OUTPUT,
                )
                .unwrap(),
                initial_viewport: Some(big_viewport),
            },
            None,
        );
        runner.handle_cmd(ShardCmd::Detach { session_id: sid, conn, stream_id, attachment_id }, None);
        assert!(runner.detached_before_attach.contains(&(conn, attachment_id)));

        // Drain the queued Attach command.
        let (cmd, permit) = runner.mailbox.lock().unwrap().pop_front().expect("queued Attach");
        runner.handle_cmd(cmd, permit);

        // Session geometry must remain untouched at 80x24, no subscriber must remain, and no
        // PublishFrame may have been emitted — only the correlated `BrokerMsg::Attached` reply.
        let after_size = runner.sessions[&sid].machine.current_size();
        assert_eq!(
            (after_size.cols.get(), after_size.rows.get()),
            (80, 24),
            "already-detached Attach must not resize session PTY/VT"
        );
        assert!(runner.sessions[&sid].machine.attachment_of((conn, stream_id)).is_none());
        assert!(runner.sessions[&sid].view_slot_free.is_empty());
        assert!(runner.sessions[&sid].raw.active.is_empty());

        let mut saw_attached = false;
        while let Ok(ev) = rrx.try_recv() {
            match ev {
                ReactorEvent::SendMsg { msg: BrokerMsg::Attached { size, .. }, .. } => {
                    assert_eq!((size.cols.get(), size.rows.get()), (80, 24));
                    saw_attached = true;
                }
                ReactorEvent::PublishFrame { .. } => {
                    panic!("already-detached Attach must not extract or emit PublishFrame");
                }
                _ => {}
            }
        }
        assert!(saw_attached, "already-detached Attach must still emit correlated Attached reply");
    }

    #[cfg(unix)]
    #[test]
    fn audit_16_unix_paused_pty_hangup_drops_poller_interest_and_blocks() {
        let (mut runner, _rrx) = make_test_runner();
        let sid = SessionId::new(160).unwrap();
        runner.handle_cmd(
            ShardCmd::Spawn {
                session_id: sid,
                conn: ConnId::new(1).unwrap(),
                req_id: RequestId::from_raw(1),
                spec: Box::new(apack_proto::messages::SpawnSpec {
                    argv: vec![String::from("/bin/sh"), String::from("-c"), String::from("exit 0")],
                    cwd: None,
                    env: Vec::new(),
                    size: GridSize::new(80, 24).unwrap(),
                    cell_px: CellPx::default(),
                    scrollback_limit: 10,
                    marks_key: None,
                    resize_policy: ResizePolicy::LatestActive,
                    record_dir: None,
                    restore_from: None,
                    image_files: false,
                    kept: false,
                }),
            },
            None,
        );
        finish_openings(&mut runner);
        assert!(runner.sessions.contains_key(&sid));

        // 1. Wait until the child exits and drops the last slave PTY reference so the real OS
        //    poller reports `ev.hangup` (`EPOLLHUP` on Linux, `POLLHUP` on macOS — note XNU holds
        //    a controlling-tty reference while the session leader is alive).
        let mut events = Vec::new();
        let dl = Instant::now() + Duration::from_secs(3);
        let mut saw_slave_close = false;
        while Instant::now() < dl && !saw_slave_close {
            events.clear();
            runner.poller.poll(&mut events, Some(Duration::from_millis(50))).expect("poll");
            saw_slave_close = events.iter().any(|ev| ev.hangup);
            if !saw_slave_close && !events.is_empty() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        assert!(saw_slave_close, "expected real OS POLLHUP/EPOLLHUP after child released slave PTY");

        // 2. Reap the exited child handle directly so `try_reap_session` does not remove the
        //    session while we exercise the paused-with-pending-writes hangup path on the live
        //    OS poller, then pause PTY reads, queue 32 KiB, and arm `Interest::WRITE`.
        {
            let sess = runner.sessions.get_mut(&sid).unwrap();
            if let Some(mut child) = sess.child.take() {
                let _ = child.wait();
            }
            let conn = ConnId::new(1).unwrap();
            let st = NonZeroStreamId::new(1).unwrap();
            let att = StreamAttachmentId::new(1).unwrap();
            let mut fx = Vec::new();
            sess.machine.attach_stream(
                (conn, st),
                att,
                apack_proto::types::SubFlags::from_bits(apack_proto::types::SubFlags::RAW_OUTPUT).unwrap(),
                None,
                &mut fx,
            );
            sess.paused_by_stream = true;
            let blob = vec![b'x'; 8192];
            for _ in 0..4 {
                sess.machine.handle_stream_msg(
                    (conn, st),
                    att,
                    RequestId::PUSH,
                    apack_proto::messages::ClientMsg::Write { data: blob.clone() },
                    &mut fx,
                );
            }
        }
        runner.sync_pty_interest(sid);

        // 3. Poll with `Interest::WRITE` armed on the hung-up paused PTY and feed the real OS event
        //    into `handle_unix_poll_events`.
        events.clear();
        runner.poller.poll(&mut events, Some(Duration::from_millis(200))).expect("poll hangup");
        assert!(events.iter().any(|ev| ev.hangup), "expected ev.hangup with Interest::WRITE armed: {events:?}");
        runner.handle_unix_poll_events(&events);

        // Post-hangup invariant: either write queue drained or `write_broken` latched true,
        // and the poller MUST now block for the full 120ms timeout with 0 events (no busy spin!).
        {
            let sess = runner.sessions.get(&sid).unwrap();
            let pending = sess.machine.pty_write_len();
            let write_broken = match sess.pty.as_ref() {
                Some(LivePty::Unix { write_broken, .. }) => *write_broken,
                _ => false,
            };
            assert!(
                pending == 0 || write_broken,
                "hung-up paused PTY must drain or latch write_broken (pending={pending}, write_broken={write_broken})"
            );
        }
        // Handing the shell over wakes the poller too, and so does its exit, each once and as late as this.
        let blocked = (0..3).any(|_| {
            let t0 = Instant::now();
            let woken = runner.poller.poll(&mut events, Some(Duration::from_millis(120))).expect("poll idle");
            assert!(events.is_empty(), "hung-up paused PTY spun the poller with events: {events:?}");
            !woken && t0.elapsed() >= Duration::from_millis(80)
        });
        assert!(blocked, "poller returned at once instead of blocking on idle hung-up paused PTY");

        runner.force_drop_session(sid);
    }
}
