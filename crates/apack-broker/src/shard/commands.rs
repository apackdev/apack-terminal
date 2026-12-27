//! Session creation, rewind/seek, kill/signal/owns, and stream attachment commands.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use apack_core::flow::OutboundPriority;
use apack_core::lease::ConnId;
use apack_core::marks::MarksMode;
use apack_core::session::{SessionMachine, StreamAttachmentId};
use apack_core::vt::VtEngine;
use apack_os::image_sources::{Scanner as ImageScanner, Worker as ImageWorker};
use apack_os::pty::{PtyMaster, PtySpawnConfig, SpawnedPty, spawn_pty};
#[cfg(unix)]
use apack_os::pty_poller::{Interest, PollToken};
use apack_os::signal::deliver_signal;
use apack_os::tree::TreeGuard;
use apack_proto::messages::{BrokerMsg, SpawnSpec};
use apack_proto::types::{
    ErrorCode, NonZeroStreamId, RequestId, SessionId, SignalKind, SignalScope, SignalTarget, StreamId, SubFlags,
    ViewportHint,
};
use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine};

use crate::config::AUTH_KEY_ENV;
use crate::now_unix_ms;

use super::opening::{Refusal, RewoundRecording, SoughtMoment, SpawnRecordings, StartedRecording};
use super::protocol::ShardCmdPermit;
use super::replay::{abandon_replay, build_keyframe_engine, maybe_rollover_wal, replaying_machine, restore_machine};
use super::{DEFAULT_SCROLLBACK_LINES, End, LivePty, LiveSession, ReactorEvent, ShardRunner};

/// A program started for a session that has not taken it over yet ([`ShardRunner::take_over`]).
///
/// Dropped instead, because the session was refused meanwhile or its shard is gone, it is killed: it
/// would otherwise run on where nobody can reach it.
pub(super) struct StartedPty(Option<SpawnedPty>);

impl StartedPty {
    /// Starts `program`, which takes as long as its directory and its file take to be read.
    pub(super) fn start(program: &PtySpawnConfig) -> Result<Self, Refusal> {
        spawn_pty(program).map(|pty| Self(Some(pty))).map_err(|err| (err.error_code(), err.to_string()))
    }
}

impl Drop for StartedPty {
    fn drop(&mut self) {
        let Some(SpawnedPty { pid, tree, master, child, mut killer }) = self.0.take() else {
            return;
        };
        // The program is this process's child and unreaped, so its PID and its group are its own.
        #[cfg(unix)]
        {
            let _ = tree;
            let _ = deliver_signal(pid, SignalKind::Kill, SignalScope::Group);
        }
        // Closing the job ends the whole tree.
        #[cfg(windows)]
        {
            let _ = pid;
            drop(tree);
        }
        let _ = killer.kill();
        reap_off_shard(child, Some(master));
    }
}

/// Waits for `child`, which is not coming back, to exit, and so reaps it: on a thread of its own, since
/// how long a killed program takes to go is up to the mount it reads or the user it runs as.
///
/// On Unix `terminal` is closed first: a macOS or BSD kernel holds an exiting program back until what
/// it wrote to its terminal has been read, or the terminal is gone. On Windows it is closed last, since
/// `ClosePseudoConsole` waits for the program.
///
/// The receiver returned is disconnected once it is reaped, for a caller that has a moment to wait.
pub(super) fn reap_off_shard(
    mut child: Box<dyn portable_pty::Child + Send + Sync>,
    terminal: Option<PtyMaster>,
) -> mpsc::Receiver<()> {
    #[cfg(unix)]
    let terminal = {
        drop(terminal);
        None::<PtyMaster>
    };
    let (reaping, reaped) = mpsc::channel();
    let _ = thread::Builder::new().name(String::from("apack-reap")).spawn(move || {
        let _ = child.wait();
        drop(reaping);
        drop(terminal);
    });
    reaped
}

/// What a session keeps of its program besides its terminal ([`ShardRunner::take_over`]).
struct TakenOver {
    pid: u32,
    tree: Option<TreeGuard>,
    child: Box<dyn portable_pty::Child + Send + Sync>,
    killer: Box<dyn portable_pty::ChildKiller + Send + Sync>,
}

impl ShardRunner {
    pub(super) fn handle_spawn(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        mut spec: Box<SpawnSpec>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if self.tearing_down_all {
            self.refuse_start(session_id, conn, req_id, ErrorCode::Busy, "broker is shutting down", permit);
            return;
        }
        // Never leak `AUTH_KEY_ENV` or `spec.marks_key` into child env!
        let mut argv = std::mem::take(&mut spec.argv).into_iter();
        let program = PtySpawnConfig {
            size: spec.size,
            cell_px: spec.cell_px,
            shell: argv.next(),
            args: argv.collect(),
            env: std::mem::take(&mut spec.env),
            unset: vec![String::from(AUTH_KEY_ENV)],
            cwd: spec.cwd.take(),
        };
        self.open_for_spawn(session_id, conn, req_id, spec, program, permit);
    }

    /// Starts the session `spec` asks for, once the recordings it names are open and its program runs.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start_session(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        spec: SpawnSpec,
        recordings: SpawnRecordings,
        pty: StartedPty,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let scrollback_lines = resolve_scrollback_lines(spec.scrollback_limit);
        let mut vt_cfg = GhosttyConfig::new(spec.size);
        vt_cfg.cell_px = spec.cell_px;
        vt_cfg.scrollback_lines = scrollback_lines;
        vt_cfg.image_store = Some(Arc::clone(&self.shared.image_store));
        vt_cfg.host_name = apack_os::host_name();

        let engine = match GhosttyEngine::new(vt_cfg) {
            Ok(e) => e,
            Err(err) => {
                self.refuse_start(session_id, conn, req_id, ErrorCode::Pty, &err.to_string(), permit);
                return;
            }
        };

        let marks_mode = match spec.marks_key {
            Some(key) => MarksMode::Keyed(key),
            None => MarksMode::Claimed,
        };
        let mut machine = SessionMachine::new(session_id, engine, spec.resize_policy, marks_mode, spec.cell_px);

        // Optional dual-layer restoration BEFORE the shell's output is read: the keyframe now, its
        // records replayed by the shard within the session's VT budget, the shell's output after them.
        let mut replay = None;
        if let Some(slice) = recordings.restored {
            match restore_machine(
                &mut machine,
                slice,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
                scrollback_lines,
                spec.marks_key,
                spec.size,
                spec.cell_px,
            ) {
                Ok(pending) => replay = Some(pending),
                Err(err) => {
                    let message = format!("restore failed: {err}");
                    self.refuse_start(session_id, conn, req_id, ErrorCode::Pty, &message, permit);
                    return;
                }
            }
        }

        let created_ms = recordings.wal.as_ref().map_or_else(now_unix_ms, StartedRecording::opened_ms);

        let (live_pty, spawned) = match self.take_over(session_id, pty) {
            Ok(taken) => taken,
            Err((code, message)) => {
                self.refuse_start(session_id, conn, req_id, code, &message, permit);
                return;
            }
        };

        let pid_target = i32::try_from(spawned.pid).ok().and_then(SignalTarget::new);
        let kept = spec.kept;
        let (image_scanner, image_worker) = if spec.image_files {
            (Some(ImageScanner::default()), Some(Arc::new(ImageWorker::default())))
        } else {
            (None, None)
        };
        let mut live_sess = LiveSession {
            machine,
            pty: Some(live_pty),
            child: Some(spawned.child),
            killer: Some(spawned.killer),
            tree: spawned.tree,
            pid: pid_target,
            kept,
            rewound: false,
            created_ms,
            wal: recordings.wal.map(StartedRecording::take_over),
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
            wait_holds: std::collections::HashMap::new(),
            vt_budget: super::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay,
        };

        // Persist any restored image blobs BEFORE starting segment 0's KeyframeV2 via the unified
        // blob-gated rollover path (deferring cleanly if large restored blobs fill WAL backlog).
        if live_sess.wal.is_some() {
            live_sess.pending_wal_rollover = true;
            maybe_rollover_wal(
                &mut live_sess,
                created_ms,
                true,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
            );
            // Nobody is subscribed to the session yet: this is no news to anyone.
            live_sess.machine.set_recording(live_sess.recording(), &mut Vec::new());
        }

        self.sessions.insert(session_id, live_sess);
        self.load.store(self.sessions.len(), Ordering::Relaxed);

        self.emit(ReactorEvent::SessionRegistered {
            session: session_id,
            owner: conn,
            shard_idx: self.shard_idx,
            rewound: false,
            kept,
        });
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Spawned { session: session_id, pid: pid_target },
            permit,
        });
    }

    /// Takes over the program started for `session_id`: the shard is woken when it writes and when it
    /// exits. A program that cannot be watched is ended.
    ///
    /// PTY EOF does not always follow an exit: a job the shell left running can hold the terminal open,
    /// and ConPTY stays open for as long as the broker holds it.
    fn take_over(&mut self, session_id: SessionId, mut started: StartedPty) -> Result<(LivePty, TakenOver), Refusal> {
        let spawned = started.0.as_ref().expect("a started program is taken over once");
        let wake = self.self_wake.clone();
        spawned.on_leader_exit(move || wake.wake()).map_err(|err| (err.error_code(), err.to_string()))?;

        let SpawnedPty { pid, tree, master, child, killer } = started.0.take().expect("it was there above");
        match self.watch_terminal(session_id, master) {
            Ok(live_pty) => Ok((live_pty, TakenOver { pid, tree, child, killer })),
            Err((master, refusal)) => {
                started.0 = Some(SpawnedPty { pid, tree, master, child, killer });
                Err(refusal)
            }
        }
    }

    /// Has the shard woken when there is output to read from `master`, which is given back if it cannot be.
    #[cfg(unix)]
    fn watch_terminal(&mut self, session_id: SessionId, master: PtyMaster) -> Result<LivePty, (PtyMaster, Refusal)> {
        let token = PollToken(session_id.get());
        match self.poller.register(token, master.fd(), Interest::READ) {
            Ok(()) => {
                self.token_to_session.insert(token, session_id);
                Ok(LivePty::Unix { master, token, eof: false, write_broken: false })
            }
            Err(err) => Err((master, (ErrorCode::Pty, err.to_string()))),
        }
    }

    pub(super) fn handle_rewind(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        record_dir: String,
        at_ms: Option<u64>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if self.tearing_down_all {
            self.refuse_start(session_id, conn, req_id, ErrorCode::Busy, "broker is shutting down", permit);
            return;
        }
        self.open_for_rewind(session_id, conn, req_id, record_dir, at_ms, permit);
    }

    /// Starts the rewound session that shows `recording`, once it is open.
    pub(super) fn start_rewound(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        recording: RewoundRecording,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let RewoundRecording { reader, slice, first_ms, last_ms, target_ms } = recording;
        let duration_ms = last_ms.saturating_sub(first_ms);
        let fresh_engine = match build_keyframe_engine(
            &slice,
            &self.shared.engine_abi_hash,
            &self.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
        ) {
            Ok(e) => e,
            Err(err) => {
                self.refuse_start(session_id, conn, req_id, ErrorCode::Pty, &err.to_string(), permit);
                return;
            }
        };

        let (machine, replay) = replaying_machine(session_id, fresh_engine, slice);
        let actual_offset_ms = target_ms.saturating_sub(first_ms);

        self.sessions.insert(
            session_id,
            LiveSession {
                machine,
                pty: None,
                child: None,
                killer: None,
                tree: None,
                pid: None,
                kept: false,
                rewound: true,
                created_ms: reader.meta().created_ms,
                wal: None,
                wal_has_segment: false,
                wal_stage: Default::default(),
                pending_wal_rollover: false,
                wal_images_gen: 0,
                wal_written_blobs: HashMap::new(),
                wal_blob_retry_needed: false,
                wal_keyframe: Default::default(),
                rewind_reader: Some(Arc::new(reader)),
                rewind_at_ms: actual_offset_ms,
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
                wait_holds: std::collections::HashMap::new(),
                vt_budget: super::VtBudget::default(),
                vt_backlog: Vec::new(),
                replay: Some(replay),
            },
        );
        self.load.store(self.sessions.len(), Ordering::Relaxed);

        self.emit(ReactorEvent::SessionRegistered {
            session: session_id,
            owner: conn,
            shard_idx: self.shard_idx,
            rewound: true,
            kept: false,
        });
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Rewound { session: session_id, duration_ms, at_ms: actual_offset_ms },
            permit,
        });
    }

    pub(super) fn handle_seek(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        at_ms: u64,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let Some(sess) = self.sessions.get(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let Some(reader) = &sess.rewind_reader else {
            self.send_error(
                conn,
                StreamId::CONTROL,
                req_id,
                ErrorCode::Malformed,
                "session is not a rewound recording",
                permit,
            );
            return;
        };
        let reader = Arc::clone(reader);
        self.open_for_seek(session_id, conn, req_id, reader, at_ms, permit);
    }

    /// Shows the moment a `Seek` asked for, once it has been read, in place of what the session shows
    /// or is still replaying.
    pub(super) fn show_moment(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        moment: SoughtMoment,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let SoughtMoment { slice, offset_ms } = moment;
        let fresh_engine = match build_keyframe_engine(
            &slice,
            &self.shared.engine_abi_hash,
            &self.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
        ) {
            Ok(e) => e,
            Err(err) => {
                self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                return;
            }
        };
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let mut effects = Vec::new();
        // What a replay part way has changed is announced before it is replaced: the next one announces
        // only what changes from there.
        abandon_replay(sess, &self.shared.wal_reaper, &mut effects);
        sess.install_restored_engine(fresh_engine, slice, None, true, &mut effects);
        sess.rewind_at_ms = offset_ms;

        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Sought { at_ms: offset_ms },
            permit: permit.clone(),
        });
        self.apply_effects_with_permit(session_id, effects, permit);
    }

    pub(super) fn handle_kill(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if !self.sessions.contains_key(&session_id) {
            self.send_no_such_session(conn, req_id, permit);
            return;
        }
        self.end_session(session_id, End::Kill);
        self.send_ok(conn, StreamId::CONTROL, req_id, permit);
    }

    pub(super) fn handle_signal(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        signal: SignalKind,
        scope: SignalScope,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let Some(sess) = self.sessions.get(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let Some(pid) = sess.pid else {
            self.send_error(
                conn,
                StreamId::CONTROL,
                req_id,
                ErrorCode::Malformed,
                "session has no live process",
                permit,
            );
            return;
        };
        match deliver_signal(pid.pid() as u32, signal, scope) {
            Ok(()) => self.send_ok(conn, StreamId::CONTROL, req_id, permit),
            Err(err) => self.send_error(conn, StreamId::CONTROL, req_id, err.error_code(), &err.to_string(), permit),
        }
    }

    pub(super) fn handle_owns(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        pid: SignalTarget,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let Some(sess) = self.sessions.get(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let owned = match &sess.tree {
            Some(tree) => match tree.owns(pid.pid() as u32) {
                Ok(v) => v,
                Err(err) => {
                    self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                    return;
                }
            },
            None => false,
        };
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::OwnsReply { owned },
            permit,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_attach(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
        flags: SubFlags,
        initial_viewport: Option<ViewportHint>,
        already_detached: bool,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let mut effects = Vec::new();
        let reply = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                self.send_no_such_session(conn, req_id, permit);
                return;
            };
            // If a priority `Detach` already overtook this queued `Attach`, skip mutating session
            // state (`attach_stream`, viewport resize / `SIGWINCH`, WAL `Resize`, and view publish)
            // and emit only the correlated `Attached` reply so the stream's request ID resolves cleanly.
            if !already_detached {
                sess.machine.attach_stream((conn, stream_id), attachment_id, flags, initial_viewport, &mut effects);
                if flags.contains(SubFlags::VIEW) {
                    sess.view_slot_free.insert(attachment_id);
                }
                if flags.contains(SubFlags::RAW_OUTPUT) {
                    sess.raw.active.insert(attachment_id, ((conn, stream_id), sess.raw.shed));
                }
            }
            let meta = sess.machine.vt().meta();
            let foreground = match &sess.pty {
                #[cfg(unix)]
                Some(LivePty::Unix { master, .. }) => master.foreground_process(),
                _ => None,
            };
            BrokerMsg::Attached {
                session: session_id,
                stream_id,
                size: meta.size,
                epoch: meta.epoch,
                first_active_line: meta.first_active_line,
                scrollback_lines: meta.scrollback_lines,
                foreground,
                statuses: sess.machine.active_statuses(),
            }
        };
        if already_detached {
            self.emit(ReactorEvent::SendMsg {
                conn,
                stream_id: StreamId::CONTROL,
                attachment: Some(attachment_id),
                req_id,
                priority: OutboundPriority::Control,
                msg: reply,
                permit,
            });
            return;
        }
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: Some(attachment_id),
            req_id,
            priority: OutboundPriority::Control,
            msg: reply,
            permit: permit.clone(),
        });
        self.apply_effects_with_permit(session_id, effects, permit);
    }
}

/// Resolves `SpawnSpec::scrollback_limit` (`0` selects [`DEFAULT_SCROLLBACK_LINES`], clamped to
/// [`apack_proto::MAX_SCROLLBACK_LINES`]).
pub(crate) fn resolve_scrollback_lines(limit: u32) -> usize {
    let requested = if limit == 0 { DEFAULT_SCROLLBACK_LINES } else { limit as usize };
    requested.min(apack_proto::MAX_SCROLLBACK_LINES as usize)
}
