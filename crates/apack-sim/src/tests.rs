use apack_core::lease::ConnId;
use apack_core::marks::MarksMode;
use apack_core::session::{SessionEffect, SessionMachine, StreamAttachmentId};
use apack_core::time::{TimestampMs, WallMs};
use apack_core::vt::{CompressStep, PasteEncode, VtEngine};
use apack_proto::messages::{BrokerMsg, ClientMsg};
use apack_proto::types::{
    CellPos, CellPx, CellSpan, CursorShape, FrameCredit, GridSize, KeyAction, KeyInput, MarksKey, NonZeroStreamId,
    PasteOutcome, PointerAction, PointerInput, RequestId, ResizePolicy, SessionId, StreamId, SubFlags, ViewportHint,
    WaitCondition, WaitOutcome,
};

use crate::mock_vt::MockVt;
use crate::world::{ClientViewModel, Rng64, SimWorld};

#[test]
fn mock_vt_one_byte_split_and_queries() {
    let grid = GridSize::new(20, 4).unwrap();
    let mut whole = MockVt::new(grid, 10);
    let mut by_one = MockVt::new(grid, 10);
    let stream = b"\x1b]0;my-title\x07\x1b]7;/tmp\x07\x1b]133;A\x07hello world\r\nfoo bar baz\r\n\x1b[6n\x1b[?2026h\x1b[?2026l\x07";

    let mut ev_whole = Vec::new();
    whole.feed(stream, &mut ev_whole);

    let mut ev_one = Vec::new();
    for b in stream {
        by_one.feed(std::slice::from_ref(b), &mut ev_one);
    }
    assert_eq!(ev_whole, ev_one);
    assert_eq!(whole.meta(), by_one.meta());

    // Word/line/text/rect/search queries
    let w = whole.word_at(CellPos { line: 0, col: 7 }, " ").unwrap();
    assert_eq!(w, CellSpan { start: CellPos { line: 0, col: 6 }, end: CellPos { line: 0, col: 10 } });
    assert_eq!(whole.text_of(w, usize::MAX), "world");
    assert_eq!(whole.word_at(CellPos { line: 0, col: 5 }, " ").unwrap().start.col, 5);
    assert!(whole.word_at(CellPos { line: 99, col: 0 }, " ").is_none());

    let l = whole.line_at(1).unwrap();
    assert_eq!(whole.text_of(l, usize::MAX), "foo bar baz");
    assert!(whole.line_at(99).is_none());

    let rect = whole
        .text_of_rect(CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 1, col: 2 } }, usize::MAX);
    assert_eq!(rect, "hel\nfoo");

    let mut found = Vec::new();
    assert!(!whole.search_lines(0, 4, "WORLD", false, 10, &mut found));
    assert_eq!(found.len(), 1);
    assert_eq!(found[0], w);

    // Search limit truncation
    let mut lim = Vec::new();
    assert!(whole.search_lines(0, 4, "o", true, 1, &mut lim));
    assert_eq!(lim.len(), 1);

    // Alt-screen bumps epoch, resize bumps epoch, scrollback compression steps to Done
    let ep0 = whole.meta().epoch;
    let mut ev = Vec::new();
    whole.feed(b"\x1b[?1049hALT\x1b[?1049l", &mut ev);
    assert_eq!(whole.meta().epoch, ep0 + 2);

    for i in 0..8 {
        whole.feed(format!("line-{i}\r\n").as_bytes(), &mut ev);
    }
    assert!(whole.scrollback_bytes() > 0);
    assert_eq!(whole.compress_step(2), CompressStep::More);
    while whole.compress_step(10) == CompressStep::More {}
    assert_eq!(whole.compress_step(1), CompressStep::Done);

    // Key/pointer/focus/paste/cursor-defaults
    let mut out = Vec::new();
    whole.encode_key(
        &KeyInput {
            code: "Enter".into(),
            action: KeyAction::Press,
            modifiers: 0,
            text: String::new(),
            unshifted_codepoint: 0,
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\r");
    whole.encode_focus(true, &mut out);
    whole.encode_focus(false, &mut out);
    assert!(out.ends_with(b"\x1b[I\x1b[O"));
    assert_eq!(whole.encode_paste("ls\n", false), PasteEncode::Unsafe);
    assert_eq!(whole.encode_paste("ls\n", true), PasteEncode::Bytes(b"ls\n".to_vec()));
    whole.set_cursor_defaults(CursorShape::Bar, true);
    assert_eq!(whole.meta().cursor.shape, CursorShape::Bar);

    let mut ptr_out = Vec::new();
    let mut held = 0u8;
    whole.encode_pointer(
        &PointerInput {
            action: PointerAction::Press,
            button: 0,
            modifiers: 0,
            x_px: 1,
            y_px: 2,
            cell_px: CellPx::default(),
        },
        &mut held,
        &mut ptr_out,
    );
    assert!(ptr_out.is_empty());
}

#[test]
fn deterministic_chaos_simulation_is_reproducible_and_upholds_all_oracles() {
    let r1 = SimWorld::run_chaos(0xDEAD_BEEF_CAFE_1234, 120);
    let r2 = SimWorld::run_chaos(0xDEAD_BEEF_CAFE_1234, 120);
    assert_eq!(r1, r2, "identical seed must produce bit-for-bit identical simulation trace");
    assert!(r1.wire_frames_decoded > 50);
    assert!(r1.frames_verified > 20);
    assert!(r1.keyed_commands_finished > 0);
    assert!(r1.waits_completed > 0);
    assert!(r1.rows_replies_verified > 0, "FetchRows must be exercised and verified in chaos");
    assert!(r1.program_statuses_seen > 0, "OSC 7501 ProgramStatus must be exercised in chaos");
    assert!(r1.pty_pause_toggles > 0, "BACKPRESSURE_PTY pause/resume must be exercised in chaos");

    // Run across multiple independent seeds
    for seed in [0u64, 1, 7, 42, 1337] {
        let rep = SimWorld::run_chaos(seed, 80);
        assert!(rep.frames_verified > 10);
        assert_ne!(rep.trace_hash, 0);
    }
    assert_ne!(Rng64::new(0).next_u64(), Rng64::new(1).next_u64());
}

#[test]
fn sim_world_viewport_minfit_hidden_views_and_disconnect() {
    let mut world = SimWorld::new(77);
    let s1 = SessionId::new(1).unwrap();
    let c1 = ConnId::new(1).unwrap();
    let c2 = ConnId::new(2).unwrap();
    let st1 = NonZeroStreamId::new(1).unwrap();
    let st2 = NonZeroStreamId::new(2).unwrap();

    world.add_session(s1, GridSize::new(100, 40).unwrap(), ResizePolicy::MinFit, MarksMode::Claimed);
    world.connect_client(c1);
    world.connect_client(c2);

    // c1 visible (80x24), c2 hidden (20x5) -> hidden view MUST NOT shrink terminal under MinFit!
    world.send_client_msg(
        c1,
        StreamId::CONTROL,
        RequestId::from_raw(2),
        &ClientMsg::Attach {
            session: s1,
            stream_id: st1,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: Some(ViewportHint {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                visible: true,
                focused: true,
            }),
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 262_144 },
        },
    );
    world.send_client_msg(
        c2,
        StreamId::CONTROL,
        RequestId::from_raw(2),
        &ClientMsg::Attach {
            session: s1,
            stream_id: st2,
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: Some(ViewportHint {
                size: GridSize::new(20, 5).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                visible: false,
                focused: false,
            }),
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 262_144 },
        },
    );

    world.feed_pty(s1, b"hello minfit\r\n");
    world.assert_views_match_ground_truth();

    // Now make c2 visible (60x30) -> MinFit computes min(80,60)=60 cols, min(24,30)=24 rows
    world.send_client_msg(
        c2,
        st2.as_stream_id(),
        RequestId::from_raw(3),
        &ClientMsg::ViewportHint(ViewportHint {
            size: GridSize::new(60, 30).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            visible: true,
            focused: false,
        }),
    );
    world.assert_views_match_ground_truth();

    // Disconnect c2 cleanly
    world.disconnect_client(c2);
    world.advance(50);
    world.assert_views_match_ground_truth();
}

#[test]
fn text_wait_rescan_is_shared_and_new_output_does_not_postpone_it() {
    use apack_core::SEARCH_COALESCE_MS;
    use apack_core::time::WallMs;

    for (prefix, first, second) in
        [(b"".as_slice(), "first\n", "second\n"), ([b'x'; 400].as_slice(), "first ", "second\nline")]
    {
        let mut vt = MockVt::new(GridSize::new(40, 24).unwrap(), 64);
        vt.feed(prefix, &mut Vec::new());
        vt.take_dirty_viewport();
        let mut session = SessionMachine::new(
            SessionId::new(1).unwrap(),
            vt,
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let mut effects = Vec::new();
        let ts = TimestampMs::from_millis;
        for (id, text) in [(1, "plain"), (2, first), (3, second)] {
            session.register_wait(
                ConnId::new(u64::from(id)).unwrap(),
                RequestId::from_raw(id),
                WaitCondition::Text(text.into()),
                1_000,
                ts(0),
                &mut effects,
            );
        }
        for now in [1, 10, 20] {
            session.on_pty_output(b"x", ts(now), WallMs::from_millis(now), &mut effects);
            assert_eq!(session.next_deadline(), Some(ts(1 + SEARCH_COALESCE_MS)));
        }
        session.poll_timers(ts(1 + SEARCH_COALESCE_MS), &mut effects);
        assert_eq!(session.next_deadline(), Some(ts(1_000)));
        session.cancel_waiters_for_conn(ConnId::new(2).unwrap());
        session.cancel_waiters_for_conn(ConnId::new(3).unwrap());
        session.on_pty_output(b"z", ts(201), WallMs::from_millis(201), &mut effects);
        assert_eq!(session.next_deadline(), Some(ts(1_000)));
    }
}

#[test]
fn session_machine_direct_rpcs_and_wait_outcomes() {
    let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let vt = MockVt::new(GridSize::new(40, 6).unwrap(), 64);
    let mut sess = SessionMachine::with_pty_write_cap(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::ExplicitOverride,
        MarksMode::Keyed(key),
        CellPx { width: 8, height: 16 },
        8,
    );
    let c1 = ConnId::new(1).unwrap();
    let st1 = NonZeroStreamId::new(1).unwrap();
    let att1 = apack_core::session::StreamAttachmentId::new(1).unwrap();
    let mut fx = Vec::new();
    sess.attach_stream((c1, st1), att1, SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);

    // ExplicitResize updates size even under ExplicitOverride
    fx.clear();
    sess.handle_stream_msg(
        (c1, st1),
        att1,
        RequestId::from_raw(1),
        ClientMsg::ExplicitResize { size: GridSize::new(50, 8).unwrap(), cell_px: CellPx { width: 9, height: 18 } },
        &mut fx,
    );
    assert_eq!(sess.current_size(), GridSize::new(50, 8).unwrap());
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::ResizePty { .. })));

    // Bounded PTY write queue returns ErrorCode::Pty when exceeded
    fx.clear();
    sess.handle_stream_msg(
        (c1, st1),
        att1,
        RequestId::from_raw(2),
        ClientMsg::Write { data: b"123456789".to_vec() },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::Error { code: apack_proto::types::ErrorCode::Pty, .. }, .. }
    )));
    sess.handle_stream_msg(
        (c1, st1),
        att1,
        RequestId::from_raw(3),
        ClientMsg::Write { data: b"abcd".to_vec() },
        &mut fx,
    );
    assert_eq!(sess.pty_write_len(), 4);
    assert_eq!(sess.drain_pty_write(2), b"ab");
    assert_eq!(sess.drain_pty_write(10), b"cd");

    // Paste unsafe gate
    fx.clear();
    sess.handle_stream_msg(
        (c1, st1),
        att1,
        RequestId::from_raw(4),
        ClientMsg::Paste { text: "rm -rf /\n".into(), allow_unsafe: false },
        &mut fx,
    );
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Pasted { outcome: PasteOutcome::Unsafe }, .. }))
    );

    // Wait(Exit) wakes with Met on process exit; Wait(Idle) wakes with Exited
    fx.clear();
    sess.register_wait(c1, RequestId::from_raw(5), WaitCondition::Exit, 5_000, TimestampMs::from_millis(10), &mut fx);
    sess.register_wait(c1, RequestId::from_raw(6), WaitCondition::Idle, 5_000, TimestampMs::from_millis(10), &mut fx);
    sess.on_process_exit(Some(0), None, Vec::new(), apack_core::time::WallMs::from_millis(20), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
        if *req_id == RequestId::from_raw(5)
    )));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited }, .. }
        if *req_id == RequestId::from_raw(6)
    )));

    // ClientViewModel scroll-down path coverage
    let mut vm = ClientViewModel::new(GridSize::new(10, 3).unwrap());
    vm.apply_frame(&apack_proto::messages::FrameUpdate {
        seq: 1,
        epoch: 1,
        size: GridSize::new(10, 3).unwrap(),
        first_active_line: 5,
        scrollback_lines: 5,
        scroll_delta: 0,
        cursor: sess.vt().meta().cursor,
        modes: sess.vt().meta().modes,
        palette: None,
        rows: vec![],
        images_gen: 0,
        full_sync: true,
    });
    vm.apply_frame(&apack_proto::messages::FrameUpdate {
        seq: 2,
        epoch: 1,
        size: GridSize::new(10, 3).unwrap(),
        first_active_line: 5,
        scrollback_lines: 4,
        scroll_delta: -1,
        cursor: sess.vt().meta().cursor,
        modes: sess.vt().meta().modes,
        palette: None,
        rows: vec![],
        images_gen: 0,
        full_sync: false,
    });
    assert_eq!(vm.last_seq, 2);

    // Extreme u64::MAX span must clamp safely without hanging/OOM
    assert_eq!(
        sess.vt().text_of(
            CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: u64::MAX, col: u16::MAX } },
            usize::MAX,
        ),
        "\n\n\n\n\n\n\n"
    );
    assert_eq!(
        sess.vt().text_of_rect(
            CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: u64::MAX, col: u16::MAX } },
            usize::MAX,
        ),
        "\n\n\n\n\n\n\n"
    );

    // SimWorld exit flushes final dirty view (including released DEC 2026 sync hold) strictly BEFORE Exited
    // detaches a !RAW_OUTPUT stream.
    let mut world = SimWorld::new(77);
    let sid = SessionId::new(1).unwrap();
    let conn = ConnId::new(1).unwrap();
    let st = NonZeroStreamId::new(1).unwrap();
    world.add_session(sid, GridSize::new(40, 6).unwrap(), ResizePolicy::ExplicitOverride, MarksMode::Keyed(key));
    world.connect_client(conn);
    world.send_client_msg(
        conn,
        StreamId::CONTROL,
        RequestId::from_raw(1),
        &ClientMsg::Attach {
            session: sid,
            stream_id: st,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 262_144 },
        },
    );
    world.feed_pty(sid, b"\x1b[?2026hSIM_FINAL_SYNC");
    world.exit_session(sid, Some(0), None);
    let view = world.client_view(conn, st).expect("client view");
    assert!(
        view.rows.iter().any(|r| r.contains("SIM_FINAL_SYNC")),
        "final frame held under DEC 2026 sync hold must flush before Exited on !RAW_OUTPUT stream"
    );

    // L13: Even when pacer credit is exhausted (`auto_ack = false`), `exit_session` flushes the
    // final frame via `publish_final_frame` (non-droppable P2 Event lane) ahead of `Exited`.
    let mut world2 = SimWorld::new(42);
    let sid2 = SessionId::new(2).unwrap();
    world2.add_session(sid2, GridSize::new(40, 6).unwrap(), ResizePolicy::LatestActive, MarksMode::Claimed);
    let conn2 = ConnId::new(2).unwrap();
    world2.connect_client(conn2);
    world2.set_auto_ack(false);
    let st2 = NonZeroStreamId::new(2).unwrap();
    world2.send_client_msg(
        conn2,
        StreamId::CONTROL,
        RequestId::from_raw(2),
        &ClientMsg::Attach {
            session: sid2,
            stream_id: st2,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 262_144 },
        },
    );
    world2.feed_pty(sid2, b"FIRST_CONSUMES_CREDIT\r\n");
    world2.feed_pty(sid2, b"FINAL_WHILE_PACER_STALLED");
    world2.exit_session(sid2, Some(0), None);
    let view2 = world2.client_view(conn2, st2).expect("client view2");
    assert!(
        view2.rows.iter().any(|r| r.contains("FINAL_WHILE_PACER_STALLED")),
        "exit_session must route final frame through publish_final_frame even with 0 pacer credit"
    );
}

#[test]
fn pr114_round6_sim_cumulative_search_cap_and_view_only_exit() {
    // 1. M3: SimWorld incremental search deltas crossing MAX_SEARCH_MATCHES must stay converged
    //    with full-scan ground truth (and recover surviving older matches if newer lines clear).
    let mut world = SimWorld::new(601);
    let sid = SessionId::new(1).unwrap();
    // Scrollback deep enough to hold more than MAX_SEARCH_MATCHES matching lines: with the default 256
    // the cap is never reached and the test passes with the truncation bookkeeping reverted.
    world.add_session_with_scrollback(
        sid,
        GridSize::new(40, 20).unwrap(),
        4096,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
    );
    let conn = ConnId::new(1).unwrap();
    world.connect_client(conn);
    let st = NonZeroStreamId::new(1).unwrap();
    world.send_client_msg(
        conn,
        StreamId::CONTROL,
        RequestId::from_raw(1),
        &ClientMsg::Attach {
            session: sid,
            stream_id: st,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 262_144 },
        },
    );
    // Emit 1200 lines matching "hit" (below MAX_SEARCH_MATCHES = 2000), then start search watch.
    let mut batch1 = Vec::new();
    for _ in 0..1200 {
        batch1.extend_from_slice(b"hit\r\n");
    }
    world.feed_pty(sid, &batch1);
    world.send_client_msg(
        conn,
        st.as_stream_id(),
        RequestId::from_raw(2),
        &ClientMsg::SetSearch { query: "hit".into(), case_sensitive: true },
    );
    world.assert_searches_match_ground_truth();

    // Emit 1000 more matching lines -> cumulative 2200 > MAX_SEARCH_MATCHES.
    let mut batch2 = Vec::new();
    for _ in 0..1000 {
        batch2.extend_from_slice(b"hit\r\n");
    }
    world.feed_pty(sid, &batch2);
    world.advance(200);
    world.assert_searches_match_ground_truth();

    assert!(world.client_search(conn, st).expect("search model").truncated, "2200 matches must be cut at the cap");

    // Emit non-matching lines to mutate active viewport while truncated -> remains converged.
    world.feed_pty(sid, b"clean\r\nclean\r\n");
    world.advance(200);
    world.assert_searches_match_ground_truth();

    // Enough clean lines to push every match out of the scrollback: back under the cap, and no longer truncated.
    let clean = b"clean\r\n".repeat(4200);
    world.feed_pty(sid, &clean);
    world.advance(200);
    world.assert_searches_match_ground_truth();
    let history = &world.client_search(conn, st).expect("search model").truncated_history;
    let first_true = history.iter().position(|&t| t).expect("the client must have been told the matches were cut");
    assert!(history[first_true..].contains(&false), "and then that they no longer are: {history:?}");
    assert_eq!(history.last(), Some(&false));

    // 2. L7: VIEW-only stream (without SubFlags::EVENTS) under exhausted pacer credit still
    //    flushes its final frame on exit_session.
    let mut world_vo = SimWorld::new(602);
    let sid_vo = SessionId::new(2).unwrap();
    world_vo.add_session(sid_vo, GridSize::new(40, 6).unwrap(), ResizePolicy::LatestActive, MarksMode::Claimed);
    let conn_vo = ConnId::new(2).unwrap();
    world_vo.connect_client(conn_vo);
    world_vo.set_auto_ack(false);
    let st_vo = NonZeroStreamId::new(2).unwrap();
    world_vo.send_client_msg(
        conn_vo,
        StreamId::CONTROL,
        RequestId::from_raw(1),
        &ClientMsg::Attach {
            session: sid_vo,
            stream_id: st_vo,
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 262_144 },
        },
    );
    world_vo.feed_pty(sid_vo, b"FIRST_CREDIT\r\n");
    world_vo.feed_pty(sid_vo, b"FINAL_VIEW_ONLY_LINE");
    world_vo.exit_session(sid_vo, Some(0), None);
    let view_vo = world_vo.client_view(conn_vo, st_vo).expect("view-only client view");
    assert!(
        view_vo.rows.iter().any(|r| r.contains("FINAL_VIEW_ONLY_LINE")),
        "VIEW-only stream without EVENTS must still receive final frame on exit"
    );
}

#[test]
fn mock_vt_history_rows_say_whether_they_stopped_for_the_budget() {
    let mut vt = MockVt::new(GridSize::new(20, 4).unwrap(), 64);
    let mut ev = Vec::new();
    for i in 0..10 {
        vt.feed(format!("line-{i}\r\n").as_bytes(), &mut ev);
    }
    let meta = vt.meta();
    let total = meta.first_active_line + u64::from(meta.size.rows.get());

    let mut all = Vec::new();
    assert!(!vt.extract_history_rows(0, 5, usize::MAX, &mut all));
    assert_eq!(all.len(), 5);
    let mut past_end = Vec::new();
    assert!(!vt.extract_history_rows(total - 2, 5, usize::MAX, &mut past_end));
    assert_eq!(past_end.len(), 2);
    let mut one = Vec::new();
    assert!(vt.extract_history_rows(0, 5, 1, &mut one));
    assert_eq!(one.len(), 1);
}

/// A shell that marks its prompts, and one client attached to it.
struct Shell {
    session: SessionMachine<MockVt>,
}

impl Shell {
    fn client() -> (ConnId, NonZeroStreamId) {
        (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap())
    }

    fn new() -> Self {
        let size = GridSize::new(40, 12).unwrap();
        let mut session = SessionMachine::new(
            SessionId::new(1).unwrap(),
            MockVt::new(size, 100),
            ResizePolicy::ExplicitOverride,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let flags = SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap();
        session.attach_stream(Self::client(), Self::attachment(), flags, None, &mut Vec::new());
        Self { session }
    }

    fn attachment() -> StreamAttachmentId {
        StreamAttachmentId::new(1).unwrap()
    }

    fn prints(&mut self, bytes: &str) {
        self.session.on_pty_output(
            bytes.as_bytes(),
            TimestampMs::from_millis(1),
            WallMs::from_millis(1),
            &mut Vec::new(),
        );
    }

    /// Draws a prompt, runs `command`, and ends it where `output` leaves the cursor.
    fn runs(&mut self, command: &str, output: &str) {
        self.prints(&format!("\x1b]133;A\x07$ {command}\r\n\x1b]133;C\x07{output}\x1b]133;D;0\x07"));
    }

    fn ask(&mut self, msg: ClientMsg) -> BrokerMsg {
        let mut fx = Vec::new();
        self.session.handle_stream_msg(Self::client(), Self::attachment(), RequestId::from_raw(9), msg, &mut fx);
        let answer = fx.into_iter().find_map(|effect| match effect {
            SessionEffect::Send { req_id, msg, .. } if req_id == RequestId::from_raw(9) => Some(msg),
            _ => None,
        });
        answer.expect("an answer")
    }

    fn output(&mut self, command_id: u64) -> Option<String> {
        match self.ask(ClientMsg::CommandOutput { command_id }) {
            BrokerMsg::CommandOutputReply { text } => text,
            other => panic!("{other:?}"),
        }
    }

    /// Each command's prompt, output and end lines.
    fn lines(&mut self) -> Vec<[Option<u64>; 3]> {
        match self.ask(ClientMsg::Commands) {
            BrokerMsg::CommandsReply { commands } => {
                commands.iter().map(|c| [c.prompt_line, c.output_line, c.end_line]).collect()
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn a_commands_output_ends_before_the_next_prompt() {
    let mut shell = Shell::new();
    shell.runs("echo hi", "hi\r\n");
    shell.runs("true", "");
    shell.runs("printf abc", "abc");
    shell.prints("%\r\n\x1b]133;A\x07$ make\r\n\x1b]133;C\x07compiling\r\nlinking");
    assert_eq!(shell.output(1).as_deref(), Some("hi"));
    assert_eq!(shell.output(2).as_deref(), Some(""));
    assert_eq!(shell.output(3).as_deref(), Some("abc"));
    assert_eq!(shell.output(4).as_deref().map(str::trim_end), Some("compiling\nlinking"), "one still running");
    assert_eq!(shell.output(5), None);
    let known = [
        [Some(0), Some(1), Some(2)],
        [Some(2), Some(3), Some(3)],
        [Some(3), Some(4), Some(4)],
        [Some(5), Some(6), None],
    ];
    assert_eq!(shell.lines(), known);
}

#[test]
fn a_command_keeps_its_place_through_a_resize_and_another_screen() {
    let mut shell = Shell::new();
    shell.runs("one", "a\r\nb\r\n");
    shell.runs("two", "c");
    let lines = shell.lines();
    assert_eq!(lines, [[Some(0), Some(1), Some(3)], [Some(3), Some(4), Some(4)]]);

    let wider = GridSize::new(41, 12).unwrap();
    shell.session.handle_stream_msg(
        Shell::client(),
        Shell::attachment(),
        RequestId::from_raw(2),
        ClientMsg::ExplicitResize { size: wider, cell_px: CellPx::default() },
        &mut Vec::new(),
    );
    assert_eq!(shell.lines(), lines);
    assert_eq!(shell.output(1).as_deref(), Some("a\nb"));

    // A full-screen program has a screen of its own, where the shell's commands are nowhere.
    shell.prints("\x1b[?1049hthe editor\r\nits second line\r\nits third");
    assert_eq!(shell.lines(), [[None; 3], [None; 3]]);
    assert_eq!(shell.output(1), None, "read out of the editor");
    shell.prints("\x1b]133;A\x07\x1b]133;C\x07x\x1b]133;D\x07");
    assert_eq!(shell.lines()[2], [Some(2), Some(2), Some(2)]);

    shell.prints("\x1b[?1049l");
    assert_eq!(shell.lines(), [lines[0], lines[1], [None; 3]]);
    assert_eq!(shell.output(1).as_deref(), Some("a\nb"));
    assert_eq!(shell.output(2).as_deref(), Some("c"));
    assert_eq!(shell.output(3), None, "the editor's own");
}

#[test]
fn a_command_whose_text_has_left_the_history_has_no_place() {
    let mut shell = Shell::new();
    shell.runs("one", "a\r\n");
    shell.runs("two", &"line\r\n".repeat(50));
    let before = shell.lines();
    assert_eq!(before[1], [Some(2), Some(3), Some(53)], "scrolling into the history renumbers nothing");
    shell.prints(&"more\r\n".repeat(62));
    assert_eq!(shell.lines(), [[None; 3], [None, None, Some(53)]]);
    assert_eq!(shell.output(1), None);
    assert_eq!(shell.output(2), None, "its first lines are gone");
}
