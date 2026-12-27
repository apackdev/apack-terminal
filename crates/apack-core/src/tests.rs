use apack_proto::BULK_CHUNK_BYTES;
use apack_proto::PROTOCOL_VERSION;
use apack_proto::codec::Writer;
use apack_proto::frame::encode_fin;
use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, SpawnSpec};
use apack_proto::types::{
    CellPx, CursorShape, CursorState, ErrorCode, FrameCredit, GridSize, LeaseGraceMs, LeaseKind, NonZeroStreamId,
    RequestId, ResizePolicy, ResumeToken, SessionId, SignalKind, SignalScope, SignalTarget, StreamId, SubFlags,
    ViewModes, ViewportHint, WaitCondition,
};

use crate::auth::{
    AuthConfig, AuthSecret, compute_client_proof, compute_server_proof, ct_eq_32, verify_client_proof,
    verify_server_proof,
};
use crate::broker::{BrokerAction, BrokerCore, CloseReason, DuplicateConnId, ShardTelemetry, StreamAttachmentId};
use crate::flow::{FlowError, FramePacer, MemoryBudget, OutboundPriority, OutboundQueue, QueueOverflow, RawOutputFlow};
use crate::lease::{ConnId, LeaseError, LeaseId, LeaseTable};
use crate::time::{TimerWheel, TimestampMs};
use crate::{
    AUTH_HANDSHAKE_TIMEOUT_MS, MAX_BDP_FRAME_BYTES, MAX_IN_GRACE_LEASES, MAX_RAW_OUTPUT_CREDIT,
    MAX_SESSION_LEASES_PER_CONN, MAX_STREAMS_PER_CONN, MIN_BDP_FRAME_BYTES,
};

fn ts(ms: u64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn conn(n: u64) -> ConnId {
    ConnId::new(n).unwrap()
}

fn sid(n: u64) -> SessionId {
    SessionId::new(n).unwrap()
}

fn nz_stream(n: u32) -> NonZeroStreamId {
    NonZeroStreamId::new(n).unwrap()
}

fn att(n: u64) -> StreamAttachmentId {
    StreamAttachmentId::new(n).unwrap()
}

fn encode_client(stream: StreamId, req: u32, msg: &ClientMsg) -> Vec<u8> {
    let mut out = Vec::new();
    msg.encode_to_frame(stream, RequestId::from_raw(req), &mut out).unwrap();
    out
}

fn sample_frame() -> Box<FrameUpdate> {
    Box::new(FrameUpdate {
        seq: 0,
        epoch: 1,
        size: GridSize::new(80, 24).unwrap(),
        first_active_line: 0,
        scrollback_lines: 0,
        scroll_delta: 0,
        cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
        modes: ViewModes::default(),
        palette: None,
        rows: vec![],
        images_gen: 0,
        full_sync: true,
    })
}

fn sample_spawn() -> Box<SpawnSpec> {
    Box::new(SpawnSpec {
        argv: vec!["/bin/sh".to_owned()],
        cwd: None,
        env: vec![],
        size: GridSize::new(80, 24).unwrap(),
        cell_px: CellPx::default(),
        scrollback_limit: 1000,
        marks_key: None,
        resize_policy: ResizePolicy::LatestActive,
        record_dir: None,
        restore_from: None,
        image_files: false,
        kept: false,
    })
}

fn handshake_ready(broker: &mut BrokerCore, cid: ConnId, now: TimestampMs) {
    broker.open_connection(cid, [0x22; 32], now).unwrap();
    let mut actions = Vec::new();
    let hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            client_nonce: [0x11; 32],
            client_name: "test".to_owned(),
        },
    );
    broker.feed_bytes(cid, &hello, now, &mut actions);
    let reply = broker.pop_outbound(cid).expect("HelloOk");
    assert!(matches!(reply.msg, BrokerMsg::HelloOk { auth_required: false, .. }));
}

#[test]
fn timer_wheel_ordering_cancellation_and_exact_deadlines() {
    let t0 = TimestampMs::ZERO;
    assert_eq!(t0.as_millis(), 0);
    assert_eq!(ts(100).saturating_add(50).as_millis(), 150);
    assert_eq!(ts(100).saturating_sub(ts(30)), 70);
    assert_eq!(ts(30).saturating_sub(ts(100)), 0);

    let mut wheel = TimerWheel::<&str>::default();
    assert!(wheel.is_empty());
    assert_eq!(wheel.len(), 0);
    assert_eq!(wheel.next_deadline(), None);

    let id_b = wheel.schedule(ts(200), "b");
    let id_a1 = wheel.schedule(ts(100), "a1");
    let id_a2 = wheel.schedule(ts(100), "a2");
    let id_c = wheel.schedule(ts(150), "c");
    assert_eq!(id_b.get(), 1);
    assert_eq!(id_a1.get(), 2);
    assert!(!wheel.is_empty());
    assert_eq!(wheel.len(), 4);
    assert_eq!(wheel.next_deadline(), Some(ts(100)));

    assert_eq!(wheel.cancel(id_c), Some("c"));
    assert_eq!(wheel.cancel(id_c), None);
    assert_eq!(wheel.len(), 3);

    let mut fired = Vec::new();
    wheel.poll_expired(ts(99), &mut fired);
    assert!(fired.is_empty());

    wheel.poll_expired(ts(100), &mut fired);
    assert_eq!(fired, vec![(id_a1, "a1"), (id_a2, "a2")]);
    assert_eq!(wheel.next_deadline(), Some(ts(200)));
    assert_eq!(wheel.cancel(id_a1), None);

    fired.clear();
    wheel.poll_expired(ts(250), &mut fired);
    assert_eq!(fired, vec![(id_b, "b")]);
    assert!(wheel.is_empty());
    assert_eq!(wheel.next_deadline(), None);
}

#[test]
fn mutual_hmac_auth_domain_separation_and_redaction() {
    let secret = AuthSecret::new([0x42; 32]);
    let other_secret = AuthSecret::new([0x43; 32]);
    assert_eq!(secret, AuthSecret::new([0x42; 32]));
    assert_ne!(secret, other_secret);
    assert_eq!(format!("{secret:?}"), "AuthSecret([REDACTED])");
    assert_eq!(secret.as_bytes(), &[0x42; 32]);
    assert!(!AuthConfig::None.is_required());
    assert!(AuthConfig::Required(secret.clone()).is_required());

    let c_nonce = [0xAA; 32];
    let s_nonce = [0xBB; 32];
    let c_proof = compute_client_proof(&secret, &c_nonce, &s_nonce);
    let s_proof = compute_server_proof(&secret, &s_nonce, &c_nonce);
    assert_ne!(c_proof, [0; 32]);
    assert_ne!(c_proof, [1; 32]);
    assert_ne!(s_proof, [0; 32]);
    assert_ne!(s_proof, [1; 32]);
    assert_ne!(c_proof, s_proof);
    assert_ne!(c_proof, compute_client_proof(&secret, &[0xAB; 32], &s_nonce));
    assert_ne!(s_proof, compute_server_proof(&secret, &[0xBC; 32], &c_nonce));

    assert!(verify_client_proof(&secret, &c_nonce, &s_nonce, &c_proof));
    assert!(verify_server_proof(&secret, &s_nonce, &c_nonce, &s_proof));
    assert!(!verify_server_proof(&secret, &c_nonce, &s_nonce, &c_proof));
    assert!(!verify_client_proof(&secret, &s_nonce, &c_nonce, &s_proof));

    let mut bad = c_proof;
    bad[31] ^= 1;
    assert!(!verify_client_proof(&secret, &c_nonce, &s_nonce, &bad));
    assert!(!ct_eq_32(&c_proof, &bad));
    assert!(ct_eq_32(&c_proof, &c_proof));
}

#[test]
fn frame_pacer_bdp_clamping_paused_unpause_ewma_and_ack_validation() {
    // Hidden view attached paused (max_frames = 0) can un-pause via FrameAck(seq=0) before any frame is sent
    let mut paused = FramePacer::new(FrameCredit { max_frames: 0, max_bytes: 100_000 });
    assert!(paused.is_paused());
    assert!(!paused.can_send(1));
    assert_eq!(paused.peek_next_seq(), 1);
    paused.on_ack(0, FrameCredit { max_frames: 2, max_bytes: 100_000 }, ts(50)).unwrap();
    assert!(!paused.is_paused());
    assert!(paused.can_send(1_000));
    assert_eq!(paused.ewma_rtt_ms(), None);

    // Byte window clamping
    let low = FramePacer::new(FrameCredit { max_frames: 3, max_bytes: 1_000 });
    assert_eq!(low.effective_max_bytes(), MIN_BDP_FRAME_BYTES);
    let high = FramePacer::new(FrameCredit { max_frames: 3, max_bytes: 99_000_000 });
    assert_eq!(high.effective_max_bytes(), MAX_BDP_FRAME_BYTES);

    let mut pacer = FramePacer::new(FrameCredit { max_frames: 3, max_bytes: 40_000 });
    assert!(!pacer.is_paused());
    assert_eq!(pacer.ewma_rtt_ms(), None);

    // First frame allowed even if larger than max_bytes (prevents full-sync deadlock)
    assert!(pacer.can_send(100_000));
    assert_eq!(pacer.peek_next_seq(), 1);
    let s1 = pacer.on_send(30_000, ts(100));
    assert_eq!(s1, 1);
    assert_eq!(pacer.peek_next_seq(), 2);
    assert_eq!(pacer.in_flight_frames(), 1);
    assert_eq!(pacer.in_flight_bytes(), 30_000);

    // Second frame fits exact remaining budget (10_000), +1 exceeds
    assert!(pacer.can_send(10_000));
    assert!(!pacer.can_send(10_001));
    let s2 = pacer.on_send(10_000, ts(110));
    assert_eq!(s2, 2);
    assert_eq!(pacer.in_flight_bytes(), 40_000);
    assert!(!pacer.can_send(1));

    // Invalid acks rejected (seq == 0 rejected once frames have been sent; seq > last_sent rejected)
    assert_eq!(
        pacer.on_ack(0, FrameCredit { max_frames: 3, max_bytes: 40_000 }, ts(120)),
        Err(FlowError::InvalidAckSeq)
    );
    assert_eq!(
        pacer.on_ack(3, FrameCredit { max_frames: 3, max_bytes: 40_000 }, ts(120)),
        Err(FlowError::InvalidAckSeq)
    );

    // Cumulative ack of seq 2 clears both 1 & 2 and sets initial RTT = 150 - 110 = 40ms
    pacer.on_ack(2, FrameCredit { max_frames: 1, max_bytes: 40_000 }, ts(150)).unwrap();
    assert_eq!(pacer.in_flight_frames(), 0);
    assert_eq!(pacer.in_flight_bytes(), 0);
    assert_eq!(pacer.ewma_rtt_ms(), Some(40));

    // Re-acking same seq (credit update) is allowed
    pacer.on_ack(2, FrameCredit { max_frames: 1, max_bytes: 40_000 }, ts(155)).unwrap();
    assert_eq!(pacer.ewma_rtt_ms(), Some(40));

    // Regressing ack rejected
    assert_eq!(
        pacer.on_ack(1, FrameCredit { max_frames: 1, max_bytes: 40_000 }, ts(160)),
        Err(FlowError::InvalidAckSeq)
    );

    // max_frames == 1 blocks 2nd frame even with plenty of byte budget
    let s3 = pacer.on_send(500, ts(200));
    assert_eq!(s3, 3);
    assert!(!pacer.can_send(500));
    // RTT sample = 280 - 200 = 80ms; EWMA = (40*3 + 80)/4 = 50ms
    pacer.on_ack(3, FrameCredit { max_frames: 2, max_bytes: 60_000 }, ts(280)).unwrap();
    assert_eq!(pacer.ewma_rtt_ms(), Some(50));
}

#[test]
fn raw_output_flow_utf8_splits_chunking_debt_backpressure_and_best_effort() {
    let mut budget = MemoryBudget::new(16 * 1024 * 1024);
    // Credit clamping
    let clamped = RawOutputFlow::new(u32::MAX, false);
    assert_eq!(clamped.credit_bytes(), MAX_RAW_OUTPUT_CREDIT);

    // Best-effort mode: 1-byte split of 4-byte emoji + UTF-8 debt forward progress (never deadlocks or drops on 1..3 credit)
    let mut best = RawOutputFlow::with_limits(6, false, 64, 16);
    let rocket = "🚀".as_bytes(); // 4 bytes
    assert!(best.ingest(&[], ts(0), &mut budget).emit_chunks.is_empty());
    for b in &rocket[..3] {
        let d = best.ingest(std::slice::from_ref(b), ts(1), &mut budget);
        assert!(d.emit_chunks.is_empty());
        assert_eq!(d.dropped_bytes, 0);
    }
    let d = best.ingest(&rocket[3..], ts(2), &mut budget);
    assert_eq!(d.emit_chunks, vec!["🚀"]);
    assert_eq!(best.credit_bytes(), 2);
    assert_eq!(best.credit_debt(), 0);

    // With 2 bytes credit left, invalid UTF-8 byte -> U+FFFD (3 bytes) makes forward progress with debt=1, drops 'a'
    let d = best.ingest(&[0xFF, b'a'], ts(3), &mut budget);
    assert_eq!(d.emit_chunks, vec!["\u{FFFD}"]);
    assert_eq!(d.dropped_bytes, 1);
    assert_eq!(best.credit_bytes(), 0);
    assert_eq!(best.credit_debt(), 1);
    assert!(!best.is_pty_paused());

    // Granting 3 bytes pays 1 debt and leaves 2 credit; 3-byte input emits 2 bytes and drops 1
    let _ = best.grant_credit(3, ts(4), &mut budget);
    assert_eq!(best.credit_debt(), 0);
    assert_eq!(best.credit_bytes(), 2);
    let d = best.ingest(b"xyz", ts(5), &mut budget);
    assert_eq!(d.emit_chunks, vec!["xy"]);
    assert_eq!(d.dropped_bytes, 1);
    assert_eq!(best.credit_bytes(), 0);

    // Backpressure mode: drains directly against credit before buffering, so max_pending < credit never truncates available credit!
    let mut direct = RawOutputFlow::with_limits(20, true, 6, 8);
    let d_dir = direct.ingest(b"0123456789abcdefghij", ts(10), &mut budget);
    assert_eq!(d_dir.emit_chunks, vec!["01234567", "89abcdef", "ghij"]);
    assert_eq!(d_dir.dropped_bytes, 0);
    assert_eq!(direct.credit_bytes(), 0);
    assert!(d_dir.pty_paused);

    // Backpressure UTF-8 debt forward progress: credit=1 with 4-byte emoji emits emoji (debt=3, not 4/1=4) and pauses
    let mut bp_debt = RawOutputFlow::with_limits(1, true, 32, 16);
    let d_em = bp_debt.ingest("🚀!".as_bytes(), ts(20), &mut budget);
    assert_eq!(d_em.emit_chunks, vec!["🚀"]);
    assert_eq!(bp_debt.credit_bytes(), 0);
    assert_eq!(bp_debt.credit_debt(), 3);
    assert!(d_em.pty_paused);
    assert_eq!(bp_debt.pending_bytes(), 1);
    assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(1, 16));
    // Grant 3 bytes: only pays debt -> stays paused, emits nothing
    let d_pay = bp_debt.grant_credit(3, ts(25), &mut budget);
    assert!(d_pay.emit_chunks.is_empty());
    assert_eq!(bp_debt.credit_debt(), 0);
    assert_eq!(bp_debt.credit_bytes(), 0);
    assert!(d_pay.pty_paused);
    // Grant 4 bytes: drains "!" and unpauses with waited_us = (30 - 20) * 1000 = 10_000
    let d_fin = bp_debt.grant_credit(4, ts(30), &mut budget);
    assert_eq!(d_fin.emit_chunks, vec!["!"]);
    assert_eq!(d_fin.throttled_us, Some(10_000));
    assert!(!d_fin.pty_paused);
    assert_eq!(bp_debt.credit_bytes(), 3);
    assert_eq!(bp_debt.pending_bytes(), 0);
    assert_eq!(budget.used_bytes(), 0);

    // Backpressure pending cap, chunking, and throttled timing
    let mut bp = RawOutputFlow::with_limits(3, true, 6, 4);
    let d0 = bp.ingest(b"a", ts(90), &mut budget);
    assert_eq!(d0.emit_chunks, vec!["a"]);
    assert!(!d0.pty_paused);

    let d_exact = bp.ingest(b"bc", ts(95), &mut budget);
    assert_eq!(d_exact.emit_chunks, vec!["bc"]);
    assert!(d_exact.pty_paused);
    assert_eq!(bp.credit_bytes(), 0);
    let d_zero = bp.grant_credit(0, ts(96), &mut budget);
    assert!(d_zero.emit_chunks.is_empty());
    assert_eq!(d_zero.throttled_us, None);
    assert!(d_zero.pty_paused);
    let d_unpause = bp.grant_credit(3, ts(98), &mut budget);
    assert!(d_unpause.emit_chunks.is_empty());
    assert_eq!(d_unpause.throttled_us, Some(3_000));
    assert!(!d_unpause.pty_paused);

    let d1 = bp.ingest(b"hello", ts(100), &mut budget);
    assert_eq!(d1.emit_chunks, vec!["hel"]);
    assert_eq!(d1.dropped_bytes, 0);
    assert!(d1.pty_paused);
    assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(2, 4));

    // Second ingest while throttled does not overwrite throttled_since, and enforces max_pending=6
    let d_cap = bp.ingest(b"123456", ts(110), &mut budget);
    assert!(d_cap.emit_chunks.is_empty());
    assert_eq!(d_cap.dropped_bytes, 2); // pending had "lo" (2), kept "1234", dropped "56"
    assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(6, 4));

    assert!(bp.grant_credit(0, ts(112), &mut budget).emit_chunks.is_empty());
    let d2 = bp.grant_credit(1, ts(115), &mut budget);
    assert_eq!(d2.emit_chunks, vec!["l"]);
    assert_eq!(d2.throttled_us, None);
    assert!(d2.pty_paused);
    assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(5, 4));

    // Remaining credit drains "o123" + "4" in 4-byte chunks and unpauses with waited_us = 25_000
    let d3 = bp.grant_credit(10, ts(125), &mut budget);
    assert_eq!(d3.emit_chunks, vec!["o123", "4"]);
    assert_eq!(d3.throttled_us, Some(25_000));
    assert!(!d3.pty_paused);
    assert_eq!(bp.total_throttled_us(), 28_000);
    assert_eq!(bp.credit_bytes(), 5);
    assert_eq!(budget.used_bytes(), 0);

    // Large 1.5 MiB output chunks cleanly to <= BULK_CHUNK_BYTES and round-trips through BrokerMsg::decode!
    let mut big = RawOutputFlow::new(2_000_000, false);
    let payload = vec![b'x'; 1_500_000];
    let d_big = big.ingest(&payload, ts(200), &mut budget);
    assert_eq!(d_big.dropped_bytes, 0);
    assert!(d_big.emit_chunks.len() > 20);
    for chunk in &d_big.emit_chunks {
        assert!(chunk.len() <= BULK_CHUNK_BYTES);
        let msg = BrokerMsg::Output { text: chunk.clone() };
        let mut w = Writer::new();
        msg.encode(&mut w);
        assert_eq!(BrokerMsg::decode(msg.msg_type(), w.as_slice()), Ok(msg));
    }
}

/// What was shed is counted in the bytes the program printed, whatever they decoded to.
#[test]
fn shed_output_is_counted_in_the_ptys_own_bytes() {
    let mut budget = MemoryBudget::new(16 * 1024 * 1024);
    // Five characters of 1, 3, 1, 3 and 2 bytes, two of them put for the invalid bytes among the first six.
    let raw = b"a\xFFb\xE2\x82c\xC3\xA9";
    let texts = ["a", "\u{FFFD}", "b", "\u{FFFD}", "c", "\u{E9}"];
    for (credit, sent, shed) in [(0, 0, 8), (1, 1, 7), (4, 2, 6), (5, 3, 5), (8, 4, 3), (9, 5, 2), (11, 6, 0)] {
        for backpressure in [false, true] {
            // Room for nothing beyond the credit
            let mut flow = RawOutputFlow::with_limits(credit, backpressure, 0, 16);
            let delta = flow.ingest(raw, ts(1), &mut budget);
            assert_eq!(delta.emit_chunks.concat(), texts[..sent].concat(), "credit {credit}");
            assert_eq!(delta.dropped_bytes, shed, "credit {credit}");
        }
    }
    // A character still arriving is not shed until it is whole.
    let mut flow = RawOutputFlow::with_limits(0, false, 0, 16);
    assert_eq!(flow.ingest(b"x\xF0\x9F", ts(1), &mut budget).dropped_bytes, 1);
    assert_eq!(flow.ingest(b"\x9A\x80", ts(1), &mut budget).dropped_bytes, 4);
}

/// The buffer moves its text down once half of it is sent: sooner would cost its length for every chunk, never
/// would keep what was sent for as long as anything waits.
#[test]
fn a_raw_buffer_lets_go_of_what_it_sent_by_halves() {
    let mut budget = MemoryBudget::new(16 * 1024 * 1024);
    let mut flow = RawOutputFlow::with_limits(0, true, 100, 16);
    let text: String = ('a'..='z').cycle().take(100).collect();
    assert_eq!(flow.ingest(text.as_bytes(), ts(1), &mut budget).dropped_bytes, 0);
    let mut sent = String::new();
    for (credit, held) in [(0, 100), (30, 100), (19, 100), (1, 50), (24, 50), (2, 24), (24, 0)] {
        let delta = flow.grant_credit(credit, ts(2), &mut budget);
        sent.extend(delta.emit_chunks);
        assert_eq!(sent, text[..sent.len()]);
        assert_eq!(flow.pending_bytes(), 100 - sent.len());
        assert_eq!(flow.pending_utf8.len(), held, "after {} bytes", sent.len());
        assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(flow.pending_bytes(), 16));
    }
    assert_eq!(sent, text);

    // What was sent takes no room from what comes next, and is not sent again on exit.
    assert_eq!(flow.ingest(text.as_bytes(), ts(3), &mut budget).dropped_bytes, 0);
    assert_eq!(flow.grant_credit(40, ts(4), &mut budget).emit_chunks.concat(), text[..40]);
    assert_eq!(flow.ingest(&[b'!'; 41], ts(5), &mut budget).dropped_bytes, 1);
    assert_eq!(flow.flush_on_exit(&mut budget).concat(), text[40..].to_owned() + &"!".repeat(40));
    assert_eq!((flow.pending_bytes(), budget.used_bytes()), (0, 0));
}

#[test]
fn outbound_queue_priority_frame_caps_wfq_and_stream_removal() {
    let mut budget = MemoryBudget::new(150);
    assert_eq!(budget.max_bytes(), 150);
    assert_eq!(budget.remaining_bytes(), 150);
    let mut q = OutboundQueue::new();
    assert!(q.is_empty());
    assert_eq!(q.ordered_bytes(), 0);
    assert_eq!(q.frame_bytes(), 0);
    assert_eq!(q.total_bytes(), 0);
    assert_eq!(q.pending_frames(), 0);

    let s1 = StreamId::from_raw(1);
    let s2 = StreamId::from_raw(2);
    assert!(!q.has_pending_frame(s1));
    assert!(!q.has_stream_messages(s1));

    // Verify is_empty() individually for each of the 5 tiers
    q.push_ordered(OutboundPriority::Control, StreamId::CONTROL, RequestId::PUSH, BrokerMsg::Ok, 1, &mut budget)
        .unwrap();
    assert!(!q.is_empty());
    assert!(q.has_stream_messages(StreamId::CONTROL));
    assert!(q.pop_next(&mut budget).is_some());
    assert!(q.is_empty());
    assert!(!q.has_stream_messages(StreamId::CONTROL));

    q.push_frame(s1, att(1), sample_frame(), 1, &mut budget).unwrap();
    assert!(!q.is_empty());
    assert!(q.has_pending_frame(s1));
    assert!(q.has_stream_messages(s1));
    assert_eq!(q.frame_bytes(), 1);
    let popped_f = q.pop_next(&mut budget).unwrap();
    assert_eq!(popped_f.attachment_id, Some(att(1)));
    assert!(q.is_empty());
    assert_eq!(q.frame_bytes(), 0);

    q.push_ordered(OutboundPriority::Event, s1, RequestId::PUSH, BrokerMsg::Bell, 1, &mut budget).unwrap();
    assert!(!q.is_empty());
    assert!(q.has_stream_messages(s1));
    assert!(q.pop_next(&mut budget).is_some());
    assert!(q.is_empty());

    q.push_ordered(OutboundPriority::Bulk, s1, RequestId::PUSH, BrokerMsg::Bell, 1, &mut budget).unwrap();
    assert!(!q.is_empty());
    assert!(q.has_stream_messages(s1));
    assert!(q.pop_next(&mut budget).is_some());
    assert!(q.is_empty());

    q.push_ordered(OutboundPriority::RawOutput, s1, RequestId::PUSH, BrokerMsg::Bell, 1, &mut budget).unwrap();
    assert!(!q.is_empty());
    assert!(q.has_stream_messages(s1));
    assert!(q.pop_next(&mut budget).is_some());
    assert!(q.is_empty());
    assert_eq!(budget.used_bytes(), 0);

    // Enqueue across all 5 tiers
    q.push_ordered(
        OutboundPriority::RawOutput,
        s1,
        RequestId::PUSH,
        BrokerMsg::Output { text: "r1a".into() },
        10,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(
        OutboundPriority::RawOutput,
        s1,
        RequestId::PUSH,
        BrokerMsg::Output { text: "r1b".into() },
        10,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(
        OutboundPriority::RawOutput,
        s2,
        RequestId::PUSH,
        BrokerMsg::Output { text: "r2a".into() },
        10,
        &mut budget,
    )
    .unwrap();

    q.push_ordered(
        OutboundPriority::Bulk,
        s1,
        RequestId::from_raw(1),
        BrokerMsg::TextReply { text: "b1a".into(), next: None },
        10,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(
        OutboundPriority::Bulk,
        s1,
        RequestId::from_raw(2),
        BrokerMsg::TextReply { text: "b1b".into(), next: None },
        10,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(
        OutboundPriority::Bulk,
        s2,
        RequestId::from_raw(3),
        BrokerMsg::TextReply { text: "b2a".into(), next: None },
        10,
        &mut budget,
    )
    .unwrap();

    q.push_ordered(OutboundPriority::Event, s1, RequestId::PUSH, BrokerMsg::Bell, 10, &mut budget).unwrap();
    q.push_ordered(
        OutboundPriority::Control,
        StreamId::CONTROL,
        RequestId::from_raw(9),
        BrokerMsg::Ok,
        10,
        &mut budget,
    )
    .unwrap();

    // Frame replacement accounts delta cleanly and enforces budget cap (150)
    let mut f1 = sample_frame();
    f1.seq = 1;
    let mut f2 = sample_frame();
    f2.seq = 2;
    q.push_frame(s1, att(1), f1, 40, &mut budget).unwrap();
    q.push_frame(s1, att(1), f2, 50, &mut budget).unwrap();
    assert_eq!(q.pending_frames(), 1);
    assert_eq!(q.frame_bytes(), 50);
    assert_eq!(q.ordered_bytes(), 80);
    assert_eq!(q.total_bytes(), 130);
    assert_eq!(budget.used_bytes(), 130);

    // Frame exact boundary (130 + 20 == 150) succeeds, then remove s2 frame; +21 overflows
    assert_eq!(q.push_frame(s2, att(2), sample_frame(), 21, &mut budget), Err(QueueOverflow));
    q.push_frame(s2, att(2), sample_frame(), 20, &mut budget).unwrap();
    assert_eq!(q.total_bytes(), 150);
    q.remove_stream_frames(s2, &mut budget);
    assert_eq!(q.total_bytes(), 130);
    assert_eq!(budget.used_bytes(), 130);
    // Ordered overflow rejected (130 + 21 > 150); exact 20 fits
    assert_eq!(
        q.push_ordered(OutboundPriority::Control, StreamId::CONTROL, RequestId::PUSH, BrokerMsg::Ok, 21, &mut budget),
        Err(QueueOverflow)
    );
    q.push_ordered(OutboundPriority::Event, s2, RequestId::PUSH, BrokerMsg::Bell, 20, &mut budget).unwrap();
    assert_eq!(q.total_bytes(), 150);

    // Pop order: Control -> Frame(seq=2) -> Event(s1) -> Event(s2) -> Bulk WFQ(s1, s2, s1) -> Raw WFQ(s1, s2, s1)
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Ok);
    match q.pop_next(&mut budget).unwrap().msg {
        BrokerMsg::Frame(f) => assert_eq!(f.seq, 2),
        other => panic!("expected Frame(seq=2), got {other:?}"),
    }
    assert_eq!(q.frame_bytes(), 0);
    assert_eq!(q.pop_next(&mut budget).unwrap().stream_id, s1); // Bell s1
    assert_eq!(q.pop_next(&mut budget).unwrap().stream_id, s2); // Bell s2
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::TextReply { text: "b1a".into(), next: None });
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::TextReply { text: "b2a".into(), next: None });
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::TextReply { text: "b1b".into(), next: None });
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Output { text: "r1a".into() });
    assert_eq!(q.ordered_bytes(), 20);
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Output { text: "r2a".into() });
    assert_eq!(q.ordered_bytes(), 10);
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Output { text: "r1b".into() });
    assert!(q.is_empty());
    assert_eq!(q.total_bytes(), 0);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(q.pop_next(&mut budget), None);

    // remove_stream cleans s1 across all tiers while preserving s2 in every tier
    q.push_frame(s1, att(1), sample_frame(), 20, &mut budget).unwrap();
    q.push_frame(s2, att(2), sample_frame(), 20, &mut budget).unwrap();
    q.push_ordered(OutboundPriority::Event, s1, RequestId::PUSH, BrokerMsg::Bell, 15, &mut budget).unwrap();
    q.push_ordered(OutboundPriority::Bulk, s1, RequestId::PUSH, BrokerMsg::Bell, 25, &mut budget).unwrap();
    q.push_ordered(
        OutboundPriority::Bulk,
        s2,
        RequestId::PUSH,
        BrokerMsg::TextReply { text: "keep_bulk".into(), next: None },
        5,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(OutboundPriority::RawOutput, s1, RequestId::PUSH, BrokerMsg::Bell, 30, &mut budget).unwrap();
    q.push_ordered(
        OutboundPriority::RawOutput,
        s2,
        RequestId::PUSH,
        BrokerMsg::Output { text: "keep_raw".into() },
        5,
        &mut budget,
    )
    .unwrap();
    q.push_ordered(OutboundPriority::Event, s2, RequestId::PUSH, BrokerMsg::Bell, 10, &mut budget).unwrap();
    assert_eq!(q.stream_message_count(s1), 4);
    q.remove_stream(s1, &mut budget);
    assert!(!q.has_stream_messages(s1), "every tier's messages for s1 are gone, and counted gone");
    assert_eq!(q.stream_message_count(s2), 4);
    assert_eq!(q.pending_frames(), 1);
    assert_eq!(q.frame_bytes(), 20);
    assert_eq!(q.ordered_bytes(), 20);
    assert_eq!(budget.used_bytes(), 40);
    assert_eq!(q.pop_next(&mut budget).unwrap().stream_id, s2); // frame
    assert_eq!(q.pop_next(&mut budget).unwrap().stream_id, s2); // event
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::TextReply { text: "keep_bulk".into(), next: None });
    assert_eq!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Output { text: "keep_raw".into() });
    assert!(q.is_empty());
    assert_eq!(budget.used_bytes(), 0);
}

/// A client whose network broke comes back before the broker has seen its old connection close.
#[test]
fn a_resume_token_takes_the_lease_over_from_the_connection_that_holds_it() {
    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    handshake_ready(&mut broker, conn(1), ts(0));
    handshake_ready(&mut broker, conn(2), ts(0));
    broker.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    let acquire = |grace_ms: u32| {
        let resume_token = ResumeToken::new([0x33; 32]).unwrap();
        let kind = LeaseKind::BrokerGrace { grace_ms: LeaseGraceMs::new(grace_ms).unwrap(), resume_token };
        encode_client(StreamId::CONTROL, 1, &ClientMsg::AcquireLease { kind })
    };
    broker.feed_bytes(conn(1), &acquire(5_000), ts(10), &mut actions);
    let BrokerMsg::LeaseAck { lease_id, resumed: false } = broker.pop_outbound(conn(1)).unwrap().msg else {
        panic!("the first connection gets a new lease");
    };
    // The session is paused for the first connection, which has given it no credit to send its output on.
    let stream_id = nz_stream(1);
    let attach = ClientMsg::Attach {
        session: sid(1),
        stream_id,
        flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
        initial_viewport: None,
        initial_output_credit: 0,
        initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
    };
    broker.feed_bytes(conn(1), &encode_client(StreamId::CONTROL, 2, &attach), ts(11), &mut actions);
    let attachment = broker.stream_attachment(conn(1), stream_id).unwrap();
    assert!(broker.confirm_attach(conn(1), stream_id, attachment));
    broker.publish_raw_output(sid(1), b"output", ts(12), &mut actions);
    assert!(actions.contains(&BrokerAction::SetPtyPaused { session: sid(1), paused: true }), "{actions:?}");

    // Closed, the first connection ends nothing, starts no grace, and holds the session up no longer.
    actions.clear();
    broker.feed_bytes(conn(2), &acquire(9_000), ts(20), &mut actions);
    assert_eq!(broker.pop_outbound(conn(2)).unwrap().msg, BrokerMsg::LeaseAck { lease_id, resumed: true });
    let superseded = |a: &BrokerAction| matches!(a, BrokerAction::CloseConn { conn: c, reason: CloseReason::Superseded, .. } if *c == conn(1));
    assert!(actions.iter().any(superseded), "{actions:?}");
    assert_eq!(broker.connection_count(), 1);
    assert!(actions.contains(&BrokerAction::SetPtyPaused { session: sid(1), paused: false }), "{actions:?}");
    assert!(!actions.contains(&BrokerAction::TeardownNonKeptSessions), "{actions:?}");
    assert!(broker.has_active_broker_lease());
    assert_eq!(broker.next_deadline(), None);

    // The second connection's close does, with the grace that connection asked for
    broker.close_connection(conn(2), CloseReason::TransportClosed, ts(50), &mut actions);
    assert_eq!(broker.next_deadline(), Some(ts(9_050)));
    assert!(!actions.contains(&BrokerAction::TeardownNonKeptSessions), "{actions:?}");
    broker.poll_timers(ts(9_050), &mut actions);
    assert!(actions.contains(&BrokerAction::TeardownNonKeptSessions), "{actions:?}");
}

/// The shard gets the teardown of the non-kept sessions before a session that is still starting exists.
#[test]
fn a_session_still_starting_when_the_others_are_torn_down_is_torn_down_too() {
    let torn_down = |kept: bool, end: fn(&mut BrokerCore, &mut Vec<BrokerAction>)| {
        let mut broker = BrokerCore::new(AuthConfig::None);
        let mut actions = Vec::new();
        for c in 1..=3 {
            handshake_ready(&mut broker, conn(c), ts(0));
        }
        let kind = LeaseKind::BrokerImmediate;
        broker.feed_bytes(
            conn(1),
            &encode_client(StreamId::CONTROL, 1, &ClientMsg::AcquireLease { kind }),
            ts(1),
            &mut actions,
        );
        broker.feed_bytes(
            conn(1),
            &encode_client(StreamId::CONTROL, 2, &ClientMsg::Spawn(sample_spawn())),
            ts(2),
            &mut actions,
        );
        let teardowns = actions
            .iter()
            .find_map(|a| match a {
                BrokerAction::SpawnSession { teardowns, .. } => Some(*teardowns),
                _ => None,
            })
            .expect("the spawn is passed on");
        end(&mut broker, &mut actions);
        actions.clear();
        broker.register_spawned_session(sid(1), kept, teardowns, &mut actions);
        assert_eq!(broker.is_session_kept(sid(1)), kept);
        actions == [BrokerAction::TeardownSession(sid(1))]
    };

    let holder_gone: fn(&mut BrokerCore, &mut Vec<BrokerAction>) =
        |broker, actions| broker.close_connection(conn(1), CloseReason::TransportClosed, ts(3), actions);
    assert!(torn_down(false, holder_gone), "the other clients do not own it");
    assert!(!torn_down(true, holder_gone), "a kept session outlives every client");
    // A lease taken after the teardown is not the lease the session was started under
    assert!(torn_down(false, |broker, actions| {
        broker.feed_bytes(
            conn(1),
            &encode_client(StreamId::CONTROL, 3, &ClientMsg::ReleaseLease { lease_id: 1 }),
            ts(3),
            actions,
        );
        assert!(actions.contains(&BrokerAction::TeardownNonKeptSessions), "{actions:?}");
        let kind = LeaseKind::BrokerImmediate;
        broker.feed_bytes(
            conn(2),
            &encode_client(StreamId::CONTROL, 4, &ClientMsg::AcquireLease { kind }),
            ts(4),
            actions,
        );
    }));
    assert!(!torn_down(false, |_, _| {}), "nothing was torn down while it started");
    assert!(!torn_down(false, |broker, actions| {
        broker.close_connection(conn(3), CloseReason::TransportClosed, ts(3), actions);
    }));
}

#[test]
fn lease_table_caps_immediate_grace_resume_stale_timer_and_session_cleanup() {
    assert!(ConnId::new(0).is_none());
    assert_eq!(ConnId::new(3).unwrap().get(), 3);
    assert!(LeaseId::new(0).is_none());
    assert_eq!(LeaseId::new(5).unwrap().get(), 5);

    let mut table = LeaseTable::default();
    let mut wheel = TimerWheel::<LeaseId>::new();
    assert!(!table.has_active_broker_lease());
    assert_eq!(table.in_grace_count(), 0);

    // Disconnecting a connection with no broker lease does NOT trigger teardown
    assert!(!table.on_disconnect(conn(99), ts(5), |id, at| wheel.schedule(at, id)).teardown_non_kept);
    let dummy_timer = wheel.schedule(ts(1), LeaseId::new(1).unwrap());
    assert!(!table.on_grace_expired(LeaseId::new(999).unwrap(), dummy_timer).teardown_non_kept);
    wheel.cancel(dummy_timer);

    // A single connection can hold at most ONE broker lease
    let l1 = table.acquire(conn(1), LeaseKind::BrokerImmediate).unwrap();
    assert_eq!(table.acquire(conn(1), LeaseKind::BrokerImmediate), Err(LeaseError::LimitExceeded));
    let _l2 = table.acquire(conn(2), LeaseKind::BrokerImmediate).unwrap();
    assert!(!l1.resumed);
    assert!(table.has_active_broker_lease());

    // Wrong owner cannot release; disconnecting conn(1) leaves conn(2) alive
    assert_eq!(table.release(conn(2), l1.lease_id), Err(LeaseError::NotOwned));
    assert!(!table.on_disconnect(conn(1), ts(8), |id, at| wheel.schedule(at, id)).teardown_non_kept);
    assert!(table.has_active_broker_lease());
    assert!(table.on_disconnect(conn(2), ts(10), |id, at| wheel.schedule(at, id)).teardown_non_kept);
    assert!(!table.has_active_broker_lease());

    // Expiring grace with wrong TimerId is ignored; matching TimerId expires it
    let tok_a = ResumeToken::new([0x66; 32]).unwrap();
    let grace = LeaseGraceMs::new(30_000).unwrap();
    let la = table.acquire(conn(20), LeaseKind::BrokerGrace { grace_ms: grace, resume_token: tok_a }).unwrap();
    let lb = table.acquire(conn(21), LeaseKind::BrokerImmediate).unwrap();
    let mut grace_timer = None;
    let _ = table.on_disconnect(conn(20), ts(50), |id, at| {
        let tid = wheel.schedule(at, id);
        grace_timer = Some(tid);
        tid
    });
    let wrong_tid = wheel.schedule(ts(60), la.lease_id);
    assert!(!table.on_grace_expired(la.lease_id, wrong_tid).teardown_non_kept);
    assert_eq!(table.in_grace_count(), 1);
    assert!(!table.on_grace_expired(la.lease_id, grace_timer.unwrap()).teardown_non_kept);
    assert_eq!(table.in_grace_count(), 0);
    assert!(table.release(conn(21), lb.lease_id).unwrap().teardown_non_kept);

    // Remote BrokerGrace: the token resumes the lease from grace, and decrements in_grace_count
    let tok = ResumeToken::new([0x77; 32]).unwrap();
    let lg = table.acquire(conn(3), LeaseKind::BrokerGrace { grace_ms: grace, resume_token: tok }).unwrap();
    let mut graces = Vec::new();
    let dc = table.on_disconnect(conn(3), ts(1_000), |id, at| {
        graces.push((id, at));
        wheel.schedule(at, id)
    });
    assert!(!dc.teardown_non_kept);
    assert_eq!(graces, vec![(lg.lease_id, ts(31_000))]);
    assert_eq!(table.in_grace_count(), 1);

    let resumed = table.acquire(conn(4), LeaseKind::BrokerGrace { grace_ms: grace, resume_token: tok }).unwrap();
    assert!(resumed.resumed);
    assert_eq!(resumed.lease_id, lg.lease_id);
    assert_eq!(table.in_grace_count(), 0);
    wheel.cancel(resumed.cancelled_timer.unwrap());

    let mut t2 = None;
    let _ = table.on_disconnect(conn(4), ts(2_000), |id, at| {
        let tid = wheel.schedule(at, id);
        t2 = Some(tid);
        tid
    });
    assert!(table.on_grace_expired(lg.lease_id, t2.unwrap()).teardown_non_kept);
    assert_eq!(table.in_grace_count(), 0);

    // Two broker leases: releasing one leaves the other active
    let r1 = table.acquire(conn(11), LeaseKind::BrokerImmediate).unwrap();
    let r2 = table.acquire(conn(12), LeaseKind::BrokerImmediate).unwrap();
    assert!(!table.release(conn(11), r1.lease_id).unwrap().teardown_non_kept);
    assert!(table.release(conn(12), r2.lease_id).unwrap().teardown_non_kept);

    // Session lease pin / unpin via release, disconnect, remove_session_leases, and per-conn cap
    let ls = table.acquire(conn(5), LeaseKind::Session(sid(9))).unwrap();
    assert!(table.is_session_pinned(sid(9)));
    assert_eq!(table.release(conn(5), ls.lease_id).unwrap().unpinned_sessions, vec![sid(9)]);
    assert!(!table.is_session_pinned(sid(9)));

    let _s1 = table.acquire(conn(6), LeaseKind::Session(sid(10))).unwrap();
    let _s2 = table.acquire(conn(7), LeaseKind::Session(sid(10))).unwrap();
    assert!(table.on_disconnect(conn(6), ts(3_000), |id, at| wheel.schedule(at, id)).unpinned_sessions.is_empty());
    assert!(table.is_session_pinned(sid(10)));
    assert_eq!(
        table.on_disconnect(conn(7), ts(3_001), |id, at| wheel.schedule(at, id)).unpinned_sessions,
        vec![sid(10)]
    );

    let _s_rm = table.acquire(conn(8), LeaseKind::Session(sid(11))).unwrap();
    assert!(table.is_session_pinned(sid(11)));
    table.remove_session_leases(sid(11));
    assert!(!table.is_session_pinned(sid(11)));

    // Per-connection session lease cap (independent of other connections' session leases)
    let _other_conn_sess = table.acquire(conn(49), LeaseKind::Session(sid(888))).unwrap();
    for i in 1..=(MAX_SESSION_LEASES_PER_CONN as u64) {
        table.acquire(conn(50), LeaseKind::Session(sid(i))).unwrap();
    }
    assert_eq!(table.acquire(conn(50), LeaseKind::Session(sid(999))), Err(LeaseError::LimitExceeded));

    // Global in-grace cap across separate connections
    for i in 0..=(MAX_IN_GRACE_LEASES as u64) {
        let mut t = [0u8; 32];
        t[0..8].copy_from_slice(&(i + 1).to_le_bytes());
        let cid = conn(100 + i);
        table
            .acquire(cid, LeaseKind::BrokerGrace { grace_ms: grace, resume_token: ResumeToken::new(t).unwrap() })
            .unwrap();
        table.on_disconnect(cid, ts(5_000), |id, at| wheel.schedule(at, id));
    }
    assert_eq!(table.in_grace_count(), MAX_IN_GRACE_LEASES);
}

#[test]
fn broker_handshake_mutual_auth_timeout_duplicate_conn_and_framing_errors() {
    let secret = AuthSecret::new([0x99; 32]);
    let mut broker = BrokerCore::new(AuthConfig::Required(secret.clone()));
    let mut actions = Vec::new();

    // 1. Handshake timeout + duplicate ConnId refusal
    broker.open_connection(conn(1), [0x10; 32], ts(1_000)).unwrap();
    assert_eq!(broker.open_connection(conn(1), [0x11; 32], ts(1_001)), Err(DuplicateConnId));
    assert_eq!(broker.next_deadline(), Some(ts(1_000 + AUTH_HANDSHAKE_TIMEOUT_MS)));
    broker.poll_timers(ts(1_000 + AUTH_HANDSHAKE_TIMEOUT_MS - 1), &mut actions);
    assert_eq!(broker.connection_count(), 1);
    broker.poll_timers(ts(1_000 + AUTH_HANDSHAKE_TIMEOUT_MS), &mut actions);
    assert_eq!(broker.connection_count(), 0);
    assert!(matches!(
        actions.last(),
        Some(BrokerAction::CloseConn {
            conn: c,
            reason: CloseReason::HandshakeTimeout,
            final_error: Some((_, _, BrokerMsg::Error { code: ErrorCode::Handshake, .. })),
            ..
        }) if *c == conn(1)
    ));

    // 2. Non-control stream and non-Hello in AwaitingHello rejected
    actions.clear();
    broker.open_connection(conn(10), [0x10; 32], ts(1_500)).unwrap();
    let bad_stream_hello = encode_client(
        StreamId::from_raw(1),
        1,
        &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: [0; 32], client_name: "x".into() },
    );
    broker.feed_bytes(conn(10), &bad_stream_hello, ts(1_501), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::HandshakeFailed, .. })));

    actions.clear();
    broker.open_connection(conn(11), [0x10; 32], ts(1_600)).unwrap();
    broker.feed_bytes(conn(11), &encode_client(StreamId::CONTROL, 1, &ClientMsg::Metrics), ts(1_601), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::HandshakeFailed, .. })));

    // 3. Successful mutual HMAC handshake
    actions.clear();
    let c_nonce = [0xAA; 32];
    let s_nonce = [0xBB; 32];
    broker.open_connection(conn(2), s_nonce, ts(2_000)).unwrap();
    let hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: c_nonce, client_name: "c".into() },
    );
    broker.feed_bytes(conn(2), &hello, ts(2_010), &mut actions);
    let reply = broker.pop_outbound(conn(2)).unwrap();
    assert!(matches!(
        reply.msg,
        BrokerMsg::HelloOk { auth_required: true, server_nonce, .. } if server_nonce == s_nonce
    ));

    let proof = compute_client_proof(&secret, &c_nonce, &s_nonce);
    assert!(!broker.is_connection_ready(conn(2)));
    let auth_frame = encode_client(StreamId::CONTROL, 2, &ClientMsg::AuthProof { hmac: proof });
    broker.feed_bytes(conn(2), &auth_frame, ts(2_020), &mut actions);
    assert!(broker.is_connection_ready(conn(2)));
    let auth_ok = broker.pop_outbound(conn(2)).unwrap();
    match auth_ok.msg {
        BrokerMsg::AuthOk { server_hmac } => {
            assert!(verify_server_proof(&secret, &s_nonce, &c_nonce, &server_hmac));
        }
        other => panic!("expected AuthOk, got {other:?}"),
    }
    assert_eq!(broker.next_deadline(), None);

    // Duplicate Hello when Ready fails and closes
    actions.clear();
    broker.feed_bytes(conn(2), &hello, ts(2_030), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::HandshakeFailed, .. })));

    // 4. AwaitingAuth rejections: non-control stream, unexpected msg, bad HMAC
    for (cid, bad_frame) in [
        (conn(12), encode_client(StreamId::from_raw(1), 2, &ClientMsg::AuthProof { hmac: proof })),
        (conn(13), encode_client(StreamId::CONTROL, 2, &ClientMsg::Metrics)),
        (conn(3), encode_client(StreamId::CONTROL, 2, &ClientMsg::AuthProof { hmac: [0; 32] })),
    ] {
        actions.clear();
        broker.open_connection(cid, s_nonce, ts(3_000)).unwrap();
        broker.feed_bytes(cid, &hello, ts(3_001), &mut actions);
        let _ = broker.pop_outbound(cid);
        broker.feed_bytes(cid, &bad_frame, ts(3_002), &mut actions);
        assert!(matches!(
            actions.last(),
            Some(BrokerAction::CloseConn {
                reason: CloseReason::Unauthorized,
                final_error: Some((_, _, BrokerMsg::Error { code: ErrorCode::Unauthorized, .. })),
                ..
            })
        ));
    }

    // 5. Wrong protocol version, FIN, invalid frame length, and malformed client message payload
    actions.clear();
    broker.open_connection(conn(4), s_nonce, ts(4_000)).unwrap();
    let bad_ver = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello { protocol_version: 99, client_nonce: c_nonce, client_name: "old".into() },
    );
    broker.feed_bytes(conn(4), &bad_ver, ts(4_001), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::HandshakeFailed, .. })));

    actions.clear();
    broker.open_connection(conn(5), s_nonce, ts(5_000)).unwrap();
    let mut fin = Vec::new();
    encode_fin(&mut fin);
    broker.feed_bytes(conn(5), &fin, ts(5_001), &mut actions);
    assert_eq!(actions.last(), Some(&BrokerAction::ClientFin(conn(5))));
    // Clean close on ClientFin when no trailing bytes arrive.
    actions.clear();
    broker.close_connection(conn(5), CloseReason::ClientFin, ts(5_003), &mut actions);
    assert!(matches!(
        actions.last(),
        Some(BrokerAction::CloseConn { reason: CloseReason::ClientFin, final_error: None, .. })
    ));

    // Trailing bytes sent after FIN (either in a follow-up feed or coalesced with FIN) fail closed
    // with ProtocolError (`M3`).
    actions.clear();
    broker.open_connection(conn(51), s_nonce, ts(5_000)).unwrap();
    broker.feed_bytes(conn(51), &fin, ts(5_001), &mut actions);
    assert_eq!(actions.last(), Some(&BrokerAction::ClientFin(conn(51))));
    actions.clear();
    broker.feed_bytes(conn(51), &bad_ver, ts(5_002), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    actions.clear();
    broker.open_connection(conn(52), s_nonce, ts(5_000)).unwrap();
    let mut coalesced = fin.clone();
    coalesced.extend_from_slice(&bad_ver);
    broker.feed_bytes(conn(52), &coalesced, ts(5_001), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    // One duplicate FIN_FRAME (`[0, 0, 0, 0]`) — coalesced or split across reads — is tolerated so
    // a zero-sniff stdio proxy appending FIN_FRAME on stdin EOF after an explicit client `send_fin`
    // closes cleanly, while any non-zero trailing byte or a 5th trailing zero byte fails closed.
    actions.clear();
    broker.open_connection(conn(53), s_nonce, ts(5_000)).unwrap();
    let mut double_fin = fin.clone();
    double_fin.extend_from_slice(&fin);
    broker.feed_bytes(conn(53), &double_fin, ts(5_001), &mut actions);
    assert_eq!(actions, alloc::vec![BrokerAction::ClientFin(conn(53))]);
    actions.clear();
    broker.feed_bytes(conn(53), &[0], ts(5_002), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    actions.clear();
    broker.open_connection(conn(54), s_nonce, ts(5_000)).unwrap();
    broker.feed_bytes(conn(54), &fin, ts(5_001), &mut actions);
    assert_eq!(actions, alloc::vec![BrokerAction::ClientFin(conn(54))]);
    actions.clear();
    broker.feed_bytes(conn(54), &[0, 0, 0], ts(5_002), &mut actions);
    assert!(actions.is_empty());
    broker.feed_bytes(conn(54), &[0], ts(5_003), &mut actions);
    assert!(actions.is_empty());
    broker.feed_bytes(conn(54), &[0], ts(5_004), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    actions.clear();
    broker.open_connection(conn(55), s_nonce, ts(5_000)).unwrap();
    broker.feed_bytes(conn(55), &fin, ts(5_001), &mut actions);
    actions.clear();
    broker.feed_bytes(conn(55), &[1], ts(5_002), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    actions.clear();
    broker.open_connection(conn(6), s_nonce, ts(6_000)).unwrap();
    broker.feed_bytes(conn(6), &5u32.to_le_bytes(), ts(6_001), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    actions.clear();
    broker.open_connection(conn(7), s_nonce, ts(7_000)).unwrap();
    let mut bad_msg_frame = Vec::new();
    apack_proto::frame::encode_frame(StreamId::CONTROL, 0xFFFF, RequestId::from_raw(1), &[], &mut bad_msg_frame)
        .unwrap();
    broker.feed_bytes(conn(7), &bad_msg_frame, ts(7_001), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::HandshakeFailed, .. })));

    // Unknown msg_type on a Ready connection fails decoding with CloseReason::ProtocolError.
    let mut ready_broker = BrokerCore::new(AuthConfig::None);
    handshake_ready(&mut ready_broker, conn(8), ts(8_000));
    actions.clear();
    ready_broker.feed_bytes(conn(8), &bad_msg_frame, ts(8_001), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));
}

#[test]
fn broker_multiplexing_frame_pacing_exit_ordering_and_slow_reader() {
    let mut broker = BrokerCore::with_queue_cap(AuthConfig::None, 512);
    handshake_ready(&mut broker, conn(1), ts(100));
    let mut actions = Vec::new();
    broker.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    broker.register_session(sid(2), crate::broker::SessionLifetime::ConnBound(conn(1)), true, &mut actions);
    broker.update_shard_telemetry(ShardTelemetry {
        scrollback_bytes: 1_000,
        image_store_bytes: 2_000,
        total_pty_bytes: 3_000,
    });

    // Control messages + NoSuchSession checks + stream message on control stream
    let mut batch = Vec::new();
    batch.extend(encode_client(StreamId::CONTROL, 10, &ClientMsg::Spawn(sample_spawn())));
    batch.extend(encode_client(StreamId::CONTROL, 11, &ClientMsg::Kill { session: sid(1) }));
    batch.extend(encode_client(StreamId::CONTROL, 12, &ClientMsg::Kill { session: sid(99) }));
    batch.extend(encode_client(
        StreamId::CONTROL,
        13,
        &ClientMsg::Signal { session: sid(1), signal: SignalKind::Int, scope: SignalScope::Group },
    ));
    batch.extend(encode_client(
        StreamId::CONTROL,
        14,
        &ClientMsg::Signal { session: sid(99), signal: SignalKind::Int, scope: SignalScope::Group },
    ));
    batch.extend(encode_client(
        StreamId::CONTROL,
        15,
        &ClientMsg::Owns { session: sid(1), pid: SignalTarget::new(42).unwrap() },
    ));
    batch.extend(encode_client(
        StreamId::CONTROL,
        16,
        &ClientMsg::Owns { session: sid(99), pid: SignalTarget::new(42).unwrap() },
    ));
    batch.extend(encode_client(StreamId::CONTROL, 17, &ClientMsg::ListSessions));
    batch.extend(encode_client(StreamId::CONTROL, 18, &ClientMsg::Rewind { record_dir: "/tmp/r".into(), at_ms: None }));
    batch.extend(encode_client(StreamId::CONTROL, 19, &ClientMsg::Seek { session: sid(1), at_ms: 50 }));
    batch.extend(encode_client(StreamId::CONTROL, 20, &ClientMsg::Seek { session: sid(99), at_ms: 50 }));
    batch.extend(encode_client(StreamId::CONTROL, 21, &ClientMsg::Seek { session: sid(2), at_ms: 50 }));
    batch.extend(encode_client(StreamId::CONTROL, 22, &ClientMsg::Keep { session: sid(1), kept: true }));
    batch.extend(encode_client(StreamId::CONTROL, 23, &ClientMsg::Keep { session: sid(99), kept: true }));
    batch.extend(encode_client(
        StreamId::CONTROL,
        24,
        &ClientMsg::Wait { session: sid(1), condition: WaitCondition::Idle, timeout_ms: 500 },
    ));
    batch.extend(encode_client(
        StreamId::CONTROL,
        25,
        &ClientMsg::Wait { session: sid(99), condition: WaitCondition::Idle, timeout_ms: 500 },
    ));
    batch.extend(encode_client(StreamId::CONTROL, 26, &ClientMsg::Pause)); // stream msg on control -> Malformed
    batch.extend(encode_client(StreamId::CONTROL, 27, &ClientMsg::Metrics));
    broker.feed_bytes(conn(1), &batch, ts(110), &mut actions);

    assert!(broker.is_session_kept(sid(1)));
    assert!(!broker.is_session_kept(sid(2)));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::SpawnSession { .. })));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::KillSession { session, .. } if *session == sid(1))));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::SignalSession { .. })));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::QueryOwns { .. })));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::ListSessions { .. })));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::RewindRecording { .. })));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::SeekRecording { session, .. } if *session == sid(2))));
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::WaitSession { .. })));

    // Drain expected errors and MetricsReply
    let expected_errors = [
        (12, ErrorCode::NoSuchSession),
        (14, ErrorCode::NoSuchSession),
        (16, ErrorCode::NoSuchSession),
        (19, ErrorCode::Malformed),
        (20, ErrorCode::NoSuchSession),
        (23, ErrorCode::NoSuchSession),
        (25, ErrorCode::NoSuchSession),
        (26, ErrorCode::Malformed),
    ];
    for (req, code) in expected_errors {
        let m = broker.pop_outbound(conn(1)).unwrap();
        assert_eq!(m.req_id, RequestId::from_raw(req));
        assert!(matches!(m.msg, BrokerMsg::Error { code: c, .. } if c == code));
    }
    let metrics = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(metrics.req_id, RequestId::from_raw(27));
    match metrics.msg {
        BrokerMsg::MetricsReply(m) => {
            assert_eq!(m.live_sessions, 1);
            assert_eq!(m.rewound_sessions, 1);
            assert_eq!(m.connections, 1);
            assert_eq!(m.scrollback_bytes, 1_000);
            assert_eq!(m.image_store_bytes, 2_000);
            assert_eq!(m.total_pty_bytes, 3_000);
        }
        other => panic!("expected MetricsReply, got {other:?}"),
    }

    // Attach stream 1 with max_frames=2 (tests non-conflating pending guard in publish_frame!)
    actions.clear();
    let attach = encode_client(
        StreamId::CONTROL,
        30,
        &ClientMsg::Attach {
            session: sid(1),
            stream_id: nz_stream(1),
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
            initial_viewport: Some(ViewportHint {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx::default(),
                visible: true,
                focused: true,
            }),
            initial_output_credit: 4,
            initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 65_536 },
        },
    );
    broker.feed_bytes(conn(1), &attach, ts(120), &mut actions);

    // ViewportHint succeeds on SUB_VIEW stream
    actions.clear();
    let ok_hint = encode_client(
        nz_stream(1).as_stream_id(),
        31,
        &ClientMsg::ViewportHint(ViewportHint {
            size: GridSize::new(100, 30).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: true,
        }),
    );
    broker.feed_bytes(conn(1), &ok_hint, ts(125), &mut actions);
    assert!(actions.iter().any(|a| matches!(
        a,
        BrokerAction::DispatchToSession { req_id, msg: ClientMsg::ViewportHint(_), .. }
        if *req_id == RequestId::from_raw(31)
    )));

    // Unattached stream returns NoSuchStream; Attach to nonexistent session returns NoSuchSession
    broker.feed_bytes(conn(1), &encode_client(StreamId::from_raw(77), 32, &ClientMsg::Pause), ts(126), &mut actions);
    assert!(matches!(
        broker.pop_outbound(conn(1)).unwrap().msg,
        BrokerMsg::Error { code: ErrorCode::NoSuchStream, .. }
    ));
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            33,
            &ClientMsg::Attach {
                session: sid(99),
                stream_id: nz_stream(99),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(126),
        &mut actions,
    );
    assert!(matches!(
        broker.pop_outbound(conn(1)).unwrap().msg,
        BrokerMsg::Error { code: ErrorCode::NoSuchSession, .. }
    ));

    // Best-effort RAW_OUTPUT on sid(2) + VIEW-only on sid(1)
    let attach_best = encode_client(
        StreamId::CONTROL,
        34,
        &ClientMsg::Attach {
            session: sid(2),
            stream_id: nz_stream(2),
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT).unwrap(),
            initial_viewport: None,
            initial_output_credit: 2,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
        },
    );
    let attach_view_only = encode_client(
        StreamId::CONTROL,
        35,
        &ClientMsg::Attach {
            session: sid(1),
            stream_id: nz_stream(3),
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
        },
    );
    broker.feed_bytes(conn(1), &attach_best, ts(127), &mut actions);
    broker.feed_bytes(conn(1), &attach_view_only, ts(128), &mut actions);
    confirm_attach_stream(&mut broker, conn(1), nz_stream(1));
    confirm_attach_stream(&mut broker, conn(1), nz_stream(2));
    confirm_attach_stream(&mut broker, conn(1), nz_stream(3));

    actions.clear();
    broker.publish_raw_output(sid(2), b"12345", ts(129), &mut actions);
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "12".into() });
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::OutputDropped { bytes: 3 });

    // Even with max_frames=2, publish_frame refuses a 2nd frame while the 1st is still unsent in OutboundQueue!
    let s1_att = broker.stream_attachment(conn(1), nz_stream(1)).expect("stream 1 attached");
    actions.clear();
    assert!(broker.publish_frame(conn(1), nz_stream(1), s1_att, sample_frame(), ts(130), &mut actions));
    assert!(!broker.publish_frame(conn(1), nz_stream(1), s1_att, sample_frame(), ts(131), &mut actions));
    let f1 = broker.pop_outbound(conn(1)).unwrap();
    assert!(matches!(f1.msg, BrokerMsg::Frame(ref fr) if fr.seq == 1));
    // Once popped onto wire, 2nd in-flight frame IS accepted (seq=2), and 3rd is blocked by max_frames=2!
    assert!(broker.publish_frame(conn(1), nz_stream(1), s1_att, sample_frame(), ts(132), &mut actions));
    let f2 = broker.pop_outbound(conn(1)).unwrap();
    assert!(matches!(f2.msg, BrokerMsg::Frame(ref fr) if fr.seq == 2));
    assert!(!broker.publish_frame(conn(1), nz_stream(1), s1_att, sample_frame(), ts(133), &mut actions));

    // Invalid FrameAck (seq=99) rejected; valid FrameAck(seq=2) updates RTT = 152 - 132 = 20ms
    broker.feed_bytes(
        conn(1),
        &encode_client(
            nz_stream(1).as_stream_id(),
            36,
            &ClientMsg::FrameAck { seq: 99, credit: FrameCredit { max_frames: 2, max_bytes: 65_536 } },
        ),
        ts(150),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));
    let ack = encode_client(
        nz_stream(1).as_stream_id(),
        0,
        &ClientMsg::FrameAck { seq: 2, credit: FrameCredit { max_frames: 2, max_bytes: 65_536 } },
    );
    broker.feed_bytes(conn(1), &ack, ts(152), &mut actions);
    assert_eq!(broker.stream_rtt_ms(conn(1), nz_stream(1)), Some(20));

    // Raw output with BACKPRESSURE_PTY pauses PTY, resumes on OutputCredit
    actions.clear();
    broker.publish_raw_output(sid(1), b"abcdef", ts(200), &mut actions);
    assert!(
        actions.iter().any(|a| matches!(a, BrokerAction::SetPtyPaused { session, paused: true } if *session == sid(1)))
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "abcd".into() });

    actions.clear();
    broker.feed_bytes(
        conn(1),
        &encode_client(nz_stream(1).as_stream_id(), 0, &ClientMsg::OutputCredit { bytes: 10 }),
        ts(215),
        &mut actions,
    );
    assert!(
        actions
            .iter()
            .any(|a| matches!(a, BrokerAction::SetPtyPaused { session, paused: false } if *session == sid(1)))
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "ef".into() });
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Throttled { waited_us: 15_000 });
    assert_eq!(broker.metrics_snapshot().total_throttled_us, 15_000);

    // Session exit ordering: queued Exited + final Output MUST drain BEFORE StreamClosed (unsent frames dropped!)
    actions.clear();
    assert!(broker.publish_frame(conn(1), nz_stream(1), s1_att, sample_frame(), ts(218), &mut actions));
    broker.publish_raw_output(sid(1), b"bye!", ts(219), &mut actions);
    broker.enqueue_message(
        conn(1),
        nz_stream(1).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() },
        ts(219),
        &mut actions,
    );
    broker.unregister_session(sid(1), "exited", ts(220), &mut actions);

    // Expect: Exited (Bulk) -> Output("bye!") (RawOutput s1) -> StreamClosed (RawOutput s3) -> StreamClosed (RawOutput s1)
    assert_eq!(
        broker.pop_outbound(conn(1)).unwrap().msg,
        BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() }
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "bye!".into() });
    let c_a = broker.pop_outbound(conn(1)).unwrap();
    let c_b = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(c_a.msg, BrokerMsg::StreamClosed { reason: "exited".into() });
    assert_eq!(c_b.msg, BrokerMsg::StreamClosed { reason: "exited".into() });
    assert_eq!(broker.pop_outbound(conn(1)), None);

    // Slow reader hitting 512-byte queue cap is closed cleanly with CloseReason::SlowReader
    actions.clear();
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Title { title: "x".repeat(600) },
        ts(230),
        &mut actions,
    );
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::SlowReader, .. })));
    assert_eq!(broker.connection_count(), 0);
}

#[test]
fn broker_leases_grace_expiry_multi_stream_backpressure_and_limits() {
    let mut broker = BrokerCore::new(AuthConfig::None);
    handshake_ready(&mut broker, conn(1), ts(10));
    handshake_ready(&mut broker, conn(2), ts(10));
    let mut actions = Vec::new();
    broker.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);

    // AcquireLease for non-existent SessionId returns NoSuchSession
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 1, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(99)) }),
        ts(15),
        &mut actions,
    );
    assert!(matches!(
        broker.pop_outbound(conn(1)).unwrap().msg,
        BrokerMsg::Error { code: ErrorCode::NoSuchSession, .. }
    ));

    // Acquire BrokerGrace lease, and check LimitExceeded from conn(1)
    let tok = ResumeToken::new([0x33; 32]).unwrap();
    let grace = LeaseGraceMs::new(5_000).unwrap();
    let acq = encode_client(
        StreamId::CONTROL,
        2,
        &ClientMsg::AcquireLease { kind: LeaseKind::BrokerGrace { grace_ms: grace, resume_token: tok } },
    );
    broker.feed_bytes(conn(1), &acq, ts(20), &mut actions);
    let lease_id = match broker.pop_outbound(conn(1)).unwrap().msg {
        BrokerMsg::LeaseAck { lease_id, resumed: false } => lease_id,
        other => panic!("expected LeaseAck, got {other:?}"),
    };
    assert!(broker.has_active_broker_lease());

    broker.feed_bytes(conn(1), &acq, ts(21), &mut actions);
    assert!(matches!(
        broker.pop_outbound(conn(1)).unwrap().msg,
        BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. }
    ));
    // Invalid ReleaseLease (0 and non-owned)
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 3, &ClientMsg::ReleaseLease { lease_id: 0 }),
        ts(23),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 4, &ClientMsg::ReleaseLease { lease_id }),
        ts(24),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(2)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));

    // Pin sid(1) from conn(2) -> is_session_pinned == true; release -> SessionUnpinned
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 5, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(1)) }),
        ts(25),
        &mut actions,
    );
    let sess_lid = match broker.pop_outbound(conn(2)).unwrap().msg {
        BrokerMsg::LeaseAck { lease_id, resumed: false } => lease_id,
        other => panic!("expected LeaseAck, got {other:?}"),
    };
    assert!(broker.is_session_pinned(sid(1)));
    actions.clear();
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 6, &ClientMsg::ReleaseLease { lease_id: sess_lid }),
        ts(26),
        &mut actions,
    );
    assert!(actions.contains(&BrokerAction::SessionUnpinned(sid(1))));
    assert!(!broker.is_session_pinned(sid(1)));
    assert_eq!(broker.pop_outbound(conn(2)).unwrap().msg, BrokerMsg::Ok);

    // Multi-stream BACKPRESSURE_PTY: 2 streams paused; detaching 1 keeps PTY paused until 2nd releases!
    for (cid, st_id) in [(conn(1), 10u32), (conn(2), 11u32)] {
        actions.clear();
        broker.feed_bytes(
            cid,
            &encode_client(
                StreamId::CONTROL,
                st_id,
                &ClientMsg::Attach {
                    session: sid(1),
                    stream_id: nz_stream(st_id),
                    flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                    initial_viewport: None,
                    initial_output_credit: 2,
                    initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
                },
            ),
            ts(27),
            &mut actions,
        );
        let att_id = broker.stream_attachment(cid, nz_stream(st_id)).unwrap();
        assert!(broker.confirm_attach(cid, nz_stream(st_id), att_id));
    }
    actions.clear();
    broker.publish_raw_output(sid(1), b"hello", ts(28), &mut actions);
    assert!(actions.contains(&BrokerAction::SetPtyPaused { session: sid(1), paused: true }));
    let _ = broker.pop_outbound(conn(1));
    let _ = broker.pop_outbound(conn(2));

    // Detach conn(2)'s stream -> conn(1) is STILL paused, so NO SetPtyPaused(false) yet!
    actions.clear();
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 12, &ClientMsg::Detach { stream_id: nz_stream(11) }),
        ts(29),
        &mut actions,
    );
    assert!(!actions.contains(&BrokerAction::SetPtyPaused { session: sid(1), paused: false }));
    assert_eq!(broker.pop_outbound(conn(2)).unwrap().msg, BrokerMsg::Ok);

    // Disconnect conn(1) -> detaches last paused stream (SetPtyPaused(false)) AND enters grace until ts(5_030)
    actions.clear();
    broker.close_connection(conn(1), CloseReason::TransportClosed, ts(30), &mut actions);
    assert!(actions.contains(&BrokerAction::SetPtyPaused { session: sid(1), paused: false }));
    assert!(!actions.contains(&BrokerAction::TeardownNonKeptSessions));
    assert_eq!(broker.next_deadline(), Some(ts(5_030)));

    // Resume on conn(2), disconnect again, then let grace timer EXPIRE via BrokerCore::poll_timers!
    broker.feed_bytes(conn(2), &acq, ts(1_000), &mut actions);
    assert_eq!(broker.pop_outbound(conn(2)).unwrap().msg, BrokerMsg::LeaseAck { lease_id, resumed: true });
    assert_eq!(broker.next_deadline(), None);

    actions.clear();
    broker.close_connection(conn(2), CloseReason::TransportClosed, ts(2_000), &mut actions);
    assert_eq!(broker.next_deadline(), Some(ts(7_000)));
    broker.poll_timers(ts(6_999), &mut actions);
    assert!(!actions.contains(&BrokerAction::TeardownNonKeptSessions));
    broker.poll_timers(ts(7_000), &mut actions);
    assert!(actions.contains(&BrokerAction::TeardownNonKeptSessions));
    assert!(!broker.has_active_broker_lease());

    // MAX_STREAMS_PER_CONN limit + capability rejections on EVENTS-only stream
    handshake_ready(&mut broker, conn(3), ts(8_000));
    for i in 1..=(MAX_STREAMS_PER_CONN as u32) {
        broker.feed_bytes(
            conn(3),
            &encode_client(
                StreamId::CONTROL,
                i,
                &ClientMsg::Attach {
                    session: sid(1),
                    stream_id: nz_stream(i),
                    flags: SubFlags::from_bits(SubFlags::EVENTS).unwrap(),
                    initial_viewport: None,
                    initial_output_credit: 0,
                    initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
                },
            ),
            ts(8_001),
            &mut actions,
        );
    }
    // Duplicate stream id -> Malformed; 1025th stream -> ResourceLimit
    broker.feed_bytes(
        conn(3),
        &encode_client(
            StreamId::CONTROL,
            2000,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(8_002),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(3)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));
    broker.feed_bytes(
        conn(3),
        &encode_client(
            StreamId::CONTROL,
            2001,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream((MAX_STREAMS_PER_CONN as u32) + 1),
                flags: SubFlags::from_bits(SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(8_003),
        &mut actions,
    );
    assert!(matches!(
        broker.pop_outbound(conn(3)).unwrap().msg,
        BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. }
    ));

    // Disallowed stream ops without capabilities on stream 1 (EVENTS-only)
    for (req, msg) in [
        (3001, ClientMsg::FrameAck { seq: 1, credit: FrameCredit { max_frames: 1, max_bytes: 65_536 } }),
        (
            3002,
            ClientMsg::ViewportHint(ViewportHint {
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx::default(),
                visible: true,
                focused: true,
            }),
        ),
        (3003, ClientMsg::OutputCredit { bytes: 100 }),
        (3004, ClientMsg::ListSessions),
    ] {
        broker.feed_bytes(conn(3), &encode_client(nz_stream(1).as_stream_id(), req, &msg), ts(8_010), &mut actions);
        let m = broker.pop_outbound(conn(3)).unwrap();
        assert_eq!(m.req_id, RequestId::from_raw(req));
        assert!(matches!(m.msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));
    }
    actions.clear();
    broker.feed_bytes(
        conn(3),
        &encode_client(nz_stream(1).as_stream_id(), 3005, &ClientMsg::Write { data: b"hi".to_vec() }),
        ts(8_011),
        &mut actions,
    );
    assert!(actions.iter().any(|a| matches!(
        a,
        BrokerAction::DispatchToSession { req_id, msg: ClientMsg::Write { .. }, .. }
        if *req_id == RequestId::from_raw(3005)
    )));

    // stream_session + try_publish_frame budget boundary & ownership return without clone!
    assert_eq!(broker.stream_session(conn(3), nz_stream(1)), Some(sid(1)));
    assert_eq!(broker.stream_session(conn(3), nz_stream(9_999)), None);
    let mut small_budget = MemoryBudget::new(100);
    let mut small_q = OutboundQueue::new();
    assert!(small_q.can_fit_frame(StreamId::from_raw(1), 100, &small_budget));
    assert!(!small_q.can_fit_frame(StreamId::from_raw(1), 101, &small_budget));
    small_q.push_frame(StreamId::from_raw(1), att(1), sample_frame(), 60, &mut small_budget).unwrap();
    assert!(small_q.can_fit_frame(StreamId::from_raw(1), 100, &small_budget)); // replacing existing 60B frame with 100B fits!
    assert!(!small_q.can_fit_frame(StreamId::from_raw(2), 41, &small_budget)); // 60 + 41 > 100

    // try_publish_frame returns Err(frame) when queue cap is exceeded on a live attached stream
    let mut tight = BrokerCore::with_queue_cap(AuthConfig::None, 80);
    let mut a2 = Vec::new();
    tight.open_connection(conn(1), [0; 32], ts(0)).unwrap();
    tight.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut a2);
    tight.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            1,
            &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: [0; 32], client_name: "t".into() },
        ),
        ts(1),
        &mut a2,
    );
    assert!(matches!(tight.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::HelloOk { .. }));
    tight.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            2,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 65_536 },
            },
        ),
        ts(2),
        &mut a2,
    );
    let tight_att = tight.stream_attachment(conn(1), nz_stream(1)).expect("tight att");
    // Fill 70 bytes of the 80-byte budget so sample_frame() (~37 bytes) exceeds budget without closing conn!
    tight.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Title { title: "x".repeat(50) },
        ts(2),
        &mut a2,
    );
    let returned = tight.try_publish_frame(conn(1), nz_stream(1), tight_att, sample_frame(), ts(3), &mut a2);
    assert!(returned.is_err());
}

#[test]
fn broker_fin_drain_filters_frames_and_oversized_messages_enforced() {
    use crate::broker::MAX_WIRE_FRAME_BYTES;

    let mut broker = BrokerCore::with_queue_cap(AuthConfig::None, 32 * 1024 * 1024);
    let mut actions = Vec::new();
    broker.open_connection(conn(1), [1; 32], ts(0)).unwrap();
    broker.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            1,
            &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: [0; 32], client_name: "c".into() },
        ),
        ts(1),
        &mut actions,
    );
    let _ = broker.pop_outbound(conn(1));
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            2,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 16 * 1024 * 1024 },
            },
        ),
        ts(2),
        &mut actions,
    );
    // 1. Oversized correlated enqueue_message -> ErrorCode::ResourceLimit; oversized PUSH -> dropped;
    //    exact MAX_WIRE_FRAME_BYTES -> allowed!
    let make_blob_msg = |data_len: usize| BrokerMsg::ImageBlobChunk {
        blob: apack_proto::types::BlobHash([0; 32]),
        encoding: apack_proto::types::ImageEncoding::Png,
        total_bytes: data_len as u32,
        offset: 0,
        data: vec![0u8; data_len],
    };
    // Measure exact overhead of ImageBlobChunk so we construct exact MAX_WIRE_FRAME_BYTES and +1.
    let probe_len = 8_000_000usize;
    let probe = make_blob_msg(probe_len);
    let mut w = apack_proto::codec::Writer::new();
    probe.encode(&mut w);
    let overhead = apack_proto::FRAME_HEADER_LEN + w.as_slice().len() - probe_len;
    let exact_data = MAX_WIRE_FRAME_BYTES - overhead;

    actions.clear();
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::from_raw(10),
        OutboundPriority::Bulk,
        make_blob_msg(exact_data),
        ts(3),
        &mut actions,
    );
    let exact_pop = broker.pop_outbound(conn(1)).expect("exact boundary must enqueue");
    assert_eq!(exact_pop.req_id, RequestId::from_raw(10));
    assert!(matches!(exact_pop.msg, BrokerMsg::ImageBlobChunk { .. }));

    // exact_data + 1 correlated -> ResourceLimit error
    actions.clear();
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::from_raw(11),
        OutboundPriority::Bulk,
        make_blob_msg(exact_data + 1),
        ts(4),
        &mut actions,
    );
    let over_pop = broker.pop_outbound(conn(1)).expect("correlated oversized converts to ResourceLimit");
    assert_eq!(over_pop.req_id, RequestId::from_raw(11));
    assert!(matches!(over_pop.msg, BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. }));

    // exact_data + 1 unsolicited PUSH -> dropped cleanly
    actions.clear();
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::PUSH,
        OutboundPriority::Bulk,
        make_blob_msg(exact_data + 1),
        ts(5),
        &mut actions,
    );
    assert!(broker.pop_outbound(conn(1)).is_none(), "unsolicited oversized push must be dropped");

    let s1_att = broker.stream_attachment(conn(1), nz_stream(1)).expect("s1 att");
    // 2. try_publish_frame degrades > MAX_WIRE_FRAME_BYTES into a bounded full_sync frame (exact fit)
    //    instead of stalling forever, and admits exact MAX_WIRE_FRAME_BYTES verbatim.
    let mut base_probe = sample_frame();
    base_probe.seq = 1;
    base_probe.full_sync = true;
    let mut base_w = apack_proto::codec::Writer::new();
    BrokerMsg::Frame(base_probe).encode(&mut base_w);
    let empty_frame_bytes = apack_proto::FRAME_HEADER_LEN + base_w.as_slice().len();

    let make_row = |line: u64, len: usize| apack_proto::types::PackedRow {
        line,
        flags: 0,
        text: "r".repeat(len),
        runs: Vec::new(),
        styles: Vec::new(),
        links: Vec::new(),
        pieces: Vec::new(),
    };
    // Build 139 valid 60_000B rows + 1 exact-fit row (~47_000B <= 65_535B) so total == MAX_WIRE_FRAME_BYTES,
    // plus 1 overflowing tail row that must be dropped!
    let mut prefix_rows_bytes = 0usize;
    let mut huge_frame = sample_frame();
    huge_frame.full_sync = false;
    huge_frame.scroll_delta = 5;
    for i in 0..139u64 {
        let r = make_row(i, 60_000);
        let mut rw = apack_proto::codec::Writer::new();
        r.encode(&mut rw);
        prefix_rows_bytes += rw.as_slice().len();
        huge_frame.rows.push(r);
    }
    let probe_row = make_row(139, 40_000);
    let mut r1w = apack_proto::codec::Writer::new();
    probe_row.encode(&mut r1w);
    let row_overhead = r1w.as_slice().len() - 40_000;
    // 140 rows uses a 2-byte varint (+1 over empty frame's 1-byte 0x00).
    let exact_tail_len = MAX_WIRE_FRAME_BYTES - empty_frame_bytes - 1 - prefix_rows_bytes - row_overhead;
    huge_frame.rows.push(make_row(139, exact_tail_len));
    huge_frame.rows.push(make_row(140, 10_000));
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), s1_att, huge_frame, ts(6), &mut actions).is_ok());
    let degraded = broker.pop_outbound(conn(1)).expect("degraded frame queued");
    assert_eq!(
        degraded.encoded_bytes, MAX_WIRE_FRAME_BYTES,
        "exact-fit degraded prefix must equal MAX_WIRE_FRAME_BYTES"
    );
    match degraded.msg {
        BrokerMsg::Frame(f) => {
            assert!(f.full_sync, "degraded oversized frame must force full_sync=true");
            assert_eq!(f.scroll_delta, 0, "degraded full_sync frame must clear scroll_delta");
            assert_eq!(f.rows.len(), 140, "must keep all 140 exact-fit rows and drop the overflowing 141st row");
            assert_eq!(f.rows[0].text.len(), 60_000);
            assert_eq!(f.rows[139].text.len(), exact_tail_len);
        }
        other => panic!("expected degraded Frame, got {other:?}"),
    }
    // Ack seq 1 so the exact-cap probe below can send into a fresh window.
    let ack1 = encode_client(
        nz_stream(1).as_stream_id(),
        11,
        &ClientMsg::FrameAck { seq: 1, credit: FrameCredit { max_frames: 4, max_bytes: 16 * 1024 * 1024 } },
    );
    broker.feed_bytes(conn(1), &ack1, ts(6), &mut actions);

    // Also verify 128-row varint boundary (`rows.len()` crossing 127 -> 128 grows varint by +1 byte)
    // so `degrade_frame_to_wire_cap` accounts for exact varint length and never exceeds MAX_WIRE_FRAME_BYTES!
    let mut f128 = sample_frame();
    f128.seq = 2;
    f128.full_sync = true;
    // 127 rows of equal size + 1 exact-fit 128th row + 1 extra overflowing row:
    // Calculate exact encoded bytes for 127 rows of 65_000 bytes each (~8.25 MiB total > 8 MiB).
    // Instead make 127 rows of 60_000 bytes (~7.62 MiB), then size row 127 (the 128th row, index 127)
    // so that WITH varint_extra_bytes(128) == 1 it is 1 byte OVER MAX_WIRE_FRAME_BYTES (must be dropped!),
    // proving varint growth at 128 rows is accurately budgeted!
    let mut small_rows_bytes = 0usize;
    for i in 0..127u64 {
        let r = make_row(i, 60_000);
        let mut rw = apack_proto::codec::Writer::new();
        r.encode(&mut rw);
        small_rows_bytes += rw.as_slice().len();
        f128.rows.push(r);
    }
    let probe_128 = make_row(127, 100_000);
    let mut r128w = apack_proto::codec::Writer::new();
    probe_128.encode(&mut r128w);
    let r128_overhead = r128w.as_slice().len() - 100_000;
    // Exact budget remaining if varint didn't grow (i.e. +1 byte over when varint grows from 1 -> 2 bytes!):
    let no_varint_exact_len = MAX_WIRE_FRAME_BYTES - empty_frame_bytes - small_rows_bytes - r128_overhead;
    f128.rows.push(make_row(127, no_varint_exact_len));
    f128.rows.push(make_row(128, 100));
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), s1_att, f128, ts(6), &mut actions).is_ok());
    let deg128 = broker.pop_outbound(conn(1)).expect("degraded 128-row frame queued");
    assert!(deg128.encoded_bytes <= MAX_WIRE_FRAME_BYTES);
    match deg128.msg {
        BrokerMsg::Frame(f) => {
            assert_eq!(f.rows.len(), 127, "128th row overflows by 1 byte due to varint growth and must be excluded");
        }
        other => panic!("expected Frame, got {other:?}"),
    }
    let ack2 = encode_client(
        nz_stream(1).as_stream_id(),
        12,
        &ClientMsg::FrameAck { seq: 2, credit: FrameCredit { max_frames: 4, max_bytes: 16 * 1024 * 1024 } },
    );
    broker.feed_bytes(conn(1), &ack2, ts(6), &mut actions);

    // Construct a frame whose encoded_bytes == MAX_WIRE_FRAME_BYTES using valid <=65535B rows.
    let mut probe_f = sample_frame();
    probe_f.seq = 3;
    let mut probe_rows_bytes = 0usize;
    for i in 0..139u64 {
        let r = make_row(i, 60_000);
        let mut rw = apack_proto::codec::Writer::new();
        r.encode(&mut rw);
        probe_rows_bytes += rw.as_slice().len();
        probe_f.rows.push(r);
    }
    let tail_probe = make_row(139, 40_000);
    let mut tw = apack_proto::codec::Writer::new();
    tail_probe.encode(&mut tw);
    let tail_overhead = tw.as_slice().len() - 40_000;
    // 140 rows uses a 2-byte varint (+1 over empty frame's 1-byte 0x00).
    let exact_tail_text = MAX_WIRE_FRAME_BYTES - empty_frame_bytes - 1 - probe_rows_bytes - tail_overhead;
    probe_f.rows.push(make_row(139, exact_tail_text));
    assert_eq!(crate::broker::estimate_frame_encoded_bytes(&probe_f), MAX_WIRE_FRAME_BYTES);
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), s1_att, probe_f, ts(7), &mut actions).is_ok());

    // 3. ClientFin drains queued ordered replies while dropping queued Frame!
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::from_raw(12),
        OutboundPriority::Control,
        BrokerMsg::Ok,
        ts(8),
        &mut actions,
    );
    // FIN can drain a correlated Commands reply but must never expand a queued
    // final snapshot for each subscriber into the closing write buffer.
    let stream = nz_stream(1).as_stream_id();
    let snapshot = crate::flow::FinalCommands::new(Vec::new());
    broker.publish_final_commands(conn(1), stream, &snapshot, ts(8), &mut actions);
    broker.enqueue_message(
        conn(1),
        stream,
        RequestId::from_raw(13),
        OutboundPriority::Event,
        BrokerMsg::CommandsReply { commands: Vec::new() },
        ts(8),
        &mut actions,
    );
    actions.clear();
    broker.close_connection(conn(1), CloseReason::ClientFin, ts(9), &mut actions);
    let drained = actions
        .iter()
        .find_map(|a| match a {
            BrokerAction::CloseConn { reason: CloseReason::ClientFin, drained, .. } => Some(drained),
            _ => None,
        })
        .expect("CloseConn for ClientFin");
    assert_eq!(drained.len(), 2);
    assert!(matches!(drained[0].msg, BrokerMsg::Ok));
    assert_eq!(drained[1].req_id, RequestId::from_raw(13));
    assert!(matches!(drained[1].msg, BrokerMsg::CommandsReply { .. }));

    // 4. Non-ClientFin close (SlowReader) must NOT drain queued replies!
    broker.open_connection(conn(2), [2; 32], ts(10)).unwrap();
    broker.enqueue_message(
        conn(2),
        StreamId::CONTROL,
        RequestId::from_raw(13),
        OutboundPriority::Control,
        BrokerMsg::Ok,
        ts(11),
        &mut actions,
    );
    actions.clear();
    broker.close_connection(conn(2), CloseReason::SlowReader, ts(12), &mut actions);
    let slow_drained = actions
        .iter()
        .find_map(|a| match a {
            BrokerAction::CloseConn { reason: CloseReason::SlowReader, drained, .. } => Some(drained),
            _ => None,
        })
        .expect("CloseConn for SlowReader");
    assert!(slow_drained.is_empty(), "SlowReader must not drain queued replies");
}

#[test]
fn pr4_stream_attachment_phase_decoders_unified_budget_and_exited_suppression() {
    use apack_proto::frame::{INNER_HEADER_LEN, encode_frame};
    use apack_proto::messages::msg_type;
    use apack_proto::{MAX_AUTH_FRAME_PAYLOAD, MAX_CLIENT_NAME_BYTES, MAX_HELLO_FRAME_PAYLOAD};

    assert!(StreamAttachmentId::new(0).is_none());
    assert_eq!(StreamAttachmentId::new(42).unwrap().get(), 42);

    // 1. Phase-typed ConnPhase decoders (`H7`):
    //    (a) AwaitingHello rejects > 4 KiB on the 4-byte length prefix alone (zero payload needed).
    let mut b_phase = BrokerCore::new(AuthConfig::Required(AuthSecret::new([0xAA; 32])));
    b_phase.open_connection(conn(1), [1; 32], ts(0)).unwrap();
    let mut actions = Vec::new();
    let over_hello = (INNER_HEADER_LEN + MAX_HELLO_FRAME_PAYLOAD + 1) as u32;
    b_phase.feed_bytes(conn(1), &over_hello.to_le_bytes(), ts(1), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    //    (b) AwaitingHello rejects non-HELLO msg_type BEFORE decoding payload (even garbage Spawn bytes).
    b_phase.open_connection(conn(2), [2; 32], ts(2)).unwrap();
    actions.clear();
    let mut bad_type = Vec::new();
    encode_frame(StreamId::CONTROL, msg_type::SPAWN, RequestId::from_raw(1), &[0xFF, 0xFF, 0xFF], &mut bad_type)
        .unwrap();
    b_phase.feed_bytes(conn(2), &bad_type, ts(3), &mut actions);
    assert!(matches!(
        actions.last(),
        Some(BrokerAction::CloseConn {
            reason: CloseReason::HandshakeFailed,
            final_error: Some((_, _, BrokerMsg::Error { code: ErrorCode::Handshake, .. })),
            ..
        })
    ));

    //    (c) AwaitingHello rejects Hello.client_name > 256 bytes as malformed.
    b_phase.open_connection(conn(3), [3; 32], ts(4)).unwrap();
    actions.clear();
    let long_hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            client_nonce: [0x11; 32],
            client_name: "n".repeat(MAX_CLIENT_NAME_BYTES + 1),
        },
    );
    b_phase.feed_bytes(conn(3), &long_hello, ts(5), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    //    (d) AwaitingAuth rejects > 64 B on the 4-byte length prefix alone.
    b_phase.open_connection(conn(4), [4; 32], ts(6)).unwrap();
    actions.clear();
    let ok_hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: [0x22; 32], client_name: "ok".into() },
    );
    b_phase.feed_bytes(conn(4), &ok_hello, ts(7), &mut actions);
    assert!(matches!(b_phase.pop_outbound(conn(4)).unwrap().msg, BrokerMsg::HelloOk { auth_required: true, .. }));
    let over_auth = (INNER_HEADER_LEN + MAX_AUTH_FRAME_PAYLOAD + 1) as u32;
    actions.clear();
    b_phase.feed_bytes(conn(4), &over_auth.to_le_bytes(), ts(8), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    //    (e) AwaitingAuth rejects non-AUTH_PROOF msg_type BEFORE decoding payload, and malformed AUTH_PROOF.
    b_phase.open_connection(conn(5), [5; 32], ts(9)).unwrap();
    b_phase.feed_bytes(conn(5), &ok_hello, ts(10), &mut actions);
    let _ = b_phase.pop_outbound(conn(5));
    actions.clear();
    b_phase.feed_bytes(conn(5), &bad_type, ts(11), &mut actions);
    assert!(matches!(
        actions.last(),
        Some(BrokerAction::CloseConn {
            reason: CloseReason::Unauthorized,
            final_error: Some((_, _, BrokerMsg::Error { code: ErrorCode::Unauthorized, .. })),
            ..
        })
    ));

    b_phase.open_connection(conn(6), [6; 32], ts(12)).unwrap();
    b_phase.feed_bytes(conn(6), &ok_hello, ts(13), &mut actions);
    let _ = b_phase.pop_outbound(conn(6));
    actions.clear();
    let mut bad_auth = Vec::new();
    encode_frame(StreamId::CONTROL, msg_type::AUTH_PROOF, RequestId::from_raw(2), &[0xAA; 10], &mut bad_auth).unwrap();
    b_phase.feed_bytes(conn(6), &bad_auth, ts(14), &mut actions);
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::ProtocolError, .. })));

    // 2. Monotonic StreamAttachmentId, stale frame rejection on same-session re-attach, and abort_attach (`B2`):
    let mut broker = BrokerCore::with_queue_cap(AuthConfig::None, 400);
    handshake_ready(&mut broker, conn(1), ts(20));
    broker.register_session(sid(1), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    broker.register_session(sid(2), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);

    let attach_s1 = |req: u32, flags: u8, credit: u32| {
        encode_client(
            StreamId::CONTROL,
            req,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(flags).unwrap(),
                initial_viewport: None,
                initial_output_credit: credit,
                initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 65_536 },
            },
        )
    };
    actions.clear();
    broker.feed_bytes(conn(1), &attach_s1(10, SubFlags::VIEW | SubFlags::EVENTS, 0), ts(21), &mut actions);
    let att1 = broker.stream_attachment(conn(1), nz_stream(1)).expect("att1");
    assert!(broker.is_attachment_active(conn(1), nz_stream(1), att1));

    // Detach and re-attach SAME stream_id to SAME session -> new monotonic att2; att1 is rejected!
    actions.clear();
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 11, &ClientMsg::Detach { stream_id: nz_stream(1) }),
        ts(22),
        &mut actions,
    );
    let _ = broker.pop_outbound(conn(1));
    assert!(!broker.is_attachment_active(conn(1), nz_stream(1), att1));

    actions.clear();
    broker.feed_bytes(conn(1), &attach_s1(12, SubFlags::VIEW | SubFlags::EVENTS, 0), ts(23), &mut actions);
    let att2 = broker.stream_attachment(conn(1), nz_stream(1)).expect("att2");
    assert!(att2.get() > att1.get());
    assert!(!broker.is_attachment_active(conn(1), nz_stream(1), att1));
    assert!(broker.is_attachment_active(conn(1), nz_stream(1), att2));
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), att1, sample_frame(), ts(24), &mut actions).is_err());
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), att2, sample_frame(), ts(24), &mut actions).is_ok());
    let _ = broker.pop_outbound(conn(1));

    // abort_attach ignores mismatched attachment_id and rolls back matching attachment_id.
    broker.abort_attach(conn(1), nz_stream(1), att1);
    assert!(broker.is_attachment_active(conn(1), nz_stream(1), att2));
    broker.abort_attach(conn(1), nz_stream(1), att2);
    assert!(broker.stream_attachment(conn(1), nz_stream(1)).is_none());

    // 3. Redundant StreamClosed suppression, P3 Bulk ordering, and immediate stream reuse on Exited (!RAW_OUTPUT):
    actions.clear();
    broker.feed_bytes(conn(1), &attach_s1(13, SubFlags::VIEW | SubFlags::EVENTS, 0), ts(25), &mut actions);
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            14,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(2),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(26),
        &mut actions,
    );
    // Queue a P3 Bulk reply BEFORE Exited on stream 1 -> Exited (demoted to P4 for !RAW_OUTPUT)
    // must drain strictly AFTER P3 Bulk so the client never sees Exited overtake an in-flight RPC reply!
    broker.enqueue_message(
        conn(1),
        nz_stream(1).as_stream_id(),
        RequestId::from_raw(77),
        OutboundPriority::Bulk,
        BrokerMsg::TextReply { text: String::from("bulk-before-exit"), next: None },
        ts(27),
        &mut actions,
    );
    broker.enqueue_message(
        conn(1),
        nz_stream(1).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() },
        ts(27),
        &mut actions,
    );
    // While Bulk + Exited are still queued on stream 1, stream 1 is already in closing_streams -> Busy on re-attach!
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            15,
            &ClientMsg::Attach {
                session: sid(2),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(28),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Busy, .. }));
    // P3 Bulk drains strictly BEFORE P4 Exited!
    let bulk_msg = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(bulk_msg.stream_id, nz_stream(1).as_stream_id());
    assert_eq!(bulk_msg.msg, BrokerMsg::TextReply { text: String::from("bulk-before-exit"), next: None });
    // Still in closing_streams while Exited remains queued:
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            16,
            &ClientMsg::Attach {
                session: sid(2),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(28),
        &mut actions,
    );
    assert!(matches!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Busy, .. }));
    // Pop Exited (stream 1) -> clears closing_streams immediately EVEN BEFORE unregister_session runs!
    let m1 = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(m1.stream_id, nz_stream(1).as_stream_id());
    assert_eq!(m1.msg, BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() });
    // Immediate reuse of stream_id 1 for sid(2) BEFORE unregister_session(sid(1)) succeeds cleanly!
    actions.clear();
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            17,
            &ClientMsg::Attach {
                session: sid(2),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(28),
        &mut actions,
    );
    let reused_att = broker.stream_attachment(conn(1), nz_stream(1)).expect("reused stream 1");
    assert_eq!(broker.stream_session(conn(1), nz_stream(1)), Some(sid(2)));
    // Confirm stream 2 (VIEW-only) before unregister_session(sid(1)) runs on Turn 2.
    confirm_attach_stream(&mut broker, conn(1), nz_stream(2));
    // Now unregister_session(sid(1)) runs on Turn 2: emits StreamClosed ONLY for stream 2 (VIEW-only),
    // leaves reused stream 1 untouched, and emits NO duplicate StreamClosed for stream 1!
    broker.unregister_session(sid(1), "session ended", ts(29), &mut actions);
    assert!(broker.is_attachment_active(conn(1), nz_stream(1), reused_att));
    let m2 = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(m2.stream_id, nz_stream(2).as_stream_id());
    assert_eq!(m2.msg, BrokerMsg::StreamClosed { reason: "session ended".into() });
    assert_eq!(broker.pop_outbound(conn(1)), None);
    assert_eq!(broker.connection_budget_used(conn(1)), Some(0));
    // Detach reused stream 1 before next section.
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 18, &ClientMsg::Detach { stream_id: nz_stream(1) }),
        ts(29),
        &mut actions,
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Ok);

    // 4. Unified MemoryBudget headroom & OutputCredit drain (`M1`):
    let large_budget = MemoryBudget::new(2 * 1024 * 1024);
    assert_eq!(large_budget.pending_raw_room(), 2 * 1024 * 1024 - crate::flow::RAW_PENDING_BUDGET_HEADROOM);
    let small_budget = MemoryBudget::new(400);
    assert_eq!(small_budget.pending_raw_room(), 300);

    broker.register_session(sid(3), crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    let attach_raw = |req: u32, session: SessionId, stream: u32| {
        encode_client(
            StreamId::CONTROL,
            req,
            &ClientMsg::Attach {
                session,
                stream_id: nz_stream(stream),
                flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 0 },
            },
        )
    };
    actions.clear();
    broker.feed_bytes(conn(1), &attach_raw(20, sid(2), 1), ts(30), &mut actions);
    let att_raw_1 = broker.stream_attachment(conn(1), nz_stream(1)).unwrap();
    assert!(broker.confirm_attach(conn(1), nz_stream(1), att_raw_1));
    broker.feed_bytes(conn(1), &attach_raw(21, sid(3), 2), ts(31), &mut actions);
    let att_raw_2 = broker.stream_attachment(conn(1), nz_stream(2)).unwrap();
    assert!(broker.confirm_attach(conn(1), nz_stream(2), att_raw_2));
    // With 400B cap, pending_raw_room reserves 100B headroom (cap = 300B for pending_utf8 + chunk
    // framing overhead `RAW_CHUNK_OVERHEAD_BYTES` per chunk).
    // Buffer 200B on stream 1 (200 + OH) and 150B on stream 2 -> stream 2 keeps `300 - (200 + OH) - OH`
    // bytes and drops the remainder without SlowReader!
    const OH: usize = crate::flow::RAW_CHUNK_OVERHEAD_BYTES;
    let s2_kept = 300 - (200 + OH) - OH;
    let s2_dropped = (150 - s2_kept) as u64;
    actions.clear();
    broker.publish_raw_output(sid(2), &[b'a'; 200], ts(32), &mut actions);
    broker.publish_raw_output(sid(3), &[b'b'; 150], ts(33), &mut actions);
    assert_eq!(broker.connection_count(), 1);
    let dropped_msg = broker.pop_outbound(conn(1)).unwrap();
    assert_eq!(dropped_msg.msg, BrokerMsg::OutputDropped { bytes: s2_dropped });
    assert_eq!(broker.connection_budget_used(conn(1)), Some(300));
    // Draining full pending_utf8 via OutputCredit (releasing 200B + OH, enqueuing Output + Throttled
    // with framing overhead) MUST succeed without tripping CloseReason::SlowReader!
    actions.clear();
    broker.feed_bytes(
        conn(1),
        &encode_client(nz_stream(1).as_stream_id(), 22, &ClientMsg::OutputCredit { bytes: 250 }),
        ts(34),
        &mut actions,
    );
    assert_eq!(broker.connection_count(), 1);
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "a".repeat(200) });
    assert!(matches!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Throttled { .. }));
    assert_eq!(broker.connection_budget_used(conn(1)), Some(s2_kept + OH));
    // Detaching stream 2 releases its buffered pending_utf8 + OH immediately!
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 23, &ClientMsg::Detach { stream_id: nz_stream(2) }),
        ts(35),
        &mut actions,
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Ok);
    assert_eq!(broker.connection_budget_used(conn(1)), Some(0));
    // Re-attach stream 2 with initial_output_credit = 200 and publish 500B in a single call:
    // ingest emits 200B directly (`offset = 200`, wire `200 + OH`), caps pending_utf8 to
    // `300 - (200 + OH) - OH` bytes, drops the rest, and enqueues Output(200B) + OutputDropped
    // WITHOUT tripping SlowReader!
    actions.clear();
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            24,
            &ClientMsg::Attach {
                session: sid(3),
                stream_id: nz_stream(2),
                flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                initial_viewport: None,
                initial_output_credit: 200,
                initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 0 },
            },
        ),
        ts(36),
        &mut actions,
    );
    let att_raw_2b = broker.stream_attachment(conn(1), nz_stream(2)).unwrap();
    assert!(broker.confirm_attach(conn(1), nz_stream(2), att_raw_2b));
    broker.publish_raw_output(sid(3), &[b'd'; 500], ts(37), &mut actions);
    assert_eq!(broker.connection_count(), 1);
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Output { text: "d".repeat(200) });
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::OutputDropped { bytes: (300 - s2_kept) as u64 });
    assert_eq!(broker.connection_budget_used(conn(1)), Some(s2_kept + OH));
    // Refill remaining pending_utf8 room (+200B -> 300B total), then push a 120B outbound message -> SlowReader!
    broker.publish_raw_output(sid(3), &[b'c'; 200 + OH], ts(38), &mut actions);
    assert_eq!(broker.connection_budget_used(conn(1)), Some(300));
    actions.clear();
    broker.enqueue_message(
        conn(1),
        StreamId::CONTROL,
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Title { title: "z".repeat(120) },
        ts(39),
        &mut actions,
    );
    assert!(matches!(actions.last(), Some(BrokerAction::CloseConn { reason: CloseReason::SlowReader, .. })));
    assert_eq!(broker.connection_count(), 0);
}

#[test]
fn pr6_explicit_session_lifetime_and_disconnect_teardown() {
    use crate::broker::SessionLifetime;

    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();

    // 1. Registering already-orphaned ConnBound or LeaseBound sessions (e.g. client left mid-spawn)
    //    immediately emits `TeardownSession`; `Kept` never orphans!
    broker.register_session(sid(10), SessionLifetime::ConnBound(conn(99)), true, &mut actions);
    assert!(actions.contains(&BrokerAction::TeardownSession(sid(10))));
    actions.clear();
    broker.register_session(sid(11), SessionLifetime::LeaseBound, false, &mut actions);
    assert!(actions.contains(&BrokerAction::TeardownSession(sid(11))));
    actions.clear();
    broker.register_session(sid(12), SessionLifetime::Kept, false, &mut actions);
    assert!(actions.is_empty());
    assert_eq!(broker.session_lifetime(sid(12)), Some(SessionLifetime::Kept));
    assert!(broker.is_session_kept(sid(12)));

    // 2. Two unleased clients: conn(1) owns rewound sid(1) (`ConnBound(1)`), rewound sid(2)
    //    (`ConnBound(1)`, pinned by conn(2)), and live sid(3) (`LeaseBound`).
    handshake_ready(&mut broker, conn(1), ts(1));
    handshake_ready(&mut broker, conn(2), ts(2));
    actions.clear();
    broker.register_session(sid(1), SessionLifetime::ConnBound(conn(1)), true, &mut actions);
    broker.register_session(sid(2), SessionLifetime::ConnBound(conn(1)), true, &mut actions);
    broker.register_session(sid(3), SessionLifetime::LeaseBound, false, &mut actions);
    assert!(actions.is_empty());

    // set_session_kept must NOT promote a rewound ConnBound session to Kept!
    broker.set_session_kept(sid(1), true);
    assert_eq!(broker.session_lifetime(sid(1)), Some(SessionLifetime::ConnBound(conn(1))));
    // set_session_kept toggles non-rewound sessions between Kept and LeaseBound.
    broker.set_session_kept(sid(3), true);
    assert_eq!(broker.session_lifetime(sid(3)), Some(SessionLifetime::Kept));
    broker.set_session_kept(sid(3), false);
    assert_eq!(broker.session_lifetime(sid(3)), Some(SessionLifetime::LeaseBound));

    // conn(2) pins sid(2) with LeaseKind::Session(sid(2)) and also pins sid(1), then releases sid(1)
    // while conn(1) is STILL connected -> releasing sid(1) must NOT tear down sid(1)!
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 1, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(1)) }),
        ts(3),
        &mut actions,
    );
    let BrokerMsg::LeaseAck { lease_id: l1, .. } = broker.pop_outbound(conn(2)).unwrap().msg else {
        panic!("expected LeaseAck");
    };
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 2, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(2)) }),
        ts(4),
        &mut actions,
    );
    let BrokerMsg::LeaseAck { lease_id: l2, .. } = broker.pop_outbound(conn(2)).unwrap().msg else {
        panic!("expected LeaseAck");
    };
    actions.clear();
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 3, &ClientMsg::ReleaseLease { lease_id: l1 }),
        ts(5),
        &mut actions,
    );
    assert!(!actions.contains(&BrokerAction::TeardownSession(sid(1))), "ConnBound owner conn(1) is still connected");
    assert!(!actions.contains(&BrokerAction::SessionUnpinned(sid(1))));
    let _ = broker.pop_outbound(conn(2));

    // conn(1) ALSO holds its own LeaseKind::Session(sid(1)) pin: disconnecting conn(1) must emit
    // `TeardownSession(sid(1))` exactly ONCE (no duplicate from `unpinned_sessions`).
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 1, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(1)) }),
        ts(5),
        &mut actions,
    );
    let _ = broker.pop_outbound(conn(1));

    // conn(1) disconnects while conn(2) stays connected:
    // - unpinned ConnBound sid(1) tears down immediately (`TeardownSession(1)` exactly once)
    // - pinned ConnBound sid(2) stays alive until conn(2) unpins it
    // - LeaseBound sid(3) stays alive because conn(2) is still connected!
    actions.clear();
    broker.close_connection(conn(1), CloseReason::TransportClosed, ts(6), &mut actions);
    assert_eq!(actions.iter().filter(|a| **a == BrokerAction::TeardownSession(sid(1))).count(), 1);
    assert!(!actions.contains(&BrokerAction::TeardownSession(sid(2))));
    assert!(!actions.contains(&BrokerAction::TeardownSession(sid(3))));
    assert!(!actions.contains(&BrokerAction::TeardownNonKeptSessions));

    // conn(2) releases pin l2 on sid(2) while owner conn(1) is already gone -> TeardownSession(2)!
    actions.clear();
    broker.feed_bytes(
        conn(2),
        &encode_client(StreamId::CONTROL, 4, &ClientMsg::ReleaseLease { lease_id: l2 }),
        ts(7),
        &mut actions,
    );
    assert!(actions.contains(&BrokerAction::TeardownSession(sid(2))));
    let _ = broker.pop_outbound(conn(2));

    // conn(2) (last unleased client!) disconnects -> TeardownNonKeptSessions fires immediately!
    actions.clear();
    broker.close_connection(conn(2), CloseReason::TransportClosed, ts(8), &mut actions);
    assert!(actions.contains(&BrokerAction::TeardownNonKeptSessions));
}

#[test]
fn pr2_unauth_conn_does_not_pin_attached_unpin_survives_and_backpressure_flushes_on_exit() {
    use crate::broker::SessionLifetime;

    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();

    // 1. Unauthenticated connection (`AwaitingHello`) must NOT keep unleased `LeaseBound` sessions alive!
    broker.open_connection(conn(99), [1u8; 32], ts(1)).unwrap();
    broker.register_session(sid(1), SessionLifetime::LeaseBound, false, &mut actions);
    assert!(
        actions.contains(&BrokerAction::TeardownSession(sid(1))),
        "AwaitingHello socket must not keep newly registered LeaseBound session alive"
    );

    // Authenticated conn(1) registers LeaseBound sid(2); conn(99) stays AwaitingHello;
    // when conn(1) disconnects, TeardownNonKeptSessions MUST fire despite unauth conn(99)!
    handshake_ready(&mut broker, conn(1), ts(2));
    actions.clear();
    broker.register_session(sid(2), SessionLifetime::LeaseBound, false, &mut actions);
    assert!(!actions.contains(&BrokerAction::TeardownSession(sid(2))));
    broker.close_connection(conn(1), CloseReason::TransportClosed, ts(3), &mut actions);
    assert!(
        actions.contains(&BrokerAction::TeardownNonKeptSessions),
        "disconnecting last Ready conn must trigger TeardownNonKeptSessions even while AwaitingHello conn(99) is open"
    );

    // 2. `SessionUnpinned` must NOT tear down a `LeaseBound` session while another Ready client is attached!
    handshake_ready(&mut broker, conn(2), ts(4));
    handshake_ready(&mut broker, conn(3), ts(4));
    actions.clear();
    broker.register_session(sid(10), SessionLifetime::LeaseBound, false, &mut actions);
    // conn(2) attaches to sid(10) with RAW_OUTPUT + BACKPRESSURE_PTY and 0 initial credit!
    broker.feed_bytes(
        conn(2),
        &encode_client(
            StreamId::CONTROL,
            1,
            &ClientMsg::Attach {
                session: sid(10),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 65_536 },
            },
        ),
        ts(5),
        &mut actions,
    );
    // conn(3) acquires and releases a Session(10) pin: sid(10) MUST NOT be torn down because conn(2) is attached!
    broker.feed_bytes(
        conn(3),
        &encode_client(StreamId::CONTROL, 2, &ClientMsg::AcquireLease { kind: LeaseKind::Session(sid(10)) }),
        ts(6),
        &mut actions,
    );
    let pin_lid = match broker.pop_outbound(conn(3)).unwrap().msg {
        BrokerMsg::LeaseAck { lease_id, .. } => lease_id,
        other => panic!("expected LeaseAck, got {other:?}"),
    };
    actions.clear();
    broker.feed_bytes(
        conn(3),
        &encode_client(StreamId::CONTROL, 3, &ClientMsg::ReleaseLease { lease_id: pin_lid }),
        ts(7),
        &mut actions,
    );
    assert!(
        !actions.contains(&BrokerAction::SessionUnpinned(sid(10))),
        "unpinning a LeaseBound session with an active attached stream must not tear it down"
    );

    // 3. `BACKPRESSURE_PTY` pending output buffered while credit == 0 MUST flush strictly before `StreamClosed` on exit!
    confirm_attach_stream(&mut broker, conn(2), nz_stream(1));
    actions.clear();
    broker.publish_raw_output(sid(10), b"FINAL_BUFFERED_OUTPUT", ts(8), &mut actions);
    broker.publish_raw_output(sid(10), &[0xE2, 0x82], ts(8), &mut actions); // trailing incomplete UTF-8
    assert!(broker.pop_outbound(conn(2)).is_none(), "credit == 0 keeps output buffered in pending_utf8");

    actions.clear();
    let att = broker.stream_attachment(conn(2), nz_stream(1)).unwrap();
    broker.record_raw_tail_loss(conn(2), nz_stream(1), att, 6);
    // A stale notification must not overwrite a later attachment's accounting.
    broker.record_raw_tail_loss(conn(2), nz_stream(1), StreamAttachmentId::new(att.get() + 1).unwrap(), 99);
    broker.unregister_session(sid(10), "session ended", ts(9), &mut actions);
    let mut drained = Vec::new();
    while let Some(m) = broker.pop_outbound(conn(2)) {
        drained.push(m.msg);
    }
    assert_eq!(
        drained,
        vec![
            BrokerMsg::Output { text: String::from("FINAL_BUFFERED_OUTPUT") },
            BrokerMsg::Output { text: String::from("\u{FFFD}") },
            BrokerMsg::OutputDropped { bytes: 6 },
            BrokerMsg::StreamClosed { reason: String::from("session ended") },
        ],
        "pending BACKPRESSURE_PTY bytes must flush as Output strictly before StreamClosed"
    );

    // Direct multi-chunk `RawOutputFlow::flush_on_exit` check (4-byte chunks + budget release + best-effort credit gate):
    let mut budget = MemoryBudget::new(1024);
    let mut flow = RawOutputFlow::with_limits(0, true, 64, 4);
    let _ = flow.ingest(b"abcdefghij", ts(1), &mut budget);
    assert_eq!(budget.used_bytes(), crate::flow::pending_budget_bytes(10, 4));
    let flushed = flow.flush_on_exit(&mut budget);
    assert_eq!(flushed, vec!["abcd", "efgh", "ij"]);
    assert_eq!(budget.used_bytes(), 0);

    let mut be_zero = RawOutputFlow::with_limits(0, false, 64, 4);
    let _ = be_zero.ingest(&[0xE2, 0x82], ts(1), &mut budget);
    assert!(be_zero.flush_on_exit(&mut budget).is_empty(), "best-effort with 0 credit must not emit U+FFFD on exit");
    assert_eq!(be_zero.shed_tail, 2);
    let mut be_credit = RawOutputFlow::with_limits(4, false, 64, 4);
    let _ = be_credit.ingest(&[0xE2, 0x82], ts(1), &mut budget);
    assert_eq!(be_credit.flush_on_exit(&mut budget), vec!["\u{FFFD}"]);
}

#[test]
fn final_view_larger_than_connection_queue_drains_in_order() {
    use crate::broker::SessionLifetime;
    let mut actions = Vec::new();
    // Two views of a final screen larger than the entire connection queue.
    let mut large = BrokerCore::new(AuthConfig::None);
    handshake_ready(&mut large, conn(1), ts(10));
    large.register_session(sid(1), SessionLifetime::LeaseBound, false, &mut actions);
    let mut frame = sample_frame();
    frame.size = GridSize::new(1000, 1000).unwrap();
    frame.rows = (0..400)
        .map(|line| apack_proto::types::PackedRow {
            line,
            flags: 0,
            text: "x".repeat(50_000),
            runs: Vec::new(),
            styles: Vec::new(),
            links: Vec::new(),
            pieces: Vec::new(),
        })
        .collect();
    let snapshot = crate::session::FinalView::new(*frame);
    assert_eq!(snapshot.frames().len(), 3);
    assert_eq!(snapshot.frames().iter().map(|part| part.rows.len()).sum::<usize>(), 400);
    for stream in 1..=2 {
        let stream_id = nz_stream(stream);
        large.feed_bytes(
            conn(1),
            &encode_client(
                StreamId::CONTROL,
                stream,
                &ClientMsg::Attach {
                    session: sid(1),
                    stream_id,
                    flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
                    initial_viewport: None,
                    initial_output_credit: 0,
                    initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 65_536 },
                },
            ),
            ts(11),
            &mut actions,
        );
        confirm_attach_stream(&mut large, conn(1), stream_id);
        let att = large.stream_attachment(conn(1), stream_id).unwrap();
        let before = large.connection_budget_used(conn(1)).unwrap();
        let stale = crate::session::StreamAttachmentId::new(1000).unwrap();
        large.publish_final_view(conn(1), stream_id, stale, &snapshot, ts(13), &mut actions);
        assert_eq!(large.connection_budget_used(conn(1)), Some(before));
        large.publish_final_view(conn(1), stream_id, att, &snapshot, ts(13), &mut actions);
        assert_eq!(large.connection_budget_used(conn(1)), Some(before + snapshot.queued_bytes(1)));
    }
    large.unregister_session(sid(1), "ended", ts(15), &mut actions);
    for s in 1..=2 {
        for (i, part) in snapshot.frames().iter().enumerate() {
            let got = large.pop_outbound(conn(1)).unwrap();
            assert_eq!(got.stream_id, nz_stream(s).as_stream_id());
            assert_eq!(got.encoded_bytes, crate::broker::estimate_encoded_bytes(&got.msg));
            let BrokerMsg::Frame(frame) = got.msg else { panic!("premature close") };
            assert_eq!(frame.seq, i as u64 + 1);
            assert_eq!(frame.full_sync, i == 0);
            assert!(frame.rows == part.rows);
        }
    }
    for _ in 0..2 {
        assert!(matches!(large.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::StreamClosed { .. }));
    }
    assert_eq!(large.connection_budget_used(conn(1)), Some(0));
}

fn attach_exit_view(b: &mut BrokerCore, n: u32, raw: bool) -> StreamAttachmentId {
    let mut actions = Vec::new();
    let stream_id = nz_stream(n);
    let session = sid(u64::from(n));
    b.register_session(session, crate::broker::SessionLifetime::LeaseBound, false, &mut actions);
    let flags = SubFlags::VIEW | SubFlags::EVENTS | if raw { SubFlags::RAW_OUTPUT } else { 0 };
    b.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            n + 10,
            &ClientMsg::Attach {
                session,
                stream_id,
                flags: SubFlags::from_bits(flags).unwrap(),
                initial_viewport: None,
                initial_output_credit: 64,
                initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 65_536 },
            },
        ),
        ts(11),
        &mut actions,
    );
    confirm_attach_stream(b, conn(1), stream_id);
    b.stream_attachment(conn(1), stream_id).unwrap()
}

fn enqueue_exit(b: &mut BrokerCore, n: u32) {
    let mut actions = Vec::new();
    b.enqueue_message(
        conn(1),
        nz_stream(n).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() },
        ts(14),
        &mut actions,
    );
    b.unregister_session(sid(u64::from(n)), "ended", ts(15), &mut actions);
}

#[test]
fn final_view_overlap_does_not_close_an_unrelated_stream() {
    let mut b = BrokerCore::new(AuthConfig::None);
    handshake_ready(&mut b, conn(1), ts(10));
    let first = attach_exit_view(&mut b, 1, false);
    let second = attach_exit_view(&mut b, 2, false);
    let third = attach_exit_view(&mut b, 3, false);
    let mut actions = Vec::new();
    let one = multipart_view("one");
    let two = multipart_view("two");
    assert_eq!(b.final_view_charge(conn(1), nz_stream(1), first, &one), Some(one.queued_bytes(1)));
    assert_eq!(b.final_view_charge(conn(1), nz_stream(1), second, &one), None);
    b.publish_final_view(conn(1), nz_stream(1), first, &one, ts(12), &mut actions);
    let reset = b.pop_outbound(conn(1)).unwrap();
    assert!(matches!(reset.msg, BrokerMsg::Frame(f) if f.full_sync && f.rows == one.frames()[0].rows));
    // One write turn consumed the first part. Another session ends before the next pull.
    enqueue_exit(&mut b, 1);
    let before = b.connection_budget_used(conn(1)).unwrap();
    let cost: usize = two.frames().iter().map(crate::broker::estimate_frame_encoded_bytes).sum();
    assert_eq!(b.final_view_charge(conn(1), nz_stream(2), second, &two), Some(cost));
    b.publish_final_view(conn(1), nz_stream(2), second, &two, ts(16), &mut actions);
    assert!(b.is_attachment_active(conn(1), nz_stream(3), third));
    assert_eq!(b.connection_budget_used(conn(1)), Some(before + cost));
    enqueue_exit(&mut b, 2);
    for (n, seq, part) in [(1, 2, &one.frames()[1]), (2, 1, &two.frames()[0]), (2, 2, &two.frames()[1])] {
        let msg = b.pop_outbound(conn(1)).unwrap();
        assert_eq!(msg.stream_id, nz_stream(n).as_stream_id());
        assert_eq!(msg.encoded_bytes, crate::broker::estimate_encoded_bytes(&msg.msg));
        let BrokerMsg::Frame(f) = msg.msg else { panic!("expected a final frame") };
        assert_eq!(f.seq, seq);
        assert_eq!(f.full_sync, seq == 1);
        assert!(f.rows == part.rows);
    }
    for _ in 0..2 {
        assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Exited { .. }));
    }
    assert_eq!(b.connection_budget_used(conn(1)), Some(0));
    assert_eq!(b.held_stream_count(conn(1)), Some(1));
    assert!(b.is_attachment_active(conn(1), nz_stream(3), third));
}

#[test]
fn final_view_exit_follows_pending_search_even_with_raw_output() {
    let mut b = BrokerCore::new(AuthConfig::None);
    handshake_ready(&mut b, conn(1), ts(10));
    attach_exit_view(&mut b, 1, true);
    let mut actions = Vec::new();
    b.publish_raw_output(sid(1), b"tail", ts(12), &mut actions);
    b.enqueue_message(
        conn(1),
        nz_stream(1).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Bulk,
        BrokerMsg::SearchDelta { epoch: 1, from_line: 0, to_line: 1, added: Vec::new(), truncated: false },
        ts(13),
        &mut actions,
    );
    enqueue_exit(&mut b, 1);
    let mut pop = || b.pop_outbound(conn(1)).unwrap().msg;
    assert!(matches!(pop(), BrokerMsg::SearchDelta { .. }));
    assert!(matches!(pop(), BrokerMsg::Exited { .. }));
    assert!(matches!(pop(), BrokerMsg::Output {text} if text == "tail"));
    assert!(matches!(pop(), BrokerMsg::StreamClosed { .. }));
    assert_eq!(b.held_stream_count(conn(1)), Some(0));
}

#[test]
fn final_view_late_credit_is_quiet_but_requests_still_get_errors() {
    for raw in [false, true] {
        let mut b = BrokerCore::new(AuthConfig::None);
        handshake_ready(&mut b, conn(1), ts(10));
        let att = attach_exit_view(&mut b, 1, raw);
        let mut actions = Vec::new();
        let stream = nz_stream(1).as_stream_id();
        let ack = ClientMsg::FrameAck { seq: 1, credit: FrameCredit { max_frames: 1, max_bytes: 65_536 } };
        let push = encode_client(stream, 0, &ack);
        // An invalid sequence on an active stream must still fail.
        b.feed_bytes(conn(1), &push, ts(12), &mut actions);
        assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Error { code: ErrorCode::Malformed, .. }));
        b.publish_final_view(conn(1), nz_stream(1), att, &multipart_view("test"), ts(13), &mut actions);
        enqueue_exit(&mut b, 1);
        assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg,BrokerMsg::Frame(f) if f.seq==1));
        b.feed_bytes(conn(1), &push, ts(16), &mut actions);
        assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg,BrokerMsg::Frame(f) if f.seq==2));
        assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Exited { .. }));
        if raw {
            assert!(matches!(b.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::StreamClosed { .. }));
            b.feed_bytes(
                conn(1),
                &encode_client(stream, 0, &ClientMsg::OutputCredit { bytes: 1 }),
                ts(17),
                &mut actions,
            );
        }
        // Credit may also arrive after the close has left the broker.
        b.feed_bytes(conn(1), &push, ts(18), &mut actions);
        assert!(b.pop_outbound(conn(1)).is_none());
        for (req, msg) in [(21, ack), (0, ClientMsg::Pause)] {
            b.feed_bytes(conn(1), &encode_client(stream, req, &msg), ts(19), &mut actions);
            let reply = b.pop_outbound(conn(1)).unwrap();
            assert_eq!(reply.req_id, RequestId::from_raw(req));
            assert!(matches!(reply.msg, BrokerMsg::Error { code: ErrorCode::NoSuchStream, .. }));
        }
    }
}

fn multipart_view(text: &str) -> crate::session::FinalView {
    let mut frame = sample_frame();
    frame.rows = (0..66)
        .map(|line| apack_proto::types::PackedRow {
            line,
            flags: 0,
            text: text.into(),
            runs: Vec::new(),
            styles: Vec::new(),
            links: core::iter::once(String::new()).chain(core::iter::repeat_n(String::from("x"), 1023)).collect(),
            pieces: Vec::new(),
        })
        .collect();
    crate::session::FinalView::new(*frame)
}

#[test]
fn final_history_charges_one_payload_per_session_until_last_pull_or_detach() {
    use crate::flow::FinalCommands;
    use apack_proto::FRAME_HEADER_LEN;
    use apack_proto::types::{CommandOutcome, CommandRecord};

    let history = |n| {
        FinalCommands::new(vec![CommandRecord {
            id: n,
            command: Some("x".repeat(256)),
            cwd: None,
            started_ms: None,
            finished_ms: None,
            outcome: CommandOutcome::Claimed(None),
            prompt_line: None,
            output_line: None,
            end_line: None,
        }])
    };
    let a = history(1);
    let b = history(2);
    let bytes = a.wire_bytes();
    let mut q = OutboundQueue::new();
    let mut budget = MemoryBudget::new(bytes * 2 + FRAME_HEADER_LEN);
    let first = nz_stream(1).as_stream_id();
    let second = nz_stream(2).as_stream_id();
    let third = nz_stream(3).as_stream_id();
    q.push_commands(first, &a, &mut budget).unwrap();
    // Only subscribers sharing the same immutable payload share its charge.
    assert_eq!(q.commands_charge(&history(1)), bytes);
    assert_eq!(q.commands_charge(&a.clone()), FRAME_HEADER_LEN);
    q.push_commands(second, &a, &mut budget).unwrap();
    q.push_commands(third, &b, &mut budget).unwrap();
    assert_eq!(q.ordered_bytes(), bytes * 2 + FRAME_HEADER_LEN);
    assert_eq!(budget.used_bytes(), q.ordered_bytes());
    assert!(q.push_commands(first, &b, &mut budget).is_err());
    q.remove_stream(first, &mut budget);
    assert_eq!(budget.used_bytes(), bytes * 2);
    let item = q.pop_next(&mut budget).unwrap();
    assert_eq!(item.stream_id, second);
    assert_eq!(item.encoded_bytes, bytes);
    assert_eq!(bytes, crate::broker::estimate_encoded_bytes(&item.msg));
    assert!(matches!(item.msg, BrokerMsg::CommandsReply { commands } if commands[0].id == 1));
    assert_eq!(budget.used_bytes(), bytes);
    q.push_commands(first, &b, &mut budget).unwrap();
    assert_eq!(budget.used_bytes(), bytes + FRAME_HEADER_LEN);
    assert_eq!(q.pop_next(&mut budget).unwrap().stream_id, third);
    assert_eq!(budget.used_bytes(), bytes);
    q.remove_stream(first, &mut budget);
    assert_eq!(q.ordered_bytes(), 0);
    assert_eq!(budget.used_bytes(), 0);
    assert!(q.is_empty());

    q.push_commands(first, &a, &mut budget).unwrap();
    q.push_commands(second, &a, &mut budget).unwrap();
    q.push_commands(third, &b, &mut budget).unwrap();
    q.discard_retiring_snapshots(&mut budget);
    assert_eq!(budget.used_bytes(), 3 * FRAME_HEADER_LEN);
    assert_eq!(q.ordered_bytes(), 3 * FRAME_HEADER_LEN);
    while q.pop_next(&mut budget).is_some() {}
    assert_eq!(budget.used_bytes(), 0);

    let mut broker = BrokerCore::with_queue_cap(AuthConfig::None, bytes + FRAME_HEADER_LEN);
    handshake_ready(&mut broker, conn(1), ts(1));
    let mut actions = Vec::new();
    assert_eq!(broker.final_commands_charge(conn(1), &a), Some(bytes));
    broker.publish_final_commands(conn(1), first, &a, ts(2), &mut actions);
    assert_eq!(broker.final_commands_charge(conn(1), &a), Some(FRAME_HEADER_LEN));
    assert_eq!(broker.final_commands_charge(conn(1), &b), Some(bytes));
    broker.publish_final_commands(conn(1), second, &a, ts(2), &mut actions);
    assert_eq!(broker.connection_budget_remaining(conn(1)), 0);
    broker.publish_final_commands(conn(1), third, &b, ts(3), &mut actions);
    assert!(actions.iter().any(|a| matches!(a, BrokerAction::CloseConn { reason: CloseReason::SlowReader, .. })));
}

#[test]
fn final_view_single_frame_shares_only_its_rows_until_last_pull_or_detach() {
    use crate::broker::estimate_frame_encoded_bytes;
    use crate::session::FinalView;

    let mut frame = sample_frame();
    // Both the row count and the second stream's sequence use two-byte varints.
    frame.size = GridSize::new(80, 128).unwrap();
    frame.rows = (0..128)
        .map(|line| apack_proto::types::PackedRow {
            line,
            flags: 0,
            text: "tail".into(),
            runs: Vec::new(),
            styles: Vec::new(),
            links: Vec::new(),
            pieces: Vec::new(),
        })
        .collect();
    let view = FinalView::new(*frame.clone());
    let other = FinalView::new(*frame);
    let first = nz_stream(1).as_stream_id();
    let second = nz_stream(2).as_stream_id();
    let mut q = OutboundQueue::new();
    let bytes = view.wire_bytes(0, 127);
    let header = estimate_frame_encoded_bytes(&view.header(0, 128));
    let mut budget = MemoryBudget::new(bytes + header);
    assert_eq!(view.queued_bytes(128), bytes + 1);
    assert_eq!(q.final_view_charge(&view, 127), bytes);
    q.push_view_part(first, &view, 0, 127, &mut budget).unwrap();
    assert_eq!(budget.used_bytes(), bytes);
    assert_eq!(q.final_view_charge(&other, 128), bytes + 1);
    assert!(q.push_view_part(second, &other, 0, 128, &mut budget).is_err());
    assert_eq!(q.final_view_charge(&view.clone(), 128), header);
    q.push_view_part(second, &view, 0, 128, &mut budget).unwrap();
    assert_eq!(q.ordered_bytes(), bytes + header);
    assert_eq!(budget.used_bytes(), bytes + header);
    // A single frame must leave the separately bounded multipart slot free.
    let multipart = multipart_view("multi");
    assert_eq!(q.final_view_charge(&multipart, 1), multipart.queued_bytes(1));
    q.remove_stream(first, &mut budget);
    assert_eq!(budget.used_bytes(), bytes + 1);
    q.push_view_part(first, &view, 0, 127, &mut budget).unwrap();
    let got = q.pop_next(&mut budget).unwrap();
    assert_eq!(got.stream_id, second);
    assert_eq!(got.encoded_bytes, bytes + 1);
    assert!(matches!(got.msg, BrokerMsg::Frame(f) if f.seq == 128 && f.rows == view.frames()[0].rows));
    assert_eq!(budget.used_bytes(), bytes);
    q.remove_stream(first, &mut budget);
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(q.ordered_bytes(), 0);
    assert_eq!(alloc::sync::Arc::strong_count(&view.frames), 1);

    let third = nz_stream(3).as_stream_id();
    let multi_bytes = multipart.queued_bytes(1);
    let mut budget = MemoryBudget::new(multi_bytes + bytes + header);
    for i in 0..2 {
        q.push_view_part(third, &multipart, i, 1 + i as u64, &mut budget).unwrap();
    }
    q.push_view_part(first, &other, 0, 127, &mut budget).unwrap();
    q.push_view_part(second, &other, 0, 128, &mut budget).unwrap();
    assert_eq!(budget.used_bytes(), multi_bytes + bytes + header);
    q.remove_stream(third, &mut budget);
    assert_eq!(q.pop_next(&mut budget).unwrap().encoded_bytes, bytes);
    assert_eq!(budget.used_bytes(), bytes + 1);
    assert_eq!(q.pop_next(&mut budget).unwrap().encoded_bytes, bytes + 1);
    assert_eq!(budget.used_bytes(), 0);
    q.push_view_part(first, &view, 0, 127, &mut budget).unwrap();
    q.push_view_part(second, &view, 0, 128, &mut budget).unwrap();
    q.discard_retiring_snapshots(&mut budget);
    assert_eq!(alloc::sync::Arc::strong_count(&view.frames), 1);
    assert_eq!(budget.used_bytes(), 2 * header - 1);
    assert_eq!(q.ordered_bytes(), budget.used_bytes());
    while let Some(item) = q.pop_next(&mut budget) {
        assert!(matches!(item.msg, BrokerMsg::Frame(f) if f.rows.is_empty()));
    }
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn final_view_headers_are_charged_through_detach_and_reuse() {
    let other = multipart_view("other");
    let view = multipart_view("tail");
    assert_eq!(view.frames()[0].rows.len(), 64);
    assert_eq!(view.frames()[1].rows.len(), 2);
    let stream = nz_stream(1).as_stream_id();
    let mut q = OutboundQueue::new();
    let mut budget = MemoryBudget::new(64_000);
    let expected = view.queued_bytes(127);
    for i in 0..2 {
        q.push_view_part(stream, &view, i, 127 + i as u64, &mut budget).unwrap();
    }
    assert_eq!(budget.used_bytes(), expected);
    assert_eq!(q.ordered_bytes(), expected);
    assert!(expected < 256);
    // The full cost of an overlapping view includes every assigned sequence.
    let cost = other.wire_bytes(0, 127) + other.wire_bytes(1, 128);
    assert_eq!(q.final_view_charge(&other, 127), cost);
    assert!(q.push_view_part(stream, &other, 0, 129, &mut budget).is_err());
    assert_eq!(budget.used_bytes(), expected);
    // A smaller part fits. Dropping its stream must release its full charge
    // without disturbing the other viewport's held parts.
    let extra = nz_stream(2).as_stream_id();
    q.push_view_part(extra, &other, 1, 128, &mut budget).unwrap();
    assert_eq!(budget.used_bytes(), expected + other.wire_bytes(1, 128));
    q.remove_stream(extra, &mut budget);
    assert_eq!(budget.used_bytes(), expected);
    let first = q.pop_next(&mut budget).unwrap();
    assert_eq!(first.encoded_bytes, crate::broker::estimate_encoded_bytes(&first.msg));
    assert!(matches!(first.msg, BrokerMsg::Frame(f) if f.seq == 127 && f.full_sync));
    q.remove_stream(stream, &mut budget);
    assert_eq!(budget.used_bytes(), 0);
    q.push_view_part(stream, &other, 1, 128, &mut budget).unwrap();
    let last = q.pop_next(&mut budget).unwrap();
    assert_eq!(last.encoded_bytes, crate::broker::estimate_encoded_bytes(&last.msg));
    assert!(matches!(last.msg, BrokerMsg::Frame(f) if f.seq == 128 && !f.full_sync && f.rows.len() == 2));
    assert_eq!(budget.used_bytes(), 0);
    assert_eq!(q.ordered_bytes(), 0);
    q.push_view_part(stream, &view, 0, 129, &mut budget).unwrap();
    q.remove_stream(stream, &mut budget);
    assert_eq!(budget.used_bytes(), 0);

    // The peer already closed the view. FIN drains ordered replies without
    // expanding a final screen just to drop the resulting frames.
    q.push_view_part(stream, &view, 0, 130, &mut budget).unwrap();
    q.discard_retiring_snapshots(&mut budget);
    assert_eq!(alloc::sync::Arc::strong_count(&view.frames), 1);
    assert!(matches!(q.pop_next(&mut budget).unwrap().msg, BrokerMsg::Frame(f) if f.rows.is_empty()));
    assert_eq!(budget.used_bytes(), 0);
}

#[test]
fn pr3_final_frame_delivery_stalled_budget_pacer_precheck_and_inspect_client() {
    use crate::broker::{FrameStallReason, INSPECT_CLIENT_NAME, SessionLifetime, estimate_frame_approx_bytes};
    use crate::session::FinalView;

    // 1. FramePacer::can_send_any fast pre-check before payload measurement
    let pacer = FramePacer::new(FrameCredit { max_frames: 0, max_bytes: 65_536 });
    assert!(!pacer.can_send_any());
    let mut pacer2 = FramePacer::new(FrameCredit { max_frames: 2, max_bytes: 65_536 });
    assert!(pacer2.can_send_any());
    let _ = pacer2.on_send(65_536, ts(1));
    assert!(!pacer2.can_send_any(), "in_flight_bytes >= effective_max_bytes cannot send any more");
    pacer2.on_ack(1, FrameCredit { max_frames: 1, max_bytes: 65_536 }, ts(2)).unwrap();
    assert!(pacer2.can_send_any());
    let _ = pacer2.on_send(100, ts(3));
    assert!(!pacer2.can_send_any(), "in_flight.len() == max_frames cannot send any more");

    // 2. BrokerCore::publish_final_view delivers ordered full_sync frames strictly ahead of Exited
    //    even when pacer has max_frames == 0 and a stale P1 frame is queued.
    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    handshake_ready(&mut broker, conn(1), ts(10));
    broker.register_session(sid(1), SessionLifetime::LeaseBound, false, &mut actions);
    let attach = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Attach {
            session: sid(1),
            stream_id: nz_stream(1),
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 65_536 },
        },
    );
    broker.feed_bytes(conn(1), &attach, ts(11), &mut actions);
    let att1 = broker.stream_attachment(conn(1), nz_stream(1)).expect("att1");
    assert!(!broker.can_publish_frame_now(conn(1), nz_stream(1), att1));

    // Normal try_publish_frame fails fast with FrameStallReason::Pacer and encoded_bytes == 0.
    let err = broker.try_publish_frame(conn(1), nz_stream(1), att1, sample_frame(), ts(12), &mut actions).unwrap_err();
    assert_eq!(err.1, FrameStallReason::Pacer);
    assert_eq!(err.2, 0, "must skip estimate_encoded_bytes when !pacer.can_send_any()");

    // Reserve/release stalled frame bytes against MemoryBudget while preserving Control/Event headroom.
    let approx = estimate_frame_approx_bytes(&err.0);
    assert_eq!(approx, apack_proto::FRAME_HEADER_LEN + 72);
    let used_before = broker.connection_budget_used(conn(1)).unwrap();
    let rem_before = broker.connection_budget_remaining(conn(1));
    assert!(broker.reserve_stalled_frame_bytes(conn(1), approx));
    assert_eq!(broker.connection_budget_used(conn(1)).unwrap(), used_before + approx);
    assert_eq!(broker.connection_budget_remaining(conn(1)), rem_before - approx);
    // Attempting to encroach into the 256 KiB Control/Event reserve must fail so Control never triggers SlowReader.
    let reserve_floor = (broker.max_queue_bytes() / 4).min(crate::flow::RAW_PENDING_BUDGET_HEADROOM);
    let exact_room = broker.connection_budget_remaining(conn(1)).saturating_sub(reserve_floor);
    assert!(
        !broker.reserve_stalled_frame_bytes(conn(1), exact_room + 1),
        "stalled frames must not encroach on Control/Event headroom reserve"
    );
    assert!(broker.reserve_stalled_frame_bytes(conn(1), exact_room));
    broker.release_stalled_frame_bytes(conn(1), exact_room);
    broker.release_stalled_frame_bytes(conn(1), approx);
    assert_eq!(broker.connection_budget_used(conn(1)).unwrap(), used_before);

    // publish_final_view bypasses pacer, forces full_sync=true & scroll_delta=0, and queues strictly ahead of Exited!
    let mut final_f = sample_frame();
    final_f.full_sync = false;
    final_f.scroll_delta = -3;
    final_f.rows.push(apack_proto::types::PackedRow {
        line: 0,
        flags: 0,
        text: String::from("EXIT_SNAPSHOT"),
        runs: Vec::new(),
        styles: Vec::new(),
        links: vec![String::from("https://example.com")],
        pieces: Vec::new(),
    });
    assert!(estimate_frame_approx_bytes(&final_f) > approx);
    actions.clear();
    broker.publish_final_view(conn(1), nz_stream(1), att1, &FinalView::new(*final_f), ts(13), &mut actions);
    assert!(actions.contains(&BrokerAction::OutboundReady(conn(1))));
    broker.enqueue_message(
        conn(1),
        nz_stream(1).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors: Vec::new() },
        ts(13),
        &mut actions,
    );
    // Drain: Frame(seq=1, full_sync=true, scroll_delta=0) MUST come strictly before Exited!
    let mut msgs = Vec::new();
    while let Some(q) = broker.pop_outbound(conn(1)) {
        msgs.push(q.msg);
    }
    assert_eq!(msgs.len(), 2);
    assert!(
        matches!(&msgs[0], BrokerMsg::Frame(f) if f.seq == 1 && f.full_sync && f.scroll_delta == 0 && f.rows[0].text == "EXIT_SNAPSHOT")
    );
    assert!(
        matches!(&msgs[1], BrokerMsg::Exited { exit_code: Some(0), signal: None, survivors } if survivors.is_empty())
    );

    // Also verify publish_final_view + Exited + unregister_session on SUB_VIEW | SUB_RAW_OUTPUT:
    let attach2 = encode_client(
        StreamId::CONTROL,
        2,
        &ClientMsg::Attach {
            session: sid(1),
            stream_id: nz_stream(2),
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 65_536,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
        },
    );
    broker.feed_bytes(conn(1), &attach2, ts(14), &mut actions);
    confirm_attach_stream(&mut broker, conn(1), nz_stream(2));
    let att2 = broker.stream_attachment(conn(1), nz_stream(2)).expect("att2");
    assert!(broker.can_publish_frame_now(conn(1), nz_stream(2), att2));
    // Queue a stale P1 frame first, then publish_final_view must replace/drop it and survive unregister_session.
    assert!(broker.try_publish_frame(conn(1), nz_stream(2), att2, sample_frame(), ts(14), &mut actions).is_ok());
    assert!(!broker.can_publish_frame_now(conn(1), nz_stream(2), att2));
    broker.publish_final_view(conn(1), nz_stream(2), att2, &FinalView::new(*sample_frame()), ts(15), &mut actions);
    broker.enqueue_message(
        conn(1),
        nz_stream(2).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::Event,
        BrokerMsg::Exited { exit_code: Some(7), signal: None, survivors: Vec::new() },
        ts(15),
        &mut actions,
    );
    broker.unregister_session(sid(1), "session ended", ts(16), &mut actions);
    let mut seq_msgs = Vec::new();
    while let Some(q) = broker.pop_outbound(conn(1)) {
        seq_msgs.push(q.msg);
    }
    assert_eq!(seq_msgs.len(), 3, "stale P1 dropped, ordered final Frame + Exited + StreamClosed preserved");
    assert!(matches!(&seq_msgs[0], BrokerMsg::Frame(f) if f.seq == 2 && f.full_sync));
    assert!(
        matches!(&seq_msgs[1], BrokerMsg::Exited { exit_code: Some(7), signal: None, survivors } if survivors.is_empty())
    );
    assert!(matches!(&seq_msgs[2], BrokerMsg::StreamClosed { .. }));

    // 3. `apack-inspect` client is ready for RPCs but does NOT count as a lifecycle client.
    let mut b2 = BrokerCore::new(AuthConfig::None);
    let mut a2 = Vec::new();
    b2.open_connection(conn(10), [1u8; 32], ts(1)).unwrap();
    let inspect_hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            client_nonce: [2u8; 32],
            client_name: String::from(INSPECT_CLIENT_NAME),
        },
    );
    b2.feed_bytes(conn(10), &inspect_hello, ts(2), &mut a2);
    assert!(b2.is_connection_ready(conn(10)));
    assert!(!b2.is_lifecycle_client_ready(conn(10)));

    handshake_ready(&mut b2, conn(11), ts(3));
    assert!(b2.is_lifecycle_client_ready(conn(11)));
}

fn confirm_attach_stream(broker: &mut BrokerCore, c: ConnId, stream_id: NonZeroStreamId) {
    let att = broker.stream_attachment(c, stream_id).expect("stream must be attached");
    assert!(broker.confirm_attach(c, stream_id, att));
}

#[test]
fn pr114_round3_unconfirmed_attach_skips_output_and_stream_closed() {
    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    handshake_ready(&mut broker, conn(1), ts(1));
    broker.register_session(sid(1), crate::broker::SessionLifetime::Kept, false, &mut actions);

    // Attach stream 1 (confirmed) and stream 2 (unconfirmed with credit > 0, racing SessionEnded).
    for (req, st, credit) in [(10, nz_stream(1), 0), (11, nz_stream(2), 64)] {
        broker.feed_bytes(
            conn(1),
            &encode_client(
                StreamId::CONTROL,
                req,
                &ClientMsg::Attach {
                    session: sid(1),
                    stream_id: st,
                    flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY)
                        .unwrap(),
                    initial_viewport: None,
                    initial_output_credit: credit,
                    initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
                },
            ),
            ts(2),
            &mut actions,
        );
    }
    let att1 = broker.stream_attachment(conn(1), nz_stream(1)).unwrap();
    let att2 = broker.stream_attachment(conn(1), nz_stream(2)).unwrap();

    // Detach + re-attach stream 2 on the same session: stale `att2` MUST NOT confirm `att2_new`.
    broker.feed_bytes(
        conn(1),
        &encode_client(StreamId::CONTROL, 12, &ClientMsg::Detach { stream_id: nz_stream(2) }),
        ts(2),
        &mut actions,
    );
    assert_eq!(broker.pop_outbound(conn(1)).unwrap().msg, BrokerMsg::Ok);
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            13,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(2),
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                initial_viewport: None,
                initial_output_credit: 64,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(2),
        &mut actions,
    );
    assert!(!broker.confirm_attach(conn(1), nz_stream(2), att2), "stale attachment_id must not confirm re-attach");
    assert!(!broker.confirm_attach(conn(1), nz_stream(99), att1), "unknown stream_id must return false");

    // Before either stream is confirmed, `publish_raw_output` must emit nothing even with credit=64.
    broker.publish_raw_output(sid(1), b"pre-confirm", ts(3), &mut actions);
    assert!(broker.pop_outbound(conn(1)).is_none(), "unconfirmed streams (credit=64) must not emit Output");

    // Confirm ONLY stream 1; stream 2 stays unconfirmed.
    assert!(broker.confirm_attach(conn(1), nz_stream(1), att1), "matching attachment_id confirms stream 1");

    // Publish raw output + enqueue a stray message on unconfirmed stream 2: stream 1 receives
    // `Output("tail")` + `StreamClosed`, while unconfirmed stream 2 emits NEITHER `Output`, the
    // stray queued message, NOR `StreamClosed`.
    broker.publish_raw_output(sid(1), b"tail", ts(4), &mut actions);
    broker.enqueue_message(
        conn(1),
        nz_stream(2).as_stream_id(),
        RequestId::PUSH,
        OutboundPriority::RawOutput,
        BrokerMsg::Output { text: String::from("stray") },
        ts(4),
        &mut actions,
    );

    actions.clear();
    broker.unregister_session(sid(1), "session ended", ts(5), &mut actions);
    let mut drained = Vec::new();
    while let Some(q) = broker.pop_outbound(conn(1)) {
        drained.push((q.stream_id, q.msg));
    }
    assert_eq!(
        drained,
        vec![
            (nz_stream(1).as_stream_id(), BrokerMsg::Output { text: String::from("tail") }),
            (nz_stream(1).as_stream_id(), BrokerMsg::StreamClosed { reason: String::from("session ended") }),
        ],
        "unconfirmed attach on stream 2 must not emit Output, stray queued msgs, or StreamClosed"
    );
    assert_eq!(broker.connection_budget_used(conn(1)), Some(0), "all stream budgets must be released");
}

#[test]
fn l6_unkeyed_prompt_restart_clears_stale_pending_command() {
    use crate::marks::{MarkEffect, MarksMode, MarksTracker};
    use crate::time::WallMs;

    let mut tracker = MarksTracker::new(MarksMode::Claimed);
    let mut effects = Vec::new();
    tracker.on_osc633("E;stale-cmd", Some(crate::vt::AnchorId(0)), WallMs::from_millis(10), &mut effects);
    // New prompt arrives before any `C` started the pending command -> must clear `pending_command`.
    tracker.on_osc133("A", Some(crate::vt::AnchorId(1)), WallMs::from_millis(20), &mut effects);
    effects.clear();
    tracker.on_osc133("C", Some(crate::vt::AnchorId(1)), WallMs::from_millis(30), &mut effects);
    let started = effects
        .iter()
        .find_map(|e| match e {
            MarkEffect::CommandStarted(started) => Some(&started.record),
            _ => None,
        })
        .expect("expected CommandStarted");
    assert_eq!(started.command, None, "stale OSC 633;E command must not leak across a fresh OSC 133;A prompt");
}

#[test]
fn m6_broker_core_frame_seq_and_session_stream_queries() {
    use crate::broker::SessionLifetime;

    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    broker.register_session(sid(1), SessionLifetime::Kept, false, &mut actions);
    broker.register_session(sid(2), SessionLifetime::Kept, false, &mut actions);
    broker.open_connection(conn(1), [1; 32], ts(0)).unwrap();
    let hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello { protocol_version: PROTOCOL_VERSION, client_nonce: [2; 32], client_name: "t".into() },
    );
    broker.feed_bytes(conn(1), &hello, ts(1), &mut actions);
    let _ = broker.pop_outbound(conn(1));

    // Stream 1: VIEW only on sid(1).
    let attach_view = encode_client(
        StreamId::CONTROL,
        2,
        &ClientMsg::Attach {
            session: sid(1),
            stream_id: nz_stream(1),
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 65_536 },
        },
    );
    broker.feed_bytes(conn(1), &attach_view, ts(2), &mut actions);
    let att_view = broker.stream_attachment(conn(1), nz_stream(1)).expect("view attached");

    // Stream 2: RAW_OUTPUT only on sid(2).
    let attach_raw = encode_client(
        StreamId::CONTROL,
        3,
        &ClientMsg::Attach {
            session: sid(2),
            stream_id: nz_stream(2),
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT).unwrap(),
            initial_viewport: None,
            initial_output_credit: 64,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 1024 },
        },
    );
    broker.feed_bytes(conn(1), &attach_raw, ts(3), &mut actions);
    let att_raw = broker.stream_attachment(conn(1), nz_stream(2)).expect("raw attached");

    // `peek_next_frame_seq` checks active view attachment & advances after publishing a frame.
    assert_eq!(broker.peek_next_frame_seq(conn(1), nz_stream(1), att_view), Some(1));
    assert_eq!(
        broker.peek_next_frame_seq(conn(1), nz_stream(1), StreamAttachmentId::new(att_view.get() + 1).unwrap()),
        None
    );
    assert_eq!(broker.peek_next_frame_seq(conn(1), nz_stream(2), att_raw), None);
    assert_eq!(broker.peek_next_frame_seq(conn(99), nz_stream(1), att_view), None);

    // Publish 2 frames so next seq is 3 (distinguishing `Some(3)` from `Some(0)` and `Some(1)`).
    for seq in 1..=2u64 {
        let mut frame = Box::new(apack_proto::messages::FrameUpdate {
            seq,
            epoch: 1,
            size: GridSize::new(80, 24).unwrap(),
            first_active_line: 0,
            scrollback_lines: 0,
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes::default(),
            palette: None,
            images_gen: 0,
            scroll_delta: 0,
            full_sync: true,
            rows: Vec::new(),
        });
        frame.seq = seq;
        broker.publish_frame(conn(1), nz_stream(1), att_view, frame, ts(4 + seq), &mut actions);
        let _ = broker.pop_outbound(conn(1));
    }
    assert_eq!(broker.peek_next_frame_seq(conn(1), nz_stream(1), att_view), Some(3));

    // `conn_session_stream_count` counts only confirmed streams matching session & RAW_OUTPUT requirement.
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(1), false), 0);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(2), true), 0);
    assert!(broker.confirm_attach(conn(1), nz_stream(1), att_view));
    assert!(broker.confirm_attach(conn(1), nz_stream(2), att_raw));
    // Add a second confirmed RAW_OUTPUT stream on sid(2) to verify count == 2 scaling.
    let attach_raw2 = encode_client(
        StreamId::CONTROL,
        4,
        &ClientMsg::Attach {
            session: sid(2),
            stream_id: nz_stream(3),
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT).unwrap(),
            initial_viewport: None,
            initial_output_credit: 64,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 1024 },
        },
    );
    broker.feed_bytes(conn(1), &attach_raw2, ts(10), &mut actions);
    let att_raw2 = broker.stream_attachment(conn(1), nz_stream(3)).expect("second raw attached");
    assert!(broker.confirm_attach(conn(1), nz_stream(3), att_raw2));

    assert_eq!(broker.conn_session_stream_count(conn(1), sid(1), false), 1);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(1), true), 0);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(2), false), 2);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(2), true), 2);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(3), false), 0);
    assert_eq!(broker.conn_session_stream_count(conn(1), sid(3), true), 0);
    assert_eq!(broker.conn_session_stream_count(conn(99), sid(1), false), 0);
}

/// After the wire's u64 bound, a frame's own fields encode to at most 58 bytes with no rows (62 with a
/// row count at its varint maximum): every `var_u64` is 8 bytes however large the value.
#[test]
fn audit_frame_fields_worst_case_is_pinned() {
    use crate::broker::{estimate_frame_approx_bytes, estimate_frame_encoded_bytes};
    use apack_proto::messages::FrameUpdate;
    use apack_proto::types::{CursorShape, CursorState, ViewModes};
    let frame = FrameUpdate {
        seq: u64::MAX,
        epoch: u64::MAX,
        size: GridSize::new(1_000, 1_000).unwrap(),
        first_active_line: u64::MAX,
        scrollback_lines: u64::MAX,
        scroll_delta: i32::MIN,
        cursor: CursorState { col: u16::MAX, row: u16::MAX, shape: CursorShape::Hollow, blinking: true, hidden: true },
        modes: ViewModes::default(),
        palette: None,
        rows: vec![],
        images_gen: u64::MAX,
        full_sync: true,
    };
    assert_eq!(estimate_frame_encoded_bytes(&frame), apack_proto::FRAME_HEADER_LEN + 58);
    let approx = estimate_frame_approx_bytes(&frame);
    assert!(approx >= apack_proto::FRAME_HEADER_LEN + 62);
    // An estimate charges the budget for what a frame costs, not many times it.
    assert!(approx <= estimate_frame_encoded_bytes(&frame) + 16, "{approx}");
}

#[test]
fn pr114_round6_estimate_frame_approx_bytes_dominates_encoded() {
    use crate::broker::{estimate_frame_approx_bytes, estimate_frame_encoded_bytes};
    use apack_proto::messages::FrameUpdate;
    use apack_proto::types::{
        BlobHash, CursorShape, CursorState, ImagePiece, PackedRow, PackedRun, PackedStyle, PaletteOverrides, Rgb,
        ViewModes,
    };

    let sample_row = |line: u64, n_pieces: usize, n_runs: usize, n_links: usize, wide: bool| PackedRow {
        line,
        flags: PackedRow::FLAG_WRAPPED | PackedRow::FLAG_PROMPT,
        text: "abcdef0123456789".repeat(n_runs.max(1)),
        runs: (0..n_runs)
            .map(|i| PackedRun {
                col_start: (i as u16) * 2,
                col_len: 2,
                // `wide`: offsets as large as the type holds, five bytes each as a varint.
                byte_offset: if wide { u32::MAX } else { (i as u32) * 16 },
                byte_len: if wide { u32::MAX } else { 16 },
                style_idx: 0,
                link_idx: if n_links > 0 { 1 } else { 0 },
                flags: 0,
            })
            .collect(),
        styles: vec![PackedStyle { fg: 0x01ff_ffff, bg: 0x0111_2233, underline_color: 0x01aa_bbcc, flags: 0x00ff }],
        links: (0..n_links).map(|i| format!("https://example.test/{i}/path")).collect(),
        pieces: (0..n_pieces)
            .map(|i| ImagePiece {
                blob: BlobHash([i as u8; 32]),
                col_start: i as u16,
                col_len: 2,
                src_rect: [100_000, 200_000, 300_000, 400_000],
                dst_px: [500_000, 600_000],
            })
            .collect(),
    };

    // `big`: every header u64 at `u64::MAX` (the audit's 4-byte undercount when a varint u64 was 10 bytes)
    // and every run's offsets at `u32::MAX`.
    for big in [false, true] {
        for (rows, with_palette) in [
            (vec![], false),
            (vec![sample_row(0, 50, 4, 2, big)], false),
            (vec![sample_row(100_000, 100, 12, 4, big), sample_row(100_001, 25, 8, 1, big)], true),
            (vec![sample_row(if big { u64::MAX } else { 7 }, 0, 4_096, 0, big)], false),
        ] {
            let palette = with_palette.then(|| PaletteOverrides {
                fg: Some(Rgb([0xff, 0xff, 0xff])),
                bg: Some(Rgb([0x10, 0x10, 0x10])),
                cursor: Some(Rgb([0x00, 0xff, 0x00])),
                palette: (0u8..=255).map(|i| (i, Rgb([i, i, i]))).collect(),
            });
            let frame = FrameUpdate {
                seq: if big { u64::MAX } else { u64::MAX / 2 },
                epoch: if big { u64::MAX } else { 99 },
                size: GridSize::new(120, 40).unwrap(),
                first_active_line: if big { u64::MAX } else { 100_000 },
                scrollback_lines: if big { u64::MAX } else { 10_000 },
                scroll_delta: if big { i32::MIN } else { -5 },
                cursor: CursorState { col: 10, row: 5, shape: CursorShape::Bar, blinking: true, hidden: false },
                modes: ViewModes::default(),
                palette,
                rows,
                images_gen: if big { u64::MAX } else { 42 },
                full_sync: true,
            };
            let approx = estimate_frame_approx_bytes(&frame);
            let exact = estimate_frame_encoded_bytes(&frame);
            assert!(
                approx >= exact,
                "estimate_frame_approx_bytes ({approx}) must conservatively bound estimate_frame_encoded_bytes ({exact})"
            );
        }
    }
}

fn attach_events_stream(broker: &mut BrokerCore, c: ConnId, session: SessionId, stream: u32, req: u32) {
    let mut actions = Vec::new();
    broker.feed_bytes(
        c,
        &encode_client(
            StreamId::CONTROL,
            req,
            &ClientMsg::Attach {
                session,
                stream_id: nz_stream(stream),
                flags: SubFlags::from_bits(SubFlags::EVENTS).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
            },
        ),
        ts(2),
        &mut actions,
    );
}

/// Audit M2: streams whose session ended stay held (their final messages are queued) and count
/// against `MAX_STREAMS_PER_CONN`, and draining a queue full of messages on such streams costs work
/// proportional to the messages, not their square.
#[test]
fn audit_m2_closing_streams_count_against_cap_and_drain_in_linear_work() {
    let cap = MAX_STREAMS_PER_CONN as u32;
    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    handshake_ready(&mut broker, conn(1), ts(1));
    broker.register_session(sid(1), crate::broker::SessionLifetime::Kept, false, &mut actions);
    broker.register_session(sid(2), crate::broker::SessionLifetime::Kept, false, &mut actions);
    for st in 1..=cap {
        attach_events_stream(&mut broker, conn(1), sid(1), st, 10);
        confirm_attach_stream(&mut broker, conn(1), nz_stream(st));
    }
    // The session ends: every stream is closed with a `StreamClosed` still queued.
    broker.unregister_session(sid(1), "exited", ts(3), &mut actions);
    assert_eq!(broker.held_stream_count(conn(1)), Some(MAX_STREAMS_PER_CONN));

    // A new attach is refused while the closed streams still hold their ids.
    attach_events_stream(&mut broker, conn(1), sid(2), cap + 1, 11);
    assert_eq!(broker.stream_attachment(conn(1), nz_stream(cap + 1)), None);
    let refused = broker.pop_outbound(conn(1)).expect("attach reply");
    assert!(
        matches!(refused.msg, BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. }),
        "attach past the cap of held streams must be refused, got {:?}",
        refused.msg
    );

    // One cheap message on every closed stream queues one error per stream.
    for st in 1..=cap {
        broker.feed_bytes(
            conn(1),
            &encode_client(
                StreamId::from_raw(st),
                12,
                &ClientMsg::FrameAck { seq: 0, credit: FrameCredit { max_frames: 1, max_bytes: 1 } },
            ),
            ts(4),
            &mut actions,
        );
    }
    let before = broker.outbound_scan_steps(conn(1)).unwrap();
    let mut popped = 0u64;
    while broker.pop_outbound(conn(1)).is_some() {
        popped += 1;
    }
    assert_eq!(popped, 2 * u64::from(cap), "one error and one StreamClosed per closed stream");
    let work = broker.outbound_scan_steps(conn(1)).unwrap() - before;
    assert!(work <= popped, "draining {popped} messages examined {work} queue entries");
    assert_eq!(broker.held_stream_count(conn(1)), Some(0), "drained closed streams release their ids");

    // With the ids released, attaching succeeds again.
    attach_events_stream(&mut broker, conn(1), sid(2), cap + 1, 13);
    assert!(broker.stream_attachment(conn(1), nz_stream(cap + 1)).is_some());
}

/// Audit M2 (same class): detaching a stream removes everything queued for it, including control
/// replies, so nothing from the old attachment reaches a stream later attached under the same id;
/// and the removal never walks other streams' queued messages.
#[test]
fn audit_m2_detach_removes_its_control_replies_without_walking_other_streams() {
    let mut broker = BrokerCore::new(AuthConfig::None);
    let mut actions = Vec::new();
    handshake_ready(&mut broker, conn(1), ts(1));
    broker.register_session(sid(1), crate::broker::SessionLifetime::Kept, false, &mut actions);
    attach_events_stream(&mut broker, conn(1), sid(1), 1, 10);
    confirm_attach_stream(&mut broker, conn(1), nz_stream(1));
    // A client that is not reading has many events queued on stream 1.
    const QUEUED_EVENTS: u64 = 10_000;
    for _ in 0..QUEUED_EVENTS {
        broker.enqueue_message(
            conn(1),
            StreamId::from_raw(1),
            RequestId::PUSH,
            OutboundPriority::Event,
            BrokerMsg::Bell,
            ts(2),
            &mut actions,
        );
    }
    // One bulk reply queued on stream 1 too, so each detach of stream 2 below (which also has one)
    // walks the two-stream bulk round-robin order: the only scan left, and it counts.
    broker.enqueue_message(
        conn(1),
        StreamId::from_raw(1),
        RequestId::from_raw(7),
        OutboundPriority::Bulk,
        BrokerMsg::Ok,
        ts(2),
        &mut actions,
    );
    let before = broker.outbound_scan_steps(conn(1)).unwrap();
    const CYCLES: u32 = 100;
    for cycle in 0..CYCLES {
        attach_events_stream(&mut broker, conn(1), sid(1), 2, 20 + cycle);
        confirm_attach_stream(&mut broker, conn(1), nz_stream(2));
        broker.enqueue_message(
            conn(1),
            StreamId::from_raw(2),
            RequestId::from_raw(8),
            OutboundPriority::Bulk,
            BrokerMsg::Ok,
            ts(3),
            &mut actions,
        );
        // A view-only request on an events stream queues a control-priority error on stream 2.
        broker.feed_bytes(
            conn(1),
            &encode_client(
                StreamId::from_raw(2),
                500 + cycle,
                &ClientMsg::FrameAck { seq: 0, credit: FrameCredit { max_frames: 1, max_bytes: 1 } },
            ),
            ts(3),
            &mut actions,
        );
        broker.feed_bytes(
            conn(1),
            &encode_client(StreamId::CONTROL, 900 + cycle, &ClientMsg::Detach { stream_id: nz_stream(2) }),
            ts(3),
            &mut actions,
        );
    }
    let work = broker.outbound_scan_steps(conn(1)).unwrap() - before;
    assert_eq!(work, 2 * u64::from(CYCLES), "each detach walks the two-stream bulk order once");
    assert!(
        work <= u64::from(CYCLES) * 4,
        "{CYCLES} detaches examined {work} queue entries with {QUEUED_EVENTS} events queued on another stream"
    );
    // The last attachment of stream 2 is gone; nothing queued for any earlier one may be delivered.
    while let Some(out) = broker.pop_outbound(conn(1)) {
        assert!(
            out.stream_id != StreamId::from_raw(2),
            "a message for a detached attachment of stream 2 was delivered: {:?}",
            out.msg
        );
    }
}

#[test]
fn audit9_l2_pending_budget_accounts_for_chunk_framing_overhead() {
    assert_eq!(crate::flow::RAW_CHUNK_OVERHEAD_BYTES, apack_proto::FRAME_HEADER_LEN + 4);
    // Tight budget with small chunk size: flushing `pending_utf8` into `BrokerMsg::Output` frames
    // MUST release enough budget (raw + per-chunk framing overhead) to enqueue every emitted chunk!
    let mut budget = MemoryBudget::new(256);
    let mut flow = RawOutputFlow::with_limits(0, true, 1024, 8);
    let delta = flow.ingest(&[b'x'; 200], ts(1), &mut budget);
    assert!(delta.dropped_bytes > 0, "pending budget must cap raw + chunk framing overhead");
    let before_flush_used = budget.used_bytes();
    assert!(before_flush_used <= budget.max_bytes() - MemoryBudget::control_reserve(budget.max_bytes()));

    let chunks = flow.flush_on_exit(&mut budget);
    assert_eq!(budget.used_bytes(), 0);
    let total_wire: usize =
        chunks.iter().map(|c| crate::broker::estimate_encoded_bytes(&BrokerMsg::Output { text: c.clone() })).sum();
    assert!(
        total_wire <= before_flush_used,
        "emitted Output wire bytes ({total_wire}) must fit within released pending budget ({before_flush_used})"
    );

    // Single >=128B chunk (2-byte varint len -> 17B overhead): released pending budget must dominate wire size.
    let mut b2 = MemoryBudget::new(512);
    let mut f2 = RawOutputFlow::with_limits(0, true, 1024, 256);
    let _ = f2.ingest(&[b'y'; 200], ts(2), &mut b2);
    let charged2 = b2.used_bytes();
    let chunks2 = f2.flush_on_exit(&mut b2);
    let wire2: usize =
        chunks2.iter().map(|c| crate::broker::estimate_encoded_bytes(&BrokerMsg::Output { text: c.clone() })).sum();
    assert!(wire2 <= charged2, "200B chunk wire ({wire2}) must fit released budget ({charged2})");
}

#[test]
fn audit12_single_oversized_row_degrades_in_place_without_empty_full_sync_wipe() {
    let mut row = apack_proto::types::PackedRow {
        line: 42,
        flags: apack_proto::types::PackedRow::FLAG_HAS_PLACEHOLDER | apack_proto::types::PackedRow::FLAG_HAS_BLINK,
        text: "hello-world-".repeat(200),
        runs: vec![apack_proto::types::PackedRun {
            col_start: 0,
            col_len: 10,
            byte_offset: 0,
            byte_len: 10,
            style_idx: 1,
            link_idx: 1,
            flags: 0,
        }],
        styles: vec![
            apack_proto::types::PackedStyle::default(),
            apack_proto::types::PackedStyle {
                fg: 1,
                bg: 0,
                underline_color: 0,
                flags: apack_proto::types::PackedStyle::FLAG_BLINK,
            },
        ],
        links: vec![String::new(), "https://example.test/very-long-link".repeat(40)],
        pieces: vec![apack_proto::types::ImagePiece {
            blob: apack_proto::types::BlobHash([0xAA; 32]),
            col_start: 0,
            col_len: 1,
            src_rect: [0, 0, 1, 1],
            dst_px: [8, 16],
        }],
    };
    let mut rows = vec![row.clone()];
    let deferred = crate::session::budget_frame_rows(&mut rows, 42, 512);
    assert!(deferred.is_empty());
    assert_eq!(rows.len(), 1, "oversized row 0 must be degraded in place rather than dropped");
    assert_eq!(rows[0].line, 42);
    assert!(rows[0].validate().is_ok(), "degraded row must remain wire-valid");
    assert!(crate::session::estimate_packed_row_bytes(&rows[0]) <= 512 - 32);

    // Direct test of `degrade_packed_row_to_budget` stepping through pieces -> links -> styles -> text.
    crate::session::degrade_packed_row_to_budget(&mut row, 64);
    assert!(row.pieces.is_empty() && row.links.is_empty() && row.styles.is_empty() && row.runs.is_empty());
    assert_eq!(row.flags & apack_proto::types::PackedRow::FLAG_HAS_PLACEHOLDER, 0);
    assert_eq!(row.flags & apack_proto::types::PackedRow::FLAG_HAS_BLINK, 0);
    let exact_len = crate::session::estimate_packed_row_bytes(&row);
    assert!(exact_len <= 64);
    assert!(row.validate().is_ok());
    let text_at_exact = row.text.clone();
    crate::session::degrade_packed_row_to_budget(&mut row, exact_len);
    assert_eq!(row.text, text_at_exact, "exact-fit row must not truncate text");

    // Aggregate `MAX_TOTAL_PACKED_LINKS` exact boundary in `budget_frame_rows`, `truncate_rows_to_budget`,
    // and `degrade_frame_to_wire_cap` (64 * 1024 == 65_536 exact fit vs 66 * 1024 overflow).
    let mut link_vec = Vec::with_capacity(1_024);
    link_vec.push(String::new());
    for _ in 1..1_024 {
        link_vec.push("a".to_owned());
    }
    let mk_link_rows = |n: u64| -> Vec<apack_proto::types::PackedRow> {
        (0..n)
            .map(|line| apack_proto::types::PackedRow {
                line,
                flags: 0,
                text: String::new(),
                runs: Vec::new(),
                styles: Vec::new(),
                links: link_vec.clone(),
                pieces: Vec::new(),
            })
            .collect()
    };
    let mut exact_rows = mk_link_rows(64);
    assert!(crate::session::budget_frame_rows(&mut exact_rows, 0, usize::MAX).is_empty());
    assert_eq!(exact_rows.len(), 64);
    assert!(!crate::session::truncate_rows_to_budget(&mut exact_rows, usize::MAX));
    assert_eq!(exact_rows.len(), 64);

    let mut over_rows_a = mk_link_rows(66);
    assert_eq!(crate::session::budget_frame_rows(&mut over_rows_a, 0, usize::MAX), vec![64, 65]);
    assert_eq!(over_rows_a.len(), 64);
    let mut over_rows_b = mk_link_rows(66);
    assert!(crate::session::truncate_rows_to_budget(&mut over_rows_b, usize::MAX));
    assert_eq!(over_rows_b.len(), 64);

    // Verify `BrokerCore::pre_auth_connection_count`, `BrokerCore::has_outbound`, and
    // `degrade_frame_to_wire_cap` aggregate link boundary (64 exact vs 66 degraded).
    let mut broker = BrokerCore::new(AuthConfig::None);
    assert_eq!(broker.pre_auth_connection_count(), 0);
    assert!(!broker.has_outbound(conn(1)));
    let mut actions = Vec::new();
    broker.open_connection(conn(1), [1; 32], ts(1)).unwrap();
    broker.open_connection(conn(2), [2; 32], ts(1)).unwrap();
    assert_eq!(broker.pre_auth_connection_count(), 2);
    broker.register_session(sid(1), crate::broker::SessionLifetime::Kept, false, &mut actions);
    let hello = encode_client(
        StreamId::CONTROL,
        1,
        &ClientMsg::Hello {
            protocol_version: apack_proto::PROTOCOL_VERSION,
            client_nonce: [7; 32],
            client_name: "audit12".to_owned(),
        },
    );
    broker.feed_bytes(conn(1), &hello, ts(2), &mut actions);
    assert_eq!(broker.pre_auth_connection_count(), 1);
    assert!(broker.has_outbound(conn(1)));
    while broker.pop_outbound(conn(1)).is_some() {}
    assert!(!broker.has_outbound(conn(1)));
    broker.feed_bytes(
        conn(1),
        &encode_client(
            StreamId::CONTROL,
            2,
            &ClientMsg::Attach {
                session: sid(1),
                stream_id: nz_stream(1),
                flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
                initial_viewport: None,
                initial_output_credit: 0,
                initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 16 * 1024 * 1024 },
            },
        ),
        ts(3),
        &mut actions,
    );
    let att = broker.stream_attachment(conn(1), nz_stream(1)).expect("att");
    let mut f_exact = sample_frame();
    f_exact.full_sync = false;
    f_exact.rows = mk_link_rows(64);
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), att, f_exact, ts(4), &mut actions).is_ok());
    let out_exact = broker.pop_outbound(conn(1)).expect("exact-links frame");
    assert!(matches!(out_exact.msg, BrokerMsg::Frame(ref f) if !f.full_sync && f.rows.len() == 64));
    let mut f_over = sample_frame();
    f_over.seq = 2;
    f_over.full_sync = false;
    f_over.rows = mk_link_rows(66);
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), att, f_over, ts(5), &mut actions).is_ok());
    let out_over = broker.pop_outbound(conn(1)).expect("over-links frame degraded");
    assert!(matches!(out_over.msg, BrokerMsg::Frame(ref f) if f.full_sync && f.rows.len() == 64));

    // Row 0 with > MAX_STRING_BYTES text or > MAX_TOTAL_PACKED_LINKS short links MUST sanitize
    // structurally rather than leaving oversized text or emitting `full_sync: true, rows: []`.
    let mut mega_text_row = apack_proto::types::PackedRow {
        line: 7,
        flags: 0,
        text: "a".repeat(apack_proto::MAX_STRING_BYTES + 200_000),
        runs: Vec::new(),
        styles: Vec::new(),
        links: Vec::new(),
        pieces: Vec::new(),
    };
    crate::session::degrade_packed_row_to_budget(&mut mega_text_row, 8_000_000);
    assert!(mega_text_row.validate().is_ok());
    assert_eq!(mega_text_row.text.len(), apack_proto::MAX_PACKED_ROW_TEXT_BYTES);

    let row0_many_links = apack_proto::types::PackedRow {
        line: 8,
        flags: 0,
        text: "keep".to_owned(),
        runs: Vec::new(),
        styles: Vec::new(),
        links: std::iter::once(String::new())
            .chain(std::iter::repeat_n("x".to_owned(), apack_proto::MAX_TOTAL_PACKED_LINKS))
            .collect(),
        pieces: Vec::new(),
    };
    assert!(row0_many_links.links.len() > apack_proto::MAX_TOTAL_PACKED_LINKS);
    let mut f_row0_links = sample_frame();
    f_row0_links.seq = 3;
    f_row0_links.full_sync = false;
    f_row0_links.rows = vec![row0_many_links];
    assert!(broker.try_publish_frame(conn(1), nz_stream(1), att, f_row0_links, ts(6), &mut actions).is_ok());
    let out_row0 = broker.pop_outbound(conn(1)).expect("row0-links frame degraded");
    assert!(matches!(
        out_row0.msg,
        BrokerMsg::Frame(ref f) if f.full_sync && f.rows.len() == 1 && f.rows[0].validate().is_ok() && f.rows[0].text == "keep"
    ));
}
