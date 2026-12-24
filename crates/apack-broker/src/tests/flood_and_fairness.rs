//! What a flooding PTY or a flooding client may cost everyone else: memory between a shard and the
//! Control Reactor, and turns of a shard's thread.

use super::*;

fn test_shard_shared() -> ShardShared {
    ShardShared {
        image_store: std::sync::Arc::new(std::sync::Mutex::new(apack_vt_ghostty::ImageStore::default())),
        wal_registry: apack_wal::RecordingRegistry::new(),
        wal_reaper: apack_wal::WalReaper::new(),
        wal_config: apack_wal::WalConfig::default(),
        idle_compress_after: Duration::from_secs(60),
        kill_escalate_after: Duration::from_millis(200),
        engine_abi_hash: engine_abi_hash(),
    }
}

/// Bytes a shard -> reactor event holds against the PTY in-flight credit (0 for events that hold none).
fn credit_bytes(ev: &ReactorEvent) -> usize {
    match ev {
        ReactorEvent::PushEvent { credit, .. } | ReactorEvent::PublishRawOutput { credit, .. } => credit.bytes(),
        _ => 0,
    }
}

/// Runs `script` in a session on a real shard whose "reactor" (this test) never drains what the
/// shard sends it, with `subscribers` streams attached, and returns the PTY-driven bytes that piled
/// up in the channel (stopping once the shard goes quiet, after a 3 s window, or past 64 MiB), the
/// number of events, and whether events resumed after the test released them.
///
/// The window is not a synchronisation stand-in: a shard that bounds what is in flight never holds
/// more than its bound however long it runs, so a longer window cannot make the bound fail.
fn flood_into_a_reactor_that_never_drains(script: &str, flags: u8, subscribers: u32) -> (usize, usize, bool) {
    use apack_core::lease::ConnId;
    use apack_core::session::StreamAttachmentId;

    let (tx, rx) = std::sync::mpsc::channel::<ReactorEvent>();
    let mut shard = spawn_shard(0, test_shard_shared(), tx, std::sync::Arc::new(|| {})).unwrap();
    let session_id = SessionId::new(1).unwrap();
    let conn = ConnId::new(1).unwrap();
    let mut spec = echo_command_spec("x", None, None);
    spec.argv = vec![String::from("/bin/sh"), String::from("-c"), String::from(script)];
    shard.send(ShardCmd::Spawn { session_id, conn, req_id: RequestId::from_raw(1), spec: Box::new(spec) });
    for n in 1..=subscribers {
        shard.send(ShardCmd::Attach {
            session_id,
            conn,
            req_id: RequestId::from_raw(1 + n),
            stream_id: NonZeroStreamId::new(n).unwrap(),
            attachment_id: StreamAttachmentId::new(u64::from(n)).unwrap(),
            flags: SubFlags::from_bits(flags).unwrap(),
            initial_viewport: None,
        });
    }

    const GIVE_UP_BYTES: usize = 64 * 1024 * 1024;
    let window_end = std::time::Instant::now() + Duration::from_secs(3);
    let mut held = Vec::new();
    let mut held_bytes = 0usize;
    let mut held_events = 0usize;
    loop {
        let left = window_end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() || held_bytes > GIVE_UP_BYTES {
            break;
        }
        let Ok(ev) = rx.recv_timeout(left.min(Duration::from_secs(1))) else {
            break;
        };
        held_bytes += credit_bytes(&ev);
        held_events += 1;
        held.push(ev);
    }
    // Releasing them is what the reactor does as it drains: the session must resume.
    drop(held);
    let resume_end = std::time::Instant::now() + Duration::from_secs(5);
    let mut resumed = false;
    while let Ok(ev) = rx.recv_timeout(resume_end.saturating_duration_since(std::time::Instant::now())) {
        if credit_bytes(&ev) != 0 {
            resumed = true;
            break;
        }
    }
    shard.shutdown();
    eprintln!("flood held {held_bytes} bytes in {held_events} events; resumed: {resumed}");
    (held_bytes, held_events, resumed)
}

/// Streams attached to the flooding session: every push event is raised once per subscriber.
const SUBSCRIBERS: u32 = 64;

/// Most PTY-driven bytes a session may have in flight: its high-water mark plus what one PTY read
/// (at most `64 KiB`) can raise after crossing it. A feed sends at most one (coalesced) title of at
/// most `4 KiB` per subscriber, so one read raises at most `SUBSCRIBERS * ~4 KiB`.
const PTY_INFLIGHT_BOUND: usize =
    crate::shard::PTY_INFLIGHT_SESSION_HIGH_WATER + SUBSCRIBERS as usize * (apack_core::MAX_EVENT_STRING_BYTES + 64);

/// Audit B1 (`audit_pty_event_flood_reactor_queue_growth`): push events a PTY raises are bounded
/// in flight between the shard and the reactor, like raw output, whatever the reactor's pace.
#[test]
fn audit_b1_pty_event_flood_is_bounded_in_flight_to_the_reactor() {
    // Titles are coalesced to one per feed, but a feed still raises one per subscriber: only the
    // in-flight credit bounds them.
    let title_flood = r#"t=$(printf '%0200d' 0); i=0; while :; do i=$((i+1)); printf '\033]0;%s%d\007' "$t" $i; done"#;
    let (bytes, events, resumed) = flood_into_a_reactor_that_never_drains(title_flood, SubFlags::EVENTS, SUBSCRIBERS);
    assert!(events > 1_000, "the flood must have produced events ({events})");
    assert!(
        bytes <= PTY_INFLIGHT_BOUND,
        "{bytes} bytes of push events piled up in flight to a reactor that never drained (bound {PTY_INFLIGHT_BOUND})"
    );
    assert!(resumed, "the session must resume once the reactor drains");

    // Raw output and events share the one credit.
    let (bytes, _, resumed) =
        flood_into_a_reactor_that_never_drains(title_flood, SubFlags::EVENTS | SubFlags::RAW_OUTPUT, SUBSCRIBERS);
    assert!(bytes <= PTY_INFLIGHT_BOUND, "{bytes} bytes of raw output and events piled up in flight");
    assert!(resumed, "the session must resume once the reactor drains");

    // The audit's own flood: OSC 9 notifications, rate-limited in the session.
    let (bytes, _, _) =
        flood_into_a_reactor_that_never_drains(r#"yes "$(printf '\033]9;x\007')""#, SubFlags::EVENTS, SUBSCRIBERS);
    assert!(bytes <= PTY_INFLIGHT_BOUND, "{bytes} bytes of notifications piled up in flight");
}

/// Lets one shared Unix socket be read by one thread while another writes it.
struct SharedStream(std::sync::Arc<interprocess::local_socket::Stream>);

impl Read for SharedStream {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        let mut s: &interprocess::local_socket::Stream = &self.0;
        s.read(b)
    }
}

impl Write for SharedStream {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        let mut s: &interprocess::local_socket::Stream = &self.0;
        s.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Audit M1 (`audit_mailbox_flood_starves_sibling_session`): one client pipelining expensive
/// stream requests (`SetSearch` over a 50,000-line scrollback) on a one-shard broker must not
/// freeze another client's session on that shard: the victim's output still arrives and its
/// `Wait` is answered in time.
///
/// Timing: the victim's marker is printed 1 s after spawn and its wait allows 3 s, so the bound
/// holds with 2 s to spare however slow each `SetSearch` is, as long as one runs per turn.
#[test]
fn audit_m1_a_client_flooding_expensive_requests_does_not_freeze_its_shard() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let tmp = tempdir().unwrap();
    let sock = unique_endpoint(tmp.path(), "m1-starve");
    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    let mut handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();

    let mut victim = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "victim").unwrap();
    let _ = victim.acquire_lease(LeaseKind::BrokerImmediate).unwrap();

    let raw = Arc::new(apack_os::transport::connect_local_stream(handle.socket_path()).unwrap());
    let mut attacker = BrokerClient::handshake(SharedStream(Arc::clone(&raw)), &AuthConfig::None, "attacker").unwrap();
    let mut spec = echo_command_spec("ATTACKER", None, None);
    spec.argv = vec![
        String::from("/bin/sh"),
        String::from("-c"),
        String::from("seq 1 60000; printf 'FILLED_OK\\r\\n'; sleep 60"),
    ];
    spec.scrollback_limit = 50_000;
    let (attacker_session, _) = attacker.spawn(spec).unwrap();
    assert_eq!(
        attacker.wait(attacker_session, WaitCondition::Text(String::from("FILLED_OK")), 15_000).unwrap(),
        WaitOutcome::Met
    );
    let st = NonZeroStreamId::new(1).unwrap();
    attacker
        .attach(
            attacker_session,
            st,
            SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            None,
            0,
            FrameCredit { max_frames: 1, max_bytes: 1024 },
        )
        .unwrap();

    // Flood: batches of 512 pipelined `SetSearch` frames, written as fast as the broker reads them,
    // with a reader draining the replies so the attacker is never closed as a slow reader.
    let mut batch = Vec::new();
    let search = ClientMsg::SetSearch { query: String::from("zq-no-such-needle"), case_sensitive: true };
    for i in 0..512u32 {
        search.encode_to_frame(st.as_stream_id(), RequestId::from_raw(1000 + i), &mut batch).unwrap();
    }
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (raw, stop) = (Arc::clone(&raw), Arc::clone(&stop));
        std::thread::spawn(move || {
            let mut tx: &interprocess::local_socket::Stream = &raw;
            while !stop.load(Ordering::Relaxed) && tx.write_all(&batch).is_ok() {}
        })
    };
    let reader = {
        let raw = Arc::clone(&raw);
        std::thread::spawn(move || {
            let mut rx: &interprocess::local_socket::Stream = &raw;
            let mut buf = vec![0u8; 1 << 16];
            while rx.read(&mut buf).is_ok_and(|n| n != 0) {}
        })
    };

    let mut victim_spec = echo_command_spec("x", None, None);
    victim_spec.argv = vec![
        String::from("/bin/sh"),
        String::from("-c"),
        String::from("sleep 1; printf 'MARKER_LATE\\r\\n'; sleep 30"),
    ];
    let (victim_session, _) = victim.spawn(victim_spec).unwrap();
    let outcome = victim.wait(victim_session, WaitCondition::Text(String::from("MARKER_LATE")), 3_000).unwrap();

    stop.store(true, Ordering::Relaxed);
    let _ = apack_os::transport::hang_up(&raw);
    let _ = writer.join();
    let _ = reader.join();
    let _ = handle.shutdown();
    assert_eq!(outcome, WaitOutcome::Met, "a sibling's flood of expensive requests froze the victim's session");
}

/// A Perl program writing `DECCOLM` toggles (each reflows the whole scrollback twice) for as long as
/// this test's process is alive, `units` per write, for at most `writes` writes.
fn deccolm_storm(units: u32, writes: u32) -> String {
    format!(
        r#"perl -e 'my $u = "\e[?40h\e[?3h\e[?3l" x {units}; for (1..{writes}) {{ last unless kill 0, {pid}; print $u }}'"#,
        pid = std::process::id()
    )
}

/// Audit B3 (`c_deccolm_big_scrollback`): a session whose output costs its VT engine seconds per
/// read (DECCOLM toggles reflowing a 10,000-line scrollback) must not stop the reads of another
/// session on its shard: the victim's output arrives and its `Wait` is answered in time.
///
/// Timing: the victim prints 3 s after spawn and its wait allows 4 s more. Without the VT budget,
/// one turn feeds the storm's `256 KiB` read quantum, about 30 s of reflow, before reading anyone
/// else; with it a turn spends about `4 ms` on the storm, so the bound holds with seconds to spare.
#[test]
fn audit_b3_a_session_with_costly_output_does_not_stop_its_siblings_reads() {
    let tmp = tempdir().unwrap();
    let sock = unique_endpoint(tmp.path(), "b3-starve");
    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    let mut handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "b3").unwrap();
    let _ = client.acquire_lease(LeaseKind::BrokerImmediate).unwrap();

    let mut victim_spec = echo_command_spec("x", None, None);
    victim_spec.argv = vec![
        String::from("/bin/sh"),
        String::from("-c"),
        format!(
            "sleep 3; printf 'MARKER_LATE\\r\\n'; perl -e 'for (1..60) {{ last unless kill 0, {}; sleep 1 }}'",
            std::process::id()
        ),
    ];
    let (victim, _) = client.spawn(victim_spec).unwrap();

    // The storm starts once the test has seen the scrollback filled: in one read with `FILLED_OK`
    // (a slow machine), its first `DECCOLM` would clear that line before the wait could see it.
    let go = tmp.path().join("storm.go");
    let mut hostile_spec = echo_command_spec("x", None, None);
    hostile_spec.argv = vec![
        String::from("/bin/sh"),
        String::from("-c"),
        format!(
            "seq 1 10000; printf 'FILLED_OK\\r\\n'; perl -e 'for (1..600) {{ last if -e q({go}) || !kill 0, {pid}; select undef, undef, undef, 0.05 }}'; {storm}",
            go = go.display(),
            pid = std::process::id(),
            storm = deccolm_storm(4096, 100_000)
        ),
    ];
    hostile_spec.scrollback_limit = 10_000;
    let (hostile, _) = client.spawn(hostile_spec).unwrap();
    assert_eq!(client.wait(hostile, WaitCondition::Text(String::from("FILLED_OK")), 15_000).unwrap(), WaitOutcome::Met);
    std::fs::write(&go, b"").unwrap();

    let outcome = client.wait(victim, WaitCondition::Text(String::from("MARKER_LATE")), 4_000).unwrap();
    let _ = handle.shutdown();
    assert_eq!(outcome, WaitOutcome::Met, "a sibling's costly output stopped the victim's reads");
}
