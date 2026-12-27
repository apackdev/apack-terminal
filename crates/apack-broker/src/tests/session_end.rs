//! How a session ends, on a real broker: a hang-up (its client went away) spares what outlives a
//! terminal and lists it; a `Kill` gives handlers the grace and then ends the whole tree; a shell
//! that exits by itself takes nothing with it.

use std::time::Instant;

use super::*;

/// Grace configured for these brokers: long enough that a 300 ms `SIGHUP` handler finishes well
/// inside it, short enough to keep the tests quick.
const GRACE: Duration = Duration::from_millis(1_500);

/// The jobs these tests start are built to outlive what ends them: that is what a hang-up must
/// spare. So none of them may loop for good. A test killed part-way (by a mutant's timeout, or
/// a failed assertion before its `KillOnDrop` runs) would otherwise leave them running after it,
/// one set per run. Every waiting loop below runs only while this test's process is alive, and a
/// Perl helper also stops after [`HELPER_LIFE_SECS`].
const HELPER_LIFE_SECS: u32 = 60;

/// A shell condition that holds while this test's process is alive.
fn test_alive() -> String {
    format!("kill -0 {} 2>/dev/null", std::process::id())
}

/// A Perl statement that sleeps while this test's process is alive, for at most
/// [`HELPER_LIFE_SECS`]; a signal handler that returns does not end it.
fn perl_wait_for_test() -> String {
    format!("for (1..{HELPER_LIFE_SECS}) {{ last unless kill 0, {}; sleep 1 }}", std::process::id())
}

/// A Perl program that writes its own PID to the file named by its first argument, then waits as
/// [`perl_wait_for_test`] does. Run under `nohup`, the PID is there only once `nohup` has made the
/// job ignore `SIGHUP`: a PID the shell wrote (`$!`) is there at once, and a session that ends
/// before `nohup` has run would hang its job up, which is the race these tests must not depend on.
fn perl_write_pid_then_wait() -> String {
    format!("open(F, q(>), $ARGV[0]); print F $$; close F; {}", perl_wait_for_test())
}

fn start_broker(label: &str) -> (tempfile::TempDir, crate::runtime::BrokerHandle) {
    let tmp = tempdir().unwrap();
    let sock = unique_endpoint(tmp.path(), label);
    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    cfg.kill_escalate_after = GRACE;
    let handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();
    (tmp, handle)
}

fn sh_spec(script: String) -> SpawnSpec {
    let mut spec = echo_command_spec("x", None, None);
    spec.argv = vec![String::from("/bin/sh"), String::from("-c"), script];
    spec
}

/// `true` while `pid` is a process that has not exited (a zombie has).
fn running(pid: i32) -> bool {
    let out = std::process::Command::new("ps").args(["-o", "stat=", "-p", &pid.to_string()]).output().unwrap();
    let stat = String::from_utf8_lossy(&out.stdout);
    let stat = stat.trim();
    !stat.is_empty() && !stat.starts_with('Z')
}

/// Polls `cond` until it holds or `within` passes (a bound on a condition, not a synchronisation).
fn eventually(within: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + within;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Reads a PID a job wrote to `path` (written once the job is set up, e.g. after its `setsid()`).
fn read_pid(path: &std::path::Path) -> i32 {
    assert!(eventually(Duration::from_secs(5), || std::fs::read_to_string(path)
        .is_ok_and(|s| s.trim().parse::<i32>().is_ok())));
    std::fs::read_to_string(path).unwrap().trim().parse().unwrap()
}

/// SIGKILLs a test's stray processes whatever the outcome.
struct KillOnDrop(Vec<i32>);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        for pid in &self.0 {
            let _ = std::process::Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
}

/// Attaches an events stream (stream 1) to `session` on `client`.
fn attach_events(client: &mut BrokerClient<interprocess::local_socket::Stream>, session: SessionId) {
    client
        .attach(
            session,
            NonZeroStreamId::new(1).unwrap(),
            SubFlags::from_bits(SubFlags::EVENTS).unwrap(),
            None,
            0,
            FrameCredit { max_frames: 1, max_bytes: 65_536 },
        )
        .unwrap();
}

/// Reads `client`'s frames until `Exited`, returning its survivors' PIDs.
fn exited_survivors(client: &mut BrokerClient<interprocess::local_socket::Stream>) -> Vec<i32> {
    loop {
        if let BrokerMsg::Exited { survivors, .. } = client.recv_frame().expect("Exited before close").msg {
            return survivors.iter().map(|p| p.pid()).collect();
        }
    }
}

#[test]
fn final_commands_follow_the_last_screen_and_precede_exit_on_each_events_stream() {
    use apack_proto::MAX_COMMANDS;
    use apack_proto::types::CommandOutcome;

    let (_tmp, mut handle) = start_broker("end-cmd");
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "commands").unwrap();
    // Hold the first command open for a correlated history request. Then overflow both the
    // event window and the ring, cross a screen change and leave one command open at exit.
    let start = r"\033]133;A\007\033]133;C\007";
    let finish = r"\033]133;D;7\007";
    let burst = format!("{start}{finish}").repeat(MAX_COMMANDS);
    let switch = r"\033[?1049h\033[HNEW\r\n";
    let script = format!(
        r"printf '{start}ready'; read -r go; printf '{finish}{burst}{start}{switch}{finish}{start}done\r\n{finish}{start}'"
    );
    let (session, _) = client.spawn(sh_spec(script)).unwrap();
    assert_eq!(client.wait(session, WaitCondition::Text("ready".into()), 5_000).unwrap(), WaitOutcome::Met);
    attach_events(&mut client, session);
    let events = NonZeroStreamId::new(1).unwrap();
    let view = NonZeroStreamId::new(2).unwrap();
    client
        .attach(
            session,
            view,
            SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS | SubFlags::RAW_OUTPUT).unwrap(),
            None,
            65_536,
            FrameCredit { max_frames: 0, max_bytes: 65_536 },
        )
        .unwrap();
    let BrokerMsg::CommandsReply { commands } = client.stream_request(events, &ClientMsg::Commands).unwrap() else {
        panic!("missing live command history");
    };
    assert_eq!(commands[0].outcome, CommandOutcome::Running);
    client.send_raw(events.as_stream_id(), RequestId::PUSH, &ClientMsg::Write { data: b"go\n".to_vec() }).unwrap();

    let mut snapshots = [None, None];
    let mut exited = [false; 2];
    let mut final_frame = false;
    while exited.contains(&false) {
        let frame = client.recv_frame().unwrap();
        assert_eq!(frame.req_id, RequestId::PUSH);
        let on_view = frame.stream_id == view.as_stream_id();
        assert!(on_view || frame.stream_id == events.as_stream_id());
        let index = usize::from(on_view);
        match frame.msg {
            BrokerMsg::Frame(update) => {
                assert!(on_view);
                assert!(snapshots[index].is_none());
                final_frame |= update.rows.iter().any(|row| row.text == "NEW");
            }
            BrokerMsg::CommandStarted(_) | BrokerMsg::CommandFinished(_) => assert!(snapshots[index].is_none()),
            BrokerMsg::CommandsReply { commands } => {
                assert!(!on_view || final_frame, "final commands arrived before the new screen");
                assert!(snapshots[index].replace(commands).is_none(), "duplicate final snapshot");
            }
            BrokerMsg::Exited { .. } => {
                assert!(snapshots[index].is_some(), "missing final command ring on {:?}", frame.stream_id);
                exited[index] = true;
            }
            _ => {}
        }
    }
    assert_eq!(snapshots[0], snapshots[1]);
    let ring = snapshots[0].as_ref().unwrap();
    assert_eq!(ring.len(), MAX_COMMANDS);
    assert_eq!(ring[0].id, 5, "the four oldest commands should have rolled out of the ring");
    let across = &ring[MAX_COMMANDS - 3];
    assert_eq!((across.prompt_line, across.output_line, across.end_line), (None, None, Some(1)));
    let after = &ring[MAX_COMMANDS - 2];
    assert_eq!((after.prompt_line, after.output_line, after.end_line), (Some(1), Some(1), Some(2)));
    assert_eq!(after.outcome, CommandOutcome::Claimed(Some(7)));
    assert_eq!(ring[MAX_COMMANDS - 1].outcome, CommandOutcome::Claimed(None));
    handle.shutdown().unwrap();
}

#[test]
fn final_commands_fan_out_without_overflowing_a_reading_connection() {
    use apack_core::MAX_CONTROL_QUEUE_BYTES;
    use apack_core::broker::estimate_encoded_bytes;
    use apack_proto::MAX_COMMANDS;

    const STREAMS: usize = 12;
    let (_tmp, mut handle) = start_broker("end-fan");
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "fanout").unwrap();
    // Build the history and screen before attaching so no live events compete for queue space.
    // Each fits comfortably once, but duplicating either across viewers would overflow the queue.
    let field = "x".repeat(4_080);
    let url = "a".repeat(1_700);
    let row: String = (0..16).map(|i| format!(r"\033]8;;https://a/{i}/{url}\007X\033]8;;\007")).collect();
    let script = format!(
        r"printf '\033]633;P;Cwd={field}\007'
          i=0
          while [ $i -lt {MAX_COMMANDS} ]; do
              printf '\033]133;A\007\033]633;E;{field}\007\033]133;C\007\033]133;D;0\007'
              i=$((i+1))
          done
          i=0
          while [ $i -lt 72 ]; do
              printf '{row}\r\n'
              i=$((i+1))
          done
          printf ready
          read -r go"
    );
    let mut spec = sh_spec(script);
    spec.size = GridSize::new(80, 76).unwrap();
    let (session, _) = client.spawn(spec).unwrap();
    assert_eq!(client.wait(session, WaitCondition::Text("ready".into()), 5_000).unwrap(), WaitOutcome::Met);
    for id in 1..=STREAMS {
        client
            .attach(
                session,
                NonZeroStreamId::new(id as u32).unwrap(),
                SubFlags::from_bits(SubFlags::EVENTS | SubFlags::VIEW).unwrap(),
                None,
                0,
                FrameCredit { max_frames: 0, max_bytes: 65_536 },
            )
            .unwrap();
    }
    let first = NonZeroStreamId::new(1).unwrap();
    let expected = client.stream_request(first, &ClientMsg::Commands).unwrap();
    assert!(matches!(&expected, BrokerMsg::CommandsReply { commands } if commands.len() == MAX_COMMANDS));
    assert!(estimate_encoded_bytes(&expected) * STREAMS > MAX_CONTROL_QUEUE_BYTES);
    client.send_raw(first.as_stream_id(), RequestId::PUSH, &ClientMsg::Write { data: b"go\n".to_vec() }).unwrap();

    let mut screens = [false; STREAMS];
    let mut snapshots = [false; STREAMS];
    let mut exited = [false; STREAMS];
    while exited.contains(&false) {
        let frame = client.recv_frame().expect("connection closed before every stream received its history and exit");
        assert_eq!(frame.req_id, RequestId::PUSH);
        let index = frame.stream_id.raw() as usize - 1;
        match frame.msg {
            BrokerMsg::Frame(ref screen) => {
                assert!(!screens[index] && screen.full_sync && screen.seq == 1);
                assert!(estimate_encoded_bytes(&frame.msg) * (STREAMS - 1) > MAX_CONTROL_QUEUE_BYTES);
                screens[index] = true;
            }
            BrokerMsg::CommandsReply { .. } => {
                assert!(screens[index], "history before screen on {:?}", frame.stream_id);
                assert!(!snapshots[index], "duplicate snapshot on {:?}", frame.stream_id);
                assert!(frame.msg == expected, "history mismatch on {:?}", frame.stream_id);
                snapshots[index] = true;
            }
            BrokerMsg::Exited { .. } => {
                assert!(snapshots[index], "exit before snapshot on {:?}", frame.stream_id);
                exited[index] = true;
            }
            _ => {}
        }
    }
    handle.shutdown().unwrap();
}

#[test]
fn final_commands_are_omitted_when_no_command_was_recorded() {
    let (_tmp, mut handle) = start_broker("end-empty");
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "no-commands").unwrap();
    let (session, _) = client.spawn(sh_spec("read -r go".into())).unwrap();
    attach_events(&mut client, session);
    let stream = NonZeroStreamId::new(1).unwrap();
    client.send_raw(stream.as_stream_id(), RequestId::PUSH, &ClientMsg::Write { data: b"go\n".to_vec() }).unwrap();
    loop {
        match client.recv_frame().unwrap().msg {
            BrokerMsg::CommandsReply { .. } => panic!("unexpected history on an empty session"),
            BrokerMsg::Exited { .. } => break,
            _ => {}
        }
    }
    handle.shutdown().unwrap();
}

/// A job-control shell whose foreground job needs 300 ms on `SIGHUP` to save its state.
fn handler_script(marker: &std::path::Path) -> String {
    format!(
        "set -m; sh -c \"trap 'sleep 0.3; echo saved > {m}; exit 0' HUP; printf 'JOB_READY\\r\\n'; while {t}; do sleep 0.05; done\"",
        m = marker.display(),
        t = test_alive()
    )
}

/// Audit H4: a job's 300 ms `SIGHUP` handler completes whether the session is hung up (its client
/// went away) or killed, because both verbs give the full grace before any `SIGKILL`.
#[test]
fn audit_h4_a_sighup_handler_completes_under_hang_up_and_kill() {
    let (tmp, mut handle) = start_broker("h4-handler");

    // Kill.
    let kill_marker = tmp.path().join("saved-kill");
    let mut c = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "killer").unwrap();
    let (s_kill, _) = c.spawn(sh_spec(handler_script(&kill_marker))).unwrap();
    assert_eq!(c.wait(s_kill, WaitCondition::Text(String::from("JOB_READY")), 5_000).unwrap(), WaitOutcome::Met);
    let mut watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    attach_events(&mut watcher, s_kill);
    let killed_at = Instant::now();
    c.kill(s_kill).unwrap();
    let _ = exited_survivors(&mut watcher);
    let ended_after = killed_at.elapsed();
    assert!(kill_marker.exists(), "a job's SIGHUP handler must complete before its killed session ends");
    // Once the handler has finished nothing is left to wait for, so the kill ends well inside the
    // grace rather than at it (the handler takes 300 ms; the grace is 1.5 s).
    assert!(ended_after < GRACE, "a kill with nothing left must end before the grace ({ended_after:?})");
    drop(watcher);

    // Hang-up: the lease holder that spawned it disconnects.
    let hangup_marker = tmp.path().join("saved-hangup");
    let mut owner = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "owner").unwrap();
    let _ = owner.acquire_lease(LeaseKind::BrokerImmediate).unwrap();
    let (s_hup, _) = owner.spawn(sh_spec(handler_script(&hangup_marker))).unwrap();
    assert_eq!(owner.wait(s_hup, WaitCondition::Text(String::from("JOB_READY")), 5_000).unwrap(), WaitOutcome::Met);
    drop(owner);
    assert!(
        eventually(GRACE + Duration::from_secs(2), || hangup_marker.exists()),
        "a job's SIGHUP handler must complete when its session is hung up"
    );
    drop(c);
    let _ = handle.shutdown();
}

/// Audit H4: a hang-up spares a `nohup` job and a `setsid` child, as a terminal closing does, and
/// lists both in the session's `Exited`.
#[test]
fn audit_h4_hang_up_spares_nohup_and_setsid_jobs_and_lists_them() {
    let (tmp, mut handle) = start_broker("h4-hangup");
    let nohup_file = tmp.path().join("nohup.pid");
    let setsid_file = tmp.path().join("setsid.pid");
    let script = format!(
        "nohup perl -e '{p}' {n} >/dev/null 2>&1 & \
         perl -e 'use POSIX; POSIX::setsid(); open(F, \">\", $ARGV[0]); print F $$; close F; {w}' {s} >/dev/null 2>&1 & \
         printf 'READY\\r\\n'; sleep 30",
        n = nohup_file.display(),
        s = setsid_file.display(),
        w = perl_wait_for_test(),
        p = perl_write_pid_then_wait()
    );
    let mut owner = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "owner").unwrap();
    let _ = owner.acquire_lease(LeaseKind::BrokerImmediate).unwrap();
    let (session, _) = owner.spawn(sh_spec(script)).unwrap();
    assert_eq!(owner.wait(session, WaitCondition::Text(String::from("READY")), 5_000).unwrap(), WaitOutcome::Met);
    let nohup_pid = read_pid(&nohup_file);
    let setsid_pid = read_pid(&setsid_file);
    let _cleanup = KillOnDrop(vec![nohup_pid, setsid_pid]);
    assert!(eventually(Duration::from_secs(5), || running(nohup_pid) && running(setsid_pid)));

    let mut watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    attach_events(&mut watcher, session);
    drop(owner);
    let survivors = exited_survivors(&mut watcher);
    assert!(survivors.contains(&nohup_pid), "the nohup job must be listed as a survivor: {survivors:?}");
    assert!(survivors.contains(&setsid_pid), "the setsid child must be listed as a survivor: {survivors:?}");
    // Past the grace, nothing comes back for them.
    std::thread::sleep(GRACE + Duration::from_millis(300));
    assert!(running(nohup_pid), "a hang-up must not kill a nohup job");
    assert!(running(setsid_pid), "a hang-up must not kill a setsid child");
    drop(watcher);
    let _ = handle.shutdown();
}

/// What a shell starts because it is hung up, to run on after it, is listed as well.
#[test]
fn a_job_started_by_a_hang_up_is_listed() {
    let (tmp, mut handle) = start_broker("late-job");
    let pid_file = tmp.path().join("job.pid");
    let script = format!(
        "trap 'trap \"\" HUP; perl -e \"{p}\" {f} >/dev/null 2>&1 & until [ -s {f} ]; do sleep 0.02; done; exit' HUP; \
         printf 'READY\\r\\n'; while {t}; do sleep 0.1; done",
        p = perl_write_pid_then_wait().replace('$', "\\$"),
        f = pid_file.display(),
        t = test_alive()
    );
    let mut owner = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "owner").unwrap();
    let _ = owner.acquire_lease(LeaseKind::BrokerImmediate).unwrap();
    let (session, _) = owner.spawn(sh_spec(script)).unwrap();
    assert_eq!(owner.wait(session, WaitCondition::Text(String::from("READY")), 5_000).unwrap(), WaitOutcome::Met);
    let mut watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    attach_events(&mut watcher, session);
    drop(owner);
    let survivors = exited_survivors(&mut watcher);
    let job = read_pid(&pid_file);
    let _cleanup = KillOnDrop(vec![job]);
    assert_eq!(survivors, [job]);
    drop(watcher);
    let _ = handle.shutdown();
}

/// Audit H4: `Kill` ends the whole tree, a `nohup` job and a `SIGHUP`-ignoring `setsid` child
/// included, within the grace plus a margin.
#[test]
fn audit_h4_kill_ends_nohup_and_setsid_descendants_within_the_grace() {
    let (tmp, mut handle) = start_broker("h4-kill");
    let nohup_file = tmp.path().join("nohup.pid");
    let setsid_file = tmp.path().join("setsid.pid");
    let script = format!(
        "nohup perl -e '{p}' {n} >/dev/null 2>&1 & \
         perl -e 'use POSIX; POSIX::setsid(); $SIG{{HUP}} = sub {{ open(G, \">\", $ARGV[1]); close G }}; open(F, \">\", $ARGV[0]); print F $$; close F; {w}' {s} {m} >/dev/null 2>&1 & \
         printf 'READY\\r\\n'; sleep 30",
        n = nohup_file.display(),
        s = setsid_file.display(),
        m = tmp.path().join("hup.mark").display(),
        w = perl_wait_for_test(),
        p = perl_write_pid_then_wait()
    );
    let mut c = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "killer").unwrap();
    let (session, _) = c.spawn(sh_spec(script)).unwrap();
    assert_eq!(c.wait(session, WaitCondition::Text(String::from("READY")), 5_000).unwrap(), WaitOutcome::Met);
    let nohup_pid = read_pid(&nohup_file);
    let setsid_pid = read_pid(&setsid_file);
    let _cleanup = KillOnDrop(vec![nohup_pid, setsid_pid]);
    assert!(eventually(Duration::from_secs(5), || running(nohup_pid) && running(setsid_pid)));

    let mut watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    attach_events(&mut watcher, session);
    let killed_at = Instant::now();
    c.kill(session).unwrap();
    let survivors = exited_survivors(&mut watcher);
    assert!(survivors.is_empty(), "a kill leaves no survivors to list: {survivors:?}");
    let margin = Duration::from_secs(2);
    assert!(
        eventually((GRACE + margin).saturating_sub(killed_at.elapsed()), || !running(nohup_pid)),
        "Kill must end a nohup job within the grace"
    );
    assert!(
        eventually((GRACE + margin).saturating_sub(killed_at.elapsed()), || !running(setsid_pid)),
        "Kill must end a setsid child that survives its SIGHUP within the grace"
    );
    assert!(tmp.path().join("hup.mark").exists(), "Kill hangs up the setsid child before killing it");
    drop(watcher);
    drop(c);
    let _ = handle.shutdown();
}

/// A supervisor that left the session and answers its worker's death with another worker does not
/// outlive a `Kill` through them: every one it started is gone when the session is said to have ended.
#[test]
fn a_kill_ends_the_workers_a_supervisor_starts_again() {
    let (tmp, mut handle) = start_broker("respawn");
    let (workers, supervisor) = (tmp.path().join("workers"), tmp.path().join("supervisor.pid"));
    // The hang-up ends the shell and the first worker, not the supervisor.
    let script = format!(
        "perl -e 'use POSIX; POSIX::setsid(); $SIG{{HUP}} = q(IGNORE); \
             open(S, q(>), $ARGV[1]); print S $$; close S; \
             for (1..50) {{ \
                 my $worker = fork(); \
                 if (!$worker) {{ \
                     $SIG{{HUP}} = q(DEFAULT); \
                     open(F, q(>>), $ARGV[0]); print F qq($$\\n); close F; {w}; exit \
                 }} \
                 waitpid($worker, 0) \
             }}' {f} {s} >/dev/null 2>&1 & \
         printf 'READY\\r\\n'; sleep 30",
        w = perl_wait_for_test(),
        f = workers.display(),
        s = supervisor.display(),
    );
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "respawn").unwrap();
    let (session, _) = client.spawn(sh_spec(script)).unwrap();
    assert_eq!(client.wait(session, WaitCondition::Text(String::from("READY")), 5_000).unwrap(), WaitOutcome::Met);
    let started = || -> Vec<i32> {
        let pids = std::fs::read_to_string(&workers).unwrap_or_default();
        pids.lines().filter_map(|pid| pid.parse().ok()).collect()
    };
    let _supervisor = KillOnDrop(vec![read_pid(&supervisor)]);
    assert!(eventually(Duration::from_secs(5), || started().len() == 1));

    attach_events(&mut client, session);
    client.kill(session).unwrap();
    assert!(exited_survivors(&mut client).is_empty());
    let started = started();
    let left: Vec<i32> = started.iter().copied().filter(|&pid| running(pid)).collect();
    let _cleanup = KillOnDrop(left.clone());
    assert!(started.len() >= 2, "the supervisor answered its worker's death: {started:?}");
    assert!(left.is_empty(), "of {started:?}, {left:?} outlived the kill");
    let _ = handle.shutdown();
}

/// What a client types right before it lets go of its stream reaches the program.
#[test]
fn input_sent_right_before_a_detach_reaches_the_program() {
    let (_tmp, mut handle) = start_broker("type-detach");
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "type-detach").unwrap();
    for round in 0..10 {
        let (session, _) = client.spawn(sh_spec("read -r line; echo \"GOT $line\"; sleep 30".into())).unwrap();
        attach_events(&mut client, session);
        let stream = NonZeroStreamId::new(1).unwrap();
        let typed = format!("line{round}\n").into_bytes();
        client.send_raw(stream.as_stream_id(), RequestId::PUSH, &ClientMsg::Write { data: typed }).unwrap();
        client.detach(stream).unwrap();
        let got = client.wait(session, WaitCondition::Text(format!("GOT line{round}")), 5_000).unwrap();
        assert_eq!(got, WaitOutcome::Met);
        client.kill(session).unwrap();
    }
    let _ = handle.shutdown();
}

/// A shell that exits by itself ends its session without anything being signalled: a `nohup` job
/// it started keeps running past the grace (the sweep only runs for a session asked to end).
#[test]
fn audit_h4_a_shell_exiting_by_itself_takes_nothing_with_it() {
    let (tmp, mut handle) = start_broker("h4-natural");
    let nohup_file = tmp.path().join("nohup.pid");
    let go_file = tmp.path().join("go");
    let script = format!(
        "nohup perl -e '{p}' {n} >/dev/null 2>&1 & while [ ! -e {g} ] && {t}; do sleep 0.05; done; exit 0",
        n = nohup_file.display(),
        g = go_file.display(),
        t = test_alive(),
        p = perl_write_pid_then_wait()
    );
    let mut c = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "natural").unwrap();
    let (session, _) = c.spawn(sh_spec(script)).unwrap();
    let nohup_pid = read_pid(&nohup_file);
    let _cleanup = KillOnDrop(vec![nohup_pid]);
    assert!(eventually(Duration::from_secs(5), || running(nohup_pid)));

    let mut watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    attach_events(&mut watcher, session);
    std::fs::write(&go_file, b"").unwrap();
    assert!(exited_survivors(&mut watcher).is_empty(), "only a hang-up lists survivors");
    std::thread::sleep(GRACE + Duration::from_millis(300));
    assert!(running(nohup_pid), "a shell's own exit must not kill the jobs it left running");
    drop(watcher);
    drop(c);
    let _ = handle.shutdown();
}

/// A job the shell leaves running can hold the terminal open, so no EOF follows the shell's exit: the
/// broker says it when it happens all the same, and not at its next timeout.
#[test]
fn a_shells_own_exit_is_reported_at_once_while_a_job_holds_the_terminal_open() {
    let tmp = tempdir().unwrap();
    let mut cfg = BrokerConfig::for_socket(unique_endpoint(tmp.path(), "exit-now"));
    cfg.shard_count = 1;
    // Nothing else is due before the shard's own 5 s timeout.
    cfg.idle_compress_after = Duration::from_secs(60);
    let mut handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();
    let mut client = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "exit-now").unwrap();
    let script = "trap '' HUP; sleep 8 & printf ready; read -r go; exit 7";
    let (session, _) = client.spawn(sh_spec(script.into())).unwrap();
    assert_eq!(client.wait(session, WaitCondition::Text("ready".into()), 5_000).unwrap(), WaitOutcome::Met);
    attach_events(&mut client, session);
    let stream = NonZeroStreamId::new(1).unwrap().as_stream_id();
    let began = std::time::Instant::now();
    client.send_raw(stream, RequestId::PUSH, &ClientMsg::Write { data: b"go\n".to_vec() }).unwrap();
    let code = loop {
        if let BrokerMsg::Exited { exit_code, .. } = client.recv_frame().unwrap().msg {
            break exit_code;
        }
    };
    let took = began.elapsed();
    assert_eq!(code, Some(7));
    assert!(took < Duration::from_secs(4), "the exit was reported {took:?} after it was asked for");
    handle.shutdown().unwrap();
}

/// Audit LOW (shard-thread panic): a panic fails that shard alone. Its sessions are torn down and
/// reported ended, new sessions are placed on other shards, and every command still routed to it
/// is refused instead of left unanswered, until it is shut down.
#[test]
fn audit_low_a_panicking_shard_fails_alone_and_keeps_answering() {
    use apack_core::lease::ConnId;

    let shared = ShardShared {
        image_store: std::sync::Arc::new(std::sync::Mutex::new(apack_vt_ghostty::ImageStore::default())),
        wal_registry: apack_wal::RecordingRegistry::new(),
        wal_reaper: apack_wal::WalReaper::new(),
        wal_config: apack_wal::WalConfig::default(),
        idle_compress_after: Duration::from_secs(60),
        kill_escalate_after: Duration::from_millis(200),
        engine_abi_hash: engine_abi_hash(),
    };
    let (tx, rx) = std::sync::mpsc::channel::<ReactorEvent>();
    let shard = spawn_shard(0, shared, tx, std::sync::Arc::new(|| {})).unwrap();
    let session_id = SessionId::new(1).unwrap();
    let conn = ConnId::new(1).unwrap();
    shard.send(ShardCmd::Spawn {
        session_id,
        conn,
        req_id: RequestId::from_raw(1),
        spec: Box::new(sh_spec(String::from("sleep 10"))),
    });
    let next = |want: &dyn Fn(&ReactorEvent) -> bool| -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Ok(ev) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            if want(&ev) {
                return true;
            }
        }
        false
    };
    assert!(next(&|ev| matches!(ev, ReactorEvent::SessionRegistered { .. })));

    shard.send(ShardCmd::PanicForTest);
    assert!(
        next(&|ev| matches!(ev, ReactorEvent::SessionEnded { session } if *session == session_id)),
        "a failed shard's sessions must be reported ended"
    );
    assert!(
        eventually(Duration::from_secs(1), || shard.session_load() == usize::MAX),
        "a failed shard must not be chosen for new sessions"
    );
    let (healthy, _mailbox) = crate::shard::ShardHandle::dummy_for_test();
    let shards = [shard, healthy];
    let starting_on_the_healthy_one = (1..=2)
        .map(|n| {
            let starting = crate::transport_loop::StartingSession { shard_idx: 1, teardowns: 0 };
            (SessionId::new(n).unwrap(), starting)
        })
        .collect();
    assert_eq!(
        pick_least_loaded_shard(&shards, &starting_on_the_healthy_one),
        1,
        "new sessions go to a healthy shard, however many start on it"
    );
    let started = Instant::now();
    drop(shards);
    assert!(started.elapsed() < crate::shard::SHARD_JOIN_TIMEOUT, "a failed shard still exits on Shutdown");

    // A second shard, failed before any session, still answers what is routed to it.

    let (tx, rx) = std::sync::mpsc::channel::<ReactorEvent>();
    let shared = ShardShared {
        image_store: std::sync::Arc::new(std::sync::Mutex::new(apack_vt_ghostty::ImageStore::default())),
        wal_registry: apack_wal::RecordingRegistry::new(),
        wal_reaper: apack_wal::WalReaper::new(),
        wal_config: apack_wal::WalConfig::default(),
        idle_compress_after: Duration::from_secs(60),
        kill_escalate_after: Duration::from_millis(200),
        engine_abi_hash: engine_abi_hash(),
    };
    let mut shard = spawn_shard(0, shared, tx, std::sync::Arc::new(|| {})).unwrap();
    shard.send(ShardCmd::PanicForTest);
    shard.send(ShardCmd::Owns {
        session_id,
        conn,
        req_id: RequestId::from_raw(2),
        pid: SignalTarget::new(4242).unwrap(),
    });
    shard.send(ShardCmd::Spawn {
        session_id: SessionId::new(2).unwrap(),
        conn,
        req_id: RequestId::from_raw(3),
        spec: Box::new(sh_spec(String::from("sleep 10"))),
    });
    shard.send(ShardCmd::ListSessions { list_id: 9, conn });
    let mut refused_owns = false;
    let mut refused_spawn = false;
    let mut listed = false;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !(refused_owns && refused_spawn && listed) {
        let Ok(ev) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            break;
        };
        match ev {
            ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { .. }, .. } if req_id == RequestId::from_raw(2) => {
                refused_owns = true;
            }
            ReactorEvent::SpawnOrRewindFailed { .. } => refused_spawn = true,
            ReactorEvent::SessionListPart { list_id: 9, sessions, .. } => listed = sessions.is_empty(),
            _ => {}
        }
    }
    assert!(refused_owns && refused_spawn && listed, "a failed shard must refuse what is routed to it");
    // And it keeps doing so for commands that arrive after it went quiet.
    shard.send(ShardCmd::Owns {
        session_id,
        conn,
        req_id: RequestId::from_raw(4),
        pid: SignalTarget::new(4242).unwrap(),
    });
    shard.send(ShardCmd::StreamMsg {
        session_id,
        conn,
        stream_id: NonZeroStreamId::new(1).unwrap(),
        attachment_id: apack_core::session::StreamAttachmentId::new(1).unwrap(),
        req_id: RequestId::from_raw(5),
        msg: ClientMsg::Commands,
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let (mut refused_later, mut refused_stream) = (false, false);
    while !(refused_later && refused_stream) {
        let Ok(ev) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) else {
            break;
        };
        match ev {
            ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { .. }, .. } if req_id == RequestId::from_raw(4) => {
                refused_later = true;
            }
            ReactorEvent::SendMsg { req_id, msg: BrokerMsg::Error { .. }, .. } if req_id == RequestId::from_raw(5) => {
                refused_stream = true;
            }
            _ => {}
        }
    }
    assert!(refused_later, "a failed shard must keep refusing commands sent later");
    assert!(refused_stream, "a failed shard must refuse stream requests too");
    let started = Instant::now();
    shard.shutdown();
    assert!(started.elapsed() < crate::shard::SHARD_JOIN_TIMEOUT, "a failed shard still exits on Shutdown");
}

/// Audit LOW (start grace, v1 parity): a client that connected within the start grace but only
/// handshakes after it is not hung up, and an idle `inspect` connection keeps the broker up past
/// the grace; once it leaves with no lifecycle client ever seen, the broker exits.
#[test]
fn audit_low_start_grace_is_judged_on_accept() {
    let tmp = tempdir().unwrap();
    let sock = unique_endpoint(tmp.path(), "grace");
    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    cfg.start_grace = Duration::from_millis(300);
    let handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();

    // An inspect client connects and handshakes within the grace, then idles past it.
    let mut inspect =
        BrokerClient::connect(handle.socket_path(), &AuthConfig::None, apack_core::broker::INSPECT_CLIENT_NAME)
            .unwrap();
    // A second client is accepted within the grace and handshakes only after it.
    let slow = apack_os::transport::connect_local_stream(handle.socket_path()).unwrap();
    std::thread::sleep(Duration::from_millis(700));
    assert!(inspect.list_sessions().is_ok(), "an inspect client mid-use must not be hung up by the start grace");
    let slow = BrokerClient::handshake(slow, &AuthConfig::None, "slow").expect("a client accepted in the grace");
    drop(slow);
    drop(inspect);
    assert!(
        eventually(Duration::from_secs(5), || handle.is_finished()),
        "the broker exits once its last client leaves"
    );
}

/// A session whose shell survives `SIGHUP` (so ending it waits for the grace), creating
/// `dir/leader-hup.mark` when one arrives, and that has a `setsid` child which, on `SIGHUP`,
/// creates `dir/hup.mark` and keeps running; returns the session and the child's PID.
fn spawn_stubborn_session(
    client: &mut BrokerClient<interprocess::local_socket::Stream>,
    dir: &std::path::Path,
) -> (SessionId, i32) {
    let child_file = dir.join("setsid.pid");
    let mark = dir.join("hup.mark");
    let script = format!(
        "trap ': > {l}' HUP; perl -e 'use POSIX; POSIX::setsid(); $SIG{{HUP}} = sub {{ open(G, \">\", $ARGV[1]); close G }}; open(F, \">\", $ARGV[0]); print F $$; close F; {w}' {c} {m} >/dev/null 2>&1 & \
         printf 'READY\\r\\n'; while {t}; do sleep 0.1; done",
        c = child_file.display(),
        m = mark.display(),
        l = dir.join("leader-hup.mark").display(),
        w = perl_wait_for_test(),
        t = test_alive()
    );
    let (session, _) = client.spawn(sh_spec(script)).unwrap();
    assert_eq!(client.wait(session, WaitCondition::Text(String::from("READY")), 5_000).unwrap(), WaitOutcome::Met);
    (session, read_pid(&child_file))
}

/// A `Kill` while a hang-up is still waiting turns it into a kill: the `setsid` child the hang-up
/// spared is ended at the grace.
#[test]
fn audit_h4_a_kill_during_a_hang_up_turns_it_into_a_kill() {
    let (tmp, mut handle) = start_broker("h4-upgrade");
    let mut owner = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "owner").unwrap();
    let _ = owner.acquire_lease(LeaseKind::BrokerImmediate).unwrap();
    let (session, child) = spawn_stubborn_session(&mut owner, tmp.path());
    let _cleanup = KillOnDrop(vec![child]);
    let mut killer = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "killer").unwrap();
    drop(owner);
    let hung_up_at = Instant::now();
    // The Kill must reach a session that is already hanging up, or this tests a plain kill.
    assert!(
        eventually(Duration::from_secs(2), || tmp.path().join("leader-hup.mark").exists()),
        "the owner leaving must hang the session up"
    );
    assert!(!tmp.path().join("hup.mark").exists(), "a hang-up must spare the setsid child");
    killer.kill(session).unwrap();
    assert!(
        eventually(Duration::from_secs(2), || tmp.path().join("hup.mark").exists()),
        "a Kill during a hang-up must hang up the setsid child the hang-up spared"
    );
    assert!(
        eventually((GRACE + Duration::from_secs(2)).saturating_sub(hung_up_at.elapsed()), || !running(child)),
        "a Kill during a hang-up must end the setsid child at the grace"
    );
    drop(killer);
    let _ = handle.shutdown();
}

/// A second hang-up of a session already hanging up (its client left, then the broker shuts down)
/// stays a hang-up: the `setsid` child is spared.
#[test]
fn audit_h4_a_second_hang_up_stays_a_hang_up() {
    let (tmp, mut handle) = start_broker("h4-twice");
    let mut owner = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "owner").unwrap();
    let _ = owner.acquire_lease(LeaseKind::BrokerImmediate).unwrap();
    let (_session, child) = spawn_stubborn_session(&mut owner, tmp.path());
    let _cleanup = KillOnDrop(vec![child]);
    // Keep the broker up past the owner leaving, so the shutdown below is a second hang-up.
    let _watcher = BrokerClient::connect(handle.socket_path(), &AuthConfig::None, "watcher").unwrap();
    drop(owner);
    let _ = handle.shutdown();
    assert!(running(child), "a hang-up, however often repeated, must spare the setsid child");
    assert!(!tmp.path().join("hup.mark").exists(), "a hang-up does not reach a process that left the session");
}

/// At shard exit a session still hanging up (its shell ignores `SIGHUP`, grace far off) has the
/// sweep run at once: its leader is killed, so the shard exits promptly instead of waiting on it.
#[test]
fn audit_h4_shard_exit_sweeps_a_session_still_ending() {
    use apack_core::lease::ConnId;

    let shared = ShardShared {
        image_store: std::sync::Arc::new(std::sync::Mutex::new(apack_vt_ghostty::ImageStore::default())),
        wal_registry: apack_wal::RecordingRegistry::new(),
        wal_reaper: apack_wal::WalReaper::new(),
        wal_config: apack_wal::WalConfig::default(),
        idle_compress_after: Duration::from_secs(60),
        kill_escalate_after: Duration::from_secs(60),
        engine_abi_hash: engine_abi_hash(),
    };
    let tmp = tempdir().unwrap();
    let ready = tmp.path().join("ready");
    let (tx, rx) = std::sync::mpsc::channel::<ReactorEvent>();
    let mut shard = spawn_shard(0, shared, tx, std::sync::Arc::new(|| {})).unwrap();
    shard.send(ShardCmd::Spawn {
        session_id: SessionId::new(1).unwrap(),
        conn: ConnId::new(1).unwrap(),
        req_id: RequestId::from_raw(1),
        spec: Box::new(sh_spec(format!(
            "trap '' HUP; : > {}; while {}; do sleep 0.1; done",
            ready.display(),
            test_alive()
        ))),
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut leader = None;
    while leader.is_none() {
        match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
            Ok(ReactorEvent::SendMsg { msg: BrokerMsg::Spawned { pid, .. }, .. }) => leader = pid,
            Ok(_) => {}
            Err(_) => panic!("no Spawned reply"),
        }
    }
    let leader = leader.unwrap().pid();
    let _cleanup = KillOnDrop(vec![leader]);
    // Only once the shell ignores SIGHUP (it creates `ready` right after its `trap`).
    assert!(eventually(Duration::from_secs(5), || ready.exists()));
    shard.send(ShardCmd::TeardownAll);
    std::thread::sleep(Duration::from_millis(200));
    assert!(running(leader), "the shell ignores the hang-up and the grace is a minute away");
    let started = Instant::now();
    shard.shutdown();
    assert!(started.elapsed() < crate::shard::SHARD_JOIN_TIMEOUT, "the shard must not wait on the leader");
    assert!(!running(leader), "the sweep at shard exit kills a leader that would not leave");
}
