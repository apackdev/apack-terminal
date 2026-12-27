use std::process::{Child, Command, ExitStatus, Stdio};

use apack_broker::client::BrokerClient;
use apack_broker::config::BrokerConfig;
use apack_broker::runtime::BrokerServer;
use apack_core::auth::AuthConfig;
#[cfg(unix)]
use tempfile::tempdir;

/// RAII subprocess guard so an early test assertion panic never leaks broker/proxy child processes.
struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn inner_mut(&mut self) -> &mut Child {
        self.0.as_mut().expect("child still armed")
    }

    fn wait_and_disarm(mut self) -> std::io::Result<ExitStatus> {
        self.0.take().expect("child still armed").wait()
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A client's side of a `proxy`'s stdio.
struct ChildDuplex<W>(std::process::ChildStdout, W);

impl<W> std::io::Read for ChildDuplex<W> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<W: std::io::Write> std::io::Write for ChildDuplex<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.1.flush()
    }
}

#[test]
fn cli_binary_usage_version_serve_inspect_and_proxy() {
    let bin = env!("CARGO_BIN_EXE_apack-terminal");

    // No arguments prints usage matching `node/release/smoke.mjs` and exits with status 2.
    let no_args = Command::new(bin).output().expect("spawn apack-terminal with no args");
    assert_eq!(no_args.status.code(), Some(2));
    let no_args_err = String::from_utf8_lossy(&no_args.stderr);
    assert!(no_args_err.contains("usage: apack-terminal"), "unexpected stderr: {no_args_err}");

    // Top-level & per-subcommand `-h` / `--help` print usage to stdout and exit 0 (`M16`)!
    for help_args in [
        &["-h"][..],
        &["--help"][..],
        &["serve", "--help"][..],
        &["proxy", "-h"][..],
        &["inspect", "--help"][..],
        &["version", "--help"][..],
    ] {
        let h = Command::new(bin).args(help_args).output().expect("spawn help");
        assert!(h.status.success(), "{help_args:?} must exit 0");
        let h_out = String::from_utf8_lossy(&h.stdout);
        assert!(h_out.contains("usage: apack-terminal"), "unexpected help stdout for {help_args:?}: {h_out}");
    }

    let ok = Command::new(bin).arg("--version").output().expect("spawn apack-terminal --version");
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("apack-terminal"), "unexpected stdout: {stdout}");
    assert!(stdout.contains("protocol v2"), "unexpected stdout: {stdout}");

    let bad = Command::new(bin).arg("--not-a-command").output().expect("spawn apack-terminal bad");
    assert!(!bad.status.success());
    assert_eq!(bad.status.code(), Some(2));

    // Subprocess `inspect --json` and `proxy --no-autostart` against a live BrokerServer!
    #[cfg(unix)]
    let tmp = tempdir().unwrap();
    #[cfg(unix)]
    let sock = tmp.path().join("p/cli-e2e.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let sock = format!(r"\\.\pipe\apack-v2-cli-test-{}", std::process::id());

    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    let mut handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();
    // Hold a broker lease so the daemon stays alive across `inspect`, duplicate `serve`, and `proxy`!
    let mut holder = BrokerClient::connect(&sock, &AuthConfig::None, "cli-holder").unwrap();
    let _ = holder.acquire_lease(apack_proto::types::LeaseKind::BrokerImmediate).unwrap();

    // `apack-terminal inspect --socket <sock> --json`
    let insp = Command::new(bin)
        .args(["inspect", "--socket", &sock, "--json"])
        .output()
        .expect("spawn apack-terminal inspect");
    assert!(insp.status.success(), "inspect stderr: {}", String::from_utf8_lossy(&insp.stderr));
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("\"live_sessions\": 0"), "unexpected inspect output: {insp_out}");
    assert!(insp_out.ends_with('\n'), "inspect --json must terminate with a trailing newline");

    // Duplicate `serve` on held socket exits with HELD_EXIT (3)!
    let held = Command::new(bin).args(["serve", "--socket", &sock]).output().expect("spawn duplicate serve");
    assert_eq!(held.status.code(), Some(apack_os::transport::HELD_EXIT));
    let held_err = String::from_utf8_lossy(&held.stderr);
    assert_eq!(held_err.trim_end(), format!("apack-terminal: another broker already holds {sock}"));

    // `proxy --socket <sock> --no-autostart` over stdin/stdout pipes!
    let mut proxy_child = KillOnDrop::new(
        Command::new(bin)
            .args(["proxy", "--socket", &sock, "--no-autostart"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn apack-terminal proxy"),
    );

    let proxy_in = proxy_child.inner_mut().stdin.take().unwrap();
    let proxy_out = proxy_child.inner_mut().stdout.take().unwrap();
    let mut client = BrokerClient::handshake(ChildDuplex(proxy_out, proxy_in), &AuthConfig::None, "cli-proxy").unwrap();
    assert!(client.list_sessions().unwrap().is_empty());
    drop(client);
    let proxy_status = proxy_child.wait_and_disarm().expect("wait proxy");
    assert!(proxy_status.success());

    drop(holder);
    handle.shutdown().unwrap();

    // `proxy --socket <fresh>` WITH autostart spawns a detached broker, serves handshake, and exits cleanly!
    #[cfg(unix)]
    let auto_sock = tmp.path().join("p/cli-autostart.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let auto_sock = format!(r"\\.\pipe\apack-v2-cli-auto-{}", std::process::id());
    let mut auto_proxy = KillOnDrop::new(
        Command::new(bin)
            .args(["proxy", "--socket", &auto_sock])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn apack-terminal autostart proxy"),
    );
    let ap_in = auto_proxy.inner_mut().stdin.take().unwrap();
    let ap_out = auto_proxy.inner_mut().stdout.take().unwrap();
    let mut auto_client =
        BrokerClient::handshake(ChildDuplex(ap_out, ap_in), &AuthConfig::None, "cli-autostart").unwrap();
    assert!(auto_client.list_sessions().unwrap().is_empty());
    auto_client.send_fin().unwrap();
    drop(auto_client);
    assert!(auto_proxy.wait_and_disarm().expect("wait autostart proxy").success());
    // Wait for the detached autostarted broker to finish shutting down and unlink its socket
    // before `tmp` drops so no daemon lingers after the test exits.
    #[cfg(unix)]
    {
        let unlink_dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::path::Path::new(&auto_sock).exists() && std::time::Instant::now() < unlink_dl {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!std::path::Path::new(&auto_sock).exists(), "autostarted broker must unlink {auto_sock} on exit");
    }

    // `serve --socket <fresh>` with short APACK_TERMINAL_START_GRACE_MS exits cleanly on grace timeout!
    #[cfg(unix)]
    let grace_sock = tmp.path().join("p/cli-grace.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let grace_sock = format!(r"\\.\pipe\apack-v2-cli-grace-{}", std::process::id());
    let grace = Command::new(bin)
        .args(["serve", "--socket", &grace_sock, "--shards", "1"])
        .env(apack_os::transport::START_GRACE_ENV, "80")
        .output()
        .expect("spawn grace serve");
    assert!(grace.status.success(), "grace serve failed: {}", String::from_utf8_lossy(&grace.stderr));

    // `serve` with `APACK_TERMINAL_AUTH_KEY` enforces auth AND strips the secret from broker env
    // before spawning threads/shells (`L10`)!
    #[cfg(unix)]
    let auth_sock = tmp.path().join("p/cli-auth.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let auth_sock = format!(r"\\.\pipe\apack-v2-cli-auth-{}", std::process::id());
    let auth_secret = "pr6-super-secret-broker-key";
    let mut auth_srv = KillOnDrop::new(
        Command::new(bin)
            .args(["serve", "--socket", &auth_sock, "--shards", "1"])
            .env(apack_broker::config::AUTH_KEY_ENV, auth_secret)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn auth serve"),
    );
    let auth_cfg = AuthConfig::Required(apack_broker::config::derive_auth_secret(auth_secret.as_bytes()));
    let mut auth_client = None;
    let auth_dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < auth_dl {
        if let Ok(c) = BrokerClient::connect(&auth_sock, &auth_cfg, "cli-auth-client") {
            auth_client = Some(c);
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let mut auth_client = auth_client.expect("connect to authenticated serve subprocess");
    // Detached (`Stdio::null()` stdin) `serve` must ignore SIGHUP (`H11`) and keep serving clients.
    #[cfg(unix)]
    {
        let hup = Command::new("kill")
            .args(["-HUP", &auth_srv.inner_mut().id().to_string()])
            .status()
            .expect("send SIGHUP to detached serve");
        assert!(hup.success(), "kill -HUP failed");
        // Verify broker stays responsive after SIGHUP via an RPC roundtrip rather than a blind sleep.
        let _ = auth_client.list_sessions().expect("detached serve must keep serving after SIGHUP");
        assert!(
            auth_srv.inner_mut().try_wait().expect("try_wait after SIGHUP").is_none(),
            "detached serve died on SIGHUP!"
        );
    }
    let shell_spec = apack_proto::messages::SpawnSpec {
        argv: if cfg!(windows) {
            vec![
                String::from("cmd.exe"),
                String::from("/C"),
                String::from("echo KEY=[%APACK_TERMINAL_AUTH_KEY%]& ping -n 30 127.0.0.1 >nul"),
            ]
        } else {
            vec![
                String::from("/bin/sh"),
                String::from("-c"),
                String::from("printf 'KEY=[%s]\\r\\n' \"$APACK_TERMINAL_AUTH_KEY\"; exec sleep 30"),
            ]
        },
        cwd: None,
        env: Vec::new(),
        size: apack_proto::types::GridSize::new(80, 24).unwrap(),
        cell_px: apack_proto::types::CellPx { width: 8, height: 16 },
        scrollback_limit: 100,
        marks_key: None,
        resize_policy: apack_proto::types::ResizePolicy::LatestActive,
        record_dir: None,
        restore_from: None,
        image_files: false,
        kept: false,
    };
    let (auth_sid, _) = auth_client.spawn(shell_spec).unwrap();
    let expected_key = if cfg!(windows) { "KEY=[%APACK_TERMINAL_AUTH_KEY%]" } else { "KEY=[]" };
    assert_eq!(
        auth_client.wait(auth_sid, apack_proto::types::WaitCondition::Text(String::from(expected_key)), 5_000).unwrap(),
        apack_proto::types::WaitOutcome::Met
    );
    let _ = auth_client.kill(auth_sid);
    let _ = auth_client.send_fin();
    drop(auth_client);
    // `auth_srv` MUST auto-exit cleanly with status 0 once its sole client disconnects (tearing down
    // the session & unlinking its socket); `KillOnDrop` still guarantees cleanup on assertion panic.
    let auth_exit_dl = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut auth_status = None;
    while std::time::Instant::now() < auth_exit_dl {
        if let Some(st) = auth_srv.inner_mut().try_wait().expect("try_wait auth_srv") {
            auth_status = Some(st);
            auth_srv.disarm();
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let status = auth_status.expect("auth serve must auto-exit cleanly after sole client disconnects");
    assert!(status.success(), "auth serve exited with non-zero status: {status}");
    #[cfg(unix)]
    {
        let unlink_dl = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::path::Path::new(&auth_sock).exists() && std::time::Instant::now() < unlink_dl {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(!std::path::Path::new(&auth_sock).exists(), "auth serve must unlink {auth_sock} on exit");
    }
}

/// A pipeline such as `inspect | head` closes the pipe it reads from once it has seen enough.
#[test]
fn printing_to_a_reader_that_is_gone_ends_quietly() {
    let mut broker = held_broker("printing");
    for args in [&["--help"][..], &["version"], &["inspect", "--socket", &broker.sock, "--json"]] {
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(reader);
        let out = Command::new(env!("CARGO_BIN_EXE_apack-terminal"))
            .args(args)
            .stdout(writer)
            .stderr(Stdio::piped())
            .output()
            .expect("spawn apack-terminal");
        assert_eq!(String::from_utf8_lossy(&out.stderr), "", "{args:?}");
        assert!(out.status.success(), "{args:?}: {}", out.status);
    }
    broker.holder.send_fin().unwrap();
}

/// Any other failure to print is one, even with nothing left to report it to.
#[cfg(unix)]
#[test]
fn printing_that_fails_is_reported() {
    use std::io::Write as _;
    use std::os::fd::AsFd as _;
    let (_reader, writer) = std::io::pipe().expect("pipe");
    apack_os::pty::set_fd_nonblocking(writer.as_fd(), true).expect("set O_NONBLOCK");
    let mut filling = &writer;
    while filling.write(&[0]).is_ok() {}
    let print_to_full_pipe = |stderr: Stdio| {
        Command::new(env!("CARGO_BIN_EXE_apack-terminal"))
            .arg("--version")
            .stdout(writer.try_clone().expect("clone the pipe"))
            .stderr(stderr)
            .spawn()
            .and_then(Child::wait_with_output)
            .expect("run apack-terminal")
    };
    let told = print_to_full_pipe(Stdio::piped());
    assert_eq!(told.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&told.stderr).starts_with("apack-terminal: writing the output: "));
    let (reader, unread) = std::io::pipe().expect("pipe");
    drop(reader);
    assert_eq!(print_to_full_pipe(unread.into()).status.code(), Some(1));
}

/// A client whose SSH connection drops takes both ends of the proxy with it, and the broker has nothing to say
/// for as long as the client's `Wait` lasts.
#[cfg(unix)]
#[test]
fn a_proxy_ends_with_its_client_and_only_then() {
    use apack_proto::messages::{BrokerMsg, ClientMsg};
    use apack_proto::types::{StreamId, WaitCondition, WaitOutcome};
    let HeldBroker { mut holder, sock, _handle, _dir } = held_broker("vanished");
    let (session, _) = holder.spawn(shell_spec("sleep 1; echo LATER; exec sleep 30")).unwrap();
    let wait_for = |text: &str| {
        let mut proxy = proxy_to(&sock);
        let stdout = proxy.inner_mut().stdout.take().unwrap();
        let stdin = Closable(std::rc::Rc::new(std::cell::RefCell::new(proxy.inner_mut().stdin.take())));
        let transport = ChildDuplex(stdout, stdin.clone());
        let mut client = BrokerClient::handshake(transport, &AuthConfig::None, "vanishing").unwrap();
        let req = client.alloc_req_id();
        let condition = WaitCondition::Text(String::from(text));
        client.send_raw(StreamId::CONTROL, req, &ClientMsg::Wait { session, condition, timeout_ms: 60_000 }).unwrap();
        (proxy, client, stdin, req)
    };

    // One that has only stopped sending still reads its answer.
    let (answered, mut client, stdin, req) = wait_for("LATER");
    stdin.0.take();
    assert_eq!(client.wait_reply(req).unwrap(), BrokerMsg::Waited { outcome: WaitOutcome::Met });
    assert!(answered.wait_and_disarm().unwrap().success());

    let (mut vanished, client, stdin, _) = wait_for("NEVER");
    assert_eq!(holder.metrics().unwrap().connections, 2);
    drop((client, stdin));
    let status = exit_within(&mut vanished, std::time::Duration::from_secs(4));
    assert!(status.success(), "nobody is left to be told of an error: {status}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while holder.metrics().unwrap().connections != 1 {
        assert!(std::time::Instant::now() < deadline, "the broker still holds the connection");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// A client whose network broke comes back through a new proxy while the broker still holds its old
/// connection, a `Wait` pending on it. It gets its lease back, and the broker lets go of the old connection,
/// whose end does not touch the lease.
#[cfg(unix)]
#[test]
fn a_client_that_comes_back_takes_its_lease_from_the_connection_it_lost() {
    use apack_proto::messages::ClientMsg;
    use apack_proto::types::{LeaseGraceMs, LeaseKind, ResumeToken, SignalKind, SignalScope, StreamId, WaitCondition};
    let HeldBroker { holder, sock, _handle, _dir } = held_broker("comes-back");
    let kind = LeaseKind::BrokerGrace {
        grace_ms: LeaseGraceMs::new(300).unwrap(),
        resume_token: ResumeToken::new([7; 32]).unwrap(),
    };
    let connect = || {
        let mut proxy = proxy_to(&sock);
        let stdio = ChildDuplex(proxy.inner_mut().stdout.take().unwrap(), proxy.inner_mut().stdin.take().unwrap());
        (proxy, BrokerClient::handshake(stdio, &AuthConfig::None, "comes-back").unwrap())
    };
    let mut observer = BrokerClient::connect(&sock, &AuthConfig::None, "observer").unwrap();

    let (mut lost_proxy, mut lost) = connect();
    let (lease, resumed) = lost.acquire_lease(kind).unwrap();
    assert!(!resumed);
    drop(holder);
    let (session, _) = lost.spawn(shell_spec("exec sleep 30")).unwrap();
    let wait = ClientMsg::Wait { session, condition: WaitCondition::Text(String::from("NEVER")), timeout_ms: 60_000 };
    let req = lost.alloc_req_id();
    lost.send_raw(StreamId::CONTROL, req, &wait).unwrap();
    // Neither reads nor closes, as a connection whose network is gone.
    apack_os::signal::deliver_signal(lost_proxy.inner_mut().id(), SignalKind::Stop, SignalScope::Leader).unwrap();

    let (_proxy, mut back) = connect();
    assert_eq!(back.acquire_lease(kind).unwrap(), (lease, true));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
    while observer.metrics().unwrap().connections != 2 {
        assert!(std::time::Instant::now() < deadline, "the broker still holds the old connection");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    // Longer than the grace the old connection's end would have started.
    std::thread::sleep(std::time::Duration::from_millis(700));
    assert_eq!(observer.list_sessions().unwrap().len(), 1);
    drop(lost);
    drop(lost_proxy);

    drop(back);
    while !observer.list_sessions().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline + std::time::Duration::from_secs(4), "nothing holds it any more");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// A client cannot tell a broker that crashed from one that is done by the end of the output alone.
#[cfg(unix)]
#[test]
fn a_proxy_fails_when_its_broker_dies() {
    let tmp = tempdir().expect("tempdir");
    let sock = tmp.path().join("p/dies.sock").to_string_lossy().into_owned();
    let serve = KillOnDrop::new(
        Command::new(env!("CARGO_BIN_EXE_apack-terminal"))
            .args(["serve", "--socket", &sock, "--shards", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve"),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    // The broker ends with its last client, which is not to be the proxy's.
    let _other = loop {
        match BrokerClient::connect(&sock, &AuthConfig::None, "other") {
            Ok(client) => break client,
            Err(err) => assert!(std::time::Instant::now() < deadline, "the broker never answered: {err}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut proxy = proxy_to(&sock);
    let stdout = proxy.inner_mut().stdout.take().unwrap();
    let stdin = proxy.inner_mut().stdin.take().unwrap();
    let mut client = BrokerClient::handshake(ChildDuplex(stdout, stdin), &AuthConfig::None, "cut-off").unwrap();
    assert!(client.list_sessions().unwrap().is_empty());
    drop(serve);
    let status = exit_within(&mut proxy, std::time::Duration::from_secs(4));
    assert_eq!(status.code(), Some(1));
}

/// A broker of the test's own, which `holder` keeps up.
struct HeldBroker<C> {
    holder: C,
    sock: String,
    _handle: apack_broker::runtime::BrokerHandle,
    _dir: tempfile::TempDir,
}

fn held_broker(name: &str) -> HeldBroker<BrokerClient<impl std::io::Read + std::io::Write + use<>>> {
    let dir = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    let sock = dir.path().join(format!("p/{name}.sock")).to_string_lossy().into_owned();
    #[cfg(windows)]
    let sock = format!(r"\\.\pipe\apack-v2-cli-{name}-{}", std::process::id());
    let mut cfg = BrokerConfig::for_socket(&sock);
    cfg.shard_count = 1;
    let handle = BrokerServer::bind(cfg).unwrap().spawn().unwrap();
    let mut holder = BrokerClient::connect(&sock, &AuthConfig::None, "holder").unwrap();
    holder.acquire_lease(apack_proto::types::LeaseKind::BrokerImmediate).unwrap();
    HeldBroker { holder, sock, _handle: handle, _dir: dir }
}

/// The `stdin` of a child, which can be closed while something else writes to it.
#[cfg(unix)]
#[derive(Clone)]
struct Closable(std::rc::Rc<std::cell::RefCell<Option<std::process::ChildStdin>>>);

#[cfg(unix)]
impl std::io::Write for Closable {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.borrow_mut().as_mut().ok_or(std::io::ErrorKind::BrokenPipe)?.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn proxy_to(sock: &str) -> KillOnDrop {
    KillOnDrop::new(
        Command::new(env!("CARGO_BIN_EXE_apack-terminal"))
            .args(["proxy", "--socket", sock, "--no-autostart"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn apack-terminal proxy"),
    )
}

#[cfg(unix)]
fn exit_within(child: &mut KillOnDrop, limit: std::time::Duration) -> ExitStatus {
    let deadline = std::time::Instant::now() + limit;
    loop {
        if let Some(status) = child.inner_mut().try_wait().expect("try_wait") {
            child.disarm();
            return status;
        }
        assert!(std::time::Instant::now() < deadline, "still running after {limit:?}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn shell_spec(script: &str) -> apack_proto::messages::SpawnSpec {
    apack_proto::messages::SpawnSpec {
        argv: ["/bin/sh", "-c", script].map(String::from).to_vec(),
        cwd: None,
        env: Vec::new(),
        size: apack_proto::types::GridSize::new(80, 24).unwrap(),
        cell_px: apack_proto::types::CellPx { width: 8, height: 16 },
        scrollback_limit: 100,
        marks_key: None,
        resize_policy: apack_proto::types::ResizePolicy::LatestActive,
        record_dir: None,
        restore_from: None,
        image_files: false,
        kept: false,
    }
}

/// `serve` and `inspect` refuse an `APACK_TERMINAL_AUTH_KEY` that is set but empty, before binding or
/// connecting, rather than reading it as "no authentication".
#[test]
fn an_empty_auth_key_is_a_startup_error() {
    let bin = env!("CARGO_BIN_EXE_apack-terminal");
    let tmp = tempfile::tempdir().expect("tempdir");
    #[cfg(unix)]
    let sock = tmp.path().join("empty-key.sock").to_string_lossy().into_owned();
    #[cfg(windows)]
    let sock = format!(r"\\.\pipe\apack-v2-cli-empty-key-{}", tmp.path().file_name().unwrap().to_string_lossy());
    for args in [vec!["serve", "--socket", sock.as_str()], vec!["inspect", "--socket", sock.as_str()]] {
        let out = Command::new(bin)
            .args(&args)
            .env(apack_broker::config::AUTH_KEY_ENV, "")
            .stdin(Stdio::null())
            .output()
            .expect("spawn apack-terminal");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {stderr}");
        assert!(stderr.contains("APACK_TERMINAL_AUTH_KEY is set but empty"), "{args:?}: {stderr}");
    }
    #[cfg(unix)]
    assert!(!tmp.path().join("empty-key.sock").exists(), "a refused serve binds nothing");
}

/// A broker started by a program that ignores `SIGCHLD` inherits that through `exec`, and Linux would then
/// reap its shells before it could ask how they ended.
#[cfg(unix)]
#[test]
fn a_broker_started_with_sigchld_ignored_still_reports_how_a_shell_exited() {
    use apack_proto::messages::{BrokerMsg, SpawnSpec};
    use apack_proto::types::{CellPx, FrameCredit, GridSize, NonZeroStreamId, ResizePolicy, SubFlags};
    let tmp = tempdir().expect("tempdir");
    let sock = tmp.path().join("p/sigchld.sock").to_string_lossy().into_owned();
    let _serve = KillOnDrop::new(
        Command::new("/usr/bin/perl")
            .args(["-e", "$SIG{CHLD} = 'IGNORE'; exec @ARGV or die $!", env!("CARGO_BIN_EXE_apack-terminal")])
            .args(["serve", "--socket", &sock, "--shards", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve"),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut client = loop {
        match BrokerClient::connect(&sock, &AuthConfig::None, "sigchld") {
            Ok(client) => break client,
            Err(err) => assert!(std::time::Instant::now() < deadline, "the broker never answered: {err}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let spec = SpawnSpec {
        argv: ["/bin/sh", "-c", "sleep 0.5; exit 7"].map(String::from).to_vec(),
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
    let (session, _) = client.spawn(spec).unwrap();
    let stream = NonZeroStreamId::new(1).unwrap();
    let events = SubFlags::from_bits(SubFlags::EVENTS).unwrap();
    client.attach(session, stream, events, None, 0, FrameCredit { max_frames: 1, max_bytes: 65_536 }).unwrap();
    let ended = loop {
        if let BrokerMsg::Exited { exit_code, signal, .. } = client.recv_frame().unwrap().msg {
            break (exit_code, signal);
        }
    };
    assert_eq!(ended, (Some(7), None));
}

/// macOS starts a program with 256 descriptors, which some 75 recorded sessions use up. The broker takes more,
/// and its shells are given what it was started with: a program can expect a limit `select` has room for.
#[cfg(unix)]
#[test]
fn a_broker_started_with_few_descriptors_takes_more_and_gives_its_shells_the_few() {
    use apack_proto::types::{CellPx, GridSize, ResizePolicy, WaitCondition, WaitOutcome};
    let tmp = tempdir().expect("tempdir");
    let sock = tmp.path().join("p/descriptors.sock").to_string_lossy().into_owned();
    let _serve = KillOnDrop::new(
        Command::new("/bin/sh")
            .args(["-c", "ulimit -S -n 64 && exec \"$0\" \"$@\"", env!("CARGO_BIN_EXE_apack-terminal")])
            .args(["serve", "--socket", &sock, "--shards", "1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn serve"),
    );
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut client = loop {
        match BrokerClient::connect(&sock, &AuthConfig::None, "descriptors") {
            Ok(client) => break client,
            Err(err) => assert!(std::time::Instant::now() < deadline, "the broker never answered: {err}"),
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    // Each takes a descriptor of the broker's for as long as it is connected.
    let others: Vec<BrokerClient<_>> = (0..100)
        .map(|n| {
            BrokerClient::connect(&sock, &AuthConfig::None, "descriptors")
                .unwrap_or_else(|err| panic!("client {n} was not served: {err}"))
        })
        .collect();
    let (session, _) = client
        .spawn(apack_proto::messages::SpawnSpec {
            argv: ["/bin/sh", "-c", "echo \"LIMIT=[$(ulimit -S -n)]\"; exec sleep 30"].map(String::from).to_vec(),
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
        })
        .unwrap();
    let limit = WaitCondition::Text(String::from("LIMIT=[64]"));
    assert_eq!(client.wait(session, limit, 5_000).unwrap(), WaitOutcome::Met);
    drop(others);
}
