//! Dumb zero-sniff single-channel stdio-to-broker `proxy`.
//!
//! Replaces v1's 3-channel protocol-sniffing proxy with a single pure byte splicer:
//! - Zero framing inspection or message parsing.
//! - Retains up to [`PROXY_REPLAY_CAP`] (`1 MiB`) of client bytes written before the first byte
//!   arrives from the broker; if an idle broker exited right as the proxy connected, reconnects
//!   once (auto-starting a detached broker if requested) and replays all buffered bytes on a
//!   dedicated writer thread so the reader thread never deadlocks on full-duplex socket buffers.
//! - Writes the universal 4-byte [`apack_proto::FIN_FRAME`] (`[0, 0, 0, 0]`) on `stdin` EOF across
//!   every OS (Unix and Windows) without aborting the broker-to-stdout read half.
//! - Hangs up on the broker once nothing reads `stdout` any more, so a request that a client which is gone
//!   still waited for does not keep its connection, and its leases, alive. On Unix it notices that at once,
//!   elsewhere with the next thing the broker says.
//! - Fails if the broker's side ends before the client ended its own.

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use apack_os::transport::{
    DetachedChild, DetachedCommand, HELD_EXIT, connect_local_stream, let_go, spawn_detached,
    verify_peer_is_current_user,
};
use apack_proto::FIN_FRAME;
use interprocess::local_socket::Stream;

/// Maximum pre-first-response client bytes buffered for idle-broker exit race replay (`1 MiB`).
pub const PROXY_REPLAY_CAP: usize = 1_048_576;

const PROXY_BUF_BYTES: usize = 32_768;

/// Longest a client that no longer reads is waited for to end its input (`5 s`).
const GONE_CLIENT_GRACE: Duration = Duration::from_secs(5);

/// Maximum stderr bytes captured from an auto-started broker to surface startup failures (`4 KiB`).
const AUTOSTART_STDERR_CAP: usize = 4_096;

/// Maximum time spent waiting for an auto-started local broker to begin listening (`5 s`).
const AUTOSTART_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum autostart spawn attempts within [`AUTOSTART_TIMEOUT`] on `HELD_EXIT` or clean exit `0`.
const MAX_AUTOSTART_SPAWNS: usize = 10;

/// Base number of quick `connect_verified` polls after `HELD_EXIT` before re-spawning.
const HELD_CONNECT_POLLS: usize = 4;

/// Exponentially backed-off poll count (`4, 8, 16, 32, 64, 64, ...`) so `MAX_AUTOSTART_SPAWNS`
/// spans the full `AUTOSTART_TIMEOUT` (5 s) without starving late replacement binds (`H4`).
pub(crate) fn held_polls_for_spawn(spawns: usize) -> usize {
    let shift = spawns.saturating_sub(1).min(4);
    HELD_CONNECT_POLLS.saturating_mul(1usize << shift)
}

/// Bounded buffer capturing client bytes written before the broker sends its first response byte.
#[derive(Debug, Default)]
pub struct ReplayBuffer {
    bytes: Vec<u8>,
    overflowed: bool,
    cap: usize,
}

impl ReplayBuffer {
    /// Creates an empty replay buffer capped at `cap` bytes.
    pub fn new(cap: usize) -> Self {
        Self { bytes: Vec::new(), overflowed: false, cap }
    }

    /// Records `chunk` while below `cap`; once exceeded, marks `overflowed` and clears buffered memory.
    pub fn push(&mut self, chunk: &[u8]) {
        if self.overflowed {
            return;
        }
        if self.bytes.len().saturating_add(chunk.len()) > self.cap {
            self.overflowed = true;
            self.bytes.clear();
            self.bytes.shrink_to_fit();
            return;
        }
        self.bytes.extend_from_slice(chunk);
    }

    /// Returns `true` if the buffer exceeded its cap and can no longer safely replay.
    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    /// Returns the buffered replay bytes if still within cap and non-empty.
    pub fn replay_slice(&self) -> Option<&[u8]> {
        if self.overflowed || self.bytes.is_empty() { None } else { Some(&self.bytes) }
    }

    /// Takes ownership of all buffered replay bytes without copying, releasing buffer storage.
    pub fn take_bytes(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.bytes)
    }

    /// Releases buffered memory once the broker sends its first byte.
    pub fn clear(&mut self) {
        self.bytes.clear();
        self.bytes.shrink_to_fit();
    }
}

/// Connects to `socket_path`, verifying current-user ownership; if `autostart` is true and no
/// broker is listening, spawns a detached `apack-terminal serve --detached --socket <socket_path>` and retries.
pub fn connect_or_autostart(socket_path: &str, autostart: bool) -> io::Result<Stream> {
    connect_or_autostart_with(socket_path, autostart, AUTOSTART_TIMEOUT, |path| spawn_detached_broker(path).map(Some))
}

struct StderrCollector {
    buf: Arc<Mutex<Vec<u8>>>,
    handle: Option<thread::JoinHandle<()>>,
}

impl StderrCollector {
    fn spawn(mut stderr: Box<dyn Read + Send>) -> Option<Self> {
        let buf = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&buf);
        let handle = thread::Builder::new()
            .name(String::from("apack-proxy-stderr"))
            .spawn(move || {
                let mut chunk = [0u8; 512];
                while let Ok(n) = crate::read_retry_eintr(&mut stderr, &mut chunk) {
                    if n == 0 {
                        break;
                    }
                    let mut captured = writer.lock().unwrap_or_else(|e| e.into_inner());
                    let room = AUTOSTART_STDERR_CAP.saturating_sub(captured.len());
                    if room != 0 {
                        captured.extend_from_slice(&chunk[..n.min(room)]);
                    }
                }
            })
            .ok()?;
        Some(Self { buf, handle: Some(handle) })
    }

    fn snapshot(&self) -> String {
        let captured = self.buf.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&captured).trim().to_owned()
    }

    fn join_and_take(mut self) -> String {
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
        self.snapshot()
    }
}

pub(crate) fn reap_child_in_background(child: impl Into<DetachedChild>) {
    child.into().detach_and_reap();
}

/// Testable core of [`connect_or_autostart`] accepting a custom timeout and spawner closure.
pub(crate) fn connect_or_autostart_with<F>(
    socket_path: &str,
    autostart: bool,
    timeout: Duration,
    spawn_broker: F,
) -> io::Result<Stream>
where
    F: FnMut(&str) -> io::Result<Option<DetachedChild>>,
{
    connect_or_autostart_with_hook(socket_path, autostart, timeout, spawn_broker, |_| {})
}

pub(crate) fn connect_or_autostart_with_hook<F, H>(
    socket_path: &str,
    autostart: bool,
    timeout: Duration,
    mut spawn_broker: F,
    mut on_held_poll: H,
) -> io::Result<Stream>
where
    F: FnMut(&str) -> io::Result<Option<DetachedChild>>,
    H: FnMut(usize),
{
    match connect_verified(socket_path) {
        Ok(stream) => return Ok(stream),
        Err(err) if !autostart || err.kind() == io::ErrorKind::PermissionDenied => return Err(err),
        Err(_) => {}
    }

    let mut spawns = 1usize;
    let mut child: Option<DetachedChild> = spawn_broker(socket_path)?;
    let mut stderr_collector = child.as_mut().and_then(DetachedChild::take_stderr).and_then(StderrCollector::spawn);
    let mut needs_respawn = false;
    let mut held_polls_left = 0usize;
    let started = Instant::now();
    let backoff = Duration::from_millis(15);
    loop {
        match connect_verified(socket_path) {
            Ok(stream) => {
                if let Some(c) = child.take() {
                    reap_child_in_background(c);
                }
                return Ok(stream);
            }
            Err(err) => {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    if let Some(c) = child.take() {
                        reap_child_in_background(c);
                    }
                    return Err(err);
                }
                if started.elapsed() >= timeout {
                    let exited = if let Some(mut c) = child.take() {
                        if c.try_wait().ok().flatten().is_some() {
                            true
                        } else {
                            reap_child_in_background(c);
                            false
                        }
                    } else {
                        false
                    };
                    let detail = stderr_collector
                        .take()
                        .map(|sc| if exited { sc.join_and_take() } else { sc.snapshot() })
                        .filter(|s| !s.is_empty());
                    return Err(match detail {
                        Some(msg) => io::Error::new(err.kind(), format!("{err}: {msg}")),
                        None => err,
                    });
                }
                if let Some(c) = child.as_mut()
                    && let Ok(Some(status)) = c.try_wait()
                {
                    child = None;
                    if status.code() == Some(HELD_EXIT) {
                        // Another concurrent proxy won the bind race (or an exiting broker is
                        // finishing teardown); poll with exponential backoff before re-spawning so
                        // retries span the entire `AUTOSTART_TIMEOUT` without exhausting the cap.
                        needs_respawn = true;
                        held_polls_left = held_polls_for_spawn(spawns);
                        continue;
                    }
                    if status.success() {
                        // Spawned broker exited cleanly (e.g., idle race) before we connected.
                        needs_respawn = true;
                        held_polls_left = 0;
                        continue;
                    }
                    let detail = stderr_collector
                        .take()
                        .map(StderrCollector::join_and_take)
                        .filter(|s| !s.is_empty())
                        .map_or_else(String::new, |s| format!(": {s}"));
                    return Err(io::Error::other(format!("autostarted broker exited with {status}{detail}")));
                }
                if needs_respawn {
                    if held_polls_left > 0 {
                        held_polls_left -= 1;
                        on_held_poll(held_polls_left);
                    } else if spawns < MAX_AUTOSTART_SPAWNS {
                        spawns += 1;
                        needs_respawn = false;
                        child = spawn_broker(socket_path)?;
                        stderr_collector =
                            child.as_mut().and_then(DetachedChild::take_stderr).and_then(StderrCollector::spawn);
                        continue;
                    }
                }
                thread::sleep(backoff);
            }
        }
    }
}

fn connect_verified(socket_path: &str) -> io::Result<Stream> {
    let stream = connect_local_stream(socket_path)?;
    if !verify_peer_is_current_user(&stream)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker endpoint is not owned by the current user",
        ));
    }
    Ok(stream)
}

fn spawn_detached_broker(socket_path: &str) -> io::Result<DetachedChild> {
    let exe = std::env::current_exe()?;
    let mut cmd = DetachedCommand::new(exe);
    cmd.args(["serve", "--detached", "--socket", socket_path]).capture_stderr(true);
    spawn_detached(&cmd)
}

/// Runs the dumb single-channel stdio proxy connected to `socket_path`.
pub fn run_stdio_proxy(socket_path: &str, autostart: bool) -> io::Result<()> {
    run_proxy_watching(io::stdin(), io::stdout(), wait_until_stdout_unread, || {
        connect_or_autostart(socket_path, autostart)
    })
}

/// Blocks until nothing reads standard output any more, or fails where the system does not tell.
fn wait_until_stdout_unread() -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd as _;
        apack_os::unread::wait_until_unread(io::stdout().as_fd())
    }
    #[cfg(not(unix))]
    {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Returns whether the proxy writer thread should still buffer client bytes for a pre-response
/// reconnect replay (and tolerate broken-pipe on the initial broker link).
pub(crate) fn should_buffer_replay(saw_broker_byte: bool, reconnected: bool) -> bool {
    !saw_broker_byte && !reconnected
}

/// Returns whether the proxy should attempt its single pre-first-response reconnect after `stream1`
/// hits EOF.
pub(crate) fn should_reconnect_proxy(
    first_read_eof: bool,
    overflowed: bool,
    stdin_eof: bool,
    has_replay: bool,
) -> bool {
    first_read_eof && !overflowed && (!stdin_eof || has_replay)
}

/// Returns whether the replay writer thread should follow replayed client bytes with `FIN_FRAME`.
pub(crate) fn should_send_replay_fin(write_ok: bool, already_eof: bool, cancelled: bool) -> bool {
    write_ok && already_eof && !cancelled
}

/// Marks the first broker byte observed and clears the replay buffer once without locking on later chunks.
pub(crate) fn mark_broker_byte_and_clear_replay(saw_broker_byte: &AtomicBool, replay: &Mutex<ActiveLink>) -> bool {
    if !saw_broker_byte.swap(true, Ordering::AcqRel) {
        replay.lock().unwrap_or_else(|e| e.into_inner()).replay.clear();
        true
    } else {
        false
    }
}

pub(crate) struct ActiveLink {
    /// The connection to the broker: the first, or the second from the moment it is made.
    pub(crate) stream: Arc<Stream>,
    pub(crate) replay: ReplayBuffer,
    pub(crate) stdin_eof: bool,
    pub(crate) reconnected: bool,
    pub(crate) replaying: bool,
    /// Set once the `FIN` for `stdin` EOF was written.
    pub(crate) fin_sent: bool,
    /// Set, and `stream` hung up on, once the client is gone ([`end_for_gone_client`]).
    pub(crate) client_gone: bool,
    /// The last bytes the client sent.
    pub(crate) client_tail: ClientTail,
}

/// The last four bytes a client sent, which tell whether it has ended its side with a `FIN` of its own:
/// the proxy reads no message, so one that happens to end in four zero bytes counts as a `FIN` too.
#[derive(Debug, Default)]
pub(crate) struct ClientTail(Vec<u8>);

impl ClientTail {
    pub(crate) fn push(&mut self, sent: &[u8]) {
        self.0.extend_from_slice(&sent[sent.len().saturating_sub(FIN_FRAME.len())..]);
        self.0.drain(..self.0.len().saturating_sub(FIN_FRAME.len()));
    }

    pub(crate) fn is_fin(&self) -> bool {
        self.0 == FIN_FRAME
    }
}

/// What the end of the broker's side means for the proxy. `read` is how reading it ended.
///
/// Once the client sent its own `FIN`, any end is the expected one: the broker may close before it has read
/// the second `FIN` that follows on `stdin` EOF, which resets the connection. Otherwise the end of `stdin`
/// makes an orderly close the expected one. Anything else cuts the client off.
pub(crate) fn broker_end(read: io::Result<()>, client_fin: bool, stdin_eof: bool) -> io::Result<()> {
    match read {
        _ if client_fin => Ok(()),
        Err(err) => Err(io::Error::new(err.kind(), format!("lost the broker: {err}"))),
        Ok(()) if stdin_eof => Ok(()),
        Ok(()) => Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the broker closed the connection")),
    }
}

/// Copies what the broker sends to `output` until the broker's side ends, and returns how that ended. Fails
/// if `output` does.
fn forward_broker_bytes(
    mut broker: &Stream,
    output: &mut impl Write,
    mut on_bytes: impl FnMut(),
) -> io::Result<io::Result<()>> {
    let mut buf = [0u8; PROXY_BUF_BYTES];
    loop {
        match crate::read_retry_eintr(&mut broker, &mut buf) {
            Ok(0) => return Ok(Ok(())),
            Err(err) => return Ok(Err(err)),
            Ok(n) => {
                on_bytes();
                output.write_all(&buf[..n])?;
                output.flush()?;
            }
        }
    }
}

/// Hangs up on the broker for a client that no longer reads the proxy's output. What it sent before it went
/// is still forwarded, which takes until `stdin` ends or, if something else holds that open, for `grace`.
pub(crate) fn end_for_gone_client(link: &(Mutex<ActiveLink>, Condvar), grace: Duration) {
    let (lock, cond) = link;
    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
    let (mut guard, _) =
        cond.wait_timeout_while(guard, grace, |l| l.replaying || !l.fin_sent).unwrap_or_else(|e| e.into_inner());
    guard.client_gone = true;
    let _ = let_go(&guard.stream, || {});
}

/// Runs the zero-sniff single-channel byte proxy over arbitrary `stdin`/`stdout` streams, using
/// `connect` to establish the broker link (and retrying once with non-blocking off-reader replay
/// if the broker exits before emitting its first byte).
pub fn run_proxy_over<R, W, F>(input: R, output: W, connect: F) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write + Send,
    F: FnMut() -> io::Result<Stream>,
{
    run_proxy_watching(input, output, || Err(io::ErrorKind::Unsupported.into()), connect)
}

/// [`run_proxy_over`] for an `output` that can be watched: `wait_until_unread` blocks until nothing reads it
/// any more, or fails if it cannot tell. A client that is gone ends the proxy without an error: nobody is
/// left to be told of one.
pub(crate) fn run_proxy_watching<R, W, U, F>(
    mut input: R,
    mut output: W,
    wait_until_unread: U,
    mut connect: F,
) -> io::Result<()>
where
    R: Read + Send + 'static,
    W: Write + Send,
    U: FnOnce() -> io::Result<()> + Send + 'static,
    F: FnMut() -> io::Result<Stream>,
{
    let stream1 = Arc::new(connect()?);
    let link = Arc::new((
        Mutex::new(ActiveLink {
            stream: Arc::clone(&stream1),
            replay: ReplayBuffer::new(PROXY_REPLAY_CAP),
            stdin_eof: false,
            reconnected: false,
            replaying: false,
            fin_sent: false,
            client_gone: false,
            client_tail: ClientTail::default(),
        }),
        Condvar::new(),
    ));
    // Holds no link: watching may outlast the proxy.
    let watched_link = Arc::downgrade(&link);
    thread::spawn(move || {
        if wait_until_unread().is_ok()
            && let Some(link) = watched_link.upgrade()
        {
            end_for_gone_client(&link, GONE_CLIENT_GRACE);
        }
    });
    let saw_broker_byte = Arc::new(AtomicBool::new(false));
    let sent_client_byte = Arc::new(AtomicBool::new(false));

    let writer_link = Arc::clone(&link);
    let writer_saw = Arc::clone(&saw_broker_byte);
    let writer_sent = Arc::clone(&sent_client_byte);

    let to_broker = thread::spawn(move || -> io::Result<()> {
        let mut buf = [0u8; PROXY_BUF_BYTES];
        loop {
            match crate::read_retry_eintr(&mut input, &mut buf) {
                Ok(0) | Err(_) => {
                    let current = {
                        let (lock, cond) = &*writer_link;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while guard.replaying {
                            guard = cond.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                        guard.stdin_eof = true;
                        Arc::clone(&guard.stream)
                    };
                    let mut tx: &Stream = &current;
                    let _ = tx.write_all(&FIN_FRAME);
                    let (lock, cond) = &*writer_link;
                    lock.lock().unwrap_or_else(|e| e.into_inner()).fin_sent = true;
                    cond.notify_all();
                    return Ok(());
                }
                Ok(n) => {
                    writer_sent.store(true, Ordering::Release);
                    let current = {
                        let (lock, cond) = &*writer_link;
                        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                        while guard.replaying {
                            guard = cond.wait(guard).unwrap_or_else(|e| e.into_inner());
                        }
                        if should_buffer_replay(writer_saw.load(Ordering::Acquire), guard.reconnected) {
                            guard.replay.push(&buf[..n]);
                        }
                        guard.client_tail.push(&buf[..n]);
                        Arc::clone(&guard.stream)
                    };
                    let mut tx: &Stream = &current;
                    let _ = tx.write_all(&buf[..n]);
                }
            }
        }
    });

    // Forward broker -> stdout on the initial connection.
    let forwarded = forward_broker_bytes(&stream1, &mut output, || {
        mark_broker_byte_and_clear_replay(&saw_broker_byte, &link.0);
    });
    let mut broker_ended = match forwarded {
        Ok(ended) => ended,
        Err(err) => return output_failed(&link, err),
    };
    let first_read_eof = !saw_broker_byte.load(Ordering::Acquire);

    // If the broker closed before sending a single byte AND replay hasn't overflowed, reconnect
    // FIRST, take the replay snapshot under `link` (zero I/O under lock), hand the write to a
    // dedicated replay writer thread, and immediately resume reading `stream2` so full-duplex
    // responses can never deadlock behind a large (up to 1 MiB) replay write.
    let (should_reconnect, overflowed_before_eof) = {
        let guard = link.0.lock().unwrap_or_else(|e| e.into_inner());
        if guard.client_gone {
            return Ok(());
        }
        let overflowed = first_read_eof && guard.replay.is_overflowed();
        let reconnect = should_reconnect_proxy(
            first_read_eof,
            guard.replay.is_overflowed(),
            guard.stdin_eof,
            guard.replay.replay_slice().is_some(),
        );
        (reconnect, overflowed)
    };
    if overflowed_before_eof {
        return Err(io::Error::new(
            io::ErrorKind::BrokenPipe,
            "proxy replay buffer overflowed before broker responded",
        ));
    }

    if should_reconnect {
        let stream2 = Arc::new(connect()?);
        let (replay_bytes, already_eof) = {
            let mut guard = link.0.lock().unwrap_or_else(|e| e.into_inner());
            if guard.client_gone {
                return Ok(());
            }
            if guard.replay.is_overflowed() {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "proxy replay buffer overflowed while reconnecting",
                ));
            }
            let bytes = guard.replay.take_bytes();
            let eof = guard.stdin_eof;
            guard.replaying = true;
            guard.stream = Arc::clone(&stream2);
            (bytes, eof)
        };

        let replay_cancel = Arc::new(AtomicBool::new(false));
        let replay_stream = Arc::clone(&stream2);
        let replay_link = Arc::clone(&link);
        let replay_cancel_w = Arc::clone(&replay_cancel);
        let replay_writer = match thread::Builder::new().name(String::from("apack-proxy-replay")).spawn(move || {
            if !replay_cancel_w.load(Ordering::Acquire) {
                let mut tx2: &Stream = &replay_stream;
                let write_ok = tx2.write_all(&replay_bytes).is_ok();
                if should_send_replay_fin(write_ok, already_eof, replay_cancel_w.load(Ordering::Acquire)) {
                    let _ = tx2.write_all(&FIN_FRAME);
                }
            }
            let (lock, cond) = &*replay_link;
            let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.reconnected = true;
            guard.replaying = false;
            cond.notify_all();
        }) {
            Ok(h) => h,
            Err(err) => {
                let (lock, cond) = &*link;
                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                guard.replaying = false;
                cond.notify_all();
                return Err(err);
            }
        };

        let forwarded = forward_broker_bytes(&stream2, &mut output, || saw_broker_byte.store(true, Ordering::Release));
        broker_ended = match forwarded {
            Ok(ended) => ended,
            Err(err) => return output_failed(&link, err),
        };
        replay_cancel.store(true, Ordering::Release);
        let _ = let_go(&stream2, || {
            let _ = replay_writer.join();
        });
    }

    let _ = output.flush();
    // Only join `to_broker` if stdin already hit EOF; if the broker closed first (e.g., auth error
    // over SSH), return immediately so stdout closes without deadlocking in blocking stdin.read().
    let (client_gone, stdin_eof, client_fin) = {
        let guard = link.0.lock().unwrap_or_else(|e| e.into_inner());
        (guard.client_gone, guard.stdin_eof, guard.client_tail.is_fin())
    };
    if client_gone {
        return Ok(());
    }
    if stdin_eof {
        let _ = to_broker.join();
    }
    if broker_never_answered(sent_client_byte.load(Ordering::Acquire), saw_broker_byte.load(Ordering::Acquire)) {
        return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "the broker closed without answering"));
    }
    broker_end(broker_ended, client_fin, stdin_eof)
}

/// What a failed write to the proxy's output makes of it: a closed pipe is a client that is gone, anything
/// else is reported.
fn output_failed(link: &(Mutex<ActiveLink>, Condvar), err: io::Error) -> io::Result<()> {
    if err.kind() == io::ErrorKind::BrokenPipe {
        end_for_gone_client(link, GONE_CLIENT_GRACE);
        return Ok(());
    }
    let _ = let_go(&link.0.lock().unwrap_or_else(|e| e.into_inner()).stream, || {});
    Err(err)
}

/// Returns `true` when the client sent the broker something and the broker closed without sending a
/// single byte back: a failure the proxy must report with a non-zero exit, as v1 did.
pub(crate) fn broker_never_answered(sent_client_byte: bool, saw_broker_byte: bool) -> bool {
    sent_client_byte && !saw_broker_byte
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Instant;

    use interprocess::local_socket::traits::Listener as _;

    use super::*;

    /// A `stdin` whose bytes a test sends, and which ends when the test drops the sender.
    struct Sent(Receiver<Vec<u8>>);

    impl Read for Sent {
        fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
            let bytes = self.0.recv().unwrap_or_default();
            out[..bytes.len()].copy_from_slice(&bytes);
            Ok(bytes.len())
        }
    }

    /// A `stdout` whose every write fails.
    struct Failing(io::ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A running proxy with a test at each of its ends.
    struct Running {
        _dir: tempfile::TempDir,
        broker: Stream,
        stdin: Sender<Vec<u8>>,
        /// Sending on this says that nothing reads `stdout` any more.
        unread: Sender<()>,
        ended: Receiver<io::Result<()>>,
    }

    fn start(output: impl Write + Send + 'static) -> Running {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::tests::unique_endpoint(dir.path(), "proxy");
        #[cfg(unix)]
        apack_os::transport::ensure_private_directory(&path).unwrap();
        let listener = apack_os::transport::bind_local_listener(&path).unwrap();
        let (stdin, input) = channel();
        let (unread, told) = channel();
        let (end, ended) = channel();
        thread::spawn(move || {
            let wait_until_unread = move || told.recv().map_err(io::Error::other);
            let result = run_proxy_watching(Sent(input), output, wait_until_unread, || connect_local_stream(&path));
            let _ = end.send(result);
        });
        Running { _dir: dir, broker: listener.accept().unwrap(), stdin, unread, ended }
    }

    impl Running {
        fn read_exactly(&self, expected: &[u8]) {
            let mut got = vec![0u8; expected.len()];
            (&self.broker).read_exact(&mut got).unwrap();
            assert_eq!(got, expected);
        }

        fn at_eof(&self) -> bool {
            matches!(crate::read_retry_eintr(&mut &self.broker, &mut [0u8; 1]), Ok(0))
        }

        fn end(&self) -> io::Result<()> {
            self.ended.recv_timeout(Duration::from_secs(4)).expect("the proxy ends")
        }
    }

    /// The runner reads what a test prints, so the wait is not over, unless the system has none to offer.
    #[test]
    fn an_output_that_is_read_is_not_taken_for_unread() {
        let (tx, rx) = channel();
        std::thread::spawn(move || tx.send(wait_until_stdout_unread()));
        assert!(!matches!(rx.recv_timeout(std::time::Duration::from_millis(200)), Ok(Ok(()))));
    }

    /// A client that waits for an answer and is gone, as when its SSH connection drops: the broker gets what it
    /// had sent, its `FIN`, and then the end of the connection, though neither side writes another byte.
    #[test]
    fn a_client_that_is_gone_is_hung_up_on_while_nothing_is_written() {
        let proxy = start(io::sink());
        proxy.stdin.send(b"a long wait".to_vec()).unwrap();
        proxy.read_exactly(b"a long wait");
        proxy.unread.send(()).unwrap();
        assert!(proxy.ended.recv_timeout(Duration::from_millis(100)).is_err(), "the client may still be sending");
        proxy.stdin.send(b"its last words".to_vec()).unwrap();
        let Running { _dir, broker, stdin, unread, ended } = proxy;
        drop(stdin);
        let proxy = Running { _dir, broker, stdin: channel().0, unread, ended };
        proxy.read_exactly(b"its last words");
        proxy.read_exactly(&FIN_FRAME);
        assert!(proxy.at_eof());
        proxy.end().expect("nobody is left to be told of an error");
    }

    /// Whatever else holds `stdin` open does not keep a client that no longer reads connected.
    #[test]
    fn a_client_that_is_gone_is_waited_for_only_so_long() {
        let dir = tempfile::tempdir().unwrap();
        let path = crate::tests::unique_endpoint(dir.path(), "gone");
        #[cfg(unix)]
        apack_os::transport::ensure_private_directory(&path).unwrap();
        let listener = apack_os::transport::bind_local_listener(&path).unwrap();
        let state = |replaying, fin_sent| {
            let link = ActiveLink {
                stream: Arc::new(connect_local_stream(&path).unwrap()),
                replay: ReplayBuffer::new(8),
                stdin_eof: fin_sent,
                reconnected: false,
                replaying,
                fin_sent,
                client_gone: false,
                client_tail: ClientTail::default(),
            };
            ((Mutex::new(link), Condvar::new()), listener.accept().unwrap())
        };
        for (replaying, fin_sent, waits) in
            [(false, false, true), (true, true, true), (true, false, true), (false, true, false)]
        {
            let (link, broker) = state(replaying, fin_sent);
            let grace = Duration::from_millis(if waits { 100 } else { 60_000 });
            let started = Instant::now();
            end_for_gone_client(&link, grace);
            assert_eq!(started.elapsed() >= Duration::from_millis(100), waits, "{replaying} {fin_sent}");
            assert!(link.0.lock().unwrap().client_gone);
            #[cfg(unix)]
            assert!(matches!((&broker).read(&mut [0u8; 1]), Ok(0)), "hung up on");
            drop(broker);
        }
    }

    #[test]
    fn a_closed_output_ends_the_proxy_quietly_and_a_broken_one_does_not() {
        let gone = start(Failing(io::ErrorKind::BrokenPipe));
        (&gone.broker).write_all(b"news").unwrap();
        let Running { _dir, broker, stdin, unread: _unread, ended } = gone;
        drop(stdin);
        ended.recv_timeout(Duration::from_secs(4)).expect("the proxy ends").expect("quietly");
        drop(broker);

        let full = start(Failing(io::ErrorKind::StorageFull));
        (&full.broker).write_all(b"news").unwrap();
        assert_eq!(full.end().unwrap_err().kind(), io::ErrorKind::StorageFull);
    }

    #[test]
    fn a_broker_that_closes_on_a_client_that_is_not_done_fails_the_proxy() {
        let cut_off = start(io::sink());
        cut_off.stdin.send(b"hello".to_vec()).unwrap();
        cut_off.read_exactly(b"hello");
        (&cut_off.broker).write_all(b"welcome").unwrap();
        let Running { _dir, broker, stdin: _stdin, unread: _unread, ended } = cut_off;
        drop(broker);
        let err = ended.recv_timeout(Duration::from_secs(4)).expect("the proxy ends").unwrap_err();
        assert_eq!(err.to_string(), "the broker closed the connection");

        let finished = start(io::sink());
        finished.stdin.send([b"bye".as_slice(), &FIN_FRAME].concat()).unwrap();
        finished.read_exactly(b"bye");
        finished.read_exactly(&FIN_FRAME);
        (&finished.broker).write_all(b"goodbye").unwrap();
        let Running { _dir, broker, stdin: _stdin, unread: _unread, ended } = finished;
        drop(broker);
        ended.recv_timeout(Duration::from_secs(4)).expect("the proxy ends").expect("the client ended its side");
    }

    #[test]
    fn the_end_of_the_broker_is_judged_by_what_the_client_ended() {
        let lost = || Err(io::Error::new(io::ErrorKind::ConnectionReset, "reset"));
        for (client_fin, stdin_eof, close_fails, loss_fails) in [
            (false, false, true, true),
            (false, true, false, true),
            (true, false, false, false),
            (true, true, false, false),
        ] {
            assert_eq!(broker_end(Ok(()), client_fin, stdin_eof).is_err(), close_fails, "{client_fin} {stdin_eof}");
            assert_eq!(broker_end(lost(), client_fin, stdin_eof).is_err(), loss_fails, "{client_fin} {stdin_eof}");
        }
        assert_eq!(broker_end(lost(), false, true).unwrap_err().to_string(), "lost the broker: reset");
    }

    #[test]
    fn a_fin_is_recognised_however_it_was_split() {
        for (pieces, fin) in [
            (&[&b"abc\0\0\0\0"[..]][..], true),
            (&[b"abc\0\0", b"\0\0"], true),
            (&[b"\0", b"\0", b"\0", b"\0"], true),
            (&[b"\0\0\0"], false),
            (&[b"\0\0\0\0", b"x"], false),
            (&[b"x\0\0\0"], false),
            (&[], false),
        ] {
            let mut tail = ClientTail::default();
            for piece in pieces {
                tail.push(piece);
                assert!(tail.0.len() <= FIN_FRAME.len());
            }
            assert_eq!(tail.is_fin(), fin, "{pieces:?}");
        }
    }
}
