//! Windows named-pipe transport edge (`#[cfg(windows)]`-only; mutated on Windows CI).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use apack_core::broker::{CloseReason, StreamAttachmentId};
use apack_core::flow::QueuedMessage;
use apack_core::lease::ConnId;
use apack_os::transport::{Listener, hang_up, let_go};
use apack_proto::messages::BrokerMsg;
use apack_proto::types::{NonZeroStreamId, RequestId, StreamId};
use interprocess::local_socket::Stream;
use interprocess::local_socket::traits::Listener as _;

use crate::transport_loop::{ClosingDeadline, ConnState, MAX_CONNECTIONS, ReactorState, can_accept_pre_auth_conn};
use crate::{fill_random, now_monotonic_ms};

const WIN_CONN_READ_BUF_BYTES: usize = 32_768;

/// Small per-connection in-flight window so backpressure stays inside `BrokerCore`'s 16 MiB
/// priority-scheduled `OutboundQueue` and never blocks the single-threaded Control Reactor.
const WIN_WRITE_WINDOW: usize = 8;

/// Bytes a writer thread hands the pipe at once (`8 KiB`). A pipe write returns only when all of it was
/// read, so this is how finely a closing connection's progress shows.
const WIN_WRITE_PIECE: usize = 8_192;

/// Bounded capacity for Windows transport events sent from pipe threads to the Control Reactor.
pub(crate) const WIN_EVENT_CHANNEL_CAP: usize = 256;

/// Maximum Windows transport events drained per reactor turn before yielding to shard events & timers.
pub(crate) const MAX_WIN_EVENTS_PER_TURN: usize = 64;

/// Message sent to a Windows per-connection named-pipe writer thread.
pub(crate) enum WinWriteMsg {
    /// Complete wire-encoded frame bytes.
    Bytes(Vec<u8>),
    /// Flush and gracefully release the named pipe without aborting client reads.
    CloseGraceful,
}

/// Transport event bridged from Windows named-pipe threads into the single-threaded reactor.
pub(crate) enum WinTransportEvent {
    /// Newly accepted client connection (admitted by the pipe DACL).
    Accepted(Stream),
    /// Raw bytes read from `ConnId`.
    Bytes(ConnId, Vec<u8>),
    /// Writer thread drained a chunk and freed a `WIN_WRITE_WINDOW` slot for `ConnId`.
    WriteReady(ConnId),
    /// Connection reached EOF or read/write error.
    Closed(ConnId),
}

/// Per-connection Windows pipe write/close handles held by the Control Reactor.
pub(crate) struct WinConnHandle {
    pub(crate) tx: mpsc::SyncSender<WinWriteMsg>,
    pub(crate) pending_chunk: Option<Vec<u8>>,
    pub(crate) writer_done: Arc<AtomicBool>,
    /// Set by the writer thread whenever the peer read a piece ([`WIN_WRITE_PIECE`]).
    pub(crate) progressed: Arc<AtomicBool>,
    pub(crate) close_abrupt: Arc<dyn Fn() + Send + Sync>,
}

/// A closing Windows connection draining its final replies with a bounded wall-clock deadline so a
/// stalled peer can never leak reader/writer threads or pipe handles.
pub(crate) struct DrainingWinConn {
    pub(crate) win: WinConnHandle,
    pub(crate) tail_chunks: VecDeque<Vec<u8>>,
    pub(crate) close_sent: bool,
    pub(crate) deadline: ClosingDeadline,
}

/// Returns `true` when a newly accepted Windows named-pipe connection satisfies shutdown,
/// total-connection, and pre-auth connection-capacity checks.
pub(crate) fn can_accept_win_conn(shutting_down: bool, active_conns: usize, pre_auth_conns: usize) -> bool {
    !shutting_down && active_conns < MAX_CONNECTIONS && can_accept_pre_auth_conn(pre_auth_conns)
}

/// Returns `true` when a bounded Windows write flush hit its per-turn frame cap with more outbound
/// data still waiting so the reactor re-arms `WriteReady` for the next turn.
pub(crate) fn win_write_needs_reschedule(hit_cap: bool, has_pending: bool, has_outbound: bool) -> bool {
    hit_cap && (has_pending || has_outbound)
}

/// Returns `true` when closing a Windows named-pipe connection should flush gracefully (`let_go`)
/// rather than abruptly cancelling I/O (`hang_up`).
pub(crate) fn is_graceful_win_close(reason: CloseReason, has_final_error: bool) -> bool {
    matches!(reason, CloseReason::ClientFin) || has_final_error
}

/// Attempts a non-blocking push of encoded frame bytes to a Windows pipe writer channel.
/// Returns `Ok(true)` if queued, `Ok(false)` if the bounded window is full (parking `bytes` in
/// `pending` for retry on `WriteReady`), or `Err(())` if the writer thread has disconnected.
pub(crate) fn try_push_win_write(
    tx: &mpsc::SyncSender<WinWriteMsg>,
    pending: &mut Option<Vec<u8>>,
    bytes: Vec<u8>,
) -> Result<bool, ()> {
    match tx.try_send(WinWriteMsg::Bytes(bytes)) {
        Ok(()) => Ok(true),
        Err(mpsc::TrySendError::Full(WinWriteMsg::Bytes(buf))) => {
            *pending = Some(buf);
            Ok(false)
        }
        Err(_) => Err(()),
    }
}

/// Drains up to `limit` queued Windows transport events, then probes one additional event so the
/// caller knows whether more remain (`true` -> spin immediately on the next turn without sleeping).
pub(crate) fn drain_win_events_bounded<T>(rx: &mpsc::Receiver<T>, limit: usize, mut handle: impl FnMut(T)) -> bool {
    for _ in 0..limit {
        match rx.try_recv() {
            Ok(ev) => handle(ev),
            Err(_) => return false,
        }
    }
    match rx.try_recv() {
        Ok(ev) => {
            handle(ev);
            true
        }
        Err(_) => false,
    }
}

/// Abruptly closes every draining Windows connection during broker shutdown.
pub(crate) fn abort_draining_win_conns(draining: &mut HashMap<ConnId, DrainingWinConn>) {
    for (_, d) in draining.drain() {
        (d.win.close_abrupt)();
    }
}

/// Clamps the reactor wait duration to zero when a turn hit the Windows transport event cap.
pub(crate) fn clamp_win_wait(wait_for: Option<Duration>, hit_cap: bool) -> Option<Duration> {
    if hit_cap { Some(Duration::ZERO) } else { wait_for }
}

/// Waits on the Windows reactor condvar until signalled or `wait_for` (`None`: for ever) elapses.
pub(crate) fn wait_for_win_wake(win_cond: &(Mutex<bool>, Condvar), wait_for: Option<Duration>) {
    let (lock, cv) = win_cond;
    let mut woken = lock.lock().unwrap_or_else(|e| e.into_inner());
    if !*woken {
        woken = match wait_for {
            Some(wait_for) => cv.wait_timeout(woken, wait_for).unwrap_or_else(|e| e.into_inner()).0,
            None => cv.wait_while(woken, |woken| !*woken).unwrap_or_else(|e| e.into_inner()),
        };
    }
    *woken = false;
}

/// Drops the broker's `Arc<Listener>`, wakes the parked accept thread with a single probe connect
/// kept open across `handle.join()` (preventing `interprocess`'s `ERROR_NO_DATA` retry loop when
/// the probe connects before `ConnectNamedPipe`, without re-connecting into `ERROR_PIPE_BUSY` or
/// sleeping on a condvar), and joins the accept thread cleanly. Idempotent.
pub(crate) fn release_win_listener(
    win_listener: &mut Option<Arc<Listener>>,
    win_accept_thread: &mut Option<JoinHandle<()>>,
    socket_path: &str,
) {
    drop(win_listener.take());
    let Some(handle) = win_accept_thread.take() else {
        return;
    };
    let probe = (!handle.is_finished()).then(|| apack_os::transport::connect_local_stream(socket_path).ok()).flatten();
    let _ = handle.join();
    drop(probe);
}

/// Spawns the Windows named-pipe accept thread bridging connections to `ev_tx`.
pub(crate) fn spawn_win_accept_thread(
    listener: Arc<Listener>,
    shutdown: Arc<AtomicBool>,
    ev_tx: mpsc::SyncSender<WinTransportEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> io::Result<JoinHandle<()>> {
    std::thread::Builder::new().name(String::from("apack-win-accept")).spawn(move || {
        while !shutdown.load(Ordering::Acquire) {
            match listener.accept() {
                Ok(stream) => {
                    if shutdown.load(Ordering::Acquire) {
                        let _ = hang_up(&stream);
                        break;
                    }
                    // Who may connect was decided when the client opened the pipe: its protected DACL
                    // admits this user and SYSTEM alone (`apack_os::security::windows_pipe_sddl`,
                    // docs/architecture/windows-pipe-access.md), checked by the kernel against the
                    // client's own token.
                    let mut pending = Some(stream);
                    while !shutdown.load(Ordering::Acquire) {
                        let Some(s) = pending.take() else {
                            break;
                        };
                        match ev_tx.try_send(WinTransportEvent::Accepted(s)) {
                            Ok(()) => {
                                wake();
                                break;
                            }
                            Err(mpsc::TrySendError::Full(WinTransportEvent::Accepted(returned))) => {
                                pending = Some(returned);
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err(mpsc::TrySendError::Full(_)) | Err(mpsc::TrySendError::Disconnected(_)) => {
                                return;
                            }
                        }
                    }
                    if let Some(s) = pending {
                        let _ = hang_up(&s);
                        break;
                    }
                }
                Err(_) => {
                    if shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    })
}

/// Spawns paired reader and writer threads for an accepted Windows named-pipe client stream.
pub(crate) fn spawn_win_conn_io(
    conn: ConnId,
    stream: Stream,
    ev_tx: mpsc::SyncSender<WinTransportEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) -> io::Result<WinConnHandle> {
    let stream = Arc::new(stream);
    let r_stream = Arc::clone(&stream);
    let w_stream = Arc::clone(&stream);
    let closed = Arc::new(AtomicBool::new(false));
    let r_closed = Arc::clone(&closed);
    let w_closed = Arc::clone(&closed);
    let reader_done = Arc::new(AtomicBool::new(false));
    let r_done = Arc::clone(&reader_done);
    let w_reader_done = Arc::clone(&reader_done);
    let writer_done = Arc::new(AtomicBool::new(false));
    let w_writer_done = Arc::clone(&writer_done);
    let progressed = Arc::new(AtomicBool::new(false));
    let w_progressed = Arc::clone(&progressed);
    let (wtx, wrx) = mpsc::sync_channel::<WinWriteMsg>(WIN_WRITE_WINDOW);

    let r_ev_tx = ev_tx.clone();
    let r_wake = Arc::clone(&wake);
    if let Err(err) = std::thread::Builder::new().name(format!("apack-win-r-{}", conn.get())).spawn(move || {
        let mut buf = vec![0u8; WIN_CONN_READ_BUF_BYTES];
        let mut reader: &Stream = &r_stream;
        while !r_closed.load(Ordering::Acquire) {
            match reader.read(&mut buf) {
                Ok(0) | Err(_) => {
                    if !r_closed.load(Ordering::Acquire) {
                        let _ = r_ev_tx.send(WinTransportEvent::Closed(conn));
                        r_wake();
                    }
                    break;
                }
                Ok(n) => {
                    if r_ev_tx.send(WinTransportEvent::Bytes(conn, buf[..n].to_vec())).is_err() {
                        break;
                    }
                    r_wake();
                }
            }
        }
        r_done.store(true, Ordering::Release);
    }) {
        let _ = hang_up(&stream);
        return Err(err);
    }

    if let Err(err) = std::thread::Builder::new().name(format!("apack-win-w-{}", conn.get())).spawn(move || {
        let mut writer: &Stream = &w_stream;
        while let Ok(msg) = wrx.recv() {
            match msg {
                WinWriteMsg::Bytes(bytes) => {
                    let written = bytes.chunks(WIN_WRITE_PIECE).try_for_each(|piece| {
                        writer.write_all(piece).inspect(|()| w_progressed.store(true, Ordering::Release))
                    });
                    if written.is_err() {
                        let _ = ev_tx.send(WinTransportEvent::Closed(conn));
                        wake();
                        break;
                    }
                    let _ = ev_tx.send(WinTransportEvent::WriteReady(conn));
                    wake();
                }
                WinWriteMsg::CloseGraceful => {
                    break;
                }
            }
        }
        // Signal the reader loop to stop, cancel any parked overlapped ReadFile (retrying if the
        // reader entered ReadFile right after the first CancelIoEx), and mark `assume_flushed`
        // before dropping `w_stream` so the server pipe handle closes promptly and never hangs in
        // `FlushFileBuffers`.
        w_closed.store(true, Ordering::Release);
        let _ = let_go(&w_stream, || {});
        for _ in 0..64 {
            if w_reader_done.load(Ordering::Acquire) {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
            let _ = let_go(&w_stream, || {});
        }
        w_writer_done.store(true, Ordering::Release);
        wake();
    }) {
        closed.store(true, Ordering::Release);
        let _ = hang_up(&stream);
        return Err(err);
    }

    let abrupt_tx = wtx.clone();
    let hangup_stream = Arc::clone(&stream);
    Ok(WinConnHandle {
        tx: wtx,
        pending_chunk: None,
        writer_done,
        progressed,
        close_abrupt: Arc::new(move || {
            let _ = abrupt_tx.try_send(WinWriteMsg::CloseGraceful);
            let _ = hang_up(&hangup_stream);
        }),
    })
}

impl ReactorState {
    pub(crate) fn handle_win_transport_event(&mut self, ev: WinTransportEvent) {
        match ev {
            WinTransportEvent::Accepted(stream) => {
                let active_total = self.conns.len().saturating_add(self.draining_win.len());
                if !can_accept_win_conn(self.shutting_down, active_total, self.core.pre_auth_connection_count()) {
                    let _ = hang_up(&stream);
                    return;
                }
                let mut nonce = [0u8; 32];
                if fill_random(&mut nonce).is_err() {
                    let _ = hang_up(&stream);
                    return;
                }
                let conn = self.alloc_conn_id();
                let win = match spawn_win_conn_io(conn, stream, self.win_ev_tx.clone(), Arc::clone(&self.win_wake)) {
                    Ok(win) => win,
                    Err(_) => return,
                };
                let now = now_monotonic_ms();
                let _ = self.core.open_connection(conn, nonce, now);
                self.conns.insert(
                    conn,
                    ConnState {
                        win,
                        stalled_frames: HashMap::new(),
                        queued_frame_streams: HashMap::new(),
                        inflight_shard_cmds: Arc::new(AtomicUsize::new(0)),
                        inflight_input_cmds: Arc::new(AtomicUsize::new(0)),
                        inflight_shard_bytes: Arc::new(AtomicUsize::new(0)),
                        inflight_input_bytes: Arc::new(AtomicUsize::new(0)),
                        pending_waits: Arc::new(AtomicUsize::new(0)),
                        fin_pending: Arc::new(AtomicBool::new(false)),
                    },
                );
            }
            WinTransportEvent::Bytes(conn, bytes) => {
                self.sync_shard_telemetry();
                let now = now_monotonic_ms();
                self.feed_conn_bytes(conn, &bytes, now);
            }
            WinTransportEvent::WriteReady(conn) => {
                if self.draining_win.contains_key(&conn) {
                    self.pump_draining_win(conn);
                } else {
                    self.flush_win_writes(conn);
                }
            }
            WinTransportEvent::Closed(conn) => {
                if let Some(d) = self.draining_win.remove(&conn) {
                    (d.win.close_abrupt)();
                } else {
                    self.on_transport_closed(conn);
                }
            }
        }
    }

    pub(crate) fn begin_win_close(
        &mut self,
        conn: ConnId,
        reason: CloseReason,
        drained: Vec<QueuedMessage>,
        final_error: Option<(StreamId, RequestId, BrokerMsg)>,
    ) {
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        let graceful = is_graceful_win_close(reason, final_error.is_some());
        if !graceful {
            (c.win.close_abrupt)();
            return;
        }
        let mut win = c.win;
        let mut tail_chunks = VecDeque::new();
        if let Some(pending) = win.pending_chunk.take() {
            tail_chunks.push_back(pending);
        }
        for queued in drained {
            let mut encoded = Vec::with_capacity(queued.encoded_bytes);
            if queued.msg.encode_to_frame(queued.stream_id, queued.req_id, &mut encoded).is_ok() {
                tail_chunks.push_back(encoded);
            }
        }
        if let Some((stream_id, req_id, msg)) = final_error {
            let mut encoded = Vec::new();
            if msg.encode_to_frame(stream_id, req_id, &mut encoded).is_ok() {
                tail_chunks.push_back(encoded);
            }
        }
        self.draining_win.insert(
            conn,
            DrainingWinConn {
                win,
                tail_chunks,
                close_sent: false,
                deadline: ClosingDeadline::new(Instant::now(), self.graceful_drain_timeout),
            },
        );
        self.pump_draining_win(conn);
    }

    pub(crate) fn pump_draining_win(&mut self, conn: ConnId) {
        let Some(d) = self.draining_win.get_mut(&conn) else {
            return;
        };
        while let Some(chunk) = d.tail_chunks.pop_front() {
            match d.win.tx.try_send(WinWriteMsg::Bytes(chunk)) {
                Ok(()) => {}
                Err(mpsc::TrySendError::Full(WinWriteMsg::Bytes(buf))) => {
                    d.tail_chunks.push_front(buf);
                    return;
                }
                Err(_) => {
                    if let Some(removed) = self.draining_win.remove(&conn) {
                        (removed.win.close_abrupt)();
                    }
                    return;
                }
            }
        }
        if !d.close_sent {
            match d.win.tx.try_send(WinWriteMsg::CloseGraceful) {
                Ok(()) => d.close_sent = true,
                Err(mpsc::TrySendError::Full(_)) => {}
                Err(_) => {
                    if let Some(removed) = self.draining_win.remove(&conn) {
                        (removed.win.close_abrupt)();
                    }
                }
            }
        }
    }

    pub(crate) fn has_draining_win(&self) -> bool {
        !self.draining_win.is_empty()
    }

    pub(crate) fn reap_draining_win_conns(&mut self) {
        let now = Instant::now();
        let expired: Vec<ConnId> = self
            .draining_win
            .iter_mut()
            .filter_map(|(&conn, d)| {
                if d.win.progressed.swap(false, Ordering::AcqRel) {
                    d.deadline.progressed(now);
                }
                (d.win.writer_done.load(Ordering::Acquire) || d.deadline.expired(now)).then_some(conn)
            })
            .collect();
        for conn in expired {
            if let Some(d) = self.draining_win.remove(&conn)
                && !d.win.writer_done.load(Ordering::Acquire)
            {
                (d.win.close_abrupt)();
            }
        }
    }

    /// Maximum outbound frames pushed per connection in one Windows reactor flush so one fast
    /// connection cannot starve sibling connections on the same turn.
    const WIN_WRITE_FRAMES_PER_TURN: usize = 64;

    pub(crate) fn flush_win_writes(&mut self, conn: ConnId) {
        if !self.flushing_conns.insert(conn) {
            return;
        }
        let mut hit_cap = true;
        for _ in 0..Self::WIN_WRITE_FRAMES_PER_TURN {
            if !self.push_next_win_frame(conn) {
                hit_cap = false;
                break;
            }
        }
        if self.conns.get(&conn).is_some_and(|c| {
            win_write_needs_reschedule(hit_cap, c.win.pending_chunk.is_some(), self.core.has_outbound(conn))
        }) {
            let _ = self.win_ev_tx.try_send(WinTransportEvent::WriteReady(conn));
            (self.win_wake)();
        }
        self.flushing_conns.remove(&conn);
    }

    fn push_next_win_frame(&mut self, conn: ConnId) -> bool {
        let mut drained_frame: Option<(StreamAttachmentId, NonZeroStreamId, apack_proto::types::SessionId)> = None;
        let next = if let Some(pending) = self.conns.get_mut(&conn).and_then(|c| c.win.pending_chunk.take()) {
            Some(pending)
        } else if let Some(queued) = self.core.pop_outbound(conn) {
            let is_frame = matches!(queued.msg, BrokerMsg::Frame(_));
            if is_frame
                && let Some(att) = queued.attachment_id
                && let Some((nz, session_id)) =
                    self.conns.get_mut(&conn).and_then(|c| c.queued_frame_streams.remove(&att))
            {
                drained_frame = Some((att, nz, session_id));
            }
            let mut encoded = Vec::with_capacity(queued.encoded_bytes);
            if queued.msg.encode_to_frame(queued.stream_id, queued.req_id, &mut encoded).is_err() {
                if let Some((att, nz, session_id)) = drained_frame {
                    self.on_outbound_frame_drained(conn, nz, att, session_id);
                }
                return true;
            }
            Some(encoded)
        } else {
            None
        };
        let Some(bytes) = next else {
            return false;
        };
        let res = self.conns.get_mut(&conn).map(|c| try_push_win_write(&c.win.tx, &mut c.win.pending_chunk, bytes));
        let sent = match res {
            Some(Ok(sent)) => sent,
            _ => {
                self.on_transport_closed(conn);
                return false;
            }
        };
        // Only drain the frame slot and retry stalled frames AFTER `bytes` is queued ahead of
        // `BrokerCore::outbound` (either in `c.win.tx` or `c.win.pending_chunk`), preserving strict
        // FIFO frame sequence order!
        let skip_att = if let Some((att, nz, session_id)) = drained_frame {
            self.on_outbound_frame_drained(conn, nz, att, session_id);
            Some(att)
        } else {
            None
        };
        if sent {
            self.retry_budget_stalled_frames(conn, skip_att, now_monotonic_ms());
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use apack_os::transport::{connect_local_stream, deliver_console_ctrl_event};

    use crate::config::BrokerConfig;
    use crate::runtime::BrokerServer;
    use crate::transport_loop::ClosingDeadline;

    /// `CTRL_CLOSE_EVENT` (`wincon.h`).
    const CTRL_CLOSE_EVENT: u32 = 2;

    /// Medium 20: Windows ends the process as soon as the console handler returns from a close
    /// event, so the handler may return only once `BrokerServer::run` has shut the broker down.
    /// `begin_shutdown()` releases the pipe immediately (so a replacement broker can bind without
    /// `HELD_EXIT` starvation) and `BrokerServer::run` finishes sealing recordings before returning.
    #[test]
    fn console_close_returns_only_after_the_broker_has_shut_down() {
        use apack_core::auth::AuthConfig;
        use apack_proto::messages::SpawnSpec;
        use apack_proto::types::{CellPx, GridSize, ResizePolicy, WaitCondition, WaitOutcome};
        use apack_wal::{RecordingRegistry, WalReader};

        use crate::client::BrokerClient;

        let tmp = tempfile::tempdir().expect("tempdir");
        let rec_dir = tmp.path().join("close-wal");
        let name = format!(r"\\.\pipe\apack-v2-broker-close-{}", std::process::id());
        let mut cfg = BrokerConfig::for_socket(&name);
        cfg.shard_count = 1;
        cfg.start_grace = Duration::from_secs(60);
        let server = BrokerServer::bind(cfg).expect("bind");
        let run = std::thread::spawn(move || server.run());

        // Spawn a live recorded session so we verify full teardown + WAL sealing (not merely
        // `begin_shutdown()` releasing the pipe) completes before `CTRL_CLOSE_EVENT` returns.
        let mut client = {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match BrokerClient::connect(&name, &AuthConfig::None, "close-test") {
                    Ok(c) => break c,
                    Err(_) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
                    Err(e) => panic!("broker never accepted client: {e:?}"),
                }
            }
        };
        let (sid, _) = client
            .spawn(SpawnSpec {
                argv: vec![
                    String::from("cmd.exe"),
                    String::from("/C"),
                    String::from("echo CLOSE_SEAL_OK & ping -n 10 127.0.0.1 >nul"),
                ],
                cwd: None,
                env: Vec::new(),
                size: GridSize::new(80, 24).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
                scrollback_limit: 500,
                marks_key: None,
                resize_policy: ResizePolicy::LatestActive,
                record_dir: Some(rec_dir.to_string_lossy().into_owned()),
                restore_from: None,
                image_files: false,
                kept: false,
            })
            .expect("spawn recorded session");
        assert_eq!(
            client.wait(sid, WaitCondition::Text(String::from("CLOSE_SEAL_OK")), 10_000).expect("wait"),
            WaitOutcome::Met
        );

        // Until `run` has installed its handler no handler takes the event, and nothing happens.
        let deadline = Instant::now() + Duration::from_secs(20);
        while !deliver_console_ctrl_event(CTRL_CLOSE_EVENT) {
            assert!(Instant::now() < deadline, "broker never installed its console handler");
            assert!(!run.is_finished(), "broker exited before installing its console handler");
            std::thread::yield_now();
        }

        let after = connect_local_stream(&name).map(|_| ());
        assert!(
            matches!(&after, Err(err) if err.kind() == std::io::ErrorKind::NotFound),
            "the close handler returned while the broker still served its pipe: {after:?}"
        );
        let wal = WalReader::open(&rec_dir, &RecordingRegistry::new())
            .expect("WAL must be readable immediately after close handler returns");
        assert!(
            wal.segments().last().is_some_and(|s| s.sealed),
            "WAL segment must be sealed before the close handler returns"
        );
        drop(wal);
        drop(client);
        run.join().expect("join run thread").expect("run");
    }

    #[test]
    fn abort_draining_win_conns_closes_and_clears_every_entry() {
        use std::collections::{HashMap, VecDeque};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        use apack_core::lease::ConnId;

        use super::{DrainingWinConn, WinConnHandle, WinWriteMsg, abort_draining_win_conns};

        let closed = Arc::new(AtomicUsize::new(0));
        let mut draining = HashMap::new();
        for id in [1u64, 2] {
            let (tx, _rx) = mpsc::sync_channel::<WinWriteMsg>(1);
            let closed_ref = Arc::clone(&closed);
            draining.insert(
                ConnId::new(id).expect("non-zero"),
                DrainingWinConn {
                    win: WinConnHandle {
                        tx,
                        pending_chunk: None,
                        writer_done: Arc::new(AtomicBool::new(false)),
                        progressed: Arc::new(AtomicBool::new(false)),
                        close_abrupt: Arc::new(move || {
                            closed_ref.fetch_add(1, Ordering::AcqRel);
                        }),
                    },
                    tail_chunks: VecDeque::new(),
                    close_sent: false,
                    deadline: ClosingDeadline::new(Instant::now(), Duration::from_secs(10)),
                },
            );
        }

        abort_draining_win_conns(&mut draining);
        assert!(draining.is_empty());
        assert_eq!(closed.load(Ordering::Acquire), 2);
    }

    /// A closing pipe is hung up on once its deadline passed without its peer reading a piece, or once its
    /// writer is done, and not before.
    #[test]
    fn a_closing_pipe_gets_more_time_only_by_being_read() {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        use apack_core::lease::ConnId;

        use super::{DrainingWinConn, WinConnHandle, WinTransportEvent, WinWriteMsg};
        use crate::transport_loop::new_win_flush_test_reactor;

        let (ev_tx, _ev_rx) = mpsc::sync_channel::<WinTransportEvent>(1);
        let mut state = new_win_flush_test_reactor(ev_tx, Arc::new(|| {}));
        let conn = ConnId::new(1).unwrap();
        let idle_timeout = Duration::from_secs(60);
        let hung_up = Arc::new(AtomicUsize::new(0));
        let closing = |progressed: bool, writer_done: bool, deadline: ClosingDeadline| {
            let (tx, _rx) = mpsc::sync_channel::<WinWriteMsg>(1);
            let hung_up = Arc::clone(&hung_up);
            DrainingWinConn {
                win: WinConnHandle {
                    tx,
                    pending_chunk: None,
                    writer_done: Arc::new(AtomicBool::new(writer_done)),
                    progressed: Arc::new(AtomicBool::new(progressed)),
                    close_abrupt: Arc::new(move || {
                        hung_up.fetch_add(1, Ordering::AcqRel);
                    }),
                },
                tail_chunks: VecDeque::new(),
                close_sent: true,
                deadline,
            }
        };
        let fresh = ClosingDeadline::new(Instant::now(), idle_timeout);
        let mut passed = fresh;
        passed.at = Instant::now();
        for (progressed, writer_done, deadline, stays, hang_ups) in [
            (false, false, fresh, true, 0),
            (true, false, passed, true, 0),
            (false, false, passed, false, 1),
            (false, true, fresh, false, 0),
        ] {
            hung_up.store(0, Ordering::Release);
            state.draining_win.insert(conn, closing(progressed, writer_done, deadline));
            state.reap_draining_win_conns();
            assert_eq!(state.draining_win.contains_key(&conn), stays, "{progressed} {writer_done}");
            assert_eq!(hung_up.load(Ordering::Acquire), hang_ups, "{progressed} {writer_done}");
            if let Some(d) = state.draining_win.remove(&conn) {
                assert!(!d.win.progressed.load(Ordering::Acquire), "progress counts once");
                assert!(d.deadline.at > Instant::now());
            }
        }
    }

    #[test]
    fn audit9_h4_release_win_listener_frees_pipe_immediately_even_with_full_channel() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, mpsc};

        use apack_os::transport::bind_local_listener;

        use super::{WinTransportEvent, release_win_listener, spawn_win_accept_thread};

        let name = format!(r"\\.\pipe\apack-v2-h4-release-{}", std::process::id());
        let listener = Arc::new(bind_local_listener(&name).expect("bind first listener"));
        let shutdown = Arc::new(AtomicBool::new(false));
        // Capacity 0 ensures `try_send` hits `Full` if a client connects before shutdown.
        let (ev_tx, _ev_rx) = mpsc::sync_channel::<WinTransportEvent>(0);
        let accept_thread =
            spawn_win_accept_thread(Arc::clone(&listener), Arc::clone(&shutdown), ev_tx, Arc::new(|| {}))
                .expect("spawn accept thread");
        let _client = connect_local_stream(&name).expect("connect fills accept thread try_send loop");
        std::thread::sleep(Duration::from_millis(15));
        shutdown.store(true, Ordering::Release);
        let mut opt_listener = Some(listener);
        let mut opt_thread = Some(accept_thread);
        release_win_listener(&mut opt_listener, &mut opt_thread, &name);
        assert!(opt_listener.is_none());
        assert!(opt_thread.is_none());
        // A replacement broker must be able to bind the exact same pipe immediately.
        let replacement = bind_local_listener(&name).expect("replacement bind after release_win_listener");
        drop(replacement);
        // Second call is an idempotent no-op.
        release_win_listener(&mut opt_listener, &mut opt_thread, &name);

        // Hammer the spawn -> immediate shutdown race window (`ERROR_NO_DATA` deadlock check) and
        // parked-in-`accept()` probe wakeup across 8 iterations.
        for iter in 0..8u32 {
            let iter_name = format!(r"\\.\pipe\apack-v2-h4-race-{}-{iter}", std::process::id());
            let listener = Arc::new(bind_local_listener(&iter_name).expect("bind race listener"));
            let shutdown = Arc::new(AtomicBool::new(false));
            let (ev_tx, _ev_rx) = mpsc::sync_channel::<WinTransportEvent>(4);
            let accept_thread =
                spawn_win_accept_thread(Arc::clone(&listener), Arc::clone(&shutdown), ev_tx, Arc::new(|| {}))
                    .expect("spawn race accept thread");
            if iter % 2 == 1 {
                std::thread::sleep(Duration::from_millis(10));
            }
            shutdown.store(true, Ordering::Release);
            let mut opt_l = Some(listener);
            let mut opt_t = Some(accept_thread);
            release_win_listener(&mut opt_l, &mut opt_t, &iter_name);
            let rebound = bind_local_listener(&iter_name).expect("rebind after race release");
            drop(rebound);
        }
    }

    #[test]
    fn audit12_flush_win_writes_batches_multiple_frames_and_reschedules_at_cap() {
        use std::collections::HashMap;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};

        use apack_core::flow::OutboundPriority;
        use apack_core::lease::ConnId;
        use apack_core::time::TimestampMs;
        use apack_proto::messages::BrokerMsg;
        use apack_proto::types::{RequestId, StreamId};

        use super::{WinConnHandle, WinTransportEvent, WinWriteMsg};
        use crate::transport_loop::{ConnState, ReactorState, new_win_flush_test_reactor};

        let (ev_tx, ev_rx) = mpsc::sync_channel::<WinTransportEvent>(16);
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_bg = Arc::clone(&wakes);
        let mut state = new_win_flush_test_reactor(
            ev_tx,
            Arc::new(move || {
                wakes_bg.fetch_add(1, Ordering::AcqRel);
            }),
        );
        let conn = ConnId::new(1).unwrap();
        let now = TimestampMs::from_millis(1);
        state.core.open_connection(conn, [0u8; 32], now).unwrap();
        let (tx, rx) = mpsc::sync_channel::<WinWriteMsg>(128);
        state.conns.insert(
            conn,
            ConnState {
                win: WinConnHandle {
                    tx,
                    pending_chunk: None,
                    writer_done: Arc::new(AtomicBool::new(false)),
                    progressed: Arc::new(AtomicBool::new(false)),
                    close_abrupt: Arc::new(|| {}),
                },
                stalled_frames: HashMap::new(),
                queued_frame_streams: HashMap::new(),
                inflight_shard_cmds: Arc::new(AtomicUsize::new(0)),
                inflight_input_cmds: Arc::new(AtomicUsize::new(0)),
                inflight_shard_bytes: Arc::new(AtomicUsize::new(0)),
                inflight_input_bytes: Arc::new(AtomicUsize::new(0)),
                pending_waits: Arc::new(AtomicUsize::new(0)),
                fin_pending: Arc::new(AtomicBool::new(false)),
            },
        );

        let enqueue_n = |state: &mut ReactorState, n: usize| {
            let mut actions = Vec::new();
            for i in 0..n {
                state.core.enqueue_message(
                    conn,
                    StreamId::CONTROL,
                    RequestId::from_raw((i + 1) as u32),
                    OutboundPriority::Control,
                    BrokerMsg::Ok,
                    now,
                    &mut actions,
                );
            }
        };

        // 1. Sub-cap burst (3 frames): all 3 MUST flush in a single `flush_win_writes` call with
        //    no spurious `WriteReady` reschedule (kills `delete ! in ReactorState::flush_win_writes`).
        enqueue_n(&mut state, 3);
        state.flush_win_writes(conn);
        let mut drained = 0usize;
        while rx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, 3, "flush_win_writes must batch multiple frames in one turn");
        assert!(ev_rx.try_recv().is_err(), "sub-cap flush must not reschedule WriteReady");
        assert!(!state.core.has_outbound(conn));

        // 2. Over-cap burst (70 > WIN_WRITE_FRAMES_PER_TURN = 64): pushes exactly 64 frames, leaves
        //    6 outbound, emits `WriteReady(conn)` + wakes reactor, then next call drains the 6.
        enqueue_n(&mut state, 70);
        state.flush_win_writes(conn);
        let mut first_batch = 0usize;
        while rx.try_recv().is_ok() {
            first_batch += 1;
        }
        assert_eq!(first_batch, 64, "flush_win_writes must stop at WIN_WRITE_FRAMES_PER_TURN");
        assert!(state.core.has_outbound(conn));
        assert!(matches!(ev_rx.try_recv(), Ok(WinTransportEvent::WriteReady(c)) if c == conn));
        assert!(wakes.load(Ordering::Acquire) >= 1);

        state.flush_win_writes(conn);
        let mut second_batch = 0usize;
        while rx.try_recv().is_ok() {
            second_batch += 1;
        }
        assert_eq!(second_batch, 6);
        assert!(!state.core.has_outbound(conn));
    }
}
