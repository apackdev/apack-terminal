//! Single-threaded Control & Transport Reactor driving sans-IO [`BrokerCore`].
//!
//! - On **Unix**, one [`apack_os::pty_poller::PtyPoller`] multiplexes the non-blocking local socket
//!   listener AND every accepted client connection fd (`writev` scatter-gather writes, zero
//!   per-connection threads!).
//! - On **Windows**, a thin accept thread and per-connection bounded reader/writer threads bridge
//!   named-pipe `Stream`s into the exact same single-threaded `BrokerCore` loop (keeping the
//!   `FILE_FLAG_FIRST_PIPE_INSTANCE` listener alive during shutdown).

#[cfg(unix)]
use std::collections::VecDeque;
use std::collections::{HashMap, HashSet};
use std::io;
#[cfg(unix)]
use std::io::{IoSlice, Read, Write};
#[cfg(windows)]
use std::sync::Condvar;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError, mpsc};
use std::time::{Duration, Instant};

use apack_core::broker::{
    BrokerAction, BrokerCore, CloseReason, FrameStallReason, SessionLifetime, ShardTelemetry, StreamAttachmentId,
    estimate_frame_approx_bytes,
};
use apack_core::flow::OutboundPriority;
use apack_core::lease::ConnId;
use apack_core::time::TimestampMs;
#[cfg(unix)]
use apack_os::pty_poller::{Interest, PollEvent, PollToken, PtyPoller};
use apack_os::transport::{Listener, SocketHold};
#[cfg(unix)]
use apack_os::transport::{
    hang_up, is_fd_exhaustion_error, listener_fd, set_listener_nonblocking, set_stream_nonblocking, stream_fd,
    verify_peer_is_current_user, write_vectored_some,
};
use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, SessionSummary, SpawnSpec};
use apack_proto::types::{ErrorCode, NonZeroStreamId, RequestId, SessionId, StreamId};
use apack_vt_ghostty::ImageStore;
#[cfg(unix)]
use interprocess::local_socket::Stream;
#[cfg(unix)]
use interprocess::local_socket::traits::Listener as _;

use crate::config::BrokerConfig;
#[cfg(unix)]
use crate::fill_random;
use crate::shard::{ReactorEvent, SHARD_JOIN_TIMEOUT, ShardCmd, ShardCmdPermit, ShardHandle, ShardShared, spawn_shard};
#[cfg(windows)]
use crate::transport_windows::{
    DrainingWinConn, MAX_WIN_EVENTS_PER_TURN, WIN_EVENT_CHANNEL_CAP, WinConnHandle, WinTransportEvent,
    abort_draining_win_conns, clamp_win_wait, drain_win_events_bounded, spawn_win_accept_thread, wait_for_win_wake,
};
use crate::{engine_abi_hash, now_monotonic_ms};

/// Hard cap on simultaneous client connections accepted by the broker.
pub(crate) const MAX_CONNECTIONS: usize = 1024;

/// Dedicated cap on simultaneous unauthenticated (pre-`Hello`/`AuthProof`) connections so a burst
/// of idle unauthenticated clients cannot exhaust `MAX_CONNECTIONS` and lock out ready clients.
pub(crate) const MAX_PRE_AUTH_CONNECTIONS: usize = 64;

/// Maximum shard events drained from `reactor_rx` per reactor turn before servicing sockets & timers.
pub(crate) const MAX_SHARD_EVENTS_PER_TURN: usize = 256;

/// Maximum client-initiated bulk/control commands one connection may have queued/executing in shards
/// (and shard->reactor replies) at once.
pub(crate) const MAX_INFLIGHT_SHARD_CMDS_PER_CONN: usize = 1_024;

/// Most `Wait`s one connection may have registered and unanswered at once.
pub(crate) const MAX_PENDING_WAITS_PER_CONN: usize = 1_024;

/// Dedicated in-flight permit cap for interactive input (`Key`/`Text`/`Pointer`/`Focus`/`ViewportHint`)
/// so bulk RPC bursts (`FetchRows`, `GetImageBlob`, etc.) can never reject typing with `Busy`.
pub(crate) const MAX_INFLIGHT_INPUT_CMDS_PER_CONN: usize = 1_024;

/// Most bytes of request payload one connection may have queued or executing in shards at once
/// (`16 MiB`), counted apart for interactive input as the commands are. One request of the largest size
/// always fits.
pub(crate) const MAX_INFLIGHT_BYTES_PER_CONN: usize = 16_777_216;

/// Most time a closing connection gets to read its last replies, however steadily it reads (`5 min`):
/// enough for a full outbound queue over a slow link.
pub(crate) const MAX_CLOSING_TIME: Duration = Duration::from_secs(300);

/// Backoff duration after `accept()` hits `EMFILE`/`ENFILE` before re-arming the Unix listener.
#[cfg(unix)]
const ACCEPT_EMFILE_BACKOFF: Duration = Duration::from_millis(50);

/// Computes the next `EMFILE`/`ENFILE` listener re-arm deadline.
#[cfg(unix)]
pub(crate) fn compute_accept_backoff_deadline(now: Instant) -> Instant {
    now + ACCEPT_EMFILE_BACKOFF
}

/// Returns `true` iff `msg` is a fire-and-forget interactive UI input message isolated from bulk RPC permits.
pub(crate) fn is_interactive_input_msg(msg: &ClientMsg) -> bool {
    matches!(
        msg,
        ClientMsg::Key(_)
            | ClientMsg::Text { .. }
            | ClientMsg::Pointer(_)
            | ClientMsg::Focus { .. }
            | ClientMsg::ViewportHint(_)
    )
}

/// Bytes a stream request carries for its session, which stay in memory until the shard has run it.
pub(crate) fn request_payload_bytes(msg: &ClientMsg) -> usize {
    match msg {
        ClientMsg::Write { data } => data.len(),
        ClientMsg::Text { text } | ClientMsg::Paste { text, .. } => text.len(),
        _ => 0,
    }
}

/// Bytes of text a spawn request carries.
pub(crate) fn spawn_payload_bytes(spec: &SpawnSpec) -> usize {
    let env = spec.env.iter().flat_map(|(name, value)| [name, value]);
    let paths = [&spec.cwd, &spec.record_dir, &spec.restore_from].into_iter().flatten();
    spec.argv.iter().chain(env).chain(paths).map(String::len).sum()
}

#[cfg(unix)]
const LISTENER_TOKEN: PollToken = PollToken(0);

/// Maximum bytes drained from one client socket per reactor turn before yielding to peers.
#[cfg(unix)]
const CONN_READ_QUANTUM: usize = 131_072;

/// Maximum Unix `accept()` attempts per reactor turn before yielding to sibling sockets, timers,
/// shard events, and graceful shutdown (`Audit-10 #3`).
#[cfg(unix)]
const MAX_ACCEPTS_PER_TURN: usize = 64;

/// Maximum bytes flushed to one Unix client socket per reactor turn before yielding to peers
/// (`Audit-10 #9`).
#[cfg(unix)]
const CONN_WRITE_QUANTUM: usize = 262_144;

/// Maximum `writev` syscalls per Unix client socket per reactor turn so a trickling peer draining
/// tiny increments cannot starve the single-threaded reactor (`Audit-10 #9`).
#[cfg(unix)]
const MAX_WRITEV_CALLS_PER_TURN: usize = 64;

#[cfg(unix)]
const CONN_READ_BUF_BYTES: usize = 65_536;

/// Maximum pending outbound frame chunks buffered for `writev` per connection.
#[cfg(unix)]
const MAX_WRITEV_IOVS: usize = 32;

/// High-water mark (`128 KiB`) on per-connection Unix `write_queue` bytes so backpressure stays
/// inside `BrokerCore`'s 5-tier priority/WFQ `16 MiB` `OutboundQueue`.
#[cfg(unix)]
const WRITE_QUEUE_HIGH_WATER: usize = 131_072;

/// Classification of a non-blocking Unix socket I/O error.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NonBlockErr {
    WouldBlock,
    Interrupted,
    Fatal,
}

/// Classifies a non-blocking Unix I/O error into retry/yield/fatal categories.
#[cfg(unix)]
pub(crate) fn classify_nonblocking_err(err: &io::Error) -> NonBlockErr {
    match err.kind() {
        io::ErrorKind::WouldBlock => NonBlockErr::WouldBlock,
        io::ErrorKind::Interrupted => NonBlockErr::Interrupted,
        _ => NonBlockErr::Fatal,
    }
}

/// Advances a queued `writev` buffer deque after the kernel accepted `written` bytes.
#[cfg(unix)]
pub(crate) fn advance_write_queue(queue: &mut VecDeque<(Vec<u8>, usize)>, mut written: usize) {
    while written > 0 {
        let Some((buf, off)) = queue.front_mut() else {
            break;
        };
        let rem = buf.len() - *off;
        if written >= rem {
            written -= rem;
            queue.pop_front();
        } else {
            *off += written;
            written = 0;
        }
    }
}

/// A session placed on a shard that has not yet reported it registered or failed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StartingSession {
    pub(crate) shard_idx: usize,
    /// What its [`BrokerAction::SpawnSession`] carried, for [`BrokerCore::register_spawned_session`].
    pub(crate) teardowns: u64,
}

/// Picks the shard with the fewest sessions, those still starting on it included.
pub(crate) fn pick_least_loaded_shard(shards: &[ShardHandle], starting: &HashMap<SessionId, StartingSession>) -> usize {
    let load = |idx: usize, shard: &ShardHandle| {
        shard.session_load().saturating_add(starting.values().filter(|s| s.shard_idx == idx).count())
    };
    shards.iter().enumerate().min_by_key(|(idx, shard)| load(*idx, shard)).map_or(0, |(idx, _)| idx)
}

/// What a failed `accept()` means for the listener.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AcceptErrorAction {
    /// The failure was this one connection's (`EINTR`, `ECONNABORTED`): accept the next.
    Retry,
    /// Nothing more is waiting (`EWOULDBLOCK`).
    Done,
    /// The listener itself is failing (`EMFILE`, `ENFILE`, or any other error): stop polling it
    /// for [`ACCEPT_EMFILE_BACKOFF`] so a persistent error cannot spin the reactor.
    BackOff,
}

/// Classifies a failed `accept()` ([`AcceptErrorAction`]).
#[cfg(unix)]
pub(crate) fn accept_error_action(err: &io::Error) -> AcceptErrorAction {
    if is_fd_exhaustion_error(err) {
        return AcceptErrorAction::BackOff;
    }
    match err.kind() {
        io::ErrorKind::WouldBlock => AcceptErrorAction::Done,
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted => AcceptErrorAction::Retry,
        _ => AcceptErrorAction::BackOff,
    }
}

/// Pause after a failed `poll()` (other than `EINTR`) before polling again (`50 ms`), so a
/// persistent poll error cannot spin a reactor or shard thread.
#[cfg(unix)]
pub(crate) const POLL_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Returns how long to pause after a `poll()` returned `result`: nothing on success or `EINTR`,
/// [`POLL_ERROR_BACKOFF`] on any other error.
#[cfg(unix)]
pub(crate) fn poll_error_backoff<T>(result: &io::Result<T>) -> Option<Duration> {
    match result {
        Err(err) if err.kind() != io::ErrorKind::Interrupted => Some(POLL_ERROR_BACKOFF),
        _ => None,
    }
}

/// The deadline for joining every shard thread at exit, starting `now`.
pub(crate) fn shard_join_deadline(now: Instant) -> Instant {
    now + SHARD_JOIN_TIMEOUT
}

/// Returns `true` when the start grace should end the broker: no lifecycle client ever completed
/// its handshake, the grace has passed, and no connection is open or draining. A client that
/// connected within the grace (still handshaking, or an `inspect` mid-request) keeps the broker
/// up until its connection closes, as v1 judged the grace on accept.
pub(crate) fn start_grace_expired(ever_connected: bool, grace_passed: bool, no_connections: bool) -> bool {
    !ever_connected && grace_passed && no_connections
}

/// How long the reactor may sleep: until the first of the core's timers, the end of the start grace and
/// `transport_wait`, or (`None`) until it is woken. Everything else it acts on wakes it.
pub(crate) fn reactor_wait_timeout(
    next_deadline: Option<TimestampMs>,
    now: TimestampMs,
    ever_connected: bool,
    start_grace_rem: Duration,
    transport_wait: Option<Duration>,
) -> Option<Duration> {
    let timer = next_deadline.map(|dl| Duration::from_millis(dl.saturating_sub(now)));
    // Once the grace has passed, what ends it is a connection closing (an event), not a timer: a
    // zero wait here would spin while a client keeps its connection open.
    let start_grace = (!ever_connected && !start_grace_rem.is_zero()).then_some(start_grace_rem);
    [timer, start_grace, transport_wait].into_iter().flatten().min()
}

/// Computes the hard shutdown drain deadline (`now + kill_escalate_after + 5s`).
pub(crate) fn compute_shutdown_deadline(now: Instant, kill_escalate_after: Duration) -> Instant {
    now + kill_escalate_after + Duration::from_secs(5)
}

/// Returns `true` once explicit shutdown has drained all sessions & in-flight spawns, or exceeded its deadline.
pub(crate) fn reactor_should_exit(
    shutting_down: bool,
    sessions_empty: bool,
    now: Instant,
    deadline: Option<Instant>,
) -> bool {
    shutting_down && (sessions_empty || deadline.is_some_and(|dl| now >= dl))
}

pub(crate) fn all_sessions_drained(sessions_empty: bool, pending_spawns: usize) -> bool {
    sessions_empty && pending_spawns == 0
}

#[cfg(any(unix, test))]
pub(crate) fn should_graceful_drain_unix(reason: CloseReason, drained_len: usize, has_final: bool) -> bool {
    matches!(reason, CloseReason::ClientFin) || drained_len != 0 || has_final
}

/// When a closing connection is hung up on although its peer has not read its last replies: once it has
/// taken nothing for the drain timeout, and at the latest [`MAX_CLOSING_TIME`] after the close.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ClosingDeadline {
    idle_timeout: Duration,
    latest: Instant,
    pub(crate) at: Instant,
}

impl ClosingDeadline {
    pub(crate) fn new(now: Instant, idle_timeout: Duration) -> Self {
        let latest = now + MAX_CLOSING_TIME;
        Self { idle_timeout, latest, at: latest.min(now + idle_timeout) }
    }

    /// The peer took more bytes at `now`.
    pub(crate) fn progressed(&mut self, now: Instant) {
        self.at = self.latest.min(now + self.idle_timeout);
    }

    pub(crate) fn expired(&self, now: Instant) -> bool {
        now >= self.at
    }
}

/// Returns `true` when the unauthenticated pre-auth connection pool has headroom for another client.
pub(crate) fn can_accept_pre_auth_conn(pre_auth_conns: usize) -> bool {
    pre_auth_conns < MAX_PRE_AUTH_CONNECTIONS
}

/// Returns `true` when a newly accepted Unix socket satisfies shutdown, capacity, peer, and mode checks.
#[cfg(unix)]
pub(crate) fn can_accept_unix_conn(shutting_down: bool, active_conns: usize, peer_ok: bool, nonblock_ok: bool) -> bool {
    !shutting_down && active_conns < MAX_CONNECTIONS && peer_ok && nonblock_ok
}

/// Returns `true` when the per-connection Unix `writev` queue is below its chunk and byte watermarks.
#[cfg(unix)]
pub(crate) fn write_queue_can_pull(chunks: usize, bytes: usize) -> bool {
    chunks < MAX_WRITEV_IOVS && bytes < WRITE_QUEUE_HIGH_WATER
}

/// The wire bytes telling a client that no further connection is taken.
#[cfg(unix)]
fn too_many_connections() -> Vec<u8> {
    let mut wire = Vec::new();
    let refusal = BrokerMsg::Error { code: ErrorCode::ResourceLimit, message: String::from("too many connections") };
    refusal.encode_to_frame(StreamId::CONTROL, RequestId::PUSH, &mut wire).expect("a short error encodes");
    wire
}

/// Removes all pending `ListSessions` entries belonging to `conn`.
pub(crate) fn prune_pending_lists_for_conn(pending_lists: &mut HashMap<u64, PendingList>, conn: ConnId) {
    pending_lists.retain(|_, pending| pending.conn != conn);
}

/// Drains up to `limit` queued events from `rx`, returning `true` when the cap was hit so the
/// caller clamps the next poll/condvar wait to `Duration::ZERO` without starving sockets or timers.
pub(crate) fn drain_events_bounded<T>(rx: &mpsc::Receiver<T>, limit: usize, mut handle: impl FnMut(T)) -> bool {
    let mut count = 0usize;
    while count < limit {
        match rx.try_recv() {
            Ok(ev) => {
                handle(ev);
                count += 1;
            }
            Err(_) => return false,
        }
    }
    true
}

/// Clamps the reactor poll wait to `Duration::ZERO` when a bounded channel drain hit its per-turn cap.
pub(crate) fn clamp_reactor_wait(wait_for: Option<Duration>, hit_cap: bool) -> Option<Duration> {
    if hit_cap { Some(Duration::ZERO) } else { wait_for }
}

/// Reactor-parked stalled view frame for one attachment, bounded by `BrokerCore`'s `MemoryBudget`.
pub(crate) enum StalledFrame {
    /// Frame payload retained on the reactor with `charged_bytes` accounted in `BrokerCore::budget`.
    Buffered {
        stream_id: NonZeroStreamId,
        session: SessionId,
        frame: Box<FrameUpdate>,
        charged_bytes: usize,
        reason: FrameStallReason,
    },
    /// `MemoryBudget` was too full to park the frame payload; wait until `reason` clears and
    /// `needed_bytes` of budget headroom opens, then request a fresh `full_sync` via `ViewSlotFree`.
    DeferredResync {
        stream_id: NonZeroStreamId,
        session: SessionId,
        reason: FrameStallReason,
        needed_bytes: usize,
        stalled_remaining: usize,
    },
}

impl StalledFrame {
    pub(crate) fn session(&self) -> SessionId {
        match self {
            Self::Buffered { session, .. } | Self::DeferredResync { session, .. } => *session,
        }
    }

    pub(crate) fn reason(&self) -> FrameStallReason {
        match self {
            Self::Buffered { reason, .. } | Self::DeferredResync { reason, .. } => *reason,
        }
    }

    pub(crate) fn charged_bytes(&self) -> usize {
        match self {
            Self::Buffered { charged_bytes, .. } => *charged_bytes,
            Self::DeferredResync { .. } => 0,
        }
    }
}

/// Removes any stalled or queued view frames belonging to `ended_session` from a connection,
/// returning total `MemoryBudget` bytes that must be released for the pruned stalled frames.
pub(crate) fn prune_ended_session_frames(
    stalled: &mut HashMap<StreamAttachmentId, StalledFrame>,
    queued: &mut HashMap<StreamAttachmentId, (NonZeroStreamId, SessionId)>,
    ended_session: SessionId,
) -> usize {
    let mut freed_bytes = 0usize;
    stalled.retain(|_, entry| {
        if entry.session() == ended_session {
            freed_bytes = freed_bytes.saturating_add(entry.charged_bytes());
            false
        } else {
            true
        }
    });
    queued.retain(|_, (_, sid)| *sid != ended_session);
    freed_bytes
}

/// Selects stalled view attachments waiting on outbound/budget space (skipping pacer-stalled frames
/// that can only unblock on `FrameAck`) whose outbound Priority 1 slot is currently free.
pub(crate) fn ready_stalled_attachments(
    stalled: &HashMap<StreamAttachmentId, StalledFrame>,
    queued: &HashMap<StreamAttachmentId, (NonZeroStreamId, SessionId)>,
) -> Vec<StreamAttachmentId> {
    stalled
        .iter()
        .filter_map(|(&att, entry)| {
            (entry.reason() == FrameStallReason::OutboundOrBudget && !queued.contains_key(&att)).then_some(att)
        })
        .collect()
}

/// In-flight `ListSessions` aggregation across all $K$ shards keyed by broker-allocated `list_id`.
pub(crate) struct PendingList {
    pub(crate) conn: ConnId,
    pub(crate) req_id: RequestId,
    pub(crate) remaining_shards: usize,
    pub(crate) collected: Vec<SessionSummary>,
}

#[cfg(unix)]
struct DrainingUnixConn {
    stream: Stream,
    write_queue: VecDeque<(Vec<u8>, usize)>,
    deadline: ClosingDeadline,
}

#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DrainProgress {
    Done,
    /// More is queued than the peer or this turn takes; `written` bytes went out.
    Pending {
        written: usize,
    },
    Closed,
}

#[cfg(unix)]
fn drain_unix_queue_nonblocking(stream: &mut Stream, queue: &mut VecDeque<(Vec<u8>, usize)>) -> DrainProgress {
    drain_unix_queue_bounded(stream, queue, CONN_WRITE_QUANTUM, MAX_WRITEV_CALLS_PER_TURN)
}

#[cfg(unix)]
fn drain_unix_queue_bounded(
    stream: &mut Stream,
    queue: &mut VecDeque<(Vec<u8>, usize)>,
    max_bytes: usize,
    max_calls: usize,
) -> DrainProgress {
    let mut written_total = 0usize;
    let mut calls = 0usize;
    loop {
        if queue.is_empty() {
            return DrainProgress::Done;
        }
        if written_total >= max_bytes || calls >= max_calls {
            return DrainProgress::Pending { written: written_total };
        }
        let slices: Vec<IoSlice<'_>> =
            queue.iter().take(MAX_WRITEV_IOVS).map(|(buf, off)| IoSlice::new(&buf[*off..])).collect();
        match write_vectored_some(stream, &slices) {
            Ok(0) => return DrainProgress::Closed,
            Ok(written) => {
                written_total = written_total.saturating_add(written);
                calls += 1;
                advance_write_queue(queue, written);
            }
            Err(err) => match classify_nonblocking_err(&err) {
                NonBlockErr::WouldBlock => return DrainProgress::Pending { written: written_total },
                NonBlockErr::Interrupted => continue,
                NonBlockErr::Fatal => return DrainProgress::Closed,
            },
        }
    }
}

/// Per-connection Unix write quantum accounted across an entire reactor turn so nested `Busy`
/// flushes, repeated `handle_shard_event` calls, and `read_unix_conn` all share one
/// `(CONN_WRITE_QUANTUM, MAX_WRITEV_CALLS_PER_TURN)` budget (mirroring `LiveSession::vt_budget`).
#[cfg(unix)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct TurnWriteBudget {
    turn: u64,
    bytes: usize,
    calls: usize,
    would_block: bool,
    read_write_armed: bool,
}

#[cfg(unix)]
impl TurnWriteBudget {
    fn sync_turn(&mut self, turn: u64) {
        if self.turn != turn {
            *self = Self { turn, bytes: 0, calls: 0, would_block: false, read_write_armed: false };
        }
    }

    fn exhausted(&self, max_bytes: usize, max_calls: usize) -> bool {
        self.would_block || self.bytes >= max_bytes || self.calls >= max_calls
    }

    fn record(&mut self, written: usize) {
        self.bytes = self.bytes.saturating_add(written);
        self.calls += 1;
    }
}

/// Per-connection transport state, stalled view frames (keyed by [`StreamAttachmentId`]),
/// and bounded in-flight shard mailbox command counters.
pub(crate) struct ConnState {
    #[cfg(unix)]
    stream: Stream,
    #[cfg(unix)]
    token: PollToken,
    #[cfg(unix)]
    write_queue: VecDeque<(Vec<u8>, usize)>,
    #[cfg(unix)]
    write_queue_bytes: usize,
    #[cfg(unix)]
    write_budget: TurnWriteBudget,
    #[cfg(windows)]
    pub(crate) win: WinConnHandle,
    pub(crate) stalled_frames: HashMap<StreamAttachmentId, StalledFrame>,
    /// Set of active view attachments whose Priority 1 frame is currently queued in `BrokerCore::outbound`.
    pub(crate) queued_frame_streams: HashMap<StreamAttachmentId, (NonZeroStreamId, SessionId)>,
    /// Number of client-initiated bulk/control commands from this connection currently in flight.
    pub(crate) inflight_shard_cmds: Arc<AtomicUsize>,
    /// Number of interactive UI input commands (`Key`/`Text`/`Pointer`/`Focus`/`ViewportHint`) in flight.
    pub(crate) inflight_input_cmds: Arc<AtomicUsize>,
    /// Request payload bytes held by the commands counted in `inflight_shard_cmds`.
    pub(crate) inflight_shard_bytes: Arc<AtomicUsize>,
    /// Request payload bytes held by the commands counted in `inflight_input_cmds`.
    pub(crate) inflight_input_bytes: Arc<AtomicUsize>,
    /// Number of registered `Wait`s from this connection not yet answered.
    pub(crate) pending_waits: Arc<AtomicUsize>,
    /// Set once `ClientFin` arrived while in-flight shard commands were still pending.
    pub(crate) fin_pending: Arc<AtomicBool>,
}

impl ConnState {
    pub(crate) fn has_inflight_cmds(&self) -> bool {
        // SeqCst Dekker pair with `ShardCmdPermit::drop` (`counter.fetch_sub(1, SeqCst)` +
        // `fin_pending.load(SeqCst)`).
        self.inflight_shard_cmds.load(Ordering::SeqCst) != 0
            || self.inflight_input_cmds.load(Ordering::SeqCst) != 0
            || self.pending_waits.load(Ordering::SeqCst) != 0
    }
}

/// Cross-thread wakeup handle for the Control Reactor (used by shards and external shutdown).
#[derive(Clone)]
pub(crate) struct ReactorWake {
    #[cfg(unix)]
    waker: apack_os::pty_poller::PtyWaker,
    #[cfg(windows)]
    cond: Arc<(Mutex<bool>, Condvar)>,
}

impl ReactorWake {
    pub(crate) fn wake(&self) {
        #[cfg(unix)]
        {
            let _ = self.waker.wake();
        }
        #[cfg(windows)]
        {
            let (lock, cv) = &*self.cond;
            let mut flag = lock.lock().unwrap_or_else(|e| e.into_inner());
            *flag = true;
            cv.notify_one();
        }
    }
}

/// Runs the Control & Transport Reactor on the calling thread until shutdown or idle teardown.
///
/// `on_ready` is given the reactor's wake handle once the broker is able to serve. If it fails, the broker
/// shuts down and its error is returned.
///
/// Parameter order (`hold` declared before `listener`) is load-bearing on Unix: on any early `?`
/// error before `ReactorState` is constructed, reverse-order parameter drop destroys `listener`
/// (which unlinks its socket) strictly while `hold` (`flock`) is still locked.
pub(crate) fn run_control_reactor(
    config: BrokerConfig,
    hold: SocketHold,
    listener: Listener,
    shutdown_flag: Arc<AtomicBool>,
    on_ready: impl FnOnce(ReactorWake) -> io::Result<()>,
) -> io::Result<()> {
    #[cfg(unix)]
    set_listener_nonblocking(&listener, true)?;

    #[cfg(unix)]
    let (poller, reactor_wake) = {
        let mut poller = PtyPoller::new()?;
        poller.register(LISTENER_TOKEN, listener_fd(&listener), Interest::READ)?;
        let wake = ReactorWake { waker: poller.waker() };
        (poller, wake)
    };

    #[cfg(windows)]
    let (win_cond, reactor_wake) = {
        let cond = Arc::new((Mutex::new(false), Condvar::new()));
        let wake = ReactorWake { cond: Arc::clone(&cond) };
        (cond, wake)
    };

    let (reactor_tx, reactor_rx) = mpsc::channel::<ReactorEvent>();
    let image_store = Arc::new(Mutex::new(ImageStore::default()));
    let wal_reaper = apack_wal::WalReaper::new();
    let shared = ShardShared {
        image_store: Arc::clone(&image_store),
        wal_registry: apack_wal::RecordingRegistry::new(),
        wal_reaper: wal_reaper.clone(),
        wal_config: config.wal_config,
        idle_compress_after: config.idle_compress_after,
        kill_escalate_after: config.kill_escalate_after,
        engine_abi_hash: engine_abi_hash(),
    };

    let wake_fn: Arc<dyn Fn() + Send + Sync> = {
        let w = reactor_wake.clone();
        Arc::new(move || w.wake())
    };
    let shard_count = config.shard_count.max(1);
    let mut shards = Vec::with_capacity(shard_count);
    for idx in 0..shard_count {
        shards.push(spawn_shard(idx, shared.clone(), reactor_tx.clone(), Arc::clone(&wake_fn))?);
    }

    #[cfg(windows)]
    let (win_ev_tx, win_ev_rx) = mpsc::sync_channel::<WinTransportEvent>(WIN_EVENT_CHANNEL_CAP);
    #[cfg(windows)]
    let listener = Arc::new(listener);
    #[cfg(windows)]
    let accept_thread = spawn_win_accept_thread(
        Arc::clone(&listener),
        Arc::clone(&shutdown_flag),
        win_ev_tx.clone(),
        Arc::clone(&wake_fn),
    )?;

    let mut state = ReactorState {
        core: BrokerCore::with_queue_cap(config.auth, config.max_queue_bytes),
        shards,
        image_store,
        image_store_bytes: 0,
        conns: HashMap::new(),
        flushing_conns: HashSet::new(),
        next_conn_id: 1,
        next_session_id: 1,
        next_list_id: 1,
        session_shard: HashMap::new(),
        session_kept: HashMap::new(),
        starting: HashMap::new(),
        pending_lists: HashMap::new(),
        ever_connected: false,
        started_at: Instant::now(),
        start_grace: config.start_grace,
        kill_escalate_after: config.kill_escalate_after,
        graceful_drain_timeout: config.graceful_drain_timeout,
        shutting_down: false,
        shutdown_deadline: None,
        shutdown_flag,
        wake_reactor: Arc::clone(&wake_fn),
        #[cfg(unix)]
        listener: Some(listener),
        hold: Some(hold),
        #[cfg(windows)]
        socket_path: config.socket_path.clone(),
        #[cfg(unix)]
        poller,
        #[cfg(unix)]
        token_to_conn: HashMap::new(),
        #[cfg(unix)]
        draining_unix: HashMap::new(),
        #[cfg(unix)]
        read_buf: vec![0u8; CONN_READ_BUF_BYTES],
        #[cfg(unix)]
        accept_backoff_until: None,
        #[cfg(unix)]
        turn: 0,
        #[cfg(windows)]
        win_listener: Some(listener),
        #[cfg(windows)]
        win_accept_thread: Some(accept_thread),
        #[cfg(windows)]
        win_ev_tx,
        #[cfg(windows)]
        win_wake: wake_fn,
        #[cfg(windows)]
        draining_win: HashMap::new(),
    };

    let ready = on_ready(reactor_wake);
    if ready.is_err() {
        state.begin_shutdown();
    }

    #[cfg(unix)]
    let mut poll_events = Vec::with_capacity(64);
    #[cfg(unix)]
    let mut hit_unix_accept_cap = false;

    while !state.should_exit() {
        #[cfg(unix)]
        state.begin_turn();
        if state.shutdown_flag.load(Ordering::Acquire) && !state.shutting_down {
            state.begin_shutdown();
        }

        // 1. Drain a bounded batch of shard events so floods cannot starve sockets, timers, or shutdown.
        let hit_shard_event_cap = drain_events_bounded(&reactor_rx, MAX_SHARD_EVENTS_PER_TURN, |ev| {
            state.handle_shard_event(ev);
        });

        // 2. Drain bounded Windows transport events (if Windows).
        #[cfg(windows)]
        let hit_win_event_cap = drain_win_events_bounded(&win_ev_rx, MAX_WIN_EVENTS_PER_TURN, |ev| {
            state.handle_win_transport_event(ev);
        });

        // 3. Fire due BrokerCore timers, finish half-closed `ClientFin` conns whose in-flight
        //    shard commands drained, resume any EMFILE-paused listener, and reap draining conns.
        state.reap_draining_conns();
        #[cfg(unix)]
        state.maybe_resume_unix_accept(false, Instant::now());
        let now = now_monotonic_ms();
        state.reap_pending_fin_conns(now);
        let mut actions = Vec::new();
        state.core.poll_timers(now, &mut actions);
        state.execute_actions(actions, now);

        // 4. Check start_grace (exit cleanly if no client ever connected and none is connected now).
        if state.start_grace_over() {
            state.begin_shutdown();
        }

        // 5. Auto-exit when all clients disconnected, no broker lease holds us, and no sessions
        //    or in-flight spawns remain (wait for draining final replies to finish first).
        if state.ever_connected
            && state.core.connection_count() == 0
            && !state.has_draining_conns()
            && !state.has_live_work()
        {
            state.begin_shutdown();
        }

        if state.should_exit() {
            break;
        }

        let wait_for = state.wait_timeout(now);
        let wait_for = clamp_reactor_wait(wait_for, hit_shard_event_cap);
        #[cfg(unix)]
        let wait_for = clamp_reactor_wait(wait_for, hit_unix_accept_cap);
        #[cfg(windows)]
        let wait_for = clamp_win_wait(wait_for, hit_win_event_cap);

        #[cfg(unix)]
        {
            poll_events.clear();
            hit_unix_accept_cap = false;
            let polled = state.poller.poll(&mut poll_events, wait_for);
            if polled.is_ok() {
                // Start a fresh turn right after `poller.poll()` returns so `POLLOUT` wakeups are
                // never discarded by a `TurnWriteBudget` already exhausted during pre-poll events.
                state.begin_turn();
                hit_unix_accept_cap = state.handle_unix_events(&poll_events);
            } else if let Some(pause) = poll_error_backoff(&polled) {
                std::thread::sleep(pause);
            }
        }

        #[cfg(windows)]
        wait_for_win_wake(&win_cond, wait_for);
    }

    // Drop `win_ev_rx` BEFORE shard teardown and `accept_thread.join()` so any Windows accept,
    // reader, or writer thread blocked in `ev_tx.send(...)` on a full channel unblocks immediately.
    #[cfg(windows)]
    drop(win_ev_rx);

    // Tear down all shards cleanly (sealing recordings and terminating remaining trees). Every
    // shard is told first and all are waited for against one deadline, so a shard stuck in one
    // long command cannot hold the broker's exit for longer than `SHARD_JOIN_TIMEOUT`.
    for shard in &state.shards {
        shard.request_shutdown();
    }
    let join_deadline = shard_join_deadline(Instant::now());
    for mut shard in state.shards.drain(..) {
        shard.join_until(join_deadline);
    }
    // Give healthy closing WAL workers a bounded window to finish their final segment seal on
    // broker shutdown without ever hanging on stalled storage (e.g. disconnected NFS/USB).
    let recorded = finish_recordings(&wal_reaper, Duration::from_secs(2));
    #[cfg(windows)]
    {
        // Idempotent fallback if the loop exited without running `begin_shutdown()`.
        state.shutdown_flag.store(true, Ordering::Release);
        crate::transport_windows::release_win_listener(
            &mut state.win_listener,
            &mut state.win_accept_thread,
            &state.socket_path,
        );
    }

    ready.and(recorded)
}

/// Waits up to `bound` for the recordings still being written out, and says how many were not done.
pub(crate) fn finish_recordings(wal_reaper: &apack_wal::WalReaper, bound: Duration) -> io::Result<()> {
    let _ = wal_reaper.drain_bounded(bound);
    match wal_reaper.pending_count() {
        0 => Ok(()),
        left => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "the last output of {left} recording(s) was still being written out after {bound:?}, and may be lost"
            ),
        )),
    }
}

pub(crate) struct ReactorState {
    pub(crate) core: BrokerCore,
    shards: Vec<ShardHandle>,
    image_store: Arc<Mutex<ImageStore>>,
    /// Bytes the image store held when it was last read.
    image_store_bytes: u64,
    pub(crate) conns: HashMap<ConnId, ConnState>,
    pub(crate) flushing_conns: HashSet<ConnId>,
    next_conn_id: u64,
    next_session_id: u64,
    next_list_id: u64,
    session_shard: HashMap<SessionId, usize>,
    session_kept: HashMap<SessionId, bool>,
    starting: HashMap<SessionId, StartingSession>,
    pending_lists: HashMap<u64, PendingList>,
    pub(crate) ever_connected: bool,
    started_at: Instant,
    start_grace: Duration,
    kill_escalate_after: Duration,
    pub(crate) graceful_drain_timeout: Duration,
    pub(crate) shutting_down: bool,
    shutdown_deadline: Option<Instant>,
    shutdown_flag: Arc<AtomicBool>,
    wake_reactor: Arc<dyn Fn() + Send + Sync>,
    #[cfg(unix)]
    listener: Option<Listener>,
    #[allow(dead_code)]
    hold: Option<SocketHold>,
    #[cfg(windows)]
    socket_path: String,
    #[cfg(unix)]
    poller: PtyPoller,
    #[cfg(unix)]
    token_to_conn: HashMap<PollToken, ConnId>,
    #[cfg(unix)]
    draining_unix: HashMap<PollToken, DrainingUnixConn>,
    #[cfg(unix)]
    read_buf: Vec<u8>,
    #[cfg(unix)]
    accept_backoff_until: Option<Instant>,
    #[cfg(unix)]
    turn: u64,
    #[cfg(windows)]
    win_listener: Option<Arc<Listener>>,
    #[cfg(windows)]
    win_accept_thread: Option<std::thread::JoinHandle<()>>,
    #[cfg(windows)]
    pub(crate) win_ev_tx: mpsc::SyncSender<WinTransportEvent>,
    #[cfg(windows)]
    pub(crate) win_wake: Arc<dyn Fn() + Send + Sync>,
    #[cfg(windows)]
    pub(crate) draining_win: HashMap<ConnId, DrainingWinConn>,
}

/// Computes the droppable-frame eviction target for an outbound message, or `None` when an
/// oversized unsolicited `PUSH` (`> MAX_WIRE_FRAME_BYTES`) will be dropped by `BrokerCore`.
/// Oversized request replies (`req_id != PUSH`) are converted by `BrokerCore::enqueue_message`
/// into a tiny (`<= 64 B`) `Error(LimitExceeded)` reply, so only 64 bytes need to be evicted.
const fn evict_bytes_for_message(est: usize, req_id: RequestId) -> Option<usize> {
    if est > apack_core::broker::MAX_WIRE_FRAME_BYTES {
        if req_id.raw() == RequestId::PUSH.raw() { None } else { Some(64) }
    } else {
        Some(est)
    }
}

impl ReactorState {
    #[cfg(unix)]
    pub(crate) fn begin_turn(&mut self) {
        self.turn = self.turn.wrapping_add(1);
    }

    fn should_exit(&self) -> bool {
        reactor_should_exit(
            self.shutting_down,
            all_sessions_drained(self.session_shard.is_empty(), self.starting.len()),
            Instant::now(),
            self.shutdown_deadline,
        )
    }

    fn has_live_work(&self) -> bool {
        self.core.has_active_broker_lease() || !self.session_shard.is_empty() || !self.starting.is_empty()
    }

    /// [`reactor_wait_timeout`] for this reactor's state.
    fn wait_timeout(&self, now: TimestampMs) -> Option<Duration> {
        #[cfg(unix)]
        let closing = self.draining_unix.values().map(|d| d.deadline.at);
        #[cfg(windows)]
        let closing = self.draining_win.values().map(|d| d.deadline.at);
        let transport = closing.chain(self.shutdown_deadline);
        #[cfg(unix)]
        let transport = transport.chain(self.accept_backoff_until);
        reactor_wait_timeout(
            self.core.next_deadline(),
            now,
            self.ever_connected,
            self.start_grace.saturating_sub(self.started_at.elapsed()),
            transport.min().map(|at| at.saturating_duration_since(Instant::now())),
        )
    }

    /// [`start_grace_expired`] for this reactor's state (never shuts down while a kept session,
    /// in-flight spawn, or active broker lease exists — even if only an `"apack-inspect"` client
    /// connected before disconnecting).
    pub(crate) fn start_grace_over(&self) -> bool {
        !self.has_live_work()
            && start_grace_expired(
                self.ever_connected,
                self.started_at.elapsed() >= self.start_grace,
                self.conns.is_empty() && !self.has_draining_conns(),
            )
    }

    fn has_draining_conns(&self) -> bool {
        #[cfg(unix)]
        {
            !self.draining_unix.is_empty()
        }
        #[cfg(windows)]
        {
            self.has_draining_win()
        }
    }

    fn reap_draining_conns(&mut self) {
        #[cfg(unix)]
        {
            let now = Instant::now();
            let expired: Vec<PollToken> =
                self.draining_unix.iter().filter_map(|(&tok, d)| d.deadline.expired(now).then_some(tok)).collect();
            for tok in expired {
                // A peer that reads slowly need not have shown up as an event: Linux reports a socket
                // writable only once most of its buffer is free.
                self.poll_draining_unix(tok);
                if self.draining_unix.get(&tok).is_some_and(|d| d.deadline.expired(now))
                    && let Some(d) = self.draining_unix.remove(&tok)
                {
                    let _ = self.poller.deregister(tok);
                    let _ = hang_up(&d.stream);
                    self.maybe_resume_unix_accept(true, now);
                }
            }
        }
        #[cfg(windows)]
        self.reap_draining_win_conns();
    }

    /// Starts shutting down, once: later calls do nothing.
    fn begin_shutdown(&mut self) {
        if self.shutting_down {
            return;
        }
        self.shutting_down = true;
        self.shutdown_deadline
            .get_or_insert_with(|| compute_shutdown_deadline(Instant::now(), self.kill_escalate_after));
        self.shutdown_flag.store(true, Ordering::Release);
        #[cfg(unix)]
        {
            // Drop the listener, which unlinks its socket, while still holding `SocketHold`, then drop
            // `SocketHold` immediately so a replacement broker can bind without waiting for our old
            // sessions to finish draining (preventing `HELD_EXIT` starvation).
            let _ = self.poller.deregister(LISTENER_TOKEN);
            self.listener = None;
            self.hold = None;
            for (tok, d) in self.draining_unix.drain() {
                let _ = self.poller.deregister(tok);
                let _ = hang_up(&d.stream);
            }
        }
        #[cfg(windows)]
        {
            abort_draining_win_conns(&mut self.draining_win);
            // Release the named-pipe `FILE_FLAG_FIRST_PIPE_INSTANCE` listener immediately on
            // shutdown so a replacement broker can bind without waiting for old sessions/WAL
            // drains (preventing `HELD_EXIT` starvation on Windows, matching Unix `H4`).
            crate::transport_windows::release_win_listener(
                &mut self.win_listener,
                &mut self.win_accept_thread,
                &self.socket_path,
            );
        }
        // Terminate ALL sessions (kept and non-kept alike) so explicit shutdown never deadlocks.
        for shard in &self.shards {
            shard.send(ShardCmd::TeardownAll);
        }
        // Close all open client connections cleanly.
        let cids: Vec<ConnId> = self.conns.keys().copied().collect();
        for cid in cids {
            self.close_conn_transport(cid);
        }
    }

    pub(crate) fn alloc_conn_id(&mut self) -> ConnId {
        let id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.saturating_add(1).max(1);
        ConnId::new(id).expect("non-zero conn id")
    }

    fn alloc_session_id(&mut self) -> SessionId {
        let id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1).max(1);
        SessionId::new(id).expect("non-zero session id")
    }

    /// Picks the shard a new session starts on, and counts it there until the shard reports back.
    fn place_session(&mut self, teardowns: u64) -> (SessionId, usize) {
        let session_id = self.alloc_session_id();
        let shard_idx = pick_least_loaded_shard(&self.shards, &self.starting);
        self.starting.insert(session_id, StartingSession { shard_idx, teardowns });
        (session_id, shard_idx)
    }

    fn alloc_list_id(&mut self) -> u64 {
        let id = self.next_list_id;
        self.next_list_id = self.next_list_id.wrapping_add(1).max(1);
        id
    }

    /// Reads the shards' telemetry into `BrokerCore` before it serves client requests, without waiting for
    /// the image store: a shard may be hashing a large image under its lock, and every client's input
    /// would wait with this. The size read last stands in then.
    pub(crate) fn sync_shard_telemetry(&mut self) {
        let mut scrollback_bytes = 0u64;
        let mut total_pty_bytes = 0u64;
        for shard in &self.shards {
            let (sb, pty) = shard.telemetry();
            scrollback_bytes = scrollback_bytes.saturating_add(sb);
            total_pty_bytes = total_pty_bytes.saturating_add(pty);
        }
        match self.image_store.try_lock() {
            Ok(store) => self.image_store_bytes = store.used_bytes() as u64,
            Err(TryLockError::Poisoned(store)) => self.image_store_bytes = store.into_inner().used_bytes() as u64,
            Err(TryLockError::WouldBlock) => {}
        }
        let image_store_bytes = self.image_store_bytes;
        self.core.update_shard_telemetry(ShardTelemetry { scrollback_bytes, image_store_bytes, total_pty_bytes });
    }

    #[cfg(unix)]
    fn handle_unix_events(&mut self, events: &[PollEvent]) -> bool {
        let mut hit_accept_cap = false;
        for ev in events {
            if ev.token == LISTENER_TOKEN {
                hit_accept_cap |= self.accept_unix_connections();
                continue;
            }
            if self.draining_unix.contains_key(&ev.token) {
                self.poll_draining_unix(ev.token);
                continue;
            }
            let Some(&conn) = self.token_to_conn.get(&ev.token) else {
                continue;
            };
            if ev.writable {
                self.flush_unix_writes(conn);
            }
            if ev.readable || ev.hangup {
                self.read_unix_conn(conn);
            }
        }
        hit_accept_cap
    }

    #[cfg(unix)]
    fn poll_draining_unix(&mut self, token: PollToken) {
        let done = match self.draining_unix.get_mut(&token) {
            Some(d) => match drain_unix_queue_nonblocking(&mut d.stream, &mut d.write_queue) {
                DrainProgress::Done | DrainProgress::Closed => true,
                DrainProgress::Pending { written } => {
                    if written != 0 {
                        d.deadline.progressed(Instant::now());
                    }
                    false
                }
            },
            None => false,
        };
        if done && let Some(d) = self.draining_unix.remove(&token) {
            let _ = self.poller.deregister(token);
            drop(d.stream);
            self.maybe_resume_unix_accept(true, Instant::now());
        }
    }

    #[cfg(unix)]
    fn maybe_resume_unix_accept(&mut self, force: bool, now: Instant) {
        if self.shutting_down {
            self.accept_backoff_until = None;
            return;
        }
        let Some(until) = self.accept_backoff_until else {
            return;
        };
        if !force && now < until {
            return;
        }
        let Some(listener) = self.listener.as_ref() else {
            return;
        };
        if self.poller.register(LISTENER_TOKEN, listener_fd(listener), Interest::READ).is_ok() {
            self.accept_backoff_until = None;
        } else {
            self.accept_backoff_until = Some(compute_accept_backoff_deadline(now));
        }
    }

    #[cfg(unix)]
    fn accept_unix_connections(&mut self) -> bool {
        self.accept_unix_connections_bounded(MAX_ACCEPTS_PER_TURN)
    }

    #[cfg(unix)]
    fn accept_unix_connections_bounded(&mut self, max_accepts: usize) -> bool {
        let mut attempts = 0usize;
        while let Some(listener) = self.listener.as_ref() {
            if self.shutdown_flag.load(Ordering::Acquire) {
                return false;
            }
            if attempts >= max_accepts {
                return true;
            }
            attempts += 1;
            match listener.accept() {
                Ok(mut stream) => {
                    let peer_ok = matches!(verify_peer_is_current_user(&stream), Ok(true));
                    let nonblock_ok = set_stream_nonblocking(&stream, true).is_ok();
                    let active_total = self.conns.len().saturating_add(self.draining_unix.len());
                    if !can_accept_unix_conn(self.shutting_down, active_total, peer_ok, nonblock_ok)
                        || !can_accept_pre_auth_conn(self.core.pre_auth_connection_count())
                    {
                        // Told only to this user's own clients, and never waited for: an empty socket
                        // buffer takes it whole.
                        if !self.shutting_down && peer_ok && nonblock_ok {
                            let _ = stream.write(&too_many_connections());
                        }
                        let _ = hang_up(&stream);
                        continue;
                    }
                    let mut nonce = [0u8; 32];
                    if fill_random(&mut nonce).is_err() {
                        let _ = hang_up(&stream);
                        continue;
                    }
                    let conn = self.alloc_conn_id();
                    let token = PollToken(conn.get());
                    if self.poller.register(token, stream_fd(&stream), Interest::READ).is_err() {
                        let _ = hang_up(&stream);
                        continue;
                    }
                    let now = now_monotonic_ms();
                    let _ = self.core.open_connection(conn, nonce, now);
                    self.token_to_conn.insert(token, conn);
                    self.conns.insert(
                        conn,
                        ConnState {
                            stream,
                            token,
                            write_queue: VecDeque::new(),
                            write_queue_bytes: 0,
                            write_budget: TurnWriteBudget::default(),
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
                Err(err) => match accept_error_action(&err) {
                    AcceptErrorAction::Retry => continue,
                    AcceptErrorAction::Done => return false,
                    AcceptErrorAction::BackOff => {
                        let _ = self.poller.deregister(LISTENER_TOKEN);
                        self.accept_backoff_until = Some(compute_accept_backoff_deadline(Instant::now()));
                        return false;
                    }
                },
            }
        }
        false
    }

    #[cfg(unix)]
    fn read_unix_conn(&mut self, conn: ConnId) {
        let mut budget = CONN_READ_QUANTUM;
        let mut closed = false;

        while budget != 0 {
            let cap = budget.min(self.read_buf.len());
            let read_res = match self.conns.get_mut(&conn) {
                Some(c) => c.stream.read(&mut self.read_buf[..cap]),
                None => return,
            };
            match read_res {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => {
                    budget = budget.saturating_sub(n);
                    self.sync_shard_telemetry();
                    let now = now_monotonic_ms();
                    let read_buf = std::mem::take(&mut self.read_buf);
                    self.feed_conn_bytes(conn, &read_buf[..n], now);
                    self.read_buf = read_buf;
                }
                Err(err) => match classify_nonblocking_err(&err) {
                    NonBlockErr::WouldBlock => break,
                    NonBlockErr::Interrupted => continue,
                    NonBlockErr::Fatal => {
                        closed = true;
                        break;
                    }
                },
            }
        }

        if closed {
            self.on_transport_closed(conn);
        }
    }

    #[cfg(unix)]
    fn flush_unix_writes(&mut self, conn: ConnId) {
        if !self.flushing_conns.insert(conn) {
            return;
        }
        self.flush_unix_writes_inner(conn);
        self.flushing_conns.remove(&conn);
    }

    #[cfg(unix)]
    fn flush_unix_writes_inner(&mut self, conn: ConnId) {
        self.flush_unix_writes_bounded(conn, CONN_WRITE_QUANTUM, MAX_WRITEV_CALLS_PER_TURN);
    }

    #[cfg(unix)]
    fn flush_unix_writes_bounded(&mut self, conn: ConnId, max_bytes: usize, max_calls: usize) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.write_budget.sync_turn(self.turn);
            if c.write_budget.exhausted(max_bytes, max_calls) {
                if !c.write_budget.read_write_armed {
                    c.write_budget.read_write_armed = true;
                    let _ = self.poller.modify(c.token, Interest::READ_WRITE);
                }
                return;
            }
        } else {
            return;
        }
        loop {
            // Pull outbound messages up to a bounded watermark so excess data stays in `BrokerCore`
            // where 5-tier priority + WFQ and the 16 MiB `SlowReader` limit are enforced.
            while self.conns.get(&conn).is_some_and(|c| write_queue_can_pull(c.write_queue.len(), c.write_queue_bytes))
            {
                let Some(queued) = self.core.pop_outbound(conn) else {
                    break;
                };
                let is_frame = matches!(queued.msg, BrokerMsg::Frame(_));
                let drained_frame = if is_frame
                    && let Some(att) = queued.attachment_id
                    && let Some((nz, session_id)) =
                        self.conns.get_mut(&conn).and_then(|c| c.queued_frame_streams.remove(&att))
                {
                    Some((att, nz, session_id))
                } else {
                    None
                };
                let mut encoded = Vec::with_capacity(queued.encoded_bytes);
                if queued.msg.encode_to_frame(queued.stream_id, queued.req_id, &mut encoded).is_ok()
                    && let Some(c) = self.conns.get_mut(&conn)
                {
                    c.write_queue_bytes = c.write_queue_bytes.saturating_add(encoded.len());
                    c.write_queue.push_back((encoded, 0));
                }
                // Release the frame slot and retry budget-stalled frames STRICTLY AFTER pushing
                // `encoded` onto `c.write_queue` so subsequent frames can never overtake this one.
                let skip_att = if let Some((att, nz, session_id)) = drained_frame {
                    self.on_outbound_frame_drained(conn, nz, att, session_id);
                    Some(att)
                } else {
                    None
                };
                self.retry_budget_stalled_frames(conn, skip_att, now_monotonic_ms());
            }

            let Some(c) = self.conns.get_mut(&conn) else {
                return;
            };
            if c.write_queue.is_empty() {
                c.write_budget.read_write_armed = false;
                let _ = self.poller.modify(c.token, Interest::READ);
                return;
            }
            if c.write_budget.exhausted(max_bytes, max_calls) {
                c.write_budget.read_write_armed = true;
                let _ = self.poller.modify(c.token, Interest::READ_WRITE);
                return;
            }

            let slices: Vec<IoSlice<'_>> =
                c.write_queue.iter().take(MAX_WRITEV_IOVS).map(|(buf, off)| IoSlice::new(&buf[*off..])).collect();

            match write_vectored_some(&mut c.stream, &slices) {
                Ok(0) => {
                    self.on_transport_closed(conn);
                    return;
                }
                Ok(written) => {
                    c.write_budget.record(written);
                    c.write_queue_bytes = c.write_queue_bytes.saturating_sub(written);
                    advance_write_queue(&mut c.write_queue, written);
                }
                Err(err) => match classify_nonblocking_err(&err) {
                    NonBlockErr::WouldBlock => {
                        c.write_budget.would_block = true;
                        c.write_budget.read_write_armed = true;
                        let _ = self.poller.modify(c.token, Interest::READ_WRITE);
                        return;
                    }
                    NonBlockErr::Interrupted => continue,
                    NonBlockErr::Fatal => {
                        self.on_transport_closed(conn);
                        return;
                    }
                },
            }
        }
    }

    fn flush_writes(&mut self, conn: ConnId) {
        #[cfg(unix)]
        self.flush_unix_writes(conn);
        #[cfg(windows)]
        self.flush_win_writes(conn);
    }

    fn take_stalled_frame(&mut self, conn: ConnId, attachment_id: StreamAttachmentId) -> Option<StalledFrame> {
        let entry = self.conns.get_mut(&conn)?.stalled_frames.remove(&attachment_id)?;
        self.core.release_stalled_frame_bytes(conn, entry.charged_bytes());
        Some(entry)
    }

    pub(crate) fn retry_stalled_frame(&mut self, conn: ConnId, attachment_id: StreamAttachmentId, now: TimestampMs) {
        let Some(entry) = self.take_stalled_frame(conn, attachment_id) else {
            return;
        };
        match entry {
            StalledFrame::Buffered { stream_id, session, frame, .. } => {
                self.try_publish_or_stall_frame(conn, stream_id, attachment_id, session, frame, now);
            }
            StalledFrame::DeferredResync { stream_id, session, reason, needed_bytes, stalled_remaining } => {
                if !self.core.is_attachment_active(conn, stream_id, attachment_id) {
                    return;
                }
                let can_pub = self.core.can_publish_frame_now(conn, stream_id, attachment_id);
                let mut remaining = self.core.connection_budget_remaining(conn);
                let mut has_room = deferred_resync_has_room(
                    reason,
                    remaining,
                    needed_bytes,
                    stalled_remaining,
                    self.core.max_queue_bytes(),
                );
                if can_pub && !has_room {
                    let evicted = self.evict_pacer_buffered_stalled_frames(conn, needed_bytes);
                    if !evicted.is_empty() {
                        self.finish_evicted_stalled_frames(conn, &evicted);
                        remaining = self.core.connection_budget_remaining(conn);
                        has_room = deferred_resync_has_room(
                            reason,
                            remaining,
                            needed_bytes,
                            stalled_remaining,
                            self.core.max_queue_bytes(),
                        );
                    }
                }
                if can_pub && has_room {
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        self.shards[shard_idx].send(ShardCmd::ViewSlotFree {
                            session_id: session,
                            conn,
                            stream_id,
                            attachment_id,
                            force_full_sync: true,
                        });
                    }
                } else if let Some(c) = self.conns.get_mut(&conn) {
                    let next_reason = if !can_pub && !c.queued_frame_streams.contains_key(&attachment_id) {
                        FrameStallReason::Pacer
                    } else {
                        FrameStallReason::OutboundOrBudget
                    };
                    let next_stalled_remaining =
                        if reason == FrameStallReason::Pacer && next_reason == FrameStallReason::OutboundOrBudget {
                            remaining
                        } else {
                            stalled_remaining
                        };
                    c.stalled_frames.insert(
                        attachment_id,
                        StalledFrame::DeferredResync {
                            stream_id,
                            session,
                            reason: next_reason,
                            needed_bytes,
                            stalled_remaining: next_stalled_remaining,
                        },
                    );
                }
            }
        }
    }

    pub(crate) fn retry_budget_stalled_frames(
        &mut self,
        conn: ConnId,
        skip: Option<StreamAttachmentId>,
        now: TimestampMs,
    ) {
        let ready_stalled = self
            .conns
            .get(&conn)
            .map(|c| ready_stalled_attachments(&c.stalled_frames, &c.queued_frame_streams))
            .unwrap_or_default();
        for att in ready_stalled {
            if skip != Some(att) {
                self.retry_stalled_frame(conn, att, now);
            }
        }
    }

    pub(crate) fn on_outbound_frame_drained(
        &mut self,
        conn: ConnId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
        session_id: SessionId,
    ) {
        // Retry any outbound/budget-stalled frame held on the reactor for this exact attachment;
        // leave pacer-stalled frames parked until `FrameAck` arrives.
        let stalled_reason =
            self.conns.get(&conn).and_then(|c| c.stalled_frames.get(&attachment_id)).map(StalledFrame::reason);
        match stalled_reason {
            Some(FrameStallReason::OutboundOrBudget) => {
                self.retry_stalled_frame(conn, attachment_id, now_monotonic_ms());
            }
            Some(FrameStallReason::Pacer | FrameStallReason::Stale) => {}
            None => {
                if self.core.is_attachment_active(conn, stream_id, attachment_id)
                    && let Some(&shard_idx) = self.session_shard.get(&session_id)
                {
                    self.shards[shard_idx].send(ShardCmd::ViewSlotFree {
                        session_id,
                        conn,
                        stream_id,
                        attachment_id,
                        force_full_sync: false,
                    });
                }
            }
        }
    }

    pub(crate) fn try_publish_or_stall_frame(
        &mut self,
        conn: ConnId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
        session: SessionId,
        frame: Box<FrameUpdate>,
        now: TimestampMs,
    ) {
        // Verify `(conn, stream_id)` is still bound to the exact `attachment_id`
        // (globally unique across sessions, eliminating cross-session and same-session stale frames).
        if !self.core.is_attachment_active(conn, stream_id, attachment_id) {
            return;
        }
        // Release any pre-existing parked frame for this attachment BEFORE attempting publication so
        // its reserved `MemoryBudget` bytes never count against this replacement frame or leak on Ok.
        let _ = self.take_stalled_frame(conn, attachment_id);
        let mut actions = Vec::new();
        let mut publish_res = self.core.try_publish_frame(conn, stream_id, attachment_id, frame, now, &mut actions);
        let mut evicted_pacer = Vec::new();
        if let Err((retry_frame, FrameStallReason::OutboundOrBudget, encoded_bytes)) = publish_res {
            if encoded_bytes > 0 {
                evicted_pacer = self.evict_pacer_buffered_stalled_frames(conn, encoded_bytes);
            }
            if !evicted_pacer.is_empty() {
                publish_res =
                    self.core.try_publish_frame(conn, stream_id, attachment_id, retry_frame, now, &mut actions);
            } else {
                publish_res = Err((retry_frame, FrameStallReason::OutboundOrBudget, encoded_bytes));
            }
        }
        match publish_res {
            Ok(()) => {
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.queued_frame_streams.insert(attachment_id, (stream_id, session));
                }
                self.finish_evicted_stalled_frames(conn, &evicted_pacer);
                self.execute_actions(actions, now);
            }
            Err((frame, reason, encoded_bytes)) => {
                self.finish_evicted_stalled_frames(conn, &evicted_pacer);
                if reason == FrameStallReason::Stale {
                    return;
                }
                let charge =
                    if encoded_bytes != 0 { encoded_bytes } else { estimate_frame_approx_bytes(&frame).max(1) };
                if self.core.reserve_stalled_frame_bytes(conn, charge) {
                    if let Some(c) = self.conns.get_mut(&conn) {
                        c.stalled_frames.insert(
                            attachment_id,
                            StalledFrame::Buffered { stream_id, session, frame, charged_bytes: charge, reason },
                        );
                    } else {
                        self.core.release_stalled_frame_bytes(conn, charge);
                    }
                } else if let Some(c) = self.conns.get_mut(&conn) {
                    // MemoryBudget headroom is full: drop the frame payload immediately and defer a
                    // fresh `full_sync` via `ViewSlotFree` once enough memory frees (either full
                    // `needed_bytes` or strictly more remaining room above the `resync_cap` floor,
                    // preventing full-viewport extract/serialize/drop thrashing on every pop).
                    let needed_bytes = charge.min(self.core.max_queue_bytes());
                    let stalled_remaining = self.core.connection_budget_remaining(conn);
                    c.stalled_frames.insert(
                        attachment_id,
                        StalledFrame::DeferredResync { stream_id, session, reason, needed_bytes, stalled_remaining },
                    );
                }
            }
        }
    }

    /// Turns parked frames of `conn` into lightweight `DeferredResync` markers, `only` those stalled for
    /// that reason if given, until `needed_bytes` and the control reserve fit its budget. Returns the
    /// attachments they belong to.
    fn evict_stalled_frames(
        &mut self,
        conn: ConnId,
        needed_bytes: usize,
        only: Option<FrameStallReason>,
    ) -> Vec<StreamAttachmentId> {
        let max_queue_bytes = self.core.max_queue_bytes();
        let reserve = apack_core::flow::MemoryBudget::control_reserve(max_queue_bytes);
        let target = needed_bytes.saturating_add(reserve).min(max_queue_bytes);
        let evictable = |sf: &StalledFrame| {
            matches!(sf, StalledFrame::Buffered { .. }) && only.is_none_or(|reason| sf.reason() == reason)
        };
        let mut evicted = Vec::new();
        while self.core.connection_budget_remaining(conn) < target {
            let next = self
                .conns
                .get(&conn)
                .and_then(|c| c.stalled_frames.iter().find(|(_, sf)| evictable(sf)).map(|(&att, _)| att));
            let Some(att) = next else {
                break;
            };
            let Some(StalledFrame::Buffered { stream_id, session, charged_bytes, reason, .. }) =
                self.take_stalled_frame(conn, att)
            else {
                continue;
            };
            if let Some(c) = self.conns.get_mut(&conn) {
                c.stalled_frames.insert(
                    att,
                    StalledFrame::DeferredResync {
                        stream_id,
                        session,
                        reason,
                        needed_bytes: charged_bytes.min(max_queue_bytes),
                        stalled_remaining: 0,
                    },
                );
                evicted.push(att);
            }
        }
        evicted
    }

    /// Evicts frames parked on unacknowledged frames of paused sibling tabs, so a foreground tab never
    /// freezes behind a background tab's parked bytes.
    fn evict_pacer_buffered_stalled_frames(&mut self, conn: ConnId, needed_bytes: usize) -> Vec<StreamAttachmentId> {
        self.evict_stalled_frames(conn, needed_bytes, Some(FrameStallReason::Pacer))
    }

    /// Evicts parked frames whatever they wait for.
    fn evict_buffered_stalled_frames(&mut self, conn: ConnId, needed_bytes: usize) -> Vec<StreamAttachmentId> {
        self.evict_stalled_frames(conn, needed_bytes, None)
    }

    /// Stamps `DeferredResync.stalled_remaining` with `conn`'s post-enqueue remaining budget so
    /// the `remaining > stalled_remaining && remaining >= resync_cap` wakeup path stays live.
    fn finish_evicted_stalled_frames(&mut self, conn: ConnId, evicted: &[StreamAttachmentId]) {
        if evicted.is_empty() {
            return;
        }
        let post_remaining = self.core.connection_budget_remaining(conn);
        if let Some(c) = self.conns.get_mut(&conn) {
            for &att in evicted {
                if let Some(StalledFrame::DeferredResync { stalled_remaining, .. }) = c.stalled_frames.get_mut(&att) {
                    *stalled_remaining = post_remaining;
                }
            }
        }
    }

    pub(crate) fn feed_conn_bytes(&mut self, conn: ConnId, bytes: &[u8], now: TimestampMs) {
        // Bound worst-case synchronous reply amplification (~5.3x for pipelined 14-byte frames
        // plus one completed split frame producing a ~74B `Error`/`Metrics` reply) so droppable
        // sibling frames yield before `SlowReader`.
        let evicted = self.evict_buffered_stalled_frames(conn, bytes.len().saturating_mul(6).saturating_add(74));
        let mut actions = Vec::new();
        self.core.feed_bytes(conn, bytes, now, &mut actions);
        self.finish_evicted_stalled_frames(conn, &evicted);
        if self.core.is_lifecycle_client_ready(conn) {
            self.ever_connected = true;
        }
        self.execute_actions(actions, now);
        if !evicted.is_empty() {
            self.retry_budget_stalled_frames(conn, None, now);
        }
    }

    fn evict_buffered_for_session(
        &mut self,
        session: SessionId,
        require_raw_output: bool,
        per_stream_bytes: usize,
    ) -> Vec<(ConnId, Vec<StreamAttachmentId>)> {
        let conns_to_evict: Vec<(ConnId, usize)> = self
            .conns
            .keys()
            .copied()
            .filter_map(|cid| {
                let count =
                    std::num::NonZeroUsize::new(self.core.conn_session_stream_count(cid, session, require_raw_output))?;
                Some((cid, count.get().saturating_mul(per_stream_bytes)))
            })
            .collect();
        let mut out = Vec::with_capacity(conns_to_evict.len());
        for (cid, needed_bytes) in conns_to_evict {
            out.push((cid, self.evict_buffered_stalled_frames(cid, needed_bytes)));
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_message_evicting(
        &mut self,
        conn: ConnId,
        stream_id: StreamId,
        req_id: RequestId,
        priority: OutboundPriority,
        msg: BrokerMsg,
        now: TimestampMs,
    ) {
        let Some(needed) = evict_bytes_for_message(apack_core::broker::estimate_encoded_bytes(&msg), req_id) else {
            return;
        };
        let evicted = self.evict_buffered_stalled_frames(conn, needed);
        let mut actions = Vec::new();
        self.core.enqueue_message(conn, stream_id, req_id, priority, msg, now, &mut actions);
        self.finish_evicted_stalled_frames(conn, &evicted);
        self.execute_actions(actions, now);
    }

    fn publish_final_view(
        &mut self,
        conn: ConnId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
        view: &apack_core::session::FinalView,
        now: TimestampMs,
    ) {
        let Some(needed) = self.core.final_view_charge(conn, stream_id, attachment_id, view) else {
            return;
        };
        let _ = self.take_stalled_frame(conn, attachment_id);
        if let Some(c) = self.conns.get_mut(&conn) {
            c.queued_frame_streams.remove(&attachment_id);
        }
        let evicted = self.evict_buffered_stalled_frames(conn, needed);
        let mut actions = Vec::new();
        self.core.publish_final_view(conn, stream_id, attachment_id, view, now, &mut actions);
        self.finish_evicted_stalled_frames(conn, &evicted);
        self.execute_actions(actions, now);
    }

    /// Counts one more command of `conn` in flight, holding `payload` bytes, or answers `Busy` past either
    /// limit.
    fn try_acquire_permit_from(
        &mut self,
        conn: ConnId,
        stream_id: StreamId,
        req_id: RequestId,
        now: TimestampMs,
        interactive_input: bool,
        payload: usize,
    ) -> Option<Arc<ShardCmdPermit>> {
        let c = self.conns.get(&conn)?;
        let (counter, bytes, limit) = if interactive_input {
            (&c.inflight_input_cmds, &c.inflight_input_bytes, MAX_INFLIGHT_INPUT_CMDS_PER_CONN)
        } else {
            (&c.inflight_shard_cmds, &c.inflight_shard_bytes, MAX_INFLIGHT_SHARD_CMDS_PER_CONN)
        };
        let permit = ShardCmdPermit::try_acquire_with_wake(
            counter,
            limit,
            Some(Arc::clone(&c.fin_pending)),
            Some(Arc::clone(&self.wake_reactor)),
        )
        .and_then(|permit| permit.holding(bytes, payload, MAX_INFLIGHT_BYTES_PER_CONN));
        match permit {
            Some(permit) => Some(Arc::new(permit)),
            None => {
                self.enqueue_message_evicting(
                    conn,
                    stream_id,
                    req_id,
                    OutboundPriority::Control,
                    BrokerMsg::Error {
                        code: ErrorCode::Busy,
                        message: String::from("too many in-flight shard commands"),
                    },
                    now,
                );
                None
            }
        }
    }

    /// Counts one more unanswered `Wait` for `conn`, or answers `Busy` past
    /// [`MAX_PENDING_WAITS_PER_CONN`].
    fn try_acquire_wait_hold(
        &mut self,
        conn: ConnId,
        req_id: RequestId,
        now: TimestampMs,
    ) -> Option<Arc<ShardCmdPermit>> {
        let (counter, fin_pending) =
            self.conns.get(&conn).map(|c| (Arc::clone(&c.pending_waits), Arc::clone(&c.fin_pending)))?;
        match ShardCmdPermit::try_acquire_with_wake(
            &counter,
            MAX_PENDING_WAITS_PER_CONN,
            Some(fin_pending),
            Some(Arc::clone(&self.wake_reactor)),
        ) {
            Some(hold) => Some(Arc::new(hold)),
            None => {
                self.enqueue_message_evicting(
                    conn,
                    StreamId::CONTROL,
                    req_id,
                    OutboundPriority::Control,
                    BrokerMsg::Error { code: ErrorCode::Busy, message: String::from("too many pending waits") },
                    now,
                );
                None
            }
        }
    }

    fn try_acquire_shard_permit(
        &mut self,
        conn: ConnId,
        stream_id: StreamId,
        req_id: RequestId,
        now: TimestampMs,
    ) -> Option<Arc<ShardCmdPermit>> {
        self.try_acquire_permit_from(conn, stream_id, req_id, now, false, 0)
    }

    fn close_pending_fin_conn(&mut self, conn: ConnId, now: TimestampMs) {
        let mut actions = Vec::new();
        self.core.close_connection(conn, CloseReason::ClientFin, now, &mut actions);
        self.execute_actions(actions, now);
    }

    fn maybe_finish_pending_fin(&mut self, conn: ConnId, now: TimestampMs) {
        let ready_to_close =
            self.conns.get(&conn).is_some_and(|c| c.fin_pending.load(Ordering::SeqCst) && !c.has_inflight_cmds());
        if ready_to_close {
            self.close_pending_fin_conn(conn, now);
        }
    }

    fn reap_pending_fin_conns(&mut self, now: TimestampMs) {
        let ready: Vec<ConnId> = self
            .conns
            .iter()
            .filter_map(|(&conn, c)| (c.fin_pending.load(Ordering::SeqCst) && !c.has_inflight_cmds()).then_some(conn))
            .collect();
        for conn in ready {
            self.close_pending_fin_conn(conn, now);
        }
    }

    pub(crate) fn on_transport_closed(&mut self, conn: ConnId) {
        self.close_conn_transport(conn);
        let now = now_monotonic_ms();
        let mut actions = Vec::new();
        self.core.close_connection(conn, CloseReason::TransportClosed, now, &mut actions);
        // Cancel any pending Wait requests owned by this connection across all shards.
        for shard in &self.shards {
            shard.send(ShardCmd::CancelConnWaiters { conn });
        }
        prune_pending_lists_for_conn(&mut self.pending_lists, conn);
        self.execute_actions(actions, now);
    }

    fn close_conn_transport(&mut self, conn: ConnId) {
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        #[cfg(unix)]
        {
            let _ = self.poller.deregister(c.token);
            self.token_to_conn.remove(&c.token);
            let _ = hang_up(&c.stream);
            self.maybe_resume_unix_accept(true, Instant::now());
        }
        #[cfg(windows)]
        {
            (c.win.close_abrupt)();
        }
    }

    fn handle_shard_event(&mut self, event: ReactorEvent) {
        let now = now_monotonic_ms();
        match event {
            ReactorEvent::SendMsg { conn, stream_id, attachment, req_id, priority, msg, permit } => {
                let mut valid = true;
                if let Some(att) = attachment {
                    if let BrokerMsg::Attached { stream_id: attached_sid, .. } = &msg {
                        // Always deliver the RPC reply; confirm the stream ONLY when `(conn, attached_sid)`
                        // still belongs to this exact `attachment_id`.
                        let _ = self.core.confirm_attach(conn, *attached_sid, att);
                    } else {
                        match NonZeroStreamId::new(stream_id.raw()) {
                            Some(nz) if self.core.is_attachment_active(conn, nz, att) => {}
                            _ => valid = false,
                        }
                    }
                }
                if valid {
                    self.enqueue_message_evicting(conn, stream_id, req_id, priority, msg, now);
                }
                drop(permit);
                self.maybe_finish_pending_fin(conn, now);
            }
            ReactorEvent::PublishFrame { conn, stream_id, attachment_id, session, frame } => {
                self.try_publish_or_stall_frame(conn, stream_id, attachment_id, session, frame, now);
            }
            ReactorEvent::FinalView { conn, stream_id, attachment_id, view } => {
                self.publish_final_view(conn, stream_id, attachment_id, &view, now);
            }
            ReactorEvent::RawOutputDropped { conn, stream_id, attachment_id, bytes } => {
                self.core.record_raw_tail_loss(conn, stream_id, attachment_id, bytes);
            }
            ReactorEvent::PublishRawOutput { session, bytes, credit } => {
                let len = bytes.len();
                // Scale per confirmed `RAW_OUTPUT` stream on each connection by worst-case 3x
                // invalid-UTF-8 (`U+FFFD`) expansion + chunk framing overhead.
                let per_stream = len.saturating_mul(3).saturating_add(256);
                let evicted_by_conn = self.evict_buffered_for_session(session, true, per_stream);
                let mut actions = Vec::new();
                self.core.publish_raw_output(session, &bytes, now, &mut actions);
                for (cid, evicted) in &evicted_by_conn {
                    self.finish_evicted_stalled_frames(*cid, evicted);
                }
                self.execute_actions(actions, now);
                for (cid, evicted) in evicted_by_conn {
                    if !evicted.is_empty() {
                        self.retry_budget_stalled_frames(cid, None, now);
                    }
                }
                // The bytes are now in the connections' outbound queues, under their budgets.
                drop(credit);
            }
            ReactorEvent::PushEvent { conn, stream_id, attachment, priority, msg, credit, final_commands } => {
                let active = attachment.is_none_or(|att| {
                    NonZeroStreamId::new(stream_id.raw())
                        .is_some_and(|nz| self.core.is_attachment_active(conn, nz, att))
                });
                if active {
                    // Final frames are already on the Event lane. Keep the authoritative
                    // snapshot behind them, before Exited can retire this stream.
                    if let Some(history) = final_commands {
                        let snapshot = &history.0;
                        let Some(needed) = self.core.final_commands_charge(conn, snapshot) else { return };
                        let evicted = self.evict_buffered_stalled_frames(conn, needed);
                        let mut actions = Vec::new();
                        self.core.publish_final_commands(conn, stream_id, snapshot, now, &mut actions);
                        self.finish_evicted_stalled_frames(conn, &evicted);
                        self.execute_actions(actions, now);
                    }
                    self.enqueue_message_evicting(conn, stream_id, RequestId::PUSH, priority, msg, now);
                }
                drop(credit);
            }
            ReactorEvent::SessionRegistered { session, owner, shard_idx, rewound, kept } => {
                let teardowns = self.starting.remove(&session).map_or(0, |s| s.teardowns);
                self.session_shard.insert(session, shard_idx);
                self.session_kept.insert(session, kept);
                let mut actions = Vec::new();
                if rewound {
                    self.core.register_session(session, SessionLifetime::ConnBound(owner), true, &mut actions);
                } else {
                    self.core.register_spawned_session(session, kept, teardowns, &mut actions);
                }
                self.execute_actions(actions, now);
            }
            ReactorEvent::AttachRefused { conn, stream_id, attachment_id } => {
                self.core.abort_attach(conn, stream_id, attachment_id);
            }
            ReactorEvent::SpawnOrRewindFailed { session } => {
                self.starting.remove(&session);
            }
            ReactorEvent::SessionEnded { session } => {
                self.session_shard.remove(&session);
                self.session_kept.remove(&session);
                let mut freed_by_conn = Vec::new();
                for (&conn, c) in &mut self.conns {
                    let freed = prune_ended_session_frames(&mut c.stalled_frames, &mut c.queued_frame_streams, session);
                    freed_by_conn.push((conn, freed));
                }
                for (conn, freed) in freed_by_conn {
                    self.core.release_stalled_frame_bytes(conn, freed);
                    if freed != 0 {
                        self.retry_budget_stalled_frames(conn, None, now);
                    }
                }
                let evicted_by_conn = self.evict_buffered_for_session(session, false, 2048);
                let mut actions = Vec::new();
                self.core.unregister_session(session, "session ended", now, &mut actions);
                for (cid, evicted) in evicted_by_conn {
                    self.finish_evicted_stalled_frames(cid, &evicted);
                }
                self.execute_actions(actions, now);
            }
            ReactorEvent::SessionListPart { list_id, sessions, permit } => {
                let conn_opt = self.pending_lists.get(&list_id).map(|p| p.conn);
                let ready = if let Some(pending) = self.pending_lists.get_mut(&list_id) {
                    pending.collected.extend(sessions);
                    pending.remaining_shards = pending.remaining_shards.saturating_sub(1);
                    pending.remaining_shards == 0
                } else {
                    false
                };
                if ready && let Some(mut pending) = self.pending_lists.remove(&list_id) {
                    pending.collected.sort_by_key(|s| s.id);
                    self.enqueue_message_evicting(
                        pending.conn,
                        StreamId::CONTROL,
                        pending.req_id,
                        OutboundPriority::Control,
                        BrokerMsg::SessionsList { sessions: pending.collected },
                        now,
                    );
                }
                drop(permit);
                if let Some(conn) = conn_opt {
                    self.maybe_finish_pending_fin(conn, now);
                }
            }
        }
    }

    pub(crate) fn execute_actions(&mut self, actions: Vec<BrokerAction>, now: TimestampMs) {
        let mut pending_outbound = HashSet::new();
        for action in actions {
            match action {
                BrokerAction::OutboundReady(conn) => {
                    pending_outbound.insert(conn);
                }
                BrokerAction::ClientFin(conn) => {
                    if pending_outbound.remove(&conn) {
                        self.flush_writes(conn);
                    }
                    let has_inflight = if let Some(c) = self.conns.get(&conn) {
                        // SeqCst Dekker pair with `ShardCmdPermit::drop`.
                        c.fin_pending.store(true, Ordering::SeqCst);
                        #[cfg(unix)]
                        {
                            // Keep `Interest::READ` armed so abrupt peer close/EOF cancels in-flight
                            // waits and frees connection slots immediately (`M3`). Preserve
                            // `Interest::READ_WRITE` if the turn write budget was already exhausted
                            // while outbound bytes remain queued in `BrokerCore`.
                            let has_pending_write = !c.write_queue.is_empty() || c.write_budget.read_write_armed;
                            let interest = if has_pending_write { Interest::READ_WRITE } else { Interest::READ };
                            let _ = self.poller.modify(c.token, interest);
                        }
                        c.has_inflight_cmds()
                    } else {
                        false
                    };
                    if !has_inflight {
                        let mut close_actions = Vec::new();
                        self.core.close_connection(conn, CloseReason::ClientFin, now, &mut close_actions);
                        self.execute_actions(close_actions, now);
                    }
                }
                BrokerAction::CloseConn { conn, reason, final_error, drained } => {
                    #[cfg(unix)]
                    if let Some(mut c) = self.conns.remove(&conn) {
                        self.token_to_conn.remove(&c.token);
                        let want_graceful = should_graceful_drain_unix(reason, drained.len(), final_error.is_some());
                        for queued in drained {
                            let mut encoded = Vec::with_capacity(queued.encoded_bytes);
                            if queued.msg.encode_to_frame(queued.stream_id, queued.req_id, &mut encoded).is_ok() {
                                c.write_queue.push_back((encoded, 0));
                            }
                        }
                        if let Some((stream_id, req_id, msg)) = final_error {
                            let mut encoded = Vec::new();
                            if msg.encode_to_frame(stream_id, req_id, &mut encoded).is_ok() {
                                c.write_queue.push_back((encoded, 0));
                            }
                        }
                        if want_graceful {
                            if matches!(
                                drain_unix_queue_nonblocking(&mut c.stream, &mut c.write_queue),
                                DrainProgress::Pending { .. }
                            ) {
                                let _ = self.poller.modify(c.token, Interest::WRITE);
                                self.draining_unix.insert(
                                    c.token,
                                    DrainingUnixConn {
                                        stream: c.stream,
                                        write_queue: c.write_queue,
                                        deadline: ClosingDeadline::new(Instant::now(), self.graceful_drain_timeout),
                                    },
                                );
                            } else {
                                let _ = self.poller.deregister(c.token);
                                drop(c.stream);
                                self.maybe_resume_unix_accept(true, Instant::now());
                            }
                        } else {
                            let _ = self.poller.deregister(c.token);
                            let _ = hang_up(&c.stream);
                            self.maybe_resume_unix_accept(true, Instant::now());
                        }
                    }
                    #[cfg(windows)]
                    self.begin_win_close(conn, reason, drained, final_error);
                    let mut close_actions = Vec::new();
                    self.core.close_connection(conn, reason, now, &mut close_actions);
                    for shard in &self.shards {
                        shard.send(ShardCmd::CancelConnWaiters { conn });
                    }
                    prune_pending_lists_for_conn(&mut self.pending_lists, conn);
                    self.execute_actions(close_actions, now);
                }
                BrokerAction::SpawnSession { conn, req_id, spec, teardowns } => {
                    let payload = spawn_payload_bytes(&spec);
                    let Some(permit) =
                        self.try_acquire_permit_from(conn, StreamId::CONTROL, req_id, now, false, payload)
                    else {
                        continue;
                    };
                    let (session_id, shard_idx) = self.place_session(teardowns);
                    self.shards[shard_idx]
                        .send_with_permit(ShardCmd::Spawn { session_id, conn, req_id, spec }, Some(permit));
                }
                BrokerAction::KillSession { conn, req_id, session } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now)
                    {
                        self.shards[shard_idx]
                            .send_with_permit(ShardCmd::Kill { session_id: session, conn, req_id }, Some(permit));
                    }
                }
                BrokerAction::SignalSession { conn, req_id, session, signal, scope } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now)
                    {
                        self.shards[shard_idx].send_with_permit(
                            ShardCmd::Signal { session_id: session, conn, req_id, signal, scope },
                            Some(permit),
                        );
                    }
                }
                BrokerAction::QueryOwns { conn, req_id, session, pid } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now)
                    {
                        self.shards[shard_idx]
                            .send_with_permit(ShardCmd::Owns { session_id: session, conn, req_id, pid }, Some(permit));
                    }
                }
                BrokerAction::ListSessions { conn, req_id } => {
                    let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now) else {
                        continue;
                    };
                    let list_id = self.alloc_list_id();
                    self.pending_lists.insert(
                        list_id,
                        PendingList { conn, req_id, remaining_shards: self.shards.len(), collected: Vec::new() },
                    );
                    for shard in &self.shards {
                        shard.send_with_permit(ShardCmd::ListSessions { list_id, conn }, Some(Arc::clone(&permit)));
                    }
                }
                BrokerAction::RewindRecording { conn, req_id, record_dir, at_ms } => {
                    let payload = record_dir.len();
                    let Some(permit) =
                        self.try_acquire_permit_from(conn, StreamId::CONTROL, req_id, now, false, payload)
                    else {
                        continue;
                    };
                    // It goes with its own connection, whatever the leases do.
                    let (session_id, shard_idx) = self.place_session(0);
                    self.shards[shard_idx].send_with_permit(
                        ShardCmd::Rewind { session_id, conn, req_id, record_dir, at_ms },
                        Some(permit),
                    );
                }
                BrokerAction::SeekRecording { conn, req_id, session, at_ms } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now)
                    {
                        self.shards[shard_idx].send_with_permit(
                            ShardCmd::Seek { session_id: session, conn, req_id, at_ms },
                            Some(permit),
                        );
                    }
                }
                BrokerAction::SetSessionKept { conn, req_id, session, kept } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        if let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now) {
                            // `SetKept` rides FIFO `Lane::Priority`, so record the dispatched value
                            // synchronously: any later `Busy` rollback restores this exact state and
                            // no stale async echo can clobber newer `Keep` transitions.
                            self.session_kept.insert(session, kept);
                            self.shards[shard_idx].send_with_permit(
                                ShardCmd::SetKept { session_id: session, conn, req_id, kept },
                                Some(permit),
                            );
                        } else if let Some(&prev) = self.session_kept.get(&session) {
                            self.core.set_session_kept(session, prev);
                        }
                    }
                }
                BrokerAction::WaitSession { conn, req_id, session, condition, timeout_ms } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(hold) = self.try_acquire_wait_hold(conn, req_id, now)
                        && let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now)
                    {
                        self.shards[shard_idx].send_with_permit(
                            ShardCmd::Wait {
                                session_id: session,
                                conn,
                                req_id,
                                condition,
                                timeout_ms,
                                hold: Some(hold),
                            },
                            Some(permit),
                        );
                    }
                }
                BrokerAction::StreamAttached {
                    conn,
                    req_id,
                    stream_id,
                    attachment_id,
                    session,
                    flags,
                    initial_viewport,
                } => {
                    let Some(&shard_idx) = self.session_shard.get(&session) else {
                        self.core.abort_attach(conn, stream_id, attachment_id);
                        continue;
                    };
                    let Some(permit) = self.try_acquire_shard_permit(conn, StreamId::CONTROL, req_id, now) else {
                        self.core.abort_attach(conn, stream_id, attachment_id);
                        continue;
                    };
                    self.shards[shard_idx].send_with_permit(
                        ShardCmd::Attach {
                            session_id: session,
                            conn,
                            req_id,
                            stream_id,
                            attachment_id,
                            flags,
                            initial_viewport,
                        },
                        Some(permit),
                    );
                }
                BrokerAction::StreamDetached { conn, stream_id, attachment_id, session } => {
                    let _ = self.take_stalled_frame(conn, attachment_id);
                    if let Some(c) = self.conns.get_mut(&conn) {
                        c.queued_frame_streams.remove(&attachment_id);
                    }
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        self.shards[shard_idx].send(ShardCmd::Detach {
                            session_id: session,
                            conn,
                            stream_id,
                            attachment_id,
                        });
                    }
                }
                BrokerAction::DispatchToSession { conn, stream_id, attachment_id, req_id, session, msg } => {
                    let (interactive, payload) = (is_interactive_input_msg(&msg), request_payload_bytes(&msg));
                    let stream = stream_id.as_stream_id();
                    if let Some(&shard_idx) = self.session_shard.get(&session)
                        && let Some(permit) =
                            self.try_acquire_permit_from(conn, stream, req_id, now, interactive, payload)
                    {
                        self.shards[shard_idx].send_with_permit(
                            ShardCmd::StreamMsg { session_id: session, conn, stream_id, attachment_id, req_id, msg },
                            Some(permit),
                        );
                    }
                }
                BrokerAction::FrameCreditUpdated { conn, attachment_id, .. } => {
                    // Retry any stalled frame parked on the reactor for `attachment_id`.
                    // Never mint a `ViewSlotFree` token here for buffered frames: the shard's 1-slot
                    // token is released strictly when an outbound frame drains in `on_outbound_frame_drained`
                    // (or when a `DeferredResync` clears under budget headroom).
                    self.retry_stalled_frame(conn, attachment_id, now);
                }
                BrokerAction::SetPtyPaused { session, paused } => {
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        self.shards[shard_idx].send(ShardCmd::SetPtyPaused { session_id: session, paused });
                    }
                }
                BrokerAction::TeardownNonKeptSessions => {
                    let pinned: HashSet<SessionId> =
                        self.session_shard.keys().copied().filter(|&s| self.core.is_session_pinned(s)).collect();
                    for shard in &self.shards {
                        shard.send(ShardCmd::TeardownNonKept { pinned: pinned.clone() });
                    }
                }
                BrokerAction::SessionUnpinned(session) => {
                    let broker_lease_active = self.core.has_active_broker_lease();
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        self.shards[shard_idx]
                            .send(ShardCmd::SessionUnpinned { session_id: session, broker_lease_active });
                    }
                }
                BrokerAction::TeardownSession(session) => {
                    if let Some(&shard_idx) = self.session_shard.get(&session) {
                        self.shards[shard_idx].send(ShardCmd::TeardownSession { session_id: session });
                    }
                }
            }
        }
        for conn in pending_outbound {
            self.flush_writes(conn);
        }
    }
}

/// Returns `true` when a `DeferredResync` entry has enough newly freed connection budget to
/// request a fresh `full_sync` without thrashing on every unrelated outbound pop.
///
/// A `Pacer`-stalled stream has not yet attempted publication under the current budget, so once
/// `FrameAck` re-opens the pacer it is allowed one attempt whenever `remaining >= resync_cap`
/// (or `>= needed_bytes`); if that attempt still fails budget, `try_publish_or_stall_frame`
/// re-parks it as `OutboundOrBudget` with the exact wire size and current remaining budget.
pub(crate) fn deferred_resync_has_room(
    reason: FrameStallReason,
    remaining: usize,
    needed_bytes: usize,
    stalled_remaining: usize,
    max_queue_bytes: usize,
) -> bool {
    let resync_cap = apack_core::flow::MemoryBudget::control_reserve(max_queue_bytes);
    if reason == FrameStallReason::Pacer {
        return remaining >= needed_bytes || remaining >= resync_cap;
    }
    remaining >= needed_bytes || (remaining > stalled_remaining && remaining >= resync_cap)
}

#[cfg(all(test, windows))]
pub(crate) use reactor_unit_tests::new_win_flush_test_reactor;

#[cfg(test)]
mod reactor_unit_tests {
    #[cfg(windows)]
    pub(crate) fn new_win_flush_test_reactor(
        win_ev_tx: std::sync::mpsc::SyncSender<crate::transport_windows::WinTransportEvent>,
        win_wake: std::sync::Arc<dyn Fn() + Send + Sync>,
    ) -> super::ReactorState {
        use std::collections::{HashMap, HashSet};
        use std::sync::atomic::AtomicBool;
        use std::sync::{Arc, Mutex};
        use std::time::{Duration, Instant};

        super::ReactorState {
            core: apack_core::broker::BrokerCore::new(apack_core::auth::AuthConfig::None),
            shards: Vec::new(),
            image_store: Arc::new(Mutex::new(apack_vt_ghostty::ImageStore::default())),
            image_store_bytes: 0,
            conns: HashMap::new(),
            flushing_conns: HashSet::new(),
            next_conn_id: 1,
            next_session_id: 1,
            next_list_id: 1,
            session_shard: HashMap::new(),
            session_kept: HashMap::new(),
            starting: HashMap::new(),
            pending_lists: HashMap::new(),
            ever_connected: false,
            started_at: Instant::now(),
            start_grace: Duration::from_secs(60),
            kill_escalate_after: Duration::from_secs(1),
            graceful_drain_timeout: Duration::from_millis(500),
            shutting_down: false,
            shutdown_deadline: None,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            wake_reactor: Arc::clone(&win_wake),
            hold: None,
            socket_path: String::new(),
            win_listener: None,
            win_accept_thread: None,
            win_ev_tx,
            win_wake,
            draining_win: HashMap::new(),
        }
    }

    #[cfg(unix)]
    use super::*;
    #[cfg(unix)]
    use apack_core::auth::AuthConfig;
    #[cfg(unix)]
    use apack_os::transport::{bind_local_listener, connect_local_stream};
    #[cfg(unix)]
    use apack_proto::PROTOCOL_VERSION;
    #[cfg(unix)]
    use apack_proto::types::{CursorShape, CursorState, FrameCredit, GridSize, SubFlags, ViewModes};

    #[cfg(unix)]
    fn make_frame(text: &str) -> Box<FrameUpdate> {
        let mut rows = Vec::new();
        if !text.is_empty() {
            rows.push(apack_proto::types::PackedRow {
                line: 0,
                flags: 0,
                text: text.to_owned(),
                runs: Vec::new(),
                styles: Vec::new(),
                links: Vec::new(),
                pieces: Vec::new(),
            });
        }
        Box::new(FrameUpdate {
            seq: 0,
            epoch: 0,
            size: GridSize::new(80, 24).unwrap(),
            first_active_line: 0,
            scrollback_lines: 0,
            scroll_delta: 0,
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes::default(),
            palette: None,
            rows,
            images_gen: 0,
            full_sync: true,
        })
    }

    #[cfg(unix)]
    fn make_test_reactor(
        max_queue_bytes: usize,
    ) -> (tempfile::TempDir, String, ReactorState, Arc<Mutex<crate::shard::ShardMailboxState>>) {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("r.sock").to_string_lossy().into_owned();
        let listener = bind_local_listener(&sock).unwrap();
        set_listener_nonblocking(&listener, true).unwrap();
        let mut poller = PtyPoller::new().unwrap();
        poller.register(LISTENER_TOKEN, listener_fd(&listener), Interest::READ).unwrap();
        let (shard, mailbox) = ShardHandle::dummy_for_test();
        let state = ReactorState {
            core: BrokerCore::with_queue_cap(AuthConfig::None, max_queue_bytes),
            shards: vec![shard],
            image_store: Arc::new(Mutex::new(ImageStore::default())),
            image_store_bytes: 0,
            conns: HashMap::new(),
            flushing_conns: HashSet::new(),
            next_conn_id: 1,
            next_session_id: 1,
            next_list_id: 1,
            session_shard: HashMap::new(),
            session_kept: HashMap::new(),
            starting: HashMap::new(),
            pending_lists: HashMap::new(),
            ever_connected: false,
            started_at: Instant::now(),
            start_grace: Duration::from_secs(60),
            kill_escalate_after: Duration::from_secs(1),
            graceful_drain_timeout: Duration::from_millis(500),
            shutting_down: false,
            shutdown_deadline: None,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            wake_reactor: Arc::new(|| {}),
            listener: Some(listener),
            hold: None,
            poller,
            token_to_conn: HashMap::new(),
            draining_unix: HashMap::new(),
            read_buf: vec![0u8; 4096],
            accept_backoff_until: None,
            turn: 0,
        };
        (tmp, sock, state, mailbox)
    }

    #[cfg(unix)]
    fn attach_conn_stream(
        sock: &str,
        state: &mut ReactorState,
        sid: SessionId,
        credit: FrameCredit,
    ) -> (ConnId, NonZeroStreamId, StreamAttachmentId, Stream) {
        let client_end = connect_local_stream(sock).unwrap();
        let server_end = state.listener.as_ref().unwrap().accept().unwrap();
        set_stream_nonblocking(&server_end, true).unwrap();
        let conn = state.alloc_conn_id();
        let tok = PollToken(conn.get());
        state.poller.register(tok, stream_fd(&server_end), Interest::READ).unwrap();
        state.token_to_conn.insert(tok, conn);
        let now = TimestampMs::from_millis(1);
        state.core.open_connection(conn, [0u8; 32], now).unwrap();
        state.conns.insert(
            conn,
            ConnState {
                stream: server_end,
                token: tok,
                write_queue: VecDeque::new(),
                write_queue_bytes: 0,
                write_budget: TurnWriteBudget::default(),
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
        let mut wire = Vec::new();
        ClientMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            client_nonce: [1u8; 32],
            client_name: String::from("test"),
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(1), &mut wire)
        .unwrap();
        let st = NonZeroStreamId::new(1).unwrap();
        ClientMsg::Attach {
            session: sid,
            stream_id: st,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: credit,
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(2), &mut wire)
        .unwrap();
        let mut actions = Vec::new();
        state.core.feed_bytes(conn, &wire, now, &mut actions);
        // Drain HelloOk from outbound so budget starts clean at 0.
        while state.core.pop_outbound(conn).is_some() {}
        let att = state.core.stream_attachment(conn, st).expect("attached");
        (conn, st, att, client_end)
    }

    #[cfg(unix)]
    #[test]
    fn pr3_reactor_emfile_backoff_stalled_budget_resync_fin_reap_and_stale_send() {
        let (_tmp, sock, mut state, mailbox) = make_test_reactor(512);
        let now = TimestampMs::from_millis(10);

        // 1. EMFILE backoff deadline & `maybe_resume_unix_accept` across force/deadline/exact-boundary/shutdown.
        let t0 = Instant::now();
        let dl = compute_accept_backoff_deadline(t0);
        assert_eq!(dl, t0 + ACCEPT_EMFILE_BACKOFF);

        let _ = state.poller.deregister(LISTENER_TOKEN);
        state.accept_backoff_until = Some(dl);
        state.maybe_resume_unix_accept(false, t0);
        assert!(state.accept_backoff_until.is_some(), "must not resume before deadline when force=false");
        state.maybe_resume_unix_accept(true, t0);
        assert!(state.accept_backoff_until.is_none(), "force=true must resume listener immediately");

        let _ = state.poller.deregister(LISTENER_TOKEN);
        state.accept_backoff_until = Some(dl);
        state.maybe_resume_unix_accept(false, dl);
        assert!(state.accept_backoff_until.is_none(), "exact deadline boundary (now == until) must resume listener");

        state.accept_backoff_until = Some(dl);
        state.shutting_down = true;
        state.maybe_resume_unix_accept(false, dl);
        assert!(state.accept_backoff_until.is_none(), "shutting_down must clear backoff without registering");
        state.shutting_down = false;

        // 2. Stalled frame MemoryBudget charging, DeferredResync, retry_budget_stalled_frames, and SessionEnded cleanup.
        let sid = SessionId::new(1).unwrap();
        state.session_shard.insert(sid, 0);
        let mut reg_actions = Vec::new();
        state.core.register_session(sid, SessionLifetime::Kept, false, &mut reg_actions);
        let (conn, st, att, _peer) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 0, max_bytes: 65_536 });

        // Pacer-stalled frame charges approx bytes against MemoryBudget; take_stalled_frame releases it!
        state.try_publish_or_stall_frame(conn, st, att, sid, make_frame("small"), now);
        let used = state.core.connection_budget_used(conn).unwrap();
        assert!(used > 0, "pacer-stalled frame must charge MemoryBudget");
        let taken = state.take_stalled_frame(conn, att).expect("stalled present");
        assert!(matches!(taken, StalledFrame::Buffered { reason: FrameStallReason::Pacer, .. }));
        assert_eq!(state.core.connection_budget_used(conn).unwrap(), 0, "take_stalled_frame must release budget");

        // Stalled frame exceeding 512B budget drops payload immediately into DeferredResync with
        // `needed_bytes` capped to the Control/Event headroom reserve (`512 / 4 = 128`) so sibling
        // paused streams can never permanently wedge this stream!
        let (conn2, st2, att2, _peer2) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 4, max_bytes: 65_536 });
        // Enqueue a ~460B ordered message in OutboundQueue (remaining ~52B < 128B resync cap) so a
        // ~200B frame fails both OutboundQueue and reserve_stalled_frame_bytes -> DeferredResync!
        let mut fill_actions = Vec::new();
        state.core.enqueue_message(
            conn2,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Event,
            BrokerMsg::Title { title: "X".repeat(440) },
            now,
            &mut fill_actions,
        );
        state.try_publish_or_stall_frame(conn2, st2, att2, sid, make_frame(&"A".repeat(150)), now);
        assert!(matches!(
            state.conns[&conn2].stalled_frames.get(&att2),
            Some(StalledFrame::DeferredResync {
                reason: FrameStallReason::OutboundOrBudget,
                needed_bytes,
                stalled_remaining,
                ..
            }) if *needed_bytes > 128 && *stalled_remaining < 128
        ));
        // Still insufficient headroom (remaining < 128): retry keeps DeferredResync as OutboundOrBudget!
        state.retry_budget_stalled_frames(conn2, None, now);
        assert!(matches!(
            state.conns[&conn2].stalled_frames.get(&att2),
            Some(StalledFrame::DeferredResync { reason: FrameStallReason::OutboundOrBudget, .. })
        ));
        assert!(mailbox.lock().unwrap().is_empty());

        // When pacer closes (`max_frames = 0`) and not in queued_frame_streams, retry updates reason to Pacer!
        let mut ack_wire = Vec::new();
        ClientMsg::FrameAck { seq: 0, credit: FrameCredit { max_frames: 0, max_bytes: 65_536 } }
            .encode_to_frame(st2.as_stream_id(), RequestId::PUSH, &mut ack_wire)
            .unwrap();
        let mut ack_actions = Vec::new();
        state.core.feed_bytes(conn2, &ack_wire, now, &mut ack_actions);
        state.retry_stalled_frame(conn2, att2, now);
        assert!(matches!(
            state.conns[&conn2].stalled_frames.get(&att2),
            Some(StalledFrame::DeferredResync { reason: FrameStallReason::Pacer, .. })
        ));

        // When a P1 frame IS queued in queued_frame_streams, retry keeps reason as OutboundOrBudget!
        state.conns.get_mut(&conn2).unwrap().queued_frame_streams.insert(att2, (st2, sid));
        state.retry_stalled_frame(conn2, att2, now);
        assert!(matches!(
            state.conns[&conn2].stalled_frames.get(&att2),
            Some(StalledFrame::DeferredResync { reason: FrameStallReason::OutboundOrBudget, .. })
        ));
        state.conns.get_mut(&conn2).unwrap().queued_frame_streams.remove(&att2);

        // Re-open pacer + pop OutboundQueue -> skip == Some(att2) skips att2, skip == None emits ViewSlotFree!
        let mut ack_open = Vec::new();
        ClientMsg::FrameAck { seq: 0, credit: FrameCredit { max_frames: 4, max_bytes: 65_536 } }
            .encode_to_frame(st2.as_stream_id(), RequestId::PUSH, &mut ack_open)
            .unwrap();
        state.core.feed_bytes(conn2, &ack_open, now, &mut ack_actions);
        assert!(state.core.pop_outbound(conn2).is_some());
        state.retry_budget_stalled_frames(conn2, Some(att2), now);
        assert!(state.conns[&conn2].stalled_frames.contains_key(&att2), "skip=Some(att2) must skip att2");
        state.retry_budget_stalled_frames(conn2, None, now);
        assert!(!state.conns[&conn2].stalled_frames.contains_key(&att2));
        let cmd = mailbox.lock().unwrap().pop_front().expect("ViewSlotFree sent").0;
        assert!(
            matches!(cmd, ShardCmd::ViewSlotFree { attachment_id, force_full_sync: true, .. } if attachment_id == att2)
        );

        // DeferredResync with stale attachment drops cleanly without emitting ViewSlotFree.
        let stale_att = StreamAttachmentId::new(999).unwrap();
        state.conns.get_mut(&conn2).unwrap().stalled_frames.insert(
            stale_att,
            StalledFrame::DeferredResync {
                stream_id: st2,
                session: sid,
                reason: FrameStallReason::OutboundOrBudget,
                needed_bytes: 1,
                stalled_remaining: 0,
            },
        );
        state.retry_stalled_frame(conn2, stale_att, now);
        assert!(mailbox.lock().unwrap().is_empty());

        // OutboundOrBudget buffered frame (P1 slot already occupied -> parks Buffered { OutboundOrBudget }),
        // then once P1 frame pops, retry_budget_stalled_frames publishes it!
        assert!(state.core.try_publish_frame(conn2, st2, att2, make_frame("p1"), now, &mut ack_actions).is_ok());
        state.try_publish_or_stall_frame(conn2, st2, att2, sid, make_frame("p2-buffered"), now);
        assert!(matches!(
            state.conns[&conn2].stalled_frames.get(&att2),
            Some(StalledFrame::Buffered { reason: FrameStallReason::OutboundOrBudget, charged_bytes, .. })
                if *charged_bytes > 0
        ));
        assert!(state.core.pop_outbound(conn2).is_some());
        state.retry_budget_stalled_frames(conn2, None, now);
        assert!(!state.conns[&conn2].stalled_frames.contains_key(&att2));

        // Pacer byte-window stall with `encoded_bytes != 0`: in-flight frame 1 consumes 65_530 of
        // 65_536 max_bytes so `can_send_any()` is true, `degrade_frame_to_wire_cap` measures exact
        // `encoded_bytes > 0`, `pacer.can_send` fails -> parks Buffered with exact `charged_bytes`!
        let (conn_bw, st_bw, att_bw, _p_bw) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 4, max_bytes: 65_536 });
        // Push frame 1 (already occupies ~100 bytes of pacer window); ack with tiny byte window?
        // MIN_BDP_FRAME_BYTES is 65_536, so fill pacer with a 65_500-byte frame on a 128 KiB budget reactor.
        drop((conn_bw, st_bw, att_bw, _p_bw));
        let (_tmp_bw, sock_bw, mut state_bw, _mb_bw) = make_test_reactor(262_144);
        state_bw.session_shard.insert(sid, 0);
        state_bw.core.register_session(sid, SessionLifetime::Kept, false, &mut Vec::new());
        let (cbw, sbw, abw, _pbw) =
            attach_conn_stream(&sock_bw, &mut state_bw, sid, FrameCredit { max_frames: 4, max_bytes: 65_536 });
        assert!(
            state_bw
                .core
                .try_publish_frame(cbw, sbw, abw, make_frame(&"Z".repeat(65_450)), now, &mut Vec::new())
                .is_ok()
        );
        assert!(state_bw.core.pop_outbound(cbw).is_some());
        state_bw.try_publish_or_stall_frame(cbw, sbw, abw, sid, make_frame("exact-charged"), now);
        let expected_exact = {
            let mut f = make_frame("exact-charged");
            f.seq = 2;
            let mut w = apack_proto::codec::Writer::new();
            f.encode(&mut w);
            apack_proto::FRAME_HEADER_LEN + w.as_slice().len()
        };
        assert!(matches!(
            state_bw.conns[&cbw].stalled_frames.get(&abw),
            Some(StalledFrame::Buffered { reason: FrameStallReason::Pacer, charged_bytes, .. })
                if *charged_bytes == expected_exact
        ));

        // 3. Stale attachment on ReactorEvent::SendMsg skips enqueue AND drops permit to finish pending FIN.
        //    First check on an open non-fin conn that stale SendMsg does NOT write any bytes to the socket!
        let (conn_live_stale, st_ls, _att_ls, mut peer_ls) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        set_stream_nonblocking(&peer_ls, true).unwrap();
        state.handle_shard_event(ReactorEvent::SendMsg {
            conn: conn_live_stale,
            stream_id: st_ls.as_stream_id(),
            attachment: Some(stale_att),
            req_id: RequestId::from_raw(54),
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Ok,
            permit: None,
        });
        assert!(state.core.pop_outbound(conn_live_stale).is_none(), "stale attachment must not enqueue outbound msg");
        let mut probe_buf = [0u8; 16];
        assert!(
            matches!(peer_ls.read(&mut probe_buf), Err(ref e) if e.kind() == io::ErrorKind::WouldBlock),
            "stale attachment must not flush any bytes to peer"
        );

        let permit = Arc::new(ShardCmdPermit::try_acquire(&state.conns[&conn].inflight_shard_cmds, 4).expect("permit"));
        state.conns[&conn].fin_pending.store(true, Ordering::Release);
        state.handle_shard_event(ReactorEvent::SendMsg {
            conn,
            stream_id: st.as_stream_id(),
            attachment: Some(stale_att),
            req_id: RequestId::from_raw(55),
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Ok,
            permit: Some(permit),
        });
        assert!(!state.conns.contains_key(&conn), "dropping final permit on stale SendMsg must close fin_pending conn");

        // 4. `reap_pending_fin_conns`: closes only `fin_pending && !has_inflight_cmds()`.
        let (conn_stay, _, _, _p3) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        let (conn_busy, _, _, _p4) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        let (conn_fin, _, _, _p5) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        let busy_permit = ShardCmdPermit::try_acquire(&state.conns[&conn_busy].inflight_shard_cmds, 4).unwrap();
        state.conns[&conn_busy].fin_pending.store(true, Ordering::Release);
        state.conns[&conn_fin].fin_pending.store(true, Ordering::Release);
        state.reap_pending_fin_conns(now);
        assert!(state.conns.contains_key(&conn_stay), "non-fin conn must stay open");
        assert!(state.conns.contains_key(&conn_busy), "fin_pending with inflight permit must stay open");
        assert!(!state.conns.contains_key(&conn_fin), "fin_pending with 0 inflight permits must close");
        drop(busy_permit);
        state.reap_pending_fin_conns(now);
        assert!(!state.conns.contains_key(&conn_busy), "fin_pending closes once permit drops");

        // 5. `ReactorEvent::SessionEnded` prunes stalled frames, releases charged MemoryBudget bytes,
        //    AND retries budget-stalled frames on surviving sibling streams of the same connection!
        let sid_keep = SessionId::new(2).unwrap();
        state.session_shard.insert(sid_keep, 0);
        state.core.register_session(sid_keep, SessionLifetime::Kept, false, &mut Vec::new());
        let (conn_end, st_end, att_end, _p6) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 0, max_bytes: 65_536 });
        let st_sib = NonZeroStreamId::new(2).unwrap();
        let mut sib_wire = Vec::new();
        ClientMsg::Attach {
            session: sid_keep,
            stream_id: st_sib,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(3), &mut sib_wire)
        .unwrap();
        state.core.feed_bytes(conn_end, &sib_wire, now, &mut Vec::new());
        let att_sib = state.core.stream_attachment(conn_end, st_sib).expect("sibling attached");

        // Park a 350B stalled frame on `sid` (fills almost all of 512B budget), plus a DeferredResync on `sid_keep`.
        state.try_publish_or_stall_frame(conn_end, st_end, att_end, sid, make_frame(&"S".repeat(220)), now);
        let used_with_parked = state.core.connection_budget_used(conn_end).unwrap();
        assert!(used_with_parked > 220);
        state.conns.get_mut(&conn_end).unwrap().stalled_frames.insert(
            att_sib,
            StalledFrame::DeferredResync {
                stream_id: st_sib,
                session: sid_keep,
                reason: FrameStallReason::OutboundOrBudget,
                needed_bytes: 512 - used_with_parked + 10,
                stalled_remaining: 512 - used_with_parked,
            },
        );
        mailbox.lock().unwrap().clear();
        state.handle_shard_event(ReactorEvent::SessionEnded { session: sid });
        assert!(state.conns[&conn_end].stalled_frames.is_empty());
        assert_eq!(state.core.connection_budget_used(conn_end).unwrap(), 0);
        let sib_cmd = mailbox.lock().unwrap().pop_front().expect("SessionEnded must retry sibling resync").0;
        assert!(
            matches!(sib_cmd, ShardCmd::ViewSlotFree { attachment_id, force_full_sync: true, .. } if attachment_id == att_sib)
        );

        // 6. Runtime interactive input permit isolation (`inflight_input_cmds` vs `inflight_shard_cmds`):
        //    Saturating bulk RPC permits must NOT reject interactive `Text` with Busy, and vice versa!
        let (conn_iso, st_iso, att_iso, mut peer_iso) =
            attach_conn_stream(&sock, &mut state, sid_keep, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        set_stream_nonblocking(&peer_iso, true).unwrap();
        mailbox.lock().unwrap().clear();
        state.conns[&conn_iso].inflight_shard_cmds.store(MAX_INFLIGHT_SHARD_CMDS_PER_CONN, Ordering::SeqCst);
        // Bulk RPC (`Commands`) is rejected with Busy while interactive `Text` is still admitted!
        state.execute_actions(
            vec![
                BrokerAction::DispatchToSession {
                    conn: conn_iso,
                    stream_id: st_iso,
                    attachment_id: att_iso,
                    req_id: RequestId::from_raw(70),
                    session: sid_keep,
                    msg: ClientMsg::Commands,
                },
                BrokerAction::DispatchToSession {
                    conn: conn_iso,
                    stream_id: st_iso,
                    attachment_id: att_iso,
                    req_id: RequestId::PUSH,
                    session: sid_keep,
                    msg: ClientMsg::Text { text: String::from("ok") },
                },
            ],
            now,
        );
        let dispatched_input = mailbox.lock().unwrap().pop_front().expect("interactive input admitted").0;
        assert!(matches!(dispatched_input, ShardCmd::StreamMsg { msg: ClientMsg::Text { .. }, .. }));
        assert!(mailbox.lock().unwrap().is_empty(), "saturated bulk RPC must not be dispatched");
        // Verify Busy error was flushed to peer for the bulk RPC.
        let mut busy_bytes = [0u8; 256];
        let n = peer_iso.read(&mut busy_bytes).expect("Busy reply for saturated bulk RPC");
        assert!(n > 0);
        // Now reverse: saturate interactive input permits and verify bulk RPC (`Commands`) IS still admitted!
        state.conns[&conn_iso].inflight_shard_cmds.store(0, Ordering::SeqCst);
        state.conns[&conn_iso].inflight_input_cmds.store(MAX_INFLIGHT_INPUT_CMDS_PER_CONN, Ordering::SeqCst);
        state.execute_actions(
            vec![
                BrokerAction::DispatchToSession {
                    conn: conn_iso,
                    stream_id: st_iso,
                    attachment_id: att_iso,
                    req_id: RequestId::PUSH,
                    session: sid_keep,
                    msg: ClientMsg::Text { text: String::from("blocked") },
                },
                BrokerAction::DispatchToSession {
                    conn: conn_iso,
                    stream_id: st_iso,
                    attachment_id: att_iso,
                    req_id: RequestId::from_raw(71),
                    session: sid_keep,
                    msg: ClientMsg::Commands,
                },
            ],
            now,
        );
        let dispatched_bulk = mailbox.lock().unwrap().pop_front().expect("bulk RPC admitted").0;
        assert!(matches!(dispatched_bulk, ShardCmd::StreamMsg { msg: ClientMsg::Commands, .. }));
        assert!(mailbox.lock().unwrap().is_empty(), "saturated interactive input must not be dispatched");

        // 7. `poll_draining_unix` flushes queued tail bytes to peer and removes the draining entry.
        let mut drain_peer = connect_local_stream(&sock).unwrap();
        let drain_server = state.listener.as_ref().unwrap().accept().unwrap();
        set_stream_nonblocking(&drain_server, true).unwrap();
        let drain_tok = PollToken(9001);
        state.poller.register(drain_tok, stream_fd(&drain_server), Interest::WRITE).unwrap();
        let mut dq = VecDeque::new();
        dq.push_back((b"DRAIN".to_vec(), 0));
        state.draining_unix.insert(
            drain_tok,
            DrainingUnixConn {
                stream: drain_server,
                write_queue: dq,
                deadline: ClosingDeadline::new(Instant::now(), Duration::from_secs(5)),
            },
        );
        state.poll_draining_unix(drain_tok);
        assert!(!state.draining_unix.contains_key(&drain_tok), "poll_draining_unix must remove flushed entry");
        let mut got_drain = [0u8; 5];
        drain_peer.read_exact(&mut got_drain).expect("peer must receive drained tail bytes");
        assert_eq!(&got_drain, b"DRAIN");

        // 7b. `execute_actions(CloseConn)` on a saturated Unix socket parks in `draining_unix`
        //     with a future deadline (`Instant::now() + graceful_drain_timeout`), surviving an
        //     immediate `reap_draining_conns()` pass.
        {
            use std::io::Write;
            let _sat_peer = connect_local_stream(&sock).unwrap();
            let mut sat_server = state.listener.as_ref().unwrap().accept().unwrap();
            set_stream_nonblocking(&sat_server, true).unwrap();
            // One byte at a time, so the socket is full whatever its buffer size.
            let fill = [0x55u8; 1];
            loop {
                match sat_server.write(&fill) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => panic!("unexpected fill write error: {e}"),
                }
            }
            let sat_conn = state.alloc_conn_id();
            let sat_tok = PollToken(sat_conn.get());
            state.poller.register(sat_tok, stream_fd(&sat_server), Interest::READ).unwrap();
            state.token_to_conn.insert(sat_tok, sat_conn);
            state.core.open_connection(sat_conn, [0u8; 32], now).unwrap();
            state.conns.insert(
                sat_conn,
                ConnState {
                    stream: sat_server,
                    token: sat_tok,
                    write_queue: VecDeque::new(),
                    write_queue_bytes: 0,
                    write_budget: TurnWriteBudget::default(),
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
            state.graceful_drain_timeout = Duration::from_secs(5);
            let before_close = Instant::now();
            state.execute_actions(
                vec![BrokerAction::CloseConn {
                    conn: sat_conn,
                    reason: CloseReason::ClientFin,
                    final_error: Some((StreamId::CONTROL, RequestId::PUSH, BrokerMsg::Ok)),
                    drained: Vec::new(),
                }],
                now,
            );
            let after_close = Instant::now();
            let parked =
                state.draining_unix.get(&sat_tok).expect("saturated graceful close must park in draining_unix");
            assert!(
                parked.deadline.at >= before_close + state.graceful_drain_timeout
                    && parked.deadline.at <= after_close + state.graceful_drain_timeout,
                "draining_unix deadline must be the close time plus graceful_drain_timeout"
            );
            state.reap_draining_conns();
            assert!(
                state.draining_unix.contains_key(&sat_tok),
                "fresh draining_unix conn must not be reaped immediately"
            );
            let _ = state.draining_unix.remove(&sat_tok);
            let _ = state.poller.deregister(sat_tok);
        }

        // 8. Round-3 M2: `DeferredResync` does NOT thrash when `remaining >= resync_cap` has not
        //    grown past `stalled_remaining`, DOES wake once `remaining` grows, AND never starves
        //    `Pacer`-stalled streams on `FrameAck` (both immediate and after a transient burst)!
        assert!(
            deferred_resync_has_room(FrameStallReason::OutboundOrBudget, 100, 100, 100, 512),
            "full needed_bytes satisfies even without growth"
        );
        assert!(
            deferred_resync_has_room(FrameStallReason::OutboundOrBudget, 200, 400, 150, 512),
            "growth above stalled_remaining and >= resync_cap (128) wakes"
        );
        assert!(
            !deferred_resync_has_room(FrameStallReason::OutboundOrBudget, 100, 400, 50, 512),
            "growth still below resync_cap (128) must stay parked"
        );
        assert!(
            !deferred_resync_has_room(FrameStallReason::OutboundOrBudget, 200, 400, 200, 512),
            "unchanged remaining above resync_cap must not thrash"
        );
        assert!(
            !deferred_resync_has_room(FrameStallReason::OutboundOrBudget, 150, 400, 200, 512),
            "shrunk remaining above resync_cap must not thrash"
        );
        assert!(
            deferred_resync_has_room(FrameStallReason::Pacer, 200, 400, 200, 512),
            "Pacer stall with remaining >= resync_cap must get one attempt on FrameAck"
        );
        assert!(
            deferred_resync_has_room(FrameStallReason::Pacer, 100, 100, 100, 512),
            "Pacer stall with remaining >= needed_bytes must wake even below resync_cap"
        );
        assert!(
            !deferred_resync_has_room(FrameStallReason::Pacer, 100, 400, 300, 512),
            "Pacer stall during transient burst (< resync_cap and < needed) transitions to OutboundOrBudget"
        );

        let (conn_thrash, st_thrash, att_thrash, mut p_thrash) =
            attach_conn_stream(&sock, &mut state, sid_keep, FrameCredit { max_frames: 4, max_bytes: 65_536 });
        // Fill ~320B of 512B budget so remaining (~192B) >= resync_cap (128B) while a ~260B frame
        // still exceeds remaining and stalls into DeferredResync.
        let mut t_actions = Vec::new();
        for _ in 0..2 {
            state.core.enqueue_message(
                conn_thrash,
                StreamId::CONTROL,
                RequestId::PUSH,
                OutboundPriority::Event,
                BrokerMsg::Title { title: "M".repeat(140) },
                now,
                &mut t_actions,
            );
        }
        let rem_before = state.core.connection_budget_remaining(conn_thrash);
        assert!((128..260).contains(&rem_before), "rem_before={rem_before}");
        state.try_publish_or_stall_frame(
            conn_thrash,
            st_thrash,
            att_thrash,
            sid_keep,
            make_frame(&"Z".repeat(260)),
            now,
        );
        mailbox.lock().unwrap().clear();
        // Retry with unchanged remaining: MUST stay parked (zero ViewSlotFree thrashing).
        state.retry_budget_stalled_frames(conn_thrash, None, now);
        assert!(
            mailbox.lock().unwrap().is_empty(),
            "DeferredResync must not thrash while remaining == stalled_remaining"
        );
        assert!(state.conns[&conn_thrash].stalled_frames.contains_key(&att_thrash));
        // Even if remaining temporarily dips below `stalled_remaining` while already `OutboundOrBudget`,
        // `stalled_remaining` must NOT be lowered (otherwise draining back to `rem_before` would thrash).
        state.core.enqueue_message(
            conn_thrash,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Event,
            BrokerMsg::Title { title: "D".repeat(60) },
            now,
            &mut t_actions,
        );
        assert!(state.core.connection_budget_remaining(conn_thrash) < rem_before);
        state.retry_budget_stalled_frames(conn_thrash, None, now);
        assert!(matches!(
            state.conns[&conn_thrash].stalled_frames.get(&att_thrash),
            Some(StalledFrame::DeferredResync {
                reason: FrameStallReason::OutboundOrBudget,
                stalled_remaining,
                ..
            }) if *stalled_remaining == rem_before
        ));
        // Pop the extra 60B message + one 140B message so remaining strictly grows (> rem_before && >= resync_cap): wakes!
        assert!(state.core.pop_outbound(conn_thrash).is_some());
        assert!(state.core.pop_outbound(conn_thrash).is_some());
        state.retry_budget_stalled_frames(conn_thrash, None, now);
        assert!(!state.conns[&conn_thrash].stalled_frames.contains_key(&att_thrash));
        let woke = mailbox.lock().unwrap().pop_front().expect("growth above stalled_remaining must wake").0;
        assert!(
            matches!(woke, ShardCmd::ViewSlotFree { attachment_id, force_full_sync: true, .. } if attachment_id == att_thrash)
        );

        // Scenario B: Pacer-stalled DeferredResync transitioning Pacer -> OutboundOrBudget during a
        // transient burst must record the burst's lower `remaining` as `stalled_remaining` so it
        // wakes when the burst drains back to the pre-burst level!
        state.core.enqueue_message(
            conn_thrash,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Event,
            BrokerMsg::Title { title: "B".repeat(340) },
            now,
            &mut t_actions,
        );
        let burst_rem = state.core.connection_budget_remaining(conn_thrash);
        assert!(burst_rem < 128, "burst_rem={burst_rem}");
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_thrash,
            StalledFrame::DeferredResync {
                stream_id: st_thrash,
                session: sid_keep,
                reason: FrameStallReason::Pacer,
                needed_bytes: 400,
                stalled_remaining: 312,
            },
        );
        state.retry_stalled_frame(conn_thrash, att_thrash, now);
        assert!(matches!(
            state.conns[&conn_thrash].stalled_frames.get(&att_thrash),
            Some(StalledFrame::DeferredResync {
                reason: FrameStallReason::OutboundOrBudget,
                stalled_remaining,
                ..
            }) if *stalled_remaining == burst_rem
        ));
        assert!(state.core.pop_outbound(conn_thrash).is_some());
        assert!(state.core.pop_outbound(conn_thrash).is_some());
        state.retry_budget_stalled_frames(conn_thrash, None, now);
        let woke_b = mailbox.lock().unwrap().pop_front().expect("burst drain must wake transitioned Pacer stall").0;
        assert!(
            matches!(woke_b, ShardCmd::ViewSlotFree { attachment_id, force_full_sync: true, .. } if attachment_id == att_thrash)
        );

        // Verify `ReactorEvent::SendMsg` with `BrokerMsg::Attached` delivers the control reply on
        // `StreamId::CONTROL` AND confirms ONLY the matching `attachment_id` (enabling `RAW_OUTPUT`).
        let st_raw = NonZeroStreamId::new(2).unwrap();
        let mut attach_wire = Vec::new();
        ClientMsg::Attach {
            session: sid_keep,
            stream_id: st_raw,
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT).unwrap(),
            initial_viewport: None,
            initial_output_credit: 64,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(98), &mut attach_wire)
        .unwrap();
        state.core.feed_bytes(conn_thrash, &attach_wire, now, &mut t_actions);
        let att_raw = state.core.stream_attachment(conn_thrash, st_raw).expect("raw attached");
        let make_attached = || BrokerMsg::Attached {
            session: sid_keep,
            stream_id: st_raw,
            size: GridSize::new(80, 24).unwrap(),
            epoch: 1,
            first_active_line: 0,
            scrollback_lines: 0,
            foreground: None,
            statuses: Vec::new(),
        };
        // Stale attachment_id: reply is delivered on the socket, but `st_raw` remains unconfirmed.
        state.handle_shard_event(ReactorEvent::SendMsg {
            conn: conn_thrash,
            stream_id: StreamId::CONTROL,
            attachment: Some(StreamAttachmentId::new(att_raw.get() + 99).unwrap()),
            req_id: RequestId::from_raw(98),
            priority: OutboundPriority::Control,
            msg: make_attached(),
            permit: None,
        });
        let mut peer_buf = [0u8; 512];
        let n1 = std::io::Read::read(&mut p_thrash, &mut peer_buf).expect("Attached flushed to peer");
        assert!(n1 > 0, "Attached reply must be flushed on StreamId::CONTROL");
        state.core.publish_raw_output(sid_keep, b"pre", now, &mut t_actions);
        assert!(state.core.pop_outbound(conn_thrash).is_none(), "stale Attached must not confirm raw stream");

        // Matching attachment_id: confirms `st_raw` so subsequent `publish_raw_output` emits `Output`.
        state.handle_shard_event(ReactorEvent::SendMsg {
            conn: conn_thrash,
            stream_id: StreamId::CONTROL,
            attachment: Some(att_raw),
            req_id: RequestId::from_raw(99),
            priority: OutboundPriority::Control,
            msg: make_attached(),
            permit: None,
        });
        let n2 = std::io::Read::read(&mut p_thrash, &mut peer_buf).expect("Attached flushed to peer");
        assert!(n2 > 0);
        state.core.publish_raw_output(sid_keep, b"ok", now, &mut t_actions);
        assert_eq!(
            state.core.pop_outbound(conn_thrash).map(|m| m.msg),
            Some(BrokerMsg::Output { text: String::from("ok") })
        );

        // M6: Paused sibling tab holding droppable `StalledFrame::Buffered` payloads must be demoted
        // into `StalledFrame::DeferredResync` before `enqueue_message_evicting` or `publish_final_view`
        // instead of disconnecting the healthy client with `CloseReason::SlowReader`!
        let st_active = NonZeroStreamId::new(3).unwrap();
        let mut attach_active = Vec::new();
        ClientMsg::Attach {
            session: sid_keep,
            stream_id: st_active,
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(101), &mut attach_active)
        .unwrap();
        state.core.feed_bytes(conn_thrash, &attach_active, now, &mut t_actions);
        let att_active = state.core.stream_attachment(conn_thrash, st_active).expect("active view attached");
        let _ = state.core.confirm_attach(conn_thrash, st_active, att_active);

        // Park a large droppable `StalledFrame::Buffered` on paused sibling `att_thrash` leaving only
        // 128 bytes of headroom in the 512-byte connection budget.
        let buffered_charge = 384usize;
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, buffered_charge));
        let dummy_frame = Box::new(FrameUpdate {
            seq: 1,
            epoch: 1,
            size: GridSize::new(80, 24).unwrap(),
            first_active_line: 0,
            scrollback_lines: 0,
            cursor: apack_proto::types::CursorState {
                col: 0,
                row: 0,
                shape: apack_proto::types::CursorShape::Block,
                blinking: false,
                hidden: false,
            },
            modes: apack_proto::types::ViewModes::default(),
            palette: None,
            images_gen: 0,
            scroll_delta: 0,
            full_sync: true,
            rows: Vec::new(),
        });
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_thrash,
            StalledFrame::Buffered {
                stream_id: st_thrash,
                session: sid_keep,
                frame: dummy_frame.clone(),
                charged_bytes: buffered_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        // Exact boundary: `max_queue_bytes == 512`, `control_reserve == 128`, `buffered_charge == 384`,
        // leaving `exact_rem == 128 == control_reserve`. Eviction with `needed == 0` preserves the parked
        // frame (`target == 128 == exact_rem`), while `needed >= 1` demotes it to preserve control headroom.
        assert_eq!(state.core.connection_budget_remaining(conn_thrash), 128);
        let evicted_zero = state.evict_buffered_stalled_frames(conn_thrash, 0);
        assert!(evicted_zero.is_empty());
        assert!(matches!(
            state.conns[&conn_thrash].stalled_frames.get(&att_thrash),
            Some(StalledFrame::Buffered { .. })
        ));
        // Oversized PUSH (> MAX_WIRE_FRAME_BYTES) is dropped without touching sibling parked frames,
        // while an exact `MAX_WIRE_FRAME_BYTES` PUSH still passes the guard (test with a fresh conn so
        // `conn_thrash`'s 512B budget isn't SlowReader-closed).
        let make_blob_msg = |len: usize| BrokerMsg::ImageBlobChunk {
            blob: apack_proto::types::BlobHash([0x55; 32]),
            encoding: apack_proto::types::ImageEncoding::Png,
            total_bytes: len as u32,
            offset: 0,
            data: vec![0x42; len],
        };
        state.enqueue_message_evicting(
            conn_thrash,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Bulk,
            make_blob_msg(apack_core::broker::MAX_WIRE_FRAME_BYTES + 1),
            now,
        );
        assert!(matches!(
            state.conns[&conn_thrash].stalled_frames.get(&att_thrash),
            Some(StalledFrame::Buffered { .. })
        ));
        let (conn_cap, _st_cap, _att_cap, p_cap) =
            attach_conn_stream(&sock, &mut state, sid_keep, FrameCredit { max_frames: 1, max_bytes: 65_536 });
        let probe_len = apack_core::broker::MAX_WIRE_FRAME_BYTES - 128;
        let probe_est = apack_core::broker::estimate_encoded_bytes(&make_blob_msg(probe_len));
        let exact_max_msg = make_blob_msg(probe_len + (apack_core::broker::MAX_WIRE_FRAME_BYTES - probe_est));
        assert_eq!(
            apack_core::broker::estimate_encoded_bytes(&exact_max_msg),
            apack_core::broker::MAX_WIRE_FRAME_BYTES
        );
        state.enqueue_message_evicting(
            conn_cap,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Bulk,
            exact_max_msg,
            now,
        );
        // `conn_cap` has 512B budget < 4 MiB, so not dropping exact-cap PUSH closes `conn_cap` as SlowReader.
        assert!(!state.conns.contains_key(&conn_cap), "exact MAX_WIRE_FRAME_BYTES PUSH must not be dropped early");
        drop(p_cap);

        // (a) Active tab sends a >128B bulk reply via `enqueue_message_evicting` -> demotes sibling `Buffered`
        //     and stamps `stalled_remaining` strictly AFTER charging the incoming message (Finding 1), keeping
        //     the `remaining > stalled_remaining && remaining >= resync_cap` wakeup path live!
        let title_msg = BrokerMsg::Title { title: "M".repeat(220) };
        let title_est = apack_core::broker::estimate_encoded_bytes(&title_msg);
        state.enqueue_message_evicting(
            conn_thrash,
            StreamId::CONTROL,
            RequestId::from_raw(102),
            OutboundPriority::Bulk,
            title_msg,
            now,
        );
        assert!(state.conns.contains_key(&conn_thrash), "enqueue_message_evicting must not SlowReader-disconnect");
        let expected_post_rem = 512usize.saturating_sub(title_est);
        match state.conns[&conn_thrash].stalled_frames.get(&att_thrash) {
            Some(StalledFrame::DeferredResync { needed_bytes, stalled_remaining, .. }) => {
                assert_eq!(*needed_bytes, 384);
                assert_eq!(
                    *stalled_remaining, expected_post_rem,
                    "stalled_remaining must reflect post-enqueue budget, not pre-enqueue max_queue_bytes"
                );
                assert!(
                    deferred_resync_has_room(
                        FrameStallReason::OutboundOrBudget,
                        expected_post_rem + 1,
                        *needed_bytes,
                        *stalled_remaining,
                        512,
                    ),
                    "any freed byte above post-enqueue remaining must unblock OutboundOrBudget recovery"
                );
            }
            _ => panic!("expected DeferredResync with post-charge stalled_remaining"),
        }
        let mut drain_buf = [0u8; 1024];
        let _ = std::io::Read::read(&mut p_thrash, &mut drain_buf);

        // (b) Finding 2: Advance `st_active`'s frame pacer past seq 127 so `var_u64(seq)` is 2 bytes (+1
        //     over `seq == 0`), park a sibling `StalledFrame::Buffered` at the EXACT `seq == 0` boundary
        //     (`remaining == control_reserve + est(seq=0)`), and verify `publish_final_view` accounts
        //     for the true `seq == 129` wire size, evicts the sibling, and wakes `OutboundOrBudget` cleanly.
        for seq in 1..=128u64 {
            let mut f = dummy_frame.clone();
            f.seq = seq;
            let mut p_actions = Vec::new();
            state.core.publish_frame(conn_thrash, st_active, att_active, f, now, &mut p_actions);
            let _ = state.core.pop_outbound(conn_thrash);
            let mut ack_bytes = Vec::new();
            ClientMsg::FrameAck { seq, credit: FrameCredit { max_frames: 2, max_bytes: 65_536 } }
                .encode_to_frame(st_active.as_stream_id(), RequestId::PUSH, &mut ack_bytes)
                .unwrap();
            state.core.feed_bytes(conn_thrash, &ack_bytes, now, &mut p_actions);
        }
        assert_eq!(state.core.peek_next_frame_seq(conn_thrash, st_active, att_active), Some(129));
        let mut big_final = dummy_frame.clone();
        big_final.seq = 0; // Matches `SessionMachine`, which leaves `seq = 0` for `BrokerCore` to fill.
        big_final.rows.push(apack_proto::types::PackedRow {
            line: 0,
            flags: 0,
            text: "F".repeat(120),
            runs: Vec::new(),
            styles: Vec::new(),
            links: Vec::new(),
            pieces: Vec::new(),
        });
        let est_seq0 = apack_core::broker::estimate_frame_encoded_bytes(&big_final);
        let exact_seq0_charge = 512usize - 128 - est_seq0;
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.remove(&att_thrash);
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, exact_seq0_charge));
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_thrash,
            StalledFrame::Buffered {
                stream_id: st_thrash,
                session: sid_keep,
                frame: dummy_frame.clone(),
                charged_bytes: exact_seq0_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        state.publish_final_view(
            conn_thrash,
            st_active,
            att_active,
            &apack_core::session::FinalView::new(*big_final),
            now,
        );
        assert!(state.conns.contains_key(&conn_thrash), "publish_final_view must not SlowReader-disconnect");
        match state.conns[&conn_thrash].stalled_frames.get(&att_thrash) {
            Some(StalledFrame::DeferredResync { needed_bytes, stalled_remaining, .. }) => {
                assert_eq!(*needed_bytes, exact_seq0_charge);
                assert_eq!(
                    *stalled_remaining,
                    512usize.saturating_sub(est_seq0 + 1),
                    "publish_final_view must use exact seq=129 size and stamp post-charge stalled_remaining"
                );
            }
            _ => panic!("expected DeferredResync after publish_final_view at exact seq=129 boundary"),
        }
        let n_final = std::io::Read::read(&mut p_thrash, &mut drain_buf).expect("final frame delivered");
        assert!(n_final > 120, "active tab final exit frame must reach peer cleanly");

        // (c) Finding 3 + Final-Audit MEDIUM-1 & MEDIUM-2: `PublishRawOutput` (including 3x invalid
        //     UTF-8 `U+FFFD` expansion across multiple confirmed `RAW_OUTPUT` streams on one conn),
        //     `feed_conn_bytes` (pipelined 14B frames amplifying >4x into synchronous `Error` replies),
        //     and `SessionEnded` must all evict sibling `StalledFrame::Buffered` payloads before charging.
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, sid_keep, true), 1);
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, sid_keep, false), 2);
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, SessionId::new(999).unwrap(), false), 0);
        // Attach a SECOND confirmed `SUB_RAW_OUTPUT` stream on `sid_keep` so invalid-UTF-8 fan-out hits 2 streams.
        let st_raw2 = NonZeroStreamId::new(5).unwrap();
        let mut attach_raw2 = Vec::new();
        ClientMsg::Attach {
            session: sid_keep,
            stream_id: st_raw2,
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT).unwrap(),
            initial_viewport: None,
            initial_output_credit: 256,
            initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(104), &mut attach_raw2)
        .unwrap();
        state.feed_conn_bytes(conn_thrash, &attach_raw2, now);
        let att_raw2 = state.core.stream_attachment(conn_thrash, st_raw2).expect("second raw stream attached");
        assert!(state.core.confirm_attach(conn_thrash, st_raw2, att_raw2));
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, sid_keep, true), 2);
        // Grant output credit via `feed_conn_bytes` on `st_raw` so BOTH `st_raw` and `st_raw2` emit full UTF-8.
        let mut credit_raw = Vec::new();
        ClientMsg::OutputCredit { bytes: 256 }
            .encode_to_frame(st_raw.as_stream_id(), RequestId::PUSH, &mut credit_raw)
            .unwrap();
        state.feed_conn_bytes(conn_thrash, &credit_raw, now);
        // Park TWO sibling `Buffered` frames (100B + 284B = 384B, remaining = 128B == control_reserve)
        // and send 50 bytes of invalid UTF-8 (`0xFF` -> 150B `U+FFFD` × 2 streams = 334B > 128B + 100B):
        // evicting only the 100B frame would SlowReader-disconnect; scaling by `count * (len * 3 + 256)`
        // evicts both and delivers all 300+ bytes cleanly.
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.remove(&att_thrash);
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, 100));
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, 284));
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_thrash,
            StalledFrame::Buffered {
                stream_id: st_thrash,
                session: sid_keep,
                frame: dummy_frame.clone(),
                charged_bytes: 100,
                reason: FrameStallReason::Pacer,
            },
        );
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_active,
            StalledFrame::Buffered {
                stream_id: st_active,
                session: sid_keep,
                frame: dummy_frame.clone(),
                charged_bytes: 284,
                reason: FrameStallReason::Pacer,
            },
        );
        let session_inflight = Arc::new(AtomicUsize::new(0));
        let shard_inflight = Arc::new(AtomicUsize::new(0));
        let on_drained: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let (credit, _) = crate::shard::InflightCredit::charge(50, &session_inflight, &shard_inflight, &on_drained);
        assert_eq!(format!("{credit:?}"), "InflightCredit { bytes: 50 }");
        state.handle_shard_event(ReactorEvent::PublishRawOutput { session: sid_keep, bytes: vec![0xFF; 50], credit });
        assert_eq!(session_inflight.load(Ordering::Acquire), 0, "the reactor releases the credit once enqueued");
        assert!(state.conns.contains_key(&conn_thrash), "3x UTF-8 fan-out across 2 raw streams must not SlowReader");
        for &(att, expected_need) in &[(att_thrash, 100usize), (att_active, 284usize)] {
            match state.conns[&conn_thrash].stalled_frames.get(&att) {
                Some(StalledFrame::DeferredResync { needed_bytes, stalled_remaining, .. }) => {
                    assert_eq!(*needed_bytes, expected_need);
                    assert!(*stalled_remaining < 512, "PublishRawOutput must stamp post-charge stalled_remaining");
                }
                _ => panic!("expected DeferredResync after 2-stream 3x UTF-8 PublishRawOutput"),
            }
        }
        let n_raw = std::io::Read::read(&mut p_thrash, &mut drain_buf).expect("raw output delivered");
        assert!(n_raw > 300, "both raw streams must flush 3x U+FFFD expansion cleanly: got {n_raw}");

        // MEDIUM-2: Pipelined 14-byte `ClientMsg::Pause` frames on `StreamId::CONTROL` (4 frames = 56B
        // inbound -> 4 × 61B = 244B synchronous `Error` replies > 128B `control_reserve`) must evict
        // parked sibling `Buffered` frames inside `feed_conn_bytes` instead of hitting `SlowReader`.
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.remove(&att_thrash);
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.remove(&att_active);
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, buffered_charge));
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_thrash,
            StalledFrame::Buffered {
                stream_id: st_thrash,
                session: sid_keep,
                frame: dummy_frame.clone(),
                charged_bytes: buffered_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        let mut pipelined_errs = Vec::new();
        for i in 0..4u32 {
            ClientMsg::Pause
                .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(200 + i), &mut pipelined_errs)
                .unwrap();
        }
        assert!(pipelined_errs.len() < 128, "inbound batch must be smaller than control_reserve");
        state.feed_conn_bytes(conn_thrash, &pipelined_errs, now);
        assert!(state.conns.contains_key(&conn_thrash), "pipelined reply amplification must not SlowReader");
        match state.conns[&conn_thrash].stalled_frames.get(&att_thrash) {
            Some(StalledFrame::DeferredResync { needed_bytes: 384, stalled_remaining, .. }) => {
                assert!(*stalled_remaining < 512, "feed_conn_bytes must stamp post-charge stalled_remaining");
            }
            _ => panic!("expected DeferredResync after pipelined feed_conn_bytes amplification"),
        }
        let n_err = std::io::Read::read(&mut p_thrash, &mut drain_buf).expect("pipelined errors delivered");
        assert!(n_err > 200, "all 4 pipelined error replies must flush: got {n_err}");

        // `SessionEnded` (with another sibling session parked):
        let sid_other = SessionId::new(89).unwrap();
        state.session_shard.insert(sid_other, 0);
        state.core.register_session(sid_other, SessionLifetime::Kept, false, &mut t_actions);
        let st_other = NonZeroStreamId::new(4).unwrap();
        let mut attach_other = Vec::new();
        ClientMsg::Attach {
            session: sid_other,
            stream_id: st_other,
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(103), &mut attach_other)
        .unwrap();
        state.feed_conn_bytes(conn_thrash, &attach_other, now);
        let att_other = state.core.stream_attachment(conn_thrash, st_other).expect("other session attached");
        let _ = state.core.confirm_attach(conn_thrash, st_other, att_other);
        // Verify `conn_session_stream_count(sid_other, require_raw_output=true)` is 0 while `false` is 1.
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, sid_other, true), 0);
        assert_eq!(state.core.conn_session_stream_count(conn_thrash, sid_other, false), 1);
        // Park `att_other` on `sid_other` while ending `sid_keep`.
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.remove(&att_thrash);
        assert!(state.core.reserve_stalled_frame_bytes(conn_thrash, buffered_charge));
        state.conns.get_mut(&conn_thrash).unwrap().stalled_frames.insert(
            att_other,
            StalledFrame::Buffered {
                stream_id: st_other,
                session: sid_other,
                frame: dummy_frame,
                charged_bytes: buffered_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        state.handle_shard_event(ReactorEvent::SessionEnded { session: sid_keep });
        assert!(state.conns.contains_key(&conn_thrash), "SessionEnded must evict sibling Buffered frames");
        match state.conns[&conn_thrash].stalled_frames.get(&att_other) {
            Some(StalledFrame::DeferredResync { needed_bytes, stalled_remaining, .. }) => {
                assert_eq!(*needed_bytes, 384);
                assert!(*stalled_remaining < 512, "SessionEnded must stamp post-charge stalled_remaining");
            }
            _ => panic!("expected DeferredResync on sibling after SessionEnded"),
        }

        // L5 & L6: Oversized request reply (`est > MAX_WIRE_FRAME_BYTES`, `req_id != PUSH`) evicts
        // only 64 bytes (preserving sibling frames when budget has >= 64B slack above control_reserve),
        // and a 1-byte split-frame read evicts `bytes.len() * 6 + 74` bytes to avoid SlowReader.
        let sid_s = SessionId::new(90).unwrap();
        state.session_shard.insert(sid_s, 0);
        state.core.register_session(sid_s, SessionLifetime::Kept, false, &mut t_actions);
        let (conn_split, st_s, att_s, mut p_split) =
            attach_conn_stream(&sock, &mut state, sid_s, FrameCredit { max_frames: 2, max_bytes: 65_536 });
        interprocess::local_socket::traits::Stream::set_nonblocking(&p_split, true).expect("set peer nonblocking");

        // `max_queue_bytes == 512`, `control_reserve == 128`: leave 200 bytes remaining
        // (`200 >= 128 + 64 = 192`, far below 8 MiB) so an oversized request reply evicts NOTHING!
        let cap_s = state.core.connection_budget_remaining(conn_split);
        let keep_charge = cap_s.saturating_sub(200);
        assert!(state.core.reserve_stalled_frame_bytes(conn_split, keep_charge));
        state.conns.get_mut(&conn_split).unwrap().stalled_frames.insert(
            att_s,
            StalledFrame::Buffered {
                stream_id: st_s,
                session: sid_s,
                frame: Box::new(FrameUpdate {
                    seq: 1,
                    epoch: 1,
                    size: GridSize::new(2, 1).unwrap(),
                    first_active_line: 0,
                    scrollback_lines: 0,
                    scroll_delta: 0,
                    cursor: apack_proto::types::CursorState {
                        col: 0,
                        row: 0,
                        shape: apack_proto::types::CursorShape::Block,
                        blinking: false,
                        hidden: false,
                    },
                    modes: apack_proto::types::ViewModes::default(),
                    palette: None,
                    rows: Vec::new(),
                    images_gen: 0,
                    full_sync: true,
                }),
                charged_bytes: keep_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        let huge_reply = make_blob_msg(apack_core::broker::MAX_WIRE_FRAME_BYTES);
        state.enqueue_message_evicting(
            conn_split,
            st_s.as_stream_id(),
            RequestId::from_raw(77),
            OutboundPriority::Control,
            huge_reply,
            now,
        );
        assert!(
            matches!(state.conns[&conn_split].stalled_frames.get(&att_s), Some(StalledFrame::Buffered { .. })),
            "L5: oversized request reply must only require 64B, leaving sibling Buffered intact"
        );
        let n_huge = std::io::Read::read(&mut p_split, &mut drain_buf).expect("oversized reply error must flush");
        assert!(n_huge > 0, "oversized request reply must emit an Error(LimitExceeded) frame");

        // Direct boundary assertions for `evict_bytes_for_message` (`MAX`, `MAX + 1`, PUSH vs reply):
        let max_wire = apack_core::broker::MAX_WIRE_FRAME_BYTES;
        assert_eq!(evict_bytes_for_message(max_wire, RequestId::PUSH), Some(max_wire));
        assert_eq!(evict_bytes_for_message(max_wire, RequestId::from_raw(1)), Some(max_wire));
        assert_eq!(evict_bytes_for_message(max_wire + 1, RequestId::PUSH), None);
        assert_eq!(evict_bytes_for_message(max_wire + 1, RequestId::from_raw(1)), Some(64));

        // L6: Split a 14-byte `Metrics` request into `13 + 1` bytes while 150 bytes remain
        // (`150 >= 128 + 1*6 = 134` without `+ 74`, whereas `150 < 128 + 1*6 + 74 = 208` WITH `+ 74`);
        // the final 1-byte read must evict the sibling Buffered frame to preserve headroom for the ~74B reply!
        let mut metrics_req = Vec::new();
        ClientMsg::Metrics.encode_to_frame(StreamId::CONTROL, RequestId::from_raw(78), &mut metrics_req).unwrap();
        state.feed_conn_bytes(conn_split, &metrics_req[..metrics_req.len() - 1], now);
        let rem_now = state.core.connection_budget_remaining(conn_split);
        let extra = rem_now.saturating_sub(150);
        if extra > 0 {
            assert!(state.core.reserve_stalled_frame_bytes(conn_split, extra));
            if let Some(StalledFrame::Buffered { charged_bytes, .. }) =
                state.conns.get_mut(&conn_split).unwrap().stalled_frames.get_mut(&att_s)
            {
                *charged_bytes += extra;
            }
        }
        state.feed_conn_bytes(conn_split, &metrics_req[metrics_req.len() - 1..], now);
        assert!(state.conns.contains_key(&conn_split), "L6: 1-byte split read must evict >= 74B before SlowReader");
        assert!(
            matches!(state.conns[&conn_split].stalled_frames.get(&att_s), Some(StalledFrame::DeferredResync { .. })),
            "L6: 1-byte split read must have evicted sibling Buffered frame"
        );
        drop(p_split);
    }

    /// Audit LOWs (start grace, shutdown): `begin_shutdown` runs once however often it is called, and
    /// unlinks the socket as it starts, so connects fail at once while sessions are still ending.
    #[cfg(unix)]
    #[test]
    fn audit_low_begin_shutdown_is_idempotent_and_unlinks_the_socket_at_once() {
        let (_tmp, sock, mut state, mailbox) = make_test_reactor(1 << 20);
        assert!(std::path::Path::new(&sock).exists());
        state.begin_shutdown();
        assert!(!std::path::Path::new(&sock).exists(), "the socket must be unlinked when shutdown begins");
        state.begin_shutdown();
        state.begin_shutdown();
        let mut teardowns = 0;
        while let Some((cmd, _)) = mailbox.lock().unwrap().pop_front() {
            if matches!(cmd, ShardCmd::TeardownAll) {
                teardowns += 1;
            }
        }
        assert_eq!(teardowns, 1, "TeardownAll must be sent once, not on every call");
    }

    /// Audit LOWs: the start grace is over only with no connection open and none still draining,
    /// and the shard join at exit waits the full `SHARD_JOIN_TIMEOUT`.
    #[cfg(unix)]
    #[test]
    fn audit_low_start_grace_waits_for_draining_connections() {
        let (_tmp, sock, mut state, _mailbox) = make_test_reactor(1 << 20);
        state.start_grace = Duration::ZERO;
        assert!(state.start_grace_over(), "past the grace with nobody connected");
        let _peer = connect_local_stream(&sock).unwrap();
        let server = state.listener.as_ref().unwrap().accept().unwrap();
        let tok = PollToken(77);
        state.draining_unix.insert(
            tok,
            DrainingUnixConn {
                stream: server,
                write_queue: VecDeque::new(),
                deadline: ClosingDeadline::new(Instant::now(), Duration::from_secs(5)),
            },
        );
        assert!(!state.start_grace_over(), "a connection still draining keeps the broker up");
        state.draining_unix.clear();

        // Live work (pending spawn, active session, or broker lease) keeps start_grace from shutting down.
        let (starting, _) = state.place_session(0);
        assert!(!state.start_grace_over(), "in-flight spawn keeps broker alive during start_grace");
        state.handle_shard_event(ReactorEvent::SpawnOrRewindFailed { session: starting });
        assert!(state.start_grace_over());
        let fake_sid = SessionId::new(99).unwrap();
        state.session_shard.insert(fake_sid, 0);
        assert!(!state.start_grace_over(), "live session keeps broker alive during start_grace");
        state.session_shard.remove(&fake_sid);
        let mut lease_actions = Vec::new();
        let conn = ConnId::new(901).unwrap();
        let now = TimestampMs::from_millis(1);
        state.core.open_connection(conn, [0u8; 32], now).unwrap();
        let mut wire = Vec::new();
        ClientMsg::Hello {
            protocol_version: PROTOCOL_VERSION,
            client_name: String::from(apack_core::broker::INSPECT_CLIENT_NAME),
            client_nonce: [1u8; 32],
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(1), &mut wire)
        .unwrap();
        ClientMsg::AcquireLease {
            kind: apack_proto::types::LeaseKind::BrokerGrace {
                grace_ms: apack_proto::types::LeaseGraceMs::new(60_000).unwrap(),
                resume_token: apack_proto::types::ResumeToken::new([7u8; 32]).unwrap(),
            },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(2), &mut wire)
        .unwrap();
        state.core.feed_bytes(conn, &wire, now, &mut lease_actions);
        state.core.close_connection(
            conn,
            apack_core::broker::CloseReason::TransportClosed,
            TimestampMs::from_millis(2),
            &mut lease_actions,
        );
        assert!(state.core.has_active_broker_lease());
        assert!(!state.start_grace_over(), "active broker lease keeps broker alive during start_grace");
        // Expire the broker lease so `ever_connected = true` is tested non-vacuously below.
        state.core.poll_timers(TimestampMs::from_millis(70_000), &mut lease_actions);
        assert!(!state.core.has_active_broker_lease());
        assert!(state.start_grace_over(), "start_grace resumes once lease expires");

        state.ever_connected = true;
        assert!(!state.start_grace_over());

        let now = Instant::now();
        assert_eq!(shard_join_deadline(now), now + crate::shard::SHARD_JOIN_TIMEOUT);
    }

    #[cfg(unix)]
    fn spawn_action(conn: ConnId, argv: Vec<String>, teardowns: u64) -> BrokerAction {
        let spec = Box::new(SpawnSpec {
            argv,
            cwd: None,
            env: Vec::new(),
            size: GridSize::new(80, 24).unwrap(),
            cell_px: apack_proto::types::CellPx { width: 8, height: 16 },
            scrollback_limit: 0,
            marks_key: None,
            resize_policy: apack_proto::types::ResizePolicy::LatestActive,
            record_dir: None,
            restore_from: None,
            image_files: false,
            kept: false,
        });
        BrokerAction::SpawnSession { conn, req_id: RequestId::from_raw(1), spec, teardowns }
    }

    /// A reactor with two shards and one ready connection, which has a stream on session 1 of the first.
    #[cfg(unix)]
    #[allow(clippy::type_complexity)]
    fn two_shard_reactor() -> (
        tempfile::TempDir,
        ReactorState,
        [Arc<Mutex<crate::shard::ShardMailboxState>>; 2],
        (ConnId, NonZeroStreamId, StreamAttachmentId),
        Stream,
    ) {
        let (tmp, sock, mut state, first) = make_test_reactor(1 << 20);
        let (shard, second) = ShardHandle::dummy_for_test();
        state.shards.push(shard);
        let sid = SessionId::new(1).unwrap();
        state.next_session_id = 2;
        state.session_shard.insert(sid, 0);
        state.core.register_session(sid, SessionLifetime::Kept, false, &mut Vec::new());
        let credit = FrameCredit { max_frames: 1, max_bytes: 65_536 };
        let (conn, stream, attachment, peer) = attach_conn_stream(&sock, &mut state, sid, credit);
        set_stream_nonblocking(&peer, true).unwrap();
        first.lock().unwrap().clear();
        (tmp, state, [first, second], (conn, stream, attachment), peer)
    }

    /// The error codes waiting to be read on `peer`.
    #[cfg(unix)]
    fn refusals(peer: &mut Stream) -> Vec<(RequestId, ErrorCode)> {
        let mut decoder = apack_proto::frame::FrameDecoder::new();
        let mut buf = [0u8; 4096];
        let mut out = Vec::new();
        while let Ok(n @ 1..) = peer.read(&mut buf) {
            let mut rest = &buf[..n];
            while !rest.is_empty() {
                let (used, frame) = decoder.step(rest).unwrap();
                rest = &rest[used..];
                if let Some(apack_proto::frame::DecodedFrame::Frame { header, payload }) = frame
                    && let Ok(BrokerMsg::Error { code, .. }) = BrokerMsg::decode(header.msg_type, &payload)
                {
                    out.push((header.req_id, code));
                }
            }
        }
        out
    }

    /// Sessions that arrive in one burst spread over the shards, though no shard has reported any yet.
    #[cfg(unix)]
    #[test]
    fn a_burst_of_new_sessions_spreads_over_the_shards() {
        let (_tmp, mut state, mailboxes, (conn, ..), _peer) = two_shard_reactor();
        let now = TimestampMs::from_millis(1);
        let mut burst: Vec<BrokerAction> = (0..9).map(|_| spawn_action(conn, Vec::new(), 0)).collect();
        burst.push(BrokerAction::RewindRecording {
            conn,
            req_id: RequestId::from_raw(2),
            record_dir: String::from("rec"),
            at_ms: None,
        });
        state.execute_actions(burst, now);
        let placed = mailboxes.each_ref().map(|mailbox| {
            let mut mailbox = mailbox.lock().unwrap();
            std::iter::from_fn(|| mailbox.pop_front())
                .map(|(cmd, _)| match cmd {
                    ShardCmd::Spawn { session_id, .. } | ShardCmd::Rewind { session_id, .. } => session_id,
                    cmd => panic!("{cmd:?}"),
                })
                .collect::<Vec<_>>()
        });
        assert_eq!(placed.each_ref().map(Vec::len), [5, 5]);
        assert!(state.has_live_work());

        // One that is refused, or registered (the shard's own count has it from then), is starting no more.
        for &session in &placed[0] {
            state.handle_shard_event(ReactorEvent::SpawnOrRewindFailed { session });
        }
        state.execute_actions(vec![spawn_action(conn, Vec::new(), 0)], now);
        assert!(mailboxes[0].lock().unwrap().pop_front().is_some());
        for &session in &placed[1] {
            state.handle_shard_event(ReactorEvent::SessionRegistered {
                session,
                owner: conn,
                shard_idx: 1,
                rewound: false,
                kept: false,
            });
        }
        assert_eq!(state.starting.len(), 1);
    }

    /// A client that goes away while its session starts does not leave the session behind, whoever connects
    /// before the session is up. Kept sessions stay, and so do those started afterwards.
    #[cfg(unix)]
    #[test]
    fn a_session_that_was_starting_when_its_client_left_is_ended() {
        let (_tmp, mut state, mailboxes, (conn, ..), _peer) = two_shard_reactor();
        state.shards.truncate(1);
        // The core has sent no teardown. A session asked for at any other count has missed one.
        let sessions = [(); 3].map(|()| start_session(&mut state, &mailboxes[0], conn, 1));
        let later = start_session(&mut state, &mailboxes[0], conn, 0);
        let mut ended = |session, rewound, kept| {
            mailboxes[0].lock().unwrap().clear();
            let shard_idx = 0;
            state.handle_shard_event(ReactorEvent::SessionRegistered {
                session,
                owner: conn,
                shard_idx,
                rewound,
                kept,
            });
            match mailboxes[0].lock().unwrap().pop_front() {
                Some((ShardCmd::TeardownSession { session_id }, _)) => session_id == session,
                None => false,
                Some((cmd, _)) => panic!("{cmd:?}"),
            }
        };
        assert!(ended(sessions[0], false, false));
        assert!(!ended(sessions[1], false, true), "a kept session outlives its client");
        assert!(!ended(sessions[2], true, false), "a rewound one goes with its own connection");
        assert!(!ended(later, false, false));
    }

    /// Has `conn` ask for a session, and returns the one placed on `mailbox`'s shard.
    #[cfg(unix)]
    fn start_session(
        state: &mut ReactorState,
        mailbox: &Mutex<crate::shard::ShardMailboxState>,
        conn: ConnId,
        teardowns: u64,
    ) -> SessionId {
        mailbox.lock().unwrap().clear();
        state.execute_actions(vec![spawn_action(conn, Vec::new(), teardowns)], TimestampMs::from_millis(1));
        let Some((ShardCmd::Spawn { session_id, .. }, _)) = mailbox.lock().unwrap().pop_front() else {
            panic!("not placed");
        };
        session_id
    }

    /// What one connection has queued in the shards is bounded in bytes too. Past the bound it is answered
    /// `Busy`, until some of it has run; typing has a bound of its own.
    #[cfg(unix)]
    #[test]
    fn queued_request_bytes_are_bounded_per_connection() {
        let (_tmp, mut state, mailboxes, (conn, stream_id, attachment_id), mut peer) = two_shard_reactor();
        let now = TimestampMs::from_millis(1);
        let half = MAX_INFLIGHT_BYTES_PER_CONN / 2;
        let send = |req: u32, msg| BrokerAction::DispatchToSession {
            conn,
            stream_id,
            attachment_id,
            req_id: RequestId::from_raw(req),
            session: SessionId::new(1).unwrap(),
            msg,
        };
        let write = |len| ClientMsg::Write { data: vec![b'x'; len] };
        let paste = |len| ClientMsg::Paste { text: "x".repeat(len), allow_unsafe: false };
        let queued = || mailboxes[0].lock().unwrap().client_len();

        state.execute_actions(vec![send(1, write(half)), send(2, paste(half))], now);
        assert_eq!((queued(), refusals(&mut peer)), (2, vec![]), "exactly the bound fits");
        let busy = |req: u32| vec![(RequestId::from_raw(req), ErrorCode::Busy)];
        for (req, refused) in [
            send(3, write(1)),
            spawn_action(conn, vec![String::from("x")], 0),
            BrokerAction::RewindRecording {
                conn,
                req_id: RequestId::from_raw(5),
                record_dir: String::from("x"),
                at_ms: None,
            },
        ]
        .into_iter()
        .enumerate()
        .map(|(idx, action)| ([3, 1, 5][idx], action))
        {
            state.execute_actions(vec![refused], now);
            assert_eq!(refusals(&mut peer), busy(req));
        }
        assert!(state.starting.is_empty());
        assert_eq!(state.conns[&conn].inflight_shard_cmds.load(Ordering::SeqCst), 2, "a refusal holds no slot");
        state.execute_actions(vec![send(6, ClientMsg::Commands), send(7, ClientMsg::Text { text: "x".into() })], now);
        assert_eq!((queued(), refusals(&mut peer)), (4, vec![]));

        // Once one has run, its bytes are free again.
        drop(mailboxes[0].lock().unwrap().pop_front());
        state.execute_actions(vec![send(8, write(half + 1)), send(9, write(half))], now);
        assert_eq!((queued(), refusals(&mut peer)), (4, busy(8)));
        mailboxes[0].lock().unwrap().clear();
        let held = |c: &ConnState| [&c.inflight_shard_bytes, &c.inflight_input_bytes].map(|b| b.load(Ordering::SeqCst));
        assert_eq!(held(&state.conns[&conn]), [0, 0]);

        let text = |len| ClientMsg::Text { text: "x".repeat(len) };
        state.execute_actions(vec![send(10, text(2 * half)), send(11, text(1)), send(12, write(1))], now);
        assert_eq!((queued(), refusals(&mut peer)), (2, busy(11)));
        assert_eq!(held(&state.conns[&conn]), [1, 2 * half]);
    }

    #[test]
    fn a_spawn_request_is_measured_by_its_text() {
        use super::{SpawnSpec, spawn_payload_bytes};
        let text = |s: &str| Some(s.to_owned());
        let mut spec = SpawnSpec {
            argv: vec!["ab".into(), "c".into()],
            cwd: text("0123456789"),
            env: vec![("k".repeat(100), "v".repeat(1_000))],
            size: apack_proto::types::GridSize::new(80, 24).unwrap(),
            cell_px: apack_proto::types::CellPx { width: 8, height: 16 },
            scrollback_limit: 0,
            marks_key: None,
            resize_policy: apack_proto::types::ResizePolicy::LatestActive,
            record_dir: text(&"r".repeat(10_000)),
            restore_from: text(&"s".repeat(100_000)),
            image_files: false,
            kept: false,
        };
        assert_eq!(spawn_payload_bytes(&spec), 3 + 10 + 1_100 + 10_000 + 100_000);
        (spec.cwd, spec.record_dir, spec.restore_from) = (None, None, None);
        assert_eq!(spawn_payload_bytes(&spec), 3 + 1_100);
    }

    /// Reading a client's input never waits for the image store, which a shard may hold for as long as
    /// hashing a large image takes.
    #[cfg(unix)]
    #[test]
    fn telemetry_does_not_wait_for_the_image_store() {
        let (_tmp, mut state, _mailboxes, (conn, ..), _peer) = two_shard_reactor();
        let image_bytes = |state: &mut ReactorState| {
            state.sync_shard_telemetry();
            let mut wire = Vec::new();
            ClientMsg::Metrics.encode_to_frame(StreamId::CONTROL, RequestId::from_raw(9), &mut wire).unwrap();
            state.core.feed_bytes(conn, &wire, TimestampMs::from_millis(1), &mut Vec::new());
            loop {
                match state.core.pop_outbound(conn).expect("a reply to Metrics").msg {
                    BrokerMsg::MetricsReply(metrics) => return metrics.image_store_bytes,
                    _ => continue,
                }
            }
        };
        assert_eq!(image_bytes(&mut state), 0);
        let store = Arc::clone(&state.image_store);
        let png = apack_vt_ghostty::encode_png_rgba(1, 1, &[1, 2, 3, 4]).unwrap();
        store.lock().unwrap().insert_encoded(apack_proto::types::ImageEncoding::Png, png).unwrap();
        let used = store.lock().unwrap().used_bytes() as u64;
        assert!(used > 0);
        {
            let _held = store.lock().unwrap();
            assert_eq!(image_bytes(&mut state), 0, "the size read last");
        }
        assert_eq!(image_bytes(&mut state), used);
        let poison = Arc::clone(&store);
        let _ = std::thread::spawn(move || {
            let _held = poison.lock().unwrap();
            panic!("poisons the store's lock");
        })
        .join();
        state.image_store_bytes = 0;
        assert_eq!(image_bytes(&mut state), used, "a shard that failed holding it leaves it readable");
    }

    /// An idle broker sleeps until something wakes it; one that waits for a moment wakes for that alone.
    #[cfg(unix)]
    #[test]
    fn the_reactor_sleeps_until_something_is_due() {
        let (_tmp, sock, mut state, _mailbox) = make_test_reactor(1 << 20);
        let now = TimestampMs::from_millis(1);
        let secs = Duration::from_secs;
        let within = |wait: Option<Duration>, at_most: u64| {
            wait.is_some_and(|wait| wait <= secs(at_most) && wait > secs(at_most) - secs(1))
        };
        assert!(within(state.wait_timeout(now), 60), "the start grace");
        state.ever_connected = true;
        assert_eq!(state.wait_timeout(now), None);

        state.accept_backoff_until = Some(Instant::now() + secs(40));
        assert!(within(state.wait_timeout(now), 40));
        state.shutdown_deadline = Some(Instant::now() + secs(30));
        assert!(within(state.wait_timeout(now), 30));
        let _peer = connect_local_stream(&sock).unwrap();
        let stream = state.listener.as_ref().unwrap().accept().unwrap();
        let deadline = ClosingDeadline::new(Instant::now(), secs(20));
        state.draining_unix.insert(PollToken(9), DrainingUnixConn { stream, write_queue: VecDeque::new(), deadline });
        assert!(within(state.wait_timeout(now), 20));
        let conn = ConnId::new(5).unwrap();
        state.core.open_connection(conn, [0u8; 32], now).unwrap();
        assert!(within(state.wait_timeout(now), 10), "the core's handshake timer");
    }

    /// A closing connection's deadline moves whenever its peer reads, and only then.
    #[cfg(unix)]
    #[test]
    fn a_closing_connection_gets_more_time_only_by_reading() {
        let (_tmp, sock, mut state, _mailbox) = make_test_reactor(1 << 20);
        let mut peer = connect_local_stream(&sock).unwrap();
        let stream = state.listener.as_ref().unwrap().accept().unwrap();
        set_stream_nonblocking(&stream, true).unwrap();
        let token = PollToken(9);
        state.poller.register(token, stream_fd(&stream), Interest::WRITE).unwrap();
        let deadline = ClosingDeadline::new(Instant::now(), Duration::from_secs(60));
        // `FIN` over and over, which `refusals` reads past.
        let write_queue = VecDeque::from([(vec![0u8; 4 << 20], 0)]);
        state.draining_unix.insert(token, DrainingUnixConn { stream, write_queue, deadline });
        let at = |state: &ReactorState| state.draining_unix[&token].deadline.at;
        // Fill the socket.
        let mut before = at(&state);
        loop {
            state.poll_draining_unix(token);
            if at(&state) == before {
                break;
            }
            assert!(at(&state) > before, "bytes went out");
            before = at(&state);
        }
        state.poll_draining_unix(token);
        assert_eq!(at(&state), before, "nothing was read, so nothing went out");
        set_stream_nonblocking(&peer, true).unwrap();
        assert!(refusals(&mut peer).is_empty(), "reads all there is");
        state.poll_draining_unix(token);
        assert!(at(&state) > before);

        // What it read counts when its time is up, though no event told of it.
        let time_is_up = |state: &mut ReactorState| {
            state.draining_unix.get_mut(&token).unwrap().deadline.at = Instant::now();
            state.reap_draining_conns();
        };
        assert!(refusals(&mut peer).is_empty());
        time_is_up(&mut state);
        assert!(at(&state) > before);
        while state.draining_unix.contains_key(&token) {
            let before = Instant::now();
            time_is_up(&mut state);
            assert!(state.draining_unix.get(&token).is_none_or(|d| d.deadline.at > before + Duration::from_secs(59)));
        }
        let mut tail = Vec::new();
        set_stream_nonblocking(&peer, false).unwrap();
        peer.read_to_end(&mut tail).unwrap();
        assert!(tail.len() < 4 << 20, "hung up on with replies left to send");
    }

    /// A client turned away for want of room is told so before it is hung up on.
    #[cfg(unix)]
    #[test]
    fn a_connection_past_the_limit_is_told_why() {
        let (_tmp, sock, mut state, _mailbox) = make_test_reactor(1 << 20);
        let mut peers: Vec<Stream> =
            (0..=MAX_PRE_AUTH_CONNECTIONS).map(|_| connect_local_stream(&sock).unwrap()).collect();
        state.accept_unix_connections_bounded(MAX_PRE_AUTH_CONNECTIONS + 1);
        assert_eq!(state.conns.len(), MAX_PRE_AUTH_CONNECTIONS);
        let mut turned_away = peers.pop().unwrap();
        assert_eq!(refusals(&mut turned_away), [(RequestId::PUSH, ErrorCode::ResourceLimit)]);
        assert_eq!(turned_away.read(&mut [0u8; 1]).unwrap(), 0, "and hung up on");
        set_stream_nonblocking(&peers[0], true).unwrap();
        assert_eq!(refusals(&mut peers[0]), []);

        // A broker shutting down just closes.
        state.shutting_down = true;
        let mut late = connect_local_stream(&sock).unwrap();
        state.accept_unix_connections_bounded(1);
        let mut rest = Vec::new();
        late.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    /// Audit LOWs: start grace waits for open connections, the wait never collapses to zero once
    /// the grace has passed, and accept/poll errors back off instead of spinning.
    #[cfg(unix)]
    #[test]
    fn audit_low_start_grace_and_error_backoff_decisions() {
        assert!(start_grace_expired(false, true, true));
        assert!(!start_grace_expired(false, true, false), "a connection still open keeps the broker up");
        assert!(!start_grace_expired(false, false, true), "not before the grace has passed");
        assert!(!start_grace_expired(true, true, true), "a lifecycle client came: the grace no longer applies");

        let now = TimestampMs::from_millis(0);
        assert_eq!(
            reactor_wait_timeout(None, now, false, Duration::from_millis(300), None),
            Some(Duration::from_millis(300))
        );
        assert_eq!(
            reactor_wait_timeout(None, now, false, Duration::ZERO, None),
            None,
            "a passed grace must not make the reactor wait zero"
        );

        // `EMFILE` (24) and `ENFILE` (23) have the same numbers on Linux and macOS.
        let raw = io::Error::from_raw_os_error;
        let kind = io::Error::from;
        assert_eq!(accept_error_action(&raw(24)), AcceptErrorAction::BackOff);
        assert_eq!(accept_error_action(&raw(23)), AcceptErrorAction::BackOff);
        assert_eq!(accept_error_action(&kind(io::ErrorKind::InvalidInput)), AcceptErrorAction::BackOff);
        assert_eq!(accept_error_action(&kind(io::ErrorKind::WouldBlock)), AcceptErrorAction::Done);
        assert_eq!(accept_error_action(&kind(io::ErrorKind::Interrupted)), AcceptErrorAction::Retry);
        assert_eq!(accept_error_action(&kind(io::ErrorKind::ConnectionAborted)), AcceptErrorAction::Retry);

        assert_eq!(poll_error_backoff(&Ok::<bool, io::Error>(true)), None);
        assert_eq!(poll_error_backoff(&Err::<bool, _>(kind(io::ErrorKind::Interrupted))), None);
        assert_eq!(poll_error_backoff(&Err::<bool, _>(kind(io::ErrorKind::InvalidInput))), Some(POLL_ERROR_BACKOFF));
    }

    /// Audit-8 M3: a half-closed Unix connection (`fin_pending == true` with in-flight shard work)
    /// keeps `Interest::READ` armed so abrupt peer close (EOF) or illegal post-FIN bytes close the
    /// connection immediately instead of leaking connection slots/permits until wait timeout.
    #[cfg(unix)]
    #[test]
    fn audit8_m3_fin_pending_keeps_read_armed_and_closes_on_eof_or_extra_bytes() {
        let (_tmp, sock, mut state, _mailbox) = make_test_reactor(1 << 20);
        let now = TimestampMs::from_millis(1);

        // Case 1: peer drops socket after ClientFin while a shard permit is still held.
        let peer1 = connect_local_stream(&sock).unwrap();
        state.accept_unix_connections();
        let (&conn1, _) = state.conns.iter().next().expect("accepted conn1");
        let _permit1 =
            state.try_acquire_shard_permit(conn1, StreamId::CONTROL, RequestId::from_raw(1), now).expect("permit1");
        state.execute_actions(vec![BrokerAction::ClientFin(conn1)], now);
        assert!(state.conns.contains_key(&conn1), "conn1 stays open while permit1 is held");
        assert!(state.conns[&conn1].fin_pending.load(Ordering::Acquire));
        // Flushing empty write queue must keep `Interest::READ` armed.
        state.flush_unix_writes(conn1);
        drop(peer1);
        let mut events = Vec::new();
        state.poller.poll(&mut events, Some(Duration::from_secs(2))).unwrap();
        assert!(!events.is_empty(), "poller must wake on peer EOF while fin_pending");
        state.handle_unix_events(&events);
        assert!(!state.conns.contains_key(&conn1), "EOF on fin_pending conn must close it immediately");

        // Case 2: peer sends a split duplicate FIN_FRAME (as zero-sniff `proxy` does on stdin EOF
        // after an explicit client `send_fin()`) while `fin_pending` -> conn stays open for in-flight
        // replies; a follow-up non-zero byte (or 5th zero byte) closes it immediately with ProtocolError.
        let mut peer2 = connect_local_stream(&sock).unwrap();
        state.accept_unix_connections();
        let (&conn2, _) = state.conns.iter().next().expect("accepted conn2");
        let _permit2 =
            state.try_acquire_shard_permit(conn2, StreamId::CONTROL, RequestId::from_raw(1), now).expect("permit2");
        use std::io::Write as _;
        peer2.write_all(&apack_proto::FIN_FRAME).unwrap();
        events.clear();
        state.poller.poll(&mut events, Some(Duration::from_secs(2))).unwrap();
        state.handle_unix_events(&events);
        assert!(state.conns.contains_key(&conn2), "conn2 stays open while permit2 is held");
        assert!(state.conns[&conn2].fin_pending.load(Ordering::Acquire));

        peer2.write_all(&apack_proto::FIN_FRAME).unwrap();
        events.clear();
        state.poller.poll(&mut events, Some(Duration::from_secs(2))).unwrap();
        assert!(!events.is_empty(), "poller must wake on duplicate FIN_FRAME while fin_pending");
        state.handle_unix_events(&events);
        assert!(
            state.conns.contains_key(&conn2),
            "split duplicate FIN_FRAME from zero-sniff proxy must NOT abort fin_pending conn"
        );

        peer2.write_all(b"EXTRA").unwrap();
        events.clear();
        state.poller.poll(&mut events, Some(Duration::from_secs(2))).unwrap();
        assert!(!events.is_empty(), "poller must wake on post-FIN bytes");
        state.handle_unix_events(&events);
        assert!(!state.conns.contains_key(&conn2), "post-FIN bytes must close fin_pending conn immediately");
    }

    #[cfg(unix)]
    #[test]
    fn audit9_h4_begin_shutdown_releases_socket_hold_and_listener_immediately() {
        let (_tmp, sock, mut state, _mb) = make_test_reactor(1 << 20);
        let hold = apack_os::transport::acquire_socket_hold(&sock).unwrap();
        state.hold = Some(hold);
        assert!(apack_os::transport::acquire_socket_hold(&sock).is_err());
        state.begin_shutdown();
        assert!(state.listener.is_none());
        assert!(state.hold.is_none());
        let hold2 = apack_os::transport::acquire_socket_hold(&sock).expect("replacement must acquire hold immediately");
        let listener2 = bind_local_listener(&sock).expect("replacement must bind immediately");
        drop(listener2);
        drop(hold2);
    }

    #[cfg(unix)]
    #[test]
    fn audit10_unix_accept_and_write_quantums_bound_per_turn_work() {
        let (_tmp, sock, mut state, _mb) = make_test_reactor(1 << 20);
        // 1. Audit-10 #3: `accept_unix_connections_bounded` caps per-turn accepts and honors `shutdown_flag`.
        let _peers: Vec<_> = (0..4).map(|_| connect_local_stream(&sock).unwrap()).collect();
        assert!(state.accept_unix_connections_bounded(2), "must report hit_accept_cap when backlog remains");
        assert_eq!(state.conns.len(), 2, "must accept at most max_accepts connections in one turn");
        assert!(!state.accept_unix_connections_bounded(4), "must drain remaining 2 connections and return false");
        assert_eq!(state.conns.len(), 4);

        let _peer5 = connect_local_stream(&sock).unwrap();
        state.shutdown_flag.store(true, Ordering::Release);
        assert!(
            !state.accept_unix_connections_bounded(4),
            "accept_unix_connections_bounded must abort immediately when shutdown_flag is set"
        );
        assert_eq!(state.conns.len(), 4, "must not accept new connections after shutdown_flag");
        state.shutdown_flag.store(false, Ordering::Release);
        // Drain peer5, then connect MAX_ACCEPTS_PER_TURN + 1 peers and verify `handle_unix_events`
        // propagates `hit_accept_cap = true` cleanly.
        assert!(!state.accept_unix_connections_bounded(4));
        let _burst: Vec<_> = (0..=MAX_ACCEPTS_PER_TURN).map(|_| connect_local_stream(&sock).unwrap()).collect();
        let listener_ev = [PollEvent { token: LISTENER_TOKEN, readable: true, writable: false, hangup: false }];
        assert!(
            state.handle_unix_events(&listener_ev),
            "handle_unix_events must return hit_accept_cap=true when accept burst exceeds MAX_ACCEPTS_PER_TURN"
        );
        assert!(!state.handle_unix_events(&listener_ev), "second turn drains the remaining peer");
        assert_eq!(
            state.conns.len(),
            MAX_PRE_AUTH_CONNECTIONS,
            "unauthenticated burst must be capped at MAX_PRE_AUTH_CONNECTIONS"
        );
        // Close excess pre-auth burst connections (keeping `conn1`) so `_fin_peer` below fits under the pre-auth cap.
        let keep_conn = *state.conns.keys().next().unwrap();
        let drop_conns: Vec<ConnId> = state.conns.keys().copied().filter(|&id| id != keep_conn).collect();
        for id in drop_conns {
            state.on_transport_closed(id);
        }

        // 2. Audit-10 #9: `drain_unix_queue_bounded` enforces both `max_bytes` and `max_calls`.
        let make_iov_queue = |chunks: usize, chunk_len: usize| -> VecDeque<(Vec<u8>, usize)> {
            (0..chunks).map(|i| (vec![(i as u8).wrapping_add(1); chunk_len], 0)).collect()
        };
        let (&conn1, _) = state.conns.iter().next().unwrap();
        // `MAX_WRITEV_IOVS + 1` chunks of 8 bytes -> 1st writev writes `MAX_WRITEV_IOVS * 8` bytes.
        let first_call_bytes = MAX_WRITEV_IOVS * 8;
        let mut q_bytes = make_iov_queue(MAX_WRITEV_IOVS + 1, 8);
        assert_eq!(
            drain_unix_queue_bounded(
                &mut state.conns.get_mut(&conn1).unwrap().stream,
                &mut q_bytes,
                first_call_bytes,
                10
            ),
            DrainProgress::Pending { written: first_call_bytes }
        );
        assert_eq!(q_bytes.len(), 1, "must yield once written_total >= max_bytes");
        let mut q_exact = make_iov_queue(MAX_WRITEV_IOVS + 1, 8);
        assert!(matches!(
            drain_unix_queue_bounded(
                &mut state.conns.get_mut(&conn1).unwrap().stream,
                &mut q_exact,
                first_call_bytes + 1,
                10
            ),
            DrainProgress::Done
        ));
        assert!(q_exact.is_empty(), "must continue when written_total < max_bytes");
        let mut q_calls = make_iov_queue(MAX_WRITEV_IOVS + 1, 8);
        assert_eq!(
            drain_unix_queue_bounded(&mut state.conns.get_mut(&conn1).unwrap().stream, &mut q_calls, 4096, 1),
            DrainProgress::Pending { written: first_call_bytes }
        );
        assert_eq!(q_calls.len(), 1, "must yield once calls >= max_calls (1)");

        // 3. Audit-10 #9 + PR #145 R5: `flush_unix_writes_bounded` enforces turn-scoped `max_bytes`
        //    and `max_calls` across repeated flushes in the same turn, resetting on `begin_turn()`.
        state.begin_turn();
        {
            let c = state.conns.get_mut(&conn1).unwrap();
            c.write_queue = make_iov_queue(MAX_WRITEV_IOVS + 1, 8);
            c.write_queue_bytes = (MAX_WRITEV_IOVS + 1) * 8;
        }
        state.flush_unix_writes_bounded(conn1, first_call_bytes, 10);
        assert_eq!(state.conns[&conn1].write_queue.len(), 1, "flush must yield at written_total >= max_bytes");
        assert!(state.conns[&conn1].write_budget.read_write_armed);
        // Same-turn re-call must not write any additional bytes.
        state.flush_unix_writes_bounded(conn1, first_call_bytes, 10);
        assert_eq!(state.conns[&conn1].write_queue.len(), 1, "same-turn re-call must respect exhausted byte budget");
        state.begin_turn();
        state.flush_unix_writes_bounded(conn1, first_call_bytes, 10);
        assert!(state.conns[&conn1].write_queue.is_empty(), "next-turn flush drains remainder");
        assert!(!state.conns[&conn1].write_budget.read_write_armed);

        state.begin_turn();
        {
            let c = state.conns.get_mut(&conn1).unwrap();
            c.write_queue = make_iov_queue(MAX_WRITEV_IOVS + 1, 8);
            c.write_queue_bytes = (MAX_WRITEV_IOVS + 1) * 8;
        }
        state.flush_unix_writes_bounded(conn1, 4096, 1);
        assert_eq!(state.conns[&conn1].write_queue.len(), 1, "flush must yield at calls >= max_calls");
        state.flush_unix_writes_bounded(conn1, 4096, 1);
        assert_eq!(state.conns[&conn1].write_queue.len(), 1, "same-turn re-call must respect exhausted call budget");
        state.begin_turn();
        state.flush_unix_writes_bounded(conn1, 4096, 1);
        assert!(state.conns[&conn1].write_queue.is_empty());

        // Exact-boundary drain (empties queue while hitting max_calls): read_write_armed starts false,
        // then a same-turn follow-up flush re-arms READ_WRITE without draining new outbound messages.
        state.begin_turn();
        {
            let c = state.conns.get_mut(&conn1).unwrap();
            c.write_queue = make_iov_queue(MAX_WRITEV_IOVS, 8);
            c.write_queue_bytes = MAX_WRITEV_IOVS * 8;
        }
        state.flush_unix_writes_bounded(conn1, 4096, 1);
        assert!(state.conns[&conn1].write_queue.is_empty());
        assert!(!state.conns[&conn1].write_budget.read_write_armed);
        state.flush_unix_writes_bounded(conn1, 4096, 1);
        assert!(
            state.conns[&conn1].write_budget.read_write_armed,
            "same-turn flush after exact-boundary exhaustion must arm READ_WRITE for next turn"
        );

        // 4. PR #145 R2 L2 + R5: Nested `Busy` flushes inside `execute_actions` and repeated
        //    `handle_shard_event` calls in the same turn all share one `MAX_WRITEV_CALLS_PER_TURN`
        //    budget, while flushing ahead of `ClientFin`.
        state.begin_turn();
        let total_chunks = MAX_WRITEV_CALLS_PER_TURN * MAX_WRITEV_IOVS + 1;
        {
            let c = state.conns.get_mut(&conn1).unwrap();
            c.write_queue = make_iov_queue(total_chunks, 1);
            c.write_queue_bytes = total_chunks;
        }
        state.execute_actions(
            vec![BrokerAction::OutboundReady(conn1), BrokerAction::OutboundReady(conn1)],
            TimestampMs::from_millis(1),
        );
        assert_eq!(
            state.conns[&conn1].write_queue.len(),
            1,
            "duplicate OutboundReady in one batch must coalesce to a single flush_writes quantum"
        );
        // Saturate shard permits so `ListSessions` triggers nested `Busy` -> `enqueue_message_evicting`
        // -> nested `execute_actions([OutboundReady(conn1)])` in the SAME turn: must NOT bypass budget!
        let _permits: Vec<_> = (0..MAX_INFLIGHT_SHARD_CMDS_PER_CONN)
            .map(|k| {
                state
                    .try_acquire_shard_permit(
                        conn1,
                        StreamId::CONTROL,
                        RequestId::from_raw(10 + k as u32),
                        TimestampMs::from_millis(1),
                    )
                    .expect("permit available up to cap")
            })
            .collect();
        state.execute_actions(
            vec![
                BrokerAction::ListSessions { conn: conn1, req_id: RequestId::from_raw(9999) },
                BrokerAction::ListSessions { conn: conn1, req_id: RequestId::from_raw(10000) },
            ],
            TimestampMs::from_millis(1),
        );
        assert_eq!(
            state.conns[&conn1].write_queue.len(),
            1,
            "nested Busy flushes in the same turn must not bypass TurnWriteBudget"
        );
        // Repeated `handle_shard_event` in the same turn must also respect TurnWriteBudget.
        state.handle_shard_event(ReactorEvent::SendMsg {
            conn: conn1,
            stream_id: StreamId::CONTROL,
            req_id: RequestId::from_raw(10001),
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Ok,
            attachment: None,
            permit: None,
        });
        assert_eq!(
            state.conns[&conn1].write_queue.len(),
            1,
            "handle_shard_event in the same turn must not bypass TurnWriteBudget"
        );
        drop(_permits);
        state.begin_turn();
        state.execute_actions(vec![BrokerAction::OutboundReady(conn1)], TimestampMs::from_millis(2));
        assert!(state.conns[&conn1].write_queue.is_empty(), "next turn drains remainder + queued Busy/Ok replies");

        // Also verify `[OutboundReady(conn_fin), ClientFin(conn_fin)]` flushes pending outbound
        // before ClientFin checks `write_queue` while an in-flight command holds the connection open.
        // Use a fresh connection (`conn_fin`) so prior unread `writev` calls on `conn1` cannot fill
        // Linux's `sk_buff` `truesize` send-buffer accounting and suppress `EPOLLOUT`.
        let _fin_peer = connect_local_stream(&sock).unwrap();
        let before_conns: HashSet<ConnId> = state.conns.keys().copied().collect();
        assert!(!state.accept_unix_connections_bounded(4));
        let conn_fin = *state.conns.keys().find(|id| !before_conns.contains(id)).expect("fresh conn accepted");
        state.begin_turn();
        let _inflight_permit = state
            .try_acquire_shard_permit(conn_fin, StreamId::CONTROL, RequestId::from_raw(1), TimestampMs::from_millis(2))
            .expect("shard permit available");
        {
            let c = state.conns.get_mut(&conn_fin).unwrap();
            c.write_queue = make_iov_queue(1, 4);
            c.write_queue_bytes = 4;
        }
        state.execute_actions(
            vec![BrokerAction::OutboundReady(conn_fin), BrokerAction::ClientFin(conn_fin)],
            TimestampMs::from_millis(3),
        );
        assert!(state.conns[&conn_fin].write_queue.is_empty(), "OutboundReady before ClientFin must flush first");
        // Verify `ClientFin` poller interest (`!write_queue.is_empty() || read_write_armed`) directly:
        // (a) empty queue + !read_write_armed -> Interest::READ (not writable).
        let tok_fin = state.conns[&conn_fin].token;
        let mut evs = Vec::new();
        state.poller.poll(&mut evs, Some(Duration::ZERO)).unwrap();
        assert!(
            !evs.iter().any(|e| e.token == tok_fin && e.writable),
            "ClientFin with empty write_queue and unarmed budget must not poll writable"
        );
        // (b) non-empty write_queue + !read_write_armed -> Interest::READ_WRITE (writable).
        {
            let c = state.conns.get_mut(&conn_fin).unwrap();
            c.write_queue = make_iov_queue(1, 4);
            c.write_queue_bytes = 4;
            c.write_budget.read_write_armed = false;
        }
        state.execute_actions(vec![BrokerAction::ClientFin(conn_fin)], TimestampMs::from_millis(4));
        evs.clear();
        state.poller.poll(&mut evs, Some(Duration::ZERO)).unwrap();
        assert!(
            evs.iter().any(|e| e.token == tok_fin && e.writable),
            "ClientFin with non-empty write_queue must keep Interest::READ_WRITE armed"
        );
        // (c) empty write_queue + read_write_armed (exhausted turn budget) -> Interest::READ_WRITE (writable).
        {
            let c = state.conns.get_mut(&conn_fin).unwrap();
            c.write_queue.clear();
            c.write_queue_bytes = 0;
            c.write_budget.read_write_armed = true;
        }
        state.execute_actions(vec![BrokerAction::ClientFin(conn_fin)], TimestampMs::from_millis(5));
        evs.clear();
        state.poller.poll(&mut evs, Some(Duration::ZERO)).unwrap();
        assert!(
            evs.iter().any(|e| e.token == tok_fin && e.writable),
            "ClientFin with exhausted turn write budget (read_write_armed) must keep Interest::READ_WRITE armed"
        );
        // (d) PR #145 R5 Verifier A: `WouldBlock` must mark `TurnWriteBudget` exhausted for the rest
        //     of the turn so stalled sockets cannot execute unbounded `writev` / `poller.modify` calls.
        state.begin_turn();
        {
            let c = state.conns.get_mut(&conn1).unwrap();
            c.write_queue = make_iov_queue(64, 16 * 1024);
            c.write_queue_bytes = 64 * 16 * 1024;
        }
        // Keep feeding until kernel send buffer saturates (`WouldBlock`).
        for _ in 0..64 {
            state.flush_unix_writes_bounded(conn1, usize::MAX, usize::MAX);
            if state.conns[&conn1].write_budget.would_block {
                break;
            }
            let c = state.conns.get_mut(&conn1).unwrap();
            if c.write_queue.is_empty() {
                c.write_queue = make_iov_queue(64, 16 * 1024);
                c.write_queue_bytes = 64 * 16 * 1024;
            }
        }
        assert!(state.conns[&conn1].write_budget.would_block, "saturated socket must latch would_block");
        assert!(state.conns[&conn1].write_budget.exhausted(usize::MAX, usize::MAX));
        let calls_at_wb = state.conns[&conn1].write_budget.calls;
        state.flush_unix_writes_bounded(conn1, usize::MAX, usize::MAX);
        assert_eq!(
            state.conns[&conn1].write_budget.calls, calls_at_wb,
            "same-turn follow-up flush after WouldBlock must not issue additional writev calls"
        );
        state.begin_turn();
        assert!(
            !state.conns[&conn1].write_budget.exhausted(usize::MAX, usize::MAX) || {
                let mut b = state.conns[&conn1].write_budget;
                b.sync_turn(state.turn);
                !b.would_block
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit12_pacer_eviction_and_post_evict_budget_wakeup() {
        let (_tmp, sock, mut state, mb) = make_test_reactor(1024);
        let now = TimestampMs::from_millis(10);
        let sid_bg = SessionId::new(91).unwrap();
        let sid_fg = SessionId::new(92).unwrap();
        let sid_raw = SessionId::new(93).unwrap();
        let mut actions = Vec::new();
        for sid in [sid_bg, sid_fg, sid_raw] {
            state.core.register_session(sid, SessionLifetime::Kept, false, &mut actions);
            state.session_shard.insert(sid, 0);
        }
        let (conn, st_bg, att_bg, _peer) =
            attach_conn_stream(&sock, &mut state, sid_bg, FrameCredit { max_frames: 0, max_bytes: 0 });
        let st_fg = NonZeroStreamId::new(2).unwrap();
        let st_raw = NonZeroStreamId::new(3).unwrap();
        let st_bg2 = NonZeroStreamId::new(4).unwrap();
        let mut attach_wire = Vec::new();
        ClientMsg::Attach {
            session: sid_fg,
            stream_id: st_fg,
            flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 4, max_bytes: 65_536 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(3), &mut attach_wire)
        .unwrap();
        ClientMsg::Attach {
            session: sid_raw,
            stream_id: st_raw,
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 0 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(4), &mut attach_wire)
        .unwrap();
        ClientMsg::Attach {
            session: sid_bg,
            stream_id: st_bg2,
            flags: SubFlags::from_bits(SubFlags::VIEW).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 0 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(5), &mut attach_wire)
        .unwrap();
        actions.clear();
        state.core.feed_bytes(conn, &attach_wire, now, &mut actions);
        while state.core.pop_outbound(conn).is_some() {}
        let att_fg = state.core.stream_attachment(conn, st_fg).expect("att_fg");
        let att_raw = state.core.stream_attachment(conn, st_raw).expect("att_raw");
        let att_bg2 = state.core.stream_attachment(conn, st_bg2).expect("att_bg2");
        assert!(state.core.confirm_attach(conn, st_raw, att_raw));

        // 1. Park a Pacer-stalled buffered frame on `att_bg` consuming 640B of the 1024B budget
        //    (control_reserve = 256B, leaving 384B remaining). Exact boundary `needed == 128`
        //    (target = 128 + 256 = 384 == remaining) must NOT evict `att_bg`.
        assert!(state.core.reserve_stalled_frame_bytes(conn, 640));
        state.conns.get_mut(&conn).unwrap().stalled_frames.insert(
            att_bg,
            StalledFrame::Buffered {
                stream_id: st_bg,
                session: sid_bg,
                frame: make_frame("bg"),
                charged_bytes: 640,
                reason: FrameStallReason::Pacer,
            },
        );
        assert_eq!(state.core.connection_budget_remaining(conn), 384);
        assert!(state.evict_pacer_buffered_stalled_frames(conn, 128).is_empty());
        assert!(matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::Buffered { .. })));

        // 2. Foreground tab (`att_fg`) publishing a >384B incompressible frame exceeds remaining
        //    384B (while fitting easily once `att_bg`'s 640B is evicted): `try_publish_or_stall_frame`
        //    must evict `att_bg` to `DeferredResync` and publish `att_fg` immediately!
        let fg_text: String = (0u32..500)
            .map(|i| char::from(b'!' + ((i.wrapping_mul(37).wrapping_add(i / 5) ^ (i >> 2)) % 90) as u8))
            .collect();
        state.try_publish_or_stall_frame(conn, st_fg, att_fg, sid_fg, make_frame(&fg_text), now);
        assert!(
            matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::DeferredResync { .. })),
            "paused background tab must yield to foreground tab"
        );
        assert!(
            !state.conns[&conn].stalled_frames.contains_key(&att_fg),
            "foreground tab must publish immediately after evicting paused sibling"
        );

        // Re-park `att_bg` as Buffered leaving `< control_reserve` (200B < 256B) so even
        // `evict_pacer_buffered_stalled_frames(conn, 0)` would evict it, and verify
        // `has_pending_frame` (`encoded_bytes == 0`) does NOT call eviction at all.
        while state.core.pop_outbound(conn).is_some() {}
        state.conns.get_mut(&conn).unwrap().queued_frame_streams.clear();
        let _ = state.take_stalled_frame(conn, att_bg);
        let _ = state.take_stalled_frame(conn, att_fg);
        actions.clear();
        assert!(state.core.try_publish_frame(conn, st_fg, att_fg, make_frame("hold"), now, &mut actions).is_ok());
        let rem_before = state.core.connection_budget_remaining(conn);
        let bg_charge = rem_before.saturating_sub(256);
        assert!(state.core.reserve_stalled_frame_bytes(conn, bg_charge));
        // Spend ~80B from `control_reserve` via an Event so `remaining < 256`; calling
        // `evict_pacer_buffered_stalled_frames(conn, 0)` would now evict `att_bg`!
        state.core.enqueue_message(
            conn,
            StreamId::CONTROL,
            RequestId::PUSH,
            OutboundPriority::Event,
            BrokerMsg::Title { title: "x".repeat(64) },
            now,
            &mut actions,
        );
        assert!(state.core.connection_budget_remaining(conn) < 256);
        state.conns.get_mut(&conn).unwrap().stalled_frames.insert(
            att_bg,
            StalledFrame::Buffered {
                stream_id: st_bg,
                session: sid_bg,
                frame: make_frame("bg2"),
                charged_bytes: bg_charge,
                reason: FrameStallReason::Pacer,
            },
        );
        state.try_publish_or_stall_frame(conn, st_fg, att_fg, sid_fg, make_frame("fg_pending"), now);
        assert!(
            matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::Buffered { .. })),
            "has_pending_frame (encoded_bytes == 0) must NOT evict sibling Pacer Buffered frame"
        );

        // 3. `feed_conn_bytes` and `PublishRawOutput` wake an `OutboundOrBudget` `DeferredResync` tab
        //    after evicting a `Pacer` buffered sibling (with zero outbound frames flushed).
        let drain_vsf_for = |mb: &Arc<Mutex<crate::shard::ShardMailboxState>>, target: StreamAttachmentId| -> bool {
            let mut m = mb.lock().unwrap();
            let mut found = false;
            while let Some((cmd, _)) = m.pop_front() {
                if matches!(
                    cmd,
                    ShardCmd::ViewSlotFree { attachment_id, force_full_sync: true, .. } if attachment_id == target
                ) {
                    found = true;
                }
            }
            found
        };
        let reset_and_stall = |state: &mut ReactorState| {
            while state.core.pop_outbound(conn).is_some() {}
            state.conns.get_mut(&conn).unwrap().queued_frame_streams.clear();
            let _ = state.take_stalled_frame(conn, att_bg);
            let _ = state.take_stalled_frame(conn, att_fg);
            let _ = drain_vsf_for(&mb, att_fg);
            let rem = state.core.connection_budget_remaining(conn);
            let charge = rem.saturating_sub(260);
            assert!(state.core.reserve_stalled_frame_bytes(conn, charge));
            let c = state.conns.get_mut(&conn).unwrap();
            c.stalled_frames.insert(
                att_bg,
                StalledFrame::Buffered {
                    stream_id: st_bg,
                    session: sid_bg,
                    frame: make_frame("bg3"),
                    charged_bytes: charge,
                    reason: FrameStallReason::Pacer,
                },
            );
            c.stalled_frames.insert(
                att_fg,
                StalledFrame::DeferredResync {
                    stream_id: st_fg,
                    session: sid_fg,
                    reason: FrameStallReason::OutboundOrBudget,
                    needed_bytes: 128,
                    stalled_remaining: 260,
                },
            );
        };

        reset_and_stall(&mut state);
        state.feed_conn_bytes(conn, &[0u8; 1], now);
        assert!(drain_vsf_for(&mb, att_fg), "feed_conn_bytes post-evict must wake budget-stalled sibling");

        reset_and_stall(&mut state);
        let noop_wake: Arc<dyn Fn() + Send + Sync> = Arc::new(|| {});
        let (credit, _) = crate::shard::InflightCredit::charge(
            1,
            &Arc::new(AtomicUsize::new(0)),
            &Arc::new(AtomicUsize::new(0)),
            &noop_wake,
        );
        state.handle_shard_event(ReactorEvent::PublishRawOutput { session: sid_raw, bytes: b"x".to_vec(), credit });
        assert!(drain_vsf_for(&mb, att_fg), "PublishRawOutput post-evict must wake budget-stalled sibling");

        // 4. `retry_stalled_frame` on `DeferredResync` evicts `Buffered(Pacer)` siblings ONLY when
        //    `can_pub && !has_room` (never when `!can_pub` or when `has_room` is already true).
        reset_and_stall(&mut state);
        // `remaining == 260`, `needed_bytes == 512`, `stalled_remaining == 260` -> `has_room == false`.
        // Active `att_fg` (`can_pub == true`) must evict `att_bg` and wake via `ViewSlotFree`!
        state.conns.get_mut(&conn).unwrap().stalled_frames.insert(
            att_fg,
            StalledFrame::DeferredResync {
                stream_id: st_fg,
                session: sid_fg,
                reason: FrameStallReason::OutboundOrBudget,
                needed_bytes: 512,
                stalled_remaining: 260,
            },
        );
        state.retry_stalled_frame(conn, att_fg, now);
        assert!(
            matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::DeferredResync { .. })),
            "waking DeferredResync foreground tab must evict paused sibling Buffered(Pacer) frame"
        );
        assert!(drain_vsf_for(&mb, att_fg), "foreground DeferredResync must wake after evicting paused sibling");

        // When `has_room == true` (`needed_bytes == 128 <= remaining == 260`), `retry_stalled_frame`
        // wakes `att_fg` WITHOUT evicting `att_bg`.
        reset_and_stall(&mut state);
        state.retry_stalled_frame(conn, att_fg, now);
        assert!(
            matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::Buffered { .. })),
            "DeferredResync with sufficient room must NOT evict sibling Buffered(Pacer) frame"
        );
        assert!(drain_vsf_for(&mb, att_fg));

        // When `!can_pub` (`att_bg2` has 0 pacer credit), retrying a paused DeferredResync tab must
        // NOT evict another paused tab's Buffered(Pacer) frame.
        reset_and_stall(&mut state);
        state.conns.get_mut(&conn).unwrap().stalled_frames.insert(
            att_bg2,
            StalledFrame::DeferredResync {
                stream_id: st_bg2,
                session: sid_bg,
                reason: FrameStallReason::OutboundOrBudget,
                needed_bytes: 512,
                stalled_remaining: 260,
            },
        );
        state.retry_stalled_frame(conn, att_bg2, now);
        assert!(
            matches!(state.conns[&conn].stalled_frames.get(&att_bg), Some(StalledFrame::Buffered { .. })),
            "paused DeferredResync (`!can_pub`) must NOT evict sibling Buffered(Pacer) frame"
        );
    }

    #[cfg(unix)]
    #[test]
    fn raw_tail_notice_follows_buffered_bytes_on_the_original_attachment() {
        let (_tmp, sock, mut state, _mb) = make_test_reactor(65_536);
        let now = TimestampMs::from_millis(20);
        let session = SessionId::new(1).unwrap();
        let mut actions = Vec::new();
        state.core.register_session(session, SessionLifetime::Kept, false, &mut actions);
        let (conn, _, _, _peer) =
            attach_conn_stream(&sock, &mut state, session, FrameCredit { max_frames: 0, max_bytes: 0 });
        let stream_id = NonZeroStreamId::new(2).unwrap();
        let mut wire = Vec::new();
        ClientMsg::Attach {
            session,
            stream_id,
            flags: SubFlags::from_bits(SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
            initial_viewport: None,
            initial_output_credit: 0,
            initial_frame_credit: FrameCredit { max_frames: 0, max_bytes: 0 },
        }
        .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(3), &mut wire)
        .unwrap();
        state.core.feed_bytes(conn, &wire, now, &mut actions);
        let attachment_id = state.core.stream_attachment(conn, stream_id).unwrap();
        assert!(state.core.confirm_attach(conn, stream_id, attachment_id));
        state.core.publish_raw_output(session, b"prefix", now, &mut actions);
        state.handle_shard_event(ReactorEvent::RawOutputDropped { conn, stream_id, attachment_id, bytes: 7 });
        assert!(state.core.pop_outbound(conn).is_none());
        // Inspect the reactor's queue before execute_actions writes it to the socket.
        state.core.unregister_session(session, "session ended", now, &mut actions);
        assert_eq!(state.core.pop_outbound(conn).unwrap().msg, BrokerMsg::Output { text: "prefix".into() });
        assert_eq!(state.core.pop_outbound(conn).unwrap().msg, BrokerMsg::OutputDropped { bytes: 7 });
        assert!(matches!(state.core.pop_outbound(conn).unwrap().msg, BrokerMsg::StreamClosed { .. }));
        assert!(state.core.pop_outbound(conn).is_none());
    }

    #[cfg(unix)]
    #[test]
    fn audit13_set_kept_updates_synchronously_and_busy_rollback_uses_latest_dispatched() {
        let (_tmp, sock, mut state, _mb) = make_test_reactor(65_536);
        let now = TimestampMs::from_millis(20);
        let sid = SessionId::new(131).unwrap();
        let mut actions = Vec::new();
        state.core.register_session(sid, SessionLifetime::Kept, false, &mut actions);
        state.session_shard.insert(sid, 0);
        state.session_kept.insert(sid, true);

        let (conn, _st, _att, _peer) =
            attach_conn_stream(&sock, &mut state, sid, FrameCredit { max_frames: 4, max_bytes: 65_536 });

        // 1. Dispatching `SetSessionKept(false)` updates `session_kept` synchronously so no stale
        //    async event or subsequent `Busy` rollback can restore `true`.
        state.core.set_session_kept(sid, false);
        state.execute_actions(
            vec![BrokerAction::SetSessionKept { conn, req_id: RequestId::from_raw(10), session: sid, kept: false }],
            now,
        );
        assert_eq!(state.session_kept.get(&sid).copied(), Some(false));

        // 2. Saturate `inflight_shard_cmds` for `conn` so a follow-up `SetSessionKept(true)` hits
        //    `Busy` and rolls back `BrokerCore` to `session_kept[sid]` (which MUST be `false`, not
        //    the stale initial `true`!).
        state.conns[&conn].inflight_shard_cmds.store(MAX_INFLIGHT_SHARD_CMDS_PER_CONN, Ordering::Relaxed);
        state.core.set_session_kept(sid, true);
        state.execute_actions(
            vec![BrokerAction::SetSessionKept { conn, req_id: RequestId::from_raw(11), session: sid, kept: true }],
            now,
        );
        // Verify `BrokerCore` rolled back to `LeaseBound` (`kept == false`), not the stale initial
        // `Kept` (`true`), and that closing the last unleased connection emits `TeardownNonKeptSessions`.
        assert!(
            !state.core.is_session_kept(sid),
            "Busy rollback after Keep(false) must restore kept=false in BrokerCore"
        );
        assert_eq!(state.session_kept.get(&sid).copied(), Some(false));
        let mut detach_actions = Vec::new();
        state.core.close_connection(conn, apack_core::broker::CloseReason::TransportClosed, now, &mut detach_actions);
        assert!(
            detach_actions.iter().any(|a| matches!(a, BrokerAction::TeardownNonKeptSessions)),
            "closing the last connection after rollback to LeaseBound must emit TeardownNonKeptSessions: {detach_actions:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn audit14_pipelined_keep_true_busy_still_emits_session_unpinned_on_release_lease() {
        let (_tmp, sock, mut state, _mb) = make_test_reactor(65_536);
        let now = TimestampMs::from_millis(200);
        let sid = SessionId::new(141).unwrap();
        let mut init_actions = Vec::new();
        state.core.register_session(sid, SessionLifetime::LeaseBound, false, &mut init_actions);
        state.session_shard.insert(sid, 0);
        state.session_kept.insert(sid, false);

        let encode_client = |stream: StreamId, req_id: RequestId, msg: &ClientMsg| -> Vec<u8> {
            let mut w = apack_proto::codec::Writer::new();
            msg.encode(&mut w);
            let mut framed = Vec::new();
            apack_proto::frame::encode_frame(stream, msg.msg_type(), req_id, w.as_slice(), &mut framed).unwrap();
            framed
        };

        // Open two ready connections (neither attached to `sid`, so `sid` has 0 attached streams).
        let (conn1, _peer1) = {
            let sid_dummy = SessionId::new(142).unwrap();
            state.core.register_session(sid_dummy, SessionLifetime::Kept, false, &mut init_actions);
            state.session_shard.insert(sid_dummy, 0);
            state.session_kept.insert(sid_dummy, true);
            let (c, _st, _att, p) =
                attach_conn_stream(&sock, &mut state, sid_dummy, FrameCredit { max_frames: 4, max_bytes: 65_536 });
            (c, p)
        };
        let (_conn2, _peer2) = {
            let sid_dummy = SessionId::new(142).unwrap();
            let (c, _st, _att, p) =
                attach_conn_stream(&sock, &mut state, sid_dummy, FrameCredit { max_frames: 4, max_bytes: 65_536 });
            (c, p)
        };
        while state.core.pop_outbound(conn1).is_some() {}

        // conn1 acquires LeaseKind::Session(sid).
        let mut lease_actions = Vec::new();
        let acq = encode_client(
            StreamId::CONTROL,
            RequestId::from_raw(10),
            &ClientMsg::AcquireLease { kind: apack_proto::types::LeaseKind::Session(sid) },
        );
        state.core.feed_bytes(conn1, &acq, now, &mut lease_actions);
        let lease_id = match state.core.pop_outbound(conn1).expect("LeaseAck").msg {
            BrokerMsg::LeaseAck { lease_id, .. } => lease_id,
            other => panic!("expected LeaseAck, got {other:?}"),
        };

        // Saturate conn1's shard command permits so Keep(true) hits Busy, then pipeline
        // Keep(true) + ReleaseLease(lease_id) in one read batch.
        state.conns[&conn1].inflight_shard_cmds.store(MAX_INFLIGHT_SHARD_CMDS_PER_CONN, Ordering::Relaxed);
        let mut batch =
            encode_client(StreamId::CONTROL, RequestId::from_raw(11), &ClientMsg::Keep { session: sid, kept: true });
        batch.extend_from_slice(&encode_client(
            StreamId::CONTROL,
            RequestId::from_raw(12),
            &ClientMsg::ReleaseLease { lease_id },
        ));
        let mut actions = Vec::new();
        state.core.feed_bytes(conn1, &batch, now, &mut actions);
        assert!(
            actions.iter().any(|a| matches!(a, BrokerAction::SessionUnpinned(s) if *s == sid)),
            "pipelined Keep(true) + ReleaseLease must still emit SessionUnpinned in case Keep hits Busy: {actions:?}"
        );
        state.execute_actions(actions, now);
        assert!(!state.core.is_session_kept(sid), "Busy Keep(true) must roll back to LeaseBound");
    }
}
