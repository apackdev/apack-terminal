//! Shard mailbox command/event protocol, wake primitives, and shared broker handles.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use apack_core::flow::OutboundPriority;
use apack_core::lease::ConnId;
use apack_core::session::StreamAttachmentId;
use apack_os::image_sources::Loaded;
#[cfg(unix)]
use apack_os::pty_poller::PtyWaker;
use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, SessionSummary, SpawnSpec};
use apack_proto::types::{
    Confirmed, ErrorCode, NonZeroStreamId, RequestId, SessionId, SignalKind, SignalScope, SignalTarget, StreamId,
    SubFlags, ViewportHint, WaitCondition,
};
use apack_vt_ghostty::ImageStore;
use apack_wal::{RecordingRegistry, WalConfig, WalReaper};

use super::is_mutating_stream_msg;
use super::opening::OpenedRecording;

// One in-flight byte credit covers everything a session's PTY output makes the shard send the
// Control Reactor without a client asking for it: raw output chunks and push events alike. The
// reactor applies the per-connection `16 MiB` budget only when it dequeues, so what sits in the
// shard -> reactor channel is bounded here instead: once a session (or the shard) has this much in
// flight its PTY reads pause, and they resume when the reactor drains below the low-water mark.

/// Per-session high-water cap (`2 MiB`) on PTY-driven bytes (raw output and push events) in flight
/// to the Control Reactor.
pub(crate) const PTY_INFLIGHT_SESSION_HIGH_WATER: usize = 2_097_152;

/// Per-session low-water resume threshold (`1 MiB`) for PTY-driven bytes in flight.
pub(crate) const PTY_INFLIGHT_SESSION_LOW_WATER: usize = 1_048_576;

/// Per-shard aggregate high-water cap (`8 MiB`) on PTY-driven bytes in flight to the Control Reactor.
pub(crate) const PTY_INFLIGHT_SHARD_HIGH_WATER: usize = 8_388_608;

/// Per-shard aggregate low-water resume threshold (`4 MiB`) for PTY-driven bytes in flight.
pub(crate) const PTY_INFLIGHT_SHARD_LOW_WATER: usize = 4_194_304;

/// Returns `true` when in-flight PTY-driven bytes hit either the per-session or per-shard cap.
pub(crate) const fn should_pause_pty_inflight(session_bytes: usize, shard_bytes: usize) -> bool {
    session_bytes >= PTY_INFLIGHT_SESSION_HIGH_WATER || shard_bytes >= PTY_INFLIGHT_SHARD_HIGH_WATER
}

/// Returns `true` when draining crossed from `>= low_water` to `< low_water`.
pub(crate) const fn crossed_low_water(prev_bytes: usize, next_bytes: usize, low_water: usize) -> bool {
    prev_bytes >= low_water && next_bytes < low_water
}

/// Returns `true` when draining crossed either the per-session or per-shard low-water mark.
pub(crate) const fn should_notify_pty_drained(
    prev_sess: usize,
    next_sess: usize,
    prev_shard: usize,
    next_shard: usize,
) -> bool {
    crossed_low_water(prev_sess, next_sess, PTY_INFLIGHT_SESSION_LOW_WATER)
        || crossed_low_water(prev_shard, next_shard, PTY_INFLIGHT_SHARD_LOW_WATER)
}

/// Bytes of PTY-driven output charged against a session's and its shard's in-flight credit.
///
/// Created by the shard when it sends the reactor a raw output chunk or a push event, and released
/// when the reactor drops it, which it does once the message is in the connection's outbound queue
/// (or discarded). Releasing below a low-water mark calls `on_drained`, which tells the shard to
/// resume paused PTY reads.
pub struct InflightCredit {
    bytes: usize,
    session: Arc<AtomicUsize>,
    shard: Arc<AtomicUsize>,
    on_drained: Arc<dyn Fn() + Send + Sync>,
}

impl fmt::Debug for InflightCredit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InflightCredit").field("bytes", &self.bytes).finish()
    }
}

impl InflightCredit {
    /// Charges `bytes` to `session` and `shard`, returning the credit and whether the session's PTY
    /// reads must now pause ([`should_pause_pty_inflight`]).
    pub(crate) fn charge(
        bytes: usize,
        session: &Arc<AtomicUsize>,
        shard: &Arc<AtomicUsize>,
        on_drained: &Arc<dyn Fn() + Send + Sync>,
    ) -> (Self, bool) {
        let session_after = session.fetch_add(bytes, Ordering::AcqRel).saturating_add(bytes);
        let shard_after = shard.fetch_add(bytes, Ordering::AcqRel).saturating_add(bytes);
        let credit =
            Self { bytes, session: Arc::clone(session), shard: Arc::clone(shard), on_drained: Arc::clone(on_drained) };
        (credit, should_pause_pty_inflight(session_after, shard_after))
    }

    /// Bytes this credit holds.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for InflightCredit {
    fn drop(&mut self) {
        let prev_sess = self.session.fetch_sub(self.bytes, Ordering::AcqRel);
        let prev_shard = self.shard.fetch_sub(self.bytes, Ordering::AcqRel);
        if should_notify_pty_drained(
            prev_sess,
            prev_sess.saturating_sub(self.bytes),
            prev_shard,
            prev_shard.saturating_sub(self.bytes),
        ) {
            (self.on_drained)();
        }
    }
}

/// RAII permit bounding concurrent in-flight shard commands and shard->reactor replies per client.
///
/// Dropping the last `Arc<ShardCmdPermit>` (after the Control Reactor consumes the final reply or
/// after a fire-and-forget shard command completes) releases the slot automatically and wakes the
/// Control Reactor when the connection is waiting on `ClientFin` half-close drain.
pub struct ShardCmdPermit {
    counter: Arc<AtomicUsize>,
    /// The connection's count of request bytes in flight, and this command's part of it.
    payload: Option<(Arc<AtomicUsize>, usize)>,
    fin_pending: Option<Arc<AtomicBool>>,
    wake_reactor: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl fmt::Debug for ShardCmdPermit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShardCmdPermit").field("inflight", &self.counter.load(Ordering::Relaxed)).finish()
    }
}

impl ShardCmdPermit {
    /// Attempts to acquire one command slot below `limit`, returning `None` if already at cap.
    pub fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        Self::try_acquire_with_wake(counter, limit, None, None)
    }

    /// Attempts to acquire one command slot below `limit`, waking `wake_reactor` when the final
    /// permit drops while `fin_pending` is set.
    pub fn try_acquire_with_wake(
        counter: &Arc<AtomicUsize>,
        limit: usize,
        fin_pending: Option<Arc<AtomicBool>>,
        wake_reactor: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> Option<Self> {
        counter
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| (cur < limit).then_some(cur + 1))
            .ok()
            .map(|_| Self { counter: Arc::clone(counter), payload: None, fin_pending, wake_reactor })
    }

    /// Adds `payload` request bytes to `held` for as long as the permit lives. Returns `None`, giving the
    /// slot up as well, if that would make more than `limit`.
    pub(crate) fn holding(mut self, held: &Arc<AtomicUsize>, payload: usize, limit: usize) -> Option<Self> {
        held.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
            cur.checked_add(payload).filter(|&sum| sum <= limit)
        })
        .ok()?;
        self.payload = Some((Arc::clone(held), payload));
        Some(self)
    }
}

impl Drop for ShardCmdPermit {
    fn drop(&mut self) {
        if let Some((held, payload)) = &self.payload {
            held.fetch_sub(*payload, Ordering::AcqRel);
        }
        // SeqCst Dekker pair with `BrokerAction::ClientFin` (`fin_pending.store(true, SeqCst)`
        // followed by `has_inflight_cmds()` `SeqCst` load) so a fire-and-forget command finishing
        // concurrently with `ClientFin` can never lose its reactor wakeup on ARM64.
        let prev = self.counter.fetch_sub(1, Ordering::SeqCst);
        if prev == 1
            && self.fin_pending.as_ref().is_some_and(|f| f.load(Ordering::SeqCst))
            && let Some(wake) = &self.wake_reactor
        {
            wake();
        }
    }
}

/// Events sent from a Session Shard back to the single-threaded Control & Transport Reactor.
#[derive(Debug)]
pub enum ReactorEvent {
    /// Enqueue a control or stream message on `conn`.
    SendMsg {
        /// Destination connection.
        conn: ConnId,
        /// Destination wire stream.
        stream_id: StreamId,
        /// Attachment lifecycle ID (`Some` for stream-scoped messages, `None` for control stream).
        attachment: Option<StreamAttachmentId>,
        /// Correlation ID (`RequestId::PUSH` for unsolicited events).
        req_id: RequestId,
        /// Outbound priority tier.
        priority: OutboundPriority,
        /// Encoded protocol message.
        msg: BrokerMsg,
        /// Optional in-flight command permit released strictly after the reactor enqueues `msg`.
        permit: Option<Arc<ShardCmdPermit>>,
    },
    /// Publish a coalesced differential or full-sync view frame for `(conn, stream_id, attachment_id)`.
    PublishFrame {
        /// Destination connection.
        conn: ConnId,
        /// Bound view stream.
        stream_id: NonZeroStreamId,
        /// Monotonic attachment lifecycle ID.
        attachment_id: StreamAttachmentId,
        /// Owning session.
        session: SessionId,
        /// Frame payload.
        frame: Box<FrameUpdate>,
    },
    /// Ordered exit snapshot. Its rows are shared across all attachment events.
    FinalView {
        /// Destination connection.
        conn: ConnId,
        /// Bound view stream.
        stream_id: NonZeroStreamId,
        /// Only the original attachment may receive the snapshot.
        attachment_id: StreamAttachmentId,
        /// One full sync followed by zero or more continuation frames.
        view: apack_core::session::FinalView,
    },
    /// Publish raw PTY output bytes to all `SUB_RAW_OUTPUT` subscribers of `session`.
    PublishRawOutput {
        /// Source session.
        session: SessionId,
        /// Raw output bytes.
        bytes: Vec<u8>,
        /// In-flight credit for `bytes`, released when the reactor drops the event.
        credit: InflightCredit,
    },
    /// One coalesced loss notice per affected raw subscriber, before `SessionEnded`.
    RawOutputDropped {
        /// Destination connection.
        conn: ConnId,
        /// Bound raw-output stream.
        stream_id: NonZeroStreamId,
        /// Only the original attachment missed these bytes.
        attachment_id: StreamAttachmentId,
        /// Unpublished raw PTY bytes at the end of this subscription.
        bytes: u64,
    },
    /// Enqueue an unsolicited push event (`req_id == PUSH`) a session raised for one subscriber.
    PushEvent {
        /// Destination connection.
        conn: ConnId,
        /// Destination wire stream.
        stream_id: StreamId,
        /// Attachment lifecycle ID of the subscriber.
        attachment: Option<StreamAttachmentId>,
        /// Outbound priority tier.
        priority: OutboundPriority,
        /// Event message.
        msg: BrokerMsg,
        /// In-flight credit for the event's encoded size, released when the reactor drops the event.
        credit: InflightCredit,
        /// Only on Exited. Charge the immutable ring once until the last subscriber's
        /// event has been processed, then rely on each connection's outbound budget.
        final_commands: Option<Arc<(apack_core::flow::FinalCommands, InflightCredit)>>,
    },
    /// Confirm a session was spawned or rewound and registered on `shard_idx`.
    SessionRegistered {
        /// Assigned session ID.
        session: SessionId,
        /// Connection that requested `Spawn` or `Rewind` (owner of `ConnBound` sessions).
        owner: ConnId,
        /// Owning shard index.
        shard_idx: usize,
        /// `true` for read-only rewound recordings.
        rewound: bool,
        /// Initial `kept` status.
        kept: bool,
    },
    /// Notify the Control Reactor that a pending `Spawn` or `Rewind` failed before registration.
    SpawnOrRewindFailed {
        /// The session ID it was assigned, which no session will have.
        session: SessionId,
    },
    /// Notify the Control Reactor that an `Attach` was refused, so its stream was never attached.
    AttachRefused {
        /// Connection that asked for it.
        conn: ConnId,
        /// The stream it would have had.
        stream_id: NonZeroStreamId,
        /// The attachment it was assigned.
        attachment_id: StreamAttachmentId,
    },
    /// Notify the Control Reactor that `session` exited (or rewound session closed) and was removed.
    SessionEnded {
        /// Ended session ID.
        session: SessionId,
    },
    /// Partial `ListSessions` contribution from one shard for an in-flight aggregation.
    SessionListPart {
        /// Broker-allocated aggregation ID.
        list_id: u64,
        /// Shard's session summaries.
        sessions: Vec<SessionSummary>,
        /// Shared `ListSessions` permit released after the reactor enqueues the merged reply.
        permit: Option<Arc<ShardCmdPermit>>,
    },
}

/// Commands dispatched from the Control Reactor (or off-shard workers) into a Shard's Tier 0 mailbox.
#[derive(Debug)]
pub enum ShardCmd {
    /// Spawn a live PTY session assigned to `session_id`.
    Spawn {
        /// Assigned session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Validated spawn specification.
        spec: Box<SpawnSpec>,
    },
    /// Open a read-only rewound session from `record_dir`.
    Rewind {
        /// Assigned session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Recording directory path.
        record_dir: String,
        /// Optional initial seek timestamp (ms).
        at_ms: Option<u64>,
    },
    /// Seek an open rewound session to `at_ms`.
    Seek {
        /// Rewound session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Target timestamp (ms).
        at_ms: u64,
    },
    /// Terminate a live or rewound session.
    Kill {
        /// Target session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
    },
    /// Deliver a POSIX signal to a live session.
    Signal {
        /// Target session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Signal kind.
        signal: SignalKind,
        /// Signal scope.
        scope: SignalScope,
    },
    /// Query whether `pid` belongs to `session_id`'s process tree.
    Owns {
        /// Target session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Positive PID to inspect.
        pid: SignalTarget,
    },
    /// Update a session's `kept` flag.
    SetKept {
        /// Target session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// New kept state.
        kept: bool,
    },
    /// Register a reactive event-driven wait predicate.
    Wait {
        /// Target session ID.
        session_id: SessionId,
        /// Requesting connection.
        conn: ConnId,
        /// Correlation ID.
        req_id: RequestId,
        /// Wait condition.
        condition: WaitCondition,
        /// Deadline in milliseconds.
        timeout_ms: u32,
        /// Held until the `Waited` answer (or an error) is handed to the reactor, so a connection
        /// half-closed with `ClientFin` stays open until its pending waits are answered.
        hold: Option<Arc<ShardCmdPermit>>,
    },
    /// Attach a multiplexed stream to `session_id`.
    Attach {
        /// Target session ID.
        session_id: SessionId,
        /// Owning connection.
        conn: ConnId,
        /// Correlation ID for `Attached` reply.
        req_id: RequestId,
        /// Non-zero stream ID.
        stream_id: NonZeroStreamId,
        /// Monotonic attachment lifecycle ID minted by `BrokerCore`.
        attachment_id: StreamAttachmentId,
        /// Subscription flags.
        flags: SubFlags,
        /// Optional initial viewport hint.
        initial_viewport: Option<ViewportHint>,
    },
    /// Detach a stream from `session_id`.
    Detach {
        /// Target session ID.
        session_id: SessionId,
        /// Owning connection.
        conn: ConnId,
        /// Stream ID.
        stream_id: NonZeroStreamId,
        /// Monotonic attachment lifecycle ID being detached.
        attachment_id: StreamAttachmentId,
    },
    /// Cancel all pending waits and subscriptions owned by `conn` across all sessions on this shard.
    CancelConnWaiters {
        /// Disconnected connection.
        conn: ConnId,
    },
    /// Dispatch a validated per-session stream message.
    StreamMsg {
        /// Target session ID.
        session_id: SessionId,
        /// Owning connection.
        conn: ConnId,
        /// Stream ID.
        stream_id: NonZeroStreamId,
        /// Active attachment lifecycle ID.
        attachment_id: StreamAttachmentId,
        /// Correlation ID.
        req_id: RequestId,
        /// Client message.
        msg: ClientMsg,
    },
    /// Notify the shard that the Control Reactor accepted the previous view frame for
    /// `(conn, stream_id, attachment_id)` and is ready for the next coalesced diff.
    ViewSlotFree {
        /// Target session ID.
        session_id: SessionId,
        /// Owning connection.
        conn: ConnId,
        /// Bound view stream ID.
        stream_id: NonZeroStreamId,
        /// Monotonic attachment lifecycle ID.
        attachment_id: StreamAttachmentId,
        /// When `true`, marks the subscriber for a self-contained `full_sync` frame (used when a
        /// deferred frame had to be dropped under `MemoryBudget` pressure).
        force_full_sync: bool,
    },
    /// Notify the shard that in-flight PTY-driven bytes ([`InflightCredit`]) drained below a low-water mark.
    PtyInflightDrained,
    /// Engage or release `BACKPRESSURE_PTY` pause on `session_id`.
    SetPtyPaused {
        /// Target session ID.
        session_id: SessionId,
        /// `true` to pause PTY reads, `false` to resume.
        paused: bool,
    },
    /// Collect summaries for all sessions owned by this shard.
    ListSessions {
        /// Broker-allocated aggregation ID.
        list_id: u64,
        /// Requesting connection.
        conn: ConnId,
    },
    /// Tear down all non-kept sessions whose IDs are NOT in `pinned`.
    TeardownNonKept {
        /// Currently pinned session IDs (via `LeaseKind::Session`).
        pinned: HashSet<SessionId>,
    },
    /// Tear down ALL sessions (kept and non-kept alike) during explicit broker shutdown.
    TeardownAll,
    /// Close an unpinned non-kept `LeaseBound` session if no broker-wide lease is active.
    SessionUnpinned {
        /// Unpinned session ID.
        session_id: SessionId,
        /// Whether any broker-wide lease is currently active.
        broker_lease_active: bool,
    },
    /// Tear down one specific session (e.g. `ConnBound` owner disconnected or orphaned mid-spawn).
    TeardownSession {
        /// Target session ID.
        session_id: SessionId,
    },
    /// Batched foreground-process verification results from the off-shard blocking worker.
    ForegroundVerified {
        /// Target session ID.
        session_id: SessionId,
        /// `(slot_id, revision, verdict)` tuples verified against the same foreground `argv`.
        results: Vec<(String, u64, Confirmed)>,
        /// `true` when produced by `fg_worker` (releasing the session's in-flight slot),
        /// `false` for local fallback completions when `fg_worker` is unavailable.
        from_worker: bool,
    },
    /// Off-shard Kitty graphics named-source (`t=f` / `t=s`) read completion.
    ImageSourceLoaded {
        /// Target session ID.
        session_id: SessionId,
        /// Per-session ticket rejecting stale completions after cancel/teardown.
        ticket: u64,
        /// Completed load result, or `None` when timed out / circuit-breaker tripped.
        loaded: Option<Loaded>,
    },
    /// What a `Spawn`, `Rewind` or `Seek` had opened, read or started off the shard is ready (or
    /// could not be).
    RecordingOpened {
        /// The session it was done for.
        session_id: SessionId,
        /// What was opened, or the error to answer the request with.
        opened: Result<OpenedRecording, (ErrorCode, String)>,
    },
    /// Gracefully tear down all sessions and exit the shard thread.
    Shutdown,
    /// Panics the shard thread (tests of the shard-failure path only).
    #[cfg(test)]
    PanicForTest,
}

/// Which queue of a shard's mailbox a command waits in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// Lifecycle commands and the shard's own feedback: cheap, never more of them than sessions,
    /// connections or permits allow, and run in full at the start of every turn.
    Priority,
    /// A client's own requests: one FIFO per connection, served round-robin, a bounded batch per turn.
    Client(ConnId),
}

/// Who is owed an answer to a command, by the shape the answer has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owed {
    /// A `Spawn` or `Rewind`, which the reactor also counts until it is registered or refused.
    Start { session_id: SessionId, conn: ConnId, req_id: RequestId },
    /// An `Attach`, whose stream the reactor holds open until it is confirmed or refused.
    Attach { conn: ConnId, stream_id: NonZeroStreamId, attachment_id: StreamAttachmentId, req_id: RequestId },
    /// Any other request on the control stream.
    Control { conn: ConnId, req_id: RequestId },
    /// A request on an attached stream.
    Stream { conn: ConnId, stream_id: NonZeroStreamId, attachment_id: StreamAttachmentId, req_id: RequestId },
    /// This shard's part of a `ListSessions`.
    List { list_id: u64 },
}

impl Owed {
    /// Whether `event` is the answer.
    pub(crate) fn answered_by(self, event: &ReactorEvent) -> bool {
        match (self, event) {
            (
                Self::Start { session_id, .. },
                ReactorEvent::SessionRegistered { session, .. } | ReactorEvent::SpawnOrRewindFailed { session },
            ) => *session == session_id,
            (
                Self::Attach { conn, req_id, .. } | Self::Control { conn, req_id } | Self::Stream { conn, req_id, .. },
                ReactorEvent::SendMsg { conn: to, req_id: answered, .. },
            ) => *to == conn && *answered == req_id,
            (Self::List { list_id }, ReactorEvent::SessionListPart { list_id: answered, .. }) => *answered == list_id,
            _ => false,
        }
    }
}

impl ShardCmd {
    /// Who is owed an answer to this command, if anyone is.
    pub(crate) fn owed(&self) -> Option<Owed> {
        match *self {
            Self::Spawn { session_id, conn, req_id, .. } | Self::Rewind { session_id, conn, req_id, .. } => {
                Some(Owed::Start { session_id, conn, req_id })
            }
            Self::Seek { conn, req_id, .. }
            | Self::Kill { conn, req_id, .. }
            | Self::Signal { conn, req_id, .. }
            | Self::Owns { conn, req_id, .. }
            | Self::SetKept { conn, req_id, .. }
            | Self::Wait { conn, req_id, .. } => Some(Owed::Control { conn, req_id }),
            Self::Attach { conn, stream_id, attachment_id, req_id, .. } => {
                Some(Owed::Attach { conn, stream_id, attachment_id, req_id })
            }
            Self::StreamMsg { conn, stream_id, attachment_id, req_id, .. } => {
                Some(Owed::Stream { conn, stream_id, attachment_id, req_id })
            }
            Self::ListSessions { list_id, .. } => Some(Owed::List { list_id }),
            _ => None,
        }
    }

    /// The session whose screen this command reads, or writes to, if it does: what it must not be run
    /// against while that session is replaying a recording part way ([`ShardMailboxState::pop_client_unblocked`]).
    /// A `Seek` is not held back: it replaces the replay.
    pub(crate) fn reads_session(&self) -> Option<SessionId> {
        match self {
            Self::Attach { session_id, .. } | Self::Wait { session_id, .. } | Self::StreamMsg { session_id, .. } => {
                Some(*session_id)
            }
            _ => None,
        }
    }

    /// Whether this is what a client typed (or otherwise did to the session) on `attachment`, which
    /// must reach the session although the stream is being left.
    fn is_input_on(&self, attachment: StreamAttachmentId) -> bool {
        matches!(self, Self::StreamMsg { attachment_id, msg, .. }
            if *attachment_id == attachment && is_mutating_stream_msg(msg))
    }

    /// Whether this only asks `attachment`'s stream for something, which nobody hears once it is left.
    fn is_query_on(&self, attachment: StreamAttachmentId) -> bool {
        matches!(self, Self::StreamMsg { attachment_id, msg, .. }
            if *attachment_id == attachment && !is_mutating_stream_msg(msg))
    }

    /// The session targeted by this client command, if any, used to preserve per-`(conn, session_id)`
    /// FIFO ordering while allowing unrelated sibling tabs on the same connection to run ahead of a
    /// replaying session.
    pub(crate) fn target_session(&self) -> Option<SessionId> {
        match self {
            Self::Seek { session_id, .. }
            | Self::Kill { session_id, .. }
            | Self::Signal { session_id, .. }
            | Self::Owns { session_id, .. }
            | Self::Wait { session_id, .. }
            | Self::Attach { session_id, .. }
            | Self::Detach { session_id, .. }
            | Self::StreamMsg { session_id, .. } => Some(*session_id),
            _ => None,
        }
    }

    /// The mailbox lane this command waits in.
    ///
    /// A client's requests wait in its own lane, in the order it sent them: round-robin across
    /// connections already serves another client's `Kill` in the first round of a turn, so a request
    /// gains nothing from overtaking its own client's earlier ones and the client would see its
    /// pipelined requests answered out of order (a `Kill` before the `ListSessions` sent ahead of it).
    /// Exceptions: `SetKept` rides the priority lane so a client's "keep this" can never be overtaken
    /// by the teardown its own disconnect triggers; `Detach` does so that a client leaving a stream
    /// stops its queued work at once, unless something it typed on that stream is still queued
    /// ([`ShardMailboxState::push_back`]; `ShardRunner::detach` handles a `Detach` that overtakes its
    /// `Attach`); and `ViewSlotFree` is internal flow-control feedback from the reactor, not a
    /// client request, so it never head-of-line blocks behind client commands.
    pub(crate) fn lane(&self) -> Lane {
        match self {
            Self::Spawn { conn, .. }
            | Self::Rewind { conn, .. }
            | Self::Seek { conn, .. }
            | Self::Signal { conn, .. }
            | Self::Owns { conn, .. }
            | Self::Wait { conn, .. }
            | Self::Attach { conn, .. }
            | Self::StreamMsg { conn, .. }
            | Self::ListSessions { conn, .. }
            | Self::Kill { conn, .. } => Lane::Client(*conn),
            Self::SetKept { .. }
            | Self::Detach { .. }
            | Self::ViewSlotFree { .. }
            | Self::CancelConnWaiters { .. }
            | Self::PtyInflightDrained
            | Self::SetPtyPaused { .. }
            | Self::TeardownNonKept { .. }
            | Self::TeardownAll
            | Self::SessionUnpinned { .. }
            | Self::TeardownSession { .. }
            | Self::ForegroundVerified { .. }
            | Self::ImageSourceLoaded { .. }
            | Self::RecordingOpened { .. }
            | Self::Shutdown => Lane::Priority,
            #[cfg(test)]
            Self::PanicForTest => Lane::Priority,
        }
    }
}

/// One queued mailbox entry: a command and the permit (if any) it holds.
pub(crate) type QueuedCmd = (ShardCmd, Option<Arc<ShardCmdPermit>>);

/// What a shard does with the next client command ([`ShardMailboxState::pop_client_unblocked`]).
#[derive(Debug)]
pub(crate) enum NextCmd {
    /// Run it.
    Run(QueuedCmd),
    /// Answer it as a request to a session that has ended: it waits for a replay to finish, and its
    /// client has asked since for the session to be killed.
    Refuse(QueuedCmd),
}

/// A shard's mailbox: a priority lane and one client lane per connection, paired with a `woken`
/// flag under the same mutex so Windows `ConPtyBridge` notifications can never be lost between
/// draining output and waiting on `Condvar`.
#[derive(Default)]
pub(crate) struct ShardMailboxState {
    priority: VecDeque<QueuedCmd>,
    clients: HashMap<ConnId, VecDeque<QueuedCmd>>,
    /// Round-robin order of the connections with queued client commands (each listed once).
    client_order: VecDeque<ConnId>,
    pub(crate) woken: bool,
}

impl ShardMailboxState {
    /// Queues `cmd` in its lane ([`ShardCmd::lane`]).
    ///
    /// A `Detach` of a stream with input still queued goes right behind the last of that input
    /// instead, so what a client typed before leaving the stream reaches the program. What the stream
    /// was only asked for goes unanswered, as the client has left it.
    pub(crate) fn push_back(&mut self, cmd: ShardCmd, permit: Option<Arc<ShardCmdPermit>>) {
        if let ShardCmd::Detach { conn, attachment_id, .. } = cmd
            && let Some(queue) = self.clients.get_mut(&conn)
            && let Some(last_input) = queue.iter().rposition(|(queued, _)| queued.is_input_on(attachment_id))
        {
            queue.insert(last_input + 1, (cmd, permit));
            queue.retain(|(queued, _)| !queued.is_query_on(attachment_id));
            return;
        }
        match cmd.lane() {
            Lane::Priority => self.priority.push_back((cmd, permit)),
            Lane::Client(conn) => {
                let queue = self.clients.entry(conn).or_default();
                if queue.is_empty() {
                    self.client_order.push_back(conn);
                }
                queue.push_back((cmd, permit));
            }
        }
    }

    /// Returns `true` when no command is queued in any lane.
    pub(crate) fn is_empty(&self) -> bool {
        self.priority.is_empty() && self.clients.is_empty()
    }

    /// Number of commands waiting in the priority lane.
    pub(crate) fn priority_len(&self) -> usize {
        self.priority.len()
    }

    /// Takes the oldest priority command.
    pub(crate) fn pop_priority(&mut self) -> Option<QueuedCmd> {
        self.priority.pop_front()
    }

    /// Takes the next client command, round-robin across connections.
    pub(crate) fn pop_client(&mut self) -> Option<QueuedCmd> {
        while let Some(conn) = self.client_order.pop_front() {
            let Some(queue) = self.clients.get_mut(&conn) else {
                continue;
            };
            let entry = queue.pop_front();
            if queue.is_empty() {
                self.clients.remove(&conn);
            } else {
                self.client_order.push_back(conn);
            }
            if entry.is_some() {
                return entry;
            }
        }
        None
    }

    /// Takes the next runnable client command, round-robin across connections, skipping only
    /// commands blocked on a replaying session (`is_replaying(sid)`) while preserving strict FIFO
    /// order within each `(conn, session_id)` so a replaying tab never freezes sibling tabs on the
    /// same connection.
    ///
    /// A `Kill` is not blocked: it ends the replay. What it waits behind is handed out to be refused,
    /// and then the `Kill` itself.
    pub(crate) fn pop_client_unblocked(&mut self, mut is_replaying: impl FnMut(SessionId) -> bool) -> Option<NextCmd> {
        for _ in 0..self.client_order.len() {
            let conn = self.client_order.pop_front()?;
            let Some(queue) = self.clients.get_mut(&conn) else {
                continue;
            };
            // Each session commands are blocked on, with the first of them.
            let mut blocked: HashMap<SessionId, usize> = HashMap::new();
            let mut pick = None;
            for (idx, (cmd, _)) in queue.iter().enumerate() {
                let first_blocked = cmd.target_session().and_then(|sid| blocked.get(&sid).copied());
                if let Some(first) = first_blocked {
                    if matches!(cmd, ShardCmd::Kill { .. }) {
                        pick = Some((first, true));
                        break;
                    }
                    continue;
                }
                if let Some(sid) = cmd.reads_session()
                    && is_replaying(sid)
                {
                    blocked.insert(sid, idx);
                    continue;
                }
                pick = Some((idx, false));
                break;
            }
            let entry = pick.and_then(|(idx, refuse)| Some((queue.remove(idx)?, refuse)));
            if queue.is_empty() {
                self.clients.remove(&conn);
            } else {
                self.client_order.push_back(conn);
            }
            if let Some((entry, refuse)) = entry {
                return Some(if refuse { NextCmd::Refuse(entry) } else { NextCmd::Run(entry) });
            }
        }
        None
    }

    /// Takes the next command in the order a turn runs them: priority lane first, then clients.
    pub(crate) fn pop_front(&mut self) -> Option<QueuedCmd> {
        self.pop_priority().or_else(|| self.pop_client())
    }

    /// Number of commands waiting in the client lanes.
    #[cfg(all(test, unix))]
    pub(crate) fn client_len(&self) -> usize {
        self.clients.values().map(VecDeque::len).sum()
    }

    /// Drops every queued command.
    #[cfg(all(test, unix))]
    pub(crate) fn clear(&mut self) {
        self.priority.clear();
        self.clients.clear();
        self.client_order.clear();
    }

    /// Removes and returns every queued client command of `conn` except `Spawn`, `Rewind` and `Kill`,
    /// which stay queued: what they do outlives the request (a kept session started, or ended), and
    /// the reactor counts spawns and rewinds until they report back. A `Detach` among them
    /// ([`Self::push_back`]) is still to be run.
    pub(crate) fn take_client_commands(&mut self, conn: ConnId) -> Vec<QueuedCmd> {
        let Some(queue) = self.clients.remove(&conn) else {
            return Vec::new();
        };
        let (kept, taken): (VecDeque<QueuedCmd>, VecDeque<QueuedCmd>) = queue.into_iter().partition(|(cmd, _)| {
            matches!(cmd, ShardCmd::Spawn { .. } | ShardCmd::Rewind { .. } | ShardCmd::Kill { .. })
        });
        if kept.is_empty() {
            self.client_order.retain(|c| *c != conn);
        } else {
            self.clients.insert(conn, kept);
        }
        taken.into_iter().collect()
    }

    /// Returns `true` if an `Attach` for `attachment_id` from `conn` is still queued.
    pub(crate) fn has_queued_attach(&self, conn: ConnId, attachment_id: StreamAttachmentId) -> bool {
        self.clients.get(&conn).is_some_and(|queue| {
            queue.iter().any(|(cmd, _)| matches!(cmd, ShardCmd::Attach { attachment_id: a, .. } if *a == attachment_id))
        })
    }
}

/// Platform-neutral wake handle for notifying a sleeping shard thread.
#[derive(Clone)]
pub(crate) enum ShardWake {
    #[cfg(unix)]
    Poller(PtyWaker),
    #[cfg(windows)]
    Cond(Arc<Mutex<ShardMailboxState>>, Arc<Condvar>),
}

impl ShardWake {
    pub(crate) fn wake(&self) {
        match self {
            #[cfg(unix)]
            Self::Poller(w) => {
                let _ = w.wake();
            }
            #[cfg(windows)]
            Self::Cond(mailbox, cv) => {
                let mut state = mailbox.lock().unwrap_or_else(|e| e.into_inner());
                state.woken = true;
                cv.notify_one();
            }
        }
    }
}

/// Lock-free per-shard telemetry counters read directly by the Control Reactor on `Metrics`.
#[derive(Default)]
pub(super) struct ShardTelemetryAtomics {
    pub(super) scrollback_bytes: AtomicU64,
    pub(super) total_pty_bytes: AtomicU64,
}

/// Handle held by the Control Reactor to communicate with one Session Shard.
pub struct ShardHandle {
    pub(super) mailbox: Arc<Mutex<ShardMailboxState>>,
    pub(super) wake: ShardWake,
    pub(super) load: Arc<AtomicUsize>,
    pub(super) telemetry: Arc<ShardTelemetryAtomics>,
    pub(super) thread: Option<JoinHandle<()>>,
    pub(super) exited: Arc<ThreadExited>,
}

impl ShardHandle {
    #[cfg(all(test, unix))]
    pub(crate) fn dummy_for_test() -> (Self, Arc<Mutex<ShardMailboxState>>) {
        let poller = apack_os::pty_poller::PtyPoller::new().expect("dummy poller");
        let mailbox = Arc::new(Mutex::new(ShardMailboxState::default()));
        let handle = Self {
            mailbox: Arc::clone(&mailbox),
            wake: ShardWake::Poller(poller.waker()),
            load: Arc::new(AtomicUsize::new(0)),
            telemetry: Arc::new(ShardTelemetryAtomics::default()),
            thread: None,
            exited: Arc::new(ThreadExited::default()),
        };
        (handle, mailbox)
    }

    /// Current number of sessions assigned to this shard (used for least-loaded placement).
    pub fn session_load(&self) -> usize {
        self.load.load(Ordering::Relaxed)
    }

    /// Reads `(scrollback_bytes, total_pty_bytes)` lock-free from this shard.
    pub fn telemetry(&self) -> (u64, u64) {
        (
            self.telemetry.scrollback_bytes.load(Ordering::Relaxed),
            self.telemetry.total_pty_bytes.load(Ordering::Relaxed),
        )
    }

    /// Pushes a system/lifecycle Tier 0 command into this shard's mailbox and wakes the shard thread immediately.
    pub fn send(&self, cmd: ShardCmd) {
        self.send_with_permit(cmd, None);
    }

    /// Pushes a Tier 0 command paired with an optional per-connection [`ShardCmdPermit`] into this
    /// shard's mailbox and wakes the shard thread immediately.
    pub fn send_with_permit(&self, cmd: ShardCmd, permit: Option<Arc<ShardCmdPermit>>) {
        {
            let mut state = self.mailbox.lock().unwrap_or_else(|e| e.into_inner());
            state.push_back(cmd, permit);
            state.woken = true;
        }
        self.wake.wake();
    }

    /// Asks the shard to tear down its sessions and exit, without waiting.
    pub fn request_shutdown(&self) {
        self.send(ShardCmd::Shutdown);
    }

    /// Waits until `deadline` for the shard thread to exit, joining it if it did. A shard still
    /// running at the deadline (stuck in one expensive command) is left to finish on its own, so a
    /// broker shutting down never waits on it without bound. Returns `true` if the thread exited.
    pub fn join_until(&mut self, deadline: Instant) -> bool {
        if self.thread.is_none() {
            return true;
        }
        if !self.exited.wait_until(deadline) {
            self.thread.take();
            return false;
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        true
    }

    /// Signals shutdown and joins the shard thread, waiting at most [`SHARD_JOIN_TIMEOUT`].
    pub fn shutdown(&mut self) {
        self.request_shutdown();
        self.join_until(Instant::now() + SHARD_JOIN_TIMEOUT);
    }
}

/// Longest a broker shutting down waits for a shard thread to exit (`5 s`).
pub const SHARD_JOIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Set when a shard thread exits, whether it returned or unwound, so a join can be bounded.
#[derive(Default)]
pub(crate) struct ThreadExited {
    done: Mutex<bool>,
    cond: Condvar,
}

impl ThreadExited {
    /// Marks the thread exited.
    pub(crate) fn set(&self) {
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.cond.notify_all();
    }

    /// Waits until the thread exits or `deadline` passes, returning whether it exited.
    pub(crate) fn wait_until(&self, deadline: Instant) -> bool {
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            done = self.cond.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

/// Marks a [`ThreadExited`] when dropped, which happens on return and on unwind alike.
pub(crate) struct ExitedOnDrop(pub(crate) Arc<ThreadExited>);

impl Drop for ExitedOnDrop {
    fn drop(&mut self) {
        self.0.set();
    }
}

impl Drop for ShardHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Shared broker resources injected into every shard.
#[derive(Clone)]
pub struct ShardShared {
    /// Global deduplicated content-addressed image store (`256 MiB` hard cap).
    pub image_store: Arc<Mutex<ImageStore>>,
    /// Global WAL directory single-writer + rewind pin registry.
    pub wal_registry: RecordingRegistry,
    /// Non-blocking background reaper for asynchronously closed WAL workers.
    pub wal_reaper: WalReaper,
    /// WAL defaults for recorded sessions.
    pub wal_config: WalConfig,
    /// Idle delay before cooperative scrollback compression starts.
    pub idle_compress_after: Duration,
    /// Escalation delay after graceful `SIGHUP` before `SIGKILL`.
    pub kill_escalate_after: Duration,
    /// Cached `libghostty-vt` ABI hash for `EngineCheckpoint`.
    pub engine_abi_hash: [u8; 32],
}

/// Batched request sent to the shard's off-shard blocking worker to inspect a foreground PID's `argv`.
pub(super) struct FgVerifyReq {
    pub(super) session_id: SessionId,
    pub(super) pgid: Option<u32>,
    pub(super) items: Vec<(String, u64, String)>,
}
