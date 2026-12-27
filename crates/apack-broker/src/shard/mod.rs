//! Exclusive-owner Session Shard runtime (`K = min(cores, 8)` threads, zero locks on VT state).
//!
//! Each shard owns its assigned [`SessionMachine<GhosttyEngine>`] instances exclusively:
//! - On Unix, a single [`apack_os::pty_poller::PtyPoller`] multiplexes every live session's
//!   `O_NONBLOCK` master PTY fd (zero per-session reader/writer threads).
//! - On Windows, each live session wraps [`apack_os::pty_windows::ConPtyBridge`] waking the
//!   shard's `Condvar` via bounded channels and dropping its master handle off-shard on exit.
//! - Every shard turn executes strictly:
//!   1. **Tier 0** (mailbox: the priority lane in full, then a bounded round-robin batch of client
//!      commands; see [`ShardRunner::drain_mailbox`])
//!   2. **Tier 1** (live PTY output round-robin, capped at `256 KiB` per session per turn and at the
//!      session's VT time budget, [`VtBudget`]; output read past the budget waits in its backlog)
//!   3. **Tier 2** (session timers, child reap, kill escalation, cooperative idle compression)

mod commands;
mod images;
mod lifecycle;
mod opening;
#[cfg(windows)]
pub(crate) use lifecycle::sweep_due;
mod protocol;
mod pty_io;
mod replay;
#[cfg(test)]
mod tests;
mod visual;
mod vt_budget;

use std::collections::{HashMap, HashSet};
#[cfg(windows)]
use std::sync::Condvar;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use apack_core::flow::OutboundPriority;
use apack_core::lease::ConnId;
use apack_core::session::{SessionMachine, StreamAttachmentId, StreamKey};
use apack_core::status::confirm_foreground_app;
use apack_core::time::TimestampMs;
use apack_os::image_sources::{Scanner as ImageScanner, Worker as ImageWorker};
#[cfg(unix)]
use apack_os::pty::PtyMaster;
#[cfg(unix)]
use apack_os::pty_poller::{PollEvent, PollToken, PtyPoller};
#[cfg(windows)]
use apack_os::pty_windows::ConPtyBridge;
use apack_os::tree::TreeGuard;
use apack_proto::messages::{BrokerMsg, SessionSummary};
use apack_proto::types::{
    BlobHash, ErrorCode, NonZeroStreamId, RecordingState, RequestId, SessionId, SignalTarget, StreamId,
};
use apack_vt_ghostty::GhosttyEngine;
use apack_wal::{WalHandle, WalReader};

use crate::now_monotonic_ms;
#[cfg(windows)]
use crate::shard_windows::maybe_wait_win_mailbox;

#[cfg(test)]
pub(crate) use commands::resolve_scrollback_lines;
#[cfg(test)]
pub(crate) use images::should_forward_probe_reply;
pub(crate) use lifecycle::shard_session_wait_timeout;
#[cfg(test)]
pub(crate) use lifecycle::{maybe_compress_idle, parse_exit_status};
#[cfg(all(test, unix))]
pub(crate) use protocol::PTY_INFLIGHT_SESSION_HIGH_WATER;
#[cfg(test)]
pub(crate) use protocol::should_notify_pty_drained;
pub use protocol::{InflightCredit, ReactorEvent, SHARD_JOIN_TIMEOUT, ShardCmd, ShardHandle, ShardShared};
pub(crate) use protocol::{NextCmd, Owed, ShardCmdPermit, ShardMailboxState, should_pause_pty_inflight};
#[cfg(test)]
pub(crate) use protocol::{PTY_INFLIGHT_SESSION_LOW_WATER, PTY_INFLIGHT_SHARD_LOW_WATER, crossed_low_water};
#[cfg(all(test, unix))]
pub(crate) use pty_io::{drain_unix_pty_nonblocking, unix_pty_interest, unix_pty_write_broken_after_poll};
#[cfg(test)]
pub(crate) use replay::restore_machine_from_slice;
#[cfg(test)]
pub(crate) use replay::{build_keyframe_engine, capture_keyframe, hydrate_slice_blobs};

use images::{PendingImageFeed, PendingImageLoad};
#[cfg(windows)]
pub(crate) use lifecycle::EndingStep;
pub(crate) use lifecycle::{End, Ending};
use protocol::{ExitedOnDrop, FgVerifyReq, ShardTelemetryAtomics, ShardWake, ThreadExited};
pub(crate) use vt_budget::VtBudget;
#[cfg(test)]
pub(crate) use vt_budget::{VT_SLICE_MAX_BYTES, VT_SLICE_TARGET, VT_TURN_BUDGET, next_slice};

/// Per-session PTY read cap per shard turn (`256 KiB`) preventing one flood from starving siblings.
pub const PTY_READ_QUANTUM_BYTES: usize = 262_144;

#[cfg(unix)]
const PTY_READ_BUF_BYTES: usize = 65_536;
#[cfg(unix)]
const PTY_WRITE_CHUNK_BYTES: usize = 16_384;

/// Cooperative scrollback pages compressed per Tier 2 idle turn.
const COMPRESS_PAGES_PER_TURN: usize = 4;

/// Maximum time to poll between child-exit reap checks while a session is terminating (`20 ms`).
const TERMINATE_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// How often the terminal of a program that has closed it is looked at again. The program can open it
/// again to write to it, of which the kernel gives no notice: a master at end-of-file is ready all along.
/// If it exits right after, macOS throws what it wrote away once nobody has read it for 0.6 s.
#[cfg(unix)]
const TERMINAL_RECHECK: Duration = Duration::from_millis(250);

/// Default scrollback line cap when a caller passes `scrollback_limit == 0` on `SpawnSpec`.
const DEFAULT_SCROLLBACK_LINES: usize = 10_000;

/// Most client commands one Tier 0 pass runs before PTY output and timers get their turn.
pub(crate) const MAX_CLIENT_CMDS_PER_TURN: usize = 64;

/// Tier 0 takes no further client command once its batch has run this long (`8 ms`).
const TIER0_CLIENT_BUDGET: Duration = Duration::from_millis(8);

/// Returns `true` when a Tier 0 client batch that has run `ran` commands for `elapsed` must stop:
/// a priority command is waiting or [`TIER0_CLIENT_BUDGET`] is spent. The first command always runs.
pub(crate) fn client_batch_done(ran: usize, priority_waiting: usize, elapsed: Duration) -> bool {
    ran != 0 && (priority_waiting != 0 || elapsed >= TIER0_CLIENT_BUDGET)
}

/// Bounded queue depth for off-shard OSC 7501 foreground-process verification requests.
const FG_VERIFY_QUEUE_CAP: usize = 64;

/// Spawns one Session Shard thread and returns its [`ShardHandle`].
pub fn spawn_shard(
    shard_idx: usize,
    shared: ShardShared,
    reactor_tx: mpsc::Sender<ReactorEvent>,
    wake_reactor: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<ShardHandle> {
    let mailbox = Arc::new(Mutex::new(ShardMailboxState::default()));
    let load = Arc::new(AtomicUsize::new(0));
    let telemetry = Arc::new(ShardTelemetryAtomics::default());

    #[cfg(unix)]
    let (poller, wake) = {
        let poller = PtyPoller::new()?;
        let wake = ShardWake::Poller(poller.waker());
        (poller, wake)
    };
    #[cfg(windows)]
    let (cond, wake) = {
        let cv = Arc::new(Condvar::new());
        let wake = ShardWake::Cond(Arc::clone(&mailbox), Arc::clone(&cv));
        (cv, wake)
    };

    // Bounded off-shard blocking worker for OSC 7501 `sysinfo` foreground-argv verification.
    let (fg_tx, fg_rx) = mpsc::sync_channel::<FgVerifyReq>(FG_VERIFY_QUEUE_CAP);
    let fg_mailbox = Arc::clone(&mailbox);
    let fg_wake = wake.clone();
    let fg_worker = thread::Builder::new().name(format!("apack-fg-{shard_idx}")).spawn(move || {
        while let Ok(req) = fg_rx.recv() {
            let argv = req.pgid.and_then(apack_os::tree::argv_for_pid);
            let results: Vec<(String, u64, apack_proto::types::Confirmed)> = req
                .items
                .into_iter()
                .map(|(id, changed, app)| {
                    let confirmed = confirm_foreground_app(&app, argv.as_deref());
                    (id, changed, confirmed)
                })
                .collect();
            {
                let mut state = fg_mailbox.lock().unwrap_or_else(|e| e.into_inner());
                state.push_back(
                    ShardCmd::ForegroundVerified { session_id: req.session_id, results, from_worker: true },
                    None,
                );
                state.woken = true;
            }
            fg_wake.wake();
        }
    })?;

    let drained_mailbox = Arc::clone(&mailbox);
    let drained_wake = wake.clone();
    let inflight_drained: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        {
            let mut state = drained_mailbox.lock().unwrap_or_else(|e| e.into_inner());
            state.push_back(ShardCmd::PtyInflightDrained, None);
            state.woken = true;
        }
        drained_wake.wake();
    });

    let worker_mailbox = Arc::clone(&mailbox);
    let worker_load = Arc::clone(&load);
    let worker_telemetry = Arc::clone(&telemetry);
    let worker_wake = wake.clone();
    let exited = Arc::new(ThreadExited::default());
    let worker_exited = Arc::clone(&exited);
    let thread = thread::Builder::new().name(format!("apack-shard-{shard_idx}")).spawn(move || {
        let _exited = ExitedOnDrop(worker_exited);
        let mut runner = ShardRunner {
            shard_idx,
            shared,
            reactor_tx,
            wake_reactor,
            mailbox: worker_mailbox,
            load: worker_load,
            telemetry: worker_telemetry,
            self_wake: worker_wake,
            fg_tx: Some(fg_tx),
            fg_worker: Some(fg_worker),
            fg_inflight: HashSet::new(),
            fg_pending: HashSet::new(),
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            inflight_drained,
            sessions: HashMap::new(),
            #[cfg(unix)]
            poller,
            #[cfg(unix)]
            token_to_session: HashMap::new(),
            #[cfg(windows)]
            cond,
            #[cfg(unix)]
            read_buf: vec![0u8; PTY_READ_BUF_BYTES],
            #[cfg(unix)]
            write_scratch: Vec::new(),
            total_pty_bytes: 0,
            scrollbacks: HashMap::new(),
            turn: 0,
            running: true,
            tearing_down_all: false,
            detached_before_attach: HashSet::new(),
            handling: None,
            openings: Default::default(),
            #[cfg(unix)]
            terminals_checked: Instant::now(),
        };
        // A panic is a bug in handling one input. It fails this shard alone (`ShardRunner::fail`):
        // aborting the process would also end every other shard's sessions, kept ones included.
        if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| runner.run())).is_err() {
            runner.fail();
        }
        runner.end_openings();
    })?;

    Ok(ShardHandle { mailbox, wake, load, telemetry, thread: Some(thread), exited })
}

pub(crate) enum LivePty {
    #[cfg(unix)]
    Unix { master: PtyMaster, token: PollToken, eof: bool, write_broken: bool },
    #[cfg(windows)]
    Windows { bridge: ConPtyBridge, eof: bool, write_broken: bool },
}

/// 2-phase exit drain state (used on Windows after child exit + `close_master_async()` to flush
/// all trailing ConPTY output through EOF before emitting `BrokerMsg::Exited`).
pub(crate) struct ExitDrainState {
    pub(crate) code: Option<i32>,
    pub(crate) signal: Option<String>,
    /// When the output is given up on. Every turn that read some, or could not read, puts it off.
    pub(crate) deadline: Instant,
}

/// Raw chunks fan out to every active attachment at once. Once an exiting session has to
/// shed a chunk, count the remaining tail in constant space rather than sending notices
/// per chunk or splicing later output onto a possibly incomplete UTF-8 sequence.
#[derive(Default)]
struct RawSubscribers {
    /// The offset at attach excludes bytes shed before the subscription began.
    active: HashMap<StreamAttachmentId, (StreamKey, u64)>,
    shed: u64,
}

pub(crate) struct LiveSession {
    pub(crate) machine: SessionMachine<GhosttyEngine>,
    pub(crate) pty: Option<LivePty>,
    child: Option<Box<dyn portable_pty::Child + Send + Sync>>,
    pub(crate) killer: Option<Box<dyn portable_pty::ChildKiller + Send + Sync>>,
    pub(crate) tree: Option<TreeGuard>,
    pid: Option<SignalTarget>,
    kept: bool,
    rewound: bool,
    created_ms: u64,
    wal: Option<WalHandle>,
    /// `true` once segment 0's initial `KeyframeV2` has been accepted by `wal`.
    /// Prevents output/resize/marks/seal calls from bricking `WalWorker` when initial
    /// keyframe creation was deferred by large restored blobs filling `max_backlog_bytes`.
    wal_has_segment: bool,
    /// What the VT engine was fed and `wal` has not yet been given ([`LiveSession::feed_vt`]).
    wal_stage: WalStage,
    pending_wal_rollover: bool,
    /// Last `VtGenerations::images` observed when syncing image blobs to `wal`.
    wal_images_gen: u64,
    /// Content hashes persisted (or queued for persistence) to `<record_dir>/blobs/` during this
    /// session, mapped to the `WalHandle::blob_write_seq()` at enqueue (`0` = permanently skipped).
    wal_written_blobs: HashMap<BlobHash, u64>,
    /// Set when `sync_wal_image_blobs_with` saw transient WAL backlog backpressure so it retries
    /// on subsequent turns even if `cur_gen == wal_images_gen` and `headroom_freed` was consumed.
    wal_blob_retry_needed: bool,
    wal_keyframe: replay::RecordedKeyframe,
    /// The recording a rewound session shows, which a `Seek` reads off the shard.
    rewind_reader: Option<Arc<WalReader>>,
    rewind_at_ms: u64,
    last_activity: Instant,
    compressed_idle: bool,
    pub(crate) paused_by_stream: bool,
    pub(crate) paused_by_raw_flow: bool,
    pub(crate) paused_by_pty_inflight: bool,
    pty_inflight: Arc<AtomicUsize>,
    /// Set once the session is asked to end ([`lifecycle::End`]).
    pub(crate) ending: Option<Ending>,
    /// View attachments currently ready to accept the next `FrameUpdate` (1-slot lossless handshake).
    view_slot_free: HashSet<StreamAttachmentId>,
    raw: RawSubscribers,
    /// Streaming Kitty graphics APC scanner when `SpawnSpec::image_files` is enabled.
    image_scanner: Option<ImageScanner>,
    /// Per-session off-shard single-flight worker with quiet timeout & stuck-mount circuit breaker.
    image_worker: Option<Arc<ImageWorker>>,
    /// Monotonic ticket invalidating stale off-shard image completions on cancel/teardown.
    image_ticket: u64,
    /// In-flight off-shard image read pausing PTY ingestion until completion or termination.
    pending_image: Option<PendingImageLoad>,
    /// Loaded named-source inline image body being fed incrementally in Tier 1 under `vt_budget`.
    pending_image_feed: Option<PendingImageFeed>,
    /// Unconsumed PTY bytes queued behind `pending_image` / `pending_image_feed` to preserve order.
    pending_image_tail: Vec<u8>,
    /// Cached natural exit status deferred until any in-flight `pending_image` finishes.
    reaped_exit: Option<(Option<i32>, Option<String>)>,
    /// `true` once post-exit tail PTY bytes have been drained and the PTY master closed (`B3`).
    tail_drained: bool,
    /// Post-exit ConPTY drain window (`ChildExited -> DrainingConPtyToEof(deadline)` on Windows).
    pub(crate) exit_drain: Option<ExitDrainState>,
    /// Per registered `Wait` (by connection and request), FIFO queue of holds released with each
    /// answer (a queue avoids dropping an earlier hold if a connection reuses a `req_id`).
    pub(crate) wait_holds: HashMap<(ConnId, RequestId), std::collections::VecDeque<Arc<ShardCmdPermit>>>,
    /// The session's VT time budget for the current turn ([`VtBudget`]).
    pub(crate) vt_budget: VtBudget,
    /// PTY output read but not yet fed to the VT engine because the session spent its VT budget: fed
    /// first next turn, before the PTY is read again (at most one read, or one exit's tail drain).
    pub(crate) vt_backlog: Vec<u8>,
    /// A recording being replayed into the session within its VT budget ([`replay::PendingReplay`]):
    /// its PTY output waits in `vt_backlog` until the replay is over.
    pub(crate) replay: Option<replay::PendingReplay>,
}

/// Bytes a live session's VT engine was fed that its WAL has not yet been given, in the order they
/// were fed, each with whether the engine was at ground after it ([`LiveSession::feed_vt`]).
#[derive(Debug, Default)]
pub(crate) struct WalStage {
    chunks: Vec<(Vec<u8>, bool)>,
    /// Bytes staged since the stage was last given to the WAL, shed ones included.
    bytes: usize,
    /// For a batch to be recorded whole or not at all ([`LiveSession::flush_wal_output_whole`]): the
    /// most it may hold; past it, what it holds is dropped and only its size kept, for a gap.
    cap: Option<usize>,
    shed: bool,
}

impl WalStage {
    fn push(&mut self, bytes: &[u8], at_ground: bool) {
        if bytes.is_empty() {
            return;
        }
        self.bytes = self.bytes.saturating_add(bytes.len());
        if self.shed {
            return;
        }
        if self.cap.is_some_and(|cap| self.bytes > cap) {
            self.chunks = Vec::new();
            self.shed = true;
            return;
        }
        match self.chunks.last_mut() {
            Some((last, last_ground)) if *last_ground == at_ground => last.extend_from_slice(bytes),
            _ => self.chunks.push((bytes.to_vec(), at_ground)),
        }
    }

    fn take(&mut self) -> WalStage {
        std::mem::take(self)
    }

    #[cfg(test)]
    pub(crate) fn has_chunks(&self) -> bool {
        !self.chunks.is_empty()
    }
}

impl LiveSession {
    /// Feeds the session's VT engine: `feed` feeds it a prefix of `input` (given the engine's
    /// machine and the session's VT budget) and says how many bytes, and exactly those bytes are
    /// staged for the session's WAL, with whether the engine is at ground after them. Every feed
    /// of a live session's engine (PTY output, image bodies, probes, the CAN that ends a session's
    /// open APC) goes through here, so the recording replays to the screen the session shows.
    /// What is staged is given to the WAL by [`Self::flush_wal_output`] or
    /// [`Self::flush_wal_output_whole`]; nothing is staged while the session records no segment.
    pub(crate) fn feed_vt<R>(
        &mut self,
        input: &[u8],
        feed: impl FnOnce(&mut SessionMachine<GhosttyEngine>, &mut VtBudget, &[u8]) -> (usize, R),
    ) -> (usize, R) {
        let (n, r) = feed(&mut self.machine, &mut self.vt_budget, input);
        let fed = &input[..n.min(input.len())];
        if self.wal_has_segment && self.wal.is_some() {
            let at_ground = self.machine.vt().at_ground();
            self.wal_stage.push(fed, at_ground);
        }
        (n, r)
    }

    /// Gives the WAL what [`Self::feed_vt`] staged, chunk by chunk (each shed with a gap if the WAL
    /// is backlogged). Any shed chunk re-arms `pending_wal_rollover` so a recovery keyframe
    /// captures the lost output at the next ground boundary instead of silently losing it.
    pub(crate) fn flush_wal_output(&mut self, now_ms: u64) {
        let stage = self.wal_stage.take();
        if let Some(wal) = &self.wal {
            for (bytes, at_ground) in stage.chunks {
                if !wal.write_output(now_ms, bytes, at_ground) {
                    self.pending_wal_rollover = true;
                }
            }
        }
    }

    /// Starts a batch of feeds to be recorded whole or not at all ([`Self::flush_wal_output_whole`]):
    /// an image body that leaves the parser inside its APC between pieces, which a recording cut
    /// part way would leave open. Nothing is staged when one starts: every feed before it (the
    /// read that dispatched the load, or the CAN that cancelled one) was given to the WAL.
    pub(crate) fn begin_whole_wal_batch(&mut self) {
        debug_assert!(self.wal_stage.chunks.is_empty(), "a whole batch began with output staged");
        self.wal_stage.cap = self.wal.as_ref().map(WalHandle::max_backlog_bytes);
    }

    /// Gives the WAL the batch [`Self::begin_whole_wal_batch`] started, whole, or (if it is past the
    /// WAL's backlog cap, or the WAL is backlogged) records a gap of its size instead. Returns
    /// `false` when it was not recorded: the next keyframe must then capture what it did.
    pub(crate) fn flush_wal_output_whole(&mut self, now_ms: u64) -> bool {
        let stage = self.wal_stage.take();
        let Some(wal) = &self.wal else {
            return true;
        };
        if stage.shed {
            let _ = wal.record_backlog_gap(now_ms, stage.bytes as u64);
            return false;
        }
        stage.chunks.is_empty() || wal.write_output_atomic(now_ms, stage.chunks)
    }

    /// `true` when the session's PTY may be read in `turn`: its reads are not paused, it has VT budget
    /// left in `turn`, nothing it read earlier still waits to be fed, and its leader has not exited.
    pub(crate) fn may_read_pty(&self, turn: u64) -> bool {
        !self.is_pty_paused()
            && self.vt_backlog.is_empty()
            && !self.vt_budget.exhausted(turn)
            && self.reaped_exit.is_none()
            && !self.tail_drained
    }

    /// `true` when this session is otherwise eligible to read its PTY but was skipped this turn
    /// solely because its per-turn VT budget was already exhausted (`Audit-10 #10`).
    /// Called by `shard_windows::drain_windows_ptys` on Windows and unit-tested cross-platform.
    #[allow(dead_code)]
    pub(crate) fn deferred_by_vt_budget(&self, turn: u64) -> bool {
        self.vt_budget.exhausted(turn)
            && !self.is_pty_paused()
            && self.vt_backlog.is_empty()
            && self.reaped_exit.is_none()
            && !self.tail_drained
    }

    /// `true` while the session is tearing down or draining final output after child exit.
    pub(crate) fn is_draining_exit(&self) -> bool {
        self.ending.is_some() || self.exit_drain.is_some() || self.reaped_exit.is_some()
    }

    /// `true` while no process has the session's terminal open though its leader still runs
    /// ([`TERMINAL_RECHECK`]). One being ended counts too: it can open its terminal for its last words.
    #[cfg(unix)]
    fn terminal_let_go(&self) -> bool {
        matches!(self.pty, Some(LivePty::Unix { eof: true, .. })) && self.child.is_some()
    }

    pub(crate) fn is_pty_paused(&self) -> bool {
        self.pending_image.is_some()
            || self.pending_image_feed.is_some()
            || (!self.is_draining_exit()
                && (self.paused_by_stream || self.paused_by_raw_flow || self.paused_by_pty_inflight))
    }

    /// Replaces the session's VT engine with a freshly built replay engine, starts replaying `slice`'s
    /// records into it within the session's VT budget (replacing any replay still pending,
    /// [`replay::PendingReplay`]), and resets idle scrollback-compression tracking so Tier-2
    /// compression runs on the new uncompressed engine.
    pub(crate) fn install_restored_engine(
        &mut self,
        fresh_engine: GhosttyEngine,
        slice: apack_wal::SeekSlice,
        trailing_resize: Option<(apack_proto::types::GridSize, apack_proto::types::CellPx)>,
        emit_status_events: bool,
        effects: &mut Vec<apack_core::session::SessionEffect>,
    ) {
        self.replay = Some(replay::replay_into(
            &mut self.machine,
            fresh_engine,
            slice,
            trailing_resize,
            emit_status_events,
            effects,
        ));
        self.compressed_idle = false;
        self.last_activity = Instant::now();
    }

    /// Whether the session's output is reaching its recording.
    fn recording(&self) -> RecordingState {
        match &self.wal {
            None => RecordingState::Off,
            Some(wal) if wal.is_failed() => RecordingState::Failed,
            Some(_) => RecordingState::Active,
        }
    }

    fn summary(&self) -> SessionSummary {
        let foreground = match &self.pty {
            #[cfg(unix)]
            Some(LivePty::Unix { master, .. }) => master.foreground_process(),
            _ => None,
        };
        SessionSummary {
            id: self.machine.id(),
            size: self.machine.current_size(),
            alive: self.machine.is_alive(),
            kept: self.kept,
            rewound: self.rewound,
            title: self.machine.title().to_owned(),
            cwd: self.machine.cwd().map(ToOwned::to_owned),
            pid: self.pid,
            foreground,
            created_ms: self.created_ms,
            dropped_events: self.machine.dropped_events(),
            recording: self.recording(),
        }
    }
}

pub(crate) struct ShardRunner {
    shard_idx: usize,
    shared: ShardShared,
    reactor_tx: mpsc::Sender<ReactorEvent>,
    wake_reactor: Arc<dyn Fn() + Send + Sync>,
    mailbox: Arc<Mutex<ShardMailboxState>>,
    load: Arc<AtomicUsize>,
    telemetry: Arc<ShardTelemetryAtomics>,
    pub(crate) self_wake: ShardWake,
    fg_tx: Option<mpsc::SyncSender<FgVerifyReq>>,
    fg_worker: Option<JoinHandle<()>>,
    fg_inflight: HashSet<SessionId>,
    fg_pending: HashSet<SessionId>,
    /// Shard-wide PTY-driven bytes in flight to the reactor ([`InflightCredit`]).
    pty_inflight: Arc<AtomicUsize>,
    /// Called by an [`InflightCredit`] released below a low-water mark: queues `PtyInflightDrained`.
    inflight_drained: Arc<dyn Fn() + Send + Sync>,
    pub(crate) sessions: HashMap<SessionId, LiveSession>,
    #[cfg(unix)]
    poller: PtyPoller,
    #[cfg(unix)]
    token_to_session: HashMap<PollToken, SessionId>,
    #[cfg(windows)]
    cond: Arc<Condvar>,
    #[cfg(unix)]
    read_buf: Vec<u8>,
    #[cfg(unix)]
    write_scratch: Vec<u8>,
    total_pty_bytes: u64,
    /// The bytes each session's scrollback takes, and the screen generation and last activity they were
    /// measured at ([`ShardRunner::measure_scrollback`]).
    scrollbacks: HashMap<SessionId, ((u64, Instant), u64)>,
    /// Shard turns begun so far: what a session's [`VtBudget`] is counted against.
    pub(crate) turn: u64,
    running: bool,
    tearing_down_all: bool,
    /// Attachments whose `Detach` (priority lane) overtook their still-queued `Attach` (client
    /// lane): the `Attach` is answered as usual and then detached at once.
    detached_before_attach: HashSet<(ConnId, StreamAttachmentId)>,
    /// Who is owed an answer to the request being handled, until it is sent: `fail()` answers it if
    /// handling it panics. A request waiting for work done off the shard is in `openings` instead.
    handling: Option<(Owed, Option<Arc<ShardCmdPermit>>)>,
    openings: opening::Openings,
    /// When the terminals let go of ([`TERMINAL_RECHECK`]) were last looked at.
    #[cfg(unix)]
    terminals_checked: Instant,
}

impl ShardRunner {
    fn run(&mut self) {
        #[cfg(unix)]
        let mut poll_events: Vec<PollEvent> = Vec::with_capacity(64);

        while self.running {
            self.turn = self.turn.wrapping_add(1);
            // Tier 0: Drain all pending control/interactive commands first.
            self.drain_mailbox();
            if !self.running {
                break;
            }

            // Tier 1: recordings being replayed, loaded named-source image bodies, then PTY output
            // a session read but had no VT budget left to feed, before any new read.
            self.feed_replays();
            self.feed_pending_images();
            self.feed_vt_backlogs();

            // Tier 1: Drain ready PTY output (round-robin, 256 KiB quantum per session) + PTY writes.
            #[cfg(windows)]
            let win_exhausted_quantum = self.drain_windows_ptys(PTY_READ_QUANTUM_BYTES);

            // Tier 2: Session timers, child reap / kill escalation, cooperative idle compression.
            let now_ms = now_monotonic_ms();
            self.run_tier2(now_ms);
            self.refresh_telemetry_atomics();

            let timeout = self.compute_wait_timeout(now_ms);

            // Wait until next PTY readiness, mailbox wakeup, or earliest deadline.
            #[cfg(unix)]
            {
                // With commands still queued, poll without blocking: PTY output is read (Tier 1)
                // between every two Tier 0 batches, however many commands are waiting.
                let timeout = if self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                    timeout
                } else {
                    Duration::ZERO
                };
                poll_events.clear();
                let polled = self.poller.poll(&mut poll_events, Some(timeout));
                if polled.is_ok() {
                    self.handle_unix_poll_events(&poll_events);
                } else if let Some(pause) = crate::transport_loop::poll_error_backoff(&polled) {
                    thread::sleep(pause);
                }
            }

            #[cfg(windows)]
            maybe_wait_win_mailbox(win_exhausted_quantum, &self.mailbox, &self.cond, timeout);
        }

        // Shutdown: tear down every remaining session cleanly, seal WALs, and stop fg worker.
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for id in ids {
            self.force_drop_session(id);
        }
        self.load.store(0, Ordering::Relaxed);
        self.fg_tx.take();
        if let Some(worker) = self.fg_worker.take() {
            let _ = worker.join();
        }
    }

    fn emit(&mut self, event: ReactorEvent) {
        if self.handling.as_ref().is_some_and(|(owed, _)| owed.answered_by(&event)) {
            self.handling = None;
        }
        let _ = self.reactor_tx.send(event);
        (self.wake_reactor)();
    }

    pub(crate) fn compute_wait_timeout(&self, now_ms: TimestampMs) -> Duration {
        let mut timeout = Duration::from_secs(5);
        for sess in self.sessions.values() {
            if (!sess.vt_backlog.is_empty() && !sess.is_pty_paused())
                || sess.replay.is_some()
                || sess.pending_image_feed.is_some()
            {
                // Output (or a recording / image body) still waits to be fed: the next turn must come without waiting.
                return Duration::ZERO;
            }
            #[cfg(unix)]
            if sess.terminal_let_go() {
                timeout = timeout.min(TERMINAL_RECHECK.saturating_sub(self.terminals_checked.elapsed()));
            }
            timeout = timeout.min(shard_session_wait_timeout(
                sess.machine.next_deadline(),
                now_ms,
                sess.is_draining_exit()
                    || (sess.pending_image_feed.is_none()
                        && sess.machine.vt().at_ground()
                        && sess.wal.as_ref().is_some_and(|w| {
                            !w.waits_to_retry()
                                && (sess.pending_wal_rollover
                                    || w.rollover_needed()
                                    || w.has_live_blob_headroom_freed()
                                    || sess.wal_blob_retry_needed)
                        })),
                sess.compressed_idle,
                sess.last_activity.elapsed(),
                self.shared.idle_compress_after,
            ));
        }
        timeout
    }

    /// Tier 0: runs the priority lane in full (what was queued when the turn began), then a bounded
    /// batch of client commands round-robin across connections: at most
    /// [`MAX_CLIENT_CMDS_PER_TURN`], and no more once [`TIER0_CLIENT_BUDGET`] has passed or a
    /// priority command has arrived. At least one client command runs per turn, so a backlog always
    /// moves, and PTY reads and timers run between every two batches however long one command takes.
    pub(crate) fn drain_mailbox(&mut self) {
        let priority = self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).priority_len();
        for _ in 0..priority {
            if !self.running {
                return;
            }
            let entry = self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).pop_priority();
            let Some((cmd, permit)) = entry else {
                break;
            };
            self.handle_cmd(cmd, permit);
        }
        let started = Instant::now();
        let mut ran = 0usize;
        while ran < MAX_CLIENT_CMDS_PER_TURN {
            if !self.running {
                return;
            }
            let entry = {
                let mut state = self.mailbox.lock().unwrap_or_else(|e| e.into_inner());
                if client_batch_done(ran, state.priority_len(), started.elapsed()) {
                    return;
                }
                state.pop_client_unblocked(|sid| {
                    self.openings.seeking(sid) || self.sessions.get(&sid).is_some_and(|s| s.replay.is_some())
                })
            };
            match entry {
                Some(NextCmd::Run((cmd, permit))) => self.handle_cmd(cmd, permit),
                Some(NextCmd::Refuse((cmd, permit))) => self.refuse(cmd, permit),
                None => return,
            }
            ran += 1;
        }
    }

    fn handle_cmd(&mut self, cmd: ShardCmd, permit: Option<Arc<ShardCmdPermit>>) {
        self.handling = cmd.owed().map(|owed| (owed, permit.clone()));
        self.run_cmd(cmd, permit);
        self.handling = None;
    }

    fn run_cmd(&mut self, cmd: ShardCmd, permit: Option<Arc<ShardCmdPermit>>) {
        match cmd {
            ShardCmd::Spawn { session_id, conn, req_id, spec } => {
                self.handle_spawn(session_id, conn, req_id, spec, permit);
            }
            ShardCmd::Rewind { session_id, conn, req_id, record_dir, at_ms } => {
                self.handle_rewind(session_id, conn, req_id, record_dir, at_ms, permit);
            }
            ShardCmd::Seek { session_id, conn, req_id, at_ms } => {
                self.handle_seek(session_id, conn, req_id, at_ms, permit);
            }
            ShardCmd::Kill { session_id, conn, req_id } => {
                self.handle_kill(session_id, conn, req_id, permit);
            }
            ShardCmd::Signal { session_id, conn, req_id, signal, scope } => {
                self.handle_signal(session_id, conn, req_id, signal, scope, permit);
            }
            ShardCmd::Owns { session_id, conn, req_id, pid } => {
                self.handle_owns(session_id, conn, req_id, pid, permit);
            }
            ShardCmd::SetKept { session_id, conn, req_id, kept } => {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    if sess.rewound {
                        self.send_error(
                            conn,
                            StreamId::CONTROL,
                            req_id,
                            ErrorCode::Malformed,
                            "cannot keep rewound session",
                            permit,
                        );
                    } else if sess.is_draining_exit() {
                        // Nothing calls an ending off: the session is as good as gone.
                        self.send_error(
                            conn,
                            StreamId::CONTROL,
                            req_id,
                            ErrorCode::NoSuchSession,
                            "session is ending",
                            permit,
                        );
                    } else {
                        sess.kept = kept;
                        self.send_ok(conn, StreamId::CONTROL, req_id, permit);
                    }
                } else {
                    self.send_no_such_session(conn, req_id, permit);
                }
            }
            ShardCmd::Wait { session_id, conn, req_id, condition, timeout_ms, hold } => {
                let now = now_monotonic_ms();
                let mut effects = Vec::new();
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    if let Some(hold) = hold {
                        sess.wait_holds.entry((conn, req_id)).or_default().push_back(hold);
                    }
                    sess.machine.register_wait(conn, req_id, condition, timeout_ms, now, &mut effects);
                    self.apply_effects_with_permit(session_id, effects, permit);
                } else {
                    self.send_no_such_session(conn, req_id, permit);
                }
            }
            ShardCmd::Attach { session_id, conn, req_id, stream_id, attachment_id, flags, initial_viewport } => {
                let already_detached = self.detached_before_attach.remove(&(conn, attachment_id));
                self.handle_attach(
                    session_id,
                    conn,
                    req_id,
                    stream_id,
                    attachment_id,
                    flags,
                    initial_viewport,
                    already_detached,
                    permit,
                );
            }
            ShardCmd::Detach { session_id, conn, stream_id, attachment_id } => {
                let attached = self
                    .sessions
                    .get(&session_id)
                    .is_some_and(|s| s.machine.attachment_of((conn, stream_id)) == Some(attachment_id));
                if !attached
                    && self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).has_queued_attach(conn, attachment_id)
                {
                    self.detached_before_attach.insert((conn, attachment_id));
                }
                self.detach(session_id, conn, stream_id, attachment_id);
            }
            ShardCmd::CancelConnWaiters { conn } => {
                // The connection is gone: what it still has queued answers nobody. It leaves its
                // streams all the same.
                let dropped = self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).take_client_commands(conn);
                for (cmd, _permit) in dropped {
                    if let ShardCmd::Detach { session_id, conn, stream_id, attachment_id } = cmd {
                        self.detach(session_id, conn, stream_id, attachment_id);
                    }
                }
                self.detached_before_attach.retain(|(c, _)| *c != conn);
                for sess in self.sessions.values_mut() {
                    sess.machine.cancel_waiters_for_conn(conn);
                    sess.wait_holds.retain(|(c, _), _| *c != conn);
                }
            }
            ShardCmd::StreamMsg { session_id, conn, stream_id, attachment_id, req_id, msg } => {
                let mut effects = Vec::new();
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    if sess.rewound && is_mutating_stream_msg(&msg) {
                        self.send_stream_error(
                            conn,
                            stream_id.as_stream_id(),
                            Some(attachment_id),
                            req_id,
                            ErrorCode::Malformed,
                            "rewound session is read-only",
                            permit,
                        );
                    } else {
                        sess.machine.handle_stream_msg((conn, stream_id), attachment_id, req_id, msg, &mut effects);
                        self.apply_effects_with_permit(session_id, effects, permit);
                    }
                } else {
                    self.send_stream_error(
                        conn,
                        stream_id.as_stream_id(),
                        Some(attachment_id),
                        req_id,
                        ErrorCode::NoSuchSession,
                        "no such session",
                        permit,
                    );
                }
            }
            ShardCmd::ViewSlotFree { session_id, conn, stream_id, attachment_id, force_full_sync } => {
                if let Some(sess) = self.sessions.get_mut(&session_id)
                    && sess.machine.attachment_of((conn, stream_id)) == Some(attachment_id)
                {
                    if force_full_sync {
                        sess.machine.mark_view_full_sync((conn, stream_id));
                    }
                    sess.view_slot_free.insert(attachment_id);
                    self.try_publish_dirty_views(session_id);
                }
            }
            ShardCmd::PtyInflightDrained => {
                let shard_bytes = self.pty_inflight.load(Ordering::Acquire);
                let to_resume: Vec<SessionId> = self
                    .sessions
                    .iter()
                    .filter_map(|(&id, s)| {
                        (s.paused_by_pty_inflight
                            && !should_pause_pty_inflight(s.pty_inflight.load(Ordering::Acquire), shard_bytes))
                        .then_some(id)
                    })
                    .collect();
                for id in to_resume {
                    if let Some(sess) = self.sessions.get_mut(&id) {
                        sess.paused_by_pty_inflight = false;
                    }
                    self.sync_pty_interest(id);
                }
            }
            ShardCmd::SetPtyPaused { session_id, paused } => {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    sess.paused_by_raw_flow = paused;
                    self.sync_pty_interest(session_id);
                }
            }
            ShardCmd::ListSessions { list_id, conn: _ } => {
                let sessions = self.sessions.values().map(LiveSession::summary).collect();
                self.emit(ReactorEvent::SessionListPart { list_id, sessions, permit });
            }
            ShardCmd::TeardownNonKept { pinned } => {
                let victims: Vec<SessionId> = self
                    .sessions
                    .iter()
                    .filter(|(id, s)| !s.kept && !s.rewound && !pinned.contains(id))
                    .map(|(id, _)| *id)
                    .collect();
                // The lease that held them is gone: their client went away.
                self.end_sessions(&victims, End::HangUp);
            }
            ShardCmd::TeardownAll => {
                // The broker is shutting down, which for every session is its terminal closing.
                self.tearing_down_all = true;
                self.refuse_openings(ErrorCode::Busy, "broker is shutting down");
                let victims: Vec<SessionId> = self.sessions.keys().copied().collect();
                self.end_sessions(&victims, End::HangUp);
            }
            ShardCmd::SessionUnpinned { session_id, broker_lease_active } => {
                if let Some(sess) = self.sessions.get(&session_id)
                    && !sess.kept
                    && !sess.rewound
                    && !broker_lease_active
                {
                    self.end_session(session_id, End::HangUp);
                }
            }
            ShardCmd::TeardownSession { session_id } => {
                self.end_session(session_id, End::HangUp);
            }
            ShardCmd::ForegroundVerified { session_id, results, from_worker } => {
                if from_worker {
                    self.fg_inflight.remove(&session_id);
                }
                let mut effects = Vec::new();
                let now = now_monotonic_ms();
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    for (id, changed, confirmed) in results {
                        sess.machine.apply_status_confirmation(&id, changed, confirmed, now, &mut effects);
                    }
                    self.apply_effects(session_id, effects);
                }
                if from_worker {
                    self.flush_all_pending_fg_verify();
                }
            }
            ShardCmd::ImageSourceLoaded { session_id, ticket, loaded } => {
                self.handle_image_source_loaded(session_id, ticket, loaded);
            }
            ShardCmd::RecordingOpened { session_id, opened } => {
                self.handle_recording_opened(session_id, opened);
            }
            ShardCmd::Shutdown => {
                self.running = false;
            }
            #[cfg(test)]
            ShardCmd::PanicForTest => panic!("shard panic requested by a test"),
        }
    }

    /// Takes over after `run` panicked: the shard is marked failed so no new session is placed on it
    /// while another shard is usable, its sessions are torn down and reported ended (so the reactor
    /// stops routing to them and their clients see the streams close), and the request it was handling
    /// is refused, as is every command still routed to it until `Shutdown`, rather than left without an
    /// answer.
    fn fail(&mut self) {
        self.load.store(usize::MAX, Ordering::Relaxed);
        self.refuse_openings(ErrorCode::Busy, "shard failed");
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for &id in &ids {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.force_drop_session(id)));
            self.remove_session_and_report_raw_loss(id);
        }
        // Once the sessions are gone, whose end answers a `Wait` already registered, and before the
        // reactor closes their streams, after which it passes on no answer to a request on one.
        if let Some((owed, permit)) = self.handling.take() {
            self.answer_refused(owed, permit);
        }
        for id in ids {
            self.emit(ReactorEvent::SessionEnded { session: id });
        }
        // Again, now the sessions are gone: ending one stores the session count.
        self.load.store(usize::MAX, Ordering::Relaxed);
        #[cfg(unix)]
        for (token, _) in self.token_to_session.drain() {
            let _ = self.poller.deregister(token);
        }
        self.running = true;
        while self.running {
            loop {
                let entry = self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
                let Some((cmd, permit)) = entry else {
                    break;
                };
                self.refuse(cmd, permit);
            }
            if !self.running {
                break;
            }
            #[cfg(unix)]
            {
                let mut events = Vec::new();
                let _ = self.poller.poll(&mut events, None);
            }
            #[cfg(windows)]
            crate::shard_windows::wait_for_win_mailbox(&self.mailbox, &self.cond, Duration::from_secs(3_600));
        }
        self.fg_tx.take();
        if let Some(worker) = self.fg_worker.take() {
            let _ = worker.join();
        }
    }

    /// Answers a command that will not be run (its shard has failed, or it was sent to a session its
    /// client has killed since) with a refusal.
    fn refuse(&mut self, cmd: ShardCmd, permit: Option<Arc<ShardCmdPermit>>) {
        if matches!(cmd, ShardCmd::Shutdown) {
            self.running = false;
        } else if let Some(owed) = cmd.owed() {
            self.answer_refused(owed, permit);
        }
    }

    /// Sends whoever is `owed` an answer the refusal of a session that is gone, or of a new one by a
    /// shard that has failed.
    fn answer_refused(&mut self, owed: Owed, permit: Option<Arc<ShardCmdPermit>>) {
        match owed {
            Owed::Start { session_id, conn, req_id } => {
                self.refuse_start(session_id, conn, req_id, ErrorCode::Busy, "shard failed", permit);
            }
            Owed::Attach { conn, stream_id, attachment_id, req_id } => {
                self.detached_before_attach.remove(&(conn, attachment_id));
                self.emit(ReactorEvent::AttachRefused { conn, stream_id, attachment_id });
                self.send_no_such_session(conn, req_id, permit);
            }
            Owed::Control { conn, req_id } => self.send_no_such_session(conn, req_id, permit),
            Owed::Stream { conn, stream_id, attachment_id, req_id } => self.send_stream_error(
                conn,
                stream_id.as_stream_id(),
                Some(attachment_id),
                req_id,
                ErrorCode::NoSuchSession,
                "no such session",
                permit,
            ),
            Owed::List { list_id } => {
                self.emit(ReactorEvent::SessionListPart { list_id, sessions: Vec::new(), permit });
            }
        }
    }

    /// Refuses a `Spawn` or `Rewind`: the reactor stops counting the session, and its client is told why.
    fn refuse_start(
        &mut self,
        session: SessionId,
        conn: ConnId,
        req_id: RequestId,
        code: ErrorCode,
        message: &str,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        self.emit(ReactorEvent::SpawnOrRewindFailed { session });
        self.send_error(conn, StreamId::CONTROL, req_id, code, message, permit);
    }

    /// Detaches `(conn, stream_id)` from `session_id` if it is still bound to `attachment_id`.
    fn detach(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
    ) {
        let key = (conn, stream_id);
        let mut effects = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.view_slot_free.remove(&attachment_id);
            sess.raw.active.remove(&attachment_id);
            if sess.raw.active.is_empty() {
                sess.raw.shed = 0;
            }
            if sess.machine.attachment_of(key) == Some(attachment_id) {
                sess.machine.detach_stream(key, &mut effects);
                self.apply_effects(session_id, effects);
            }
        }
    }

    fn send_ok(&mut self, conn: ConnId, stream_id: StreamId, req_id: RequestId, permit: Option<Arc<ShardCmdPermit>>) {
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Ok,
            permit,
        });
    }

    fn send_no_such_session(&mut self, conn: ConnId, req_id: RequestId, permit: Option<Arc<ShardCmdPermit>>) {
        self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::NoSuchSession, "no such session", permit);
    }

    fn send_error(
        &mut self,
        conn: ConnId,
        stream_id: StreamId,
        req_id: RequestId,
        code: ErrorCode,
        message: &str,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        self.send_stream_error(conn, stream_id, None, req_id, code, message, permit);
    }

    #[allow(clippy::too_many_arguments)]
    fn send_stream_error(
        &mut self,
        conn: ConnId,
        stream_id: StreamId,
        attachment: Option<StreamAttachmentId>,
        req_id: RequestId,
        code: ErrorCode,
        message: &str,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id,
            attachment,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Error { code, message: message.to_owned() },
            permit,
        });
    }
}

/// Returns `true` for session-stream messages that mutate a live session or write to its PTY and
/// must therefore be rejected on read-only rewound recordings (`M6`).
pub(crate) fn is_mutating_stream_msg(msg: &apack_proto::messages::ClientMsg) -> bool {
    use apack_proto::messages::ClientMsg;
    matches!(
        msg,
        ClientMsg::ExplicitResize { .. }
            | ClientMsg::Key(_)
            | ClientMsg::Text { .. }
            | ClientMsg::Pointer(_)
            | ClientMsg::Focus { .. }
            | ClientMsg::Paste { .. }
            | ClientMsg::Write { .. }
            | ClientMsg::SetCursorDefaults { .. }
            | ClientMsg::Pause
            | ClientMsg::Resume
    )
}
