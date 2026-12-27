//! Pure sans-IO [`SessionMachine<V>`] orchestrating one terminal session over any [`VtEngine`].
//!
//! Owns the VT engine exclusively (zero locks), shell markers, OSC 7501 status table, declarative
//! `ViewportHint` arbitration, DEC 2026 synchronized-output holds, incremental $O(\Delta\text{lines})$
//! `SearchWatch`, reactive event-driven `WaiterSet`, and bounded PTY stdin write buffering.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate};
use apack_proto::types::{
    CellPos, CellPx, CellSpan, CommandOutcome, CommandRecord, CursorState, ErrorCode, GridSize, MarksKey,
    NonZeroStreamId, PackedRow, PasteOutcome, ProgressState, RecordingState, RequestId, ResizePolicy, SessionId,
    SignalTarget, StatusRecord, StreamId, SubFlags, TextCursor, ViewModes, ViewportHint, WaitCondition, WaitOutcome,
};
use apack_proto::{BULK_CHUNK_BYTES, MAX_COMMANDS, MAX_ROWS_PER_FETCH, MAX_SEARCH_MATCHES, MAX_STRING_BYTES};

use crate::flow::OutboundPriority;
use crate::lease::ConnId;
use crate::marks::{MarkEffect, MarksMode, MarksTracker, TrackedCommand};
use crate::status::{StatusEffect, StatusTable};
use crate::time::{TimerId, TimerWheel, TimestampMs, WallMs};
use crate::vt::{DirtyViewport, PasteEncode, VtEngine, VtEvent, VtSnapshotMeta};
use crate::{
    BURST_EVENT_WINDOW_MS, DEFAULT_WORD_DELIMITERS, MAX_BURST_EVENTS_PER_WINDOW, MAX_EVENT_STRING_BYTES,
    MAX_IMAGE_PLACEMENTS, MAX_PTY_WRITE_BYTES, MAX_SEARCH_WATCHES_PER_SESSION, MAX_WAITERS_PER_SESSION,
    SEARCH_COALESCE_MS, SYNC_HOLD_MAX_MS, truncate_utf8,
};

/// One immutable viewport shared across the retiring session's attachments. Each part
/// fits a wire message and only the first part resets the active screen.
#[derive(Clone, Debug)]
pub struct FinalView {
    pub(crate) frames: Arc<[FrameUpdate]>,
    sizes: Arc<[usize]>,
}

impl FinalView {
    /// Partition one viewport in row order using the same byte and hyperlink limits as live frames.
    pub fn new(mut frame: FrameUpdate) -> Self {
        frame.seq = 0;
        frame.full_sync = true;
        frame.scroll_delta = 0;
        let mut rows = core::mem::take(&mut frame.rows).into_iter();
        let mut frames = Vec::new();
        // Even an empty final viewport needs one reset to erase the previous screen.
        loop {
            let n = frame_prefix_len(rows.as_mut_slice(), FRAME_ROWS_BYTES);
            if n == rows.len() {
                frame.rows = rows.collect();
                frames.push(frame);
                // All sequences are zero here, so each size includes a one-byte sequence.
                let sizes = frames.iter().map(crate::broker::estimate_frame_encoded_bytes).collect();
                return Self { frames: frames.into(), sizes };
            }
            assert_ne!(n, 0, "the first row must fit");
            frames.push(FrameUpdate { rows: rows.by_ref().take(n).collect(), palette: frame.palette.take(), ..frame });
            frame.full_sync = false;
        }
    }

    pub(crate) fn header(&self, part: usize, seq: u64) -> FrameUpdate {
        let src = &self.frames[part];
        FrameUpdate { seq, rows: Vec::new(), palette: src.palette.clone(), ..*src }
    }

    /// Queue charge when the connection's shared viewport slot is available.
    /// Use `BrokerCore::final_view_charge` for a connection with other screens in flight.
    pub fn queued_bytes(&self, seq: u64) -> usize {
        if self.frames.len() == 1 {
            return self.wire_bytes(0, seq);
        }
        self.frames
            .iter()
            .enumerate()
            .map(|(i, _)| crate::broker::estimate_frame_encoded_bytes(&self.header(i, seq + i as u64)))
            .sum()
    }

    pub(crate) fn wire_bytes(&self, part: usize, seq: u64) -> usize {
        self.sizes[part] + crate::broker::varint_extra_bytes(seq)
    }

    /// Ordered parts of this snapshot.
    pub fn frames(&self) -> &[FrameUpdate] {
        &self.frames
    }
}

/// Identifies one attached multiplexed stream across connections.
pub type StreamKey = (ConnId, NonZeroStreamId);

/// Monotonic attachment identifier minted by [`crate::broker::BrokerCore`] on every `Attach`,
/// uniquely identifying one `(ConnId, NonZeroStreamId)` lifecycle so stale in-flight shard
/// replies, push events, view frames, and `ViewSlotFree` tokens can never cross a `Detach` +
/// re-`Attach` boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StreamAttachmentId(NonZeroU64);

impl StreamAttachmentId {
    /// Wraps a non-zero monotonic attachment counter.
    pub const fn new(raw: u64) -> Option<Self> {
        match NonZeroU64::new(raw) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// Returns the non-zero numeric attachment ID.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

/// Outbound side effect emitted by [`SessionMachine`] for the shard / transport reactor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEffect {
    /// Reply or push message destined for one connection stream.
    Send {
        /// Target connection.
        conn: ConnId,
        /// Target wire stream (`StreamId::CONTROL` for control replies like `Wait`).
        stream_id: StreamId,
        /// Attachment lifecycle ID (`Some` for non-control stream messages, `None` for control).
        attachment: Option<StreamAttachmentId>,
        /// Correlation ID (`RequestId::PUSH` for unsolicited events).
        req_id: RequestId,
        /// Outbound priority tier.
        priority: OutboundPriority,
        /// Message payload.
        msg: BrokerMsg,
    },
    /// PTY dimensions changed due to `ViewportHint` arbitration or `ExplicitResize`.
    ResizePty {
        /// New grid dimensions.
        size: GridSize,
        /// New cell pixel dimensions.
        cell_px: CellPx,
    },
    /// New bytes were queued in `pty_write_queue` and are ready to drain to the PTY fd.
    PtyWriteReady,
    /// One or more `SUB_VIEW` subscribers have dirty screen state ready to publish.
    ViewsDirty,
    /// Dispatch an async foreground-process verification check to the Blocking Pool.
    VerifyForeground {
        /// OSC 7501 status record ID.
        id: String,
        /// Monotonic revision to match on completion.
        changed: u64,
        /// Claimed application name.
        app: String,
    },
    /// Request the broker's global `ImageStore` to serve a blob chunk for `GetImageBlob`.
    FetchImageBlob {
        /// Requesting connection.
        conn: ConnId,
        /// Requesting stream.
        stream_id: NonZeroStreamId,
        /// Requesting attachment lifecycle ID.
        attachment: StreamAttachmentId,
        /// Request correlation ID.
        req_id: RequestId,
        /// Content hash.
        blob: apack_proto::types::BlobHash,
        /// Starting byte offset.
        offset: u32,
        /// Maximum chunk bytes requested.
        max_bytes: u32,
    },
    /// Toggle manual PTY read pause requested via stream `Pause`/`Resume`.
    SetPtyPaused(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionTimer {
    SyncHold,
    SearchFlush,
    TextWaitFlush,
    WaitTimeout,
    Resend,
}

#[derive(Debug)]
struct ViewSubscriber {
    last_epoch: Option<u64>,
    last_first_active_line: u64,
    last_scrollback_lines: u64,
    last_palette_gen: u64,
    last_images_gen: u64,
    last_cursor: Option<CursorState>,
    last_modes: Option<ViewModes>,
    needs_full_sync: bool,
    dirty_rows: BTreeSet<u16>,
    scroll_delta: i32,
}

impl ViewSubscriber {
    fn new() -> Self {
        Self {
            last_epoch: None,
            last_first_active_line: 0,
            last_scrollback_lines: 0,
            last_palette_gen: 0,
            last_images_gen: 0,
            last_cursor: None,
            last_modes: None,
            needs_full_sync: true,
            dirty_rows: BTreeSet::new(),
            scroll_delta: 0,
        }
    }

    fn apply_dirty(&mut self, epoch: u64, rows: u16, dirty: &DirtyViewport) {
        if self.last_epoch != Some(epoch) || dirty.full_dirty {
            self.needs_full_sync = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            return;
        }
        if self.needs_full_sync {
            return;
        }
        // Opposing-sign scrolls coalesced before publish can cancel out `scroll_delta` while
        // losing track of blank rows exposed at both edges; degrade safely to `full_sync`.
        if self.scroll_delta != 0
            && dirty.scroll_delta != 0
            && self.scroll_delta.signum() != dirty.scroll_delta.signum()
        {
            self.needs_full_sync = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            return;
        }
        let next_scroll = self.scroll_delta.saturating_add(dirty.scroll_delta);
        if next_scroll.unsigned_abs() >= u32::from(rows) {
            self.needs_full_sync = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            return;
        }
        if dirty.scroll_delta != 0 {
            let mut shifted = BTreeSet::new();
            for &r in &self.dirty_rows {
                let moved = i32::from(r) - dirty.scroll_delta;
                if moved >= 0 && moved < i32::from(rows) {
                    shifted.insert(moved as u16);
                }
            }
            self.dirty_rows = shifted;
        }
        self.scroll_delta = next_scroll;
        for &r in &dirty.dirty_rows {
            if r < rows {
                self.dirty_rows.insert(r);
            }
        }
    }
}

#[derive(Debug)]
struct SearchWatch {
    query: String,
    case_sensitive: bool,
    epoch: u64,
    last_oldest_line: u64,
    needs_full_refresh: bool,
    was_truncated: bool,
    dirty_range: Option<(u64, u64)>,
    /// Per-line match counts keyed by `span.start.line` while `!was_truncated` (at most
    /// `MAX_SEARCH_MATCHES` entries). Cleared whenever `was_truncated == true`.
    line_counts: BTreeMap<u64, u32>,
    /// Start line -> greatest end line for known multi-line matches (`span.end.line > span.start.line`).
    /// Used to widen delta ranges if a dirty edit breaks a soft-wrap link that a previous match crossed.
    spanning_matches: BTreeMap<u64, u64>,
    total_matches: usize,
}

impl SearchWatch {
    /// A watch with everything still to be found ([`Self::refresh`]).
    fn new(query: String, case_sensitive: bool) -> Self {
        Self {
            query,
            case_sensitive,
            epoch: 0,
            last_oldest_line: 0,
            needs_full_refresh: true,
            was_truncated: false,
            dirty_range: None,
            line_counts: BTreeMap::new(),
            spanning_matches: BTreeMap::new(),
            total_matches: 0,
        }
    }

    fn reset_counts_from(&mut self, matches: &[CellSpan], truncated: bool) {
        self.was_truncated = truncated;
        self.line_counts.clear();
        self.spanning_matches.clear();
        self.total_matches = 0;
        if !truncated {
            self.count(matches);
        }
    }

    fn count(&mut self, matches: &[CellSpan]) {
        self.total_matches += matches.len();
        for span in matches {
            *self.line_counts.entry(span.start.line).or_insert(0) += 1;
            if span.end.line != span.start.line {
                let end = self.spanning_matches.entry(span.start.line).or_insert(span.end.line);
                *end = (*end).max(span.end.line);
            }
        }
    }

    fn evict_before(&mut self, oldest: u64) {
        self.spanning_matches = self.spanning_matches.split_off(&oldest);
        if self.was_truncated {
            return;
        }
        let kept = self.line_counts.split_off(&oldest);
        let evicted: usize = self.line_counts.values().map(|&c| c as usize).sum();
        self.line_counts = kept;
        self.total_matches = self.total_matches.saturating_sub(evicted);
    }

    /// Returns the earliest start line `< lo` that currently holds a recorded match spanning onto
    /// or past `lo`, or `lo` if no recorded match crosses `lo`.
    fn earliest_spanning_into(&self, lo: u64) -> u64 {
        for (&start, &max_end) in self.spanning_matches.range(..lo) {
            if max_end >= lo {
                return start;
            }
        }
        lo
    }

    /// Applies a logical-line-aligned `[from, to)` delta to cumulative counts.
    /// Returns `true` if total matches remain `<= MAX_SEARCH_MATCHES`; returns `false` if the
    /// cap is exceeded and the caller must promote to an authoritative full `SearchMatches`.
    fn try_apply_delta(&mut self, from: u64, to: u64, added: &[CellSpan], delta_truncated: bool) -> bool {
        let removed: usize = self.line_counts.range(from..to).map(|(_, &count)| count as usize).sum();
        let kept = self.total_matches - removed;
        if delta_truncated || kept + added.len() > MAX_SEARCH_MATCHES {
            return false;
        }
        self.line_counts.retain(|line, _| !(from..to).contains(line));
        self.spanning_matches.retain(|line, _| !(from..to).contains(line));
        self.total_matches = kept;
        self.count(added);
        true
    }

    /// Searches the whole terminal and starts counting again from what it finds.
    fn refresh<V: VtEngine>(&mut self, vt: &V, meta: &VtSnapshotMeta) -> BrokerMsg {
        let (oldest, total_lines) = (meta.oldest_line(), meta.total_lines());
        let (matches, truncated) = search_capped(vt, oldest, total_lines, &self.query, self.case_sensitive);
        self.epoch = meta.epoch;
        self.last_oldest_line = oldest;
        self.needs_full_refresh = false;
        self.dirty_range = None;
        self.reset_counts_from(&matches, truncated);
        BrokerMsg::SearchMatches { epoch: meta.epoch, matches, truncated }
    }
}

/// The matches of `query` in lines `[from, to)`, at most the newest [`MAX_SEARCH_MATCHES`], and whether there are more.
fn search_capped<V: VtEngine>(vt: &V, from: u64, to: u64, query: &str, case_sensitive: bool) -> (Vec<CellSpan>, bool) {
    let mut matches = Vec::new();
    let truncated = vt.search_lines(from, to, query, case_sensitive, MAX_SEARCH_MATCHES, &mut matches);
    let excess = matches.len().saturating_sub(MAX_SEARCH_MATCHES);
    matches.drain(..excess);
    (matches, truncated || excess > 0)
}

#[derive(Debug)]
struct Waiter {
    conn: ConnId,
    req_id: RequestId,
    condition: WaitCondition,
    timer: TimerId,
}

/// Keyframe metadata hydrated transactionally into [`SessionMachine`] during `Rewind`, `Seek`,
/// or `Spawn { restore_from }`.
#[derive(Debug, Clone)]
pub struct RestoreKeyframe {
    /// Cell pixel dimensions at the restored keyframe.
    pub cell_px: CellPx,
    /// Shell-marker vouching trust mode (`Claimed` or `Keyed`).
    pub marks_mode: MarksMode,
    /// Last accepted vouched mark sequence number at the keyframe.
    pub marks_last_seq: u64,
    /// Vouched sequence number of the currently running keyed command at the keyframe, if any.
    pub marks_active_vouched_seq: Option<u64>,
    /// Count of refused forged/replayed vouched marks at the keyframe.
    pub marks_refused: u64,
    /// Last accepted shell working directory at the keyframe, if any.
    pub last_cwd: Option<String>,
    /// Bounded command history ring captured at the keyframe.
    pub commands: Vec<CommandRecord>,
}

/// A replay begun ([`SessionMachine::replaying`], [`SessionMachine::restore_replaying`]) and not yet
/// finished ([`SessionMachine::finish_replay`]).
#[derive(Debug)]
pub struct Replay {
    prev_title: String,
    prev_cwd: Option<String>,
    min_epoch: u64,
    emit_status_events: bool,
}

/// How [`SessionMachine::finish_replay`] finalizes marks and statuses when a replay completes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayFinish {
    /// Historical/read-only replay (`OpenRecording` / `Seek`): keep replayed marks and verified
    /// statuses as-is.
    Historical,
    /// Live session restore (`Spawn { restore_from }`): atomically finalize dead in-flight
    /// commands, transition to the live shell's `mode`, reset `at_prompt`, and clear dead active
    /// statuses BEFORE broadcasting status events or evaluating pending waiters.
    Live {
        /// Shell-marker vouching trust mode for the new live shell process.
        mode: MarksMode,
        /// Wall-clock timestamp for finalizing any dead in-flight command.
        now: WallMs,
    },
}

/// One ordered WAL tail record replayed through [`SessionMachine::replay_record`].
#[derive(Debug, Clone)]
pub enum ReplayRecord<'a> {
    /// Raw PTY output slice emitted at `at_ms`.
    Output {
        /// Original wall-clock record timestamp.
        at_ms: WallMs,
        /// Raw PTY output bytes.
        bytes: &'a [u8],
    },
    /// Terminal geometry change.
    Resize {
        /// Target grid size.
        size: GridSize,
        /// Target cell pixel dimensions.
        cell_px: CellPx,
    },
    /// Shell marker trust checkpoint.
    Marks {
        /// Vouching key, if keyed.
        key: Option<MarksKey>,
        /// Monotonic accepted mark sequence number.
        last_seq: u64,
    },
}

/// Pure sans-IO session state machine generic over any [`VtEngine`].
#[derive(Debug)]
pub struct SessionMachine<V: VtEngine> {
    id: SessionId,
    vt: V,
    alive: bool,
    word_delimiters: String,
    resize_policy: ResizePolicy,
    current_size: GridSize,
    current_cell_px: CellPx,
    title: String,
    marks: MarksTracker,
    statuses: StatusTable,
    timers: TimerWheel<SessionTimer>,
    /// When the latest feed or timer poll was, for a timer that a client message sets: it carries no time.
    now: TimestampMs,
    sync_hold: Option<TimerId>,
    /// Since when the views have not been free to be sent: what caps holds that follow each other with no
    /// chance to send between them at [`SYNC_HOLD_MAX_MS`] together.
    sync_hold_started: Option<TimestampMs>,
    /// When the latest feed was, if it ended with the views free to be sent. They are sent only once all that
    /// was read at once is fed, which can take several feeds: those share their time.
    fed_free: Option<TimestampMs>,
    search_flush_timer: Option<TimerId>,
    text_wait_flush_timer: Option<TimerId>,
    viewport_seq: u64,
    viewports: BTreeMap<StreamKey, (ViewportHint, u64)>,
    subscribers: BTreeMap<StreamKey, (StreamAttachmentId, SubFlags)>,
    views: BTreeMap<StreamKey, ViewSubscriber>,
    held_buttons: BTreeMap<StreamKey, u8>,
    searches: BTreeMap<StreamKey, SearchWatch>,
    manual_pauses: BTreeSet<StreamKey>,
    waiters: Vec<Waiter>,
    pty_write_queue: VecDeque<u8>,
    max_pty_write_bytes: usize,
    /// The state `SUB_EVENTS` subscribers have not been told of.
    unsent: UnsentState,
    /// Set while [`Self::unsent`] holds what [`Self::bursts`] refused, for the end of its window.
    resend_timer: Option<TimerId>,
    /// Ids of the statuses clients know of: those sent, or in the table when one attached, and not told
    /// cleared since. Every one is in the table when a feed ends, so at most `MAX_STATUSES`.
    announced_statuses: BTreeSet<String>,
    /// Rate limit on push events.
    bursts: BurstLimiter,
    /// Bursty push events dropped by [`Self::bursts`] over the session's life.
    dropped_events: u64,
    /// Whether the session's output is reaching its recording, as last told ([`Self::set_recording`]).
    recording: RecordingState,
}

/// State that has changed and that `SUB_EVENTS` subscribers have not been told of. It says what changed,
/// and the value is read when it is sent, so a client that applies the events ends up with the session's
/// own state however many changes were never sent.
///
/// What one VT feed changes is sent when the feed ends: a title, progress, working directory or program
/// status that is replaced in the same feed was never on screen, so sending it is cost with nothing to
/// show for it. Command events are sent as they come. What [`BurstLimiter`] refuses stays here until its
/// window ends ([`SessionTimer::Resend`]).
#[derive(Debug, Default)]
struct UnsentState {
    title: bool,
    cwd: bool,
    /// The latest report itself, which the session keeps nowhere else.
    progress: Option<(ProgressState, Option<u8>)>,
    /// Ids updated or cleared: only ids that are in the table or that clients know of, so at most twice
    /// `MAX_STATUSES`.
    statuses: BTreeSet<String>,
    /// Ids of the commands whose events were refused and of every later one, which waits its turn behind
    /// them. At most the newest `MAX_COMMANDS`, which are all the session keeps.
    commands: BTreeSet<u64>,
}

impl UnsentState {
    fn is_empty(&self) -> bool {
        !self.title && !self.cwd && self.progress.is_none() && self.statuses.is_empty() && self.commands.is_empty()
    }

    fn hold_command(&mut self, id: u64) {
        self.commands.insert(id);
        if self.commands.len() > MAX_COMMANDS {
            self.commands.pop_first();
        }
    }
}

/// Maximum combined estimated wire bytes of PTY-driven push events admitted per session per
/// [`BURST_EVENT_WINDOW_MS`] (`2 MiB`, strictly below `MAX_CONTROL_QUEUE_BYTES = 16 MiB` so
/// hostile PTY output cannot disconnect healthy `SUB_EVENTS` clients with `SlowReader`).
pub const MAX_EVENT_BYTES_PER_WINDOW: usize = 2 << 20;

/// Maximum unvouched (`MarksMode::Claimed`) command-lifecycle push events broadcast per
/// [`BURST_EVENT_WINDOW_MS`]. The commands past it are sent in the windows that follow, each as it is then.
pub const MAX_UNVOUCHED_CMD_EVENTS_PER_WINDOW: u32 = 64;

/// Bursty push event kinds rate-limited per session.
#[derive(Debug, Clone, Copy)]
enum BurstKind {
    Bell = 0,
    Notification = 1,
    Clipboard = 2,
}

/// Fixed-window rate & byte limiter admitting at most [`MAX_BURST_EVENTS_PER_WINDOW`] events of
/// each [`BurstKind`], at most [`MAX_UNVOUCHED_CMD_EVENTS_PER_WINDOW`] unvouched command events,
/// and at most [`MAX_EVENT_BYTES_PER_WINDOW`] combined push-event bytes per [`BURST_EVENT_WINDOW_MS`].
#[derive(Debug, Default)]
struct BurstLimiter {
    window_start: Option<TimestampMs>,
    admitted: [u32; 3],
    unvouched_cmds: u32,
    event_bytes: usize,
}

impl BurstLimiter {
    fn reset_if_expired(&mut self, now: TimestampMs) {
        let window_over = self.window_start.is_none_or(|start| now >= start.saturating_add(BURST_EVENT_WINDOW_MS));
        if window_over {
            self.window_start = Some(now);
            self.admitted = [0; 3];
            self.unvouched_cmds = 0;
            self.event_bytes = 0;
        }
    }

    /// When what was refused last may be tried again.
    fn window_end(&self) -> Option<TimestampMs> {
        self.window_start.map(|start| start.saturating_add(BURST_EVENT_WINDOW_MS))
    }

    fn admit(&mut self, kind: BurstKind, bytes: usize, now: TimestampMs) -> bool {
        self.reset_if_expired(now);
        let next_bytes = self.event_bytes.saturating_add(bytes);
        if self.admitted[kind as usize] < MAX_BURST_EVENTS_PER_WINDOW && next_bytes <= MAX_EVENT_BYTES_PER_WINDOW {
            self.admitted[kind as usize] += 1;
            self.event_bytes = next_bytes;
            true
        } else {
            false
        }
    }

    fn admit_unvouched_cmd(&mut self, bytes: usize, now: TimestampMs) -> bool {
        self.reset_if_expired(now);
        let next_bytes = self.event_bytes.saturating_add(bytes);
        if self.unvouched_cmds < MAX_UNVOUCHED_CMD_EVENTS_PER_WINDOW && next_bytes <= MAX_EVENT_BYTES_PER_WINDOW {
            self.unvouched_cmds += 1;
            self.event_bytes = next_bytes;
            true
        } else {
            false
        }
    }

    fn admit_event_bytes(&mut self, bytes: usize, now: TimestampMs) -> bool {
        self.reset_if_expired(now);
        let next_bytes = self.event_bytes.saturating_add(bytes);
        if next_bytes <= MAX_EVENT_BYTES_PER_WINDOW {
            self.event_bytes = next_bytes;
            true
        } else {
            false
        }
    }
}

impl<V: VtEngine> SessionMachine<V> {
    /// Creates a new session state machine owning `vt`.
    pub fn new(
        id: SessionId,
        vt: V,
        resize_policy: ResizePolicy,
        marks_mode: MarksMode,
        initial_cell_px: CellPx,
    ) -> Self {
        Self::with_pty_write_cap(id, vt, resize_policy, marks_mode, initial_cell_px, MAX_PTY_WRITE_BYTES)
    }

    /// Creates a new session state machine with a custom PTY write queue cap (useful in tests/sim).
    pub fn with_pty_write_cap(
        id: SessionId,
        vt: V,
        resize_policy: ResizePolicy,
        marks_mode: MarksMode,
        initial_cell_px: CellPx,
        max_pty_write_bytes: usize,
    ) -> Self {
        let current_size = vt.meta().size;
        Self {
            id,
            vt,
            alive: true,
            word_delimiters: String::from(DEFAULT_WORD_DELIMITERS),
            resize_policy,
            current_size,
            current_cell_px: initial_cell_px,
            title: String::new(),
            marks: MarksTracker::new(marks_mode),
            statuses: StatusTable::new(),
            timers: TimerWheel::new(),
            now: TimestampMs::from_millis(0),
            sync_hold: None,
            sync_hold_started: None,
            fed_free: None,
            search_flush_timer: None,
            text_wait_flush_timer: None,
            viewport_seq: 0,
            viewports: BTreeMap::new(),
            subscribers: BTreeMap::new(),
            views: BTreeMap::new(),
            held_buttons: BTreeMap::new(),
            searches: BTreeMap::new(),
            manual_pauses: BTreeSet::new(),
            waiters: Vec::new(),
            pty_write_queue: VecDeque::new(),
            max_pty_write_bytes,
            unsent: UnsentState::default(),
            resend_timer: None,
            announced_statuses: BTreeSet::new(),
            bursts: BurstLimiter::default(),
            dropped_events: 0,
            recording: RecordingState::Off,
        }
    }

    /// Returns how many bursty push events (`Bell`, `Notification`, `Clipboard`) this session dropped
    /// for exceeding [`MAX_BURST_EVENTS_PER_WINDOW`] per [`BURST_EVENT_WINDOW_MS`].
    pub fn dropped_events(&self) -> u64 {
        self.dropped_events
    }

    /// Returns this session's ID.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Borrows the underlying VT engine (read-only, e.g. for simulator invariant oracles).
    pub fn vt(&self) -> &V {
        &self.vt
    }

    /// Mutably borrows the underlying VT engine (e.g. for cooperative compression or WAL restore).
    pub fn vt_mut(&mut self) -> &mut V {
        &mut self.vt
    }

    /// Returns `true` while the session process has not exited.
    pub fn is_alive(&self) -> bool {
        self.alive
    }

    /// Returns `true` when DEC 2026 synchronized output is actively holding view frames.
    pub fn is_sync_held(&self) -> bool {
        self.sync_hold.is_some()
    }

    /// Returns the current terminal title.
    pub fn title(&self) -> &str {
        &self.title
    }

    /// Returns the last working directory reported by shell integration or OSC 7.
    pub fn cwd(&self) -> Option<&str> {
        self.marks.last_cwd()
    }

    /// Returns the active shell marker vouching key, if in keyed mode.
    pub fn marks_key(&self) -> Option<apack_proto::types::MarksKey> {
        match self.marks.mode() {
            MarksMode::Keyed(k) => Some(k),
            MarksMode::Claimed => None,
        }
    }

    /// Returns the last accepted monotonic vouched mark sequence number.
    pub fn marks_last_seq(&self) -> u64 {
        self.marks.last_seq()
    }

    /// Returns the vouched sequence number of the currently running keyed command, if any.
    pub fn marks_active_vouched_seq(&self) -> Option<u64> {
        self.marks.active_vouched_seq()
    }

    /// Returns the count of refused forged or replayed vouched marks.
    pub fn marks_refused(&self) -> u64 {
        self.marks.refused()
    }

    /// Returns a snapshot of the bounded shell command history ring.
    pub fn commands(&self) -> Vec<CommandRecord> {
        self.marks.commands(|anchor| self.vt.anchor_pos(anchor))
    }

    /// Returns all active OSC 7501 program status records sorted by `id` (for late-attaching clients).
    pub fn active_statuses(&self) -> Vec<StatusRecord> {
        self.statuses.all()
    }

    /// Transitions a historically restored session into a fresh live shell process:
    /// finalizes any in-flight recorded command, resets shell sequence tracking for the new shell,
    /// and clears active (`Idle`/`Working`/`Blocked`) statuses from the dead recording.
    fn prepare_for_live_after_restore(&mut self, mode: MarksMode, wall: WallMs) {
        self.marks.prepare_for_live_after_restore(mode, wall);
        let mut ignored = Vec::new();
        self.statuses.on_session_exit(&mut ignored);
    }

    /// Returns the current arbitrated grid size.
    pub fn current_size(&self) -> GridSize {
        self.current_size
    }

    /// Returns the current arbitrated cell pixel dimensions.
    pub fn current_cell_px(&self) -> CellPx {
        self.current_cell_px
    }

    /// Creates a new [`SessionMachine`] from a hydrated WAL keyframe engine, its tail still to be
    /// replayed ([`Self::replay_output_with`], [`Self::replay_record`]), a record (or part of one) at a
    /// time, and the replay finished ([`Self::finish_replay`]).
    pub fn replaying(id: SessionId, vt: V, resize_policy: ResizePolicy, keyframe: RestoreKeyframe) -> (Self, Replay) {
        let mut machine = Self::new(id, vt, resize_policy, keyframe.marks_mode, keyframe.cell_px);
        let mut ignored = Vec::new();
        // A new machine has no engine before this one whose epoch it must move past.
        let replay = machine.begin_replay(keyframe, 0, false, &mut ignored);
        (machine, replay)
    }

    /// Replaces the VT engine from a WAL keyframe (enforcing monotonic `epoch >= prev_epoch + 1`) and
    /// resets/hydrates `MarksTracker` & `StatusTable` now, with the tail still to be replayed
    /// ([`Self::replay_output_with`], [`Self::replay_record`]), a record (or part of one) at a time, and
    /// the replay finished ([`Self::finish_replay`]).
    pub fn restore_replaying(
        &mut self,
        mut fresh_vt: V,
        keyframe: RestoreKeyframe,
        emit_status_events: bool,
        effects: &mut Vec<SessionEffect>,
    ) -> Replay {
        let min_epoch = self.vt.meta().epoch.saturating_add(1);
        fresh_vt.ensure_min_epoch(min_epoch);
        self.vt = fresh_vt;
        self.current_size = self.vt.meta().size;
        self.current_cell_px = keyframe.cell_px;

        if let Some(tid) = self.sync_hold.take() {
            self.timers.cancel(tid);
        }
        if let Some(tid) = self.text_wait_flush_timer.take() {
            self.timers.cancel(tid);
        }
        self.sync_hold_started = None;

        self.begin_replay(keyframe, min_epoch, emit_status_events, effects)
    }

    fn begin_replay(
        &mut self,
        keyframe: RestoreKeyframe,
        min_epoch: u64,
        emit_status_events: bool,
        effects: &mut Vec<SessionEffect>,
    ) -> Replay {
        let prev_title = core::mem::take(&mut self.title);
        let prev_cwd = self.marks.last_cwd().map(String::from);

        self.marks.restore_from_keyframe(
            keyframe.marks_mode,
            keyframe.marks_last_seq,
            keyframe.marks_active_vouched_seq,
            keyframe.marks_refused,
            keyframe.last_cwd,
            keyframe.commands,
        );

        let mut cleared_statuses = Vec::new();
        self.statuses.clear_all(&mut cleared_statuses);
        if emit_status_events {
            self.apply_status_effects(cleared_statuses, None, effects);
            self.send_unsent_statuses(None, effects);
        }
        Replay { prev_title, prev_cwd, min_epoch, emit_status_events }
    }

    /// Replays one tail record through `SessionMachine` (driving VT, marks, statuses, and title
    /// without broadcasting noisy intermediate events or emitting PTY device responses).
    pub fn replay_record(&mut self, rec: &ReplayRecord<'_>) {
        match rec {
            ReplayRecord::Output { at_ms, bytes } => {
                if !bytes.is_empty() {
                    self.replay_output_with(*at_ms, |vt, events| {
                        vt.feed(bytes, events);
                        bytes.len()
                    });
                }
            }
            ReplayRecord::Resize { size, cell_px } => {
                let mut vt_events = Vec::new();
                if self.vt.resize(*size, *cell_px, &mut vt_events) {
                    self.current_size = *size;
                    self.current_cell_px = *cell_px;
                }
            }
            ReplayRecord::Marks { key, last_seq } => {
                self.marks.apply_wal_marks(*key, *last_seq);
            }
        }
    }

    /// Replays recorded output written at `at_ms`: `feed` feeds the VT engine a prefix of it and
    /// returns how many bytes, which this returns, so a caller can replay a record over several
    /// calls (within a time budget). What the feed raises drives marks, statuses and the title as
    /// [`Self::replay_record`] does.
    pub fn replay_output_with(
        &mut self,
        at_ms: WallMs,
        feed: impl FnOnce(&mut V, &mut Vec<VtEvent>) -> usize,
    ) -> usize {
        let mut vt_events = Vec::new();
        let mut mark_effects = Vec::new();
        let mut status_effects = Vec::new();
        let mut marked = false;
        let fed = feed(&mut self.vt, &mut vt_events);
        self.current_size = self.vt.meta().size;
        for ev in vt_events {
            match ev {
                VtEvent::Title(raw) => {
                    self.title = truncate_utf8(&raw, MAX_EVENT_STRING_BYTES);
                }
                VtEvent::Cwd(raw) => {
                    let _ = self.marks.on_cwd(&raw);
                }
                VtEvent::Reset => {
                    self.title.clear();
                    mark_effects.clear();
                    let _ = self.marks.on_reset(at_ms, &mut mark_effects);
                    if mark_effects.iter().any(|m| matches!(m, MarkEffect::CommandFinished(_))) {
                        status_effects.clear();
                        self.statuses.clear_active_on_command_finished(&mut status_effects);
                    }
                }
                VtEvent::Osc133 { payload, at } => {
                    marked = true;
                    mark_effects.clear();
                    self.marks.on_osc133(&payload, at, at_ms, &mut mark_effects);
                    if mark_effects.iter().any(|m| matches!(m, MarkEffect::CommandFinished(_))) {
                        status_effects.clear();
                        self.statuses.clear_active_on_command_finished(&mut status_effects);
                    }
                }
                VtEvent::Osc633 { payload, at } => {
                    marked = true;
                    mark_effects.clear();
                    self.marks.on_osc633(&payload, at, at_ms, &mut mark_effects);
                    if mark_effects.iter().any(|m| matches!(m, MarkEffect::CommandFinished(_))) {
                        status_effects.clear();
                        self.statuses.clear_active_on_command_finished(&mut status_effects);
                    }
                }
                VtEvent::ProgramStatus(update) => {
                    status_effects.clear();
                    self.statuses.ingest_update_deferred(update, at_ms, &mut status_effects);
                }
                VtEvent::Bell
                | VtEvent::Clipboard { .. }
                | VtEvent::Notification { .. }
                | VtEvent::Progress { .. }
                | VtEvent::SyncOutput(_)
                | VtEvent::EpochChanged
                | VtEvent::DeviceResponse(_) => {}
            }
        }
        status_effects.clear();
        self.statuses.flush_descendant_apps(&mut status_effects);
        if marked {
            self.vt.retain_anchors(&self.marks.anchors());
        }
        fed
    }

    /// Finishes a replay begun by [`Self::replaying`] or [`Self::restore_replaying`]: settles
    /// statuses, atomically transitions marks/statuses into live mode when `finish` is
    /// [`ReplayFinish::Live`], announces the title, directory and statuses when asked to, keeps the epoch past
    /// the one replaced, forces a full sync on every view, refreshes every search watch, marks
    /// views dirty, and re-evaluates pending waiters.
    pub fn finish_replay(&mut self, replay: Replay, finish: ReplayFinish, effects: &mut Vec<SessionEffect>) {
        let _ = self.vt.take_dirty_viewport();
        self.statuses.finish_replay_verification();

        if let ReplayFinish::Live { mode, now } = finish {
            self.prepare_for_live_after_restore(mode, now);
        }

        if replay.emit_status_events {
            self.unsent.title |= self.title != replay.prev_title;
            self.unsent.cwd |= self.marks.last_cwd() != replay.prev_cwd.as_deref();
            self.unsent.statuses.extend(self.statuses.ids().map(String::from));
            self.send_unsent(None, effects);
        }

        // Guarantee monotonic epoch even if `fresh_vt` started below `min_epoch`.
        self.vt.ensure_min_epoch(replay.min_epoch);

        for view in self.views.values_mut() {
            view.needs_full_sync = true;
            view.dirty_rows.clear();
            view.scroll_delta = 0;
        }

        if !self.searches.is_empty() {
            if let Some(tid) = self.search_flush_timer.take() {
                self.timers.cancel(tid);
            }
            for watch in self.searches.values_mut() {
                watch.needs_full_refresh = true;
            }
            self.flush_searches(effects);
        }

        self.notify_views_dirty(effects);

        if !self.waiters.is_empty() {
            if self.marks.is_idle() {
                self.wake_waiters(|c| matches!(c, WaitCondition::Idle), effects);
            }
            if self.waiters.iter().any(|w| matches!(w.condition, WaitCondition::Text(_))) {
                let meta = self.vt.meta();
                self.check_text_waiters(meta.oldest_line(), meta.total_lines(), effects);
            }
        }
    }

    /// Returns the earliest pending timer deadline for this session (DEC 2026 hold, search flush, or wait timeout).
    pub fn next_deadline(&self) -> Option<TimestampMs> {
        self.timers.next_deadline()
    }

    /// Returns queued bytes waiting to be written to the PTY stdin.
    pub fn pty_write_len(&self) -> usize {
        self.pty_write_queue.len()
    }

    /// Copies up to `max_bytes` from the front of the PTY stdin queue without removing them.
    pub fn peek_pty_write(&self, max_bytes: usize, out: &mut Vec<u8>) {
        out.clear();
        out.extend(self.pty_write_queue.iter().take(max_bytes).copied());
    }

    /// Removes `count` bytes from the front of the PTY stdin queue after a successful non-blocking write.
    pub fn consume_pty_write(&mut self, count: usize) {
        let drop_n = count.min(self.pty_write_queue.len());
        self.pty_write_queue.drain(..drop_n);
    }

    /// Returns the active [`StreamAttachmentId`] for `key`, if currently attached.
    pub fn attachment_of(&self, key: StreamKey) -> Option<StreamAttachmentId> {
        self.subscribers.get(&key).map(|&(att, _)| att)
    }

    /// Attaches a stream to this session, recording its attachment ID, subscription flags, and optional initial viewport hint.
    pub fn attach_stream(
        &mut self,
        key: StreamKey,
        attachment_id: StreamAttachmentId,
        flags: SubFlags,
        initial_viewport: Option<ViewportHint>,
        effects: &mut Vec<SessionEffect>,
    ) {
        self.subscribers.insert(key, (attachment_id, flags));
        if flags.contains(SubFlags::EVENTS) {
            // `Attached` tells this client of every status in the table, sent before or not.
            self.announced_statuses.extend(self.statuses.ids().map(String::from));
        }
        if flags.contains(SubFlags::VIEW) {
            self.views.insert(key, ViewSubscriber::new());
            if let Some(hint) = initial_viewport {
                self.viewport_seq += 1;
                self.viewports.insert(key, (hint, self.viewport_seq));
                self.recompute_viewport_geometry(effects);
            }
            self.notify_views_dirty(effects);
        }
    }

    /// Detaches a stream, cleaning up its view state, viewport hint, manual pause, and active search watch.
    pub fn detach_stream(&mut self, key: StreamKey, effects: &mut Vec<SessionEffect>) {
        self.subscribers.remove(&key);
        self.views.remove(&key);
        if self.views.is_empty() {
            if let Some(tid) = self.sync_hold.take() {
                self.timers.cancel(tid);
            }
            self.sync_hold_started = None;
        }
        self.held_buttons.remove(&key);
        self.searches.remove(&key);
        if self.searches.is_empty()
            && let Some(tid) = self.search_flush_timer.take()
        {
            self.timers.cancel(tid);
        }
        if self.manual_pauses.remove(&key) && self.manual_pauses.is_empty() {
            effects.push(SessionEffect::SetPtyPaused(false));
        }
        if self.viewports.remove(&key).is_some() {
            self.recompute_viewport_geometry(effects);
        }
    }

    /// Removes all waiters owned by `conn` when `conn` disconnects.
    pub fn cancel_waiters_for_conn(&mut self, conn: ConnId) {
        let mut kept = Vec::new();
        for w in self.waiters.drain(..) {
            if w.conn == conn {
                self.timers.cancel(w.timer);
            } else {
                kept.push(w);
            }
        }
        self.waiters = kept;
        self.cancel_orphaned_text_wait_flush();
    }

    fn schedule_search_flush(&mut self) {
        self.search_flush_timer.get_or_insert_with(|| {
            self.timers.schedule(self.now.saturating_add(SEARCH_COALESCE_MS), SessionTimer::SearchFlush)
        });
    }

    fn schedule_text_wait_flush(&mut self, now: TimestampMs) {
        self.text_wait_flush_timer.get_or_insert_with(|| {
            self.timers.schedule(now.saturating_add(SEARCH_COALESCE_MS), SessionTimer::TextWaitFlush)
        });
    }

    /// Finish a deferred scan before the current screen or a text waiter goes away.
    fn flush_deferred_text_waiters(&mut self, effects: &mut Vec<SessionEffect>) {
        if let Some(tid) = self.text_wait_flush_timer.take() {
            self.timers.cancel(tid);
            let meta = self.vt.meta();
            self.check_text_waiters(meta.oldest_line(), meta.total_lines(), effects);
        }
    }

    fn cancel_orphaned_text_wait_flush(&mut self) {
        if !self.waiters.iter().any(|w| matches!(w.condition, WaitCondition::Text(_)))
            && let Some(tid) = self.text_wait_flush_timer.take()
        {
            self.timers.cancel(tid);
        }
    }

    /// Registers a reactive, event-driven `Wait` request (zero polling).
    pub fn register_wait(
        &mut self,
        conn: ConnId,
        req_id: RequestId,
        condition: WaitCondition,
        timeout_ms: u32,
        now: TimestampMs,
        effects: &mut Vec<SessionEffect>,
    ) {
        if self.is_wait_met(&condition) {
            effects.push(SessionEffect::Send {
                conn,
                stream_id: StreamId::CONTROL,
                attachment: None,
                req_id,
                priority: OutboundPriority::Control,
                msg: BrokerMsg::Waited { outcome: WaitOutcome::Met },
            });
            return;
        }
        if !self.alive {
            effects.push(SessionEffect::Send {
                conn,
                stream_id: StreamId::CONTROL,
                attachment: None,
                req_id,
                priority: OutboundPriority::Control,
                msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited },
            });
            return;
        }
        if self.waiters.len() >= MAX_WAITERS_PER_SESSION {
            send_stream_error(
                conn,
                StreamId::CONTROL,
                None,
                req_id,
                ErrorCode::ResourceLimit,
                "too many concurrent waiters on session",
                effects,
            );
            return;
        }
        let deadline = now.saturating_add(u64::from(timeout_ms));
        let timer = self.timers.schedule(deadline, SessionTimer::WaitTimeout);
        self.waiters.push(Waiter { conn, req_id, condition, timer });
    }

    /// Feeds raw PTY output bytes into the VT engine, dispatching side effects, marks, status,
    /// incremental search dirtying, reactive waiters, and view dirty bitsets.
    pub fn on_pty_output(&mut self, bytes: &[u8], now: TimestampMs, wall: WallMs, effects: &mut Vec<SessionEffect>) {
        if bytes.is_empty() {
            return;
        }
        self.on_vt_feed_with(now, wall, effects, |vt, vt_events| vt.feed(bytes, vt_events));
    }

    /// Runs a custom VT feed closure (such as `feed_until_apc` or inline Kitty body chunks) and
    /// applies the exact same dirty-viewport, event, mark, search, and wait transitions as
    /// [`Self::on_pty_output`].
    pub fn on_vt_feed_with<R>(
        &mut self,
        now: TimestampMs,
        wall: WallMs,
        effects: &mut Vec<SessionEffect>,
        feed: impl FnOnce(&mut V, &mut Vec<VtEvent>) -> R,
    ) -> R {
        self.now = now;
        if self.fed_free.is_some_and(|at| at != now) {
            // The views could be sent since, so the next hold's time counts from its own start. One that took
            // nothing is behind for its own reasons, not for a hold.
            self.sync_hold_started = None;
        }
        let before_meta = self.vt.meta();
        let mut vt_events = Vec::new();
        let result = feed(&mut self.vt, &mut vt_events);

        let after_meta = self.vt.meta();
        self.current_size = after_meta.size;
        let dirty = self.vt.take_dirty_viewport();
        let epoch_changed = after_meta.epoch != before_meta.epoch;

        // Propagate viewport dirty bitsets to every attached SUB_VIEW subscriber.
        for view in self.views.values_mut() {
            view.apply_dirty(after_meta.epoch, after_meta.size.rows.get(), &dirty);
        }

        // Process VT side-effect events in stream order, coalescing VerifyForeground per status ID.
        let mut marked = false;
        let mut pending_verify: BTreeMap<String, (u64, String)> = BTreeMap::new();
        // State-replacing events are held for the length of this feed and only the latest of each
        // is sent (`UnsentState`); bursty ones are rate- and byte-limited (`BurstLimiter`).
        for ev in vt_events {
            match ev {
                VtEvent::Title(raw) => {
                    self.title = truncate_utf8(&raw, MAX_EVENT_STRING_BYTES);
                    self.unsent.title = true;
                }
                VtEvent::Bell => {
                    if self.admit_burst(BurstKind::Bell, 32, now) {
                        self.broadcast_event(BrokerMsg::Bell, effects);
                    }
                }
                VtEvent::Clipboard { selection, data } => {
                    let selection = truncate_utf8(&selection, MAX_EVENT_STRING_BYTES);
                    let data = truncate_utf8(&data, MAX_STRING_BYTES);
                    let msg = BrokerMsg::Clipboard { selection, data };
                    if self.admit_burst(BurstKind::Clipboard, crate::broker::estimate_encoded_bytes(&msg), now) {
                        self.broadcast_event(msg, effects);
                    }
                }
                VtEvent::Notification { title, body } => {
                    let title = truncate_utf8(&title, MAX_EVENT_STRING_BYTES);
                    let body = truncate_utf8(&body, MAX_EVENT_STRING_BYTES);
                    let msg = BrokerMsg::Notification { title, body };
                    if self.admit_burst(BurstKind::Notification, crate::broker::estimate_encoded_bytes(&msg), now) {
                        self.broadcast_event(msg, effects);
                    }
                }
                VtEvent::Progress { state, percent } => {
                    self.unsent.progress = Some((state, normalize_progress(state, percent)));
                }
                VtEvent::Cwd(raw) => {
                    self.unsent.cwd |= self.marks.on_cwd(&raw).is_some();
                }
                VtEvent::SyncOutput(true) => {
                    if !self.views.is_empty() {
                        let start = *self.sync_hold_started.get_or_insert(now);
                        let deadline = start.saturating_add(SYNC_HOLD_MAX_MS);
                        if self.sync_hold.is_none() && now < deadline {
                            let timer = self.timers.schedule(deadline, SessionTimer::SyncHold);
                            self.sync_hold = Some(timer);
                        }
                    }
                }
                VtEvent::SyncOutput(false) => {
                    if let Some(timer) = self.sync_hold.take() {
                        self.timers.cancel(timer);
                    }
                }
                // A command's places move with their text, so a new epoch takes nothing from them.
                VtEvent::EpochChanged => {}
                VtEvent::Reset => {
                    self.unsent.title |= !self.title.is_empty();
                    self.title.clear();
                    let mut mark_effects = Vec::new();
                    self.unsent.cwd |= self.marks.on_reset(wall, &mut mark_effects);
                    self.apply_mark_effects(mark_effects, Some(&mut pending_verify), Some(now), effects);
                }
                VtEvent::Osc133 { payload, at } => {
                    marked = true;
                    let mut mark_effects = Vec::new();
                    self.marks.on_osc133(&payload, at, wall, &mut mark_effects);
                    self.apply_mark_effects(mark_effects, Some(&mut pending_verify), Some(now), effects);
                }
                VtEvent::Osc633 { payload, at } => {
                    marked = true;
                    let mut mark_effects = Vec::new();
                    self.marks.on_osc633(&payload, at, wall, &mut mark_effects);
                    self.apply_mark_effects(mark_effects, Some(&mut pending_verify), Some(now), effects);
                }
                VtEvent::ProgramStatus(update) => {
                    let mut status_effects = Vec::new();
                    self.statuses.ingest_update_deferred(update, wall, &mut status_effects);
                    self.apply_status_effects(status_effects, Some(&mut pending_verify), effects);
                }
                VtEvent::DeviceResponse(reply) => {
                    let _ = self.enqueue_device_response(&reply, effects);
                }
            }
        }
        let mut deferred_status = Vec::new();
        self.statuses.flush_descendant_apps(&mut deferred_status);
        self.apply_status_effects(deferred_status, Some(&mut pending_verify), effects);
        self.send_unsent(Some(now), effects);
        self.fed_free = self.sync_hold.is_none().then_some(now);
        if marked {
            self.vt.retain_anchors(&self.marks.anchors());
        }
        for (id, (changed, app)) in pending_verify {
            effects.push(SessionEffect::VerifyForeground { id, changed, app });
        }

        // Compute the absolute dirty line range for incremental SearchWatch & WaitCondition::Text.
        let oldest_line = after_meta.oldest_line();
        let total_lines = after_meta.total_lines();
        let dirty_abs_range = compute_dirty_abs_range(&before_meta, &after_meta, &dirty);

        if !self.searches.is_empty() {
            let mut need_timer = false;
            for watch in self.searches.values_mut() {
                if watch.epoch != after_meta.epoch {
                    watch.needs_full_refresh = true;
                    need_timer = true;
                } else if oldest_line > watch.last_oldest_line || dirty_abs_range.is_some() {
                    // A new match can cross a hard break in either direction. Expanding the
                    // edited logical line and previously known matches would miss it.
                    if watch.was_truncated || watch.query.contains('\n') {
                        watch.needs_full_refresh = true;
                    } else if let Some((from, to)) = dirty_abs_range {
                        watch.dirty_range = Some(match watch.dirty_range {
                            None => (from, to),
                            Some((a, b)) => (a.min(from), b.max(to)),
                        });
                    }
                    need_timer = true;
                }
            }
            if need_timer {
                self.schedule_search_flush();
            }
        }

        // Evaluate reactive WaitCondition::Text waiters with bounded row margins so a single
        // giant soft-wrapped logical line or rapid epoch toggles cannot trigger O(scrollback) scans
        // on every PTY read.
        if let Some((max_needle_bytes, max_needle_newlines)) = self.text_waiter_bounds() {
            let cols = u64::from(after_meta.size.cols.get()).max(1);
            let wrap_margin = (max_needle_bytes as u64).saturating_mul(2).div_ceil(cols).saturating_add(1);
            let total_margin = wrap_margin.saturating_add(max_needle_newlines);
            if epoch_changed {
                if total_lines.saturating_sub(oldest_line) > TEXT_SCAN_CHUNK_LINES {
                    let active_from = after_meta.first_active_line.saturating_sub(total_margin).max(oldest_line);
                    self.check_text_waiters(active_from, total_lines, effects);
                    if self.text_waiter_bounds().is_some() {
                        self.schedule_text_wait_flush(now);
                    }
                } else {
                    if let Some(tid) = self.text_wait_flush_timer.take() {
                        self.timers.cancel(tid);
                    }
                    self.check_text_waiters(oldest_line, total_lines, effects);
                }
            } else if let Some((from, to)) = dirty_abs_range {
                let single_line = max_needle_newlines == 0;
                let (before, left_breaks) = self.text_wait_margin((oldest_line..from).rev(), total_margin, single_line);
                let (after, right_breaks) =
                    self.text_wait_margin((to..total_lines).map(|r| r - 1), total_margin, single_line);
                self.check_text_waiters(from - before, to + after, effects);
                // A distant nonblank can reveal a trailing newline. Arbitrarily many wrapped
                // spaces can disappear before a hard break, or become interior spaces when
                // more text arrives. Only a needle spanning the intervening hard breaks can
                // be affected by those spaces, even if the wraps are wholly inside a margin.
                if let Some(breaks) = left_breaks.into_iter().chain(right_breaks).min()
                    && self.waiters.iter().any(|w| match &w.condition {
                        WaitCondition::Text(n) => {
                            let newlines = if single_line { 0 } else { n.bytes().filter(|&b| b == b'\n').count() };
                            n.ends_with('\n') || (newlines >= breaks && (newlines > 0 || n.ends_with(' ')))
                        }
                        _ => false,
                    })
                {
                    self.schedule_text_wait_flush(now);
                }
            }
        }

        self.notify_views_dirty(effects);
        result
    }

    /// Enqueues a terminal-generated reply (such as a Kitty graphics refusal response) into the
    /// bounded PTY write queue, emitting [`SessionEffect::PtyWriteReady`] when accepted.
    pub fn enqueue_pty_reply(&mut self, reply: &[u8], effects: &mut Vec<SessionEffect>) {
        let _ = self.enqueue_device_response(reply, effects);
    }

    /// Applies an asynchronous OSC 7501 foreground-process verification result.
    ///
    /// Broadcasts are charged against [`MAX_EVENT_BYTES_PER_WINDOW`] via `now` so cross-turn root
    /// `app=` toggles cannot bypass the event byte budget through `fg_worker` replies.
    pub fn apply_status_confirmation(
        &mut self,
        id: &str,
        changed: u64,
        confirmed: apack_proto::types::Confirmed,
        now: TimestampMs,
        effects: &mut Vec<SessionEffect>,
    ) {
        let mut status_effects = Vec::new();
        let root_completed = self.statuses.apply_confirmation(id, changed, confirmed, &mut status_effects);
        self.apply_status_effects(status_effects, None, effects);
        self.send_unsent(Some(now), effects);
        if root_completed && let Some(state) = self.statuses.root_ready_for_wait() {
            self.wake_waiters(|c| matches!(c, WaitCondition::Status(states) if states.contains(&state)), effects);
        }
    }

    /// A shed push advanced our local watch but not the reader's. The next flush (at
    /// the latest, process exit) must replace its baseline before sending any deltas.
    pub fn retry_search_on_exit(&mut self, conn: ConnId, stream_id: StreamId) {
        if let Some(stream) = NonZeroStreamId::new(stream_id.raw())
            && let Some(watch) = self.searches.get_mut(&(conn, stream))
        {
            watch.needs_full_refresh = true;
        }
    }

    /// Handles session process termination: releases any sync hold, clears pending stdin bytes,
    /// finalizes running command, clears active OSC 7501 statuses, notifies `EVENTS` subscribers
    /// (`Exited`, listing `survivors`: processes of the session still running when a hang-up ended
    /// it, at most [`apack_proto::MAX_EXIT_SURVIVORS`]), and resolves every pending waiter.
    pub fn on_process_exit(
        &mut self,
        exit_code: Option<i32>,
        signal: Option<String>,
        survivors: Vec<SignalTarget>,
        wall: WallMs,
        effects: &mut Vec<SessionEffect>,
    ) {
        if !self.alive {
            return;
        }
        self.alive = false;
        self.pty_write_queue.clear();
        if let Some(tid) = self.sync_hold.take() {
            self.timers.cancel(tid);
        }
        self.flush_deferred_text_waiters(effects);
        if let Some(tid) = self.search_flush_timer.take() {
            self.timers.cancel(tid);
        }
        // A shed update can leave a dirty watch even after the timer fired.
        self.flush_searches(effects);
        self.sync_hold_started = None;

        // With `Exited` the broker sends every command once, for all streams to share. Those held here would
        // cost each stream its own copy of up to `MAX_COMMANDS` of them, all in one burst.
        self.unsent.commands.clear();
        let mut mark_effects = Vec::new();
        self.marks.on_session_exit(wall, &mut mark_effects);
        self.apply_mark_effects(mark_effects, None, None, effects);

        let mut status_effects = Vec::new();
        self.statuses.on_session_exit(&mut status_effects);
        self.apply_status_effects(status_effects, None, effects);
        // No later window comes, so what else the limiter holds is sent whatever it costs.
        self.send_unsent(None, effects);

        self.notify_views_dirty(effects);
        let mut survivors = survivors;
        survivors.truncate(apack_proto::MAX_EXIT_SURVIVORS);
        self.broadcast_event(BrokerMsg::Exited { exit_code, signal, survivors }, effects);
        self.resolve_waiters_on_exit(effects);
    }

    /// Notes whether the session's output is reaching its recording, telling `EVENTS` subscribers when
    /// that has changed.
    pub fn set_recording(&mut self, state: RecordingState, effects: &mut Vec<SessionEffect>) {
        if self.recording != state {
            self.recording = state;
            self.broadcast_event(BrokerMsg::Recording { state }, effects);
        }
    }

    /// Closes a rewound (recording-playback) session cleanly, cancelling timers and answering every
    /// pending `Wait` request (`WaitCondition::Exit` -> `Met`, others -> `Exited`) without emitting
    /// a synthetic process `BrokerMsg::Exited`.
    pub fn on_rewound_close(&mut self, effects: &mut Vec<SessionEffect>) {
        if !self.alive {
            return;
        }
        self.alive = false;
        self.pty_write_queue.clear();
        if let Some(tid) = self.sync_hold.take() {
            self.timers.cancel(tid);
        }
        if let Some(tid) = self.text_wait_flush_timer.take() {
            self.timers.cancel(tid);
        }
        self.sync_hold_started = None;
        self.resolve_waiters_on_exit(effects);
    }

    fn resolve_waiters_on_exit(&mut self, effects: &mut Vec<SessionEffect>) {
        for w in self.waiters.drain(..) {
            self.timers.cancel(w.timer);
            let outcome = match w.condition {
                WaitCondition::Exit => WaitOutcome::Met,
                _ => WaitOutcome::Exited,
            };
            effects.push(SessionEffect::Send {
                conn: w.conn,
                stream_id: StreamId::CONTROL,
                attachment: None,
                req_id: w.req_id,
                priority: OutboundPriority::Control,
                msg: BrokerMsg::Waited { outcome },
            });
        }
    }

    /// Fires all expired session timers at `now`.
    pub fn poll_timers(&mut self, now: TimestampMs, effects: &mut Vec<SessionEffect>) {
        self.now = now;
        let mut expired = Vec::new();
        self.timers.poll_expired(now, &mut expired);
        for (tid, timer) in expired {
            match timer {
                SessionTimer::SyncHold => {
                    if self.sync_hold == Some(tid) {
                        self.sync_hold = None;
                        self.notify_views_dirty(effects);
                    }
                }
                SessionTimer::SearchFlush => {
                    if self.search_flush_timer == Some(tid) {
                        self.search_flush_timer = None;
                        self.flush_searches(effects);
                    }
                }
                SessionTimer::TextWaitFlush => {
                    if self.text_wait_flush_timer == Some(tid) {
                        self.text_wait_flush_timer = None;
                        let meta = self.vt.meta();
                        self.check_text_waiters(meta.oldest_line(), meta.total_lines(), effects);
                    }
                }
                SessionTimer::WaitTimeout => {
                    // Flush any deferred Text waiter scan before declaring a Text
                    // waiter timed out (handles both earlier WaitTimeout deadlines and same-tick
                    // ties where WaitTimeout has a lower TimerId than TextWaitFlush).
                    if self.waiters.iter().any(|w| w.timer == tid && matches!(w.condition, WaitCondition::Text(_))) {
                        self.flush_deferred_text_waiters(effects);
                    }
                    if let Some(pos) = self.waiters.iter().position(|w| w.timer == tid) {
                        let w = self.waiters.remove(pos);
                        effects.push(SessionEffect::Send {
                            conn: w.conn,
                            stream_id: StreamId::CONTROL,
                            attachment: None,
                            req_id: w.req_id,
                            priority: OutboundPriority::Control,
                            msg: BrokerMsg::Waited { outcome: WaitOutcome::Timeout },
                        });
                        self.cancel_orphaned_text_wait_flush();
                    }
                }
                SessionTimer::Resend => {
                    if self.resend_timer == Some(tid) {
                        self.resend_timer = None;
                        self.send_unsent(Some(now), effects);
                    }
                }
            }
        }
    }

    /// Handles a per-session `ClientMsg` routed by `BrokerCore::DispatchToSession`.
    pub fn handle_stream_msg(
        &mut self,
        key: StreamKey,
        attachment_id: StreamAttachmentId,
        req_id: RequestId,
        msg: ClientMsg,
        effects: &mut Vec<SessionEffect>,
    ) {
        let (conn, stream_id) = key;
        let wire_stream = stream_id.as_stream_id();
        let Some(&(cur_att, flags)) = self.subscribers.get(&key) else {
            send_stream_error(
                conn,
                wire_stream,
                Some(attachment_id),
                req_id,
                ErrorCode::NoSuchStream,
                "stream not attached",
                effects,
            );
            return;
        };
        if cur_att != attachment_id {
            return;
        }
        let att = Some(attachment_id);
        match msg {
            ClientMsg::ViewportHint(hint) => {
                if !flags.contains(SubFlags::VIEW) {
                    send_stream_error(
                        conn,
                        wire_stream,
                        att,
                        req_id,
                        ErrorCode::Malformed,
                        "ViewportHint requires SUB_VIEW",
                        effects,
                    );
                    return;
                }
                self.viewport_seq += 1;
                self.viewports.insert(key, (hint, self.viewport_seq));
                self.recompute_viewport_geometry(effects);
            }
            ClientMsg::ExplicitResize { size, cell_px } => {
                if self.apply_resize(size, cell_px, effects) {
                    effects.push(SessionEffect::Send {
                        conn,
                        stream_id: wire_stream,
                        attachment: att,
                        req_id,
                        priority: OutboundPriority::Control,
                        msg: BrokerMsg::Ok,
                    });
                } else {
                    send_stream_error(
                        conn,
                        wire_stream,
                        att,
                        req_id,
                        ErrorCode::ResourceLimit,
                        "terminal resize failed",
                        effects,
                    );
                }
            }
            ClientMsg::SetCursorDefaults { shape, blinking } => {
                self.vt.set_cursor_defaults(shape, blinking);
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::Ok,
                });
                self.notify_views_dirty(effects);
            }
            ClientMsg::Key(input) => {
                let mut buf = Vec::new();
                self.vt.encode_key(&input, &mut buf);
                if self.enqueue_pty_bytes(&buf, effects).is_err() {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::Pty, "PTY write rejected", effects);
                }
            }
            ClientMsg::Text { text } => {
                if self.enqueue_pty_bytes(text.as_bytes(), effects).is_err() {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::Pty, "PTY write rejected", effects);
                }
            }
            ClientMsg::Pointer(input) => {
                let held = self.held_buttons.entry(key).or_insert(0);
                let mut buf = Vec::new();
                self.vt.encode_pointer(&input, held, &mut buf);
                if self.enqueue_pty_bytes(&buf, effects).is_err() {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::Pty, "PTY write rejected", effects);
                }
            }
            ClientMsg::Focus { focused } => {
                if !focused {
                    self.held_buttons.remove(&key);
                }
                let mut buf = Vec::new();
                self.vt.encode_focus(focused, &mut buf);
                let _ = self.enqueue_pty_bytes(&buf, effects);
            }
            ClientMsg::Paste { text, allow_unsafe } => match self.vt.encode_paste(&text, allow_unsafe) {
                PasteEncode::Unsafe => {
                    effects.push(SessionEffect::Send {
                        conn,
                        stream_id: wire_stream,
                        attachment: att,
                        req_id,
                        priority: OutboundPriority::Control,
                        msg: BrokerMsg::Pasted { outcome: PasteOutcome::Unsafe },
                    });
                }
                PasteEncode::Bytes(bytes) => {
                    if self.enqueue_pty_bytes(&bytes, effects).is_err() {
                        send_stream_error(
                            conn,
                            wire_stream,
                            att,
                            req_id,
                            ErrorCode::Pty,
                            "PTY write rejected",
                            effects,
                        );
                    } else {
                        effects.push(SessionEffect::Send {
                            conn,
                            stream_id: wire_stream,
                            attachment: att,
                            req_id,
                            priority: OutboundPriority::Control,
                            msg: BrokerMsg::Pasted { outcome: PasteOutcome::Pasted },
                        });
                    }
                }
            },
            ClientMsg::Write { data } => {
                if self.enqueue_pty_bytes(&data, effects).is_err() {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::Pty, "PTY write rejected", effects);
                }
            }
            ClientMsg::Pause => {
                let was_paused = !self.manual_pauses.is_empty();
                self.manual_pauses.insert(key);
                if !was_paused {
                    effects.push(SessionEffect::SetPtyPaused(true));
                }
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::Ok,
                });
            }
            ClientMsg::Resume => {
                if self.manual_pauses.remove(&key) && self.manual_pauses.is_empty() {
                    effects.push(SessionEffect::SetPtyPaused(false));
                }
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::Ok,
                });
            }
            ClientMsg::FetchRows { epoch, from_line, count } => {
                let meta = self.vt.meta();
                let cur_epoch = meta.epoch;
                if epoch != cur_epoch {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let req_count = count.min(MAX_ROWS_PER_FETCH);
                let req_end = from_line.saturating_add(u64::from(req_count));
                let start = from_line.max(meta.oldest_line());
                let effective_count = req_end.saturating_sub(start).min(u64::from(MAX_ROWS_PER_FETCH)) as u32;
                let max_rows_bytes = apack_proto::MAX_FRAME_PAYLOAD.saturating_sub(4_096);
                let mut rows = Vec::new();
                let stopped = if effective_count > 0 {
                    self.vt.extract_history_rows(start, effective_count, max_rows_bytes, &mut rows)
                } else {
                    false
                };
                // Enforce the wire frame payload cap as defense-in-depth for custom `VtEngine` impls.
                let cut = truncate_rows_to_budget(&mut rows, max_rows_bytes);
                // A view marks lines it was not sent as absent unless the reply says it stopped short.
                let truncated = stopped || cut;
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg: BrokerMsg::Rows { epoch: cur_epoch, rows, truncated },
                });
            }
            ClientMsg::WordAt { epoch, pos } => {
                if epoch != self.vt.meta().epoch {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let span = self.vt.word_at(pos, &self.word_delimiters);
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::SpanReply { span },
                });
            }
            ClientMsg::LineAt { epoch, line } => {
                if epoch != self.vt.meta().epoch {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let span = self.vt.line_at(line);
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::SpanReply { span },
                });
            }
            ClientMsg::TextOf { epoch, span } => {
                let meta = self.vt.meta();
                if epoch != meta.epoch {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let (text, next) =
                    clamp_span(span, &meta).map(|s| self.vt.text_page(s, MAX_STRING_BYTES)).unwrap_or_default();
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg: BrokerMsg::TextReply { text, next },
                });
            }
            ClientMsg::TextOfRect { epoch, span } => {
                let meta = self.vt.meta();
                if epoch != meta.epoch {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let (text, next) = clamp_rect_span(span, &meta)
                    .map(|s| self.vt.text_page_of_rect(s, MAX_STRING_BYTES))
                    .unwrap_or_default();
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg: BrokerMsg::TextReply { text, next },
                });
            }
            ClientMsg::SetSearch { query, case_sensitive } => {
                let meta = self.vt.meta();
                if query.is_empty() {
                    self.searches.remove(&key);
                    if self.searches.is_empty()
                        && let Some(tid) = self.search_flush_timer.take()
                    {
                        self.timers.cancel(tid);
                    }
                    effects.push(SessionEffect::Send {
                        conn,
                        stream_id: wire_stream,
                        attachment: att,
                        req_id,
                        priority: OutboundPriority::Bulk,
                        msg: BrokerMsg::SearchMatches { epoch: meta.epoch, matches: Vec::new(), truncated: false },
                    });
                    return;
                }
                if !self.searches.contains_key(&key) && self.searches.len() >= MAX_SEARCH_WATCHES_PER_SESSION {
                    send_stream_error(
                        conn,
                        wire_stream,
                        att,
                        req_id,
                        ErrorCode::ResourceLimit,
                        "too many search watches on session",
                        effects,
                    );
                    return;
                }
                let mut watch = SearchWatch::new(query, case_sensitive);
                let msg = watch.refresh(&self.vt, &meta);
                self.searches.insert(key, watch);
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg,
                });
            }
            ClientMsg::Commands => {
                // Deliver on the same FIFO `Event` lane as `CommandStarted` / `CommandFinished`
                // so every pre-snapshot event (including delayed pre-epoch or evicted-burst events)
                // arrives strictly before `CommandsReply` and every post-snapshot event arrives after.
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Event,
                    msg: BrokerMsg::CommandsReply { commands: self.commands() },
                });
            }
            ClientMsg::CommandOutput { command_id, from } => {
                let epoch = self.vt.meta().epoch;
                if from.is_some_and(|from| from.epoch != epoch) {
                    send_stream_error(conn, wire_stream, att, req_id, ErrorCode::StaleEpoch, "stale epoch", effects);
                    return;
                }
                let (text, next) = self.command_output_page(command_id, from.map(|from| from.pos)).unzip();
                let next = next.flatten().map(|pos| TextCursor { epoch, pos });
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg: BrokerMsg::CommandOutputReply { text, next },
                });
            }
            ClientMsg::Images => {
                let meta = self.vt.meta();
                let mut placements = self.vt.images();
                placements.truncate(MAX_IMAGE_PLACEMENTS);
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: wire_stream,
                    attachment: att,
                    req_id,
                    priority: OutboundPriority::Bulk,
                    msg: BrokerMsg::ImagesReply { images_gen: meta.images_gen, placements },
                });
            }
            ClientMsg::GetImageBlob { blob, offset, max_bytes } => {
                let max_bytes = max_bytes.clamp(1, BULK_CHUNK_BYTES as u32);
                effects.push(SessionEffect::FetchImageBlob {
                    conn,
                    stream_id,
                    attachment: attachment_id,
                    req_id,
                    blob,
                    offset,
                    max_bytes,
                });
            }
            _ => {}
        }
    }

    /// Marks view subscriber `key` as requiring a self-contained `full_sync` on its next published frame.
    pub fn mark_view_full_sync(&mut self, key: StreamKey) {
        if let Some(sub) = self.views.get_mut(&key) {
            sub.needs_full_sync = true;
        }
    }

    /// Atomically builds a differential (or full-sync) [`FrameUpdate`] for `key` and invokes `publish`.
    ///
    /// If `publish` returns `false` (subscriber out of credit or frame already pending), all dirty
    /// tracking for `key` is left completely untouched so no visual update is ever dropped.
    /// Returns `true` iff a frame was published and committed.
    pub fn try_publish_view(&mut self, key: StreamKey, publish: impl FnOnce(Box<FrameUpdate>) -> bool) -> bool {
        if self.is_sync_held() {
            return false;
        }
        let Some(sub) = self.views.get(&key) else {
            return false;
        };
        let meta = self.vt.meta();
        let gens = self.vt.generations();
        let full_sync = sub.needs_full_sync || sub.last_epoch != Some(meta.epoch);
        let palette_changed = full_sync || sub.last_palette_gen != gens.palette;
        let nothing_changed = !full_sync
            && sub.dirty_rows.is_empty()
            && sub.scroll_delta == 0
            && sub.last_first_active_line == meta.first_active_line
            && sub.last_scrollback_lines == meta.scrollback_lines
            && sub.last_cursor == Some(meta.cursor)
            && sub.last_modes == Some(meta.modes)
            && !palette_changed
            && sub.last_images_gen == meta.images_gen;
        if nothing_changed {
            self.sync_hold_started = None;
            return false;
        }

        let row_indices: Vec<u16> =
            if full_sync { (0..meta.size.rows.get()).collect() } else { sub.dirty_rows.iter().copied().collect() };
        let mut rows: Vec<PackedRow> = Vec::new();
        self.vt.extract_viewport_rows(&row_indices, &mut rows);
        let deferred_rows = budget_frame_rows(&mut rows, meta.first_active_line, FRAME_ROWS_BYTES);
        let mut frame = view_frame(meta, full_sync, sub.scroll_delta, rows);
        if palette_changed {
            frame.palette = Some(self.vt.palette_overrides());
        }

        if !publish(frame) {
            return false;
        }

        // Commit only after `publish` accepted the frame!
        if let Some(sub) = self.views.get_mut(&key) {
            sub.last_epoch = Some(meta.epoch);
            sub.last_first_active_line = meta.first_active_line;
            sub.last_scrollback_lines = meta.scrollback_lines;
            sub.last_palette_gen = gens.palette;
            sub.last_images_gen = meta.images_gen;
            sub.last_cursor = Some(meta.cursor);
            sub.last_modes = Some(meta.modes);
            sub.needs_full_sync = false;
            sub.dirty_rows.clear();
            for row_idx in deferred_rows {
                sub.dirty_rows.insert(row_idx);
            }
            sub.scroll_delta = 0;
        }
        // A view actually flushed outside a sync hold -> reset anti-starvation clock for future holds.
        self.sync_hold_started = None;
        true
    }

    /// Extract the final screen once. No live credit or dirty-row retry survives session removal,
    /// so the caller must deliver every part in order before exit. Only the first resets the view.
    pub fn final_view(&self) -> FinalView {
        let meta = self.vt.meta();
        let mut rows = Vec::new();
        self.vt.extract_viewport_rows(&(0..meta.size.rows.get()).collect::<Vec<_>>(), &mut rows);
        let mut frame = view_frame(meta, true, 0, rows);
        frame.palette = Some(self.vt.palette_overrides());
        FinalView::new(*frame)
    }

    /// Returns all currently attached `SUB_VIEW` `(StreamKey, StreamAttachmentId)` pairs.
    pub fn view_subscribers(&self) -> Vec<(StreamKey, StreamAttachmentId)> {
        self.views.keys().filter_map(|&k| self.subscribers.get(&k).map(|&(att, _)| (k, att))).collect()
    }

    fn notify_views_dirty(&self, effects: &mut Vec<SessionEffect>) {
        if !self.views.is_empty() && !self.is_sync_held() {
            effects.push(SessionEffect::ViewsDirty);
        }
    }

    fn enqueue_pty_bytes(&mut self, bytes: &[u8], effects: &mut Vec<SessionEffect>) -> Result<(), ()> {
        if !self.alive {
            return Err(());
        }
        if bytes.is_empty() {
            return Ok(());
        }
        let next = self.pty_write_queue.len().checked_add(bytes.len()).ok_or(())?;
        if next > self.max_pty_write_bytes {
            return Err(());
        }
        self.pty_write_queue.extend(bytes);
        effects.push(SessionEffect::PtyWriteReady);
        Ok(())
    }

    fn enqueue_device_response(&mut self, bytes: &[u8], effects: &mut Vec<SessionEffect>) -> Result<(), ()> {
        if !self.alive || bytes.is_empty() {
            return Ok(());
        }
        let dsr_cap = self.max_pty_write_bytes / 2;
        let next = self.pty_write_queue.len().checked_add(bytes.len()).ok_or(())?;
        if next > dsr_cap {
            return Err(());
        }
        self.pty_write_queue.extend(bytes);
        effects.push(SessionEffect::PtyWriteReady);
        Ok(())
    }

    fn recompute_viewport_geometry(&mut self, effects: &mut Vec<SessionEffect>) {
        if self.resize_policy == ResizePolicy::ExplicitOverride {
            return;
        }
        let visible: Vec<&(ViewportHint, u64)> = self.viewports.values().filter(|(h, _)| h.visible).collect();
        if visible.is_empty() {
            return;
        }
        let (target_size, target_cell_px) = match self.resize_policy {
            ResizePolicy::LatestActive => {
                let best = visible
                    .iter()
                    .copied()
                    .filter(|(h, _)| h.focused)
                    .max_by_key(|(_, seq)| *seq)
                    .or_else(|| visible.iter().copied().max_by_key(|(_, seq)| *seq))
                    .expect("visible non-empty");
                (best.0.size, best.0.cell_px)
            }
            ResizePolicy::MinFit => {
                let min_cols = visible.iter().map(|(h, _)| h.size.cols.get()).min().expect("non-empty");
                let min_rows = visible.iter().map(|(h, _)| h.size.rows.get()).min().expect("non-empty");
                let latest_px = visible.iter().copied().max_by_key(|(_, seq)| *seq).expect("non-empty").0.cell_px;
                (GridSize::new(min_cols, min_rows).expect("valid min grid"), latest_px)
            }
            ResizePolicy::ExplicitOverride => return,
        };
        let _ = self.apply_resize(target_size, target_cell_px, effects);
    }

    fn apply_resize(&mut self, size: GridSize, cell_px: CellPx, effects: &mut Vec<SessionEffect>) -> bool {
        let grid_changed = size != self.current_size;
        if !grid_changed && cell_px == self.current_cell_px {
            return true;
        }
        if grid_changed {
            self.flush_deferred_text_waiters(effects);
        }
        let prev_epoch = self.vt.meta().epoch;
        let mut vt_events = Vec::new();
        if !self.vt.resize(size, cell_px, &mut vt_events) {
            return false;
        }
        self.current_size = size;
        self.current_cell_px = cell_px;
        for ev in vt_events {
            match ev {
                VtEvent::SyncOutput(false) => {
                    if let Some(tid) = self.sync_hold.take() {
                        self.timers.cancel(tid);
                    }
                    self.sync_hold_started = None;
                }
                VtEvent::DeviceResponse(reply) => {
                    let _ = self.enqueue_device_response(&reply, effects);
                }
                _ => {}
            }
        }
        let meta = self.vt.meta();
        let new_epoch = meta.epoch;
        let _ = self.vt.take_dirty_viewport();
        if grid_changed {
            // Reflow can change history, and clipping can expose a match that the next repaint
            // immediately erases. Check all remaining text waits together in bounded chunks.
            self.check_text_waiters(meta.oldest_line(), meta.total_lines(), effects);
        }
        if new_epoch != prev_epoch && !self.searches.is_empty() {
            for watch in self.searches.values_mut() {
                watch.needs_full_refresh = true;
            }
            // A window drag is many resizes, each of which can move every match: one search serves them all.
            self.schedule_search_flush();
        }
        for view in self.views.values_mut() {
            view.needs_full_sync = true;
            view.dirty_rows.clear();
            view.scroll_delta = 0;
        }
        effects.push(SessionEffect::ResizePty { size, cell_px });
        self.notify_views_dirty(effects);
        true
    }

    fn apply_mark_effects(
        &mut self,
        mark_effects: Vec<MarkEffect>,
        coalesce_verify: Option<&mut BTreeMap<String, (u64, String)>>,
        now: Option<TimestampMs>,
        effects: &mut Vec<SessionEffect>,
    ) {
        let mut idle_triggered = false;
        let mut command_finished = false;
        for me in mark_effects {
            match me {
                MarkEffect::CommandStarted(command) => self.command_changed(command, now, effects),
                MarkEffect::CommandFinished(command) => {
                    command_finished = true;
                    self.command_changed(command, now, effects);
                }
                MarkEffect::PromptArrived => {
                    idle_triggered = true;
                }
                MarkEffect::CwdChanged(_) => self.unsent.cwd = true,
            }
        }
        if command_finished {
            let mut st_fx = Vec::new();
            self.statuses.clear_active_on_command_finished(&mut st_fx);
            self.apply_status_effects(st_fx, coalesce_verify, effects);
        }
        if idle_triggered {
            self.wake_waiters(|c| matches!(c, WaitCondition::Idle), effects);
        }
    }

    fn apply_status_effects(
        &mut self,
        status_effects: Vec<StatusEffect>,
        mut coalesce_verify: Option<&mut BTreeMap<String, (u64, String)>>,
        effects: &mut Vec<SessionEffect>,
    ) {
        let mut root_updated = false;
        for se in status_effects {
            match se {
                StatusEffect::Updated(rec) => {
                    if rec.id.is_empty() {
                        root_updated = true;
                    }
                    if rec.app.is_none()
                        && let Some(map) = coalesce_verify.as_mut()
                    {
                        map.remove(&rec.id);
                    }
                    self.unsent.statuses.insert(rec.id);
                }
                StatusEffect::Cleared { id } => {
                    if let Some(map) = coalesce_verify.as_mut() {
                        map.remove(&id);
                    }
                    if self.announced_statuses.contains(&id) {
                        self.unsent.statuses.insert(id);
                    } else {
                        self.unsent.statuses.remove(&id);
                    }
                }
                StatusEffect::VerifyForeground { id, changed, app } => {
                    if let Some(map) = coalesce_verify.as_mut() {
                        map.insert(id, (changed, app));
                    } else {
                        effects.push(SessionEffect::VerifyForeground { id, changed, app });
                    }
                }
            }
        }
        if root_updated && let Some(state) = self.statuses.root_ready_for_wait() {
            self.wake_waiters(|c| matches!(c, WaitCondition::Status(states) if states.contains(&state)), effects);
        }
    }

    fn flush_searches(&mut self, effects: &mut Vec<SessionEffect>) {
        let meta = self.vt.meta();
        let (oldest, total_lines) = (meta.oldest_line(), meta.total_lines());
        for (&(conn, stream_id), watch) in &mut self.searches {
            let attachment = self.subscribers.get(&(conn, stream_id)).map(|&(att, _)| att);
            let mut push = |msg| {
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: stream_id.as_stream_id(),
                    attachment,
                    req_id: RequestId::PUSH,
                    priority: OutboundPriority::Bulk,
                    msg,
                });
            };
            if watch.needs_full_refresh || watch.epoch != meta.epoch {
                push(watch.refresh(&self.vt, &meta));
                continue;
            }
            let evicted_from = core::mem::replace(&mut watch.last_oldest_line, oldest);
            let evicted = (oldest > evicted_from).then(|| (evicted_from, oldest, Vec::new()));
            if evicted.is_some() {
                watch.evict_before(oldest);
            }
            let mut found = None;
            if let Some((from, to)) = watch.dirty_range.take() {
                let (mut lo, mut hi) = expand_to_logical_lines(&self.vt, from, to, oldest, total_lines);
                loop {
                    let span_lo = watch.earliest_spanning_into(lo);
                    if span_lo >= lo {
                        break;
                    }
                    (lo, hi) = expand_to_logical_lines(&self.vt, span_lo, hi, oldest, total_lines);
                }
                let (mut added, truncated) = search_capped(&self.vt, lo, hi, &watch.query, watch.case_sensitive);
                // Enforce apack-proto SearchDelta wire invariant strictly.
                added.retain(|s| s.start.line >= lo && s.end.line < hi);
                if !watch.try_apply_delta(lo, hi, &added, truncated) {
                    push(watch.refresh(&self.vt, &meta));
                    continue;
                }
                found = Some((lo, hi, added));
            }
            for (from_line, to_line, added) in evicted.into_iter().chain(found) {
                push(BrokerMsg::SearchDelta { epoch: meta.epoch, from_line, to_line, added, truncated: false });
            }
        }
    }

    fn is_wait_met(&self, cond: &WaitCondition) -> bool {
        match cond {
            WaitCondition::Idle => self.marks.is_idle(),
            WaitCondition::Text(needle) => {
                let meta = self.vt.meta();
                text_matches_in_range_chunked(
                    &self.vt,
                    meta.oldest_line(),
                    meta.total_lines(),
                    needle,
                    TEXT_SCAN_CHUNK_LINES,
                )
            }
            WaitCondition::Status(states) => self.statuses.root_ready_for_wait().is_some_and(|s| states.contains(&s)),
            WaitCondition::Exit => !self.alive,
        }
    }

    /// Walk row boundaries outwards from a dirty range. Return the number of rows to
    /// include and, if clipped, the hard breaks crossed to the first excluded row.
    fn text_wait_margin(
        &self,
        boundaries: impl Iterator<Item = u64>,
        limit: u64,
        single_line: bool,
    ) -> (u64, Option<usize>) {
        let mut rows = 0;
        let mut breaks = 0;
        for line in boundaries {
            if !self.vt.row_wraps(line) {
                breaks += 1;
                if single_line {
                    return (rows, Some(breaks));
                }
            }
            if rows == limit {
                return (rows, Some(breaks));
            }
            rows += 1;
        }
        (rows, None)
    }

    fn text_waiter_bounds(&self) -> Option<(usize, u64)> {
        let mut any = false;
        let mut max_bytes = 0usize;
        let mut max_newlines = 0u64;
        for w in &self.waiters {
            if let WaitCondition::Text(needle) = &w.condition {
                any = true;
                max_bytes = max_bytes.max(needle.len());
                let newlines = needle.as_bytes().iter().filter(|&&b| b == b'\n').count() as u64;
                max_newlines = max_newlines.max(newlines);
            }
        }
        any.then_some((max_bytes, max_newlines))
    }

    /// Checks all text waiters in one pass over the formatted lines `[from_line, to_line)`.
    fn check_text_waiters(&mut self, from_line: u64, to_line: u64, effects: &mut Vec<SessionEffect>) {
        let needles: Vec<&str> = self
            .waiters
            .iter()
            .filter_map(|w| match &w.condition {
                WaitCondition::Text(needle) => Some(needle.as_str()),
                _ => None,
            })
            .collect();
        if needles.is_empty() {
            return;
        }
        let found = needles_in_lines(&self.vt, from_line, to_line, &needles, TEXT_SCAN_CHUNK_LINES);
        let mut found = found.into_iter();
        let mut kept = Vec::new();
        for w in self.waiters.drain(..) {
            let matched = matches!(w.condition, WaitCondition::Text(_)) && found.next().unwrap_or(false);
            if matched {
                self.timers.cancel(w.timer);
                effects.push(SessionEffect::Send {
                    conn: w.conn,
                    stream_id: StreamId::CONTROL,
                    attachment: None,
                    req_id: w.req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::Waited { outcome: WaitOutcome::Met },
                });
            } else {
                kept.push(w);
            }
        }
        self.waiters = kept;
        self.cancel_orphaned_text_wait_flush();
    }

    fn wake_waiters(&mut self, predicate: impl Fn(&WaitCondition) -> bool, effects: &mut Vec<SessionEffect>) {
        let mut kept = Vec::new();
        for w in self.waiters.drain(..) {
            if predicate(&w.condition) {
                self.timers.cancel(w.timer);
                effects.push(SessionEffect::Send {
                    conn: w.conn,
                    stream_id: StreamId::CONTROL,
                    attachment: None,
                    req_id: w.req_id,
                    priority: OutboundPriority::Control,
                    msg: BrokerMsg::Waited { outcome: WaitOutcome::Met },
                });
            } else {
                kept.push(w);
            }
        }
        self.waiters = kept;
    }

    /// A page of what a command printed, and where the next one starts: from the line its output began on, or
    /// `from`, to the cell before the place it ended, which is where the shell draws its next prompt, or to the
    /// end of the screen while it has no end.
    ///
    /// `None` when the command is not kept, or when either place has left the history or is on the
    /// screen that is not showing.
    pub(crate) fn command_output_page(
        &self,
        command_id: u64,
        from: Option<CellPos>,
    ) -> Option<(String, Option<CellPos>)> {
        let command = self.marks.find_command(command_id)?;
        let meta = self.vt.meta();
        // The place it began may leave the history while a client still reads the pages after it.
        let began = self.vt.anchor_pos(command.output?);
        let start = match (began.map(|at| CellPos { line: at.line, col: 0 }), from) {
            (Some(first), Some(from)) => from.max(first),
            (None, Some(from)) if from.line >= meta.oldest_line() => from,
            (first, _) => first?,
        };
        let last_col = meta.size.cols.get() - 1;
        let to = match command.end {
            None => CellPos { line: meta.total_lines().saturating_sub(1), col: last_col },
            Some(end) => {
                let end = self.vt.anchor_pos(end)?;
                if began.is_some_and(|began| (end.line, end.col) <= (began.line, began.col)) {
                    return Some(Default::default());
                }
                match end.col {
                    0 => CellPos { line: end.line.checked_sub(1)?, col: last_col },
                    past => CellPos { line: end.line, col: (past - 1).min(last_col) },
                }
            }
        };
        Some(
            clamp_span(CellSpan { start, end: to }, &meta)
                .map(|s| self.vt.text_page(s, MAX_STRING_BYTES))
                .unwrap_or_default(),
        )
    }

    /// Returns all currently live OSC 7501 status entries awaiting foreground confirmation
    /// (`<= MAX_STATUSES`).
    pub fn pending_fg_verifications(&self) -> Vec<(String, u64, String)> {
        self.statuses.pending_fg_verifications()
    }

    /// Admits one bursty event of `kind` and estimated wire `bytes` at `now`, counting it in
    /// [`Self::dropped_events`] if refused.
    fn admit_burst(&mut self, kind: BurstKind, bytes: usize, now: TimestampMs) -> bool {
        let admitted = self.bursts.admit(kind, bytes, now);
        if !admitted {
            self.dropped_events = self.dropped_events.saturating_add(1);
        }
        admitted
    }

    /// Tells clients of a change to `command` (`now`; `None` once no limit applies). Only what is claimed is
    /// limited, and while one command waits for the next window every later one waits behind it, so
    /// clients hear of them in the order they ran.
    fn command_changed(&mut self, command: TrackedCommand, now: Option<TimestampMs>, effects: &mut Vec<SessionEffect>) {
        let id = command.record.id;
        let msg = self.command_event(command);
        let claimed = matches!(self.marks.mode(), MarksMode::Claimed);
        let limit = now.filter(|_| claimed);
        if self.unsent.commands.is_empty()
            && limit.is_none_or(|now| self.bursts.admit_unvouched_cmd(crate::broker::estimate_encoded_bytes(&msg), now))
        {
            self.broadcast_event(msg, effects);
        } else {
            self.unsent.hold_command(id);
        }
    }

    fn command_event(&self, command: TrackedCommand) -> BrokerMsg {
        let record = Box::new(command.resolve(|anchor| self.vt.anchor_pos(anchor)));
        match record.outcome {
            CommandOutcome::Running => BrokerMsg::CommandStarted(record),
            _ => BrokerMsg::CommandFinished(record),
        }
    }

    /// Sends the current value of everything in [`UnsentState`], as far as the limiter admits it (`now`;
    /// `None` once no limit applies), and has the rest sent when the limiter's window ends.
    fn send_unsent(&mut self, now: Option<TimestampMs>, effects: &mut Vec<SessionEffect>) {
        if self.unsent.title {
            self.unsent.title = !self.send_state(BrokerMsg::Title { title: self.title.clone() }, now, effects);
        }
        if self.unsent.cwd {
            let cwd = String::from(self.marks.last_cwd().unwrap_or_default());
            self.unsent.cwd = !self.send_state(BrokerMsg::CwdChanged { cwd }, now, effects);
        }
        if let Some((state, percent)) = self.unsent.progress
            && self.send_state(BrokerMsg::Progress { state, percent }, now, effects)
        {
            self.unsent.progress = None;
        }
        self.send_unsent_statuses(now, effects);
        self.send_unsent_commands(now, effects);

        if self.unsent.is_empty() {
            if let Some(tid) = self.resend_timer.take() {
                self.timers.cancel(tid);
            }
        } else if self.resend_timer.is_none() {
            let window_end = self.bursts.window_end().expect("only a limiter that has a window refuses");
            self.resend_timer = Some(self.timers.schedule(window_end, SessionTimer::Resend));
        }
    }

    fn send_unsent_statuses(&mut self, now: Option<TimestampMs>, effects: &mut Vec<SessionEffect>) {
        for id in core::mem::take(&mut self.unsent.statuses) {
            match self.statuses.get(&id) {
                // Never held back: an admitted update that was larger than this told clients of the id, and
                // the ids they know of stay those of the table.
                None => {
                    self.announced_statuses.remove(&id);
                    self.broadcast_event(BrokerMsg::ProgramStatusCleared { id }, effects);
                }
                Some(rec) => {
                    let msg = BrokerMsg::ProgramStatus(Box::new(rec.clone()));
                    if self.send_state(msg, now, effects) {
                        self.announced_statuses.insert(id);
                    } else {
                        self.unsent.statuses.insert(id);
                    }
                }
            }
        }
    }

    fn send_unsent_commands(&mut self, now: Option<TimestampMs>, effects: &mut Vec<SessionEffect>) {
        while let Some(&id) = self.unsent.commands.first() {
            // A command the session has let go of has left the clients' lists too, behind the newer ones.
            if let Some(command) = self.marks.find_command(id) {
                let msg = self.command_event(command.clone());
                let bytes = crate::broker::estimate_encoded_bytes(&msg);
                if now.is_some_and(|now| !self.bursts.admit_unvouched_cmd(bytes, now)) {
                    return;
                }
                self.broadcast_event(msg, effects);
            }
            self.unsent.commands.pop_first();
        }
    }

    /// Broadcasts a state-replacing `msg` if the limiter admits it, answering whether it did.
    fn send_state(&mut self, msg: BrokerMsg, now: Option<TimestampMs>, effects: &mut Vec<SessionEffect>) -> bool {
        let bytes = crate::broker::estimate_encoded_bytes(&msg);
        let admitted = now.is_none_or(|now| self.bursts.admit_event_bytes(bytes, now));
        if admitted {
            self.broadcast_event(msg, effects);
        }
        admitted
    }

    /// Sends `msg` to every `SUB_EVENTS` subscriber.
    fn broadcast_event(&self, msg: BrokerMsg, effects: &mut Vec<SessionEffect>) {
        for (&(conn, stream_id), &(att, flags)) in &self.subscribers {
            if flags.contains(SubFlags::EVENTS) {
                effects.push(SessionEffect::Send {
                    conn,
                    stream_id: stream_id.as_stream_id(),
                    attachment: Some(att),
                    req_id: RequestId::PUSH,
                    priority: OutboundPriority::Event,
                    msg: msg.clone(),
                });
            }
        }
    }
}

/// Widens `[from, to)` to whole logical lines. A row that wraps onto the next says so whatever it holds, while
/// [`VtEngine::line_at`] may leave blank rows at either end of a logical line out.
pub(crate) fn expand_to_logical_lines<V: VtEngine>(
    vt: &V,
    from: u64,
    to: u64,
    oldest: u64,
    total_lines: u64,
) -> (u64, u64) {
    let mut lo = from.max(oldest).min(total_lines);
    let mut hi = to.max(lo).min(total_lines);
    if lo < hi {
        while lo > oldest && vt.row_wraps(lo - 1) {
            lo -= 1;
        }
        while hi < total_lines && vt.row_wraps(hi - 1) {
            hi += 1;
        }
    }
    (lo, hi)
}

/// Lines of text read per chunk when scanning lines for waited-for text.
const TEXT_SCAN_CHUNK_LINES: u64 = 128;

/// Registration uses the same substring test as subsequent dirty scans. A search
/// selection can cover extra spaces or an entire grapheme at the edge of a match.
pub(crate) fn text_matches_in_range_chunked<V: VtEngine>(
    vt: &V,
    from_line: u64,
    to_line: u64,
    needle: &str,
    chunk_lines: u64,
) -> bool {
    needles_in_lines(vt, from_line, to_line, &[needle], chunk_lines)[0]
}

/// Which of `needles` appear in the text of lines `[from_line, to_line)`, read once for all of them.
///
/// Streams bounded row chunks in O(lines) with a rolling tail carry of the longest needle (less one
/// byte), so a needle split across soft-wrapped lines or a chunk boundary is still found, with
/// bounded memory. An empty needle is never found.
pub(crate) fn needles_in_lines<V: VtEngine>(
    vt: &V,
    from_line: u64,
    to_line: u64,
    needles: &[&str],
    chunk_lines: u64,
) -> Vec<bool> {
    let mut found = vec![false; needles.len()];
    if from_line >= to_line || needles.iter().all(|n| n.is_empty()) {
        return found;
    }
    let longest = needles.iter().map(|n| n.len()).max().unwrap_or(0);
    let keep = longest.saturating_sub(1);
    let mut combined = String::new();
    vt.visit_text(from_line, to_line, chunk_lines, &mut |newlines, spaces, chunk| {
        // No needle can distinguish a longer run of identical bytes. Keep the formatted
        // boundary without allocating a scrollback-sized string of blank rows.
        combined.extend(core::iter::repeat_n('\n', newlines.min(longest)));
        combined.extend(core::iter::repeat_n(' ', spaces.min(longest)));
        combined.push_str(chunk);
        for (hit, needle) in found.iter_mut().zip(needles) {
            *hit = *hit || (!needle.is_empty() && combined.contains(needle));
        }
        let start = combined.ceil_char_boundary(combined.len().saturating_sub(keep));
        combined.drain(..start);
        !found.iter().all(|&hit| hit)
    });
    found
}

fn normalize_progress(state: ProgressState, percent: Option<u8>) -> Option<u8> {
    match state {
        ProgressState::None | ProgressState::Indeterminate => None,
        ProgressState::Running | ProgressState::Error | ProgressState::Paused => percent.map(|p| p.min(100)),
    }
}

pub(crate) fn clamp_rect_span(span: CellSpan, meta: &VtSnapshotMeta) -> Option<CellSpan> {
    let oldest = meta.oldest_line();
    let max_line = meta.total_lines().checked_sub(1)?;
    let max_col = meta.size.cols.get() - 1;
    let start_line = span.start.line.max(oldest);
    let end_line = span.end.line.min(max_line);
    let lo_col = span.start.col.min(span.end.col);
    let hi_col = span.start.col.max(span.end.col).min(max_col);
    if start_line > end_line || lo_col > max_col {
        return None;
    }
    Some(CellSpan { start: CellPos { line: start_line, col: lo_col }, end: CellPos { line: end_line, col: hi_col } })
}

pub(crate) fn estimate_packed_row_bytes(row: &PackedRow) -> usize {
    let mut w = apack_proto::codec::Writer::new();
    row.encode(&mut w);
    w.as_slice().len()
}

/// Progressively strips optional metadata (`pieces`, `links`, `styles`/`runs`, then UTF-8 text)
/// from a single oversized [`PackedRow`] so it encodes within `max_row_bytes` without ever dropping
/// row 0 and producing an empty `full_sync: true, rows: []` viewport wipe.
pub(crate) fn degrade_packed_row_to_budget(row: &mut PackedRow, max_row_bytes: usize) {
    // Enforce all structural wire bounds (`MAX_PACKED_ROW_TEXT_BYTES`, `MAX_PACKED_LINKS`,
    // `MAX_PACKED_ROW_LINK_BYTES`, run/style/piece invariants) first so row 0 is always
    // structurally decodable and within `MAX_TOTAL_PACKED_LINKS` before byte-budget clamping.
    row.sanitize_structural();
    if estimate_packed_row_bytes(row) <= max_row_bytes {
        return;
    }
    row.pieces.clear();
    row.flags &= !PackedRow::FLAG_HAS_PLACEHOLDER;
    if estimate_packed_row_bytes(row) <= max_row_bytes {
        return;
    }
    row.links.clear();
    for run in &mut row.runs {
        run.link_idx = 0;
    }
    if estimate_packed_row_bytes(row) <= max_row_bytes {
        return;
    }
    row.styles.clear();
    row.runs.clear();
    row.flags &= !PackedRow::FLAG_HAS_BLINK;
    let overflow = estimate_packed_row_bytes(row).saturating_sub(max_row_bytes);
    let keep = row.text.len().saturating_sub(overflow);
    row.text.truncate(row.text.floor_char_boundary(keep));
}

// Reserve room for the palette, frame metadata, and the sequence number assigned at send time.
const FRAME_ROWS_BYTES: usize = apack_proto::MAX_FRAME_PAYLOAD.saturating_sub(16_384);

fn view_frame(meta: VtSnapshotMeta, full_sync: bool, scroll_delta: i32, rows: Vec<PackedRow>) -> Box<FrameUpdate> {
    Box::new(FrameUpdate {
        seq: 0,
        epoch: meta.epoch,
        size: meta.size,
        first_active_line: meta.first_active_line,
        scrollback_lines: meta.scrollback_lines,
        scroll_delta: if full_sync { 0 } else { scroll_delta },
        cursor: meta.cursor,
        modes: meta.modes,
        palette: None,
        rows,
        images_gen: meta.images_gen,
        full_sync,
    })
}

fn frame_prefix_len(rows: &mut [PackedRow], max_rows_bytes: usize) -> usize {
    if let Some(first) = rows.first_mut() {
        degrade_packed_row_to_budget(first, max_rows_bytes.saturating_sub(32));
    }
    let mut used_bytes = 32usize;
    let mut used_links = 0usize;
    let mut keep_count = 0usize;
    for row in rows.iter() {
        let row_bytes = estimate_packed_row_bytes(row);
        let row_links = row.links.len();
        if keep_count > 0
            && (used_bytes.saturating_add(row_bytes) > max_rows_bytes
                || used_links.saturating_add(row_links) > apack_proto::MAX_TOTAL_PACKED_LINKS)
        {
            break;
        }
        used_bytes = used_bytes.saturating_add(row_bytes);
        used_links = used_links.saturating_add(row_links);
        keep_count += 1;
    }
    keep_count
}

pub(crate) fn budget_frame_rows(rows: &mut Vec<PackedRow>, first_active_line: u64, max_rows_bytes: usize) -> Vec<u16> {
    let keep_count = frame_prefix_len(rows, max_rows_bytes);
    let deferred: Vec<u16> = rows[keep_count..]
        .iter()
        .filter_map(|r| r.line.checked_sub(first_active_line).and_then(|d| u16::try_from(d).ok()))
        .collect();
    rows.truncate(keep_count);
    deferred
}

/// Keeps the longest prefix of `rows` that fits `max_rows_bytes` (always at least one row),
/// answering whether any row was dropped.
pub(crate) fn truncate_rows_to_budget(rows: &mut Vec<PackedRow>, max_rows_bytes: usize) -> bool {
    if let Some(first) = rows.first_mut() {
        degrade_packed_row_to_budget(first, max_rows_bytes.saturating_sub(32));
    }
    let mut used_bytes = 32usize;
    let mut used_links = 0usize;
    let mut keep_count = 0usize;
    for row in rows.iter() {
        let row_bytes = estimate_packed_row_bytes(row);
        let row_links = row.links.len();
        if keep_count > 0
            && (used_bytes.saturating_add(row_bytes) > max_rows_bytes
                || used_links.saturating_add(row_links) > apack_proto::MAX_TOTAL_PACKED_LINKS)
        {
            break;
        }
        used_bytes = used_bytes.saturating_add(row_bytes);
        used_links = used_links.saturating_add(row_links);
        keep_count += 1;
    }
    let cut = keep_count < rows.len();
    rows.truncate(keep_count);
    cut
}

fn clamp_span(span: CellSpan, meta: &VtSnapshotMeta) -> Option<CellSpan> {
    let oldest = meta.oldest_line();
    let max_line = meta.total_lines().checked_sub(1)?;
    span.clamp_linear(oldest, max_line, meta.size.cols.get())
}

fn compute_dirty_abs_range(
    before: &VtSnapshotMeta,
    after: &VtSnapshotMeta,
    dirty: &DirtyViewport,
) -> Option<(u64, u64)> {
    let oldest = after.oldest_line();
    let total_lines = after.total_lines();
    if dirty.full_dirty {
        // Within the same epoch, immutable scrollback lines `< before.first_active_line` cannot be
        // mutated by scrolling `>= rows` lines or `CSI 2J`: only scan from the earliest active line.
        let from = if before.epoch == after.epoch {
            before.first_active_line.min(after.first_active_line).max(oldest)
        } else {
            oldest
        };
        return Some((from, total_lines));
    }
    let mut range: Option<(u64, u64)> = None;
    if after.first_active_line > before.first_active_line {
        let from = before.first_active_line.max(oldest);
        range = Some((from, total_lines));
    }
    if dirty.scroll_delta != 0 {
        let from = after.first_active_line;
        range = Some(match range {
            None => (from, total_lines),
            Some((lo, hi)) => (lo.min(from), hi.max(total_lines)),
        });
    }
    let rows = after.size.rows.get();
    for &r in &dirty.dirty_rows {
        if r >= rows {
            continue;
        }
        let abs = after.first_active_line.saturating_add(u64::from(r));
        let end = abs.saturating_add(1);
        range = Some(match range {
            None => (abs, end),
            Some((lo, hi)) => (lo.min(abs), hi.max(end)),
        });
    }
    range
}

fn send_stream_error(
    conn: ConnId,
    stream_id: StreamId,
    attachment: Option<StreamAttachmentId>,
    req_id: RequestId,
    code: ErrorCode,
    message: &str,
    effects: &mut Vec<SessionEffect>,
) {
    effects.push(SessionEffect::Send {
        conn,
        stream_id,
        attachment,
        req_id,
        priority: OutboundPriority::Control,
        msg: BrokerMsg::Error { code, message: String::from(message) },
    });
}

#[cfg(test)]
mod dirty_range_tests {
    use super::*;

    fn meta(epoch: u64, first_active: u64, scrollback: u64) -> VtSnapshotMeta {
        VtSnapshotMeta {
            epoch,
            size: GridSize::new(80, 24).unwrap(),
            first_active_line: first_active,
            scrollback_lines: scrollback,
            cursor: CursorState {
                col: 0,
                row: 0,
                shape: apack_proto::types::CursorShape::Block,
                blinking: false,
                hidden: false,
            },
            modes: ViewModes::default(),
            images_gen: 0,
        }
    }

    #[test]
    fn audit_m6_same_epoch_full_dirty_scans_only_active_and_new_lines() {
        let before = meta(1, 50_000, 50_000);
        let after = meta(1, 50_030, 50_030);
        let dirty = DirtyViewport { full_dirty: true, scroll_delta: 0, dirty_rows: Vec::new() };
        assert_eq!(compute_dirty_abs_range(&before, &after, &dirty), Some((50_000, 50_054)));

        // Cross-epoch full_dirty (resize/alt-screen) still scans the full live range.
        let after_epoch = meta(2, 50_030, 50_030);
        assert_eq!(compute_dirty_abs_range(&before, &after_epoch, &dirty), Some((0, 50_054)));

        // Same-epoch scrollback shrink clamps down to `after.first_active_line.max(oldest)`.
        let after_shrink = meta(1, 40_000, 40_000);
        assert_eq!(compute_dirty_abs_range(&before, &after_shrink, &dirty), Some((40_000, 40_024)));
    }
}
