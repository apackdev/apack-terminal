//! Three-class flow control and strict-priority + WFQ outbound scheduler.
//!
//! - **Class A ([`FramePacer`]):** Byte-bounded BDP pacing (`max_frames` + `max_bytes` + RTT EWMA)
//!   for conflatable `SUB_VIEW` frames.
//! - **Class B ([`RawOutputFlow`]):** Per-stream `4 MiB` byte credit, `64 KiB` WFQ output chunking,
//!   UTF-8 boundary preservation with bounded `0..=3` byte debt for forward progress, and explicit
//!   `BACKPRESSURE_PTY` pause vs best-effort `OutputDropped` accounting.
//! - **Class C ([`OutboundQueue`]):** 5-tier priority scheduler (`Control > Frame > Event > Bulk WFQ > RawOutput WFQ`)
//!   with a hard `16 MiB` total byte cap per connection across all tiers.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::num::NonZeroUsize;

use apack_proto::BULK_CHUNK_BYTES;
use apack_proto::FRAME_HEADER_LEN;
use apack_proto::messages::{BrokerMsg, FrameUpdate};
use apack_proto::types::{CommandRecord, FrameCredit, RequestId, StreamId};

use crate::session::{FinalView, StreamAttachmentId};
use crate::time::TimestampMs;
use crate::{MAX_BDP_FRAME_BYTES, MAX_RAW_OUTPUT_CREDIT, MIN_BDP_FRAME_BYTES};

/// Error returned when a client violates a flow-control contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowError {
    /// `FrameAck.seq` regressed below the last ack, exceeded the last sent sequence, or was zero after frames were sent.
    InvalidAckSeq,
}

/// Error returned when pushing to an [`OutboundQueue`] or reserving in [`MemoryBudget`] would exceed the hard byte cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QueueOverflow;

/// Headroom reserved in [`MemoryBudget`] so `RawOutputFlow::pending_utf8` never starves outbound
/// framing overhead, `OutputDropped`/`Throttled` notices, or control replies.
pub const RAW_PENDING_BUDGET_HEADROOM: usize = 262_144;

/// Worst-case per-chunk wire framing overhead for a `BrokerMsg::Output` frame (`FRAME_HEADER_LEN`
/// + 1-byte tag + up to 3-byte varint length for `<= 64 KiB` chunks).
pub const RAW_CHUNK_OVERHEAD_BYTES: usize = apack_proto::FRAME_HEADER_LEN + 4;

/// Computes the conservative [`MemoryBudget`] charge for `raw_bytes` queued in `pending_utf8`,
/// including the wire framing overhead of every chunk emitted when drained or flushed.
pub(crate) fn pending_budget_bytes(raw_bytes: usize, max_chunk_bytes: usize) -> usize {
    if raw_bytes == 0 {
        return 0;
    }
    let min_full_chunk = max_chunk_bytes.saturating_sub(3).max(1);
    let max_chunks = raw_bytes.div_ceil(min_full_chunk);
    raw_bytes.saturating_add(max_chunks.saturating_mul(RAW_CHUNK_OVERHEAD_BYTES))
}

/// Single per-connection hard byte budget shared by [`OutboundQueue`] tiers and all attached
/// streams' [`RawOutputFlow`] pending UTF-8 buffers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryBudget {
    max_bytes: usize,
    used_bytes: usize,
}

impl MemoryBudget {
    /// Creates a new memory budget capped at `max_bytes`.
    pub const fn new(max_bytes: usize) -> Self {
        Self { max_bytes, used_bytes: 0 }
    }

    /// Maximum bytes allowed across all accounted buffers for this connection.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Bytes currently accounted against this budget.
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Remaining byte headroom before reaching `max_bytes`.
    pub const fn remaining_bytes(&self) -> usize {
        self.max_bytes.saturating_sub(self.used_bytes)
    }

    /// Headroom reserved in [`MemoryBudget`] so droppable buffers (`RawOutputFlow::pending_utf8`
    /// and reactor-parked stalled frames) never starve framing overhead or ordered control replies.
    pub fn control_reserve(max_bytes: usize) -> usize {
        (max_bytes / 4).min(RAW_PENDING_BUDGET_HEADROOM)
    }

    /// Remaining headroom usable by `RawOutputFlow::pending_utf8`, preserving a framing/control reserve.
    pub fn pending_raw_room(&self) -> usize {
        self.remaining_bytes().saturating_sub(Self::control_reserve(self.max_bytes))
    }

    /// Returns `true` if replacing `freed` bytes with `added` bytes stays within `max_bytes`.
    pub const fn can_replace(&self, freed: usize, added: usize) -> bool {
        match self.used_bytes.saturating_sub(freed).checked_add(added) {
            Some(next) => next <= self.max_bytes,
            None => false,
        }
    }

    /// Charges `delta` additional bytes, returning `Err(QueueOverflow)` if it would exceed `max_bytes`.
    pub fn reserve(&mut self, delta: usize) -> Result<(), QueueOverflow> {
        let next = self.used_bytes.checked_add(delta).ok_or(QueueOverflow)?;
        if next > self.max_bytes {
            return Err(QueueOverflow);
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Atomically replaces `freed` previously charged bytes with `added` bytes.
    pub fn replace(&mut self, freed: usize, added: usize) -> Result<(), QueueOverflow> {
        let next = self.used_bytes.saturating_sub(freed).checked_add(added).ok_or(QueueOverflow)?;
        if next > self.max_bytes {
            return Err(QueueOverflow);
        }
        self.used_bytes = next;
        Ok(())
    }

    /// Releases `delta` previously charged bytes.
    pub fn release(&mut self, delta: usize) {
        debug_assert!(self.used_bytes >= delta);
        self.used_bytes = self.used_bytes.saturating_sub(delta);
    }
}

#[derive(Debug, Clone, Copy)]
struct InFlightFrame {
    seq: u64,
    bytes: u32,
    sent_at: TimestampMs,
}

/// Class A: Byte-bounded BDP pacer for view frames on a single `SUB_VIEW` stream.
#[derive(Debug)]
pub struct FramePacer {
    credit: FrameCredit,
    in_flight: VecDeque<InFlightFrame>,
    in_flight_bytes: u32,
    next_seq: u64,
    last_acked_seq: u64,
    ewma_rtt_ms: Option<u32>,
}

impl FramePacer {
    /// Creates a new pacer with the client's initial `FrameCredit`.
    pub fn new(credit: FrameCredit) -> Self {
        Self {
            credit,
            in_flight: VecDeque::new(),
            in_flight_bytes: 0,
            next_seq: 1,
            last_acked_seq: 0,
            ewma_rtt_ms: None,
        }
    }

    /// Returns the effective clamped byte budget for in-flight frames.
    pub fn effective_max_bytes(&self) -> u32 {
        self.credit.max_bytes.clamp(MIN_BDP_FRAME_BYTES, MAX_BDP_FRAME_BYTES)
    }

    /// Returns the sequence number that will be assigned to the next sent frame.
    pub fn peek_next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Returns the current RTT EWMA in milliseconds, if at least one frame has been acked.
    pub fn ewma_rtt_ms(&self) -> Option<u32> {
        self.ewma_rtt_ms
    }

    /// Returns the number of currently unacknowledged frames in flight.
    pub fn in_flight_frames(&self) -> usize {
        self.in_flight.len()
    }

    /// Returns total bytes of currently unacknowledged frames in flight.
    pub fn in_flight_bytes(&self) -> u32 {
        self.in_flight_bytes
    }

    /// Returns `true` when the client paused delivery (`max_frames == 0`, e.g., hidden tab).
    pub fn is_paused(&self) -> bool {
        self.credit.max_frames == 0
    }

    /// Returns `true` if at least one frame slot and some byte credit remain before measuring payload size.
    pub fn can_send_any(&self) -> bool {
        if self.credit.max_frames == 0 || self.in_flight.len() >= usize::from(self.credit.max_frames) {
            return false;
        }
        self.in_flight.is_empty() || self.in_flight_bytes < self.effective_max_bytes()
    }

    /// Returns `true` if a frame of `next_frame_bytes` may be sent without violating BDP bounds.
    ///
    /// When `in_flight` is empty and `max_frames >= 1`, a single frame is always permitted so a
    /// large initial full-sync frame can never deadlock the stream.
    pub fn can_send(&self, next_frame_bytes: u32) -> bool {
        if !self.can_send_any() {
            return false;
        }
        if self.in_flight.is_empty() {
            return true;
        }
        self.in_flight_bytes.saturating_add(next_frame_bytes) <= self.effective_max_bytes()
    }

    /// Records a newly transmitted frame and returns its monotonic sequence number.
    pub fn on_send(&mut self, bytes: u32, now: TimestampMs) -> u64 {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.in_flight.push_back(InFlightFrame { seq, bytes, sent_at: now });
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(bytes);
        seq
    }

    /// Applies a client `FrameAck`, updating in-flight accounting, RTT EWMA, and credit window.
    ///
    /// `seq == 0` is permitted iff no frames have been sent yet (`last_sent == 0`), allowing a
    /// hidden view attached with `max_frames == 0` to un-pause by granting credit.
    pub fn on_ack(&mut self, seq: u64, credit: FrameCredit, now: TimestampMs) -> Result<(), FlowError> {
        let last_sent = self.next_seq - 1;
        if (seq == 0 && last_sent > 0) || seq > last_sent || seq < self.last_acked_seq {
            return Err(FlowError::InvalidAckSeq);
        }
        let mut acked_sent_at = None;
        while let Some(front) = self.in_flight.front() {
            if front.seq > seq {
                break;
            }
            let entry = self.in_flight.pop_front().expect("checked front");
            self.in_flight_bytes = self.in_flight_bytes.saturating_sub(entry.bytes);
            if entry.seq == seq {
                acked_sent_at = Some(entry.sent_at);
            }
        }
        if let Some(sent_at) = acked_sent_at {
            let sample = now.saturating_sub(sent_at).min(u64::from(u32::MAX)) as u32;
            self.ewma_rtt_ms = Some(match self.ewma_rtt_ms {
                None => sample,
                Some(prev) => ((u64::from(prev) * 3 + u64::from(sample)) / 4) as u32,
            });
        }
        self.last_acked_seq = seq;
        self.credit = credit;
        Ok(())
    }
}

/// Result of feeding PTY output bytes or replenishing credit on a [`RawOutputFlow`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawOutputDelta {
    /// Valid UTF-8 chunks (`<= BULK_CHUNK_BYTES` each) ready to emit in `BrokerMsg::Output`.
    pub emit_chunks: Vec<String>,
    /// Microseconds spent throttled if backpressure just released (`BrokerMsg::Throttled`).
    pub throttled_us: Option<u64>,
    /// How many of the PTY's bytes were shed in best-effort mode or on pending overflow
    /// (`BrokerMsg::OutputDropped`).
    pub dropped_bytes: u64,
    /// Current desired PTY pause state for this stream (`true` when backpressure is engaged).
    pub pty_paused: bool,
}

/// Class B: Per-stream `SUB_RAW_OUTPUT` byte-credit and UTF-8 boundary controller.
#[derive(Debug)]
pub struct RawOutputFlow {
    credit_bytes: u32,
    credit_debt: u8,
    max_pending_bytes: usize,
    max_chunk_bytes: usize,
    backpressure_pty: bool,
    utf8_tail: [u8; 3],
    utf8_tail_len: usize,
    /// Text waiting for credit, after `pending_sent` bytes of it that have been sent.
    pub(crate) pending_utf8: String,
    pending_sent: usize,
    pending_budget_charged: usize,
    throttled_since: Option<TimestampMs>,
    total_throttled_us: u64,
    /// Missing suffix, published only after flushing the retained prefix on exit.
    pub(crate) shed_tail: u64,
}

impl RawOutputFlow {
    /// Creates a new per-stream raw-output controller, clamping initial credit to [`MAX_RAW_OUTPUT_CREDIT`].
    pub fn new(initial_credit: u32, backpressure_pty: bool) -> Self {
        Self::with_limits(initial_credit, backpressure_pty, MAX_RAW_OUTPUT_CREDIT as usize, BULK_CHUNK_BYTES)
    }

    /// Creates a raw-output controller with custom bounded pending and chunk caps (used in tests/sim).
    pub fn with_limits(
        initial_credit: u32,
        backpressure_pty: bool,
        max_pending_bytes: usize,
        max_chunk_bytes: usize,
    ) -> Self {
        Self {
            credit_bytes: initial_credit.min(MAX_RAW_OUTPUT_CREDIT),
            credit_debt: 0,
            max_pending_bytes: max_pending_bytes.min(MAX_RAW_OUTPUT_CREDIT as usize),
            max_chunk_bytes: max_chunk_bytes.clamp(4, BULK_CHUNK_BYTES),
            backpressure_pty,
            utf8_tail: [0; 3],
            utf8_tail_len: 0,
            pending_utf8: String::new(),
            pending_sent: 0,
            pending_budget_charged: 0,
            throttled_since: None,
            total_throttled_us: 0,
            shed_tail: 0,
        }
    }

    /// Remaining byte credit available on this stream.
    pub fn credit_bytes(&self) -> u32 {
        self.credit_bytes
    }

    /// Outstanding UTF-8 multi-byte credit debt (`0..=3`) paid down from the next `OutputCredit`.
    pub fn credit_debt(&self) -> u8 {
        self.credit_debt
    }

    /// Returns `true` when this stream is requesting PTY backpressure pause.
    pub fn is_pty_paused(&self) -> bool {
        self.backpressure_pty && self.throttled_since.is_some()
    }

    /// Cumulative microseconds spent throttled on this stream.
    pub fn total_throttled_us(&self) -> u64 {
        self.total_throttled_us
    }

    /// Unsent bytes currently buffered in `pending_utf8` and charged to the connection's [`MemoryBudget`].
    pub fn pending_bytes(&self) -> usize {
        self.pending_utf8.len() - self.pending_sent
    }

    /// Releases all buffered `pending_utf8` bytes (and reserved framing overhead) back to `budget`.
    pub fn clear_pending(&mut self, budget: &mut MemoryBudget) {
        self.pending_utf8.clear();
        self.pending_sent = 0;
        self.sync_pending_budget(budget);
    }

    /// Flushes all buffered `pending_utf8` bytes (and any incomplete trailing UTF-8 sequence as
    /// U+FFFD) into `max_chunk_bytes`-bounded UTF-8 chunks when the session exits, releasing the
    /// pending bytes (and reserved framing overhead) from `budget` so the caller can enqueue them
    /// strictly before `StreamClosed`.
    pub fn flush_on_exit(&mut self, budget: &mut MemoryBudget) -> Vec<String> {
        let mut chunks = Vec::new();
        let mut text = &self.pending_utf8[self.pending_sent..];
        while !text.is_empty() {
            // `max_chunk_bytes >= 4` guarantees at least one complete UTF-8 scalar fits.
            let (chunk, rest) = text.split_at(text.floor_char_boundary(self.max_chunk_bytes));
            chunks.push(String::from(chunk));
            text = rest;
        }
        self.clear_pending(budget);
        if self.utf8_tail_len != 0 {
            if self.backpressure_pty || self.credit_bytes > 0 {
                chunks.push(String::from("\u{FFFD}"));
            } else {
                self.shed_tail = self.shed_tail.saturating_add(self.utf8_tail_len as u64);
            }
            self.utf8_tail_len = 0;
        }
        chunks
    }

    /// Replenishes byte credit (paying down any `0..=3` UTF-8 boundary debt first) and drains buffered output.
    pub fn grant_credit(&mut self, bytes: u32, now: TimestampMs, budget: &mut MemoryBudget) -> RawOutputDelta {
        let paid = bytes.min(u32::from(self.credit_debt));
        self.credit_debt -= paid as u8;
        let rem = bytes - paid;
        self.credit_bytes = self.credit_bytes.saturating_add(rem).min(MAX_RAW_OUTPUT_CREDIT);

        let mut delta = RawOutputDelta::default();
        self.drain_pending_chunks(&mut delta.emit_chunks, budget);
        if self.credit_bytes > 0
            && self.pending_bytes() == 0
            && let Some(since) = self.throttled_since.take()
        {
            let waited_us = now.saturating_sub(since).saturating_mul(1_000);
            self.total_throttled_us = self.total_throttled_us.saturating_add(waited_us);
            delta.throttled_us = Some(waited_us);
        }
        delta.pty_paused = self.is_pty_paused();
        delta
    }

    /// Ingests raw PTY bytes, preserving split UTF-8 sequences and enforcing both per-stream
    /// credit/backpressure and the shared per-connection [`MemoryBudget`].
    pub fn ingest(&mut self, raw: &[u8], now: TimestampMs, budget: &mut MemoryBudget) -> RawOutputDelta {
        let mut delta = RawOutputDelta::default();
        if raw.is_empty() {
            delta.pty_paused = self.is_pty_paused();
            return delta;
        }

        let mut combined = Vec::new();
        combined.extend_from_slice(&self.utf8_tail[..self.utf8_tail_len]);
        combined.extend_from_slice(raw);
        self.utf8_tail_len = 0;

        let decoded = decode_utf8_streaming(&combined, &mut self.utf8_tail, &mut self.utf8_tail_len);
        if decoded.is_empty() {
            delta.pty_paused = self.is_pty_paused();
            return delta;
        }
        let decoded_from = &combined[..combined.len() - self.utf8_tail_len];

        if self.backpressure_pty {
            // Drain directly against available credit first when pending is empty so available credit
            // is never prematurely truncated by `max_pending_bytes`.
            let mut offset = 0usize;
            if self.pending_bytes() == 0 {
                while offset < decoded.len() && self.credit_bytes > 0 {
                    let take = self.take_chunk_len(&decoded[offset..]).get();
                    delta.emit_chunks.push(String::from(&decoded[offset..offset + take]));
                    offset += take;
                }
            }
            let rest = &decoded[offset..];
            let stream_room = self.max_pending_bytes.saturating_sub(self.pending_bytes());
            let emitted_wire = offset.saturating_add(delta.emit_chunks.len().saturating_mul(RAW_CHUNK_OVERHEAD_BYTES));
            let avail_budget = budget.pending_raw_room().saturating_sub(emitted_wire);
            let target_charge = self.pending_budget_charged.saturating_add(avail_budget);
            let min_full_chunk = self.max_chunk_bytes.saturating_sub(3).max(1);
            let block_cost = min_full_chunk.saturating_add(RAW_CHUNK_OVERHEAD_BYTES);
            let full_blocks = target_charge / block_cost;
            let rem = target_charge % block_cost;
            let max_total_raw =
                full_blocks.saturating_mul(min_full_chunk).saturating_add(rem.saturating_sub(RAW_CHUNK_OVERHEAD_BYTES));
            let room = stream_room.min(max_total_raw.saturating_sub(self.pending_bytes()));
            let keep = rest.floor_char_boundary(room);
            if keep != 0 {
                self.pending_utf8.push_str(&rest[..keep]);
                self.sync_pending_budget(budget);
            }
            delta.dropped_bytes = raw_len_after(decoded_from, offset + keep);
            if (self.pending_bytes() != 0 || self.credit_bytes == 0) && self.throttled_since.is_none() {
                self.throttled_since = Some(now);
            }
        } else {
            let mut offset = 0usize;
            while offset < decoded.len() && self.credit_bytes > 0 {
                let take = self.take_chunk_len(&decoded[offset..]).get();
                delta.emit_chunks.push(String::from(&decoded[offset..offset + take]));
                offset += take;
            }
            delta.dropped_bytes = raw_len_after(decoded_from, offset);
        }
        delta.pty_paused = self.is_pty_paused();
        delta
    }

    fn sync_pending_budget(&mut self, budget: &mut MemoryBudget) {
        let next = pending_budget_bytes(self.pending_bytes(), self.max_chunk_bytes);
        match next.cmp(&self.pending_budget_charged) {
            core::cmp::Ordering::Less => budget.release(self.pending_budget_charged - next),
            core::cmp::Ordering::Greater => {
                budget
                    .reserve(next - self.pending_budget_charged)
                    .expect("pending_budget_bytes delta pre-checked against budget");
            }
            core::cmp::Ordering::Equal => {}
        }
        self.pending_budget_charged = next;
    }

    fn drain_pending_chunks(&mut self, out: &mut Vec<String>, budget: &mut MemoryBudget) {
        while self.pending_bytes() != 0 && self.credit_bytes > 0 {
            let text = &self.pending_utf8[self.pending_sent..];
            let take = take_chunk_len(&mut self.credit_bytes, &mut self.credit_debt, self.max_chunk_bytes, text).get();
            out.push(String::from(&text[..take]));
            self.pending_sent += take;
        }
        // Moving the rest to the front costs its length, so at least as much is sent between two moves.
        if self.pending_sent >= self.pending_bytes() {
            self.pending_utf8.drain(..self.pending_sent);
            self.pending_sent = 0;
        }
        self.sync_pending_budget(budget);
    }

    fn take_chunk_len(&mut self, text: &str) -> NonZeroUsize {
        take_chunk_len(&mut self.credit_bytes, &mut self.credit_debt, self.max_chunk_bytes, text)
    }
}

/// Consumes at least one complete UTF-8 scalar (up to `min(credit_bytes, max_chunk_bytes)`),
/// recording at most `3` bytes of `credit_debt` when `1 <= credit_bytes < first_char.len_utf8()`.
///
/// Returning [`NonZeroUsize`] makes a zero-progress infinite loop unrepresentable.
/// Caller guarantees `!text.is_empty()` and `*credit_bytes > 0`.
fn take_chunk_len(credit_bytes: &mut u32, credit_debt: &mut u8, max_chunk_bytes: usize, text: &str) -> NonZeroUsize {
    let limit = (*credit_bytes as usize).min(max_chunk_bytes);
    if let Some(take) = NonZeroUsize::new(text.floor_char_boundary(limit)) {
        *credit_bytes -= take.get() as u32;
        return take;
    }
    let ch_len = text.chars().next().expect("non-empty text").len_utf8();
    *credit_debt = (ch_len - *credit_bytes as usize) as u8;
    *credit_bytes = 0;
    NonZeroUsize::new(ch_len).expect("UTF-8 char len is 1..=4")
}

/// Decodes valid UTF-8 from `input`, replacing malformed interior sequences with U+FFFD and storing
/// any trailing incomplete multibyte sequence (`1..=3` bytes) into `tail`.
fn decode_utf8_streaming(mut input: &[u8], tail: &mut [u8; 3], tail_len: &mut usize) -> String {
    let mut out = String::new();
    while !input.is_empty() {
        match core::str::from_utf8(input) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                out.push_str(core::str::from_utf8(&input[..valid_len]).expect("validated prefix"));
                match err.error_len() {
                    Some(bad_len) => {
                        out.push('\u{FFFD}');
                        input = &input[valid_len + bad_len..];
                    }
                    None => {
                        let rem = &input[valid_len..];
                        *tail_len = rem.len();
                        tail[..rem.len()].copy_from_slice(rem);
                        break;
                    }
                }
            }
        }
    }
    out
}

/// How many bytes of `input` come after those that the first `kept` bytes of its decoded text are from.
fn raw_len_after(input: &[u8], mut kept: usize) -> u64 {
    let mut after = input.len();
    for chunk in input.utf8_chunks() {
        let valid = chunk.valid().len();
        if kept <= valid {
            return (after - kept) as u64;
        }
        kept -= valid + char::REPLACEMENT_CHARACTER.len_utf8();
        after -= valid + chunk.invalid().len();
    }
    after as u64
}

/// Strict scheduling priority for non-conflatable outbound messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundPriority {
    /// Priority 0: Control replies, handshake, auth, errors, stream lifecycle.
    Control,
    /// Priority 2: Ordered side effects, command replies and final frames.
    Event,
    /// Priority 3: Per-stream bulk replies, search updates and raw streams' `Exited`.
    Bulk,
    /// Priority 4: Raw data and flow reports, then `StreamClosed` (or `Exited` without raw output).
    RawOutput,
}

/// One scheduled outbound message ready to be encoded and written to a connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedMessage {
    /// Target stream (`StreamId::CONTROL` or attached session stream).
    pub stream_id: StreamId,
    /// Monotonic attachment ID for Priority 1 view frames (`None` for ordered messages).
    pub attachment_id: Option<StreamAttachmentId>,
    /// Request correlation ID (`RequestId::PUSH` for unsolicited pushes).
    pub req_id: RequestId,
    /// Message to send.
    pub msg: BrokerMsg,
    /// Encoded byte size accounted against queue limits.
    pub encoded_bytes: usize,
}

#[derive(Debug, Default)]
struct WfqQueues {
    order: VecDeque<StreamId>,
    by_stream: BTreeMap<StreamId, VecDeque<QueuedMessage>>,
}

impl WfqQueues {
    fn push(&mut self, msg: QueuedMessage) {
        let sid = msg.stream_id;
        let q = self.by_stream.entry(sid).or_default();
        if q.is_empty() {
            self.order.push_back(sid);
        }
        q.push_back(msg);
    }

    fn pop(&mut self) -> Option<QueuedMessage> {
        while let Some(sid) = self.order.pop_front() {
            if let Some(q) = self.by_stream.get_mut(&sid)
                && let Some(item) = q.pop_front()
            {
                if q.is_empty() {
                    self.by_stream.remove(&sid);
                } else {
                    self.order.push_back(sid);
                }
                return Some(item);
            }
        }
        None
    }

    /// Removes every message queued for `sid`, returning `(messages, bytes)` removed. The round-robin
    /// `order` holds at most one entry per stream with queued messages, so the scan is bounded by the
    /// number of such streams, never by the number of queued messages.
    fn remove_stream(&mut self, sid: StreamId, scan_steps: &mut u64) -> (usize, usize) {
        let Some(q) = self.by_stream.remove(&sid) else {
            return (0, 0);
        };
        let removed = q.len();
        let freed = q.iter().map(|item| item.encoded_bytes).sum();
        *scan_steps = scan_steps.saturating_add(self.order.len() as u64);
        self.order.retain(|s| *s != sid);
        (removed, freed)
    }
}

/// One FIFO tier whose entries can be removed by stream in time proportional to the entries removed.
///
/// Entries are keyed by an arrival sequence number, so popping in sequence order is FIFO, and each
/// stream keeps the set of its own sequence numbers, so dropping a stream never walks other streams'
/// entries.
#[derive(Debug, Default)]
struct IndexedFifo {
    next_seq: u64,
    items: BTreeMap<u64, QueuedMessage>,
    by_stream: BTreeMap<StreamId, BTreeSet<u64>>,
}

impl IndexedFifo {
    fn push(&mut self, item: QueuedMessage) {
        let seq = self.next_seq;
        self.next_seq += 1;
        self.by_stream.entry(item.stream_id).or_default().insert(seq);
        self.items.insert(seq, item);
    }

    fn pop(&mut self) -> Option<QueuedMessage> {
        let (seq, item) = self.items.pop_first()?;
        if let Some(seqs) = self.by_stream.get_mut(&item.stream_id) {
            seqs.remove(&seq);
            if seqs.is_empty() {
                self.by_stream.remove(&item.stream_id);
            }
        }
        Some(item)
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Removes every entry queued for `sid`, returning `(messages, bytes)` removed.
    fn remove_stream(&mut self, sid: StreamId) -> (usize, usize) {
        let Some(seqs) = self.by_stream.remove(&sid) else {
            return (0, 0);
        };
        let mut freed = 0usize;
        for seq in &seqs {
            if let Some(item) = self.items.remove(seq) {
                freed += item.encoded_bytes;
            }
        }
        (seqs.len(), freed)
    }
}

/// A retiring viewport is session data, shared by all viewers. Keep at most one
/// multipart viewport pinned per connection. P2 holds just the charged frame headers
/// until the transport pulls each part. Index by FIFO ticket, never a reusable stream ID.
#[derive(Debug)]
struct RetiringView {
    view: FinalView,
    parts: BTreeMap<u64, usize>,
}

/// Immutable command ring shared by all recipients of a single process exit.
#[derive(Clone, Debug)]
pub struct FinalCommands {
    reply: Arc<BrokerMsg>,
    bytes: usize,
}

impl FinalCommands {
    /// Build and measure the snapshot once, before fan-out.
    pub fn new(commands: Vec<CommandRecord>) -> Self {
        let reply = Arc::new(BrokerMsg::CommandsReply { commands });
        let bytes = crate::broker::estimate_encoded_bytes(&reply);
        Self { reply, bytes }
    }

    /// Exact encoded size of one stream's complete snapshot.
    pub fn wire_bytes(&self) -> usize {
        self.bytes
    }
}

/// The queue charges each distinct single-frame screen or history once, plus
/// the exact header for every reader. Neither occupies the multipart slot.
#[derive(Debug)]
enum SharedSnapshot {
    Commands(FinalCommands),
    Screen(FinalView),
}

impl SharedSnapshot {
    // Each ticket holds its Arc until the charge is released. Even equal
    // snapshots from different sessions therefore have distinct live addresses.
    fn identity(&self) -> usize {
        match self {
            Self::Commands(snapshot) => Arc::as_ptr(&snapshot.reply).addr(),
            Self::Screen(view) => Arc::as_ptr(&view.frames).addr(),
        }
    }

    fn payload_bytes(&self) -> usize {
        match self {
            Self::Commands(snapshot) => snapshot.bytes - FRAME_HEADER_LEN,
            // Subtract the same sequence's empty-row header, including its row count.
            Self::Screen(view) => {
                view.wire_bytes(0, 0) - crate::broker::estimate_frame_encoded_bytes(&view.header(0, 0))
            }
        }
    }
}

#[derive(Debug, Default)]
struct PendingSnapshots {
    tickets: BTreeMap<u64, SharedSnapshot>,
    readers: BTreeMap<usize, usize>,
}

impl PendingSnapshots {
    fn charge(&self, snapshot: &SharedSnapshot, header: usize) -> usize {
        if self.readers.contains_key(&snapshot.identity()) { header } else { header + snapshot.payload_bytes() }
    }

    fn push(&mut self, ticket: u64, snapshot: SharedSnapshot) {
        *self.readers.entry(snapshot.identity()).or_default() += 1;
        self.tickets.insert(ticket, snapshot);
    }

    fn take(&mut self, ticket: u64) -> Option<(SharedSnapshot, usize)> {
        let snapshot = self.tickets.remove(&ticket)?;
        let readers = self.readers.get_mut(&snapshot.identity()).expect("pending snapshot");
        *readers -= 1;
        let mut freed = 0;
        if *readers == 0 {
            self.readers.remove(&snapshot.identity());
            freed = snapshot.payload_bytes();
        }
        Some((snapshot, freed))
    }
}

/// Class C: 5-tier strict-priority + WFQ outbound queue enforcing a shared per-connection [`MemoryBudget`].
///
/// Every per-stream question and removal costs time proportional to that stream's own entries (or to
/// the number of streams), never to the number of messages other streams have queued: each stream's
/// queued-message count is kept on push, pop and remove, and the ordered tiers are indexed by stream.
#[derive(Debug, Default)]
pub struct OutboundQueue {
    ordered_bytes: usize,
    frame_bytes: usize,
    p0_control: IndexedFifo,
    p1_frame_order: VecDeque<StreamId>,
    p1_frames: BTreeMap<StreamId, QueuedMessage>,
    p2_events: IndexedFifo,
    retiring: Option<RetiringView>,
    snapshots: PendingSnapshots,
    p3_bulk: WfqQueues,
    p4_raw: WfqQueues,
    /// Messages queued per stream across all tiers (a stream with none has no entry).
    stream_counts: BTreeMap<StreamId, usize>,
    /// Entries examined by linear scans (`retain` over per-stream round-robin orders).
    scan_steps: u64,
}

impl OutboundQueue {
    /// Creates an empty outbound queue whose bytes are accounted against the connection's [`MemoryBudget`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns bytes currently buffered across all non-conflatable ordered tiers.
    pub fn ordered_bytes(&self) -> usize {
        self.ordered_bytes
    }

    /// Returns bytes currently buffered in pending Priority 1 frames.
    pub fn frame_bytes(&self) -> usize {
        self.frame_bytes
    }

    /// Returns total bytes buffered across all tiers (`ordered_bytes + frame_bytes`).
    pub fn total_bytes(&self) -> usize {
        self.ordered_bytes + self.frame_bytes
    }

    /// Returns the number of pending view frames (at most 1 per stream).
    pub fn pending_frames(&self) -> usize {
        self.p1_frames.len()
    }

    /// Returns `true` if `stream_id` already has an unsent frame waiting in Priority 1.
    pub fn has_pending_frame(&self, stream_id: StreamId) -> bool {
        self.p1_frames.contains_key(&stream_id)
    }

    /// Returns the number of messages queued for `stream_id` across every tier.
    pub fn stream_message_count(&self, stream_id: StreamId) -> usize {
        self.stream_counts.get(&stream_id).copied().unwrap_or(0)
    }

    /// Returns `true` if any tier currently holds a queued message for `stream_id`.
    pub fn has_stream_messages(&self, stream_id: StreamId) -> bool {
        self.stream_message_count(stream_id) != 0
    }

    /// Returns the total number of queue entries examined by linear scans so far.
    ///
    /// The only scans left walk per-stream round-robin orders (at most one entry per stream with
    /// queued messages), so this grows with the number of streams, never with queued message count.
    pub fn scan_steps(&self) -> u64 {
        self.scan_steps
    }

    /// Returns `true` when no messages are queued in any tier.
    pub fn is_empty(&self) -> bool {
        self.p0_control.is_empty()
            && self.p1_frames.is_empty()
            && self.p2_events.is_empty()
            && self.p3_bulk.by_stream.is_empty()
            && self.p4_raw.by_stream.is_empty()
    }

    fn count_added(&mut self, stream_id: StreamId) {
        *self.stream_counts.entry(stream_id).or_insert(0) += 1;
    }

    fn count_removed(&mut self, stream_id: StreamId, removed: usize) {
        if removed == 0 {
            return;
        }
        if let Some(count) = self.stream_counts.get_mut(&stream_id) {
            *count = count.saturating_sub(removed);
            if *count == 0 {
                self.stream_counts.remove(&stream_id);
            }
        }
    }

    /// Returns `true` if inserting/replacing a frame of `encoded_bytes` on `stream_id` fits in `budget`.
    pub fn can_fit_frame(&self, stream_id: StreamId, encoded_bytes: usize, budget: &MemoryBudget) -> bool {
        let prev_bytes = self.p1_frames.get(&stream_id).map_or(0, |m| m.encoded_bytes);
        budget.can_replace(prev_bytes, encoded_bytes)
    }

    /// Enqueues a Priority 1 view frame for `stream_id`, enforcing the connection's [`MemoryBudget`].
    pub fn push_frame(
        &mut self,
        stream_id: StreamId,
        attachment_id: StreamAttachmentId,
        frame: Box<FrameUpdate>,
        encoded_bytes: usize,
        budget: &mut MemoryBudget,
    ) -> Result<(), QueueOverflow> {
        let prev_bytes = self.p1_frames.get(&stream_id).map_or(0, |m| m.encoded_bytes);
        budget.replace(prev_bytes, encoded_bytes)?;
        self.frame_bytes = self.frame_bytes - prev_bytes + encoded_bytes;
        let item = QueuedMessage {
            stream_id,
            attachment_id: Some(attachment_id),
            req_id: RequestId::PUSH,
            msg: BrokerMsg::Frame(frame),
            encoded_bytes,
        };
        if self.p1_frames.insert(stream_id, item).is_none() {
            self.p1_frame_order.push_back(stream_id);
            self.count_added(stream_id);
        }
        Ok(())
    }

    fn can_pin(&self, view: &FinalView) -> bool {
        self.retiring.as_ref().is_none_or(|r| alloc::sync::Arc::ptr_eq(&r.view.frames, &view.frames))
    }

    pub(crate) fn final_view_charge(&self, view: &FinalView, seq: u64) -> usize {
        if view.frames().len() == 1 {
            let header = crate::broker::estimate_frame_encoded_bytes(&view.header(0, seq));
            self.snapshots.charge(&SharedSnapshot::Screen(view.clone()), header)
        } else if self.can_pin(view) {
            view.queued_bytes(seq)
        } else {
            (0..view.frames().len()).map(|part| view.wire_bytes(part, seq + part as u64)).sum()
        }
    }

    /// Single-frame screens share their charged rows. For multipart screens
    /// pin one viewport and queue overlapping sessions' parts at full wire cost.
    pub(crate) fn push_view_part(
        &mut self,
        stream_id: StreamId,
        view: &FinalView,
        part: usize,
        seq: u64,
        budget: &mut MemoryBudget,
    ) -> Result<(), QueueOverflow> {
        let mut header = Box::new(view.header(part, seq));
        // A ticket releases its own bytes on removal. The shared payload stays
        // charged until the last ticket, even if the first reader detaches.
        let (charge, ticket_bytes) = if view.frames().len() == 1 {
            let bytes = crate::broker::estimate_frame_encoded_bytes(&header);
            let snapshot = SharedSnapshot::Screen(view.clone());
            let charge = self.snapshots.charge(&snapshot, bytes);
            budget.reserve(charge)?;
            self.snapshots.push(self.p2_events.next_seq, snapshot);
            (charge, bytes)
        } else if self.can_pin(view) {
            let charge = crate::broker::estimate_frame_encoded_bytes(&header);
            budget.reserve(charge)?;
            let retiring =
                self.retiring.get_or_insert_with(|| RetiringView { view: view.clone(), parts: BTreeMap::new() });
            retiring.parts.insert(self.p2_events.next_seq, part);
            (charge, charge)
        } else {
            let charge = view.wire_bytes(part, seq);
            budget.reserve(charge)?;
            header.rows.clone_from(&view.frames()[part].rows);
            (charge, charge)
        };
        self.p2_events.push(QueuedMessage {
            stream_id,
            attachment_id: None,
            req_id: RequestId::PUSH,
            msg: BrokerMsg::Frame(header),
            encoded_bytes: ticket_bytes,
        });
        self.ordered_bytes += charge;
        self.count_added(stream_id);
        Ok(())
    }

    pub(crate) fn commands_charge(&self, snapshot: &FinalCommands) -> usize {
        self.snapshots.charge(&SharedSnapshot::Commands(snapshot.clone()), FRAME_HEADER_LEN)
    }

    pub(crate) fn push_commands(
        &mut self,
        stream_id: StreamId,
        snapshot: &FinalCommands,
        budget: &mut MemoryBudget,
    ) -> Result<(), QueueOverflow> {
        let snapshot = SharedSnapshot::Commands(snapshot.clone());
        let charge = self.snapshots.charge(&snapshot, FRAME_HEADER_LEN);
        budget.reserve(charge)?;
        self.ordered_bytes += charge;
        self.snapshots.push(self.p2_events.next_seq, snapshot);
        self.p2_events.push(QueuedMessage {
            stream_id,
            attachment_id: None,
            req_id: RequestId::PUSH,
            msg: BrokerMsg::CommandsReply { commands: Vec::new() },
            encoded_bytes: FRAME_HEADER_LEN,
        });
        self.count_added(stream_id);
        Ok(())
    }

    /// Enqueues a non-conflatable ordered message, returning [`QueueOverflow`] if `budget` would be exceeded.
    pub fn push_ordered(
        &mut self,
        priority: OutboundPriority,
        stream_id: StreamId,
        req_id: RequestId,
        msg: BrokerMsg,
        encoded_bytes: usize,
        budget: &mut MemoryBudget,
    ) -> Result<(), QueueOverflow> {
        budget.reserve(encoded_bytes)?;
        self.ordered_bytes += encoded_bytes;
        let item = QueuedMessage { stream_id, attachment_id: None, req_id, msg, encoded_bytes };
        match priority {
            OutboundPriority::Control => self.p0_control.push(item),
            OutboundPriority::Event => self.p2_events.push(item),
            OutboundPriority::Bulk => self.p3_bulk.push(item),
            OutboundPriority::RawOutput => self.p4_raw.push(item),
        }
        self.count_added(stream_id);
        Ok(())
    }

    /// FIN keeps ordered replies but drops unsolicited snapshots. Never expand every
    /// reader's copy of a shared screen or history into the closing write queue.
    pub(crate) fn discard_retiring_snapshots(&mut self, budget: &mut MemoryBudget) {
        self.retiring = None;
        let pending = core::mem::take(&mut self.snapshots.tickets);
        for snapshot in pending.values() {
            if self.snapshots.readers.remove(&snapshot.identity()).is_some() {
                let bytes = snapshot.payload_bytes();
                self.ordered_bytes -= bytes;
                budget.release(bytes);
            }
        }
    }

    /// Pops the next message in strict priority order: `Control > Frame > Event > Bulk (WFQ) > RawOutput (WFQ)`.
    pub fn pop_next(&mut self, budget: &mut MemoryBudget) -> Option<QueuedMessage> {
        let item = self.pop_next_inner(budget)?;
        self.count_removed(item.stream_id, 1);
        Some(item)
    }

    fn pop_next_inner(&mut self, budget: &mut MemoryBudget) -> Option<QueuedMessage> {
        if let Some(item) = self.p0_control.pop() {
            self.ordered_bytes -= item.encoded_bytes;
            budget.release(item.encoded_bytes);
            return Some(item);
        }
        while let Some(sid) = self.p1_frame_order.pop_front() {
            if let Some(item) = self.p1_frames.remove(&sid) {
                self.frame_bytes -= item.encoded_bytes;
                budget.release(item.encoded_bytes);
                return Some(item);
            }
        }
        if let Some((&ticket, _)) = self.p2_events.items.first_key_value() {
            let mut item = self.p2_events.pop()?;
            self.ordered_bytes -= item.encoded_bytes;
            budget.release(item.encoded_bytes);
            if let Some((snapshot, freed)) = self.snapshots.take(ticket) {
                self.ordered_bytes -= freed;
                budget.release(freed);
                match snapshot {
                    SharedSnapshot::Commands(history) => {
                        item.encoded_bytes = history.bytes;
                        item.msg = Arc::unwrap_or_clone(history.reply);
                    }
                    SharedSnapshot::Screen(view) => {
                        let BrokerMsg::Frame(frame) = &mut item.msg else { unreachable!() };
                        frame.rows.clone_from(&view.frames()[0].rows);
                        item.encoded_bytes = view.wire_bytes(0, frame.seq);
                    }
                }
            }
            if let Some(retiring) = &mut self.retiring
                && let Some(part) = retiring.parts.remove(&ticket)
                && let BrokerMsg::Frame(frame) = &mut item.msg
            {
                frame.rows.clone_from(&retiring.view.frames()[part].rows);
                item.encoded_bytes = retiring.view.wire_bytes(part, frame.seq);
                if retiring.parts.is_empty() {
                    self.retiring = None;
                }
            }
            return Some(item);
        }
        if let Some(item) = self.p3_bulk.pop() {
            self.ordered_bytes -= item.encoded_bytes;
            budget.release(item.encoded_bytes);
            return Some(item);
        }
        if let Some(item) = self.p4_raw.pop() {
            self.ordered_bytes -= item.encoded_bytes;
            budget.release(item.encoded_bytes);
            return Some(item);
        }
        None
    }

    /// Removes only pending Priority 1 frames for `stream_id` (preserving queued `Exited` / final `Output`).
    pub fn remove_stream_frames(&mut self, stream_id: StreamId, budget: &mut MemoryBudget) {
        if let Some(item) = self.p1_frames.remove(&stream_id) {
            self.frame_bytes -= item.encoded_bytes;
            budget.release(item.encoded_bytes);
            self.scan_steps = self.scan_steps.saturating_add(self.p1_frame_order.len() as u64);
            self.p1_frame_order.retain(|s| *s != stream_id);
            self.count_removed(stream_id, 1);
        }
    }

    /// Removes everything queued for a detached stream in every tier: frames, control replies and
    /// errors, events, bulk chunks, and raw output. Nothing addressed to the old attachment can then
    /// reach a stream later attached under the same id.
    pub fn remove_stream(&mut self, stream_id: StreamId, budget: &mut MemoryBudget) {
        self.remove_stream_frames(stream_id, budget);
        if let Some(tickets) = self.p2_events.by_stream.get(&stream_id) {
            for ticket in tickets {
                if let Some((_, freed)) = self.snapshots.take(*ticket) {
                    self.ordered_bytes -= freed;
                    budget.release(freed);
                }
                if let Some(retiring) = &mut self.retiring {
                    retiring.parts.remove(ticket);
                    if retiring.parts.is_empty() {
                        self.retiring = None;
                    }
                }
            }
        }
        let mut removed = 0usize;
        let mut freed = 0usize;
        for (n, bytes) in [
            self.p0_control.remove_stream(stream_id),
            self.p2_events.remove_stream(stream_id),
            self.p3_bulk.remove_stream(stream_id, &mut self.scan_steps),
            self.p4_raw.remove_stream(stream_id, &mut self.scan_steps),
        ] {
            removed += n;
            freed += bytes;
        }
        self.count_removed(stream_id, removed);
        self.ordered_bytes -= freed;
        budget.release(freed);
    }
}
