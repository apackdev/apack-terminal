use alloc::collections::BTreeMap;

use apack_proto::messages::{BrokerMsg, ClientMsg};
use apack_proto::types::{
    BlobHash, BlockedKind, CellPos, CellPx, CellSpan, CommandOutcome, CommandRecord, Confirmed, CursorShape,
    CursorState, ErrorCode, GridSize, ImagePlacement, KeyAction, KeyInput, MarksKey, NonZeroStreamId, PackedRow,
    PackedRun, PaletteOverrides, PasteOutcome, PointerAction, PointerInput, ProgressState, RequestId, ResizePolicy,
    SessionId, StatusRecord, StatusState, SubFlags, TextCursor, UnknownReason, ViewModes, ViewportHint,
    VouchedExitCode, WaitCondition, WaitOutcome,
};
use apack_proto::{BULK_CHUNK_BYTES, MAX_COMMANDS, MAX_SEARCH_MATCHES, MAX_STATUSES};

use crate::lease::ConnId;
use crate::marks::{MarkEffect, MarksMode, MarksTracker};
use crate::session::{
    ReplayFinish, ReplayRecord, RestoreKeyframe, SessionEffect, SessionMachine, StreamAttachmentId,
    expand_to_logical_lines,
};
use crate::status::StatusTable;
use crate::time::{TimestampMs, WallMs};
use crate::vt::{
    AnchorId, AnchorPos, CompressStep, DirtyViewport, PasteEncode, ProgramStatusUpdate, VtEngine, VtEvent,
    VtGenerations, VtSnapshotMeta,
};
use crate::{
    BURST_EVENT_WINDOW_MS, MAX_BURST_EVENTS_PER_WINDOW, MAX_WAITERS_PER_SESSION, SEARCH_COALESCE_MS, SYNC_HOLD_MAX_MS,
};

fn ts(ms: u64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn wall(ms: u64) -> WallMs {
    WallMs::from_millis(ms)
}

fn sid(n: u64) -> SessionId {
    SessionId::new(n).unwrap()
}

fn conn(n: u64) -> ConnId {
    ConnId::new(n).unwrap()
}

fn nz_stream(n: u32) -> NonZeroStreamId {
    NonZeroStreamId::new(n).unwrap()
}

fn att_for(k: (ConnId, NonZeroStreamId)) -> StreamAttachmentId {
    StreamAttachmentId::new((k.0.get() << 16) | u64::from(k.1.raw())).unwrap()
}

fn sample_key() -> MarksKey {
    MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap()
}

/// The place at the start of `line`, on the primary screen, as [`placed`] reads it back.
fn at(line: u64) -> Option<AnchorId> {
    at_col(line, 0)
}

/// The place `col` columns along `line`.
fn at_col(line: u64, col: u16) -> Option<AnchorId> {
    Some(AnchorId((line << 16) | u64::from(col)))
}

/// The same place on the alternate screen.
fn on_alt(place: Option<AnchorId>) -> Option<AnchorId> {
    place.map(|a| AnchorId(a.0 | ALT_ANCHOR))
}

const ALT_ANCHOR: u64 = 1 << 63;

fn placed(anchor: AnchorId) -> Option<AnchorPos> {
    let place = anchor.0 & !ALT_ANCHOR;
    Some(AnchorPos { line: place >> 16, col: place as u16 })
}

/// The update an engine makes of a program's report, given as `key=value;…`.
fn report(spec: &str) -> ProgramStatusUpdate {
    let field = |name: &str| spec.split(';').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='));
    let text = |name: &str| field(name).map(String::from);
    let id = text("id").unwrap_or_default();
    let state = match field("state").expect("a report has a state") {
        "clear" => return ProgramStatusUpdate::Clear { id },
        "idle" => StatusState::Idle,
        "working" => StatusState::Working,
        "blocked" => StatusState::Blocked,
        "done" => StatusState::Done,
        "error" => StatusState::Error,
        other => panic!("no such state: {other}"),
    };
    let kind = field("kind").map(|kind| match kind {
        "permission" => BlockedKind::Permission,
        "question" => BlockedKind::Question,
        "auth" => BlockedKind::Auth,
        other => panic!("no such kind: {other}"),
    });
    let progress = field("progress").map(|p| p.parse().unwrap());
    ProgramStatusUpdate::Set {
        id,
        state,
        kind,
        progress,
        app: text("app"),
        title: text("title"),
        message: text("message"),
    }
}

/// Takes up to `max` bytes off the stdin queue as the shard does: it peeks, writes and consumes what was written.
fn drain_pty_write<V: VtEngine>(sess: &mut SessionMachine<V>, max: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    sess.peek_pty_write(max, &mut bytes);
    sess.consume_pty_write(bytes.len());
    bytes
}

/// Replaces the engine and replays the whole of `tail`, which the shard does over several turns.
fn restore_from_replay<V: VtEngine>(
    sess: &mut SessionMachine<V>,
    fresh: V,
    keyframe: RestoreKeyframe,
    tail: &[ReplayRecord<'_>],
    emit_status_events: bool,
    fx: &mut Vec<SessionEffect>,
) {
    let replay = sess.restore_replaying(fresh, keyframe, emit_status_events, fx);
    for record in tail {
        sess.replay_record(record);
    }
    sess.finish_replay(replay, ReplayFinish::Historical, fx);
}

/// Scripted `VtEngine` for exercising every `SessionMachine` code path inside `apack-core`.
struct StubVt {
    size: GridSize,
    epoch: u64,
    first_active_line: u64,
    scrollback: u64,
    rows: Vec<String>,
    cursor: CursorState,
    modes: ViewModes,
    gens: VtGenerations,
    next_events: Vec<VtEvent>,
    dirty: DirtyViewport,
    wrapped_logical: Option<(u64, u64)>,
    last_search_range: core::cell::Cell<(u64, u64)>,
    search_calls: core::cell::Cell<usize>,
    use_row_text_of: bool,
    text_of_spans: core::cell::RefCell<Vec<(u64, u64)>>,
    fail_next_resize: bool,
    /// When set, `extract_history_rows` answers with these rows and whether it stopped for the budget.
    history_reply: Option<(Vec<PackedRow>, bool)>,
    /// When set, `search_lines` answers directly with `(spans, truncated)`.
    search_override: Option<(Vec<CellSpan>, bool)>,
    /// What each `retain_anchors` was asked to keep.
    retained: Vec<Vec<AnchorId>>,
}

impl StubVt {
    fn new(cols: u16, rows: u16) -> Self {
        Self {
            size: GridSize::new(cols, rows).unwrap(),
            epoch: 1,
            first_active_line: 0,
            scrollback: 0,
            rows: vec![String::new(); usize::from(rows)],
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes::default(),
            gens: VtGenerations::default(),
            next_events: Vec::new(),
            dirty: DirtyViewport { scroll_delta: 0, dirty_rows: Vec::new(), full_dirty: true },
            wrapped_logical: None,
            last_search_range: core::cell::Cell::new((0, 0)),
            search_calls: core::cell::Cell::new(0),
            use_row_text_of: false,
            text_of_spans: core::cell::RefCell::new(Vec::new()),
            fail_next_resize: false,
            history_reply: None,
            search_override: None,
            retained: Vec::new(),
        }
    }
}

impl VtEngine for StubVt {
    fn feed(&mut self, bytes: &[u8], events: &mut Vec<VtEvent>) {
        events.append(&mut self.next_events);
        let text = core::str::from_utf8(bytes).unwrap_or("");
        match text {
            "SCROLL" => {
                self.first_active_line += 1;
                self.scrollback += 1;
                self.rows.remove(0);
                self.rows.push(String::from("new-line"));
                self.dirty.scroll_delta += 1;
                self.dirty.dirty_rows.push(self.size.rows.get() - 1);
                self.gens.grid += 1;
            }
            "EVICT_SB" => {
                self.first_active_line += 1;
                // scrollback stays capped -> oldest_line advances by 1!
                self.gens.grid += 1;
            }
            "CLEAR_SB" => {
                self.scrollback = 0;
            }
            "SCROLL_DOWN" => {
                self.rows.pop();
                self.rows.insert(0, String::from("top-line"));
                self.dirty.scroll_delta -= 1;
                self.dirty.dirty_rows.push(0);
                self.gens.grid += 1;
            }
            "SCROLL_ONLY" => {
                self.dirty.scroll_delta += 1;
            }
            "SCROLL_DOWN_ONLY" => {
                self.dirty.scroll_delta -= 1;
            }
            "FULL_DIRTY" => {
                self.dirty.full_dirty = true;
            }
            "DIRTY_ROW0" => {
                self.rows[0] = String::from("row-zero");
                self.dirty.dirty_rows.push(0);
            }
            "DIRTY_ROW2" => {
                self.rows[2] = String::from("row-two");
                self.dirty.dirty_rows.push(2);
            }
            "DIRTY_ROW3" => {
                self.rows[3] = String::from("row-three");
                self.dirty.dirty_rows.push(3);
            }
            "DIRTY_OOB" => {
                self.dirty.dirty_rows.push(self.size.rows.get());
            }
            "BIG_SCROLL" => {
                self.dirty.scroll_delta += i32::from(self.size.rows.get());
            }
            "CURSOR" => {
                self.cursor.col += 1;
            }
            "CURSOR_HOME" => {
                self.cursor.row = 0;
                events.push(VtEvent::Osc133 { payload: "D;0".into(), at: at(self.first_active_line) });
            }
            "MODES" => {
                self.modes.mouse = !self.modes.mouse;
                self.gens.modes += 1;
            }
            "PALETTE" => {
                self.gens.palette += 1;
            }
            "IMAGES" => {
                self.gens.images += 1;
            }
            "ALT" => {
                self.epoch += 1;
                self.modes.alt_screen = !self.modes.alt_screen;
                self.gens.modes += 1;
                self.dirty.full_dirty = true;
            }
            "SYNC_REARM" => {
                events.push(VtEvent::SyncOutput(false));
                events.push(VtEvent::SyncOutput(true));
            }
            "NOOP" => {}
            _ if !text.is_empty() => {
                self.rows[0] = String::from(text);
                self.dirty.dirty_rows.push(0);
                self.gens.grid += 1;
            }
            _ => {}
        }
    }

    fn resize(&mut self, size: GridSize, _cell_px: CellPx, events: &mut Vec<VtEvent>) -> bool {
        if self.fail_next_resize {
            self.fail_next_resize = false;
            return false;
        }
        if size == self.size {
            return true;
        }
        self.size = size;
        self.epoch += 1;
        events.push(VtEvent::SyncOutput(false));
        events.push(VtEvent::DeviceResponse(b"\x1b[48;10;20t".to_vec()));
        self.rows.resize(usize::from(size.rows.get()), String::new());
        self.dirty.full_dirty = true;
        true
    }

    fn meta(&self) -> VtSnapshotMeta {
        VtSnapshotMeta {
            epoch: self.epoch,
            size: self.size,
            first_active_line: self.first_active_line,
            scrollback_lines: self.scrollback,
            cursor: self.cursor,
            modes: self.modes,
            images_gen: self.gens.images,
        }
    }

    fn anchor_pos(&self, anchor: AnchorId) -> Option<AnchorPos> {
        let showing = (anchor.0 & ALT_ANCHOR != 0) == self.modes.alt_screen;
        placed(anchor).filter(|at| showing && at.line >= self.meta().oldest_line())
    }

    fn retain_anchors(&mut self, keep: &[AnchorId]) {
        self.retained.push(keep.to_vec());
    }

    fn generations(&self) -> VtGenerations {
        self.gens
    }

    fn palette_overrides(&self) -> PaletteOverrides {
        PaletteOverrides::default()
    }

    fn take_dirty_viewport(&mut self) -> DirtyViewport {
        core::mem::take(&mut self.dirty)
    }

    fn extract_viewport_rows(&self, rows: &[u16], out: &mut Vec<PackedRow>) {
        for &r in rows {
            assert!(usize::from(r) < self.rows.len(), "out-of-bounds viewport row {r} >= {}", self.rows.len());
            let t = &self.rows[usize::from(r)];
            let runs = if t.is_empty() {
                vec![]
            } else {
                vec![PackedRun {
                    col_start: 0,
                    col_len: t.len() as u16,
                    byte_offset: 0,
                    byte_len: t.len() as u32,
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                }]
            };
            out.push(PackedRow {
                line: self.first_active_line + u64::from(r),
                flags: 0,
                text: t.clone(),
                runs,
                styles: vec![],
                links: vec![],
                pieces: vec![],
            });
        }
    }

    fn extract_history_rows(&self, from_line: u64, count: u32, _max_bytes: usize, out: &mut Vec<PackedRow>) -> bool {
        if let Some((rows, stopped)) = &self.history_reply {
            out.extend(rows.iter().cloned());
            return *stopped;
        }
        for i in 0..u64::from(count) {
            let line = from_line + i;
            if line >= self.first_active_line && (line - self.first_active_line) < self.rows.len() as u64 {
                self.extract_viewport_rows(&[(line - self.first_active_line) as u16], out);
            }
        }
        false
    }

    fn word_at(&self, pos: CellPos, _delimiters: &str) -> Option<CellSpan> {
        Some(CellSpan { start: pos, end: pos })
    }

    fn line_at(&self, line: u64) -> Option<CellSpan> {
        if let Some((start, end)) = self.wrapped_logical
            && line >= start
            && line <= end
        {
            return Some(CellSpan { start: CellPos { line: start, col: 0 }, end: CellPos { line: end, col: 3 } });
        }
        Some(CellSpan { start: CellPos { line, col: 0 }, end: CellPos { line, col: 3 } })
    }

    fn text_of(&self, span: CellSpan, _max_bytes: usize) -> String {
        self.text_of_spans.borrow_mut().push((span.start.line, span.end.line));
        if self.use_row_text_of {
            let mut out = String::new();
            for line in span.start.line..=span.end.line {
                if line > span.start.line {
                    let prev_wrapped = self.wrapped_logical.is_some_and(|(s, e)| (line - 1) >= s && (line - 1) < e);
                    if !prev_wrapped {
                        out.push('\n');
                    }
                }
                if line >= self.first_active_line
                    && let Some(row) = self.rows.get((line - self.first_active_line) as usize)
                {
                    out.push_str(row);
                }
            }
            return out;
        }
        format!("{}:{}:{}:{}", span.start.line, span.start.col, span.end.line, span.end.col)
    }

    fn text_of_rect(&self, span: CellSpan, _max_bytes: usize) -> String {
        format!("rect:{}:{}", span.start.col, span.end.col)
    }

    fn search_lines(
        &self,
        from_line: u64,
        to_line: u64,
        needle: &str,
        _case_sensitive: bool,
        limit: usize,
        out: &mut Vec<CellSpan>,
    ) -> bool {
        self.last_search_range.set((from_line, to_line));
        self.search_calls.set(self.search_calls.get() + 1);
        if let Some((spans, trunc)) = &self.search_override {
            out.extend(spans.iter().copied());
            return *trunc;
        }
        if needle.contains("__TRUNC__") {
            return true;
        }
        if needle == "__OOB_SPAN__" && from_line < to_line {
            // One span below from_line, one span at end_line == to_line, and one valid span inside [from_line, to_line)
            if from_line > 0 {
                out.push(CellSpan {
                    start: CellPos { line: from_line - 1, col: 0 },
                    end: CellPos { line: from_line, col: 0 },
                });
            }
            out.push(CellSpan { start: CellPos { line: from_line, col: 0 }, end: CellPos { line: to_line, col: 0 } });
            out.push(CellSpan { start: CellPos { line: from_line, col: 0 }, end: CellPos { line: from_line, col: 1 } });
            return false;
        }
        if needle == "__EXACT_LIMIT__" && from_line < to_line {
            // Anchor matches on the last line of `[from_line, to_line)` (row 2 at line 3 in
            // `session_security_hardening_and_audit_fixes`) so initial SetSearch and dirty delta
            // replace the same line and stay at exact cumulative MAX_SEARCH_MATCHES.
            let target = self.first_active_line + 2;
            if from_line <= target && target < to_line {
                for _ in 0..MAX_SEARCH_MATCHES {
                    out.push(CellSpan {
                        start: CellPos { line: target, col: 0 },
                        end: CellPos { line: target, col: 0 },
                    });
                }
            }
            return false;
        }
        if needle == "__OVER_LIMIT__" && from_line < to_line {
            for _ in 0..=MAX_SEARCH_MATCHES {
                out.push(CellSpan {
                    start: CellPos { line: from_line, col: 0 },
                    end: CellPos { line: from_line, col: 0 },
                });
            }
            return false;
        }
        for line in from_line..to_line {
            if line >= self.first_active_line {
                let idx = (line - self.first_active_line) as usize;
                if let Some(text) = self.rows.get(idx)
                    && let Some(pos) = text.find(needle)
                {
                    if out.len() >= limit {
                        return true;
                    }
                    out.push(CellSpan {
                        start: CellPos { line, col: pos as u16 },
                        end: CellPos { line, col: (pos + needle.len() - 1) as u16 },
                    });
                }
            }
        }
        false
    }

    fn images(&self) -> Vec<ImagePlacement> {
        Vec::new()
    }

    fn encode_key(&mut self, key: &KeyInput, out: &mut Vec<u8>) {
        out.extend_from_slice(key.text.as_bytes());
    }

    fn encode_pointer(&mut self, ev: &PointerInput, held_buttons: &mut u8, out: &mut Vec<u8>) {
        if ev.action == PointerAction::Press && ev.button < 3 {
            *held_buttons |= 1 << ev.button;
        }
        out.push(b'M');
        out.push(b'0' + *held_buttons);
    }

    fn encode_focus(&mut self, focused: bool, out: &mut Vec<u8>) {
        out.extend_from_slice(if focused { b"I" } else { b"O" });
    }

    fn encode_paste(&mut self, text: &str, allow_unsafe: bool) -> PasteEncode {
        if !allow_unsafe && text.contains('\n') {
            PasteEncode::Unsafe
        } else {
            PasteEncode::Bytes(text.as_bytes().to_vec())
        }
    }

    fn set_cursor_defaults(&mut self, shape: CursorShape, blinking: bool) {
        self.cursor.shape = shape;
        self.cursor.blinking = blinking;
    }

    fn compress_step(&mut self, _max_pages: usize) -> CompressStep {
        CompressStep::Done
    }

    fn scrollback_bytes(&self) -> u64 {
        self.scrollback * 100
    }

    fn ensure_min_epoch(&mut self, min_epoch: u64) {
        self.epoch = self.epoch.max(min_epoch);
    }
}

#[test]
fn marks_tracker_keyed_immunity_supersede_exit_ring_and_unescape() {
    let key = sample_key();
    let mut keyed = MarksTracker::new(MarksMode::Keyed(key));
    let mut fx = Vec::new();
    assert!(!keyed.is_idle());
    assert_eq!(keyed.last_cwd(), None);
    assert_eq!(keyed.refused(), 0);

    let k = key.as_str();
    // Unvouched marks, OSC 7 CWD, bad keys, leading-zero/zero/sign seqs are ignored/refused in Keyed mode
    keyed.on_osc133("A", at(0), wall(1), &mut fx);
    keyed.on_osc633("C", at(1), wall(2), &mut fx);
    keyed.on_osc633("D;0", at(2), wall(3), &mut fx);
    keyed.on_cwd("/untrusted-osc7");
    assert_eq!(keyed.last_cwd(), None);

    keyed.on_osc633("V", at(2), wall(4), &mut fx);
    keyed.on_osc633("V;S;1;ffffffffffffffffffffffffffffffff;cmd", at(2), wall(4), &mut fx);
    keyed.on_osc633("V;S;1;short;cmd", at(2), wall(5), &mut fx);
    keyed.on_osc633(&format!("V;S;0;{k};cmd"), at(2), wall(6), &mut fx);
    keyed.on_osc633(&format!("V;S;01;{k};cmd"), at(2), wall(7), &mut fx);
    keyed.on_osc633(&format!("V;S;+1;{k};cmd"), at(2), wall(8), &mut fx);
    keyed.on_osc633(&format!("V;S;{};{k};max-seq", u64::MAX), at(2), wall(8), &mut fx);
    keyed.on_osc633(&format!("V;A;1;{k};extra"), at(2), wall(9), &mut fx);
    keyed.on_osc633(&format!("V;X;1;{k};unknown"), at(2), wall(9), &mut fx);
    assert!(fx.is_empty());
    assert!(keyed.commands(placed).is_empty());
    assert!(!keyed.is_idle());
    assert_eq!(keyed.refused(), 9);

    // Valid vouched prompt arrival (seq=1) + replay rejection (seq=1 again!)
    keyed.on_osc633(&format!("V;A;1;{k}"), at(10), wall(10), &mut fx);
    assert!(keyed.is_idle());
    assert_eq!(fx, vec![MarkEffect::PromptArrived]);
    fx.clear();
    keyed.on_osc633(&format!("V;A;1;{k}"), at(10), wall(11), &mut fx);
    assert!(fx.is_empty());
    assert_eq!(keyed.refused(), 10);

    // Valid vouched Start (seq=2) with %XX percent-decoding (preserving backslashes!) + replay rejection + mismatched Finish
    keyed.on_osc633(&format!("V;S;2;{k};echo%20%61%42%20C:\\temp\\x41"), at(11), wall(13), &mut fx);
    assert!(!keyed.is_idle());
    assert_eq!(keyed.active_vouched_seq(), Some(2));
    assert!(matches!(
        &fx[0],
        MarkEffect::CommandStarted(r)
            if r.record.id == 2 && r.record.command.as_deref() == Some("echo aB C:\\temp\\x41") && r.prompt == at(10)
                && r.record.cwd.is_none()
    ));
    assert_eq!(keyed.find_command(2).and_then(|c| c.record.command.as_deref()), Some("echo aB C:\\temp\\x41"));
    assert!(keyed.find_command(999).is_none());
    fx.clear();
    keyed.on_osc633(&format!("V;S;2;{k};replay"), at(12), wall(14), &mut fx);
    keyed.on_osc633(&format!("V;F;99;{k};0;/tmp"), at(12), wall(15), &mut fx);
    keyed.on_osc633(&format!("V;F;2;{k};+0;/tmp"), at(12), wall(16), &mut fx);
    keyed.on_osc633(&format!("V;F;2;{k};0"), at(12), wall(17), &mut fx); // missing cwd semicolon
    assert!(fx.is_empty());
    assert_eq!(keyed.refused(), 14);

    // Valid vouched Finish (seq=2) with exit code -7 & %XX CWD (all hex + stray % + Windows UNC backslashes):
    // MUST also write the finished `cwd` onto CommandRecord #2!
    keyed.on_osc633(&format!("V;F;2;{k};-7;\\\\server\\share\\a%3bb%3fc%3Fd%4Ae%3g%g3%"), at(15), wall(20), &mut fx);
    assert!(keyed.is_idle());
    assert_eq!(keyed.active_vouched_seq(), None);
    let expected_cwd = "\\\\server\\share\\a;b?c?dJe%3g%g3%";
    assert_eq!(keyed.last_cwd(), Some(expected_cwd));
    assert_eq!(fx[0], MarkEffect::CwdChanged(expected_cwd.into()));
    assert!(matches!(
        &fx[1],
        MarkEffect::CommandFinished(r)
            if r.record.outcome == CommandOutcome::Exited(VouchedExitCode::from_vouched(-7))
                && r.end == at(15)
                && r.record.cwd.as_deref() == Some(expected_cwd)
    ));
    assert_eq!(keyed.find_command(2).and_then(|c| c.record.cwd.as_deref()), Some(expected_cwd));
    assert_eq!(fx[2], MarkEffect::PromptArrived);

    // Finish without active command is refused
    fx.clear();
    keyed.on_osc633(&format!("V;F;2;{k};0;/tmp"), at(15), wall(20), &mut fx);
    assert!(fx.is_empty());
    assert_eq!(keyed.refused(), 15);

    // Command 3: NoStatus (empty status field, same cwd -> NO duplicate CwdChanged, still records cwd)
    fx.clear();
    keyed.on_osc633(&format!("V;S;3;{k};ls"), at(16), wall(21), &mut fx);
    assert!(matches!(&fx[0], MarkEffect::CommandStarted(r) if r.record.id == 3));
    fx.clear();
    keyed.on_osc633(&format!("V;F;3;{k};;\\\\server\\share\\a%3bb%3fc%3Fd%4Ae%3g%g3%"), at(17), wall(22), &mut fx);
    assert!(
        !fx.iter().any(|e| matches!(e, MarkEffect::CwdChanged(_))),
        "unchanged CWD on V;F must not emit duplicate CwdChanged"
    );
    assert!(matches!(
        &fx[0],
        MarkEffect::CommandFinished(r)
            if r.record.outcome == CommandOutcome::Unknown(UnknownReason::NoStatus)
                && r.record.cwd.as_deref() == Some(expected_cwd)
    ));

    // Command 4 -> Superseded by Command 5 -> SessionEnded
    fx.clear();
    keyed.on_osc633(&format!("V;S;4;{k};sleep"), at(18), wall(23), &mut fx);
    assert!(matches!(&fx[0], MarkEffect::CommandStarted(r) if r.record.id == 4));
    fx.clear();
    keyed.on_osc633(&format!("V;S;5;{k};pwd"), at(19), wall(24), &mut fx);
    assert!(matches!(
        &fx[0],
        MarkEffect::CommandFinished(r) if r.record.outcome == CommandOutcome::Unknown(UnknownReason::Superseded)
    ));
    assert!(matches!(&fx[1], MarkEffect::CommandStarted(r) if r.record.id == 5));
    let lines = |c: &CommandRecord| (c.prompt_line, c.output_line, c.end_line);
    let found: Vec<_> = keyed.commands(placed).iter().map(lines).collect();
    assert_eq!(
        found,
        [
            (Some(10), Some(11), Some(15)),
            (None, Some(16), Some(17)),
            (None, Some(18), Some(19)),
            (None, Some(19), None)
        ]
    );
    let nowhere = keyed.commands(|_| None);
    assert!(nowhere.iter().all(|c| lines(c) == (None, None, None)), "a place the engine cannot find has no line");
    fx.clear();
    keyed.on_session_exit(wall(30), &mut fx);
    assert!(matches!(
        &fx[0],
        MarkEffect::CommandFinished(r) if r.record.outcome == CommandOutcome::Unknown(UnknownReason::SessionEnded)
    ));

    // Claimed mode: bare `V` and `V;...` are refused (never read as claim), OSC 7 / P;Cwd dedup, E preserves `;`
    let mut claimed = MarksTracker::new(MarksMode::Claimed);
    fx.clear();
    claimed.on_osc633("V", at(0), wall(1), &mut fx);
    claimed.on_osc633(&format!("V;S;1;{k};nope"), at(0), wall(1), &mut fx);
    assert!(fx.is_empty());
    assert_eq!(claimed.refused(), 2);
    assert_eq!(claimed.on_cwd("/from-osc7"), Some(String::from("/from-osc7")));
    assert_eq!(claimed.on_cwd("/from-osc7"), None, "unchanged OSC 7 CWD must dedup");
    assert_eq!(claimed.last_cwd(), Some("/from-osc7"));
    assert_eq!(claimed.on_cwd(""), Some(String::new()), "the shell has no directory now");
    assert_eq!(claimed.last_cwd(), None);
    assert_eq!(claimed.on_cwd(""), None);
    fx.clear();
    claimed.on_osc633("P;Cwd=/from-633%20dir", at(0), wall(2), &mut fx);
    assert_eq!(claimed.last_cwd(), Some("/from-633 dir"));
    assert_eq!(fx, vec![MarkEffect::CwdChanged(String::from("/from-633 dir"))]);
    fx.clear();
    claimed.on_osc633("P;Cwd=/from-633%20dir", at(0), wall(2), &mut fx);
    assert!(fx.is_empty(), "unchanged P;Cwd must not emit duplicate CwdChanged");
    claimed.on_osc633("A", at(0), wall(3), &mut fx);
    assert!(claimed.is_idle());
    claimed.on_osc633("E;echo a; echo%20b", at(0), wall(4), &mut fx);
    fx.clear();
    claimed.on_osc133("C", at(1), wall(5), &mut fx);
    assert!(matches!(
        &fx[0],
        MarkEffect::CommandStarted(r) if r.record.id == 1 && r.record.command.as_deref() == Some("echo a; echo b")
    ));
    // Empty E; leaves pending_command None, and monotonic id advances 1 -> 2
    claimed.on_osc633("E;", at(1), wall(5), &mut fx);
    fx.clear();
    claimed.on_osc133("C", at(2), wall(6), &mut fx); // supersede in Claimed mode
    assert!(matches!(&fx[1], MarkEffect::CommandStarted(r) if r.record.id == 2 && r.record.command.is_none()));
    for i in 0..=(MAX_COMMANDS as u64 + 2) {
        fx.clear();
        claimed.on_osc133("C", at(i), wall(i), &mut fx);
        claimed.on_osc133("D;7", at(i + 1), wall(i + 1), &mut fx);
    }
    assert_eq!(claimed.commands(placed).len(), MAX_COMMANDS);
    assert_eq!(claimed.commands(placed).last().unwrap().outcome, CommandOutcome::Claimed(Some(7)));

    fx.clear();
    claimed.on_osc133("C", at(999), wall(999), &mut fx);
    fx.clear();
    claimed.on_session_exit(wall(1000), &mut fx);
    assert!(matches!(&fx[0], MarkEffect::CommandFinished(r) if r.record.outcome == CommandOutcome::Claimed(None)));
}

#[test]
fn status_table_lru_eviction_and_async_confirmation() {
    let mut table = StatusTable::default();
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);
    assert_eq!(table.root(), None);
    let mut fx = Vec::new();

    // Root Blocked status with kind, progress, app, title, message
    table.ingest_update(
        report("state=blocked;kind=permission;progress=50;app=claude;title=Run;message=Allow?"),
        wall(10),
        &mut fx,
    );
    assert!(!table.is_empty());
    assert_eq!(table.len(), 1);
    let root = table.root().unwrap();
    assert_eq!(root.state, StatusState::Blocked);
    assert_eq!(root.kind, Some(BlockedKind::Permission));
    assert_eq!(root.progress, Some(50));
    assert_eq!(root.app.as_deref(), Some("claude"));
    assert_eq!(root.title.as_deref(), Some("Run"));
    assert_eq!(root.message.as_deref(), Some("Allow?"));
    assert_eq!(root.since_ms, 10);
    assert_eq!(root.confirmed, Confirmed::Unknown);
    assert_eq!(fx.len(), 2);
    let rev = root.changed;
    assert_eq!(rev, 1);

    // Stale revision ignored; matching revision updates Confirmed
    fx.clear();
    table.apply_confirmation("", rev + 99, Confirmed::Matched, &mut fx);
    assert!(fx.is_empty());
    table.apply_confirmation("", rev, Confirmed::Matched, &mut fx);
    assert_eq!(table.root().unwrap().confirmed, Confirmed::Matched);
    assert_eq!(fx.len(), 1);

    // Empty app/title/message stay None; question & error variants parsed
    fx.clear();
    table.ingest_update(report("state=blocked;kind=question;app=;title=;message=;progress=101"), wall(25), &mut fx);
    let root = table.root().unwrap();
    assert_eq!(root.changed, 2);
    assert_eq!(root.since_ms, 10);
    assert_eq!(root.kind, Some(BlockedKind::Question));
    assert_eq!(root.app, None);
    assert_eq!(root.title, None);
    assert_eq!(root.message, None);
    assert_eq!(root.progress, None);

    table.ingest_update(report("state=blocked;kind=auth"), wall(26), &mut fx);
    assert_eq!(table.root().unwrap().kind, Some(BlockedKind::Auth));

    table.ingest_update(report("state=error;kind=permission"), wall(30), &mut fx);
    assert_eq!(table.root().unwrap().state, StatusState::Error);
    assert_eq!(table.root().unwrap().since_ms, 30);
    assert_eq!(table.root().unwrap().kind, None);

    table.ingest_update(report("state=working"), wall(32), &mut fx);
    assert_eq!(table.root().unwrap().state, StatusState::Working);

    // Odd-byte overlong UTF-8 lands mid-char at byte 512 ("a" + 300*"é" -> byte 511 is valid boundary!)
    let mut long_msg = String::from("a");
    long_msg.push_str(&"é".repeat(300));
    table.ingest_update(report(&format!("id=long;state=done;message={long_msg}")), wall(35), &mut fx);
    assert_eq!(table.get("long").unwrap().message.as_ref().unwrap().len(), 511);

    // Exceeding MAX_STATUSES evicts oldest non-root entry while preserving root ""
    for i in 0..(MAX_STATUSES + 5) {
        table.ingest_update(report(&format!("id=sub-{i};state=idle")), wall(100 + i as u64), &mut fx);
    }
    assert_eq!(table.len(), MAX_STATUSES);
    assert!(table.root().is_some());
    assert!(table.get("long").is_none());
}

#[test]
fn session_machine_view_dirty_tracking_and_individual_publish_triggers() {
    let vt = StubVt::new(40, 4);
    let mut sess = SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let k1 = (conn(1), nz_stream(1));
    let mut fx = Vec::new();

    // No views attached -> on_pty_output does NOT emit ViewsDirty
    sess.on_pty_output(b"NOOP", ts(1), wall(1), &mut fx);
    assert!(!fx.contains(&SessionEffect::ViewsDirty));

    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    assert!(fx.contains(&SessionEffect::ViewsDirty));

    // Initial full sync
    let mut frames = Vec::new();
    assert!(!sess.try_publish_view(k1, |_| false)); // rejected -> keeps dirty
    assert!(sess.try_publish_view(k1, |f| {
        frames.push(f);
        true
    }));
    assert!(frames.last().unwrap().full_sync);
    assert!(!sess.try_publish_view(k1, |_| true)); // completely clean

    // 1. Dirty row + scroll_up shifts dirty row index from 2 -> 1 and exposes row 3
    sess.on_pty_output(b"DIRTY_ROW2", ts(10), wall(10), &mut fx);
    sess.on_pty_output(b"SCROLL", ts(11), wall(11), &mut fx);
    assert!(sess.try_publish_view(k1, |f| {
        assert!(!f.full_sync);
        assert_eq!(f.scroll_delta, 1);
        let lines: Vec<u64> = f.rows.iter().map(|r| r.line).collect();
        // scrollback is now 1, row 2 shifted to viewport row 1 (abs 2), new bottom row is viewport row 3 (abs 4)
        assert_eq!(lines, vec![2, 4]);
        true
    }));

    // 2. Scroll down shifts dirty row 0 -> 1 and exposes row 0; OOB dirty row ignored
    sess.on_pty_output(b"hello", ts(12), wall(12), &mut fx); // row 0 dirty
    sess.on_pty_output(b"SCROLL_DOWN", ts(13), wall(13), &mut fx); // shifts row 0 -> row 1, marks row 0
    sess.on_pty_output(b"DIRTY_OOB", ts(14), wall(14), &mut fx); // row 4 == rows -> ignored
    assert!(sess.try_publish_view(k1, |f| {
        assert!(!f.full_sync);
        assert_eq!(f.scroll_delta, -1);
        let lines: Vec<u64> = f.rows.iter().map(|r| r.line).collect();
        assert_eq!(lines, vec![1, 2]); // abs lines scrollback(1)+0 and scrollback(1)+1
        true
    }));

    // 3. Scroll >= rows triggers full_sync
    sess.on_pty_output(b"BIG_SCROLL", ts(15), wall(15), &mut fx);
    assert!(sess.try_publish_view(k1, |f| {
        assert!(f.full_sync);
        assert_eq!(f.scroll_delta, 0);
        true
    }));

    // 4. Each individual metadata change triggers a frame when rows are clean:
    for (cmd, check_palette) in [
        (&b"SCROLL_ONLY"[..], false),
        (&b"CURSOR"[..], false),
        (&b"MODES"[..], false),
        (&b"PALETTE"[..], true),
        (&b"IMAGES"[..], false),
        (&b"ALT"[..], true),
    ] {
        sess.on_pty_output(cmd, ts(20), wall(20), &mut fx);
        assert!(
            sess.try_publish_view(k1, |f| {
                assert_eq!(f.palette.is_some(), check_palette);
                true
            }),
            "expected frame publish after {:?}",
            core::str::from_utf8(cmd)
        );
        assert!(!sess.try_publish_view(k1, |_| true));
    }
}

#[test]
fn session_machine_viewport_policies_resizes_and_pty_queue() {
    let k1 = (conn(1), nz_stream(1));
    let k2 = (conn(2), nz_stream(2));
    let mut fx = Vec::new();

    // LatestActive: picks most recently focused visible view, ignoring hidden views
    let mut s = SessionMachine::with_pty_write_cap(
        sid(1),
        StubVt::new(40, 10),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx { width: 8, height: 16 },
        8,
    );
    s.attach_stream(
        k1,
        att_for(k1),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(ViewportHint {
            size: GridSize::new(80, 24).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert_eq!(s.current_size(), GridSize::new(80, 24).unwrap());
    // Attach k2 focused -> switches to k2 (100x30)
    s.attach_stream(
        k2,
        att_for(k2),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(ViewportHint {
            size: GridSize::new(100, 30).unwrap(),
            cell_px: CellPx { width: 9, height: 18 },
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert_eq!(s.current_size(), GridSize::new(100, 30).unwrap());
    // k1 updates ViewportHint (focused=true) -> bumps viewport_seq and wins!
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::ViewportHint(ViewportHint {
            size: GridSize::new(90, 25).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert_eq!(s.current_size(), GridSize::new(90, 25).unwrap());
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::ResizePty { size, .. } if *size == GridSize::new(90, 25).unwrap()))
    );

    // Same-size ExplicitResize with different cell_px still resizes; identical (size, cell_px) is a no-op
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::ExplicitResize { size: GridSize::new(90, 25).unwrap(), cell_px: CellPx { width: 10, height: 20 } },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::ResizePty { .. })));
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(3),
        ClientMsg::ExplicitResize { size: GridSize::new(90, 25).unwrap(), cell_px: CellPx { width: 10, height: 20 } },
        &mut fx,
    );
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::ResizePty { .. })));

    // PTY write queue exact boundary (8 bytes fits; 9th byte returns ErrorCode::Pty)
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(4),
        ClientMsg::Write { data: b"12345678".to_vec() },
        &mut fx,
    );
    assert_eq!(s.pty_write_len(), 8);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Error { .. }, .. })));
    s.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(5), ClientMsg::Write { data: b"x".to_vec() }, &mut fx);
    assert!(
        fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Error { code: ErrorCode::Pty, .. }, .. }))
    );
    assert_eq!(drain_pty_write(&mut s, 8), b"12345678");
    assert_eq!(s.pty_write_len(), 0);

    // Paste unsafe gate vs confirmed paste
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(6),
        ClientMsg::Paste { text: "a\nb".into(), allow_unsafe: false },
        &mut fx,
    );
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Pasted { outcome: PasteOutcome::Unsafe }, .. }))
    );
    fx.clear();
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(7),
        ClientMsg::Paste { text: "a\nb".into(), allow_unsafe: true },
        &mut fx,
    );
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Pasted { outcome: PasteOutcome::Pasted }, .. }))
    );
    assert_eq!(drain_pty_write(&mut s, 8), b"a\nb");

    // MinFit policy + ExplicitOverride policy
    let mut min_s =
        SessionMachine::new(sid(2), StubVt::new(80, 24), ResizePolicy::MinFit, MarksMode::Claimed, CellPx::default());
    min_s.attach_stream(
        k1,
        att_for(k1),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(ViewportHint {
            size: GridSize::new(70, 20).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    min_s.attach_stream(
        k2,
        att_for(k2),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(ViewportHint {
            size: GridSize::new(50, 30).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: false,
        }),
        &mut fx,
    );
    assert_eq!(min_s.current_size(), GridSize::new(50, 20).unwrap());

    let mut exp_s = SessionMachine::new(
        sid(3),
        StubVt::new(80, 24),
        ResizePolicy::ExplicitOverride,
        MarksMode::Claimed,
        CellPx::default(),
    );
    exp_s.attach_stream(
        k1,
        att_for(k1),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(ViewportHint {
            size: GridSize::new(50, 15).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert_eq!(exp_s.current_size(), GridSize::new(80, 24).unwrap());
}

#[test]
fn exit_repairs_only_the_watch_that_missed_its_timer_push() {
    let mut sess = SessionMachine::new(
        sid(1),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    let stream = nz_stream(1);
    for id in 1..=2 {
        let key = (conn(id), stream);
        sess.attach_stream(key, att_for(key), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
        sess.handle_stream_msg(
            key,
            att_for(key),
            RequestId::from_raw(1),
            ClientMsg::SetSearch { query: "new-line".into(), case_sensitive: true },
            &mut fx,
        );
    }
    fx.clear();
    sess.on_pty_output(b"SCROLL", ts(1), wall(1), &mut fx);
    sess.poll_timers(ts(1 + SEARCH_COALESCE_MS), &mut fx);
    assert_eq!(
        fx.iter()
            .filter(|e| matches!(e, SessionEffect::Send {
        msg: BrokerMsg::SearchDelta { added, .. }, ..
    } if added.len() == 1))
            .count(),
        2
    );

    // The timer is gone and there is no further output. Only reader 2 lost its delta.
    sess.retry_search_on_exit(conn(2), stream.as_stream_id());
    fx.clear();
    sess.on_process_exit(Some(0), None, vec![], wall(500), &mut fx);
    let updates: Vec<_> = fx
        .iter()
        .filter_map(|effect| match effect {
            SessionEffect::Send { conn, msg: BrokerMsg::SearchMatches { matches, .. }, .. } => {
                Some((*conn, matches.len()))
            }
            SessionEffect::Send { msg: BrokerMsg::SearchDelta { .. }, .. } => {
                panic!("cannot repair a gap with a delta")
            }
            _ => None,
        })
        .collect();
    assert_eq!(updates, vec![(conn(2), 1)]);
    assert!(matches!(fx.first(), Some(SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. })));
}

#[test]
fn session_machine_marks_search_waiters_command_output_and_exit() {
    let mut vt = StubVt::new(40, 4);
    vt.next_events = vec![
        VtEvent::Title("t1".into()),
        VtEvent::Bell,
        VtEvent::Clipboard { selection: "c".into(), data: "clip".into() },
        VtEvent::Notification { title: "n".into(), body: "b".into() },
        VtEvent::Progress { state: ProgressState::Running, percent: Some(40) },
        VtEvent::Cwd("/work".into()),
        VtEvent::DeviceResponse(b"\x1b[1;1R".to_vec()),
        VtEvent::Osc133 { payload: "C".into(), at: at(0) },
        VtEvent::ProgramStatus(report("state=working;app=tool")),
    ];
    let mut sess = SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    assert_eq!(sess.id(), sid(1));
    assert!(sess.is_alive());

    let k1 = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);

    // Initial PTY output emits all VT events + CommandStarted (id=1) + VerifyForeground + DeviceResponse
    fx.clear();
    sess.on_pty_output(b"hello needle", ts(100), wall(100), &mut fx);
    assert_eq!(sess.title(), "t1");
    assert_eq!(drain_pty_write(&mut sess, 32), b"\x1b[1;1R");
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::VerifyForeground { app, .. } if app == "tool")));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandStarted(_), .. })));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Bell, .. })));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Clipboard { .. }, .. })));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Notification { .. }, .. })));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Progress { .. }, .. })));

    // Register 2 waiters (tests next_wait_id += 1 vs *= 1): Text waiter wakes reactively on dirty output,
    // and Idle waiter stays pending until OSC 133;D arrives!
    fx.clear();
    sess.register_wait(conn(1), RequestId::from_raw(10), WaitCondition::Text("new-line".into()), 500, ts(110), &mut fx);
    sess.register_wait(conn(1), RequestId::from_raw(11), WaitCondition::Idle, 500, ts(110), &mut fx);
    sess.register_wait(
        conn(1),
        RequestId::from_raw(12),
        WaitCondition::Status(vec![StatusState::Done]),
        500,
        ts(110),
        &mut fx,
    );
    sess.register_wait(conn(1), RequestId::from_raw(13), WaitCondition::Text("never".into()), 20, ts(110), &mut fx);

    // CommandOutput for active command id=1 returns Some("0:0:3:39"); unknown id=99 returns None
    fx.clear();
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(40), ClientMsg::Commands, &mut fx);
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(41),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(42),
        ClientMsg::CommandOutput { command_id: 99, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::CommandsReply { commands }, .. }
        if *req_id == RequestId::from_raw(40) && commands.len() == 1
    )));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. }
        if *req_id == RequestId::from_raw(41) && t == "0:0:3:39"
    )));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: None, .. }, .. }
        if *req_id == RequestId::from_raw(42)
    )));

    // Wait 13 times out at ts(130); other 3 remain pending
    fx.clear();
    sess.poll_timers(ts(130), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Timeout }, .. }
        if *req_id == RequestId::from_raw(13)
    )));

    // SetSearch + SCROLL wakes Text waiter (req 10) reactively AND schedules 150ms SearchDelta flush
    fx.clear();
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(50),
        ClientMsg::SetSearch { query: "new-line".into(), case_sensitive: true },
        &mut fx,
    );
    fx.clear();
    // Waits look for their text in the rows the feed changed.
    sess.vt_mut().use_row_text_of = true;
    sess.on_pty_output(b"SCROLL", ts(200), wall(200), &mut fx);
    sess.vt_mut().use_row_text_of = false;
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
        if *req_id == RequestId::from_raw(10)
    )));
    sess.poll_timers(ts(200 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line: 0, to_line: 5, added, .. }, .. }
        if added.len() == 1
    )));

    // Epoch change via ALT marks search for full refresh on next SearchFlush
    fx.clear();
    sess.on_pty_output(b"ALT", ts(400), wall(400), &mut fx);
    sess.poll_timers(ts(400 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. })));

    // Stream RPCs (WordAt, LineAt, TextOf, TextOfRect, FetchRows, Images, GetImageBlob, Key, Text, Pointer, Focus, SetCursorDefaults)
    let cur_epoch = sess.vt().meta().epoch;
    let stale_epoch = cur_epoch + 99;
    fx.clear();
    for (req, msg) in [
        (60, ClientMsg::FetchRows { epoch: stale_epoch, from_line: 0, count: 1 }),
        (61, ClientMsg::FetchRows { epoch: cur_epoch, from_line: 1, count: 2 }),
        (62, ClientMsg::WordAt { epoch: stale_epoch, pos: CellPos { line: 0, col: 0 } }),
        (63, ClientMsg::WordAt { epoch: cur_epoch, pos: CellPos { line: 1, col: 2 } }),
        (64, ClientMsg::LineAt { epoch: stale_epoch, line: 0 }),
        (65, ClientMsg::LineAt { epoch: cur_epoch, line: 1 }),
        (
            66,
            ClientMsg::TextOf {
                epoch: stale_epoch,
                span: CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 0, col: 1 } },
            },
        ),
        (
            67,
            ClientMsg::TextOf {
                epoch: cur_epoch,
                span: CellSpan { start: CellPos { line: 1, col: 0 }, end: CellPos { line: 1, col: 1 } },
            },
        ),
        (
            68,
            ClientMsg::TextOfRect {
                epoch: stale_epoch,
                span: CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 0, col: 1 } },
            },
        ),
        (
            69,
            ClientMsg::TextOfRect {
                epoch: cur_epoch,
                span: CellSpan { start: CellPos { line: 1, col: 0 }, end: CellPos { line: 1, col: 2 } },
            },
        ),
        (70, ClientMsg::Images),
        (71, ClientMsg::GetImageBlob { blob: BlobHash([1; 32]), offset: 0, max_bytes: 1024 }),
        (
            72,
            ClientMsg::Key(KeyInput {
                code: "KeyA".into(),
                action: KeyAction::Press,
                modifiers: 0,
                text: "a".into(),
                unshifted_codepoint: 0,
                composed: false,
            }),
        ),
        (73, ClientMsg::Text { text: "b".into() }),
        (
            74,
            ClientMsg::Pointer(PointerInput {
                action: PointerAction::Press,
                button: 0,
                modifiers: 0,
                x_px: 0,
                y_px: 0,
                cell_px: CellPx::default(),
            }),
        ),
        (75, ClientMsg::Focus { focused: true }),
        (76, ClientMsg::SetCursorDefaults { shape: CursorShape::Underline, blinking: true }),
    ] {
        sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(req), msg, &mut fx);
    }
    assert_eq!(drain_pty_write(&mut sess, 32), b"abM1I");
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. }, .. } if *req_id == RequestId::from_raw(60))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Rows { .. }, .. } if *req_id == RequestId::from_raw(61))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. }, .. } if *req_id == RequestId::from_raw(62))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::SpanReply { span: Some(_) }, .. } if *req_id == RequestId::from_raw(63))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. }, .. } if *req_id == RequestId::from_raw(64))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::SpanReply { span: Some(_) }, .. } if *req_id == RequestId::from_raw(65))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. }, .. } if *req_id == RequestId::from_raw(66))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::TextReply { text, .. }, .. } if *req_id == RequestId::from_raw(67) && text == "1:0:1:1")));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. }, .. } if *req_id == RequestId::from_raw(68))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::TextReply { text, .. }, .. } if *req_id == RequestId::from_raw(69) && text == "rect:0:2")));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::ImagesReply { .. }, .. } if *req_id == RequestId::from_raw(70))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::FetchImageBlob { .. })));
    assert!(fx.iter().any(
        |e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Ok, .. } if *req_id == RequestId::from_raw(76))
    ));

    // Process exit: wakes WaitCondition::Exit with Met, remaining non-Exit waiters (Idle=11, Status=12) with Exited,
    // sets is_alive = false, and calling on_process_exit a second time is a no-op!
    fx.clear();
    sess.register_wait(conn(1), RequestId::from_raw(14), WaitCondition::Exit, 500, ts(450), &mut fx);
    sess.on_process_exit(Some(0), None, Vec::new(), wall(460), &mut fx);
    assert!(!sess.is_alive());
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited }, .. } if *req_id == RequestId::from_raw(11))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited }, .. } if *req_id == RequestId::from_raw(12))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } if *req_id == RequestId::from_raw(14))));
    fx.clear();
    sess.on_process_exit(Some(1), None, Vec::new(), wall(465), &mut fx);
    assert!(fx.is_empty());

    // After exit: WaitCondition::Exit resolves Met immediately; WaitCondition::Idle resolves Exited immediately
    sess.register_wait(conn(1), RequestId::from_raw(15), WaitCondition::Exit, 500, ts(470), &mut fx);
    sess.register_wait(conn(1), RequestId::from_raw(16), WaitCondition::Idle, 500, ts(470), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } if *req_id == RequestId::from_raw(15))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited }, .. } if *req_id == RequestId::from_raw(16))));

    // DEC 2026 sync hold + Status waiter waking reactively + Idle waiter waking reactively on OSC 633;D
    let mut vt2 = StubVt::new(40, 4);
    vt2.next_events = vec![VtEvent::SyncOutput(true)];
    let mut s2 = SessionMachine::new(sid(2), vt2, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s2.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    fx.clear();
    s2.on_pty_output(b"x", ts(500), wall(500), &mut fx);
    assert!(s2.is_sync_held());
    assert!(!fx.contains(&SessionEffect::ViewsDirty)); // suppressed while sync-held!
    assert!(!s2.try_publish_view(k1, |_| true));
    assert_eq!(s2.next_deadline(), Some(ts(500 + SYNC_HOLD_MAX_MS)));
    s2.poll_timers(ts(500 + SYNC_HOLD_MAX_MS), &mut fx);
    assert!(!s2.is_sync_held());
    assert!(fx.contains(&SessionEffect::ViewsDirty));

    // Reactive Idle + Status waiters
    fx.clear();
    s2.register_wait(conn(1), RequestId::from_raw(80), WaitCondition::Idle, 500, ts(2_000), &mut fx);
    s2.register_wait(
        conn(1),
        RequestId::from_raw(81),
        WaitCondition::Status(vec![StatusState::Done]),
        500,
        ts(2_000),
        &mut fx,
    );
    s2.register_wait(conn(2), RequestId::from_raw(82), WaitCondition::Exit, 500, ts(2_000), &mut fx);
    s2.cancel_waiters_for_conn(conn(2));

    let mut vt3 = StubVt::new(40, 4);
    vt3.next_events =
        vec![VtEvent::Osc633 { payload: "D;0".into(), at: at(0) }, VtEvent::ProgramStatus(report("state=done"))];
    let mut s3 = SessionMachine::new(sid(3), vt3, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s3.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s3.register_wait(conn(1), RequestId::from_raw(90), WaitCondition::Idle, 500, ts(2_000), &mut fx);
    s3.register_wait(
        conn(1),
        RequestId::from_raw(91),
        WaitCondition::Status(vec![StatusState::Done]),
        500,
        ts(2_000),
        &mut fx,
    );
    fx.clear();
    s3.on_pty_output(b"done", ts(2_010), wall(2_010), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } if *req_id == RequestId::from_raw(90))));
    // Hostile/unattributed `state=done` without `app=` stays Confirmed::Unknown and MUST NOT wake WaitCondition::Status!
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { .. }, .. } if *req_id == RequestId::from_raw(91))));
    // Verified `state=done;app=agent` confirmed Matched DOES wake the waiting client!
    fx.clear();
    s3.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("state=done;app=agent"))];
    s3.on_pty_output(b"v", ts(2_015), wall(2_015), &mut fx);
    let ch_s3 = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::VerifyForeground { changed, .. } => Some(*changed),
            _ => None,
        })
        .expect("expected VerifyForeground");
    fx.clear();
    s3.apply_status_confirmation("", ch_s3, Confirmed::Matched, ts(1), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } if *req_id == RequestId::from_raw(91))));

    // Detach cleans up views
    sess.detach_stream(k1, &mut fx);
    assert!(sess.view_subscribers().is_empty());
}

#[test]
fn session_edge_cases_and_boundary_invariants() {
    let mut fx = Vec::new();

    // 1. ViewSubscriber::apply_dirty boundaries:
    //    - same epoch + dirty.full_dirty -> forces full_sync
    //    - dirty row 0 shifted up by +1 -> dropped (moved == -1)
    //    - dirty row 3 (rows - 1) shifted down by -1 -> dropped (moved == rows)
    //    - out-of-bounds dirty row r == rows -> NOT emitted in frame
    let mut vt = StubVt::new(40, 4);
    vt.dirty.full_dirty = false;
    let mut sess = SessionMachine::new(sid(10), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let k1 = (conn(1), nz_stream(1));
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    assert!(sess.try_publish_view(k1, |_| true)); // initial full sync establishes last_epoch = Some(1)

    // Same epoch + full_dirty=true -> full_sync frame!
    sess.on_pty_output(b"FULL_DIRTY", ts(1), wall(1), &mut fx);
    let mut full_seen = false;
    assert!(sess.try_publish_view(k1, |f| {
        full_seen = f.full_sync;
        true
    }));
    assert!(full_seen);

    // Dirty row 0 + scroll +1 -> row 0 shifts to -1 and is dropped (no rows in frame, only scroll_delta = +1)
    sess.on_pty_output(b"DIRTY_ROW0", ts(2), wall(2), &mut fx);
    sess.on_pty_output(b"SCROLL_ONLY", ts(3), wall(3), &mut fx);
    let mut frame_rows = Vec::new();
    let mut frame_delta = 0;
    assert!(sess.try_publish_view(k1, |f| {
        frame_rows = f.rows.iter().map(|r| r.line).collect();
        frame_delta = f.scroll_delta;
        true
    }));
    assert_eq!(frame_delta, 1);
    assert!(frame_rows.is_empty());

    // Dirty row 3 (rows - 1) + scroll -1 -> row 3 shifts to 4 (== rows) and is dropped!
    sess.on_pty_output(b"DIRTY_ROW3", ts(4), wall(4), &mut fx);
    sess.on_pty_output(b"SCROLL_DOWN_ONLY", ts(5), wall(5), &mut fx);
    assert!(sess.try_publish_view(k1, |f| {
        frame_rows = f.rows.iter().map(|r| r.line).collect();
        frame_delta = f.scroll_delta;
        true
    }));
    assert_eq!(frame_delta, -1);
    assert!(frame_rows.is_empty());

    // Dirty OOB row (r == rows) must be ignored -> frame must NOT even publish!
    sess.on_pty_output(b"DIRTY_OOB", ts(6), wall(6), &mut fx);
    assert!(!sess.try_publish_view(k1, |_| true));

    // 2. attach_stream viewport_seq monotonicity: attaching 2 views with initial_viewport under LatestActive
    //    must choose the SECOND view's size (kills viewport_seq += 1 -> *= 1).
    let mut s_vp = SessionMachine::new(
        sid(11),
        StubVt::new(40, 10),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let hint1 = ViewportHint {
        size: GridSize::new(50, 15).unwrap(),
        cell_px: CellPx::default(),
        visible: true,
        focused: false,
    };
    let hint2 = ViewportHint {
        size: GridSize::new(70, 22).unwrap(),
        cell_px: CellPx::default(),
        visible: true,
        focused: false,
    };
    s_vp.attach_stream(
        (conn(2), nz_stream(1)),
        att_for((conn(2), nz_stream(1))),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(hint2),
        &mut fx,
    );
    s_vp.attach_stream(
        (conn(1), nz_stream(1)),
        att_for((conn(1), nz_stream(1))),
        SubFlags::from_bits(SubFlags::VIEW).unwrap(),
        Some(hint1),
        &mut fx,
    );
    assert_eq!(s_vp.current_size(), GridSize::new(50, 15).unwrap());

    // 3. cancel_waiters_for_conn cancels ONLY the disconnected conn's waiters, keeping other conns' waiters live!
    let mut s_wait = SessionMachine::new(
        sid(12),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    fx.clear();
    s_wait.register_wait(conn(1), RequestId::from_raw(1), WaitCondition::Exit, 50, ts(10), &mut fx);
    s_wait.register_wait(conn(2), RequestId::from_raw(2), WaitCondition::Exit, 50, ts(10), &mut fx);
    s_wait.cancel_waiters_for_conn(conn(1));
    s_wait.poll_timers(ts(100), &mut fx);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { conn: c, .. } if *c == conn(1))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { conn: c, req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Timeout }, .. } if *c == conn(2) && *req_id == RequestId::from_raw(2))));

    // 4. apply_status_confirmation propagates Confirmed::Matched via ProgramStatus broadcast!
    let mut vt_st = StubVt::new(40, 4);
    vt_st.next_events = vec![VtEvent::ProgramStatus(report("state=blocked;app=claude"))];
    let mut s_st =
        SessionMachine::new(sid(13), vt_st, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_st.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    fx.clear();
    s_st.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    s_st.apply_status_confirmation("", 1, Confirmed::Matched, ts(11), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatus(r), .. } if r.confirmed == Confirmed::Matched)));

    // 5. SearchWatch coalesce & compute_dirty_abs_range:
    //    - NOOP chunk (scrollback unchanged, dirty_rows empty) must NOT schedule SearchFlush timer!
    //    - DIRTY_ROW2 (abs = 2 > 0, scrollback unchanged, full_dirty = false) MUST match WaitCondition::Text AND
    //      schedule SearchFlush once; a second dirty chunk before deadline must NOT postpone the deadline!
    let mut vt_srch = StubVt::new(40, 4);
    vt_srch.dirty.full_dirty = false;
    vt_srch.use_row_text_of = true;
    let mut s_srch =
        SessionMachine::new(sid(14), vt_srch, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_srch.attach_stream(
        k1,
        att_for(k1),
        SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
        None,
        &mut fx,
    );
    fx.clear();
    s_srch.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "row-two".into(), case_sensitive: true },
        &mut fx,
    );
    assert_eq!(s_srch.next_deadline(), None);
    s_srch.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    assert_eq!(s_srch.next_deadline(), None); // kills > -> >= and < -> <= in compute_dirty_abs_range and && -> ||!

    // Register WaitCondition::Text for "row-two" on row 2 (abs = 2): kills abs + 1 -> abs - 1 / abs * 1!
    fx.clear();
    s_srch.register_wait(conn(1), RequestId::from_raw(2), WaitCondition::Text("row-two".into()), 500, ts(20), &mut fx);
    s_srch.on_pty_output(b"DIRTY_ROW2", ts(20), wall(20), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } if *req_id == RequestId::from_raw(2))));
    assert_eq!(s_srch.next_deadline(), Some(ts(20 + SEARCH_COALESCE_MS)));
    // Second dirty chunk before SearchFlush deadline must preserve the original coalesce deadline!
    s_srch.on_pty_output(b"DIRTY_ROW3", ts(100), wall(100), &mut fx);
    assert_eq!(s_srch.next_deadline(), Some(ts(20 + SEARCH_COALESCE_MS)));

    // 6. apply_resize: a grid-size change (new_epoch != prev_epoch) flushes searches at once, and neither it
    //    nor a cell_px-only change takes a command's places from it!
    let mut vt_rs = StubVt::new(40, 4);
    vt_rs.next_events =
        vec![VtEvent::Osc133 { payload: "C".into(), at: at(0) }, VtEvent::Osc133 { payload: "D;0".into(), at: at(1) }];
    let mut s_rs =
        SessionMachine::new(sid(15), vt_rs, ResizePolicy::ExplicitOverride, MarksMode::Claimed, CellPx::default());
    s_rs.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_rs.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    // Single-line command output: it ended at the start of line 1, so line 0 is all of it.
    s_rs.on_pty_output(b"NOOP", ts(11), wall(11), &mut fx);
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. } if *req_id == RequestId::from_raw(1) && t == "0:0:0:39")));

    // Active search watch flushes immediately on epoch-bumping resize!
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(10),
        ClientMsg::SetSearch { query: "foo".into(), case_sensitive: true },
        &mut fx,
    );
    s_rs.on_pty_output(b"DIRTY_ROW2", ts(12), wall(12), &mut fx); // schedules SearchFlush timer

    // CellPx-only resize keeps the epoch, the places and what the search has found.
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::ExplicitResize { size: GridSize::new(40, 4).unwrap(), cell_px: CellPx { width: 12, height: 24 } },
        &mut fx,
    );
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. })));
    assert!(s_rs.next_deadline().is_some(), "the pending search flush is still to come");
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(3),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(_), .. }, .. } if *req_id == RequestId::from_raw(3))));

    // A grid resize bumps the epoch and keeps the places. The search runs again when the pending timer fires,
    // once for however many resizes came before it.
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(4),
        ClientMsg::ExplicitResize { size: GridSize::new(50, 5).unwrap(), cell_px: CellPx { width: 12, height: 24 } },
        &mut fx,
    );
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. })));
    let searches = s_rs.vt().search_calls.get();
    s_rs.poll_timers(ts(12 + SEARCH_COALESCE_MS), &mut fx);
    let epoch = s_rs.vt().meta().epoch;
    assert!(fx.iter().any(
        |e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchMatches { epoch: e, .. }, .. } if *e == epoch)
    ));
    assert_eq!(s_rs.vt().search_calls.get(), searches + 1);
    assert_eq!(s_rs.next_deadline(), None);
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(5),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. } if *req_id == RequestId::from_raw(5) && t == "0:0:0:49")));

    // 7. A command that ended before its output began (the cursor went home) printed nothing.
    let mut vt_cmd = StubVt::new(40, 4);
    vt_cmd.cursor.row = 2;
    vt_cmd.next_events = vec![VtEvent::Osc133 { payload: "C".into(), at: at(2) }];
    let mut s_cmd =
        SessionMachine::new(sid(16), vt_cmd, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_cmd.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_cmd.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    s_cmd.on_pty_output(b"CURSOR_HOME", ts(11), wall(11), &mut fx);
    fx.clear();
    s_cmd.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. } if *req_id == RequestId::from_raw(1) && t.is_empty())));

    // 8. Non-prompt mark (Osc133("C")) must NOT wake WaitCondition::Idle; PromptArrived (Osc133("A")) DOES wake it.
    let mut vt_cmd2 = StubVt::new(40, 4);
    vt_cmd2.next_events = vec![VtEvent::Osc133 { payload: "C".into(), at: at(0) }];
    let mut s_idle =
        SessionMachine::new(sid(17), vt_cmd2, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    fx.clear();
    s_idle.register_wait(conn(1), RequestId::from_raw(1), WaitCondition::Idle, 500, ts(10), &mut fx);
    s_idle.on_pty_output(b"NOOP", ts(20), wall(20), &mut fx);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));
}

#[test]
fn session_security_hardening_and_audit_fixes() {
    let mut fx = Vec::new();
    let k1 = (conn(1), nz_stream(1));
    let k2 = (conn(2), nz_stream(1));

    // 1. Opposing-sign scrolls coalesced before publish degrade to full_sync; scrollback clear triggers publish
    let mut vt = StubVt::new(40, 4);
    vt.dirty.full_dirty = false;
    let mut sess = SessionMachine::new(sid(20), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    assert!(sess.try_publish_view(k1, |_| true));
    sess.on_pty_output(b"SCROLL_ONLY", ts(1), wall(1), &mut fx);
    sess.on_pty_output(b"SCROLL_DOWN_ONLY", ts(2), wall(2), &mut fx);
    let mut full = false;
    assert!(sess.try_publish_view(k1, |f| {
        full = f.full_sync;
        true
    }));
    assert!(full);

    // Scrollback eviction + scrollback clear both trigger frame updates even without dirty viewport rows
    sess.on_pty_output(b"SCROLL", ts(3), wall(3), &mut fx);
    assert!(sess.try_publish_view(k1, |_| true));
    sess.on_pty_output(b"EVICT_SB", ts(4), wall(4), &mut fx);
    assert!(sess.try_publish_view(k1, |f| {
        assert_eq!(f.first_active_line, 2);
        assert_eq!(f.scrollback_lines, 1);
        true
    }));
    sess.on_pty_output(b"CLEAR_SB", ts(5), wall(5), &mut fx);
    assert!(sess.try_publish_view(k1, |f| {
        assert_eq!(f.scrollback_lines, 0);
        true
    }));

    // 2. Unattached stream rejected (NoSuchStream) and non-VIEW ViewportHint rejected (Malformed)
    fx.clear();
    sess.handle_stream_msg(k2, att_for(k2), RequestId::from_raw(1), ClientMsg::Commands, &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { msg: BrokerMsg::Error { code: ErrorCode::NoSuchStream, .. }, .. }
        ))
    );

    sess.attach_stream(k2, att_for(k2), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    fx.clear();
    sess.handle_stream_msg(
        k2,
        att_for(k2),
        RequestId::from_raw(2),
        ClientMsg::ViewportHint(ViewportHint {
            size: GridSize::new(30, 10).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Error { code: ErrorCode::Malformed, .. }, .. }))
    );

    // 3. Pause / Resume reference counting + automatic unpause on detach_stream
    fx.clear();
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(10), ClientMsg::Pause, &mut fx);
    assert!(fx.contains(&SessionEffect::SetPtyPaused(true)));
    fx.clear();
    sess.handle_stream_msg(k2, att_for(k2), RequestId::from_raw(11), ClientMsg::Pause, &mut fx);
    assert!(!fx.contains(&SessionEffect::SetPtyPaused(true))); // already paused
    fx.clear();
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(12), ClientMsg::Resume, &mut fx);
    assert!(!fx.contains(&SessionEffect::SetPtyPaused(false))); // k2 still holds pause
    fx.clear();
    sess.detach_stream(k2, &mut fx);
    assert!(fx.contains(&SessionEffect::SetPtyPaused(false))); // last pauser detached -> unpaused!

    // 4. Progress normalization, VerifyForeground batch coalescing, and EpochChanged in stream order
    // (Progress replaces state, so only the last of a feed is sent: one feed per normalization case.)
    let mut s_ev = SessionMachine::new(
        sid(21),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    s_ev.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    for (state, raw, normalized) in [
        (ProgressState::Indeterminate, Some(80), None),
        (ProgressState::None, Some(50), None),
        (ProgressState::Running, Some(250), Some(100)),
    ] {
        s_ev.vt_mut().next_events = vec![VtEvent::Progress { state, percent: raw }];
        fx.clear();
        s_ev.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
        assert!(fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { msg: BrokerMsg::Progress { state: s, percent }, .. }
            if *s == state && *percent == normalized
        )));
    }
    s_ev.vt_mut().next_events = vec![
        VtEvent::ProgramStatus(report("id=a;state=working;app=one")),
        VtEvent::ProgramStatus(report("id=a;state=done;app=two")),
        VtEvent::EpochChanged,
    ];
    fx.clear();
    s_ev.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    let verify_count = fx.iter().filter(|e| matches!(e, SessionEffect::VerifyForeground { .. })).count();
    assert_eq!(verify_count, 1);
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::VerifyForeground { id, changed: 2, app } if id == "a" && app == "two"))
    );

    // 5. DEC 2026 anti-starvation: 2026l + 2026h before any frame flushes CANNOT extend SYNC_HOLD_MAX_MS!
    //    And on_process_exit releases sync hold & clears pty_write_queue & rejects future writes!
    let mut vt_sync = StubVt::new(40, 4);
    vt_sync.next_events = vec![VtEvent::SyncOutput(true)];
    let mut s_sync = SessionMachine::with_pty_write_cap(
        sid(22),
        vt_sync,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
        10,
    );
    s_sync.attach_stream(
        k1,
        att_for(k1),
        SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(),
        None,
        &mut fx,
    );
    s_sync.on_pty_output(b"x", ts(1_000), wall(1_000), &mut fx);
    assert_eq!(s_sync.next_deadline(), Some(ts(1_000 + SYNC_HOLD_MAX_MS)));
    // Attempt starvation at t=1900 by toggling 2026l + 2026h without publishing a frame
    s_sync.on_pty_output(b"SYNC_REARM", ts(1_900), wall(1_900), &mut fx);
    assert_eq!(s_sync.next_deadline(), Some(ts(1_000 + SYNC_HOLD_MAX_MS))); // NOT pushed to 2900!
    // After expiry at t=2000, trying to re-arm at t=2050 BEFORE publishing still does NOT hold!
    s_sync.poll_timers(ts(2_000), &mut fx);
    assert!(!s_sync.is_sync_held());
    s_sync.on_pty_output(b"SYNC_REARM", ts(2_050), wall(2_050), &mut fx);
    assert!(!s_sync.is_sync_held());
    assert!(s_sync.try_publish_view(k1, |_| true)); // publishing resets anti-starvation window!
    s_sync.on_pty_output(b"SYNC_REARM", ts(2_100), wall(2_100), &mut fx);
    assert!(s_sync.is_sync_held());

    // DSR sub-quota leaves half the queue free for interactive user input!
    s_sync.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::Write { data: b"1234".to_vec() },
        &mut fx,
    );
    assert_eq!(s_sync.pty_write_len(), 4);
    // Queue cap is 10, DSR cap is 5; DSR of 6 bytes (> 5) is dropped, while user write of 8 bytes (<= 10) succeeds!
    let mut vt_dsr = StubVt::new(40, 4);
    vt_dsr.next_events = vec![VtEvent::DeviceResponse(b"123456".to_vec())];
    let mut s_dsr = SessionMachine::with_pty_write_cap(
        sid(23),
        vt_dsr,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
        10,
    );
    s_dsr.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_dsr.on_pty_output(b"NOOP", ts(1), wall(1), &mut fx);
    assert_eq!(s_dsr.pty_write_len(), 0); // 6 > 10/2 rejected!
    s_dsr.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::Write { data: b"12345678".to_vec() },
        &mut fx,
    );
    assert_eq!(s_dsr.pty_write_len(), 8); // user input still works!

    // on_process_exit releases sync hold, clears pty_write_queue, and rejects subsequent PTY writes
    fx.clear();
    s_sync.on_process_exit(Some(0), None, Vec::new(), wall(2_200), &mut fx);
    assert!(!s_sync.is_sync_held());
    assert_eq!(s_sync.pty_write_len(), 0);
    assert!(fx.contains(&SessionEffect::ViewsDirty));
    fx.clear();
    s_sync.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::Write { data: b"hi".to_vec() },
        &mut fx,
    );
    assert!(
        fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Error { code: ErrorCode::Pty, .. }, .. }))
    );

    // 6. MAX_WAITERS_PER_SESSION cap returns ResourceLimit
    let mut s_lim = SessionMachine::new(
        sid(24),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    for i in 0..MAX_WAITERS_PER_SESSION {
        s_lim.register_wait(conn(1), RequestId::from_raw(i as u32 + 1), WaitCondition::Exit, 500, ts(1), &mut fx);
    }
    fx.clear();
    s_lim.register_wait(conn(1), RequestId::from_raw(999), WaitCondition::Exit, 500, ts(1), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. }, .. }
    )));

    // 7. SearchWatch eviction delta, OOB span clamp on TextOf/TextOfRect, GetImageBlob max_bytes clamp,
    //    and SearchFlush timer cancelled when last search cleared or detached!
    let mut vt_s = StubVt::new(40, 4);
    vt_s.dirty.full_dirty = false;
    let mut s_s = SessionMachine::new(sid(25), vt_s, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_s.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "row".into(), case_sensitive: true },
        &mut fx,
    );
    // Evicting scrollback advances oldest_line -> schedules SearchFlush and emits eviction SearchDelta [0, 1)
    s_s.on_pty_output(b"SCROLL", ts(10), wall(10), &mut fx);
    s_s.on_pty_output(b"EVICT_SB", ts(11), wall(11), &mut fx);
    fx.clear();
    s_s.poll_timers(ts(10 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line: 0, to_line: 1, added, .. }, .. } if added.is_empty())));

    // Clearing search cancels pending SearchFlush timer
    s_s.on_pty_output(b"DIRTY_ROW2", ts(300), wall(300), &mut fx);
    assert!(s_s.next_deadline().is_some());
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::SetSearch { query: String::new(), case_sensitive: true },
        &mut fx,
    );
    assert_eq!(s_s.next_deadline(), None);

    // TextOf / TextOfRect with inverted/OOB spans return empty string; GetImageBlob clamps max_bytes
    let ep = s_s.vt().meta().epoch;
    fx.clear();
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(3),
        ClientMsg::TextOf {
            epoch: ep,
            span: CellSpan { start: CellPos { line: 999, col: 0 }, end: CellPos { line: 1000, col: 0 } },
        },
        &mut fx,
    );
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(4),
        ClientMsg::TextOfRect {
            epoch: ep,
            span: CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 0, col: 0 } },
        },
        &mut fx,
    );
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(5),
        ClientMsg::GetImageBlob { blob: BlobHash([2; 32]), offset: 0, max_bytes: u32::MAX },
        &mut fx,
    );
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(6),
        ClientMsg::GetImageBlob { blob: BlobHash([2; 32]), offset: 0, max_bytes: 0 },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::TextReply { text, .. }, .. } if *req_id == RequestId::from_raw(3) && text.is_empty())));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::TextReply { text, .. }, .. } if *req_id == RequestId::from_raw(4) && text.is_empty())));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::FetchImageBlob { req_id, max_bytes, .. } if *req_id == RequestId::from_raw(5) && *max_bytes == BULK_CHUNK_BYTES as u32)));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::FetchImageBlob { req_id, max_bytes, .. } if *req_id == RequestId::from_raw(6) && *max_bytes == 1)));

    // Detach cancels pending SearchFlush timer when last search watch leaves
    s_s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(7),
        ClientMsg::SetSearch { query: "row".into(), case_sensitive: true },
        &mut fx,
    );
    s_s.on_pty_output(b"DIRTY_ROW2", ts(400), wall(400), &mut fx);
    assert!(s_s.next_deadline().is_some());
    s_s.detach_stream(k1, &mut fx);
    assert_eq!(s_s.next_deadline(), None);
    assert!(!fx.contains(&SessionEffect::SetPtyPaused(false))); // non-paused detach must NOT emit SetPtyPaused(false)!

    // 8. Additional exact boundary checks killing remaining mutants:
    //    - A command run on each screen is read back only while its own screen is showing.
    let mut vt_ep = StubVt::new(40, 4);
    vt_ep.next_events = vec![
        VtEvent::Osc133 { payload: "C".into(), at: at(0) },
        VtEvent::EpochChanged,
        VtEvent::Osc133 { payload: "C".into(), at: on_alt(at(1)) },
        VtEvent::Osc133 { payload: "D;0".into(), at: on_alt(at(2)) },
    ];
    let mut s_ep =
        SessionMachine::new(sid(26), vt_ep, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_ep.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_ep.on_pty_output(b"ALT", ts(1), wall(1), &mut fx);
    fx.clear();
    s_ep.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    s_ep.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::CommandOutput { command_id: 2, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: None, .. }, .. } if *req_id == RequestId::from_raw(1))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. } if *req_id == RequestId::from_raw(2) && t == "1:0:1:39")));

    // Command 1 ended on the other screen, where the one after it began, so its output cannot be read there
    // either; its start, on the screen now showing again, has a line.
    s_ep.on_pty_output(b"ALT", ts(2), wall(2), &mut fx);
    let lines = |c: &CommandRecord| (c.output_line, c.end_line);
    assert_eq!(s_ep.commands().iter().map(lines).collect::<Vec<_>>(), [(Some(0), None), (None, None)]);

    //    - SYNC_REARM at exact deadline (now == deadline) must NOT hold!
    let mut vt_sd = StubVt::new(40, 4);
    vt_sd.next_events = vec![VtEvent::SyncOutput(true)];
    let mut s_sd =
        SessionMachine::new(sid(27), vt_sd, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_sd.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    s_sd.on_pty_output(b"NOOP", ts(100), wall(100), &mut fx);
    s_sd.poll_timers(ts(100 + SYNC_HOLD_MAX_MS), &mut fx);
    s_sd.on_pty_output(b"SYNC_REARM", ts(100 + SYNC_HOLD_MAX_MS), wall(100 + SYNC_HOLD_MAX_MS), &mut fx);
    assert!(!s_sd.is_sync_held());

    //    - enqueue_device_response exact boundary (next == dsr_cap succeeds) & rejected when !alive!
    let mut vt_dr = StubVt::new(40, 4);
    vt_dr.next_events = vec![VtEvent::DeviceResponse(b"12345".to_vec())];
    let mut s_dr = SessionMachine::with_pty_write_cap(
        sid(28),
        vt_dr,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
        10,
    );
    s_dr.on_pty_output(b"NOOP", ts(1), wall(1), &mut fx);
    assert_eq!(s_dr.pty_write_len(), 5); // exact dsr_cap = 10/2 = 5 succeeds!
    s_dr.on_process_exit(Some(0), None, Vec::new(), wall(2), &mut fx);
    assert_eq!(s_dr.pty_write_len(), 0);
    // Feed DeviceResponse after process exit -> must be ignored!
    let mut vt_dr2 = StubVt::new(40, 4);
    vt_dr2.next_events = vec![VtEvent::DeviceResponse(b"ok".to_vec())];
    let mut s_dr2 =
        SessionMachine::new(sid(29), vt_dr2, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_dr2.on_process_exit(Some(0), None, Vec::new(), wall(1), &mut fx);
    s_dr2.on_pty_output(b"NOOP", ts(2), wall(2), &mut fx);
    assert_eq!(s_dr2.pty_write_len(), 0);

    //    - CLEAR_SB alone (no dirty rows, oldest_line advances 0 -> 1) schedules SearchFlush!
    //    - Normal DIRTY_ROW2 flush emits EXACTLY 1 SearchDelta (no spurious [oldest, oldest) delta!)
    //    - Dirty range fully evicted before flush (clamped_from == clamped_to) emits NO second SearchDelta!
    //    - __OOB_SPAN__, __EXACT_LIMIT__, __OVER_LIMIT__ test SearchDelta filtering and MAX_SEARCH_MATCHES cap!
    let mut vt_sf = StubVt::new(40, 4);
    vt_sf.dirty.full_dirty = false;
    let mut s_sf =
        SessionMachine::new(sid(30), vt_sf, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_sf.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_sf.on_pty_output(b"SCROLL", ts(1), wall(1), &mut fx); // first_active_line=1, scrollback=1, oldest=0
    s_sf.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "__OOB_SPAN__".into(), case_sensitive: true },
        &mut fx,
    );
    assert_eq!(s_sf.next_deadline(), None);
    // CLEAR_SB sets scrollback=0 -> oldest advances 0 -> 1 with NO dirty rows -> schedules SearchFlush!
    s_sf.on_pty_output(b"CLEAR_SB", ts(10), wall(10), &mut fx);
    assert_eq!(s_sf.next_deadline(), Some(ts(10 + SEARCH_COALESCE_MS)));
    fx.clear();
    s_sf.poll_timers(ts(10 + SEARCH_COALESCE_MS), &mut fx);
    assert_eq!(
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchDelta { .. }, .. })).count(),
        1
    );

    // DIRTY_ROW2 on __OOB_SPAN__: retains ONLY the 1 valid span (drops start < from and end == to), emits 1 delta!
    s_sf.on_pty_output(b"DIRTY_ROW2", ts(300), wall(300), &mut fx);
    fx.clear();
    s_sf.poll_timers(ts(300 + SEARCH_COALESCE_MS), &mut fx);
    let deltas: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchDelta { added, truncated, .. }, .. } => {
                Some((added.len(), *truncated))
            }
            _ => None,
        })
        .collect();
    assert_eq!(deltas, vec![(1, false)]);

    // __EXACT_LIMIT__ (len == MAX_SEARCH_MATCHES -> truncated == false) vs __OVER_LIMIT__ (len > MAX -> truncated == true)
    s_sf.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::SetSearch { query: "__EXACT_LIMIT__".into(), case_sensitive: true },
        &mut fx,
    );
    s_sf.on_pty_output(b"DIRTY_ROW2", ts(600), wall(600), &mut fx);
    fx.clear();
    s_sf.poll_timers(ts(600 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchDelta { added, truncated: false, .. }, .. } if added.len() == MAX_SEARCH_MATCHES)));

    s_sf.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(3),
        ClientMsg::SetSearch { query: "__OVER_LIMIT__".into(), case_sensitive: true },
        &mut fx,
    );
    s_sf.on_pty_output(b"DIRTY_ROW2", ts(900), wall(900), &mut fx);
    fx.clear();
    s_sf.poll_timers(ts(900 + SEARCH_COALESCE_MS), &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated: true, .. }, .. }
                if matches.len() == MAX_SEARCH_MATCHES
        )),
        "overflowing SearchDelta must promote to authoritative truncated SearchMatches: {fx:?}"
    );

    // Dirty row 0 evicted before SearchFlush -> clamped_from == clamped_to -> only eviction delta emitted, no empty dirty delta!
    s_sf.on_pty_output(b"DIRTY_ROW0", ts(1200), wall(1200), &mut fx); // dirty_range = [1, 2)
    s_sf.on_pty_output(b"EVICT_SB", ts(1201), wall(1201), &mut fx); // first_active=2, scrollback=0, oldest=2!
    // Wait: EVICT_SB sets first_active=2 > 1 so dirty_range expands to [2, 6); instead use a fresh watch where only CLEAR_SB evicts:
    let mut vt_cl = StubVt::new(40, 4);
    vt_cl.dirty.full_dirty = false;
    let mut s_cl =
        SessionMachine::new(sid(31), vt_cl, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_cl.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_cl.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "row".into(), case_sensitive: true },
        &mut fx,
    );
    s_cl.on_pty_output(b"DIRTY_ROW0", ts(1), wall(1), &mut fx); // dirty_range = [0, 1)
    s_cl.on_pty_output(b"SCROLL", ts(2), wall(2), &mut fx); // first_active=1, scrollback=1, oldest=0
    // Flush first, then mark row 0 dirty at line 1, then advance oldest past line 1 via CLEAR_SB after another scroll:
    s_cl.poll_timers(ts(200), &mut fx);
    s_cl.on_pty_output(b"DIRTY_ROW0", ts(300), wall(300), &mut fx); // dirty_range = [1, 2)
    // Make oldest jump to 2 without expanding dirty_range past 2: first_active=1, scrollback=1 -> SCROLL -> first_active=2, scrollback=2 -> wait, let's test clamp_span & command_output_page < oldest directly!
    s_cl.on_pty_output(b"SCROLL", ts(301), wall(301), &mut fx); // first_active=2, scrollback=2
    s_cl.on_pty_output(b"CLEAR_SB", ts(302), wall(302), &mut fx); // oldest=2, max_line=5, cols=40 (max_col=39)!

    // Command started at line 0 before scrollback eviction -> start_line < oldest (0 < 2) -> None!
    // Command started at line 3 -> start_line > oldest (3 > 2) -> Some!
    let mut vt_co = StubVt::new(40, 4);
    vt_co.next_events = vec![
        VtEvent::Osc133 { payload: "C".into(), at: at(0) },
        VtEvent::Osc133 { payload: "D;0".into(), at: at(0) },
        VtEvent::Osc133 { payload: "C".into(), at: at(3) },
        VtEvent::Osc133 { payload: "D;0".into(), at: at(4) },
    ];
    let mut s_co =
        SessionMachine::new(sid(32), vt_co, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_co.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s_co.on_pty_output(b"SCROLL", ts(1), wall(1), &mut fx);
    s_co.on_pty_output(b"SCROLL", ts(2), wall(2), &mut fx);
    s_co.on_pty_output(b"CLEAR_SB", ts(3), wall(3), &mut fx); // oldest = 2, total_lines = 6
    fx.clear();
    s_co.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut fx,
    );
    s_co.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::CommandOutput { command_id: 2, from: None },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: None, .. }, .. } if *req_id == RequestId::from_raw(1))));
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. } if *req_id == RequestId::from_raw(2) && t == "3:0:3:39")));

    // 9. Exhaustive clamp_span boundary table (oldest = 2, max_line = 5, max_col = 39)
    let ep_cl = s_cl.vt().meta().epoch;
    let check_text_of = |s: &mut SessionMachine<StubVt>, span: CellSpan, expected: &str| {
        let mut local_fx = Vec::new();
        s.handle_stream_msg(
            k1,
            att_for(k1),
            RequestId::from_raw(1),
            ClientMsg::TextOf { epoch: ep_cl, span },
            &mut local_fx,
        );
        let got = local_fx
            .into_iter()
            .find_map(|e| match e {
                SessionEffect::Send { msg: BrokerMsg::TextReply { text, .. }, .. } => Some(text),
                _ => None,
            })
            .expect("TextReply");
        assert_eq!(got, expected, "clamp_span mismatch for {span:?}");
    };
    // end.line < oldest (0 < 2, strictly less than oldest and != oldest) -> ""
    check_text_of(&mut s_cl, CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 0, col: 5 } }, "");
    // end.line == oldest (2 == 2) -> valid!
    check_text_of(
        &mut s_cl,
        CellSpan { start: CellPos { line: 2, col: 0 }, end: CellPos { line: 2, col: 0 } },
        "2:0:2:0",
    );
    // start.line > max_line (7 > 5) -> ""
    check_text_of(&mut s_cl, CellSpan { start: CellPos { line: 7, col: 0 }, end: CellPos { line: 8, col: 0 } }, "");
    // start.line == max_line (5 == 5) -> valid!
    check_text_of(
        &mut s_cl,
        CellSpan { start: CellPos { line: 5, col: 2 }, end: CellPos { line: 5, col: 5 } },
        "5:2:5:5",
    );
    // Straddling both oldest and max_line: start_col -> 0, end_col -> max_col (39)
    check_text_of(
        &mut s_cl,
        CellSpan { start: CellPos { line: 0, col: 10 }, end: CellPos { line: 10, col: 10 } },
        "2:0:5:39",
    );
    // End col > max_col clamped to 39 while in-bounds start stays intact; strictly right-of-grid start -> ""
    check_text_of(
        &mut s_cl,
        CellSpan { start: CellPos { line: 3, col: 5 }, end: CellPos { line: 3, col: 99 } },
        "3:5:3:39",
    );
    check_text_of(&mut s_cl, CellSpan { start: CellPos { line: 3, col: 99 }, end: CellPos { line: 3, col: 99 } }, "");
    // Inverted multi-line span (4..3) -> ""
    check_text_of(&mut s_cl, CellSpan { start: CellPos { line: 4, col: 0 }, end: CellPos { line: 3, col: 5 } }, "");
    // Inverted single-line span (3:10..3:5) -> ""
    check_text_of(&mut s_cl, CellSpan { start: CellPos { line: 3, col: 10 }, end: CellPos { line: 3, col: 5 } }, "");
    // Multi-line non-inverted span where start.col > end.col (3:10..4:5) -> valid!
    check_text_of(
        &mut s_cl,
        CellSpan { start: CellPos { line: 3, col: 10 }, end: CellPos { line: 4, col: 5 } },
        "3:10:4:5",
    );
}

#[test]
fn status_clear_per_stream_held_buttons_and_resize_side_effects() {
    use crate::status::StatusTable;
    use crate::vt::ProgramStatusUpdate;

    // 1. StatusTable Clear + ingest_update invariant enforcement (progress <= 100, non-empty optional strings)
    let mut table = StatusTable::new();
    let mut sfx = Vec::new();
    table.ingest_update(report("state=blocked;kind=permission;progress=50;app=claude"), wall(10), &mut sfx);
    assert!(table.root().is_some());
    table.ingest_update(report("state=clear"), wall(20), &mut sfx);
    assert!(table.root().is_none());

    table.ingest_update(
        ProgramStatusUpdate::Set {
            id: "sub".into(),
            state: StatusState::Working,
            kind: Some(BlockedKind::Auth), // stripped outside Blocked
            progress: Some(150),           // rejected > 100
            app: Some(String::new()),      // empty stripped
            title: Some("ok;with=sep".into()),
            message: Some("msg;state=done".into()),
        },
        wall(30),
        &mut sfx,
    );
    let sub = table.get("sub").unwrap();
    assert_eq!(sub.kind, None);
    assert_eq!(sub.progress, None);
    assert_eq!(sub.app, None);
    assert_eq!(sub.title.as_deref(), Some("ok;with=sep"));
    assert_eq!(sub.message.as_deref(), Some("msg;state=done"));
    table.ingest_update(ProgramStatusUpdate::Clear { id: "sub".into() }, wall(40), &mut sfx);
    assert!(table.get("sub").is_none());

    // 2. Per-stream held_buttons isolated across streams and cleared on blur & detach
    let mut sess = SessionMachine::new(
        sid(40),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let k1 = (conn(1), NonZeroStreamId::new(1).unwrap());
    let k2 = (conn(2), NonZeroStreamId::new(1).unwrap());
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    sess.attach_stream(k2, att_for(k2), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);

    let press0 = PointerInput {
        action: PointerAction::Press,
        button: 0,
        modifiers: 0,
        x_px: 0,
        y_px: 0,
        cell_px: CellPx::default(),
    };
    let move0 = PointerInput {
        action: PointerAction::Motion,
        button: 0,
        modifiers: 0,
        x_px: 8,
        y_px: 0,
        cell_px: CellPx::default(),
    };
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(1), ClientMsg::Pointer(press0), &mut fx);
    assert_eq!(drain_pty_write(&mut sess, 64), b"M1");
    // Stream k2 still has held_buttons == 0!
    sess.handle_stream_msg(k2, att_for(k2), RequestId::from_raw(2), ClientMsg::Pointer(move0), &mut fx);
    assert_eq!(drain_pty_write(&mut sess, 64), b"M0");
    // Blur on k1 clears k1's held_buttons!
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(3), ClientMsg::Focus { focused: false }, &mut fx);
    let _ = drain_pty_write(&mut sess, 64);
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(4), ClientMsg::Pointer(move0), &mut fx);
    assert_eq!(drain_pty_write(&mut sess, 64), b"M0");
    // Detach removes held_buttons entry cleanly
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(5), ClientMsg::Pointer(press0), &mut fx);
    let _ = drain_pty_write(&mut sess, 64);
    sess.detach_stream(k1, &mut fx);
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(6), ClientMsg::Pointer(move0), &mut fx);
    assert_eq!(drain_pty_write(&mut sess, 64), b"M0");

    // 3. Resize drains VtEvent::SyncOutput(false) and VtEvent::DeviceResponse immediately!
    let mut vt_rs = StubVt::new(40, 4);
    vt_rs.next_events = vec![VtEvent::SyncOutput(true)];
    let mut s_rs =
        SessionMachine::new(sid(41), vt_rs, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_rs.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    s_rs.on_pty_output(b"HOLD", ts(100), wall(100), &mut fx);
    assert!(s_rs.is_sync_held());
    fx.clear();
    s_rs.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(7),
        ClientMsg::ViewportHint(ViewportHint {
            size: GridSize::new(50, 10).unwrap(),
            cell_px: CellPx::default(),
            visible: true,
            focused: true,
        }),
        &mut fx,
    );
    assert!(!s_rs.is_sync_held(), "resize emitting SyncOutput(false) must release sync hold");
    assert_eq!(drain_pty_write(&mut s_rs, 64), b"\x1b[48;10;20t");
}

#[test]
fn session_machine_runtime_accessors_and_nonblocking_pty_peek_consume() {
    let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let cell_px = CellPx { width: 9, height: 18 };
    let mut sess =
        SessionMachine::new(sid(50), StubVt::new(40, 4), ResizePolicy::LatestActive, MarksMode::Keyed(key), cell_px);
    assert_eq!(sess.current_cell_px(), cell_px);
    assert_eq!(sess.marks_key(), Some(key));
    assert_eq!(sess.marks_last_seq(), 0);
    assert_eq!(sess.marks_refused(), 0);
    assert_eq!(sess.cwd(), None);
    assert!(sess.commands().is_empty());

    // Claimed session returns None for marks_key
    let claimed =
        SessionMachine::new(sid(51), StubVt::new(40, 4), ResizePolicy::LatestActive, MarksMode::Claimed, cell_px);
    assert_eq!(claimed.marks_key(), None);

    // Feed a vouched start + finish + a forged mark via vt_mut
    let mut fx = Vec::new();
    sess.vt_mut().next_events = vec![
        VtEvent::Osc633 { payload: format!("V;S;1;{};echo hi", key.as_str()), at: at(0) },
        VtEvent::Osc633 { payload: format!("V;F;1;{};0;/home/me", key.as_str()), at: at(1) },
        VtEvent::Osc633 { payload: String::from("V;S;2;ffffffffffffffffffffffffffffffff;bad"), at: at(1) },
    ];
    sess.on_pty_output(b"run", ts(10), wall(10), &mut fx);
    assert_eq!(sess.marks_last_seq(), 1);
    assert_eq!(sess.marks_refused(), 1);
    assert_eq!(sess.cwd(), Some("/home/me"));
    assert_eq!(sess.commands().len(), 1);

    // restore_from_replay monotonically advances epoch, forces full_sync, refreshes search watches,
    // resets/hydrates marks & statuses, and syncs geometry transactionally.
    let k1 = (conn(1), nz_stream(1));
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    assert!(sess.try_publish_view(k1, |_| true));
    assert!(!sess.try_publish_view(k1, |_| true));

    // peek_pty_write + consume_pty_write handle partial writes and VecDeque wraparound cleanly
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::Write { data: b"abcdefgh".to_vec() },
        &mut fx,
    );
    let mut buf = Vec::new();
    sess.peek_pty_write(3, &mut buf);
    assert_eq!(buf, b"abc");
    sess.consume_pty_write(3);
    // Push more to exercise VecDeque wraparound across head + tail slices
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::Write { data: b"ijkl".to_vec() },
        &mut fx,
    );
    sess.peek_pty_write(20, &mut buf);
    assert_eq!(buf, b"defghijkl");
    sess.consume_pty_write(9);
    assert_eq!(sess.pty_write_len(), 0);

    // Transactional restore_from_replay replaces VT, advances epoch > prev_epoch, updates geometry, and forces full_sync!
    let prev_epoch = sess.vt().meta().epoch;
    let new_sz = GridSize::new(100, 30).unwrap();
    let new_px = CellPx { width: 10, height: 20 };
    let mut fresh_vt = StubVt::new(100, 30);
    fresh_vt.epoch = 1; // lower than prev_epoch -> must be raised to prev_epoch + 1!
    fx.clear();
    restore_from_replay(
        &mut sess,
        fresh_vt,
        crate::session::RestoreKeyframe {
            cell_px: new_px,
            marks_mode: MarksMode::Keyed(key),
            marks_last_seq: 5,
            marks_active_vouched_seq: None,
            marks_refused: 2,
            last_cwd: None,
            commands: Vec::new(),
        },
        &[],
        true,
        &mut fx,
    );
    assert_eq!(sess.current_size(), new_sz);
    assert_eq!(sess.current_cell_px(), new_px);
    assert!(sess.vt().meta().epoch > prev_epoch, "restore_from_replay must bump epoch monotonically");
    assert_eq!(sess.marks_last_seq(), 5);
    assert_eq!(sess.marks_refused(), 2);
    let mut got_full = false;
    assert!(sess.try_publish_view(k1, |f| {
        got_full = f.full_sync;
        true
    }));
    assert!(got_full);
}

#[test]
fn review_mutants_rows_budget_clamp_rect_and_logical_line_expansion() {
    use crate::session::{clamp_rect_span, estimate_packed_row_bytes, truncate_rows_to_budget};

    // 1. estimate_packed_row_bytes & truncate_rows_to_budget exact boundaries
    let r0 = PackedRow {
        line: 0,
        flags: 0,
        text: "hello-world".into(),
        runs: Vec::new(),
        styles: Vec::new(),
        links: Vec::new(),
        pieces: Vec::new(),
    };
    let sz0 = estimate_packed_row_bytes(&r0);
    assert!(sz0 > 10);
    // Keep at least 1 row even when row 0 > budget; keep 2 rows when exact == budget; drop 3rd when +1 > budget
    let mut rows = vec![r0.clone(), r0.clone(), r0.clone()];
    assert!(truncate_rows_to_budget(&mut rows, 1));
    assert_eq!(rows.len(), 1);
    let mut rows2 = vec![r0.clone(), r0.clone(), r0.clone()];
    assert!(truncate_rows_to_budget(&mut rows2, 32 + sz0 * 2));
    assert_eq!(rows2.len(), 2);
    let mut rows3 = vec![r0.clone(), r0.clone(), r0.clone()];
    assert!(truncate_rows_to_budget(&mut rows3, 32 + sz0 * 2 - 1));
    assert_eq!(rows3.len(), 1);
    let mut all_fit = vec![r0.clone(), r0.clone()];
    assert!(!truncate_rows_to_budget(&mut all_fit, 32 + sz0 * 2));
    assert_eq!(all_fit.len(), 2);

    // 2. clamp_rect_span boundaries (cols=10 => max_col=9, total_lines=4 => max_line=3)
    let meta = VtSnapshotMeta {
        epoch: 1,
        size: GridSize::new(10, 4).unwrap(),
        first_active_line: 0,
        scrollback_lines: 0,
        cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
        modes: ViewModes::default(),
        images_gen: 0,
    };
    // Exact max_col boundary (9) is valid; max_col + 1 (10) returns None
    let at_edge =
        clamp_rect_span(CellSpan { start: CellPos { line: 1, col: 9 }, end: CellPos { line: 2, col: 9 } }, &meta);
    assert_eq!(at_edge, Some(CellSpan { start: CellPos { line: 1, col: 9 }, end: CellPos { line: 2, col: 9 } }));
    let past_edge =
        clamp_rect_span(CellSpan { start: CellPos { line: 1, col: 10 }, end: CellPos { line: 2, col: 12 } }, &meta);
    assert_eq!(past_edge, None);
    // Reversed columns normalized and clamped to max_col; reversed lines -> None
    let swapped =
        clamp_rect_span(CellSpan { start: CellPos { line: 1, col: 15 }, end: CellPos { line: 1, col: 3 } }, &meta);
    assert_eq!(swapped, Some(CellSpan { start: CellPos { line: 1, col: 3 }, end: CellPos { line: 1, col: 9 } }));
    assert_eq!(
        clamp_rect_span(CellSpan { start: CellPos { line: 3, col: 0 }, end: CellPos { line: 1, col: 5 } }, &meta),
        None
    );

    // 3. Soft-wrapped logical line expansion in SearchDelta & text waiters
    let mut vt = StubVt::new(10, 4);
    vt.wrapped_logical = Some((1, 2));
    let mut s = SessionMachine::new(sid(40), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let k1 = (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let mut fx = Vec::new();
    s.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    s.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "foo".into(), case_sensitive: false },
        &mut fx,
    );
    // Dirtying only row 1 must expand the search delta range to [1, 3) (covering wrapped row 2)!
    s.vt_mut().cursor.row = 1;
    s.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![1], full_dirty: false };
    s.on_pty_output(b"NOOP", ts(10), wall(10), &mut fx);
    fx.clear();
    s.poll_timers(ts(200), &mut fx);
    assert_eq!(s.vt().last_search_range.get(), (1, 3));
    // Dirtying only row 2 must expand backward to [1, 3) as well!
    s.vt_mut().cursor.row = 2;
    s.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![2], full_dirty: false };
    s.on_pty_output(b"NOOP", ts(300), wall(300), &mut fx);
    fx.clear();
    s.poll_timers(ts(500), &mut fx);
    assert_eq!(s.vt().last_search_range.get(), (1, 3));
    // Empty range (lo == hi) must return (lo, lo) untouched without underflowing `hi - 1`
    assert_eq!(expand_to_logical_lines(s.vt(), 2, 2, 0, 4), (2, 2));
    assert_eq!(expand_to_logical_lines(s.vt(), 1, 2, 0, 4), (1, 3));
    assert_eq!(expand_to_logical_lines(s.vt(), 2, 3, 0, 4), (1, 3));
    // Nothing follows the last row, though it can say that it wraps.
    s.vt_mut().wrapped_logical = Some((3, 4));
    assert_eq!(expand_to_logical_lines(s.vt(), 3, 4, 0, 4), (3, 4));

    // 4. budget_frame_rows keeps at least 1 row even when budget < row0, keeps exact-boundary rows,
    //    and returns deferred viewport row offsets when over budget!
    let make_row = |line: u64, n: usize| PackedRow {
        line,
        flags: 0,
        text: "a".repeat(n),
        runs: Vec::new(),
        styles: Vec::new(),
        links: Vec::new(),
        pieces: Vec::new(),
    };
    let r10 = make_row(10, 40);
    let r11 = make_row(11, 40);
    let r13 = make_row(13, 40);
    let exact_two =
        32 + crate::session::estimate_packed_row_bytes(&r10) + crate::session::estimate_packed_row_bytes(&r11);
    let mut f_rows_tiny = vec![r10.clone(), r11.clone()];
    assert_eq!(crate::session::budget_frame_rows(&mut f_rows_tiny, 10, 1), vec![1]);
    assert_eq!(f_rows_tiny.len(), 1);
    let mut f_rows_exact = vec![r10.clone(), r11.clone(), r13.clone()];
    assert_eq!(crate::session::budget_frame_rows(&mut f_rows_exact, 10, exact_two), vec![3]);
    assert_eq!(f_rows_exact.len(), 2);
    let mut f_rows_over = vec![r10, r11, r13];
    assert_eq!(crate::session::budget_frame_rows(&mut f_rows_over, 10, exact_two - 1), vec![1, 3]);
    assert_eq!(f_rows_over.len(), 1);

    // 5. enqueue_pty_reply queues reply bytes into the PTY write buffer and emits PtyWriteReady.
    fx.clear();
    s.enqueue_pty_reply(b"\x1b_Gi=1;OK\x1b\\", &mut fx);
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::PtyWriteReady)));
    let mut reply_buf = Vec::new();
    s.peek_pty_write(64, &mut reply_buf);
    assert_eq!(reply_buf, b"\x1b_Gi=1;OK\x1b\\");

    // 6. WaitCondition::Text scans formatted text in bounded chunks.
    let mut vt_trunc = StubVt::new(40, 200);
    vt_trunc.use_row_text_of = true;
    vt_trunc.rows = (0..200).map(|i| format!("line-{i}")).collect();
    // Place a multi-line needle right across the 128-line chunk boundary (rows 127 & 128)!
    vt_trunc.rows[127] = String::from("__TRUNC__HALF1");
    vt_trunc.rows[128] = String::from("HALF2");
    let mut s_trunc =
        SessionMachine::new(sid(99), vt_trunc, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    // The multi-line needle spanning the chunk boundary matches immediately.
    fx.clear();
    s_trunc.register_wait(
        conn(1),
        RequestId::from_raw(1),
        WaitCondition::Text("__TRUNC__HALF1\nHALF2".into()),
        500,
        ts(10),
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(1)
    )));
    // An absent needle stays pending and wakes when it arrives on a dirty line.
    fx.clear();
    s_trunc.register_wait(
        conn(1),
        RequestId::from_raw(2),
        WaitCondition::Text("__TRUNC__LATE_MARKER".into()),
        500,
        ts(20),
        &mut fx,
    );
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));
    s_trunc.vt_mut().rows[190] = String::from("prefix __TRUNC__LATE_MARKER suffix");
    s_trunc.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![190], full_dirty: false };
    s_trunc.on_pty_output(b"NOOP", ts(30), wall(30), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(2)
    )));

    // Direct boundary tests on `text_matches_in_range_chunked`:
    // 1. Empty needle, empty/inverted range, and spurious leading `\n` before `from_line` return false.
    let mut vt_chunk = StubVt::new(40, 20);
    vt_chunk.use_row_text_of = true;
    vt_chunk.rows = (0..20).map(|i| format!("r{i}")).collect();
    vt_chunk.rows[0] = String::from("__TRUNC__r0");
    assert!(!crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 5, "", 4));
    assert!(!crate::session::text_matches_in_range_chunked(&vt_chunk, 5, 5, "__TRUNC__x", 4));
    assert!(!crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 4, "\n__TRUNC__r0", 4));
    // 2. Non-overlapping O(N) chunks: exact spans [0..=3], [4..=7], [8..=9].
    vt_chunk.text_of_spans.borrow_mut().clear();
    assert!(!crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 10, "__TRUNC__MISSING", 4));
    assert_eq!(*vt_chunk.text_of_spans.borrow(), vec![(0, 3), (4, 7), (8, 9)]);
    // 3. Multi-line needle spanning an unwrapped chunk boundary matches in O(N) with zero overlap!
    vt_chunk.rows[3] = String::from("__TRUNC__A");
    vt_chunk.rows[4] = String::from("B");
    vt_chunk.text_of_spans.borrow_mut().clear();
    assert!(crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 10, "__TRUNC__A\nB", 4));
    assert_eq!(*vt_chunk.text_of_spans.borrow(), vec![(0, 3), (4, 7)]);
    // 4. Single-line UTF-8 needle split across a long soft-wrapped logical line (`> chunk_lines` rows)
    //    matches seamlessly without spurious `\n`!
    vt_chunk.wrapped_logical = Some((0, 9));
    vt_chunk.rows[3] = String::from("xxxx__TRUNC__é");
    vt_chunk.rows[4] = String::from("WORLDyyyy");
    vt_chunk.text_of_spans.borrow_mut().clear();
    assert!(crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 10, "__TRUNC__éWORLD", 4));
    assert_eq!(*vt_chunk.text_of_spans.borrow(), vec![(0, 3), (4, 7)]);
    // 5. Multi-line needle preceded by a soft-wrapped line (rows 2..=3 wrapped -> row 4 unwrapped) matches!
    vt_chunk.wrapped_logical = Some((2, 3));
    vt_chunk.rows[2] = String::from("__TRUNC__WRAPPED_");
    vt_chunk.rows[3] = String::from("TAIL");
    vt_chunk.rows[4] = String::from("NEXT");
    assert!(crate::session::text_matches_in_range_chunked(&vt_chunk, 0, 10, "__TRUNC__WRAPPED_TAIL\nNEXT", 4));
    // 6. 1-byte needle (`keep == 0`) does not carry across chunks.
    vt_chunk.wrapped_logical = None;
    vt_chunk.rows[3] = String::from("abc");
    vt_chunk.rows[4] = String::from("def");
    // Using a 1-char needle isn't `__TRUNC__`, so check short carry (`combined.len() <= keep`) too:
    assert!(!crate::session::text_matches_in_range_chunked(
        &vt_chunk,
        0,
        6,
        "__TRUNC__VERY_LONG_MISSING_NEEDLE_0123456789",
        1
    ));
}

#[test]
fn session_machine_attachment_id_tracks_lifecycle_and_drops_stale_stream_msgs() {
    let mut sess = SessionMachine::new(
        sid(55),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let k1 = (conn(1), nz_stream(1));
    let a1 = StreamAttachmentId::new(101).unwrap();
    let a2 = StreamAttachmentId::new(102).unwrap();
    let mut fx = Vec::new();

    assert_eq!(sess.attachment_of(k1), None);
    sess.attach_stream(k1, a1, SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    assert_eq!(sess.attachment_of(k1), Some(a1));
    assert_eq!(sess.view_subscribers(), vec![(k1, a1)]);

    // Mismatched attachment_id on handle_stream_msg is ignored with zero effects!
    fx.clear();
    sess.handle_stream_msg(k1, a2, RequestId::from_raw(1), ClientMsg::Commands, &mut fx);
    assert!(fx.is_empty(), "stale attachment_id must emit zero effects");

    // Matching attachment_id succeeds and tags the reply with `Some(a1)`.
    sess.handle_stream_msg(k1, a1, RequestId::from_raw(2), ClientMsg::Commands, &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { attachment: Some(att), msg: BrokerMsg::CommandsReply { .. }, .. } if *att == a1
    )));

    // Publish initial full-sync frame, then mark_view_full_sync forces the next frame to be full_sync=true.
    let mut initial_full = false;
    assert!(sess.try_publish_view(k1, |f| {
        initial_full = f.full_sync;
        true
    }));
    assert!(initial_full);
    assert!(!sess.try_publish_view(k1, |_| true), "no changes => nothing to publish");
    sess.mark_view_full_sync(k1);
    let mut forced_full = false;
    assert!(sess.try_publish_view(k1, |f| {
        forced_full = f.full_sync;
        true
    }));
    assert!(forced_full, "mark_view_full_sync must force a self-contained full_sync frame");

    sess.detach_stream(k1, &mut fx);
    assert_eq!(sess.attachment_of(k1), None);
}

#[test]
fn pr5_osc7501_full_parity_spoofing_rejection_and_transactional_restore() {
    use apack_proto::types::CommandRecord;

    use crate::session::{ReplayRecord, RestoreKeyframe};
    use crate::status::{StatusEffect, confirm_foreground_app};

    // 1. confirm_foreground_app: argv[0], login shell `-`, `.exe`, path separators, aliases, interpreters, anti-spoofing.
    assert_eq!(confirm_foreground_app("claude", Some(&["/usr/local/bin/claude".into()])), Confirmed::Matched);
    assert_eq!(confirm_foreground_app("claude-code", Some(&["C:\\tools\\CLAUDE.EXE".into()])), Confirmed::Matched);
    assert_eq!(confirm_foreground_app("zsh", Some(&["-zsh".into()])), Confirmed::Matched);
    assert_eq!(
        confirm_foreground_app("codex", Some(&["node".into(), "--no-warnings".into(), "/opt/bin/codex.mjs".into()])),
        Confirmed::Matched
    );
    assert_eq!(
        confirm_foreground_app("agent", Some(&["/usr/bin/python3".into(), "-u".into(), "agent.py".into()])),
        Confirmed::Matched
    );
    assert_eq!(confirm_foreground_app("bun", Some(&["bun".into(), "--version".into()])), Confirmed::Matched);
    assert_eq!(confirm_foreground_app("node", Some(&["node".into(), ".hidden".into()])), Confirmed::Matched);
    // Anti-spoofing: trailing args of non-interpreters must NEVER match, and alias must only apply to aliased `app`!
    assert_eq!(confirm_foreground_app("claude", Some(&["/bin/cat".into(), "claude".into()])), Confirmed::Mismatched);
    assert_eq!(confirm_foreground_app("vim", Some(&["claude".into()])), Confirmed::Mismatched);
    assert_eq!(confirm_foreground_app("claude", None), Confirmed::Unknown);
    assert_eq!(confirm_foreground_app("", Some(&["claude".into()])), Confirmed::Unknown);
    assert_eq!(confirm_foreground_app("claude", Some(&["---".into()])), Confirmed::Unknown);

    // 2. Prefix-based hierarchical Clear, ancestor app inheritance & propagation, identical-report dedup, on_session_exit.
    let mut table = StatusTable::new();
    let mut sfx = Vec::new();
    table.ingest_update(report("state=working;app=claude;title=Root"), wall(10), &mut sfx);
    assert_eq!(table.root().unwrap().app.as_deref(), Some("claude"));
    // Identical report is deduplicated -> zero effects, revision unchanged!
    sfx.clear();
    let rev_before = table.root().unwrap().changed;
    table.ingest_update(report("state=working;app=claude;title=Root"), wall(11), &mut sfx);
    assert!(sfx.is_empty(), "identical status report must be deduplicated");
    assert_eq!(table.root().unwrap().changed, rev_before);

    // Child without `app` inherits ancestor `app=claude` AND emits VerifyForeground!
    sfx.clear();
    table.ingest_update(report("id=build;state=working"), wall(12), &mut sfx);
    assert_eq!(table.get("build").unwrap().app.as_deref(), Some("claude"));
    assert!(
        sfx.iter()
            .any(|e| matches!(e, StatusEffect::VerifyForeground { id, app, .. } if id == "build" && app == "claude"))
    );

    // Grandchild inherits from nearest ancestor; sibling with explicit own_app stays independent.
    sfx.clear();
    table.ingest_update(report("id=build/test;state=blocked;kind=permission"), wall(13), &mut sfx);
    assert_eq!(table.get("build/test").unwrap().app.as_deref(), Some("claude"));
    table.ingest_update(report("id=build/own;state=done;app=cargo"), wall(14), &mut sfx);
    assert_eq!(table.get("build/own").unwrap().app.as_deref(), Some("cargo"));
    table.ingest_update(report("id=builder;state=error"), wall(15), &mut sfx);
    assert_eq!(table.get("builder").unwrap().app.as_deref(), Some("claude"));

    // Updating root `own_app` propagates to inheriting descendants (`build`, `build/test`, `builder`) but NOT `build/own`!
    // Revision counter on descendants must strictly increase, and non-root apply_confirmation returns false!
    let build_rev_before = table.get("build").unwrap().changed;
    assert!(!table.apply_confirmation("build", build_rev_before, Confirmed::Unknown, &mut sfx));
    sfx.clear();
    table.ingest_update(report("state=working;app=codex;title=Root"), wall(16), &mut sfx);
    let root_rev = table.root().unwrap().changed;
    assert_eq!(table.get("build").unwrap().app.as_deref(), Some("codex"));
    assert!(table.get("build").unwrap().changed > root_rev, "descendant revision must strictly exceed ancestor");
    assert_eq!(table.get("build/test").unwrap().app.as_deref(), Some("codex"));
    assert_eq!(table.get("builder").unwrap().app.as_deref(), Some("codex"));
    assert_eq!(table.get("build/own").unwrap().app.as_deref(), Some("cargo"));

    // Clearing root `own_app` (app=) clears inherited app on descendants, and setting a non-root
    // ancestor `own_app` propagates ONLY to its descendants (never to unrelated siblings like `builder`)!
    sfx.clear();
    table.ingest_update(report("state=working;title=Root"), wall(17), &mut sfx);
    assert_eq!(table.get("build").unwrap().app, None);
    assert_eq!(table.get("build/test").unwrap().app, None);
    assert_eq!(table.get("builder").unwrap().app, None);
    assert_eq!(table.get("build/own").unwrap().app.as_deref(), Some("cargo"));
    sfx.clear();
    table.ingest_update(report("id=build;state=working;app=make"), wall(17), &mut sfx);
    assert_eq!(table.get("build/test").unwrap().app.as_deref(), Some("make"));
    assert_eq!(
        table.get("builder").unwrap().app,
        None,
        "non-root ancestor propagation must NOT touch unrelated siblings"
    );

    // Hierarchical Clear: `id=build` clears `build`, `build/test`, `build/own` but leaves `builder` and root intact!
    sfx.clear();
    table.ingest_update(report("id=build;state=clear"), wall(18), &mut sfx);
    assert!(table.get("build").is_none());
    assert!(table.get("build/test").is_none());
    assert!(table.get("build/own").is_none());
    assert!(table.get("builder").is_some());
    assert!(table.root().is_some());

    // on_session_exit clears active (`Working`/`Idle`/`Blocked`) and retains terminal (`Error`/`Done`).
    sfx.clear();
    table.ingest_update(report("id=done1;state=done"), wall(19), &mut sfx);
    table.ingest_update(report("id=idle1;state=idle"), wall(19), &mut sfx);
    sfx.clear();
    table.on_session_exit(&mut sfx);
    assert!(table.root().is_none(), "active root Working must clear on exit");
    assert!(table.get("idle1").is_none(), "active Idle must clear on exit");
    assert!(table.get("builder").is_some(), "terminal Error stays on exit");
    assert!(table.get("done1").is_some(), "terminal Done stays on exit");

    // Clear with empty id clears everything.
    sfx.clear();
    table.ingest_update(report("state=clear"), wall(20), &mut sfx);
    assert!(table.is_empty());

    // 2b. MAX_STATUSES LRU eviction of an ancestor with `own_app` refreshes surviving descendants (`M1`):
    {
        let mut ev_table = StatusTable::new();
        let mut efx = Vec::new();
        // Oldest non-root entry ("anc") declares `own_app = Some("oldapp")`.
        ev_table.ingest_update(report("id=anc;state=working;app=oldapp"), wall(1), &mut efx);
        // Newer descendant ("anc/child") inherits `app = Some("oldapp")` from "anc".
        ev_table.ingest_update(report("id=anc/child;state=working"), wall(2), &mut efx);
        assert_eq!(ev_table.get("anc/child").unwrap().app.as_deref(), Some("oldapp"));
        // Fill remaining slots up to MAX_STATUSES, then insert a direct child of "anc" ("anc/new") to evict "anc":
        // "anc/new" MUST emit ONLY ONE Updated event with `app: None` (no transient double-Updated!).
        for i in 0..(MAX_STATUSES - 2) {
            ev_table.ingest_update(report(&format!("id=pad{i};state=working")), wall(3 + i as u64), &mut efx);
        }
        efx.clear();
        ev_table.ingest_update(report("id=anc/new;state=working"), wall(999), &mut efx);
        assert!(ev_table.get("anc").is_none(), "oldest non-root ancestor must be evicted");
        assert_eq!(
            ev_table.get("anc/child").unwrap().app,
            None,
            "surviving descendant must drop stale app after ancestor eviction"
        );
        let new_updates: Vec<_> = efx
            .iter()
            .filter_map(|e| match e {
                crate::status::StatusEffect::Updated(r) if r.id == "anc/new" => Some(r),
                _ => None,
            })
            .collect();
        assert_eq!(new_updates.len(), 1, "newly inserted descendant of evicted ancestor must emit a single Updated");
        assert_eq!(new_updates[0].app, None);
    }

    // 2c. Live `CommandFinished` clears active statuses while retaining terminal `Done`/`Error`,
    //     preserves `pending_verify` on retained `Done` so WaitCondition::Status neither hangs nor bypasses
    //     spoofing verification, and suppresses redundant VerifyForeground on same-chunk working+D!
    {
        let mut live_sess = SessionMachine::new(
            sid(91),
            StubVt::new(40, 4),
            ResizePolicy::ExplicitOverride,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let mut lfx = Vec::new();
        live_sess.register_wait(
            conn(1),
            RequestId::from_raw(70),
            WaitCondition::Status(vec![StatusState::Done]),
            5_000,
            ts(1),
            &mut lfx,
        );
        assert!(lfx.is_empty());
        // Emit working (same-chunk cleared by D;0 -> NO VerifyForeground!) + root done;app=claude + D;0:
        live_sess.vt_mut().next_events = vec![
            VtEvent::Osc133 { payload: String::from("C"), at: at(0) },
            VtEvent::ProgramStatus(report("id=w;state=working;app=foo")),
            VtEvent::ProgramStatus(report("state=done;app=claude")),
            VtEvent::Osc133 { payload: String::from("D;0"), at: at(1) },
        ];
        live_sess.on_pty_output(b"a", ts(2), wall(2), &mut lfx);
        assert_eq!(live_sess.active_statuses().len(), 1, "CommandFinished must clear active `w` and retain `Done`");
        assert!(
            !lfx.iter().any(|e| matches!(e, SessionEffect::VerifyForeground { id, .. } if id == "w")),
            "same-chunk cleared active status must not dispatch redundant VerifyForeground"
        );
        assert!(
            !lfx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
            "retained Done must remain pending_verify after CommandFinished"
        );
        let done_changed = lfx
            .iter()
            .find_map(|e| match e {
                SessionEffect::VerifyForeground { id, changed, app } if id.is_empty() && app == "claude" => {
                    Some(*changed)
                }
                _ => None,
            })
            .expect("expected VerifyForeground for retained Done");
        // Late waiter registered before fg_worker replies MUST also wait (no spoof bypass)!
        lfx.clear();
        live_sess.register_wait(
            conn(1),
            RequestId::from_raw(71),
            WaitCondition::Status(vec![StatusState::Done]),
            5_000,
            ts(3),
            &mut lfx,
        );
        assert!(lfx.is_empty(), "late waiter must stay gated until foreground verification completes");
        // When fg_worker resolves as Confirmed::Unknown, waiters MUST NOT wake (only Confirmed::Matched wakes)!
        live_sess.apply_status_confirmation("", done_changed, Confirmed::Unknown, ts(4), &mut lfx);
        assert!(
            !lfx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
            "Confirmed::Unknown must NOT wake WaitCondition::Status"
        );
        // When fg_worker positively confirms Matched, BOTH waiters wake immediately!
        lfx.clear();
        live_sess.apply_status_confirmation("", done_changed, Confirmed::Matched, ts(5), &mut lfx);
        assert!(lfx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(70)
        )));
        assert!(lfx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(71)
        )));
    }

    // 3. WaitCondition::Status defers pending VerifyForeground, rejects Mismatched, wakes on Matched or Unknown!
    let mut sess = SessionMachine::new(
        sid(90),
        StubVt::new(40, 4),
        ResizePolicy::ExplicitOverride,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(1),
        WaitCondition::Status(vec![StatusState::Blocked]),
        5_000,
        ts(1),
        &mut fx,
    );
    assert!(fx.is_empty());

    // Claimed `app=claude` emits VerifyForeground and DEFERS WaitCondition::Status wakeup!
    sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("state=blocked;app=claude"))];
    sess.on_pty_output(b"x", ts(2), wall(2), &mut fx);
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
        "must defer while pending verify"
    );
    let changed1 = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::VerifyForeground { id, changed, app } if id.is_empty() && app == "claude" => Some(*changed),
            _ => None,
        })
        .expect("expected VerifyForeground");
    // Late waiter while pending_verify MUST also defer!
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(2),
        WaitCondition::Status(vec![StatusState::Blocked]),
        5_000,
        ts(3),
        &mut fx,
    );
    assert!(fx.is_empty(), "late waiter must also defer while pending verify");

    // Confirmed::Mismatched (spoofed!) MUST NOT wake either waiter!
    fx.clear();
    sess.apply_status_confirmation("", changed1, Confirmed::Mismatched, ts(4), &mut fx);
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
        "mismatched must NOT wake status waiters"
    );
    // Late waiter after Mismatched must ALSO NOT immediately wake!
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(3),
        WaitCondition::Status(vec![StatusState::Blocked]),
        5_000,
        ts(4),
        &mut fx,
    );
    assert!(fx.is_empty(), "late waiter must reject Confirmed::Mismatched");

    // Legitimate update confirmed Matched -> wakes all 3 waiting clients immediately!
    fx.clear();
    sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("state=blocked;kind=auth;app=claude"))];
    sess.on_pty_output(b"y", ts(5), wall(5), &mut fx);
    let changed2 = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::VerifyForeground { changed, .. } => Some(*changed),
            _ => None,
        })
        .expect("expected VerifyForeground #2");
    fx.clear();
    sess.apply_status_confirmation("", changed2, Confirmed::Matched, ts(6), &mut fx);
    let woken = fx
        .iter()
        .filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }))
        .count();
    assert_eq!(woken, 3);

    // Unknown confirmation (e.g. unverified / no foreground pgid) MUST NOT wake WaitCondition::Status!
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(4),
        WaitCondition::Status(vec![StatusState::Working]),
        5_000,
        ts(6),
        &mut fx,
    );
    sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("state=working;app=tool"))];
    sess.on_pty_output(b"z", ts(7), wall(7), &mut fx);
    let changed3 = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::VerifyForeground { changed, .. } => Some(*changed),
            _ => None,
        })
        .expect("expected VerifyForeground #3");
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));
    fx.clear();
    sess.apply_status_confirmation("", changed3, Confirmed::Unknown, ts(8), &mut fx);
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
        "Confirmed::Unknown must NOT wake WaitCondition::Status"
    );
    // Late waiter registered against an app-less status (`Confirmed::Unknown`) must also NOT wake!
    fx.clear();
    sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("state=done"))];
    sess.on_pty_output(b"w", ts(7), wall(7), &mut fx);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(5),
        WaitCondition::Status(vec![StatusState::Done]),
        5_000,
        ts(7),
        &mut fx,
    );
    assert!(fx.is_empty(), "app-less OSC 7501 must never satisfy WaitCondition::Status");

    // 4. Transactional restore_from_replay: monotonic epoch, marks hydration, status reset/replay, SearchWatch refresh, full_sync!
    let k1 = (conn(1), nz_stream(1));
    fx.clear();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    let _ = sess.try_publish_view(k1, |_| true);
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(10),
        ClientMsg::SetSearch { query: String::from("SEEK_TARGET"), case_sensitive: true },
        &mut fx,
    );
    // Start a sync hold before seeking so we verify restore_from_replay cancels it cleanly.
    sess.vt_mut().next_events = vec![VtEvent::SyncOutput(true)];
    sess.on_pty_output(b"h", ts(8), wall(8), &mut fx);
    assert!(sess.is_sync_held());

    let key = MarksKey::parse(b"abcdef0123456789abcdef0123456789").unwrap();
    let prev_epoch = sess.vt().meta().epoch;
    let mut fresh = StubVt::new(50, 5);
    fresh.epoch = 1;
    fresh.rows[0] = String::from("SEEK_TARGET row");
    fresh.next_events = vec![
        VtEvent::Title(String::from("ReplayedTitle")),
        VtEvent::Osc633 { payload: format!("V;S;11;{};ls", key.as_str()), at: at(2) },
        VtEvent::Osc633 { payload: format!("V;F;11;{};0;/replayed", key.as_str()), at: at(2) },
        VtEvent::ProgramStatus(report("state=working;app=agent")),
        VtEvent::ProgramStatus(report("id=sub;state=done;app=agent")),
    ];
    let prior_cmd = CommandRecord {
        id: 1,
        command: Some(String::from("init")),
        cwd: Some(String::from("/init")),
        started_ms: Some(1),
        finished_ms: Some(2),
        outcome: CommandOutcome::Exited(VouchedExitCode::from_vouched(0)),
        prompt_line: None,
        output_line: None,
        end_line: None,
    };
    let tail = [
        ReplayRecord::Output { at_ms: wall(100), bytes: b"SEEK_TARGET row" },
        ReplayRecord::Resize { size: GridSize::new(60, 6).unwrap(), cell_px: CellPx { width: 9, height: 18 } },
        ReplayRecord::Marks { key: Some(key), last_seq: 15 },
    ];
    fx.clear();
    restore_from_replay(
        &mut sess,
        fresh,
        RestoreKeyframe {
            cell_px: CellPx { width: 8, height: 16 },
            marks_mode: MarksMode::Keyed(key),
            marks_last_seq: 10,
            marks_active_vouched_seq: None,
            marks_refused: 1,
            last_cwd: prior_cmd.cwd.clone(),
            commands: vec![prior_cmd.clone()],
        },
        &tail,
        true,
        &mut fx,
    );
    assert!(!sess.is_sync_held(), "restore_from_replay must cancel sync hold");
    assert!(sess.vt().meta().epoch > prev_epoch, "epoch must advance monotonically");
    assert_eq!(sess.current_size(), GridSize::new(60, 6).unwrap());
    assert_eq!(sess.current_cell_px(), CellPx { width: 9, height: 18 });
    assert_eq!(sess.title(), "ReplayedTitle");
    assert_eq!(sess.marks_last_seq(), 15);
    assert_eq!(sess.commands().len(), 2);
    assert_eq!(sess.commands()[1].id, 11);
    // The Resize tail record bumped the epoch, and the replayed command is still where its text is.
    assert_eq!(sess.commands()[1].output_line, Some(2));
    assert_eq!(sess.cwd(), Some("/replayed"));
    assert!(
        fx.iter().any(
            |e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Title { title }, .. } if title == "ReplayedTitle")
        ),
        "Seek with emit_status_events must broadcast changed Title"
    );
    let cwds = |fx: &[SessionEffect]| -> Vec<String> {
        fx.iter()
            .filter_map(|e| match e {
                SessionEffect::Send { msg: BrokerMsg::CwdChanged { cwd }, .. } => Some(cwd.clone()),
                _ => None,
            })
            .collect()
    };
    assert_eq!(cwds(&fx), ["/replayed"]);
    // Old root status cleared + replayed root & `sub` statuses emitted & exposed in active_statuses()!
    assert!(fx.iter().any(
        |e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatusCleared { id }, .. } if id.is_empty())
    ));
    assert!(
        fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatus(r), .. } if r.id == "sub"))
    );
    assert_eq!(sess.active_statuses().len(), 2);
    assert!(sess.active_statuses().iter().any(|r| r.id == "sub"));
    // Replayed statuses have Confirmed::Unknown (no live process to verify against), so
    // WaitCondition::Status does not spuriously wake on replayed unverified statuses!
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(12),
        WaitCondition::Status(vec![StatusState::Working]),
        5_000,
        ts(101),
        &mut fx,
    );
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, .. } if *req_id == RequestId::from_raw(12))),
        "replayed unverified status must not wake WaitCondition::Status"
    );
    // Second seek clearing title (no Title event in tail) broadcasts empty Title when emit_status_events == true (`M3`),
    // AND CommandFinished during replay clears active statuses (`M1`)!
    let new_epoch = sess.vt().meta().epoch;
    let mut fresh2 = StubVt::new(60, 6);
    fresh2.epoch = 1;
    fresh2.next_events = vec![
        VtEvent::ProgramStatus(report("state=working")),
        VtEvent::ProgramStatus(report("id=keep;state=done")),
        VtEvent::Osc633 { payload: format!("V;S;12;{};echo", key.as_str()), at: at(2) },
        VtEvent::Osc633 { payload: format!("V;F;12;{};0;/stay", key.as_str()), at: at(2) },
    ];
    let tail_no_epoch = [ReplayRecord::Output { at_ms: wall(102), bytes: b"SEEK_TARGET row" }];
    fx.clear();
    restore_from_replay(
        &mut sess,
        fresh2,
        RestoreKeyframe {
            cell_px: CellPx { width: 9, height: 18 },
            marks_mode: MarksMode::Keyed(key),
            marks_last_seq: 11,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: prior_cmd.cwd.clone(),
            commands: vec![prior_cmd.clone()],
        },
        &tail_no_epoch,
        true,
        &mut fx,
    );
    assert!(sess.vt().meta().epoch > new_epoch);
    assert!(
        fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Title { title }, .. } if title.is_empty())),
        "Seek clearing Title must broadcast empty Title"
    );
    assert_eq!(cwds(&fx), ["/stay"]);
    assert_eq!(sess.active_statuses().len(), 1, "CommandFinished during replay must clear active statuses");
    assert_eq!(sess.active_statuses()[0].id, "keep");
    assert_eq!(sess.commands()[1].output_line, Some(2));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchMatches { epoch, matches, .. }, .. }
        if *epoch == sess.vt().meta().epoch && !matches.is_empty()
    )));
    let kept = RestoreKeyframe {
        cell_px: CellPx { width: 9, height: 18 },
        marks_mode: MarksMode::Keyed(key),
        marks_last_seq: 11,
        marks_active_vouched_seq: None,
        marks_refused: 0,
        last_cwd: Some("/stay".into()),
        commands: vec![prior_cmd.clone()],
    };
    fx.clear();
    restore_from_replay(&mut sess, StubVt::new(60, 6), kept.clone(), &[], true, &mut fx);
    assert_eq!(cwds(&fx), [""; 0], "the directory is the one it was");
    fx.clear();
    restore_from_replay(&mut sess, StubVt::new(60, 6), RestoreKeyframe { last_cwd: None, ..kept }, &[], true, &mut fx);
    assert_eq!(cwds(&fx), [""], "none is known there");
    // MarksTracker::restore_from_keyframe truncates > MAX_COMMANDS, normalizes multiple Running records,
    // and resists u64::MAX overflow panics (`B2`)!
    let mut many_cmds = Vec::with_capacity(MAX_COMMANDS + 3);
    for i in 0..(MAX_COMMANDS + 3) {
        many_cmds.push(CommandRecord {
            id: (i + 1) as u64,
            command: Some(format!("c{i}")),
            cwd: None,
            started_ms: Some(1),
            finished_ms: if i + 2 >= MAX_COMMANDS + 3 { None } else { Some(2) },
            outcome: if i + 2 >= MAX_COMMANDS + 3 {
                CommandOutcome::Running
            } else {
                CommandOutcome::Exited(VouchedExitCode::from_vouched(0))
            },
            prompt_line: None,
            output_line: None,
            end_line: None,
        });
    }
    let mut mt = MarksTracker::new(MarksMode::Claimed);
    mt.restore_from_keyframe(MarksMode::Keyed(key), 99, Some(99), 4, None, many_cmds);
    assert_eq!(mt.commands(placed).len(), MAX_COMMANDS);
    assert_eq!(mt.commands(placed)[0].id, 4);
    assert_eq!(mt.commands(placed).last().unwrap().id, (MAX_COMMANDS + 3) as u64);
    assert_eq!(
        mt.commands(placed)[MAX_COMMANDS - 2].outcome,
        CommandOutcome::Unknown(UnknownReason::Superseded),
        "earlier Running record in keyframe must be normalized"
    );
    assert_eq!(mt.commands(placed)[MAX_COMMANDS - 1].outcome, CommandOutcome::Running);
    assert!(!mt.is_idle(), "running last command means tracker is not idle");
    assert_eq!(mt.last_seq(), 99);
    assert_eq!(mt.refused(), 4);

    // Crafted u64::MAX command ID in WAL never panics on subsequent Claimed or Keyed commands!
    let mut max_mt = MarksTracker::new(MarksMode::Claimed);
    max_mt.restore_from_keyframe(
        MarksMode::Claimed,
        u64::MAX,
        None,
        0,
        None,
        vec![
            CommandRecord {
                id: 1,
                command: None,
                cwd: None,
                started_ms: None,
                finished_ms: Some(1),
                outcome: CommandOutcome::Claimed(Some(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
            CommandRecord {
                id: apack_proto::MAX_WIRE_U64,
                command: None,
                cwd: None,
                started_ms: None,
                finished_ms: Some(2),
                outcome: CommandOutcome::Claimed(Some(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
        ],
    );
    let mut mfx = Vec::new();
    max_mt.on_osc133("C", at(0), wall(1), &mut mfx);
    assert_eq!(
        max_mt.commands(placed).last().unwrap().id,
        2,
        "must wrap cleanly past MAX_WIRE_U64 and skip existing id=1"
    );

    // `finish_replay(..., ReplayFinish::Live)` (`B2`): finalizes stuck Running command, clears active statuses,
    // resets last_seq unconditionally (even for SAME marks_key!), and assigns non-colliding IDs!
    let mut live_vt = StubVt::new(40, 4);
    live_vt.next_events =
        vec![VtEvent::ProgramStatus(report("state=working")), VtEvent::ProgramStatus(report("id=d;state=done"))];
    let (mut live_restore, live_replay) = SessionMachine::replaying(
        sid(92),
        live_vt,
        ResizePolicy::ExplicitOverride,
        RestoreKeyframe {
            cell_px: CellPx { width: 8, height: 16 },
            marks_mode: MarksMode::Keyed(key),
            marks_last_seq: 50,
            marks_active_vouched_seq: Some(50),
            marks_refused: 0,
            last_cwd: None,
            commands: vec![
                CommandRecord {
                    id: 1,
                    command: Some(String::from("old_done")),
                    cwd: None,
                    started_ms: Some(1),
                    finished_ms: Some(2),
                    outcome: CommandOutcome::Exited(VouchedExitCode::from_vouched(0)),
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
                CommandRecord {
                    id: 2,
                    command: Some(String::from("old_running")),
                    cwd: None,
                    started_ms: Some(3),
                    finished_ms: None,
                    outcome: CommandOutcome::Running,
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
            ],
        },
    );
    live_restore.replay_record(&ReplayRecord::Output { at_ms: wall(10), bytes: b"x" });
    assert_eq!(live_restore.active_statuses().len(), 2);

    // Atomically transition to live with the SAME `marks_key`:
    let mut rfx = Vec::new();
    live_restore.finish_replay(
        live_replay,
        crate::session::ReplayFinish::Live { mode: MarksMode::Keyed(key), now: wall(20) },
        &mut rfx,
    );
    assert_eq!(live_restore.marks_last_seq(), 0, "last_seq must reset unconditionally for new live shell");
    assert_eq!(
        live_restore.commands()[1].outcome,
        CommandOutcome::Unknown(UnknownReason::SessionEnded),
        "stuck Running command must be finalized before live shell starts"
    );
    assert_eq!(live_restore.active_statuses().len(), 1, "active Working status from dead recording must be cleared");
    assert_eq!(live_restore.active_statuses()[0].id, "d");

    // New shell emits V;A;1 (prompt -> is_idle!), then V;S;2 & V;F;2: NO id collision with historical id=2!
    rfx.clear();
    live_restore.vt_mut().next_events = vec![VtEvent::Osc633 { payload: format!("V;A;1;{}", key.as_str()), at: at(0) }];
    live_restore.on_pty_output(b"p", ts(21), wall(21), &mut rfx);
    rfx.clear();
    live_restore.register_wait(conn(1), RequestId::from_raw(55), WaitCondition::Idle, 5_000, ts(21), &mut rfx);
    assert!(
        rfx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(55)
        )),
        "new live shell prompt must satisfy WaitCondition::Idle after finalizing dead Running cmd"
    );

    rfx.clear();
    live_restore.vt_mut().next_events = vec![
        VtEvent::Osc633 { payload: format!("V;S;2;{};new_cmd", key.as_str()), at: at(1) },
        VtEvent::Osc633 { payload: format!("V;F;2;{};0;/live", key.as_str()), at: at(2) },
    ];
    live_restore.on_pty_output(b"q", ts(22), wall(22), &mut rfx);
    assert_eq!(live_restore.commands().len(), 3);
    let live_cmd = &live_restore.commands()[2];
    assert_eq!(live_cmd.command.as_deref(), Some("new_cmd"));
    assert!(live_cmd.id > 2, "live command ID ({}) must not collide with historical id=2", live_cmd.id);
    assert_eq!(live_cmd.outcome, CommandOutcome::Exited(VouchedExitCode::from_vouched(0)));

    // Post-restore WAL rollover keyframe where remapped Running command has `id (11) > last_seq (1)`:
    // `restore_from_keyframe` must derive `active_vouched_seq = Some(1)` so replaying `V;F;1` succeeds!
    let mut remapped_mt = MarksTracker::new(MarksMode::Claimed);
    remapped_mt.restore_from_keyframe(
        MarksMode::Keyed(key),
        1,
        Some(1),
        0,
        None,
        vec![
            CommandRecord {
                id: 10,
                command: Some(String::from("prior")),
                cwd: None,
                started_ms: Some(1),
                finished_ms: Some(2),
                outcome: CommandOutcome::Exited(VouchedExitCode::from_vouched(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
            CommandRecord {
                id: 11,
                command: Some(String::from("build")),
                cwd: None,
                started_ms: Some(3),
                finished_ms: None,
                outcome: CommandOutcome::Running,
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
        ],
    );
    let mut rmt_fx = Vec::new();
    remapped_mt.on_osc633(&format!("V;F;1;{};0;/proj", key.as_str()), at(4), wall(30), &mut rmt_fx);
    assert_eq!(remapped_mt.refused(), 0, "V;F;1 must match remapped running command id=11");
    assert_eq!(remapped_mt.commands(placed)[1].outcome, CommandOutcome::Exited(VouchedExitCode::from_vouched(0)));
    assert_eq!(remapped_mt.last_cwd(), Some("/proj"));
    // Also verify `last_seq == 0` with Running id > 0 does not invent active_vouched_seq = Some(0),
    // and verify every boundary guard on `restore_from_keyframe`'s `active_vouched_seq`:
    let running_cmd = |id: u64| CommandRecord {
        id,
        command: None,
        cwd: None,
        started_ms: None,
        finished_ms: None,
        outcome: CommandOutcome::Running,
        prompt_line: None,
        output_line: None,
        end_line: None,
    };
    let finished_cmd = |id: u64| CommandRecord {
        id,
        command: None,
        cwd: None,
        started_ms: None,
        finished_ms: Some(1),
        outcome: CommandOutcome::Exited(VouchedExitCode::from_vouched(0)),
        prompt_line: None,
        output_line: None,
        end_line: None,
    };
    let mut zero_seq_mt = MarksTracker::new(MarksMode::Claimed);
    // 1. Keyed + running + active_vouched_seq = Some(0) -> rejected (None) and Running normalized to Superseded
    zero_seq_mt.restore_from_keyframe(MarksMode::Keyed(key), 0, Some(0), 0, None, vec![running_cmd(5)]);
    assert_eq!(zero_seq_mt.active_vouched_seq(), None);
    assert_eq!(zero_seq_mt.commands(placed)[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
    zero_seq_mt.on_osc633(&format!("V;F;5;{};0;/bad", key.as_str()), at(0), wall(31), &mut rmt_fx);
    assert_eq!(zero_seq_mt.refused(), 1);
    // 2. Claimed + running + Some(1) -> None
    zero_seq_mt.restore_from_keyframe(MarksMode::Claimed, 5, Some(1), 0, None, vec![running_cmd(1)]);
    assert_eq!(zero_seq_mt.active_vouched_seq(), None);
    // 3. Keyed + NO running command + Some(1) -> None
    zero_seq_mt.restore_from_keyframe(MarksMode::Keyed(key), 5, Some(1), 0, None, vec![finished_cmd(1)]);
    assert_eq!(zero_seq_mt.active_vouched_seq(), None);
    // 4. Keyed + running + Some(6) > last_seq(5) -> None and Running normalized to Superseded
    zero_seq_mt.restore_from_keyframe(MarksMode::Keyed(key), 5, Some(6), 0, None, vec![running_cmd(5)]);
    assert_eq!(zero_seq_mt.active_vouched_seq(), None);
    assert_eq!(zero_seq_mt.commands(placed)[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
    // 5. Keyed + running + Some(5) <= last_seq(5) -> Some(5)
    zero_seq_mt.restore_from_keyframe(MarksMode::Keyed(key), 5, Some(5), 0, None, vec![running_cmd(5)]);
    assert_eq!(zero_seq_mt.active_vouched_seq(), Some(5));

    // Also cover `SessionMachine::marks_active_vouched_seq` across None -> Some(2) -> None:
    let mut k_sess = SessionMachine::new(
        sid(92),
        StubVt::new(40, 4),
        ResizePolicy::ExplicitOverride,
        MarksMode::Keyed(key),
        CellPx::default(),
    );
    assert_eq!(k_sess.marks_active_vouched_seq(), None);
    k_sess.vt_mut().next_events =
        vec![VtEvent::Osc633 { payload: format!("V;S;2;{};echo hi", key.as_str()), at: at(0) }];
    let mut kfx = Vec::new();
    k_sess.on_pty_output(b"x", ts(1), wall(1), &mut kfx);
    assert_eq!(k_sess.marks_active_vouched_seq(), Some(2));
    k_sess.vt_mut().next_events =
        vec![VtEvent::Osc633 { payload: format!("V;F;2;{};0;/tmp", key.as_str()), at: at(1) }];
    k_sess.on_pty_output(b"y", ts(2), wall(2), &mut kfx);
    assert_eq!(k_sess.marks_active_vouched_seq(), None);
}

#[test]
fn text_matches_in_range_chunked_halves_on_max_string_truncation() {
    use crate::session::{ReplayRecord, RestoreKeyframe, text_matches_in_range_chunked};
    use apack_proto::MAX_STRING_BYTES;

    // A VT whose line 0 holds nearly `MAX_STRING_BYTES` and line 1 holds the target needle:
    // asking for lines 0..=1 truncates at `MAX_STRING_BYTES` and drops line 1, so adaptive
    // halving MUST retry line 0 alone and then scan line 1 without skipping it!
    struct TruncatingVt {
        inner: StubVt,
        spans_requested: core::cell::RefCell<Vec<(u64, u64)>>,
    }
    impl VtEngine for TruncatingVt {
        fn feed(&mut self, bytes: &[u8], events: &mut Vec<VtEvent>) {
            self.inner.feed(bytes, events);
        }
        fn resize(&mut self, size: GridSize, cell_px: CellPx, events: &mut Vec<VtEvent>) -> bool {
            self.inner.resize(size, cell_px, events)
        }
        fn meta(&self) -> VtSnapshotMeta {
            self.inner.meta()
        }
        fn generations(&self) -> VtGenerations {
            self.inner.generations()
        }
        fn palette_overrides(&self) -> PaletteOverrides {
            self.inner.palette_overrides()
        }
        fn take_dirty_viewport(&mut self) -> DirtyViewport {
            self.inner.take_dirty_viewport()
        }
        fn extract_viewport_rows(&self, rows: &[u16], out: &mut Vec<PackedRow>) {
            self.inner.extract_viewport_rows(rows, out);
        }
        fn extract_history_rows(&self, from_line: u64, count: u32, max_bytes: usize, out: &mut Vec<PackedRow>) -> bool {
            self.inner.extract_history_rows(from_line, count, max_bytes, out)
        }
        fn word_at(&self, pos: CellPos, delimiters: &str) -> Option<CellSpan> {
            self.inner.word_at(pos, delimiters)
        }
        fn line_at(&self, line: u64) -> Option<CellSpan> {
            self.inner.line_at(line)
        }
        fn text_of(&self, span: CellSpan, max_bytes: usize) -> String {
            self.spans_requested.borrow_mut().push((span.start.line, span.end.line));
            let mut full = String::new();
            for line in span.start.line..=span.end.line {
                if line > span.start.line {
                    full.push('\n');
                }
                if line == 0 {
                    full.push_str(&"x".repeat(MAX_STRING_BYTES - 1));
                } else if line == 1 {
                    full.push_str("NEEDLE_ON_ROW_1");
                }
            }
            full.truncate(full.floor_char_boundary(max_bytes));
            full
        }
        fn text_of_rect(&self, span: CellSpan, max_bytes: usize) -> String {
            self.inner.text_of_rect(span, max_bytes)
        }
        fn search_lines(
            &self,
            _from_line: u64,
            _to_line: u64,
            _needle: &str,
            _case_sensitive: bool,
            _limit: usize,
            _out: &mut Vec<CellSpan>,
        ) -> bool {
            panic!("text waits scan formatted text directly")
        }
        fn images(&self) -> Vec<ImagePlacement> {
            vec![]
        }
        fn encode_key(&mut self, key: &KeyInput, out: &mut Vec<u8>) {
            self.inner.encode_key(key, out);
        }
        fn encode_pointer(&mut self, ev: &PointerInput, held_buttons: &mut u8, out: &mut Vec<u8>) {
            self.inner.encode_pointer(ev, held_buttons, out);
        }
        fn encode_focus(&mut self, focused: bool, out: &mut Vec<u8>) {
            self.inner.encode_focus(focused, out);
        }
        fn encode_paste(&mut self, text: &str, allow_unsafe: bool) -> PasteEncode {
            self.inner.encode_paste(text, allow_unsafe)
        }
        fn set_cursor_defaults(&mut self, shape: CursorShape, blinking: bool) {
            self.inner.set_cursor_defaults(shape, blinking);
        }
        fn compress_step(&mut self, max_pages: usize) -> CompressStep {
            self.inner.compress_step(max_pages)
        }
        fn ensure_min_epoch(&mut self, min_epoch: u64) {
            self.inner.ensure_min_epoch(min_epoch);
        }
        fn scrollback_bytes(&self) -> u64 {
            self.inner.scrollback_bytes()
        }
    }

    let vt = TruncatingVt { inner: StubVt::new(80, 4), spans_requested: core::cell::RefCell::new(Vec::new()) };
    assert!(
        text_matches_in_range_chunked(&vt, 0, 4, "NEEDLE_ON_ROW_1", 4),
        "adaptive halving must not skip row 1 when multi-row chunk saturates MAX_STRING_BYTES"
    );
    // Step 4 -> halves to 2 (lines 0..=1) -> halves to 1 (line 0), then line 1 matches:
    assert_eq!(
        *vt.spans_requested.borrow(),
        vec![(0, 3), (0, 1), (0, 0), (1, 3)],
        "halving must shrink step 4 -> 2 -> 1 instead of jumping via modulo"
    );
    // Near `end_line` with large `step = 128` over 2 rows: must halve clamped span length immediately (3 calls, not 8).
    vt.spans_requested.borrow_mut().clear();
    assert!(text_matches_in_range_chunked(&vt, 0, 2, "NEEDLE_ON_ROW_1", 128));
    assert_eq!(*vt.spans_requested.borrow(), vec![(0, 1), (0, 0), (1, 1)]);
    assert!(!text_matches_in_range_chunked(&vt, 0, 2, "ABSENT_NEEDLE", 4));

    // Failed `VtEngine::resize` rollback: `SessionMachine::apply_resize` and `restore_from_replay`
    // must NOT commit `current_size`/`current_cell_px` or emit `ResizePty`/`ViewsDirty`, and a
    // subsequent retry with the same target size must succeed once VT resize succeeds.
    let orig_size = GridSize::new(80, 24).unwrap();
    let target_size = GridSize::new(120, 40).unwrap();
    let orig_px = CellPx { width: 8, height: 16 };
    let target_px = CellPx { width: 9, height: 18 };
    let mut sess =
        SessionMachine::new(sid(77), StubVt::new(80, 24), ResizePolicy::ExplicitOverride, MarksMode::Claimed, orig_px);
    let k1 = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    let _ = sess.try_publish_view(k1, |_| true);
    fx.clear();

    sess.vt_mut().fail_next_resize = true;
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::ExplicitResize { size: target_size, cell_px: target_px },
        &mut fx,
    );
    assert_eq!(sess.current_size(), orig_size, "failed VT resize must not update current_size");
    assert_eq!(sess.current_cell_px(), orig_px, "failed VT resize must not update current_cell_px");
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::ResizePty { .. })), "must not resize OS PTY on VT rollback");
    assert!(!fx.contains(&SessionEffect::ViewsDirty), "must not dirty views on VT rollback");
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send {
                req_id,
                msg: BrokerMsg::Error { code: ErrorCode::ResourceLimit, .. },
                ..
            } if *req_id == RequestId::from_raw(1)
        )),
        "failed ExplicitResize must return ResourceLimit error, not Ok"
    );

    // Retrying the exact same target size now succeeds cleanly!
    fx.clear();
    sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::ExplicitResize { size: target_size, cell_px: target_px },
        &mut fx,
    );
    assert_eq!(sess.current_size(), target_size);
    assert_eq!(sess.current_cell_px(), target_px);
    assert!(fx.iter().any(
        |e| matches!(e, SessionEffect::ResizePty { size, cell_px } if *size == target_size && *cell_px == target_px)
    ));
    assert!(fx.iter().any(
        |e| matches!(e, SessionEffect::Send { req_id, msg: BrokerMsg::Ok, .. } if *req_id == RequestId::from_raw(2))
    ));

    // Same rollback guard inside `restore_from_replay` (`ReplayRecord::Resize`):
    let mut fresh = StubVt::new(80, 24);
    fresh.fail_next_resize = true;
    fx.clear();
    restore_from_replay(
        &mut sess,
        fresh,
        RestoreKeyframe {
            cell_px: orig_px,
            marks_mode: MarksMode::Claimed,
            marks_last_seq: 0,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: None,
            commands: vec![],
        },
        &[ReplayRecord::Resize { size: target_size, cell_px: target_px }],
        false,
        &mut fx,
    );
    assert_eq!(sess.current_size(), orig_size, "failed ReplayRecord::Resize must not update current_size");
    assert_eq!(sess.current_cell_px(), orig_px, "failed ReplayRecord::Resize must not update current_cell_px");

    // 1. A command recorded in the chunk that switched screens has its lines on the screen now showing,
    //    while a keyframe's commands have none: their numbers were the recorded engine's.
    let mut ep_vt = StubVt::new(80, 24);
    ep_vt.next_events = vec![
        VtEvent::EpochChanged,
        VtEvent::Osc133 { payload: String::from("A"), at: on_alt(at(1)) },
        VtEvent::Osc133 { payload: String::from("C"), at: on_alt(at(2)) },
        VtEvent::Osc133 { payload: String::from("D;0"), at: on_alt(at(3)) },
    ];
    let stale_kf_cmd = apack_proto::types::CommandRecord {
        id: 1,
        command: Some(String::from("old")),
        cwd: None,
        started_ms: Some(1),
        finished_ms: Some(2),
        outcome: CommandOutcome::Claimed(Some(0)),
        prompt_line: Some(50_000),
        output_line: Some(50_001),
        end_line: Some(50_002),
    };
    fx.clear();
    restore_from_replay(
        &mut sess,
        ep_vt,
        RestoreKeyframe {
            cell_px: orig_px,
            marks_mode: MarksMode::Claimed,
            marks_last_seq: 0,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: None,
            commands: vec![stale_kf_cmd],
        },
        &[ReplayRecord::Output { at_ms: wall(50), bytes: b"ALT" }],
        false,
        &mut fx,
    );
    let cmds = sess.commands();
    assert_eq!(cmds.len(), 2);
    assert_eq!(cmds[0].prompt_line, None, "restored keyframe command stale prompt_line must be cleared");
    assert_eq!(cmds[0].output_line, None, "restored keyframe command stale output_line must be cleared");
    assert_eq!(cmds[0].end_line, None, "restored keyframe command stale end_line must be cleared");
    assert_eq!(cmds[1].prompt_line, Some(1), "epoch-2 command after VtEvent::EpochChanged must keep prompt_line");
    assert_eq!(cmds[1].output_line, Some(2), "epoch-2 command after VtEvent::EpochChanged must keep output_line");
    assert_eq!(cmds[1].end_line, Some(3), "epoch-2 command after VtEvent::EpochChanged must keep end_line");

    // 2. Rewound session close (`on_rewound_close`) resolves pending waiters cleanly without emitting BrokerMsg::Exited!
    fx.clear();
    sess.register_wait(
        conn(1),
        RequestId::from_raw(88),
        WaitCondition::Text(String::from("never")),
        5_000,
        ts(1),
        &mut fx,
    );
    sess.register_wait(conn(1), RequestId::from_raw(89), WaitCondition::Exit, 5_000, ts(1), &mut fx);
    fx.clear();
    sess.on_rewound_close(&mut fx);
    assert!(!sess.is_alive());
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Exited { .. }, .. })));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Exited }, .. }
        if *req_id == RequestId::from_raw(88)
    )));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
        if *req_id == RequestId::from_raw(89)
    )));
    // Idempotent second call emits nothing
    fx.clear();
    sess.on_rewound_close(&mut fx);
    assert!(fx.is_empty());

    // Direct return-value contract of `StatusTable::apply_confirmation`:
    // returns `true` iff `id == ""` AND `confirmed == Confirmed::Matched`.
    let mut table = crate::status::StatusTable::new();
    let mut sfx = Vec::new();
    table.ingest_update(report("state=working;app=claude"), wall(1), &mut sfx);
    table.ingest_update(report("id=sub;state=working;app=claude"), wall(2), &mut sfx);
    let root_ch = table.get("").unwrap().changed;
    let sub_ch = table.get("sub").unwrap().changed;
    sfx.clear();
    assert!(!table.apply_confirmation("sub", sub_ch, Confirmed::Matched, &mut sfx), "non-root Matched -> false");
    assert!(!table.apply_confirmation("", root_ch, Confirmed::Unknown, &mut sfx), "root Unknown -> false");
    assert!(!table.apply_confirmation("", root_ch, Confirmed::Mismatched, &mut sfx), "root Mismatched -> false");
    assert!(table.apply_confirmation("", root_ch, Confirmed::Matched, &mut sfx), "root Matched -> true");
}

#[test]
fn pr114_round3_unkeyed_osc133a_finalizes_running_command_and_wakes_idle() {
    let vt = StubVt::new(40, 6);
    let mut sess =
        SessionMachine::new(sid(77), vt, ResizePolicy::ExplicitOverride, MarksMode::Claimed, CellPx::default());
    let k1 = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);

    // Emit unkeyed OSC 133;A -> 133;C (running command, no 133;D), register WaitCondition::Idle.
    sess.vt_mut().next_events = vec![
        VtEvent::Osc133 { payload: String::from("A"), at: at(0) },
        VtEvent::Osc133 { payload: String::from("C"), at: at(0) },
    ];
    fx.clear();
    sess.on_pty_output(b"running", ts(10), wall(10), &mut fx);
    assert_eq!(sess.commands()[0].outcome, CommandOutcome::Running);
    sess.register_wait(conn(1), RequestId::from_raw(55), WaitCondition::Idle, 1000, ts(11), &mut fx);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));

    // Interrupted command returns straight to prompt with OSC 133;A (omitting D):
    // must finalize command as Claimed(None), emit CommandFinished, and wake WaitCondition::Idle!
    sess.vt_mut().next_events = vec![VtEvent::Osc133 { payload: String::from("A"), at: at(2) }];
    fx.clear();
    sess.on_pty_output(b"prompt$ ", ts(20), wall(20), &mut fx);
    assert_eq!(sess.commands()[0].outcome, CommandOutcome::Claimed(None));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send {
            msg: BrokerMsg::CommandFinished(cmd),
            ..
        } if cmd.outcome == CommandOutcome::Claimed(None)
            && cmd.end_line == Some(2)
            && cmd.finished_ms == Some(20)
    )));
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send {
            req_id,
            msg: BrokerMsg::Waited { outcome: WaitOutcome::Met },
            ..
        } if *req_id == RequestId::from_raw(55)
    )));
}

#[test]
fn pr114_round6_cumulative_search_cap_and_text_of_oob() {
    use alloc::collections::BTreeMap;
    // 1. M3: Cumulative SearchWatch enforcement across incremental deltas, scrollback eviction,
    //    overflow promotion to authoritative SearchMatches, and post-clear full resync.
    struct DenseSearchVt {
        size: GridSize,
        oldest: u64,
        total: u64,
        /// Lines containing matches, with count of matches on each line.
        per_line: BTreeMap<u64, usize>,
        dirty: DirtyViewport,
        last_text_span: Option<CellSpan>,
    }

    impl VtEngine for DenseSearchVt {
        fn feed(&mut self, bytes: &[u8], _events: &mut Vec<VtEvent>) {
            let cmd = core::str::from_utf8(bytes).unwrap_or("");
            if let Some(rest) = cmd.strip_prefix("ADD:") {
                let mut parts = rest.split(':');
                let from: u64 = parts.next().unwrap().parse().unwrap();
                let to: u64 = parts.next().unwrap().parse().unwrap();
                let count: usize = parts.next().unwrap().parse().unwrap();
                for line in from..to {
                    if count == 0 {
                        self.per_line.remove(&line);
                    } else {
                        self.per_line.insert(line, count);
                    }
                }
                self.total = self.total.max(to);
                let first_active = self.total.saturating_sub(u64::from(self.size.rows.get()));
                self.dirty.full_dirty = false;
                self.dirty.dirty_rows = (from..to)
                    .filter_map(|l| l.checked_sub(first_active).and_then(|d| u16::try_from(d).ok()))
                    .filter(|&r| r < self.size.rows.get())
                    .collect();
                if self.dirty.dirty_rows.is_empty() && from < to {
                    self.dirty.full_dirty = true;
                }
            } else if let Some(rest) = cmd.strip_prefix("EVICT:") {
                let new_oldest: u64 = rest.parse().unwrap();
                self.oldest = new_oldest;
                self.per_line = self.per_line.split_off(&new_oldest);
                self.dirty.full_dirty = false;
                self.dirty.dirty_rows.clear();
            }
        }

        fn resize(&mut self, size: GridSize, _cell_px: CellPx, _events: &mut Vec<VtEvent>) -> bool {
            self.size = size;
            true
        }

        fn meta(&self) -> VtSnapshotMeta {
            let rows = u64::from(self.size.rows.get());
            let first_active = self.total.saturating_sub(rows);
            let scrollback = first_active.saturating_sub(self.oldest);
            VtSnapshotMeta {
                epoch: 1,
                size: self.size,
                first_active_line: first_active,
                scrollback_lines: scrollback,
                cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
                modes: ViewModes::default(),
                images_gen: 0,
            }
        }

        fn generations(&self) -> VtGenerations {
            VtGenerations::default()
        }

        fn palette_overrides(&self) -> PaletteOverrides {
            PaletteOverrides::default()
        }

        fn take_dirty_viewport(&mut self) -> DirtyViewport {
            core::mem::take(&mut self.dirty)
        }

        fn extract_viewport_rows(&self, _rows: &[u16], _out: &mut Vec<PackedRow>) {}
        fn extract_history_rows(&self, _from: u64, _count: u32, _max_bytes: usize, _out: &mut Vec<PackedRow>) -> bool {
            false
        }
        fn images(&self) -> Vec<ImagePlacement> {
            Vec::new()
        }
        fn text_of(&self, span: CellSpan, _max_bytes: usize) -> String {
            let _ = self.last_text_span;
            alloc::format!("{}:{}-{}:{}", span.start.line, span.start.col, span.end.line, span.end.col)
        }
        fn text_of_rect(&self, _span: CellSpan, _max_bytes: usize) -> String {
            String::new()
        }
        fn word_at(&self, _pos: CellPos, _delimiters: &str) -> Option<CellSpan> {
            None
        }
        fn line_at(&self, line: u64) -> Option<CellSpan> {
            (line >= self.oldest && line < self.total).then_some(CellSpan {
                start: CellPos { line, col: 0 },
                end: CellPos { line, col: self.size.cols.get() - 1 },
            })
        }
        fn search_lines(
            &self,
            from_line: u64,
            to_line: u64,
            _needle: &str,
            _case_sensitive: bool,
            limit: usize,
            out: &mut Vec<CellSpan>,
        ) -> bool {
            for (&line, &cnt) in self.per_line.range(from_line..to_line) {
                for c in 0..cnt {
                    if out.len() >= limit {
                        return true;
                    }
                    out.push(CellSpan { start: CellPos { line, col: c as u16 }, end: CellPos { line, col: c as u16 } });
                }
            }
            false
        }
        fn encode_key(&mut self, _key: &KeyInput, _out: &mut Vec<u8>) {}
        fn encode_pointer(&mut self, _pointer: &PointerInput, _held: &mut u8, _out: &mut Vec<u8>) {}
        fn encode_focus(&mut self, _focused: bool, _out: &mut Vec<u8>) {}
        fn encode_paste(&mut self, _text: &str, _allow_unsafe: bool) -> PasteEncode {
            PasteEncode::Bytes(Vec::new())
        }
        fn set_cursor_defaults(&mut self, _shape: CursorShape, _blinking: bool) {}
        fn compress_step(&mut self, _budget_pages: usize) -> CompressStep {
            CompressStep::Done
        }
        fn scrollback_bytes(&self) -> u64 {
            0
        }
        fn ensure_min_epoch(&mut self, _min_epoch: u64) {}
    }

    let mut per_line = BTreeMap::new();
    for line in 0..1500u64 {
        per_line.insert(line, 1);
    }
    let vt = DenseSearchVt {
        size: GridSize::new(80, 10).unwrap(),
        oldest: 0,
        total: 1500,
        per_line,
        dirty: DirtyViewport::default(),
        last_text_span: None,
    };
    let mut sess = SessionMachine::new(sid(88), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let k = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(k, att_for(k), SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);

    // Initial SetSearch: 1500 matches, not truncated.
    fx.clear();
    sess.handle_stream_msg(
        k,
        att_for(k),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "needle".into(), case_sensitive: true },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated: false, .. }, .. }
            if matches.len() == 1500
    )));

    // Evict 100 oldest lines -> 1400 remaining, emits eviction delta.
    fx.clear();
    sess.on_pty_output(b"EVICT:100", ts(10), wall(10), &mut fx);
    sess.poll_timers(ts(10 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line: 0, to_line: 100, added, truncated: false, .. }, .. }
            if added.is_empty()
    )));

    // Add 600 matches on 1500..1506 (100 per line) -> cumulative 2000 == MAX_SEARCH_MATCHES -> stays SearchDelta!
    // (Scrolling from first_active=1490 to 1496 also includes lines 1490..1500 = 10 existing matches in `added`.)
    fx.clear();
    sess.on_pty_output(b"ADD:1500:1506:100", ts(200), wall(200), &mut fx);
    sess.poll_timers(ts(200 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line: 1490, to_line: 1506, added, truncated: false, .. }, .. }
            if added.len() == 610
    )));

    // Clear delta-added line 1500 (removing 100 matches -> 1900) and add 100 matches on line 1506:
    // cumulative stays 2000 == MAX_SEARCH_MATCHES -> MUST remain SearchDelta (proves delta line_counts += 1).
    fx.clear();
    sess.on_pty_output(b"ADD:1500:1501:0", ts(260), wall(260), &mut fx);
    sess.poll_timers(ts(260 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line: 1500, to_line: 1501, added, truncated: false, .. }, .. }
            if added.is_empty()
    )));
    fx.clear();
    sess.on_pty_output(b"ADD:1506:1507:100", ts(320), wall(320), &mut fx);
    sess.poll_timers(ts(320 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { added, truncated: false, .. }, .. }
            if added.len() >= 100
    )));

    // Add 1 more match on line 1507 -> cumulative 2001 > MAX_SEARCH_MATCHES -> promotes to SearchMatches(truncated=true)!
    fx.clear();
    sess.on_pty_output(b"ADD:1507:1508:1", ts(400), wall(400), &mut fx);
    sess.poll_timers(ts(400 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated: true, .. }, .. }
            if matches.len() == MAX_SEARCH_MATCHES
    )));

    // Clear line 1507 while was_truncated == true -> full refresh has EXACTLY MAX_SEARCH_MATCHES (2000),
    // which must report truncated == false!
    fx.clear();
    sess.on_pty_output(b"ADD:1507:1508:0", ts(500), wall(500), &mut fx);
    sess.poll_timers(ts(500 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated: false, .. }, .. }
            if matches.len() == MAX_SEARCH_MATCHES
    )));

    // Clearing newer lines 1500..1508 returns all 1400 surviving older matches on lines 100..1500!
    fx.clear();
    sess.on_pty_output(b"ADD:1500:1508:0", ts(600), wall(600), &mut fx);
    sess.poll_timers(ts(600 + SEARCH_COALESCE_MS), &mut fx);
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::SearchDelta { added, truncated: false, .. }, .. }
            if added.is_empty()
    )));

    // 2. L3: TextOf with strictly right-of-grid same-line span returns "" (never pulls in max_col).
    fx.clear();
    sess.handle_stream_msg(
        k,
        att_for(k),
        RequestId::from_raw(2),
        ClientMsg::TextOf {
            epoch: 1,
            span: CellSpan { start: CellPos { line: 100, col: 200 }, end: CellPos { line: 100, col: 205 } },
        },
        &mut fx,
    );
    assert!(fx.iter().any(|e| matches!(
        e,
        SessionEffect::Send { msg: BrokerMsg::TextReply { text, .. }, .. } if text.is_empty()
    )));
}

/// Audit B1: one VT feed sends only the latest of each state-replacing event (title, working
/// directory, progress, program status per id), and bursty events (bell, notification, clipboard)
/// are rate-limited per window with every dropped one counted.
#[test]
fn audit_b1_session_coalesces_state_events_per_feed_and_rate_limits_bursty_ones() {
    let k1 = (conn(1), nz_stream(1));
    let k2 = (conn(2), nz_stream(1));
    let mut sess = SessionMachine::new(
        sid(1),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    sess.attach_stream(k2, att_for(k2), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);

    const FLOOD: u32 = 1_000;
    let mut events = Vec::new();
    for i in 0..FLOOD {
        events.push(VtEvent::Title(format!("title-{i}")));
        events.push(VtEvent::Cwd(format!("file://host/dir-{i}")));
        events.push(VtEvent::Progress { state: ProgressState::Running, percent: Some((i % 100) as u8) });
        events.push(VtEvent::ProgramStatus(report(&format!("id=a;state=working;app=tool;message=m{i}"))));
        events.push(VtEvent::Bell);
        events.push(VtEvent::Notification { title: format!("n{i}"), body: String::from("b") });
        events.push(VtEvent::Clipboard { selection: String::from("c"), data: format!("d{i}") });
    }
    sess.vt_mut().next_events = events;
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(10_000), wall(10_000), &mut fx);

    let sent = |fx: &[SessionEffect], pred: &dyn Fn(&BrokerMsg) -> bool| -> usize {
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg, .. } if pred(msg))).count()
    };
    // Two subscribers: every admitted event is sent twice.
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Title { title } if title == "title-999")), 2);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Title { .. })), 2);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::CwdChanged { .. })), 2);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Progress { percent: Some(99), .. })), 2);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Progress { .. })), 2);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatus(_))), 2);
    let cap = MAX_BURST_EVENTS_PER_WINDOW as usize;
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Bell)), 2 * cap);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Notification { .. })), 2 * cap);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Clipboard { .. })), 2 * cap);
    assert_eq!(sess.title(), "title-999", "the session's own state still follows every event");
    let dropped_per_kind = u64::from(FLOOD) - u64::from(MAX_BURST_EVENTS_PER_WINDOW);
    assert_eq!(sess.dropped_events(), 3 * dropped_per_kind);

    // Still inside the window: a further bell is dropped and counted.
    sess.vt_mut().next_events = vec![VtEvent::Bell];
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(10_000 + BURST_EVENT_WINDOW_MS - 1), wall(10_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Bell)), 0);
    assert_eq!(sess.dropped_events(), 3 * dropped_per_kind + 1);

    // A new window admits bursty events again.
    sess.vt_mut().next_events = vec![VtEvent::Bell];
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(10_000 + BURST_EVENT_WINDOW_MS), wall(10_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Bell)), 2);
    assert_eq!(sess.dropped_events(), 3 * dropped_per_kind + 1);

    // An ephemeral status created and cleared in the same feed cancels out completely (H7).
    sess.vt_mut().next_events = vec![
        VtEvent::ProgramStatus(report("id=ephemeral;state=working;app=tool")),
        VtEvent::ProgramStatus(report("id=ephemeral;state=clear")),
    ];
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(20_000), wall(20_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatus(rec) if rec.id == "ephemeral")), 0);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatusCleared { id } if id == "ephemeral")), 0);

    // A pre-existing status updated and cleared in the same feed sends only the clearing.
    sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("id=b;state=working;app=tool"))];
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(21_000), wall(21_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatus(rec) if rec.id == "b")), 2);

    sess.vt_mut().next_events = vec![
        VtEvent::ProgramStatus(report("id=b;state=done;app=tool")),
        VtEvent::ProgramStatus(report("id=b;state=clear")),
    ];
    fx.clear();
    sess.on_pty_output(b"NOOP", ts(22_000), wall(22_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatus(rec) if rec.id == "b")), 0);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::ProgramStatusCleared { id } if id == "b")), 2);

    // Outside a feed, events are sent as they happen (nothing is held back).
    fx.clear();
    sess.on_process_exit(Some(0), None, Vec::new(), wall(30_000), &mut fx);
    assert_eq!(sent(&fx, &|m| matches!(m, BrokerMsg::Exited { .. })), 2);
}

/// Audit M6: checking `Wait`s for text after a feed costs what the feed changed, not the whole
/// terminal per waiter: a feed that dirties one row runs no terminal-wide search for any of 256
/// waiters, reads the changed row's text once, and still wakes the waiter whose text it wrote.
#[test]
fn audit_m6_text_waits_are_checked_over_the_changed_lines_once() {
    let mut vt = StubVt::new(40, 4);
    vt.use_row_text_of = true;
    vt.dirty.full_dirty = false;
    let mut s = SessionMachine::new(sid(60), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let mut fx = Vec::new();
    s.on_pty_output(b"NOOP", ts(1), wall(1), &mut fx);
    for n in 0..(MAX_WAITERS_PER_SESSION as u32 - 1) {
        s.register_wait(
            conn(1),
            RequestId::from_raw(100 + n),
            WaitCondition::Text(format!("never-{n}")),
            60_000,
            ts(2),
            &mut fx,
        );
    }
    s.register_wait(conn(1), RequestId::from_raw(7), WaitCondition::Text("row-two".into()), 60_000, ts(2), &mut fx);
    assert!(!fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })));

    assert_eq!(s.vt().search_calls.get(), 0, "registration reads formatted text directly");
    s.vt().text_of_spans.borrow_mut().clear();
    fx.clear();
    s.on_pty_output(b"DIRTY_ROW2", ts(3), wall(3), &mut fx);
    assert_eq!(s.vt().search_calls.get(), 0, "no terminal-wide search for a one-row change");
    assert_eq!(*s.vt().text_of_spans.borrow(), vec![(2, 2)], "the changed row's text is read once");
    let met: Vec<RequestId> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. } => Some(*req_id),
            _ => None,
        })
        .collect();
    assert_eq!(met, vec![RequestId::from_raw(7)], "only the waiter whose text appeared wakes");
}

#[test]
fn text_wait_resize_scans_in_shared_chunks_only_for_changed_grids() {
    let mut vt = StubVt::new(40, 4);
    vt.use_row_text_of = true;
    vt.first_active_line = 260;
    vt.scrollback = 260;
    let mut session =
        SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let key = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    session.attach_stream(key, att_for(key), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    let resize = |session: &mut SessionMachine<_>, cols| {
        session.handle_stream_msg(
            key,
            att_for(key),
            RequestId::from_raw(3),
            ClientMsg::ExplicitResize {
                size: GridSize::new(cols, 4).unwrap(),
                cell_px: CellPx { width: 8, height: 16 },
            },
            &mut Vec::new(),
        );
    };
    for id in 1..=2 {
        session.register_wait(
            conn(1),
            RequestId::from_raw(id),
            WaitCondition::Text(format!("absent-{id}")),
            500,
            ts(0),
            &mut fx,
        );
    }
    session.vt().text_of_spans.borrow_mut().clear();
    resize(&mut session, 40); // Pixel geometry only.
    resize(&mut session, 40); // No change.
    session.vt_mut().fail_next_resize = true;
    resize(&mut session, 32);
    assert!(session.vt().text_of_spans.borrow().is_empty());
    resize(&mut session, 32);
    assert_eq!(*session.vt().text_of_spans.borrow(), [(0, 127), (128, 255), (256, 263)]);
    assert_eq!(session.next_deadline(), Some(ts(500)), "no extra deferred scan");
    session.cancel_waiters_for_conn(conn(1));
    session.vt().text_of_spans.borrow_mut().clear();
    resize(&mut session, 24);
    assert!(session.vt().text_of_spans.borrow().is_empty());
    assert_eq!(session.next_deadline(), None);
}

/// Reflow can move every match, so a live search looks again after it: once for all the resizes of a window
/// drag, and not for a resize that moves no line.
#[test]
fn a_live_search_looks_again_once_after_the_resizes_that_reflow() {
    let mut session = SessionMachine::new(
        sid(1),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let key = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    session.attach_stream(key, att_for(key), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    let send = |session: &mut SessionMachine<_>, msg| {
        session.handle_stream_msg(key, att_for(key), RequestId::from_raw(3), msg, &mut Vec::new());
    };
    let resize = |cols, width| ClientMsg::ExplicitResize {
        size: GridSize::new(cols, 4).unwrap(),
        cell_px: CellPx { width, height: 16 },
    };
    send(&mut session, ClientMsg::SetSearch { query: "x".into(), case_sensitive: true });
    let searched = session.vt().search_calls.get();

    send(&mut session, resize(40, 9)); // Pixel geometry only.
    assert_eq!(session.next_deadline(), None, "no line moved");

    send(&mut session, resize(32, 9));
    send(&mut session, resize(24, 9));
    assert_eq!(session.vt().search_calls.get(), searched, "not while the window is dragged");
    assert_eq!(session.next_deadline(), Some(ts(SEARCH_COALESCE_MS)));
    fx.clear();
    session.poll_timers(ts(SEARCH_COALESCE_MS), &mut fx);
    let found = |e: &&SessionEffect| matches!(e, SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. });
    assert_eq!(fx.iter().filter(found).count(), 1, "{fx:?}");
    assert_eq!(session.next_deadline(), None);
}

#[test]
fn text_wait_rescans_only_when_omitted_rows_can_affect_whitespace() {
    for (rows, wrap, needle, rescan) in [
        (24, None, "absent", false),
        (24, None, "absent ", false),
        (24, None, "absent\nsecond", false),
        (24, None, "absent\n", true),
        (4, None, "absent\n", false),
        (24, Some((2, 18)), "absent", false),
        (24, Some((2, 18)), "absent ", true),
        (24, Some((2, 18)), "absent\nsecond", true),
        // A short wrap followed by two hard breaks cannot hide a one-break needle.
        (24, Some((2, 4)), "absent\nsecond", false),
        (24, Some((2, 5)), "absent\nsecond", true),
    ] {
        let mut vt = StubVt::new(40, rows);
        vt.wrapped_logical = wrap;
        vt.use_row_text_of = true;
        vt.dirty.full_dirty = false;
        let mut session =
            SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
        let mut effects = Vec::new();
        session.register_wait(
            conn(1),
            RequestId::from_raw(1),
            WaitCondition::Text(needle.into()),
            1000,
            ts(0),
            &mut effects,
        );
        session.on_pty_output(b"DIRTY_ROW2", ts(1), wall(1), &mut effects);
        session.vt().text_of_spans.borrow_mut().clear();
        session.poll_timers(ts(1 + SEARCH_COALESCE_MS), &mut effects);
        let spans = session.vt().text_of_spans.borrow();
        let expected = if rescan { vec![(0, u64::from(rows) - 1)] } else { vec![] };
        assert_eq!(*spans, expected, "{rows} rows, {wrap:?}, {needle:?}");
        assert_eq!(session.next_deadline(), Some(ts(1000)));
    }
}

/// Audit M6: a session keeps at most `MAX_SEARCH_WATCHES_PER_SESSION` (4) search watches; past it,
/// `SetSearch` from another stream is refused, and a stream replacing or clearing its own watch is not.
#[test]
fn audit_m6_search_watches_per_session_are_capped() {
    let mut s = SessionMachine::new(
        sid(61),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    let cap = crate::MAX_SEARCH_WATCHES_PER_SESSION as u32;
    assert_eq!(cap, 4, "one search per view is the normal case; each watch searches the whole terminal");
    let set = |s: &mut SessionMachine<StubVt>, n: u32, query: &str, fx: &mut Vec<SessionEffect>| {
        let k = (conn(1), nz_stream(n));
        s.attach_stream(k, att_for(k), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, fx);
        fx.clear();
        s.handle_stream_msg(
            k,
            att_for(k),
            RequestId::from_raw(n),
            ClientMsg::SetSearch { query: query.into(), case_sensitive: true },
            fx,
        );
        fx.iter().find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchMatches { .. }, .. } => Some(Ok(())),
            SessionEffect::Send { msg: BrokerMsg::Error { code, .. }, .. } => Some(Err(*code)),
            _ => None,
        })
    };
    for n in 1..=cap {
        assert_eq!(set(&mut s, n, "x", &mut fx), Some(Ok(())), "watch {n} within the cap");
    }
    assert_eq!(set(&mut s, cap + 1, "x", &mut fx), Some(Err(ErrorCode::ResourceLimit)), "a watch past the cap");
    assert_eq!(set(&mut s, 1, "y", &mut fx), Some(Ok(())), "replacing a watch is not a new one");
    assert_eq!(set(&mut s, 2, "", &mut fx), Some(Ok(())), "clearing one frees a place");
    assert_eq!(set(&mut s, cap + 1, "x", &mut fx), Some(Ok(())));
}

/// Audit M6: scanning lines for no text at all (every needle empty) reads no text, and finds nothing.
#[test]
fn audit_m6_scanning_for_only_empty_text_reads_nothing() {
    let mut vt = StubVt::new(40, 4);
    vt.use_row_text_of = true;
    let found = crate::session::needles_in_lines(&vt, 0, 4, &["", ""], 128);
    assert_eq!(found, vec![false, false]);
    assert!(vt.text_of_spans.borrow().is_empty(), "no text is read for empty needles");
    let found = crate::session::needles_in_lines(&vt, 0, 4, &["", "x"], 128);
    assert_eq!(found, vec![false, false]);
    assert_eq!(*vt.text_of_spans.borrow(), vec![(0, 3)]);
}

/// Stream 2's finding on replay: a recorded output record replayed in parts (as the shard does
/// within a VT budget) leaves the machine as replaying it whole does, each part's events driving
/// marks and the title at the record's time, and the epoch past the replaced engine's.
#[test]
fn audit_b3_a_record_replayed_in_parts_is_the_record_replayed_whole() {
    use crate::session::{ReplayRecord, RestoreKeyframe};
    let keyframe = || RestoreKeyframe {
        cell_px: CellPx { width: 8, height: 16 },
        marks_mode: MarksMode::Claimed,
        marks_last_seq: 0,
        marks_active_vouched_seq: None,
        marks_refused: 0,
        last_cwd: None,
        commands: Vec::new(),
    };
    let events = || vec![VtEvent::Title("T1".into()), VtEvent::Osc133 { payload: "C".into(), at: at(0) }];
    let mut whole = SessionMachine::new(
        sid(1),
        StubVt::new(40, 4),
        ResizePolicy::ExplicitOverride,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fresh = StubVt::new(40, 4);
    fresh.next_events = events();
    let resized = GridSize::new(50, 4).unwrap();
    let tail = [
        ReplayRecord::Output { at_ms: wall(7), bytes: b"abcdef" },
        ReplayRecord::Resize { size: resized, cell_px: CellPx { width: 9, height: 18 } },
    ];
    restore_from_replay(&mut whole, fresh, keyframe(), &tail, false, &mut Vec::new());

    let mut parts = SessionMachine::new(
        sid(2),
        StubVt::new(40, 4),
        ResizePolicy::ExplicitOverride,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let before = parts.vt().meta().epoch;
    let replay = parts.restore_replaying(StubVt::new(40, 4), keyframe(), false, &mut Vec::new());
    let mut pending = events();
    let first = pending.remove(0);
    let fed = parts.replay_output_with(wall(7), |_, out| {
        out.push(first);
        3
    });
    assert_eq!(fed, 3, "what the feed fed is returned");
    assert_eq!(parts.title(), "T1", "a part's events apply as it is fed");
    let fed = parts.replay_output_with(wall(7), |_, out| {
        out.append(&mut pending);
        2
    });
    assert_eq!(fed, 2);
    parts.replay_record(&tail[1]);
    parts.finish_replay(replay, crate::session::ReplayFinish::Historical, &mut Vec::new());

    assert_eq!(parts.title(), whole.title());
    assert_eq!(parts.commands(), whole.commands());
    assert_eq!(parts.commands().len(), 1);
    assert_eq!(parts.commands()[0].started_ms, Some(7), "marks take the record's time");
    assert_eq!((parts.current_size(), parts.current_cell_px()), (resized, CellPx { width: 9, height: 18 }));
    assert!(parts.vt().meta().epoch > before, "the epoch moves past the replaced engine's");
}

#[test]
fn rows_reply_says_truncated_exactly_when_the_broker_stopped_short() {
    let row = |line: u64, text: String| PackedRow {
        line,
        flags: 0,
        text,
        runs: Vec::new(),
        styles: Vec::new(),
        links: Vec::new(),
        pieces: Vec::new(),
    };
    let reply_to = |history: Option<(Vec<PackedRow>, bool)>| -> (usize, bool) {
        let mut vt = StubVt::new(10, 4);
        vt.history_reply = history;
        let mut sess =
            SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
        let k1 = (conn(1), nz_stream(1));
        let mut fx = Vec::new();
        sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
        fx.clear();
        let epoch = sess.vt().meta().epoch;
        let fetch = ClientMsg::FetchRows { epoch, from_line: 0, count: 8 };
        sess.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(7), fetch, &mut fx);
        fx.iter()
            .find_map(|e| match e {
                SessionEffect::Send { msg: BrokerMsg::Rows { rows, truncated, .. }, .. } => {
                    Some((rows.len(), *truncated))
                }
                _ => None,
            })
            .expect("a Rows reply")
    };
    let small: Vec<PackedRow> = (0..3).map(|l| row(l, "x".into())).collect();

    // The engine covered the range, or ran out of lines: not truncated.
    assert_eq!(reply_to(None), (4, false));
    assert_eq!(reply_to(Some((small.clone(), false))), (3, false));
    // The engine stopped for the byte budget with rows left: truncated.
    assert_eq!(reply_to(Some((small, true))), (3, true));
    // The session's own frame-budget cut, for an engine that ignored `max_bytes`: truncated.
    let big: Vec<PackedRow> = (0..145u64).map(|l| row(l, "y".repeat(60_000))).collect();
    let (kept, truncated) = reply_to(Some((big, false)));
    assert!(kept > 0 && kept < 145 && truncated, "expected budget cut, got ({kept}, {truncated})");
}

#[test]
fn audit8_slice2_event_budgets_fetch_rows_clamp_marks_clamp_and_search_deltas() {
    use crate::marks::MarksTracker;
    use apack_proto::MAX_WIRE_U64;
    use apack_proto::types::CommandRecord;

    // 1. H6: Unvouched OSC 133;C command events + Clipboard/event byte budget cap!
    let mut sess = SessionMachine::new(
        sid(80),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let k1 = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    // Set a 4 KiB CWD then spam 200 unvouched OSC 133;C events inside one burst window.
    sess.vt_mut().next_events = vec![VtEvent::Cwd("/".to_owned() + &"a".repeat(4000))];
    fx.clear();
    sess.on_pty_output(b"CWD", ts(100), wall(100), &mut fx);
    sess.vt_mut().next_events = (0..200).map(|_| VtEvent::Osc133 { payload: "C".into(), at: at(0) }).collect();
    fx.clear();
    sess.on_pty_output(b"CMD_FLOOD", ts(101), wall(101), &mut fx);
    let cmd_events = fx
        .iter()
        .filter(|e| {
            matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandStarted(_) | BrokerMsg::CommandFinished(_), .. })
        })
        .count();
    assert_eq!(cmd_events, 64, "unvouched CommandStarted+CommandFinished must be capped at exact window limit");
    assert_eq!(sess.dropped_events(), 0, "a command event past the limit is held, not dropped");

    // Unvouched CommandFinished is also capped at 64 per window!
    sess.vt_mut().next_events = (0..100)
        .flat_map(|_| {
            [VtEvent::Osc133 { payload: "C".into(), at: at(0) }, VtEvent::Osc133 { payload: "D;0".into(), at: at(0) }]
        })
        .collect();
    fx.clear();
    sess.on_pty_output(b"CMD_FIN_FLOOD", ts(50_000), wall(50_000), &mut fx);
    let unvouched_total_cmds = fx
        .iter()
        .filter(|e| {
            matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandStarted(_) | BrokerMsg::CommandFinished(_), .. })
        })
        .count();
    assert_eq!(unvouched_total_cmds, 64, "combined unvouched CommandStarted+CommandFinished must cap at 64");

    // Clipboard byte-budget cap (`MAX_EVENT_BYTES_PER_WINDOW = 2 MiB`): 60 x 64 KiB clipboards
    // would be ~3.8 MiB (under the 64-count cap) -> byte budget caps before 2 MiB!
    let big_clip = "C".repeat(65_536);
    sess.vt_mut().next_events =
        (0..60).map(|_| VtEvent::Clipboard { selection: "c".into(), data: big_clip.clone() }).collect();
    fx.clear();
    sess.on_pty_output(b"CLIP_FLOOD", ts(70_000), wall(70_000), &mut fx);
    let clip_sent =
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Clipboard { .. }, .. })).count();
    assert!(clip_sent < 40, "clipboard byte budget must cap total emitted bytes below 2 MiB, got {clip_sent}");
    assert!(clip_sent > 0, "first clipboards within 2 MiB must still be admitted");

    // Keyed vouched commands (both CommandStarted AND CommandFinished) bypass the unvouched count cap!
    let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let mut keyed = SessionMachine::new(
        sid(81),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Keyed(key),
        CellPx::default(),
    );
    keyed.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    keyed.vt_mut().next_events = (1..=80u64)
        .flat_map(|seq| {
            [
                VtEvent::Osc633 { payload: format!("V;S;{seq};{};echo", key.as_str()), at: at(0) },
                VtEvent::Osc633 { payload: format!("V;F;{seq};{};0;/tmp", key.as_str()), at: at(0) },
            ]
        })
        .collect();
    fx.clear();
    keyed.on_pty_output(b"VOUCHED", ts(100), wall(100), &mut fx);
    let vouched_started =
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandStarted(_), .. })).count();
    let vouched_finished =
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandFinished(_), .. })).count();
    assert_eq!(vouched_started, 80, "vouched keyed CommandStarted must bypass unvouched count cap");
    assert_eq!(vouched_finished, 80, "vouched keyed CommandFinished must bypass unvouched count cap");

    // Direct `SessionMachine::pending_fg_verifications()` unit coverage (H5).
    assert!(keyed.pending_fg_verifications().is_empty());
    keyed.vt_mut().next_events = vec![VtEvent::ProgramStatus(report("id=sub;state=working;app=claude"))];
    fx.clear();
    keyed.on_pty_output(b"ST_PEND", ts(200), wall(200), &mut fx);
    let pending = keyed.pending_fg_verifications();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, "sub");
    assert!(pending[0].1 >= 1);
    assert_eq!(pending[0].2, "claude");
    keyed.apply_status_confirmation("sub", pending[0].1, Confirmed::Matched, ts(201), &mut fx);
    assert!(keyed.pending_fg_verifications().is_empty());

    // 2. H7: Same-turn create+evict 300 unique OSC 7501 statuses emits 0 ephemeral ProgramStatusCleared,
    //    AND cross-turn root app= toggle with 256 inheriting statuses is capped by byte budget!
    let mut st_sess = SessionMachine::new(
        sid(82),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    st_sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    st_sess.vt_mut().next_events =
        (0..300).map(|i| VtEvent::ProgramStatus(report(&format!("id=ephem-{i};state=working;title=t")))).collect();
    fx.clear();
    st_sess.on_pty_output(b"ST_FLOOD", ts(100), wall(100), &mut fx);
    let cleared = fx
        .iter()
        .filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatusCleared { .. }, .. }))
        .count();
    assert_eq!(cleared, 0, "ephemeral statuses created and evicted in the same feed must emit 0 Clears");

    // Cross-turn root `app=` toggle across 255 inheriting statuses with large titles/messages:
    let mut inherit_sess = SessionMachine::new(
        sid(83),
        StubVt::new(40, 4),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    inherit_sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    let big_msg = "M".repeat(250);
    inherit_sess.vt_mut().next_events = (0..255)
        .map(|i| {
            VtEvent::ProgramStatus(report(&format!("id=child/{i};state=working;title={big_msg};message={big_msg}")))
        })
        .collect();
    inherit_sess.on_pty_output(b"INIT", ts(1_000), wall(1_000), &mut fx);
    let mut total_status_events = 0usize;
    for turn in 0..80u64 {
        let app = if turn % 2 == 0 { "appA" } else { "appB" };
        inherit_sess.vt_mut().next_events = vec![VtEvent::ProgramStatus(report(&format!("state=working;app={app}")))];
        fx.clear();
        inherit_sess.on_pty_output(b"TOGGLE", ts(20_000 + turn), wall(20_000 + turn), &mut fx);
        total_status_events +=
            fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatus(_), .. })).count();
    }
    assert!(
        total_status_events < 255 * 80,
        "cross-turn status cascade must hit MAX_EVENT_BYTES_PER_WINDOW cap, got {total_status_events}"
    );
    // Reviewer #2 (H6/H7): `apply_status_confirmation` replies for all 256 inheriting statuses
    // MUST ALSO be gated by `MAX_EVENT_BYTES_PER_WINDOW` so fg_worker replies cannot bypass it!
    let mut confirm_broadcasts = 0usize;
    let pending_all = inherit_sess.pending_fg_verifications();
    assert_eq!(pending_all.len(), 256);
    fx.clear();
    for (id, changed, _) in pending_all {
        inherit_sess.apply_status_confirmation(&id, changed, Confirmed::Mismatched, ts(20_081), &mut fx);
    }
    confirm_broadcasts +=
        fx.iter().filter(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::ProgramStatus(_), .. })).count();
    assert_eq!(confirm_broadcasts, 0, "apply_status_confirmation must respect exhausted MAX_EVENT_BYTES_PER_WINDOW");
    assert_eq!(inherit_sess.dropped_events(), 0, "a status past the limit is held, not dropped");
    fx.clear();
    inherit_sess.poll_timers(ts(20_000 + BURST_EVENT_WINDOW_MS), &mut fx);
    let resent: Vec<&StatusRecord> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::ProgramStatus(rec), .. } => Some(&**rec),
            _ => None,
        })
        .collect();
    assert_eq!(resent, inherit_sess.active_statuses().iter().collect::<Vec<_>>(), "each status is sent as it now is");

    // 3. H8: FetchRows clamps `from_line < oldest_line` to `oldest_line`, and skips `extract_history_rows`
    //    entirely when the requested range is completely evicted (`effective_count == 0`).
    let mut vt_h8 = StubVt::new(20, 4);
    vt_h8.first_active_line = 50;
    vt_h8.scrollback = 0; // oldest = 50, active = [50, 54)
    let mut h8_sess =
        SessionMachine::new(sid(84), vt_h8, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    h8_sess.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    fx.clear();
    let epoch = h8_sess.vt().meta().epoch;
    h8_sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(9),
        ClientMsg::FetchRows { epoch, from_line: 10, count: 60 },
        &mut fx,
    );
    let h8_rows = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::Rows { rows, .. }, .. } => Some(rows),
            _ => None,
        })
        .expect("Rows reply");
    assert_eq!(h8_rows.len(), 4, "range [10, 70) clamped to oldest=50 must return active rows [50, 54)");
    assert_eq!(h8_rows[0].line, 50);
    assert_eq!(h8_rows.last().unwrap().line, 53);

    // Fully evicted range `[0, 10)` when `oldest == 50`: must NOT invoke `extract_history_rows`!
    h8_sess.vt_mut().history_reply = Some((
        vec![PackedRow {
            line: 50,
            flags: 0,
            text: "should-not-read".into(),
            runs: Vec::new(),
            styles: Vec::new(),
            links: Vec::new(),
            pieces: Vec::new(),
        }],
        true,
    ));
    fx.clear();
    h8_sess.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(10),
        ClientMsg::FetchRows { epoch, from_line: 0, count: 10 },
        &mut fx,
    );
    let (ev_len, ev_trunc) = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::Rows { rows, truncated, .. }, .. } => Some((rows.len(), *truncated)),
            _ => None,
        })
        .expect("Rows reply for fully evicted range");
    assert_eq!((ev_len, ev_trunc), (0, false));

    // 4. M6: MarksTracker::restore_from_keyframe & apply_wal_marks clamp out-of-range wire fields.
    let mut mt = MarksTracker::new(MarksMode::Keyed(key));
    mt.restore_from_keyframe(
        MarksMode::Keyed(key),
        u64::MAX,
        None,
        0,
        None,
        vec![
            CommandRecord {
                id: 5,
                command: Some("valid".into()),
                cwd: None,
                started_ms: Some(10),
                finished_ms: Some(20),
                outcome: CommandOutcome::Claimed(Some(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
            CommandRecord {
                id: 0,
                command: Some("zero".into()),
                cwd: None,
                started_ms: Some(u64::MAX),
                finished_ms: Some(MAX_WIRE_U64 + 7),
                outcome: CommandOutcome::Claimed(Some(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
            CommandRecord {
                id: u64::MAX,
                command: Some("over".into()),
                cwd: None,
                started_ms: Some(10),
                finished_ms: Some(20),
                outcome: CommandOutcome::Claimed(Some(0)),
                prompt_line: None,
                output_line: None,
                end_line: None,
            },
        ],
    );
    assert!(mt.last_seq() <= MAX_WIRE_U64);
    let restored_cmds = mt.commands(placed);
    assert_eq!(restored_cmds[0].id, 5);
    assert_eq!(restored_cmds[1].id, 6, "reassigned IDs must continue after highest valid ID 5, not wrap from u64::MAX");
    assert_eq!(restored_cmds[2].id, 7);
    for cmd in restored_cmds {
        assert!((1..=MAX_WIRE_U64).contains(&cmd.id), "clamped id={}", cmd.id);
        assert!(cmd.started_ms.is_none_or(|t| t <= MAX_WIRE_U64));
        assert!(cmd.finished_ms.is_none_or(|t| t <= MAX_WIRE_U64));
    }
    mt.apply_wal_marks(Some(key), u64::MAX);
    assert!(mt.last_seq() <= MAX_WIRE_U64);

    // 5. M7a: Unwrapped continuation ghost match is cleared when dirty line breaks a soft-wrap!
    let mut vt_m7a = StubVt::new(10, 4);
    vt_m7a.dirty.full_dirty = false;
    vt_m7a.search_override =
        Some((vec![CellSpan { start: CellPos { line: 0, col: 7 }, end: CellPos { line: 1, col: 2 } }], false));
    let mut m7a =
        SessionMachine::new(sid(85), vt_m7a, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    m7a.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    m7a.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "foobar".into(), case_sensitive: true },
        &mut fx,
    );
    // Now line 1 is edited and NO LONGER wrapped to line 0 (`line_at(1)` returns line 1 only),
    // and the match is gone: dirty_range is [1, 2), which must widen to include line 0!
    m7a.vt_mut().search_override = Some((Vec::new(), false));
    m7a.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![1], full_dirty: false };
    m7a.on_pty_output(b"NOOP", ts(100), wall(100), &mut fx);
    fx.clear();
    m7a.poll_timers(ts(500), &mut fx);
    let m7a_delta = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line, to_line, added, .. }, .. } => {
                Some((*from_line, *to_line, added.clone()))
            }
            _ => None,
        })
        .expect("SearchDelta after breaking soft-wrap");
    assert_eq!(m7a_delta.0, 0, "delta must widen back to spanning match's start line 0");
    assert!(m7a_delta.1 >= 2);
    assert!(m7a_delta.2.is_empty());

    // 6. M7b: Overflow fallback reports actual `full_truncated == false` when full search fits cap!
    let mut vt_m7b = StubVt::new(10, 4);
    vt_m7b.dirty.full_dirty = false;
    vt_m7b.search_override = Some((Vec::new(), false));
    let mut m7b =
        SessionMachine::new(sid(86), vt_m7b, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    m7b.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    m7b.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "x".into(), case_sensitive: true },
        &mut fx,
    );
    // Simulate a delta that reports `truncated = true` (triggers overflow fallback), while the
    // follow-up full scan has `truncated = false` (StubVt pops `search_override` or we test with
    // `search_override` returning empty + `truncated = false` on second call? Here `search_override`
    // is cloned on every call, so trigger overflow via `next_total > MAX_SEARCH_MATCHES` where
    // `search_override` returns `MAX_SEARCH_MATCHES` items with `truncated = false` on SetSearch,
    // then 1 item on dirty line 3 -> `MAX + 1 > MAX` triggers fallback -> full scan returns `MAX`
    // items with `truncated = false`!).
    let max_spans: Vec<CellSpan> = (0..apack_proto::MAX_SEARCH_MATCHES)
        .map(|i| CellSpan {
            start: CellPos { line: 0, col: (i % 10) as u16 },
            end: CellPos { line: 0, col: (i % 10) as u16 },
        })
        .collect();
    m7b.vt_mut().search_override = Some((max_spans.clone(), false));
    m7b.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(2),
        ClientMsg::SetSearch { query: "x".into(), case_sensitive: true },
        &mut fx,
    );
    // Now dirty line 3, where search_override returns `max_spans` (only 1 match on line 3 won't be
    // retained because line 0 < 3 — wait: put 1 match on line 3 in `max_spans_plus_3`!).
    let mut spans_with_3 = max_spans;
    spans_with_3[0] = CellSpan { start: CellPos { line: 3, col: 0 }, end: CellPos { line: 3, col: 0 } };
    // Put all MAX matches on line 0 initially, then on dirty line 3 return 1 match on line 3:
    // Actually `search_override` returns the same vec for delta AND full scan, so if `search_override`
    // has 1 match on line 3 + `MAX - 1` matches on line 0:
    //   - `SetSearch` (0..4): `line_counts = {0: MAX-1, 3: 1}`, `total = MAX`.
    //   - Wait: if we make `spans_over` have `MAX` matches on line 0 + 1 match on line 3 (`len = MAX + 1`),
    //     `added.retain` keeps 1 on line 3 -> `total = MAX + 1 > MAX` -> fallback runs full scan,
    //     which has `len = MAX + 1` -> `full_truncated = true`.
    //   - Better: set `SetSearch` with `MAX` matches on line 0, then dirty line 3 with `search_override`
    //     having `1` match on line 3 (`truncated = false`) -> `next_total = MAX + 1 > MAX` -> fallback
    //     runs full scan, which returns ONLY that 1 match on line 3 with `truncated = false`!!
    m7b.vt_mut().search_override =
        Some((vec![CellSpan { start: CellPos { line: 3, col: 0 }, end: CellPos { line: 3, col: 0 } }], false));
    m7b.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![3], full_dirty: false };
    m7b.on_pty_output(b"NOOP", ts(100), wall(100), &mut fx);
    fx.clear();
    m7b.poll_timers(ts(500), &mut fx);
    let m7b_full = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated, .. }, .. } => {
                Some((matches.len(), *truncated))
            }
            _ => None,
        })
        .expect("SearchMatches fallback on overflow");
    assert_eq!(m7b_full, (1, false), "M7b: overflow fallback must report actual full_truncated=false");

    // Also verify exact boundary (`MAX_SEARCH_MATCHES` -> truncated=false, `MAX_SEARCH_MATCHES + 2` -> truncated=true):
    let exact_max: Vec<CellSpan> = (0..apack_proto::MAX_SEARCH_MATCHES)
        .map(|i| CellSpan {
            start: CellPos { line: 0, col: (i % 10) as u16 },
            end: CellPos { line: 0, col: (i % 10) as u16 },
        })
        .collect();
    m7b.vt_mut().search_override = Some((exact_max.clone(), false));
    m7b.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(3),
        ClientMsg::SetSearch { query: "x".into(), case_sensitive: true },
        &mut fx,
    );
    // Return exact MAX matches on line 3 (triggers overflow MAX + MAX > MAX; full scan returns exact MAX with truncated=false):
    let exact_max_l3: Vec<CellSpan> = (0..apack_proto::MAX_SEARCH_MATCHES)
        .map(|i| CellSpan {
            start: CellPos { line: 3, col: (i % 10) as u16 },
            end: CellPos { line: 3, col: (i % 10) as u16 },
        })
        .collect();
    m7b.vt_mut().search_override = Some((exact_max_l3, false));
    m7b.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![3], full_dirty: false };
    m7b.on_pty_output(b"NOOP", ts(600), wall(600), &mut fx);
    fx.clear();
    m7b.poll_timers(ts(1_000), &mut fx);
    let m7b_exact = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated, .. }, .. } => {
                Some((matches.len(), *truncated))
            }
            _ => None,
        })
        .expect("SearchMatches exact MAX boundary");
    assert_eq!(m7b_exact, (apack_proto::MAX_SEARCH_MATCHES, false));

    let over_max: Vec<CellSpan> = (0..apack_proto::MAX_SEARCH_MATCHES + 2)
        .map(|i| CellSpan {
            start: CellPos { line: 3, col: (i % 10) as u16 },
            end: CellPos { line: 3, col: (i % 10) as u16 },
        })
        .collect();
    m7b.vt_mut().search_override = Some((over_max, false));
    m7b.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![3], full_dirty: false };
    m7b.on_pty_output(b"NOOP", ts(1_100), wall(1_100), &mut fx);
    fx.clear();
    m7b.poll_timers(ts(1_500), &mut fx);
    let m7b_over = fx
        .iter()
        .find_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches, truncated, .. }, .. } => {
                Some((matches.len(), matches[0].start.col, *truncated))
            }
            _ => None,
        })
        .expect("SearchMatches over MAX boundary");
    assert_eq!(m7b_over, (apack_proto::MAX_SEARCH_MATCHES, 2, true), "the two oldest matches are the ones cut");

    // 7. Eviction and a changed range are two disjoint deltas, and the lines between them are not searched.
    let mut vt_m7c = StubVt::new(20, 4);
    vt_m7c.first_active_line = 100;
    vt_m7c.scrollback = 50; // oldest = 50
    vt_m7c.dirty.full_dirty = false;
    let mut m7c =
        SessionMachine::new(sid(87), vt_m7c, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    m7c.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    m7c.handle_stream_msg(
        k1,
        att_for(k1),
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: "abc".into(), case_sensitive: true },
        &mut fx,
    );
    // Advance oldest from 50 -> 55 AND dirty only row 3 (abs line 108), leaving 56..100 untouched!
    m7c.vt_mut().first_active_line = 105;
    m7c.vt_mut().scrollback = 50; // oldest = 55
    m7c.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![3], full_dirty: false };
    m7c.on_pty_output(b"NOOP", ts(100), wall(100), &mut fx);
    fx.clear();
    m7c.poll_timers(ts(500), &mut fx);
    let deltas: Vec<(u64, u64)> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line, to_line, .. }, .. } => {
                Some((*from_line, *to_line))
            }
            _ => None,
        })
        .collect();
    assert_eq!(deltas, [(50, 55), (108, 109)]);
    assert_eq!(m7c.vt().last_search_range.get(), (108, 109));

    // The changed range may begin at the first line left.
    m7c.vt_mut().first_active_line = 106;
    m7c.vt_mut().scrollback = 0; // oldest = 106
    m7c.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![0], full_dirty: false };
    m7c.on_pty_output(b"NOOP", ts(600), wall(600), &mut fx);
    fx.clear();
    m7c.poll_timers(ts(1_000), &mut fx);
    let adj_deltas: Vec<(u64, u64)> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::SearchDelta { from_line, to_line, .. }, .. } => {
                Some((*from_line, *to_line))
            }
            _ => None,
        })
        .collect();
    assert_eq!(adj_deltas, [(55, 106), (106, 107)]);
}

#[test]
fn audit9_b2_h3_l3_deferred_status_bounded_wait_scans_and_multiline_wait() {
    let mut fx = Vec::new();

    // 1. L3: Multi-line WaitCondition::Text ("lineA\nlineB") matches both on immediate registration
    //    (is_wait_met) and incrementally across separate PTY feeds!
    let mut vt_l3 = StubVt::new(20, 4);
    vt_l3.use_row_text_of = true;
    vt_l3.rows = vec!["lineA".into(), String::new(), String::new(), String::new()];
    let mut s_l3 =
        SessionMachine::new(sid(90), vt_l3, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_l3.register_wait(
        conn(1),
        RequestId::from_raw(1),
        WaitCondition::Text("lineA\nlineB".into()),
        5_000,
        ts(1),
        &mut fx,
    );
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { .. }, .. })),
        "lineB not written yet"
    );
    // Write lineB on row 1 with only row 1 dirty: newline margin must pull row 0 in and wake waiter!
    s_l3.vt_mut().rows[1] = "lineB".into();
    s_l3.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![1], full_dirty: false };
    s_l3.on_pty_output(b"NOOP", ts(2), wall(2), &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                if *req_id == RequestId::from_raw(1)
        )),
        "split multi-line WaitCondition::Text must wake incrementally: {fx:?}"
    );
    // Immediate is_wait_met for already-present multi-line needle!
    fx.clear();
    s_l3.register_wait(
        conn(1),
        RequestId::from_raw(2),
        WaitCondition::Text("lineA\nlineB".into()),
        5_000,
        ts(3),
        &mut fx,
    );
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                if *req_id == RequestId::from_raw(2)
        )),
        "is_wait_met must match existing multi-line needle: {fx:?}"
    );

    // 2. H3a: Giant soft-wrapped logical line (0..=50_000) must clamp incremental Text waiter scans
    //    to `wrap_margin` around the dirty row instead of reading all 50,000 rows!
    let mut vt_wrap = StubVt::new(80, 4);
    vt_wrap.use_row_text_of = true;
    vt_wrap.first_active_line = 50_000;
    vt_wrap.scrollback = 50_000;
    vt_wrap.wrapped_logical = Some((0, 50_003));
    let mut s_wrap =
        SessionMachine::new(sid(91), vt_wrap, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_wrap.register_wait(conn(1), RequestId::from_raw(3), WaitCondition::Text("SHORT".into()), 5_000, ts(1), &mut fx);
    s_wrap.vt_mut().text_of_spans.borrow_mut().clear();
    s_wrap.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![2], full_dirty: false };
    s_wrap.on_pty_output(b"NOOP", ts(2), wall(2), &mut fx);
    let spans = s_wrap.vt().text_of_spans.borrow().clone();
    assert!(!spans.is_empty());
    let total_rows_read: u64 = spans.iter().map(|(a, b)| b.saturating_sub(*a).saturating_add(1)).sum();
    assert!(
        total_rows_read <= 16,
        "clamped wrapped-line waiter scan must read O(wrap_margin) rows, not 50k: {spans:?}"
    );

    // 3. H3b: Epoch change with large scrollback (> 128 lines) coalesces full-scrollback Text waiter
    //    scans behind `TextWaitFlush` timer instead of rescanning full scrollback on every feed, AND
    //    scans multiple waiters in a single pass when the timer fires!
    let mut vt_ep = StubVt::new(80, 4);
    vt_ep.use_row_text_of = true;
    vt_ep.first_active_line = 1_000;
    vt_ep.scrollback = 1_000;
    let mut s_ep =
        SessionMachine::new(sid(92), vt_ep, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_ep.register_wait(conn(1), RequestId::from_raw(10), WaitCondition::Text("MISS_A".into()), 5_000, ts(1), &mut fx);
    s_ep.register_wait(conn(1), RequestId::from_raw(11), WaitCondition::Text("MISS_B".into()), 5_000, ts(1), &mut fx);
    s_ep.vt_mut().text_of_spans.borrow_mut().clear();
    // 5 consecutive epoch changes within coalesce window must ONLY read the 4-row active viewport,
    // NEVER scanning the 1,000-row scrollback synchronously!
    for i in 0..5u64 {
        s_ep.on_pty_output(b"ALT", ts(10 + i), wall(10 + i), &mut fx);
    }
    let sync_spans = s_ep.vt().text_of_spans.borrow().clone();
    assert!(
        sync_spans.iter().all(|&(a, _)| a >= 990),
        "epoch changes with large scrollback must defer full scan to TextWaitFlush (bounded margin near active): {sync_spans:?}"
    );
    // Advance clock past SEARCH_COALESCE_MS: ONE shared scan covers both waiters!
    s_ep.vt_mut().text_of_spans.borrow_mut().clear();
    s_ep.poll_timers(ts(500), &mut fx);
    let flush_spans = s_ep.vt().text_of_spans.borrow().clone();
    assert!(!flush_spans.is_empty());
    let first_start_count = flush_spans.iter().filter(|&&(a, _)| a == 0).count();
    assert_eq!(
        first_start_count, 1,
        "TextWaitFlush must scan scrollback ONCE across all active Text waiters: {flush_spans:?}"
    );

    // 4. Exact boundary `total_lines - oldest_line == 128` scans synchronously on ALT (no TextWaitFlush timer).
    let mut vt_128 = StubVt::new(80, 4);
    vt_128.use_row_text_of = true;
    vt_128.first_active_line = 124;
    vt_128.scrollback = 124; // total = 128, oldest = 0 -> diff == 128 (<= TEXT_SCAN_CHUNK_LINES)
    let mut s_128 =
        SessionMachine::new(sid(93), vt_128, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_128.register_wait(conn(1), RequestId::from_raw(20), WaitCondition::Text("MISS".into()), 5_000, ts(1), &mut fx);
    s_128.on_pty_output(b"ALT", ts(10), wall(10), &mut fx);
    assert_eq!(
        s_128.next_deadline(),
        Some(ts(5_001)),
        "exact 128-line scrollback must scan synchronously without scheduling TextWaitFlush"
    );

    // 5. Large scrollback (> 128) where active viewport immediately wakes the ONLY Text waiter:
    //    must NOT schedule an orphaned TextWaitFlush timer!
    let mut vt_wake = StubVt::new(80, 4);
    vt_wake.use_row_text_of = true;
    vt_wake.first_active_line = 1_000;
    vt_wake.scrollback = 1_000;
    let mut s_wake =
        SessionMachine::new(sid(94), vt_wake, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_wake.register_wait(
        conn(1),
        RequestId::from_raw(21),
        WaitCondition::Text("HIT_NOW".into()),
        5_000,
        ts(1),
        &mut fx,
    );
    s_wake.vt_mut().rows[0] = "HIT_NOW".into();
    fx.clear();
    s_wake.on_pty_output(b"ALT", ts(10), wall(10), &mut fx);
    assert_eq!(s_wake.next_deadline(), None, "waking the only waiter on ALT must not schedule TextWaitFlush");

    // 6. Review #2a: Multi-line needle whose first line soft-wraps across rows 0..=1 wakes when row 2 arrives!
    let mut vt_ml = StubVt::new(4, 4);
    vt_ml.use_row_text_of = true;
    vt_ml.wrapped_logical = Some((0, 1));
    vt_ml.rows = vec!["AAAA".into(), "A".into(), String::new(), String::new()];
    let mut s_ml =
        SessionMachine::new(sid(95), vt_ml, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    fx.clear();
    s_ml.register_wait(
        conn(1),
        RequestId::from_raw(22),
        WaitCondition::Text("AAAAA\nDONE".into()),
        5_000,
        ts(1),
        &mut fx,
    );
    s_ml.vt_mut().rows[2] = "DONE".into();
    s_ml.vt_mut().dirty = DirtyViewport { scroll_delta: 0, dirty_rows: vec![2], full_dirty: false };
    s_ml.on_pty_output(b"NOOP", ts(2), wall(2), &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                if *req_id == RequestId::from_raw(22)
        )),
        "multi-line needle with soft-wrapped preceding line must wake incrementally: {fx:?}"
    );

    // 7. Review #2b: Process exit while TextWaitFlush is pending flushes scrollback first -> Met (not Exited)!
    let mut vt_ex = StubVt::new(80, 4);
    vt_ex.use_row_text_of = true;
    vt_ex.first_active_line = 1_000;
    vt_ex.scrollback = 1_000;
    let mut s_ex =
        SessionMachine::new(sid(96), vt_ex, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_ex.register_wait(conn(1), RequestId::from_raw(23), WaitCondition::Text("EX_HIT".into()), 5_000, ts(1), &mut fx);
    s_ex.on_pty_output(b"ALT", ts(10), wall(10), &mut fx);
    assert_eq!(s_ex.next_deadline(), Some(ts(10 + 150)), "TextWaitFlush timer should be armed");
    s_ex.vt_mut().rows[0] = "EX_HIT".into();
    fx.clear();
    s_ex.on_process_exit(Some(0), None, Vec::new(), wall(20), &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                if *req_id == RequestId::from_raw(23)
        )),
        "pending TextWaitFlush must resolve Met before Exited on process exit: {fx:?}"
    );

    // 8. Review #7: WaitTimeout firing BEFORE (and at the same tick as) a pending TextWaitFlush
    //    flushes the deferred scrollback scan first -> Met (never spurious Timeout)!
    let mut vt_to = StubVt::new(80, 4);
    vt_to.use_row_text_of = true;
    vt_to.first_active_line = 1_000;
    vt_to.scrollback = 1_000;
    let mut s_to =
        SessionMachine::new(sid(97), vt_to, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_to.register_wait(conn(1), RequestId::from_raw(24), WaitCondition::Text("TO_HIT".into()), 100, ts(1), &mut fx);
    // Epoch change at t=50 arms TextWaitFlush for t=200 (after WaitTimeout at t=101!).
    s_to.on_pty_output(b"ALT", ts(50), wall(50), &mut fx);
    s_to.vt_mut().rows[0] = "TO_HIT".into();
    fx.clear();
    s_to.poll_timers(ts(101), &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                if *req_id == RequestId::from_raw(24)
        )),
        "earlier WaitTimeout must flush pending TextWaitFlush and return Met: {fx:?}"
    );
    assert!(
        !fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Waited { outcome: WaitOutcome::Timeout }, .. })),
        "matched text must not also emit Timeout: {fx:?}"
    );

    // 9. Review #21: Cancelling or timing out the last Text waiter cancels orphaned TextWaitFlush!
    let mut vt_can = StubVt::new(80, 4);
    vt_can.use_row_text_of = true;
    vt_can.first_active_line = 1_000;
    vt_can.scrollback = 1_000;
    let mut s_can =
        SessionMachine::new(sid(98), vt_can, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_can.register_wait(conn(1), RequestId::from_raw(25), WaitCondition::Text("NEVER".into()), 5_000, ts(1), &mut fx);
    s_can.on_pty_output(b"ALT", ts(10), wall(10), &mut fx);
    assert_eq!(s_can.next_deadline(), Some(ts(160)));
    s_can.cancel_waiters_for_conn(conn(1));
    assert_eq!(s_can.next_deadline(), None, "cancelling last Text waiter must cancel orphaned TextWaitFlush");

    s_can.register_wait(conn(1), RequestId::from_raw(26), WaitCondition::Text("NEVER".into()), 50, ts(200), &mut fx);
    s_can.on_pty_output(b"ALT", ts(210), wall(210), &mut fx);
    assert_eq!(s_can.next_deadline(), Some(ts(250)));
    fx.clear();
    s_can.poll_timers(ts(250), &mut fx);
    assert_eq!(s_can.next_deadline(), None, "timing out last Text waiter must cancel orphaned TextWaitFlush");

    // 10. Non-Text waiter timing out while TextWaitFlush is pending must NOT prematurely flush
    //     TextWaitFlush or scan scrollback (`session.rs` poll_timers mutant kill).
    let mut vt_idle = StubVt::new(80, 4);
    vt_idle.use_row_text_of = true;
    vt_idle.first_active_line = 1_000;
    vt_idle.scrollback = 1_000;
    let mut s_idle =
        SessionMachine::new(sid(99), vt_idle, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_idle.register_wait(conn(1), RequestId::from_raw(27), WaitCondition::Text("NEVER".into()), 5_000, ts(1), &mut fx);
    s_idle.register_wait(conn(1), RequestId::from_raw(28), WaitCondition::Idle, 50, ts(1), &mut fx);
    s_idle.on_pty_output(b"ALT", ts(10), wall(10), &mut fx);
    s_idle.vt_mut().text_of_spans.borrow_mut().clear();
    fx.clear();
    // At t=51, only Idle waiter times out; TextWaitFlush (t=160) must stay armed with 0 scans!
    s_idle.poll_timers(ts(51), &mut fx);
    assert!(s_idle.vt().text_of_spans.borrow().is_empty(), "Idle timeout must not scan scrollback");
    assert_eq!(s_idle.next_deadline(), Some(ts(160)), "Idle timeout must keep pending TextWaitFlush armed");

    // 11. Audit-10 #8: `finish_replay` re-evaluates pending `Text` and `Idle` waiters after `Seek`!
    let mut vt_seek0 = StubVt::new(80, 4);
    vt_seek0.next_events = vec![VtEvent::Osc133 { payload: "C".into(), at: at(0) }];
    let mut s_seek =
        SessionMachine::new(sid(100), vt_seek0, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    s_seek.on_pty_output(b"running", ts(1), wall(1), &mut fx);
    fx.clear();
    s_seek.register_wait(
        conn(1),
        RequestId::from_raw(31),
        WaitCondition::Text("SEEK_FOUND".into()),
        5_000,
        ts(2),
        &mut fx,
    );
    s_seek.register_wait(conn(1), RequestId::from_raw(32), WaitCondition::Idle, 5_000, ts(2), &mut fx);
    s_seek.register_wait(
        conn(1),
        RequestId::from_raw(33),
        WaitCondition::Text("NOT_THERE".into()),
        5_000,
        ts(2),
        &mut fx,
    );
    assert!(fx.is_empty(), "none of the 3 waiters should be satisfied before seek");

    let mut target_vt = StubVt::new(80, 4);
    target_vt.use_row_text_of = true;
    target_vt.rows[0] = "SEEK_FOUND".into();
    target_vt.next_events = vec![VtEvent::Osc133 { payload: "A".into(), at: at(0) }];
    fx.clear();
    restore_from_replay(
        &mut s_seek,
        target_vt,
        crate::session::RestoreKeyframe {
            cell_px: CellPx::default(),
            marks_mode: MarksMode::Claimed,
            marks_last_seq: 0,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: None,
            commands: Vec::new(),
        },
        &[crate::session::ReplayRecord::Output { at_ms: wall(10), bytes: b"SEEK_FOUND" }],
        true,
        &mut fx,
    );
    for expected_id in [31u32, 32] {
        assert!(
            fx.iter().any(|e| matches!(
                e,
                SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
                    if *req_id == RequestId::from_raw(expected_id)
            )),
            "finish_replay must wake satisfied waiter req_id={expected_id}: {fx:?}"
        );
    }
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { req_id, .. } if *req_id == RequestId::from_raw(33))),
        "unmatched Text waiter 33 must remain pending after finish_replay"
    );

    // 12. PR #145 R3 #1: `finish_replay(..., ReplayFinish::Live)` MUST transition marks/statuses
    //     BEFORE emitting status events or evaluating pending waiters, so a dead `Claimed`
    //     recording ending with `OSC 133;A` + `state=working` NEVER wakes `WaitCondition::Idle`
    //     nor broadcasts stale `Working` statuses on a `Keyed` live session!
    let live_key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let mut live_base = SessionMachine::new(
        sid(101),
        StubVt::new(80, 4),
        ResizePolicy::LatestActive,
        MarksMode::Keyed(live_key),
        CellPx::default(),
    );
    let mut r3_fx = Vec::new();
    let k_ev = (conn(2), nz_stream(1));
    live_base.attach_stream(k_ev, att_for(k_ev), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut r3_fx);
    let mut dead_vt = StubVt::new(80, 4);
    dead_vt.next_events =
        vec![VtEvent::Osc133 { payload: "A".into(), at: at(0) }, VtEvent::ProgramStatus(report("state=working"))];
    let pending_live_replay = live_base.restore_replaying(
        dead_vt,
        crate::session::RestoreKeyframe {
            cell_px: CellPx::default(),
            marks_mode: MarksMode::Claimed,
            marks_last_seq: 0,
            marks_active_vouched_seq: None,
            marks_refused: 0,
            last_cwd: None,
            commands: Vec::new(),
        },
        true,
        &mut r3_fx,
    );
    r3_fx.clear();
    live_base.register_wait(conn(2), RequestId::from_raw(41), WaitCondition::Idle, 5_000, ts(3), &mut r3_fx);
    assert!(r3_fx.is_empty(), "Idle waiter must queue during pending restore replay");
    live_base.replay_record(&crate::session::ReplayRecord::Output { at_ms: wall(10), bytes: b"dead_prompt" });
    r3_fx.clear();
    live_base.finish_replay(
        pending_live_replay,
        crate::session::ReplayFinish::Live { mode: MarksMode::Keyed(live_key), now: wall(20) },
        &mut r3_fx,
    );
    assert!(
        !r3_fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { .. }, .. } if *req_id == RequestId::from_raw(41)
        )),
        "dead Claimed recording OSC 133;A must NOT wake WaitCondition::Idle on live Keyed session: {r3_fx:?}"
    );
    assert!(
        !r3_fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send { msg: BrokerMsg::ProgramStatus(rec), .. }
                if rec.state == apack_proto::types::StatusState::Working
        )),
        "dead Working status must NOT be broadcast on live restore finish_replay: {r3_fx:?}"
    );
    assert_eq!(live_base.marks_key(), Some(live_key));
    assert!(live_base.active_statuses().is_empty());
}

#[test]
fn pr150_vt_reset_clears_title_and_claimed_cwd_while_protecting_keyed_marks_and_commands_reply_uses_event_lane() {
    let mut fx = Vec::new();
    let k1 = (conn(1), nz_stream(1));
    let cell_px = CellPx { width: 8, height: 16 };

    // 1. Claimed mode: RIS (`VtEvent::Reset`) clears title, clears CWD (broadcasting empty
    //    Title/CwdChanged), and closes any running unvouched command.
    let mut claimed =
        SessionMachine::new(sid(150), StubVt::new(40, 4), ResizePolicy::LatestActive, MarksMode::Claimed, cell_px);
    claimed.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    claimed.vt_mut().next_events = vec![
        VtEvent::Title("my-title".into()),
        VtEvent::Cwd("/work/dir".into()),
        VtEvent::Osc133 { payload: "C".into(), at: at(0) },
    ];
    fx.clear();
    claimed.on_pty_output(b"a", ts(10), wall(10), &mut fx);
    assert_eq!(claimed.title(), "my-title");
    assert_eq!(claimed.cwd(), Some("/work/dir"));
    assert_eq!(claimed.commands().len(), 1);
    assert_eq!(claimed.commands()[0].outcome, apack_proto::types::CommandOutcome::Running);

    claimed.vt_mut().next_events = vec![VtEvent::Reset];
    fx.clear();
    claimed.on_pty_output(b"\x1bc", ts(20), wall(20), &mut fx);
    assert_eq!(claimed.title(), "");
    assert_eq!(claimed.cwd(), None);
    assert_eq!(claimed.commands()[0].outcome, apack_proto::types::CommandOutcome::Claimed(None));
    assert!(
        fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::Title { title }, .. } if title.is_empty()))
    );
    assert!(
        fx.iter()
            .any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CwdChanged { cwd }, .. } if cwd.is_empty()))
    );
    assert!(fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CommandFinished(_), .. })));

    // CommandsReply must be scheduled on `OutboundPriority::Event` (same FIFO lane as CommandStarted/Finished).
    fx.clear();
    claimed.handle_stream_msg(k1, att_for(k1), RequestId::from_raw(7), ClientMsg::Commands, &mut fx);
    assert!(
        fx.iter().any(|e| matches!(
            e,
            SessionEffect::Send {
                priority: crate::flow::OutboundPriority::Event,
                msg: BrokerMsg::CommandsReply { .. },
                ..
            }
        )),
        "CommandsReply must share OutboundPriority::Event with CommandStarted/CommandFinished: {fx:?}"
    );

    // 2. Keyed mode: RIS clears title, but MUST NOT clear vouched CWD or vouched commands!
    let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let mut keyed =
        SessionMachine::new(sid(151), StubVt::new(40, 4), ResizePolicy::LatestActive, MarksMode::Keyed(key), cell_px);
    keyed.attach_stream(k1, att_for(k1), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    keyed.vt_mut().next_events = vec![
        VtEvent::Title("keyed-title".into()),
        VtEvent::Osc633 { payload: format!("V;S;1;{};echo hi", key.as_str()), at: at(0) },
        VtEvent::Osc633 { payload: format!("V;F;1;{};0;/vouched/dir", key.as_str()), at: at(1) },
        VtEvent::Osc633 { payload: format!("V;S;2;{};sleep 10", key.as_str()), at: at(2) },
    ];
    fx.clear();
    keyed.on_pty_output(b"b", ts(30), wall(30), &mut fx);
    assert_eq!(keyed.title(), "keyed-title");
    assert_eq!(keyed.cwd(), Some("/vouched/dir"));
    assert_eq!(keyed.commands().len(), 2);
    assert_eq!(keyed.commands()[1].outcome, apack_proto::types::CommandOutcome::Running);

    keyed.vt_mut().next_events = vec![VtEvent::Reset];
    fx.clear();
    keyed.on_pty_output(b"\x1bc", ts(40), wall(40), &mut fx);
    assert_eq!(keyed.title(), "");
    assert_eq!(keyed.cwd(), Some("/vouched/dir"), "Keyed vouched CWD must survive hostile PTY RIS");
    assert_eq!(
        keyed.commands()[1].outcome,
        apack_proto::types::CommandOutcome::Running,
        "Keyed vouched running command must survive hostile PTY RIS"
    );
    assert!(
        !fx.iter().any(|e| matches!(e, SessionEffect::Send { msg: BrokerMsg::CwdChanged { .. }, .. })),
        "Keyed RIS must not broadcast CwdChanged"
    );
}

#[test]
fn command_output_stops_where_the_command_did() {
    let output = |from: Option<AnchorId>, to: Option<AnchorId>| {
        let mut vt = StubVt::new(40, 6);
        vt.next_events =
            vec![VtEvent::Osc133 { payload: "C".into(), at: from }, VtEvent::Osc133 { payload: "D;0".into(), at: to }];
        let mut sess =
            SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
        let mut fx = Vec::new();
        sess.on_pty_output(b"NOOP", ts(1), wall(1), &mut fx);
        let (text, next) = sess.command_output_page(1, None)?;
        assert_eq!(next, None);
        Some(text)
    };
    // At the start of a line nothing was printed on that line: the shell's next prompt is drawn there.
    assert_eq!(output(at(1), at(3)).as_deref(), Some("1:0:2:39"));
    // Part way along a line, the command printed the columns before it, and the prompt follows.
    assert_eq!(output(at(1), at_col(3, 5)).as_deref(), Some("1:0:3:4"));
    assert_eq!(output(at(1), at_col(1, 1)).as_deref(), Some("1:0:1:0"));
    // Just past the end of a full line.
    assert_eq!(output(at(1), at_col(2, 40)).as_deref(), Some("1:0:2:39"));
    // It ended where it began, having printed nothing, at the start of a line or along one.
    assert_eq!(output(at(1), at(1)).as_deref(), Some(""));
    assert_eq!(output(at_col(1, 7), at_col(1, 7)).as_deref(), Some(""));
    // A place that is gone or was never kept leaves nothing to read between.
    assert_eq!(output(at(1), on_alt(at(3))), None);
    assert_eq!(output(on_alt(at(1)), at(3)), None);
    assert_eq!(output(None, at(3)), None);
}

#[test]
fn command_output_goes_on_from_a_cell_it_holds() {
    let mut vt = StubVt::new(40, 6);
    vt.next_events =
        vec![VtEvent::Osc133 { payload: "C".into(), at: at(1) }, VtEvent::Osc133 { payload: "D;0".into(), at: at(4) }];
    let mut sess = SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    sess.on_pty_output(b"NOOP", ts(1), wall(1), &mut Vec::new());
    let page = |sess: &SessionMachine<StubVt>, line, col| {
        sess.command_output_page(1, Some(CellPos { line, col })).map(|(text, _)| text)
    };
    assert_eq!(page(&sess, 2, 0).as_deref(), Some("2:0:3:39"));
    assert_eq!(page(&sess, 2, 7).as_deref(), Some("2:7:3:39"));
    assert_eq!(page(&sess, 0, 0).as_deref(), Some("1:0:3:39"), "nothing before the output is the command's");
    assert_eq!(page(&sess, 4, 0).as_deref(), Some(""));

    // The first lines leave the history while a client reads the rest
    sess.vt_mut().first_active_line = 2;
    assert_eq!(sess.command_output_page(1, None), None);
    assert_eq!(page(&sess, 1, 0), None);
    assert_eq!(page(&sess, 2, 0).as_deref(), Some("2:0:3:39"));
}

/// Pages name the epoch they were cut in, and a cell of another one is nothing to go on from.
#[test]
fn command_output_pages_belong_to_one_epoch() {
    let (mut sess, key) = claimed_session_with_events();
    let mut fx = Vec::new();
    feed_events(&mut sess, quick_commands(1), 1, &mut fx);
    let epoch = sess.vt().meta().epoch;
    for (epoch, answered) in [(epoch, true), (epoch + 1, false)] {
        fx.clear();
        let from = Some(TextCursor { epoch, pos: CellPos { line: 0, col: 0 } });
        let ask = ClientMsg::CommandOutput { command_id: 1, from };
        sess.handle_stream_msg(key, att_for(key), RequestId::from_raw(1), ask, &mut fx);
        let [SessionEffect::Send { msg, .. }] = fx.as_slice() else { panic!("one answer: {fx:?}") };
        match msg {
            BrokerMsg::CommandOutputReply { text: Some(_), next: None } => assert!(answered),
            BrokerMsg::Error { code: ErrorCode::StaleEpoch, .. } => assert!(!answered),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn subscribers_are_told_of_a_recording_only_when_its_state_changes() {
    use apack_proto::types::RecordingState::{Active, Failed, Off};
    let mut sess = SessionMachine::new(
        sid(1),
        StubVt::new(40, 6),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    for (stream, flags) in [(1, SubFlags::EVENTS), (2, SubFlags::RAW_OUTPUT)] {
        let key = (conn(1), nz_stream(stream));
        sess.attach_stream(key, att_for(key), SubFlags::from_bits(flags).unwrap(), None, &mut fx);
    }
    fx.clear();
    for (state, news) in [(Off, false), (Active, true), (Active, false), (Failed, true), (Failed, false), (Off, true)] {
        sess.set_recording(state, &mut fx);
        let told: Vec<_> = fx
            .drain(..)
            .map(|effect| match effect {
                SessionEffect::Send { stream_id, msg: BrokerMsg::Recording { state }, .. } => (stream_id.raw(), state),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(told, if news { vec![(1, state)] } else { vec![] });
    }
}

#[test]
fn an_engine_is_asked_to_keep_only_the_places_commands_name() {
    let mut sess = SessionMachine::new(
        sid(1),
        StubVt::new(40, 6),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut fx = Vec::new();
    sess.on_pty_output(b"no marks", ts(1), wall(1), &mut fx);
    assert!(sess.vt().retained.is_empty(), "nothing to let go of without a mark");

    let marks = || {
        vec![
            VtEvent::Osc133 { payload: "A".into(), at: at(1) },
            VtEvent::Osc133 { payload: "E;ls".into(), at: at_col(1, 4) },
            VtEvent::Osc633 { payload: "C".into(), at: at(2) },
        ]
    };
    sess.vt_mut().next_events = marks();
    sess.on_pty_output(b"NOOP", ts(2), wall(2), &mut fx);
    let kept = vec![AnchorId(1 << 16), AnchorId(2 << 16)];
    assert_eq!(sess.vt().retained, std::slice::from_ref(&kept));
    assert_eq!(sess.commands()[0].prompt_line, Some(1));

    // A replay feeds the same marks, and lets go of the rest too.
    let mut sess = SessionMachine::new(
        sid(2),
        StubVt::new(40, 6),
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    sess.vt_mut().next_events = marks();
    sess.replay_record(&ReplayRecord::Output { at_ms: wall(3), bytes: b"NOOP" });
    sess.replay_record(&ReplayRecord::Output { at_ms: wall(4), bytes: b"NOOP" });
    assert_eq!(sess.vt().retained, [kept]);
}

/// What a client that applies every event it is sent knows of a session.
#[derive(Debug, Default, PartialEq)]
struct Told {
    title: String,
    cwd: String,
    statuses: BTreeMap<String, StatusRecord>,
    commands: Vec<CommandRecord>,
}

impl Told {
    /// What a client has to end up with.
    fn all_of(sess: &SessionMachine<StubVt>) -> Self {
        Self {
            title: sess.title().into(),
            cwd: sess.cwd().unwrap_or_default().into(),
            statuses: sess.active_statuses().into_iter().map(|rec| (rec.id.clone(), rec)).collect(),
            commands: sess.commands(),
        }
    }

    /// Applies the events of `fx` to one subscriber as `@apackdev/terminal-view` does, answering how many
    /// there were.
    fn apply(&mut self, key: (ConnId, NonZeroStreamId), fx: &mut Vec<SessionEffect>) -> usize {
        let mut events = 0;
        for e in fx.drain(..) {
            let SessionEffect::Send { conn, stream_id, req_id: RequestId::PUSH, msg, .. } = e else { continue };
            if (conn, stream_id) != (key.0, key.1.as_stream_id()) {
                continue;
            }
            events += 1;
            match msg {
                BrokerMsg::Title { title } => self.title = title,
                BrokerMsg::CwdChanged { cwd } => self.cwd = cwd,
                BrokerMsg::ProgramStatus(rec) => {
                    self.statuses.insert(rec.id.clone(), *rec);
                }
                BrokerMsg::ProgramStatusCleared { id } => {
                    self.statuses.remove(&id);
                }
                BrokerMsg::CommandStarted(rec) | BrokerMsg::CommandFinished(rec) => {
                    match self.commands.iter_mut().find(|c| c.id == rec.id) {
                        Some(known) => *known = *rec,
                        None => self.commands.push(*rec),
                    }
                    if self.commands.len() > MAX_COMMANDS {
                        self.commands.remove(0);
                    }
                }
                _ => {}
            }
        }
        events
    }
}

/// A session whose shell integration has no key, and one `SUB_EVENTS` subscriber.
fn claimed_session_with_events() -> (SessionMachine<StubVt>, (ConnId, NonZeroStreamId)) {
    let vt = StubVt::new(40, 4);
    let mut sess = SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let key = (conn(1), nz_stream(1));
    sess.attach_stream(key, att_for(key), SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut Vec::new());
    (sess, key)
}

fn feed_events(sess: &mut SessionMachine<StubVt>, events: Vec<VtEvent>, now: u64, fx: &mut Vec<SessionEffect>) {
    sess.vt_mut().next_events = events;
    sess.on_pty_output(b"NOOP", ts(now), wall(now), fx);
}

/// `count` commands that start and finish at once.
fn quick_commands(count: usize) -> Vec<VtEvent> {
    let mark = |payload: &str| VtEvent::Osc133 { payload: payload.into(), at: at(0) };
    (0..count).flat_map(|_| [mark("C"), mark("D;0")]).collect()
}

/// More commands than the limit allows in a second: clients hear of the rest in the seconds that follow,
/// in the order they ran, and end up with the session's own list.
#[test]
fn commands_past_the_limit_are_told_of_when_the_next_window_opens() {
    let window = BURST_EVENT_WINDOW_MS;
    let (mut sess, key) = claimed_session_with_events();
    let (mut told, mut fx) = (Told::default(), Vec::new());

    feed_events(&mut sess, quick_commands(40), 100, &mut fx);
    assert_eq!(told.apply(key, &mut fx), 64);
    assert_eq!(told.commands, sess.commands()[..32]);
    assert_eq!(sess.next_deadline(), Some(ts(100 + window)));

    // One that runs meanwhile waits behind them
    feed_events(&mut sess, quick_commands(1), 101, &mut fx);
    sess.poll_timers(ts(100 + window - 1), &mut fx);
    assert_eq!(told.apply(key, &mut fx), 0);

    // Each is told of once, as it now is
    sess.poll_timers(ts(100 + window), &mut fx);
    assert_eq!(told.apply(key, &mut fx), 9);
    assert_eq!(told, Told::all_of(&sess));
    assert_eq!(sess.next_deadline(), None, "nothing waits any more");

    // What is held has windows of its own to pass, a limit's worth in each
    feed_events(&mut sess, quick_commands(100), 10_000, &mut fx);
    let mut sent = vec![told.apply(key, &mut fx)];
    while let Some(deadline) = sess.next_deadline() {
        sess.poll_timers(deadline, &mut fx);
        sent.push(told.apply(key, &mut fx));
    }
    assert_eq!(sent, [64, 64, 4]);
    assert_eq!(told, Told::all_of(&sess));

    // Output in the next window sends what is held as well as the timer would
    feed_events(&mut sess, quick_commands(33), 20_000, &mut fx);
    let mark = VtEvent::Osc133 { payload: "C".into(), at: at(0) };
    feed_events(&mut sess, vec![mark], 20_000 + window, &mut fx);
    assert_eq!(told.apply(key, &mut fx), 64 + 2);
    assert_eq!(told, Told::all_of(&sess));
    assert_eq!(told.commands.last().unwrap().outcome, CommandOutcome::Running);
    assert_eq!(sess.next_deadline(), None);

    // More than the session keeps: those it let go of are not told of
    feed_events(&mut sess, quick_commands(3 * MAX_COMMANDS), 30_000, &mut fx);
    let mut sent = vec![told.apply(key, &mut fx)];
    while let Some(deadline) = sess.next_deadline() {
        sess.poll_timers(deadline, &mut fx);
        sent.push(told.apply(key, &mut fx));
    }
    assert_eq!(sent, [64, 64, 64, 64, 64]);
    assert_eq!(told, Told::all_of(&sess));
    assert_eq!(sess.dropped_events(), 0);
}

/// Nothing comes after an exit, so all state held back is told before it. Of the commands only the end of the
/// running one is: the broker sends the whole list with the exit, once for every stream.
#[test]
fn an_exit_tells_the_state_the_limit_held_back() {
    let (mut sess, key) = claimed_session_with_events();
    let (mut told, mut fx) = (Told::default(), Vec::new());
    let mut events = quick_commands(100);
    events.push(VtEvent::Osc133 { payload: "C".into(), at: at(0) });
    feed_events(&mut sess, events, 100, &mut fx);
    spend_event_bytes(&mut sess, 101, &mut fx);
    let done = report("id=job;state=done;message=ok");
    feed_events(&mut sess, vec![VtEvent::Title("late".into()), VtEvent::ProgramStatus(done)], 102, &mut fx);
    told.apply(key, &mut fx);
    assert_eq!((told.title.as_str(), told.statuses.len(), told.commands.len()), ("", 0, 32));

    sess.on_process_exit(Some(0), None, Vec::new(), wall(200), &mut fx);
    assert!(matches!(fx.last(), Some(SessionEffect::Send { msg: BrokerMsg::Exited { .. }, .. })), "{:?}", fx.last());
    told.apply(key, &mut fx);
    let all = Told::all_of(&sess);
    assert_eq!((told.title.as_str(), told.commands.len()), ("late", 33));
    assert_eq!(told.statuses["job"].message.as_deref(), Some("ok"));
    assert_eq!(told.commands.last(), all.commands.last());
    assert_ne!(told.commands.last().unwrap().outcome, CommandOutcome::Running);
    assert_eq!(told, Told { commands: told.commands.clone(), ..all });
    assert_eq!(sess.next_deadline(), None);
}

/// Has a program fill what is left of this window's event bytes with clipboard text, to the last byte.
fn spend_event_bytes(sess: &mut SessionMachine<StubVt>, now: u64, fx: &mut Vec<SessionEffect>) {
    let clip = |len: usize| VtEvent::Clipboard { selection: "c".into(), data: "x".repeat(len) };
    // Halving steps, each refused when it no longer fits
    let mut len = apack_proto::MAX_STRING_BYTES;
    let mut events = Vec::new();
    while len > 0 {
        events.extend([clip(len), clip(len)]);
        len /= 2;
    }
    for pair in events.chunks(2) {
        feed_events(sess, pair.to_vec(), now, fx);
    }
}

/// Once a window's bytes are spent, clients hear in the next one of the state as it then is, and nothing of
/// what came and went between.
#[test]
fn state_past_the_byte_limit_is_told_as_it_is_when_the_next_window_opens() {
    let window = BURST_EVENT_WINDOW_MS;
    let (mut sess, key) = claimed_session_with_events();
    let (mut told, mut fx) = (Told::default(), Vec::new());
    let status = |spec: &str| VtEvent::ProgramStatus(report(spec));
    let progress = |state, percent| VtEvent::Progress { state, percent };
    feed_events(&mut sess, vec![status("id=kept;state=done"), status("id=gone;state=done")], 0, &mut fx);
    told.apply(key, &mut fx);
    assert_eq!(told, Told::all_of(&sess));

    spend_event_bytes(&mut sess, 5_000, &mut fx);
    fx.clear();
    let first = vec![
        VtEvent::Title("one".into()),
        VtEvent::Cwd("/one".into()),
        progress(ProgressState::Running, Some(10)),
        status("id=kept;state=error"),
        status("id=gone;state=clear"),
        status("id=new;state=working"),
        status("id=brief;state=working"),
    ];
    feed_events(&mut sess, first, 5_001, &mut fx);
    // A clear is never held back: its id cost more to announce
    let [SessionEffect::Send { msg: BrokerMsg::ProgramStatusCleared { id }, .. }] = fx.as_slice() else {
        panic!("only the clear fits: {fx:?}")
    };
    assert_eq!(id, "gone");
    told.apply(key, &mut fx);
    assert_eq!(sess.next_deadline(), Some(ts(5_000 + window)));

    let second = vec![
        VtEvent::Title("two".into()),
        VtEvent::Cwd("/two".into()),
        progress(ProgressState::Running, Some(20)),
        status("id=new;state=blocked;kind=auth"),
        status("id=brief;state=clear"),
    ];
    feed_events(&mut sess, second, 5_002, &mut fx);
    assert_eq!(fx, [], "`brief` was never announced, so its end is not either");

    sess.poll_timers(ts(5_000 + window), &mut fx);
    let shown: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            SessionEffect::Send { msg: BrokerMsg::Progress { state, percent }, .. } => Some((*state, *percent)),
            _ => None,
        })
        .collect();
    assert_eq!(shown, [(ProgressState::Running, Some(20))]);
    assert_eq!(told.apply(key, &mut fx), 5, "title, directory, progress and two statuses, once each");
    assert_eq!(told, Told::all_of(&sess));
    assert_eq!((told.title.as_str(), told.cwd.as_str()), ("two", "/two"));
    assert_eq!(sess.next_deadline(), None);

    // Cleared, an id is no longer known, so one that comes and goes again is not mentioned
    feed_events(&mut sess, vec![status("id=gone;state=done"), status("id=gone;state=clear")], 9_000, &mut fx);
    assert_eq!(fx, []);

    // A confirmation past the limit is told later too
    feed_events(&mut sess, vec![status("id=new;state=working;app=tool")], 9_001, &mut fx);
    spend_event_bytes(&mut sess, 9_002, &mut fx);
    told.apply(key, &mut fx);
    let (id, changed, _) = sess.pending_fg_verifications().remove(0);
    sess.apply_status_confirmation(&id, changed, Confirmed::Matched, ts(9_003), &mut fx);
    assert_eq!(told.apply(key, &mut fx), 0);
    sess.poll_timers(sess.next_deadline().unwrap(), &mut fx);
    assert_eq!(told.apply(key, &mut fx), 1);
    assert_eq!(told.statuses["new"].confirmed, Confirmed::Matched);
    assert_eq!(told, Told::all_of(&sess));
}

/// A client learns every status in the table when it attaches, also one whose update waits for the next
/// window, so it has to hear when that one goes.
#[test]
fn a_client_that_attached_while_a_status_was_held_hears_of_its_end() {
    let (mut sess, key) = claimed_session_with_events();
    let mut fx = Vec::new();
    let status = |spec: &str| VtEvent::ProgramStatus(report(spec));
    for (flags, hears) in [(SubFlags::VIEW, false), (SubFlags::EVENTS, true)] {
        let now = if hears { 5_000 } else { 1_000 };
        spend_event_bytes(&mut sess, now, &mut fx);
        feed_events(&mut sess, vec![status("id=held;state=working")], now, &mut fx);
        let late = (conn(2), nz_stream(1));
        sess.attach_stream(late, att_for(late), SubFlags::from_bits(flags).unwrap(), None, &mut fx);
        fx.clear();
        feed_events(&mut sess, vec![status("id=held;state=clear")], now, &mut fx);
        let cleared = |to: (ConnId, NonZeroStreamId)| {
            fx.iter().any(|e| {
                matches!(e, SessionEffect::Send { conn, msg: BrokerMsg::ProgramStatusCleared { id }, .. }
                    if *conn == to.0 && id == "held")
            })
        };
        assert_eq!((cleared(late), cleared(key)), (hears, hears));
    }
}

/// A view that takes no frame for a while is behind, not starved: holds keep covering whole updates for it.
/// Only holds that follow each other with no chance to send a frame between them share one limit, whether they
/// come in one feed or in several of one read.
#[test]
fn a_view_that_lags_does_not_use_up_the_time_of_later_holds() {
    let vt = StubVt::new(40, 4);
    let mut sess = SessionMachine::new(sid(1), vt, ResizePolicy::LatestActive, MarksMode::Claimed, CellPx::default());
    let key = (conn(1), nz_stream(1));
    let mut fx = Vec::new();
    sess.attach_stream(key, att_for(key), SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut fx);
    let (hold, release) = (VtEvent::SyncOutput(true), VtEvent::SyncOutput(false));
    for start in [0, 5_000] {
        feed_events(&mut sess, vec![hold.clone()], start, &mut fx);
        assert!(sess.is_sync_held(), "at {start} ms, though no frame was taken");
        assert_eq!(sess.next_deadline(), Some(ts(start + SYNC_HOLD_MAX_MS)));
        feed_events(&mut sess, vec![release.clone()], start + 10, &mut fx);
        assert!(!sess.is_sync_held());
    }

    feed_events(&mut sess, vec![hold.clone()], 9_000, &mut fx);
    feed_events(&mut sess, vec![release.clone(), hold.clone()], 9_900, &mut fx);
    assert_eq!(sess.next_deadline(), Some(ts(9_000 + SYNC_HOLD_MAX_MS)));
    feed_events(&mut sess, vec![release.clone()], 9_950, &mut fx);
    feed_events(&mut sess, vec![hold.clone()], 9_950, &mut fx);
    assert_eq!(sess.next_deadline(), Some(ts(9_000 + SYNC_HOLD_MAX_MS)));
    feed_events(&mut sess, vec![release], 10_000, &mut fx);
    feed_events(&mut sess, vec![hold], 10_000, &mut fx);
    assert!(!sess.is_sync_held(), "the screen has been held back for as long as it may be");
}

#[test]
fn clients_are_told_that_the_shell_has_no_directory_any_more() {
    let (mut sess, _) = claimed_session_with_events();
    let mut fx = Vec::new();
    for (now, cwd, told) in [(1, "/work", Some("/work")), (2, "", Some("")), (3, "", None)] {
        fx.clear();
        feed_events(&mut sess, vec![VtEvent::Cwd(cwd.into())], now, &mut fx);
        let sent = fx.iter().find_map(|effect| match effect {
            SessionEffect::Send { msg: BrokerMsg::CwdChanged { cwd }, .. } => Some(cwd.as_str()),
            _ => None,
        });
        assert_eq!(sent, told);
    }
    assert_eq!(sess.cwd(), None);
}
