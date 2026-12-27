//! Pure-Rust deterministic [`VtEngine`] implementation for unit tests and chaos simulation.
//!
//! Supports streaming byte-by-byte escape parsing across arbitrary chunk boundaries (OSC 0/2 title,
//! OSC 7 cwd, OSC 133/633 shell marks, OSC 7501 program status, CSI `?2026h/l` DEC 2026 sync
//! output, CSI `?1049h/l` alt screen, CSI `6n` DSR reply, BEL, CR, LF scrolling, and scrollback).

use std::collections::{BTreeSet, VecDeque};

use apack_core::vt::{
    AnchorId, AnchorPos, CompressStep, DirtyViewport, PasteEncode, ProgramStatusUpdate, VtEngine, VtEvent,
    VtGenerations, VtSnapshotMeta,
};
use apack_proto::types::{
    BlockedKind, CellPos, CellPx, CellSpan, CursorShape, CursorState, GridSize, ImagePlacement, KeyInput, PackedRow,
    PackedRun, PaletteOverrides, PointerInput, StatusState, ViewModes,
};

/// The report in the body of an OSC 7501: `name=value` fields with a `:` between them, the title and the
/// message in base64. One without a state this knows is no report.
fn program_status(body: &str) -> Option<ProgramStatusUpdate> {
    let field = |name| {
        let value = body.split(':').find_map(|field| field.strip_prefix(name)?.strip_prefix('='))?;
        Some(String::from(value))
    };
    let id = field("id").unwrap_or_default();
    let state = match field("state")?.as_str() {
        "clear" => return Some(ProgramStatusUpdate::Clear { id }),
        "idle" => StatusState::Idle,
        "working" => StatusState::Working,
        "done" => StatusState::Done,
        "blocked" => StatusState::Blocked,
        "error" => StatusState::Error,
        _ => return None,
    };
    let kind = field("kind").and_then(|kind| match kind.as_str() {
        "permission" => Some(BlockedKind::Permission),
        "question" => Some(BlockedKind::Question),
        "auth" => Some(BlockedKind::Auth),
        _ => None,
    });
    Some(ProgramStatusUpdate::Set {
        id,
        state,
        kind,
        progress: field("progress").and_then(|percent| percent.parse().ok()),
        app: field("app"),
        title: field("title").and_then(|title| base64_text(&title)),
        message: field("msg").and_then(|message| base64_text(&message)),
    })
}

fn base64_text(encoded: &str) -> Option<String> {
    const DIGITS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let (mut bits, mut held) = (0u32, 0);
    for digit in encoded.trim_end_matches('=').bytes() {
        bits = (bits << 6) | DIGITS.iter().position(|&d| d == digit)? as u32;
        held += 6;
        if held >= 8 {
            held -= 8;
            bytes.push((bits >> held) as u8);
        }
    }
    String::from_utf8(bytes).ok()
}

#[derive(Debug, Clone)]
enum ParseState {
    Ground,
    Esc,
    Csi(Vec<u8>),
    Osc(Vec<u8>),
    OscEsc(Vec<u8>),
}

#[derive(Debug, Clone, Default)]
struct MockLine {
    text: String,
    /// `true` when this line soft-wraps onto the immediately following physical row.
    wrapped: bool,
    /// The anchors on this line and the column each is at. They go where the line goes, and with it.
    anchors: Vec<(AnchorId, u16)>,
}

/// The primary screen while the alternate one is showing.
#[derive(Debug)]
struct Behind {
    scrollback: Vec<MockLine>,
    viewport: Vec<MockLine>,
    cursor: CursorState,
}

/// Deterministic, dependency-free pure-Rust VT engine implementing [`VtEngine`].
#[derive(Debug)]
pub struct MockVt {
    size: GridSize,
    scrollback_limit: usize,
    epoch: u64,
    first_active_line: u64,
    scrollback: Vec<MockLine>,
    viewport: Vec<MockLine>,
    behind: Option<Behind>,
    next_anchor: u64,
    cursor: CursorState,
    default_cursor_shape: CursorShape,
    default_cursor_blink: bool,
    modes: ViewModes,
    gens: VtGenerations,
    dirty_rows: BTreeSet<u16>,
    scroll_delta: i32,
    full_dirty: bool,
    parse: ParseState,
    compressed_lines: usize,
}

impl MockVt {
    /// Creates a new blank `MockVt` with grid `size` and bounded `scrollback_limit`.
    pub fn new(size: GridSize, scrollback_limit: usize) -> Self {
        let rows = usize::from(size.rows.get());
        Self {
            size,
            scrollback_limit,
            epoch: 1,
            first_active_line: 0,
            scrollback: Vec::new(),
            viewport: vec![MockLine::default(); rows],
            behind: None,
            next_anchor: 0,
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            default_cursor_shape: CursorShape::Block,
            default_cursor_blink: false,
            modes: ViewModes::default(),
            gens: VtGenerations::default(),
            dirty_rows: BTreeSet::new(),
            scroll_delta: 0,
            full_dirty: true,
            parse: ParseState::Ground,
            compressed_lines: 0,
        }
    }

    fn line_entry(&self, abs_line: u64) -> Option<&MockLine> {
        let sb_len = self.scrollback.len() as u64;
        let oldest = self.first_active_line.saturating_sub(sb_len);
        if abs_line < oldest {
            return None;
        }
        if abs_line < self.first_active_line {
            self.scrollback.get((abs_line - oldest) as usize)
        } else {
            self.viewport.get((abs_line - self.first_active_line) as usize)
        }
    }

    /// Returns the plain text of epoch-local absolute line `abs_line` (retained scrollback or viewport).
    pub fn line_text(&self, abs_line: u64) -> Option<&str> {
        self.line_entry(abs_line).map(|l| l.text.as_str())
    }

    /// Returns whether epoch-local absolute line `abs_line` soft-wraps onto `abs_line + 1`.
    pub fn line_wrapped(&self, abs_line: u64) -> bool {
        self.line_entry(abs_line).is_some_and(|l| l.wrapped)
    }

    fn anchor_cursor(&mut self) -> AnchorId {
        let id = AnchorId(self.next_anchor);
        self.next_anchor += 1;
        self.viewport[usize::from(self.cursor.row)].anchors.push((id, self.cursor.col));
        id
    }

    fn enter_alt_screen(&mut self) {
        let rows = self.viewport.len();
        self.behind = Some(Behind {
            scrollback: core::mem::take(&mut self.scrollback),
            viewport: core::mem::replace(&mut self.viewport, vec![MockLine::default(); rows]),
            cursor: self.cursor,
        });
        self.cursor.col = 0;
        self.cursor.row = 0;
        self.switched_screen(true);
    }

    fn leave_alt_screen(&mut self) {
        if let Some(Behind { scrollback, viewport, cursor }) = self.behind.take() {
            self.scrollback = scrollback;
            self.viewport = viewport;
            // The grid may have been resized meanwhile.
            self.viewport.resize(usize::from(self.size.rows.get()), MockLine::default());
            self.cursor.row = cursor.row.min(self.size.rows.get() - 1);
            self.cursor.col = cursor.col.min(self.size.cols.get() - 1);
        }
        self.switched_screen(false);
    }

    fn switched_screen(&mut self, alt_screen: bool) {
        self.modes.alt_screen = alt_screen;
        self.epoch += 1;
        self.first_active_line = self.scrollback.len() as u64;
        self.gens.modes += 1;
        self.full_dirty = true;
    }

    fn put_char(&mut self, ch: char) {
        let cols = usize::from(self.size.cols.get());
        if usize::from(self.cursor.col) >= cols {
            let cur_row = usize::from(self.cursor.row);
            self.viewport[cur_row].wrapped = true;
            self.dirty_rows.insert(cur_row as u16);
            self.newline(true);
        }
        let cur_row = usize::from(self.cursor.row);
        let cur_col = usize::from(self.cursor.col);
        let line = &mut self.viewport[cur_row].text;
        let mut chars: Vec<char> = line.chars().collect();
        if chars.len() <= cur_col {
            chars.resize(cur_col + 1, ' ');
        }
        chars[cur_col] = ch;
        *line = chars.into_iter().collect();
        self.dirty_rows.insert(cur_row as u16);
        self.gens.grid += 1;
        if cur_col + 1 < cols {
            self.cursor.col += 1;
        } else {
            self.cursor.col = cols as u16;
        }
    }

    fn newline(&mut self, wrapped: bool) {
        let rows = self.size.rows.get();
        if !wrapped {
            let cur_row = usize::from(self.cursor.row);
            self.viewport[cur_row].wrapped = false;
        }
        self.cursor.col = 0;
        if self.cursor.row + 1 < rows {
            self.cursor.row += 1;
        } else {
            let evicted = self.viewport.remove(0);
            if !self.modes.alt_screen {
                self.first_active_line = self.first_active_line.saturating_add(1);
                if self.scrollback_limit > 0 {
                    if self.scrollback.len() == self.scrollback_limit {
                        self.scrollback.remove(0);
                        self.compressed_lines = self.compressed_lines.saturating_sub(1);
                    }
                    self.scrollback.push(evicted);
                }
            }
            self.viewport.push(MockLine::default());
            self.scroll_delta = self.scroll_delta.saturating_add(1);
            // Shift previously dirty row indices up by 1 and mark newly exposed bottom row dirty.
            let mut shifted = BTreeSet::new();
            for &r in &self.dirty_rows {
                if r > 0 {
                    shifted.insert(r - 1);
                }
            }
            shifted.insert(rows - 1);
            self.dirty_rows = shifted;
            self.gens.grid += 1;
        }
    }

    fn scroll_down_one(&mut self) {
        let rows = self.size.rows.get();
        self.viewport.pop();
        self.viewport.insert(0, MockLine::default());
        self.scroll_delta = self.scroll_delta.saturating_sub(1);
        let mut shifted = BTreeSet::new();
        for &r in &self.dirty_rows {
            if r + 1 < rows {
                shifted.insert(r + 1);
            }
        }
        shifted.insert(0);
        self.dirty_rows = shifted;
        self.gens.grid += 1;
    }

    fn handle_csi(&mut self, params: &[u8], final_byte: u8, events: &mut Vec<VtEvent>) {
        match (params, final_byte) {
            (b"?2026", b'h') => events.push(VtEvent::SyncOutput(true)),
            (b"?2026", b'l') => events.push(VtEvent::SyncOutput(false)),
            (b"", b'T') | (b"1", b'T') => self.scroll_down_one(),
            (b"?1049", b'h') if !self.modes.alt_screen => {
                self.enter_alt_screen();
                events.push(VtEvent::EpochChanged);
            }
            (b"?1049", b'l') if self.modes.alt_screen => {
                self.leave_alt_screen();
                events.push(VtEvent::EpochChanged);
            }
            (b"6", b'n') => {
                let r = self.cursor.row + 1;
                let c = self.cursor.col + 1;
                events.push(VtEvent::DeviceResponse(format!("\x1b[{r};{c}R").into_bytes()));
            }
            _ => {}
        }
    }

    fn handle_osc(&mut self, raw: &[u8], events: &mut Vec<VtEvent>) {
        let Ok(text) = core::str::from_utf8(raw) else {
            return;
        };
        let Some((code, body)) = text.split_once(';') else {
            return;
        };
        match code {
            "0" | "2" => events.push(VtEvent::Title(String::from(body))),
            "7" => events.push(VtEvent::Cwd(String::from(body))),
            "133" => events.push(VtEvent::Osc133 { payload: String::from(body), at: Some(self.anchor_cursor()) }),
            "633" => events.push(VtEvent::Osc633 { payload: String::from(body), at: Some(self.anchor_cursor()) }),
            "7501" => events.extend(program_status(body).map(VtEvent::ProgramStatus)),
            _ => {}
        }
    }

    fn pack_row(&self, abs_line: u64, line: &MockLine) -> PackedRow {
        let trimmed = line.text.trim_end_matches(' ');
        let runs = if trimmed.is_empty() {
            Vec::new()
        } else {
            vec![PackedRun {
                col_start: 0,
                col_len: trimmed.chars().count().min(usize::from(u16::MAX)) as u16,
                byte_offset: 0,
                byte_len: trimmed.len() as u32,
                style_idx: 0,
                link_idx: 0,
                flags: 0,
            }]
        };
        PackedRow {
            line: abs_line,
            flags: if line.wrapped { PackedRow::FLAG_WRAPPED } else { 0 },
            text: String::from(trimmed),
            runs,
            styles: Vec::new(),
            links: Vec::new(),
            pieces: Vec::new(),
        }
    }
}

impl VtEngine for MockVt {
    fn feed(&mut self, bytes: &[u8], events: &mut Vec<VtEvent>) {
        for &b in bytes {
            let state = core::mem::replace(&mut self.parse, ParseState::Ground);
            match state {
                ParseState::Ground => match b {
                    0x1b => self.parse = ParseState::Esc,
                    0x07 => events.push(VtEvent::Bell),
                    b'\r' => self.cursor.col = 0,
                    b'\n' => self.newline(false),
                    0x20..=0x7E => self.put_char(char::from(b)),
                    _ => {}
                },
                ParseState::Esc => match b {
                    b'[' => self.parse = ParseState::Csi(Vec::new()),
                    b']' => self.parse = ParseState::Osc(Vec::new()),
                    _ => self.parse = ParseState::Ground,
                },
                ParseState::Csi(mut buf) => {
                    if (0x40..=0x7E).contains(&b) {
                        self.handle_csi(&buf, b, events);
                        self.parse = ParseState::Ground;
                    } else if buf.len() < 64 {
                        buf.push(b);
                        self.parse = ParseState::Csi(buf);
                    }
                }
                ParseState::Osc(mut buf) => match b {
                    0x07 => {
                        self.handle_osc(&buf, events);
                        self.parse = ParseState::Ground;
                    }
                    0x1b => self.parse = ParseState::OscEsc(buf),
                    _ if buf.len() < 4_096 => {
                        buf.push(b);
                        self.parse = ParseState::Osc(buf);
                    }
                    _ => self.parse = ParseState::Ground,
                },
                ParseState::OscEsc(buf) => {
                    if b == b'\\' {
                        self.handle_osc(&buf, events);
                    }
                    self.parse = ParseState::Ground;
                }
            }
        }
    }

    fn resize(&mut self, size: GridSize, _cell_px: CellPx, _events: &mut Vec<VtEvent>) -> bool {
        if size == self.size {
            return true;
        }
        self.size = size;
        self.epoch += 1;
        self.first_active_line = self.scrollback.len() as u64;
        let rows = usize::from(size.rows.get());
        self.viewport.resize(rows, MockLine::default());
        self.cursor.row = self.cursor.row.min(size.rows.get() - 1);
        self.cursor.col = self.cursor.col.min(size.cols.get() - 1);
        self.full_dirty = true;
        self.dirty_rows.clear();
        self.scroll_delta = 0;
        self.gens.grid += 1;
        true
    }

    fn meta(&self) -> VtSnapshotMeta {
        VtSnapshotMeta {
            epoch: self.epoch,
            size: self.size,
            first_active_line: self.first_active_line,
            scrollback_lines: self.scrollback.len() as u64,
            cursor: self.cursor,
            modes: self.modes,
            images_gen: self.gens.images,
        }
    }

    fn anchor_pos(&self, anchor: AnchorId) -> Option<AnchorPos> {
        let oldest = self.first_active_line - self.scrollback.len() as u64;
        let mut lines = (oldest..).zip(self.scrollback.iter().chain(&self.viewport));
        lines.find_map(|(line, entry)| {
            let &(_, col) = entry.anchors.iter().find(|(id, _)| *id == anchor)?;
            Some(AnchorPos { line, col })
        })
    }

    fn retain_anchors(&mut self, keep: &[AnchorId]) {
        let shown = self.scrollback.iter_mut().chain(&mut self.viewport);
        let behind = self.behind.iter_mut().flat_map(|b| b.scrollback.iter_mut().chain(&mut b.viewport));
        for line in shown.chain(behind) {
            line.anchors.retain(|(id, _)| keep.contains(id));
        }
    }

    fn generations(&self) -> VtGenerations {
        self.gens
    }

    fn palette_overrides(&self) -> PaletteOverrides {
        PaletteOverrides::default()
    }

    fn take_dirty_viewport(&mut self) -> DirtyViewport {
        let out = DirtyViewport {
            scroll_delta: self.scroll_delta,
            dirty_rows: self.dirty_rows.iter().copied().collect(),
            full_dirty: self.full_dirty,
        };
        self.scroll_delta = 0;
        self.dirty_rows.clear();
        self.full_dirty = false;
        out
    }

    fn extract_viewport_rows(&self, rows: &[u16], out: &mut Vec<PackedRow>) {
        for &r in rows {
            if let Some(line) = self.viewport.get(usize::from(r)) {
                out.push(self.pack_row(self.first_active_line.saturating_add(u64::from(r)), line));
            }
        }
    }

    fn extract_history_rows(&self, from_line: u64, count: u32, max_bytes: usize, out: &mut Vec<PackedRow>) -> bool {
        let mut used_bytes = 32usize;
        let initial_len = out.len();
        let mut scratch = apack_proto::codec::Writer::new();
        let oldest = self.first_active_line.saturating_sub(self.scrollback.len() as u64);
        let req_end = from_line.saturating_add(u64::from(count));
        let start = from_line.max(oldest);
        let effective = req_end.saturating_sub(start);
        for offset in 0..effective {
            let abs = start.saturating_add(offset);
            let Some(line) = self.line_entry(abs) else {
                return false;
            };
            let packed = self.pack_row(abs, line);
            scratch.clear();
            packed.encode(&mut scratch);
            let row_bytes = scratch.as_slice().len();
            if out.len() > initial_len && used_bytes.saturating_add(row_bytes) > max_bytes {
                return true;
            }
            used_bytes = used_bytes.saturating_add(row_bytes);
            out.push(packed);
        }
        false
    }

    fn word_at(&self, pos: CellPos, delimiters: &str) -> Option<CellSpan> {
        let text = self.line_text(pos.line)?;
        let chars: Vec<char> = text.chars().collect();
        let col = usize::from(pos.col);
        if col >= chars.len() {
            return None;
        }
        let is_delim = |c: char| delimiters.contains(c);
        if is_delim(chars[col]) {
            return Some(CellSpan { start: pos, end: pos });
        }
        let mut start = col;
        while start > 0 && !is_delim(chars[start - 1]) {
            start -= 1;
        }
        let mut end = col;
        while end + 1 < chars.len() && !is_delim(chars[end + 1]) {
            end += 1;
        }
        Some(CellSpan {
            start: CellPos { line: pos.line, col: start as u16 },
            end: CellPos { line: pos.line, col: end as u16 },
        })
    }

    fn line_at(&self, line: u64) -> Option<CellSpan> {
        self.line_entry(line)?;
        let meta = self.meta();
        let oldest = meta.oldest_line();
        let total_lines = meta.total_lines();
        let mut start = line;
        while start > oldest && self.line_wrapped(start - 1) {
            start -= 1;
        }
        let mut end = line;
        while end.saturating_add(1) < total_lines && self.line_wrapped(end) {
            end += 1;
        }
        let end_col = self.line_text(end).map_or(0, |t| t.chars().count().saturating_sub(1)) as u16;
        Some(CellSpan { start: CellPos { line: start, col: 0 }, end: CellPos { line: end, col: end_col } })
    }

    fn row_wraps(&self, line: u64) -> bool {
        self.line_wrapped(line)
    }

    fn text_of(&self, span: CellSpan, max_bytes: usize) -> String {
        let meta = self.meta();
        let oldest = meta.oldest_line();
        let Some(max_line) = meta.total_lines().checked_sub(1) else {
            return String::new();
        };
        if span.end.line < oldest || span.start.line > max_line || max_bytes == 0 {
            return String::new();
        }
        let start_line = span.start.line.max(oldest);
        let end_line = span.end.line.min(max_line);
        let mut out = String::new();
        'lines: for line in start_line..=end_line {
            if line > start_line && !self.line_wrapped(line - 1) {
                if out.len() + 1 > max_bytes {
                    break;
                }
                out.push('\n');
            }
            if let Some(text) = self.line_text(line) {
                let chars: Vec<char> = text.chars().collect();
                let lo = if line == span.start.line { usize::from(span.start.col) } else { 0 };
                let hi = if line == span.end.line {
                    usize::from(span.end.col).min(chars.len().saturating_sub(1))
                } else {
                    chars.len().saturating_sub(1)
                };
                if lo < chars.len() && lo <= hi {
                    for &c in &chars[lo..=hi] {
                        if out.len() + c.len_utf8() > max_bytes {
                            break 'lines;
                        }
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    fn text_of_rect(&self, span: CellSpan, max_bytes: usize) -> String {
        let meta = self.meta();
        let oldest = meta.oldest_line();
        let Some(max_line) = meta.total_lines().checked_sub(1) else {
            return String::new();
        };
        if span.end.line < oldest || span.start.line > max_line || max_bytes == 0 {
            return String::new();
        }
        let start_line = span.start.line.max(oldest);
        let end_line = span.end.line.min(max_line);
        let lo = usize::from(span.start.col.min(span.end.col));
        let hi = usize::from(span.start.col.max(span.end.col));
        let mut out = String::new();
        'lines: for line in start_line..=end_line {
            if line > start_line {
                if out.len() + 1 > max_bytes {
                    break;
                }
                out.push('\n');
            }
            if let Some(text) = self.line_text(line) {
                let chars: Vec<char> = text.chars().collect();
                if lo < chars.len() {
                    let end = hi.min(chars.len() - 1);
                    for &c in &chars[lo..=end] {
                        if out.len() + c.len_utf8() > max_bytes {
                            break 'lines;
                        }
                        out.push(c);
                    }
                }
            }
        }
        out
    }

    fn search_lines(
        &self,
        from_line: u64,
        to_line: u64,
        needle: &str,
        case_sensitive: bool,
        limit: usize,
        out: &mut Vec<CellSpan>,
    ) -> bool {
        let meta = self.meta();
        let oldest = meta.oldest_line();
        let total = meta.total_lines();
        let clamped_from = from_line.max(oldest);
        let clamped_to = to_line.min(total);
        if needle.is_empty() || clamped_from >= clamped_to {
            return false;
        }
        let needle_cmp = if case_sensitive { String::from(needle) } else { needle.to_lowercase() };
        let needle_chars = needle_cmp.chars().count();
        let mut found = VecDeque::new();
        let mut truncated = false;
        let mut line = clamped_from;
        while line < clamped_to {
            // Assemble one logical line starting at `line` (joining soft-wrapped rows within `[clamped_from, clamped_to)`).
            let mut logical = String::new();
            let mut pos_map: Vec<(u64, u16)> = Vec::new();
            let mut cur = line;
            while let Some(entry) = self.line_entry(cur) {
                let row_str = if case_sensitive { entry.text.clone() } else { entry.text.to_lowercase() };
                for (col, ch) in row_str.chars().enumerate() {
                    logical.push(ch);
                    pos_map.push((cur, col as u16));
                }
                let wraps = entry.wrapped;
                cur += 1;
                if !wraps || cur >= clamped_to {
                    break;
                }
            }
            for (byte_idx, _) in logical.char_indices() {
                if !logical[byte_idx..].starts_with(&needle_cmp) {
                    continue;
                }
                let start_ci = logical[..byte_idx].chars().count();
                let end_ci = start_ci + needle_chars.saturating_sub(1);
                if let (Some(&(sl, sc)), Some(&(el, ec))) = (pos_map.get(start_ci), pos_map.get(end_ci)) {
                    found.push_back(CellSpan {
                        start: CellPos { line: sl, col: sc },
                        end: CellPos { line: el, col: ec },
                    });
                    if found.len() > limit {
                        found.pop_front();
                        truncated = true;
                    }
                }
            }
            line = cur;
        }
        out.extend(found);
        truncated
    }

    fn images(&self) -> Vec<ImagePlacement> {
        Vec::new()
    }

    fn encode_key(&mut self, key: &KeyInput, out: &mut Vec<u8>) {
        if !key.text.is_empty() {
            out.extend_from_slice(key.text.as_bytes());
        } else if key.code == "Enter" {
            out.push(b'\r');
        }
    }

    fn encode_pointer(&mut self, ev: &PointerInput, _held_buttons: &mut u8, out: &mut Vec<u8>) {
        if self.modes.mouse {
            out.extend_from_slice(format!("\x1b[<0;{};{}M", ev.x_px, ev.y_px).as_bytes());
        }
    }

    fn encode_focus(&mut self, focused: bool, out: &mut Vec<u8>) {
        out.extend_from_slice(if focused { b"\x1b[I" } else { b"\x1b[O" });
    }

    fn encode_paste(&mut self, text: &str, allow_unsafe: bool) -> PasteEncode {
        if !allow_unsafe && (text.contains('\n') || text.contains('\r')) {
            return PasteEncode::Unsafe;
        }
        PasteEncode::Bytes(text.as_bytes().to_vec())
    }

    fn set_cursor_defaults(&mut self, shape: CursorShape, blinking: bool) {
        self.default_cursor_shape = shape;
        self.default_cursor_blink = blinking;
        self.cursor.shape = shape;
        self.cursor.blinking = blinking;
    }

    fn compress_step(&mut self, max_pages: usize) -> CompressStep {
        let remaining = self.scrollback.len().saturating_sub(self.compressed_lines);
        if remaining == 0 {
            return CompressStep::Done;
        }
        let step = remaining.min(max_pages.max(1));
        self.compressed_lines += step;
        if self.compressed_lines >= self.scrollback.len() { CompressStep::Done } else { CompressStep::More }
    }

    fn scrollback_bytes(&self) -> u64 {
        self.scrollback.iter().map(|s| s.text.len() as u64).sum()
    }

    fn ensure_min_epoch(&mut self, min_epoch: u64) {
        self.epoch = self.epoch.max(min_epoch);
    }
}
