//! Audit M5: a differential check of incremental search against a fresh search.
//!
//! A `SessionMachine` keeps each search watch's matches up to date with deltas; here a small but
//! faithful wrapping terminal (`WrapVt`: autowrap with wrap flags, scrollback eviction, erase line,
//! clear scrollback) takes random output, and after every flush the matches a client rebuilt from
//! the deltas must equal a fresh search of the whole terminal. Matches may overlap (`aa` in `aaa`
//! twice), as every `VtEngine` reports them.

use std::collections::VecDeque;

use apack_proto::MAX_SEARCH_MATCHES;
use apack_proto::messages::{BrokerMsg, ClientMsg};
use apack_proto::types::*;

use crate::lease::ConnId;
use crate::marks::MarksMode;
use crate::session::{SessionEffect, SessionMachine, StreamAttachmentId};
use crate::time::{TimestampMs, WallMs};
use crate::vt::*;

#[derive(Clone)]
struct Row {
    cells: Vec<char>,
    wrap: bool,
}

/// Faithful mini terminal: autowrap with wrap flags, scrollback with eviction, EL, ED3.
struct WrapVt {
    cols: usize,
    rows: usize,
    sb_limit: usize,
    lines: VecDeque<Row>, // retained: scrollback + viewport
    oldest: u64,
    cur_row: usize,
    cur_col: usize, // may equal cols = pending wrap
    dirty: DirtyViewport,
}

impl WrapVt {
    fn new(cols: usize, rows: usize, sb_limit: usize) -> Self {
        let blank = Row { cells: vec![' '; cols], wrap: false };
        Self {
            cols,
            rows,
            sb_limit,
            lines: (0..rows).map(|_| blank.clone()).collect(),
            oldest: 0,
            cur_row: 0,
            cur_col: 0,
            dirty: DirtyViewport::default(),
        }
    }
    fn first_active(&self) -> u64 {
        self.oldest + (self.lines.len() - self.rows) as u64
    }
    fn vp(&mut self, r: usize) -> &mut Row {
        let i = self.lines.len() - self.rows + r;
        &mut self.lines[i]
    }
    fn mark(&mut self, r: usize) {
        if !self.dirty.dirty_rows.contains(&(r as u16)) {
            self.dirty.dirty_rows.push(r as u16);
        }
    }
    fn linefeed(&mut self) {
        if self.cur_row + 1 < self.rows {
            self.cur_row += 1;
        } else {
            self.lines.push_back(Row { cells: vec![' '; self.cols], wrap: false });
            if self.lines.len() - self.rows > self.sb_limit {
                self.lines.pop_front();
                self.oldest += 1;
            }
            self.dirty.scroll_delta += 1;
            // dirty rows shift up with content
            let rows = self.rows as u16;
            self.dirty.dirty_rows = self.dirty.dirty_rows.iter().filter(|&&r| r > 0).map(|&r| r - 1).collect();
            self.mark(rows as usize - 1);
        }
    }
    fn put(&mut self, ch: char) {
        if self.cur_col == self.cols {
            let r = self.cur_row;
            self.vp(r).wrap = true;
            self.mark(r);
            self.linefeed();
            self.cur_col = 0;
        }
        let (r, c) = (self.cur_row, self.cur_col);
        self.vp(r).cells[c] = ch;
        self.mark(r);
        self.cur_col += 1;
    }
    /// Logical lines as (start_abs, end_abs) over retained lines.
    fn logical(&self, abs: u64) -> (u64, u64) {
        let idx = (abs - self.oldest) as usize;
        let mut s = idx;
        while s > 0 && self.lines[s - 1].wrap {
            s -= 1;
        }
        let mut e = idx;
        while e + 1 < self.lines.len() && self.lines[e].wrap {
            e += 1;
        }
        (self.oldest + s as u64, self.oldest + e as u64)
    }
    fn all_matches(&self, needle: &str) -> Vec<CellSpan> {
        let n: Vec<char> = needle.chars().collect();
        let mut out = Vec::new();
        let total = self.lines.len();
        let mut i = 0;
        while i < total {
            let mut e = i;
            while e + 1 < total && self.lines[e].wrap {
                e += 1;
            }
            // logical text i..=e
            let mut text: Vec<char> = Vec::new();
            for k in i..=e {
                text.extend(self.lines[k].cells.iter());
            }
            let mut p = 0;
            while p + n.len() <= text.len() {
                if text[p..p + n.len()] == n[..] {
                    let q = p + n.len() - 1;
                    out.push(CellSpan {
                        start: CellPos { line: self.oldest + (i + p / self.cols) as u64, col: (p % self.cols) as u16 },
                        end: CellPos { line: self.oldest + (i + q / self.cols) as u64, col: (q % self.cols) as u16 },
                    });
                }
                p += 1;
            }
            i = e + 1;
        }
        out
    }
}

impl VtEngine for WrapVt {
    fn feed(&mut self, bytes: &[u8], _events: &mut Vec<VtEvent>) {
        let mut it = bytes.iter().copied();
        while let Some(b) = it.next() {
            match b {
                b'\n' => {
                    self.cur_col = 0;
                    self.linefeed();
                }
                b'\r' => self.cur_col = 0,
                // \x01 r c : cursor position
                1 => {
                    let r = it.next().unwrap() as usize % self.rows;
                    let c = it.next().unwrap() as usize % self.cols;
                    self.cur_row = r;
                    self.cur_col = c;
                }
                // \x02 : erase line (clears wrap flag)
                2 => {
                    let r = self.cur_row;
                    let cols = self.cols;
                    let row = self.vp(r);
                    row.cells = vec![' '; cols];
                    row.wrap = false;
                    self.mark(r);
                    self.cur_col = self.cur_col.min(self.cols - 1);
                }
                // \x04 : the row above no longer wraps onto the cursor's, of which only the cursor's says so
                4 => {
                    let r = self.cur_row;
                    if let Some(above) = (self.lines.len() - self.rows + r).checked_sub(1) {
                        self.lines[above].wrap = false;
                    }
                    self.mark(r);
                }
                // \x03 : clear scrollback
                3 => {
                    while self.lines.len() > self.rows {
                        self.lines.pop_front();
                        self.oldest += 1;
                    }
                }
                // One of the two bytes of a character
                0x80.. => self.put(if b < 0xC0 { 'é' } else { '日' }),
                _ => self.put(b as char),
            }
        }
    }
    fn resize(&mut self, _s: GridSize, _c: CellPx, _e: &mut Vec<VtEvent>) -> bool {
        true
    }
    fn meta(&self) -> VtSnapshotMeta {
        VtSnapshotMeta {
            epoch: 1,
            size: GridSize::new(self.cols as u16, self.rows as u16).unwrap(),
            first_active_line: self.first_active(),
            scrollback_lines: (self.lines.len() - self.rows) as u64,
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
    fn extract_history_rows(&self, _f: u64, _c: u32, _m: usize, _out: &mut Vec<PackedRow>) -> bool {
        false
    }
    fn word_at(&self, _pos: CellPos, _d: &str) -> Option<CellSpan> {
        None
    }
    /// Like Ghostty's, without the blank rows at either end.
    fn line_at(&self, line: u64) -> Option<CellSpan> {
        let (s, e) = self.logical(line);
        let written = |&l: &u64| self.lines[(l - self.oldest) as usize].cells.iter().any(|&c| c != ' ');
        let (s, e) = ((s..=e).find(written)?, (s..=e).rfind(written)?);
        Some(CellSpan { start: CellPos { line: s, col: 0 }, end: CellPos { line: e, col: self.cols as u16 - 1 } })
    }
    fn row_wraps(&self, line: u64) -> bool {
        self.lines.get((line - self.oldest) as usize).is_some_and(|row| row.wrap)
    }
    fn text_of(&self, span: CellSpan, max: usize) -> String {
        let mut text = String::new();
        for line in span.start.line..=span.end.line {
            let row = &self.lines[(line - self.oldest) as usize];
            let from = if line == span.start.line { usize::from(span.start.col) } else { 0 };
            let to = if line == span.end.line { usize::from(span.end.col) } else { self.cols - 1 };
            text.extend(&row.cells[from..=to]);
            if !(row.wrap && to == self.cols - 1) {
                text.truncate(text.trim_end_matches(' ').len());
                text.push('\n');
            }
        }
        if text.ends_with('\n') {
            text.truncate(text.trim_end_matches('\n').len());
        }
        text.truncate(text.floor_char_boundary(max));
        text
    }
    fn text_of_rect(&self, span: CellSpan, max: usize) -> String {
        let row = |line| {
            let cells = &self.lines[(line - self.oldest) as usize].cells;
            cells[usize::from(span.start.col)..=usize::from(span.end.col)].iter().collect::<String>()
        };
        let rows: Vec<String> = (span.start.line..=span.end.line).map(|l| row(l).trim_end().to_owned()).collect();
        let mut text = rows.join("\n");
        text.truncate(text.floor_char_boundary(max));
        text
    }
    fn search_lines(&self, from: u64, to: u64, needle: &str, _cs: bool, limit: usize, out: &mut Vec<CellSpan>) -> bool {
        if needle.is_empty() || from >= to || limit == 0 {
            return false;
        }
        let v: Vec<CellSpan> =
            self.all_matches(needle).into_iter().filter(|s| s.start.line >= from && s.end.line < to).collect();
        let cut = v.len().saturating_sub(limit);
        out.extend_from_slice(&v[cut..]);
        cut > 0
    }
    fn images(&self) -> Vec<ImagePlacement> {
        Vec::new()
    }
    fn encode_key(&mut self, _k: &KeyInput, _o: &mut Vec<u8>) {}
    fn encode_pointer(&mut self, _e: &PointerInput, _h: &mut u8, _o: &mut Vec<u8>) {}
    fn encode_focus(&mut self, _f: bool, _o: &mut Vec<u8>) {}
    fn encode_paste(&mut self, _t: &str, _a: bool) -> PasteEncode {
        PasteEncode::Unsafe
    }
    fn set_cursor_defaults(&mut self, _s: CursorShape, _b: bool) {}
    fn compress_step(&mut self, _m: usize) -> CompressStep {
        CompressStep::Done
    }
    fn scrollback_bytes(&self) -> u64 {
        0
    }
    fn ensure_min_epoch(&mut self, _m: u64) {}
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Default)]
struct Client {
    matches: Vec<CellSpan>,
    truncated: bool,
    fulls: usize,
    deltas: usize,
}

fn apply(client: &mut Client, fx: &mut Vec<SessionEffect>, seed: u64, step: usize) {
    for e in fx.drain(..) {
        if let SessionEffect::Send { msg, .. } = e {
            match msg {
                BrokerMsg::SearchMatches { matches, truncated, .. } => {
                    assert!(matches.len() <= MAX_SEARCH_MATCHES);
                    client.matches = matches;
                    client.truncated = truncated;
                    client.fulls += 1;
                }
                BrokerMsg::SearchDelta { from_line, to_line, added, truncated, .. } => {
                    assert!(!truncated, "seed {seed} step {step}: delta truncated");
                    assert!(from_line <= to_line, "seed {seed} step {step}: inverted delta");
                    assert!(added.len() <= MAX_SEARCH_MATCHES);
                    client.matches.retain(|s| s.start.line < from_line || s.start.line >= to_line);
                    client.matches.extend(added);
                    client.matches.sort_by_key(|s| (s.start.line, s.start.col, s.end.line, s.end.col));
                    client.deltas += 1;
                }
                _ => {}
            }
        }
    }
}

/// A few random writes, line breaks, cursor moves and erasures, `dense` percent of the text being `a`.
fn random_output(rng: &mut Rng, cols: usize, rows: usize, dense: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    let ops = 1 + rng.below(6);
    for _ in 0..ops {
        match rng.below(20) {
            0 => bytes.extend(std::iter::repeat_n(b' ', cols + rng.below(cols as u64) as usize)),
            1..=9 => {
                let len = 1 + rng.below(3 * cols as u64);
                for _ in 0..len {
                    bytes.push(if rng.below(100) < dense {
                        b'a'
                    } else if rng.below(3) == 0 {
                        b'b'
                    } else {
                        b'.'
                    });
                }
            }
            10..=13 => bytes.push(b'\n'),
            14..=16 => {
                bytes.push(1);
                bytes.push(rng.below(rows as u64) as u8);
                bytes.push(rng.below(cols as u64) as u8);
            }
            17 => bytes.push(2),
            18 => bytes.push(4),
            _ => {
                if rng.below(8) == 0 {
                    bytes.push(3)
                } else {
                    let newlines = rng.below(2 * rows as u64) as usize;
                    bytes.extend(std::iter::repeat_n(b'\n', newlines));
                }
            }
        }
    }
    bytes
}

fn run(
    seed: u64,
    cols: usize,
    rows: usize,
    sb: usize,
    needle: &str,
    steps: usize,
    dense: u64,
) -> (usize, usize, usize) {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let vt = WrapVt::new(cols, rows, sb);
    let mut s = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx { width: 8, height: 16 },
    );
    let key = (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let att = StreamAttachmentId::new(7).unwrap();
    let mut fx = Vec::new();
    s.attach_stream(key, att, SubFlags::from_bits(SubFlags::EVENTS).unwrap(), None, &mut fx);
    s.handle_stream_msg(
        key,
        att,
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: needle.into(), case_sensitive: true },
        &mut fx,
    );
    let mut client = Client::default();
    apply(&mut client, &mut fx, seed, 0);
    let mut now = 0u64;
    let mut promoted = 0usize;
    for step in 1..=steps {
        let feeds = 1 + rng.below(4);
        for _ in 0..feeds {
            let bytes = random_output(&mut rng, cols, rows, dense);
            now += rng.below(40);
            s.on_pty_output(&bytes, TimestampMs::from_millis(now), WallMs::from_millis(now), &mut fx);
        }
        now += 151;
        s.poll_timers(TimestampMs::from_millis(now), &mut fx);
        let before_fulls = client.fulls;
        apply(&mut client, &mut fx, seed, step);
        // Ground truth.
        let meta = s.vt().meta();
        let mut fresh = Vec::new();
        let ft =
            s.vt().search_lines(meta.oldest_line(), meta.total_lines(), needle, true, MAX_SEARCH_MATCHES, &mut fresh);
        assert_eq!(
            client.matches,
            fresh,
            "seed {seed} step {step} (needle {needle:?}): client matches diverged (client {} fresh {} trunc {})",
            client.matches.len(),
            fresh.len(),
            client.truncated
        );
        if client.fulls != before_fulls {
            // A full snapshot this flush must carry an honest truncated flag.
            assert_eq!(
                client.truncated,
                ft,
                "seed {seed} step {step}: full snapshot truncated flag dishonest (fresh={})",
                fresh.len()
            );
            if client.truncated {
                promoted += 1;
            }
        } else if !client.truncated {
            assert!(!ft, "seed {seed} step {step}: fresh truncated but client believes complete");
        }
    }
    (client.fulls, client.deltas, promoted)
}

/// Needles that overlap themselves (`aa`, `a.a`), span rows (`aaaaaaaaaaaa` at 7 columns), lie on blank rows of a
/// wrapped line (`   `, `  a`) or do none of that.
const NEEDLES: [&str; 7] = ["a", "ab", "aa", "a.a", "aaaaaaaaaaaa", "   ", "  a"];

#[test]
fn audit_m5_incremental_search_matches_a_fresh_search_across_wrapped_eviction() {
    for seed in 1..=120 {
        for needle in NEEDLES {
            let _ = run(seed, 7, 4, 12, needle, 120, 40);
        }
    }
}

/// The same near `MAX_SEARCH_MATCHES`, where deltas promote to full, truncated snapshots.
#[test]
fn audit_m5_incremental_search_matches_a_fresh_search_near_the_match_cap() {
    let mut promoted = 0;
    for seed in 1..=8 {
        for (needle, dense) in [("a", 62), ("a", 66), ("a", 70), ("aa", 85), ("a", 90)] {
            // 16 cols * (6 + 190) = 3136 cells; ~64% 'a' hovers around the 2000 cap.
            promoted += run(seed, 16, 6, 190, needle, 300, dense).2;
        }
    }
    assert!(promoted > 0, "the runs must reach the match cap");
}

/// Every page of `span`'s text as `page` gives them, each checked to hold no more than `max` bytes.
fn pages(
    vt: &WrapVt,
    mut span: CellSpan,
    max: usize,
    page: impl Fn(&WrapVt, CellSpan, usize) -> (String, Option<CellPos>),
) -> Vec<String> {
    let mut pages = Vec::new();
    loop {
        let (text, next) = page(vt, span, max);
        assert!(text.len() <= max, "{text:?} is over {max} bytes");
        pages.push(text);
        let Some(next) = next else { return pages };
        assert!(span.start < next && next <= span.end, "from {:?} on to {next:?}", span.start);
        span.start = next;
    }
}

/// The pages of a span's text are that text, wherever its rows wrap, whatever is blank and however little a page
/// holds, down to one row.
#[test]
fn the_pages_of_a_text_are_the_whole_text() {
    let (cols, rows) = (7, 4);
    let mut paged = 0;
    for seed in 1..=300 {
        let mut rng = Rng((seed * 0x9E37_79B9) | 1);
        let mut vt = WrapVt::new(cols, rows, 30);
        for _ in 0..12 {
            let mut bytes = random_output(&mut rng, cols, rows, 40);
            // Characters of two and three bytes, which a page must not split
            bytes.iter_mut().filter(|b| **b == b'b').for_each(|b| *b = 0x80);
            bytes.iter_mut().filter(|b| **b == b'.').for_each(|b| *b = 0xC0);
            vt.feed(&bytes, &mut Vec::new());
        }
        let meta = vt.meta();
        let mut cell = |from: CellPos| {
            let line = from.line + rng.below(meta.total_lines() - from.line);
            let from_col = if line == from.line { from.col } else { 0 };
            CellPos { line, col: from_col + rng.below((cols as u16 - from_col).into()) as u16 }
        };
        let first = CellPos { line: meta.oldest_line(), col: 0 };
        let last = CellPos { line: meta.total_lines() - 1, col: cols as u16 - 1 };
        let start = cell(first);
        for span in [CellSpan { start: first, end: last }, CellSpan { start, end: cell(start) }] {
            let whole = vt.text_of(span, usize::MAX);
            let (left, right) = (span.start.col.min(span.end.col), span.start.col.max(span.end.col));
            let block = CellSpan {
                start: CellPos { line: span.start.line, col: left },
                end: CellPos { line: span.end.line, col: right },
            };
            let whole_block = vt.text_of_rect(block, usize::MAX);
            // A row is up to 21 bytes, and its line break
            for max in 22..=80 {
                let texts = pages(&vt, span, max, WrapVt::text_page);
                assert_eq!(texts.concat(), whole, "seed {seed}, {span:?}, pages of {max}");
                assert_eq!(texts.len() == 1, whole.len() <= max, "a second page only when one is too small");
                paged += usize::from(texts.len() > 2);
                let texts = pages(&vt, block, max, WrapVt::text_page_of_rect);
                assert_eq!(texts.concat(), whole_block, "seed {seed}, block {block:?}, pages of {max}");
                assert_eq!(texts.len() == 1, whole_block.len() <= max);
            }
        }
    }
    assert!(paged > 1_000, "{paged} texts of three pages or more");
}

/// A row longer than a page is cut to it, and the next page goes on with the next row.
#[test]
fn a_page_too_small_for_a_row_still_goes_on() {
    let mut vt = WrapVt::new(7, 4, 30);
    vt.feed(b"aaaaaaa\x80\x80\x80\x80\x80\x80\x80\nb", &mut Vec::new());
    let span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 3, col: 6 } };
    assert_eq!(pages(&vt, span, 5, WrapVt::text_page), ["aaaaa", "éé", "b"]);
    assert_eq!(pages(&vt, span, 5, WrapVt::text_page_of_rect), ["aaaa\n", "éé\n", "b\n"]);
    // Nothing follows a span's last row, though it was cut.
    let row = CellSpan { start: span.start, end: CellPos { line: 0, col: 6 } };
    assert_eq!(pages(&vt, row, 5, WrapVt::text_page), ["aaaaa"]);
}
