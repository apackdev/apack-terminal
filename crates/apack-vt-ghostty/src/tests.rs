use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use apack_core::marks::MarksMode;
use apack_core::session::SessionMachine;
use apack_core::time::TimestampMs;
use apack_core::vt::{CompressStep, PasteEncode, ProgramStatusUpdate, VtEngine, VtEvent};
use apack_proto::messages::{BrokerMsg, FrameUpdate, decode_broker_frame};
use apack_proto::types::{
    BlockedKind, CellPos, CellPx, CellSpan, CursorShape, GridSize, ImageEncoding, KeyAction, KeyInput, MarksKey,
    NonZeroStreamId, PackedRow, PackedStyle, PointerAction, PointerInput, ProgressState, RequestId, ResizePolicy,
    SessionId, StatusState, StreamId, SubFlags,
};

use crate::engine::{
    GhosttyConfig, GhosttyEngine, NamedImageProbe, check_decode_loop_outcome, checked_image_placement,
    coalesce_feed_events, decode_cwd, escape_osc633_field, features, ffi_guard, last_snapshot_record_end,
    resolve_drawn_pixel_size, sanitize_osc633_body,
};
use crate::error::GhosttyError;
use crate::image_store::{ImageStore, decode_png_rgba, encode_png_pixels, encode_png_rgba, png_rgba_pixel_count};
use crate::input::consumed;
use crate::placeholders::{PLACEHOLDER, PlaceholderRun, Said, fit};
use crate::rows::{ROW_LINK_BYTES, fits_row_text, intern_link};
use crate::{
    GLOBAL_IMAGE_STORE_BYTES, GLOBAL_SCROLLBACK_PRESSURE_BYTES, MAX_FEED_SLICE_ESCAPES, SESSION_IMAGE_STORAGE_BYTES,
    UNKNOWN_OSC_MAX_BYTES, feed_slice_len,
};

fn grid(cols: u16, rows: u16) -> GridSize {
    GridSize::new(cols, rows).unwrap()
}

pub(crate) fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn encode_test_png(width: u32, height: u32, color: png::ColorType, depth: png::BitDepth, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut out, width, height);
        enc.set_color(color);
        enc.set_depth(depth);
        let mut w = enc.write_header().unwrap();
        w.write_image_data(data).unwrap();
    }
    out
}

#[test]
fn constants_features_and_error_formatting() {
    assert_eq!(GLOBAL_IMAGE_STORE_BYTES, 256 * 1024 * 1024);
    assert_eq!(SESSION_IMAGE_STORAGE_BYTES, 64 * 1024 * 1024);
    assert_eq!(GLOBAL_SCROLLBACK_PRESSURE_BYTES, 512 * 1024 * 1024);
    assert_eq!(UNKNOWN_OSC_MAX_BYTES, 4096);
    assert_eq!(ROW_LINK_BYTES, 64 * 1024);

    let f = features();
    assert!(f.render_state);
    assert!(f.formatter);
    assert!(f.selection);
    assert!(f.search);
    assert!(f.input_encode);
    assert!(f.grid_introspection);
    assert!(f.snapshot);
    assert!(f.kitty_graphics);

    let unsup = GhosttyError { call: "test_fn", code: ghostty_vt_rs_sys::Result::UNSUPPORTED };
    assert!(unsup.to_string().contains("unsupported"));
    let other = GhosttyError { call: "test_fn", code: ghostty_vt_rs_sys::Result::OUT_OF_MEMORY };
    assert!(!other.to_string().contains("unsupported"));
    assert!(GhosttyError::check("ok", ghostty_vt_rs_sys::Result::SUCCESS).is_ok());
    assert!(GhosttyError::check("err", ghostty_vt_rs_sys::Result::OUT_OF_SPACE).is_err());
}

#[test]
fn packed_row_individual_styles_bg_tags_links_graphemes_wrapping_and_wire_roundtrip() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 12))).unwrap();
    let mut ev = Vec::new();

    // Row 0: each SGR attribute isolated on a single character, plus palette fg (196 -> 197).
    vt.feed(
        b"\x1b[1mB\x1b[0m\x1b[3mI\x1b[0m\x1b[2mF\x1b[0m\x1b[5mK\x1b[0m\x1b[7mV\x1b[0m\x1b[8mH\x1b[0m\x1b[9mS\x1b[0m\x1b[4:3mU\x1b[0m\x1b[53mO\x1b[0m\x1b[38;5;196mP\x1b[0m",
        &mut ev,
    );
    // Row 1: plain adjacent chars (coalesce), gap, hyperlinks (short dup + long), wide char, narrow grapheme, ZWJ grapheme.
    let long_url = format!("https://example.com/{}", "x".repeat(300));
    let short_url = "https://short.test/a";
    let row1 = format!(
        "\r\nABCD\x1b[2C\x1b]8;;{short_url}\x1b\\L1\x1b]8;;\x1b\\ \x1b]8;;{short_url}\x1b\\L2\x1b]8;;\x1b\\ \
         \x1b]8;;{long_url}\x1b\\L3\x1b]8;;\x1b\\ 中e\u{0301}👨‍👩‍👧"
    );
    vt.feed(row1.as_bytes(), &mut ev);
    // Row 2: palette & RGB erased backgrounds (Ghostty BG_COLOR_PALETTE & BG_COLOR_RGB cell tags).
    vt.feed(b"\r\n\x1b[48;5;42m\x1b[2X\x1b[4C\x1b[48;2;12;34;56m\x1b[2X\x1b[0m", &mut ev);
    // Row 3: OSC 133;A semantic prompt mark + long wrapped line onto row 4.
    vt.feed(format!("\r\n\x1b]133;A\x07{}", "W".repeat(45)).as_bytes(), &mut ev);

    let mut rows = Vec::new();
    vt.extract_viewport_rows(&[0, 1, 2, 3, 4], &mut rows);
    assert_eq!(rows.len(), 5);

    // Row 0 checks: exact text, individual flags, and palette fg (196 -> 197)
    let r0 = &rows[0];
    assert_eq!(r0.text, "BIFKVHSUOP");
    assert_eq!(r0.runs.len(), 10);
    assert!(r0.flags & PackedRow::FLAG_HAS_BLINK != 0);
    let expected_flags = [
        PackedStyle::FLAG_BOLD,
        PackedStyle::FLAG_ITALIC,
        PackedStyle::FLAG_FAINT,
        PackedStyle::FLAG_BLINK,
        PackedStyle::FLAG_INVERSE,
        PackedStyle::FLAG_INVISIBLE,
        PackedStyle::FLAG_STRIKETHROUGH,
        3 << 2, // curly underline
        PackedStyle::FLAG_OVERLINE,
    ];
    for (run, &want) in r0.runs.iter().zip(&expected_flags) {
        assert_eq!(r0.styles[usize::from(run.style_idx)].flags, want);
    }
    assert_eq!(r0.styles[usize::from(r0.runs[9].style_idx)].fg, 197);

    // Row 1 checks: run coalescing, gaps, deduplicated short link, long link, wide char, grapheme
    let r1 = &rows[1];
    assert_eq!(r1.flags & PackedRow::FLAG_HAS_BLINK, 0);
    assert_eq!(r1.runs[0].col_start, 0);
    assert_eq!(r1.runs[0].col_len, 4);
    assert_eq!(r1.runs[0].byte_len, 4);
    assert_eq!(r1.runs[0].flags, 0);
    assert_eq!(&r1.text[..4], "ABCD");
    let l1 = r1.runs.iter().find(|r| r.col_start == 6).unwrap();
    assert_eq!(l1.link_idx, 1);
    let l2 = r1.runs.iter().find(|r| r.col_start == 9).unwrap();
    assert_eq!(l2.link_idx, 1); // deduplicated!
    let l3 = r1.runs.iter().find(|r| r.col_start == 12).unwrap();
    assert_eq!(l3.link_idx, 2);
    assert_eq!(r1.links.len(), 3); // ["", short_url, long_url]
    assert_eq!(r1.links[1], short_url);
    assert_eq!(r1.links[2], long_url);

    // Wide non-grapheme char `'中'` (col_len=2, flags=1) AND narrow combining grapheme `e\u{0301}` (col_len=1, flags=1)
    assert!(r1.text.contains('中'));
    assert!(r1.text.contains("e\u{0301}"));
    assert!(r1.text.contains("👨‍👩‍👧"));
    let wide_cjk = r1
        .runs
        .iter()
        .find(|r| &r1.text[r.byte_offset as usize..(r.byte_offset + r.byte_len) as usize] == "中")
        .unwrap();
    assert_eq!(wide_cjk.col_len, 2);
    assert_eq!(wide_cjk.flags, 1);
    let narrow_graph = r1
        .runs
        .iter()
        .find(|r| &r1.text[r.byte_offset as usize..(r.byte_offset + r.byte_len) as usize] == "e\u{0301}")
        .unwrap();
    assert_eq!(narrow_graph.col_len, 1);
    assert_eq!(narrow_graph.flags, 1);

    // Direct `intern_link` budget and count-cap boundary tests
    let mut link_vec = Vec::new();
    let mut link_map = HashMap::new();
    let mut link_bytes = 0usize;
    assert_eq!(intern_link("", &mut link_vec, &mut link_map, &mut link_bytes, 10), 0);
    assert_eq!(intern_link("abcd", &mut link_vec, &mut link_map, &mut link_bytes, 7), 1);
    assert_eq!(intern_link("abcd", &mut link_vec, &mut link_map, &mut link_bytes, 7), 1);
    assert_eq!(intern_link("efg", &mut link_vec, &mut link_map, &mut link_bytes, 7), 2);
    assert_eq!(link_bytes, 7);
    assert_eq!(intern_link("h", &mut link_vec, &mut link_map, &mut link_bytes, 7), 0);
    let mut cap_vec = Vec::new();
    let mut cap_map = HashMap::new();
    let mut cap_bytes = 0usize;
    for i in 0..1023 {
        assert_eq!(intern_link(&format!("u{i}"), &mut cap_vec, &mut cap_map, &mut cap_bytes, 1 << 20), (i + 1) as u16);
    }
    assert_eq!(intern_link("overflow", &mut cap_vec, &mut cap_map, &mut cap_bytes, 1 << 20), 0);

    // Row 2 checks: BG_COLOR_PALETTE (42 -> 43) and BG_COLOR_RGB (12,34,56 -> 0x01_0C_22_38)
    let r2 = &rows[2];
    assert_eq!(r2.runs[0].col_start, 0);
    assert_eq!(r2.runs[0].col_len, 2);
    assert_eq!(r2.styles[usize::from(r2.runs[0].style_idx)].bg, 43);
    assert_eq!(r2.runs[1].col_start, 4);
    assert_eq!(r2.runs[1].col_len, 2);
    assert_eq!(r2.styles[usize::from(r2.runs[1].style_idx)].bg, 0x01_0C_22_38);

    // Row 3 & 4 checks: prompt flag + wrap flag + text_of unwrapping!
    assert!(rows[3].flags & PackedRow::FLAG_PROMPT != 0);
    assert!(rows[3].flags & PackedRow::FLAG_WRAPPED != 0);
    assert_eq!(rows[4].flags & PackedRow::FLAG_WRAPPED, 0);
    let unwrapped = vt.text_of(CellSpan { start: CellPos { line: 3, col: 0 }, end: CellPos { line: 4, col: 4 } }, 4096);
    assert_eq!(unwrapped, "W".repeat(45));

    // Wire round-trip validation of all emitted PackedRows
    let meta = vt.meta();
    let frame = BrokerMsg::Frame(Box::new(FrameUpdate {
        seq: 1,
        epoch: meta.epoch,
        size: meta.size,
        first_active_line: meta.first_active_line,
        scrollback_lines: meta.scrollback_lines,
        scroll_delta: 0,
        cursor: meta.cursor,
        modes: meta.modes,
        palette: Some(vt.palette_overrides()),
        rows,
        images_gen: meta.images_gen,
        full_sync: true,
    }));
    let mut wire = Vec::new();
    frame.encode_to_frame(StreamId::from_raw(1), RequestId::PUSH, &mut wire).unwrap();
    let mut dec = apack_proto::frame::FrameDecoder::new();
    let (used, raw) = dec.step(&wire).unwrap();
    assert_eq!(used, wire.len());
    let (_, decoded) = decode_broker_frame(raw.unwrap()).unwrap().unwrap();
    assert_eq!(decoded, frame);
}

#[test]
fn scroll_tracking_side_table_hashing_alt_screen_zero_scrollback_and_resize_semantics() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    let mut ev = Vec::new();

    // While `full_dirty` is already true on a fresh engine, scrolling must NOT leak non-zero `scroll_delta`!
    vt.feed(b"\x1b[4;1H\r\n", &mut ev);
    let d0 = vt.take_dirty_viewport();
    assert!(d0.full_dirty);
    assert_eq!(d0.scroll_delta, 0);
    assert!(d0.dirty_rows.is_empty());
    let base_line = vt.meta().first_active_line;
    let grid_gen0 = vt.generations().grid;

    // Partial update: touch row 0 and row 2 without scrolling
    vt.feed(b"\x1b[1;1Hrow0\x1b[3;1Hrow2", &mut ev);
    let d1 = vt.take_dirty_viewport();
    assert!(!d1.full_dirty);
    assert_eq!(d1.scroll_delta, 0);
    assert!(d1.dirty_rows.contains(&0));
    assert!(d1.dirty_rows.contains(&2));
    assert!(vt.generations().grid > grid_gen0);

    // Dirty ONLY row 2, then scroll by 1 BEFORE taking dirty -> row 2 shifts to row 1, row 3 is new!
    vt.feed(b"\x1b[3;1HB", &mut ev);
    let g_scroll0 = vt.generations().grid;
    vt.feed(b"\x1b[4;1H\r\n", &mut ev);
    let d2 = vt.take_dirty_viewport();
    assert!(!d2.full_dirty);
    assert_eq!(d2.scroll_delta, 1);
    assert_eq!(vt.meta().first_active_line, base_line + 1);
    assert_eq!(vt.generations().grid, g_scroll0 + 1);
    assert!(d2.dirty_rows.contains(&1));
    assert!(d2.dirty_rows.contains(&3));
    assert!(!d2.dirty_rows.contains(&0));
    assert!(!d2.dirty_rows.contains(&2));

    // Side-table hash checks during scroll (both short <=256B AND long >256B OSC 8 URIs):
    // Row 0 has styled text, Row 1 has combining grapheme `e\u{0301}` + short link, Row 2 has long OSC 8 hyperlink!
    let old_long = format!("https://old.example/{}", "a".repeat(270));
    let new_long = format!("https://new.example/{}", "b".repeat(270));
    vt.feed(
        format!(
            "\x1b[1;1H\x1b[2J\x1b[2;1H\x1b[31mS\x1b[0m\x1b[3;1He\u{0301}\x1b[4;1H\x1b]8;;{old_long}\x1b\\L\x1b]8;;\x1b\\"
        )
        .as_bytes(),
        &mut ev,
    );
    let _ = vt.take_dirty_viewport();
    vt.feed(
        format!(
            "\x1b[4;1H\r\n\x1b[1;1H\x1b[32mS\x1b[0m\x1b[2;1He\u{0300}\x1b[3;1H\x1b]8;;{new_long}\x1b\\L\x1b]8;;\x1b\\"
        )
        .as_bytes(),
        &mut ev,
    );
    let d_side = vt.take_dirty_viewport();
    assert!(!d_side.full_dirty);
    assert_eq!(d_side.scroll_delta, 1);
    assert!(d_side.dirty_rows.contains(&0), "style color change during scroll must be detected");
    assert!(d_side.dirty_rows.contains(&1), "grapheme combining mark change during scroll must be detected");
    assert!(d_side.dirty_rows.contains(&2), "long hyperlink URI change during scroll must be detected");
    assert!(d_side.dirty_rows.contains(&3));

    // Short (<=256B) hyperlink URI change during scroll exercises `Result::SUCCESS` arm of `hash_viewport_row`!
    vt.feed(b"\x1b[1;1H\x1b[2J\x1b[2;1H\x1b]8;;https://a.test\x1b\\K\x1b]8;;\x1b\\", &mut ev);
    let _ = vt.take_dirty_viewport();
    vt.feed(b"\x1b[4;1H\r\n\x1b[1;1H\x1b]8;;https://b.test\x1b\\K\x1b]8;;\x1b\\", &mut ev);
    let d_short_link = vt.take_dirty_viewport();
    assert!(!d_short_link.full_dirty);
    assert!(d_short_link.dirty_rows.contains(&0), "short hyperlink URI change during scroll must be detected");

    // Unchanged row stays clean; prompt flag change on row 1 detected during scroll
    vt.feed(b"\x1b[1;1H\x1b[2J\x1b[2;1HrowA\x1b[3;1HrowB", &mut ev);
    let _ = vt.take_dirty_viewport();
    vt.feed(b"\x1b[4;1H\r\n\x1b[2;1H\x1b]133;A\x07", &mut ev);
    let d_prompt = vt.take_dirty_viewport();
    assert!(!d_prompt.full_dirty);
    assert_eq!(d_prompt.scroll_delta, 1);
    assert!(!d_prompt.dirty_rows.contains(&0), "unchanged row 0 must stay clean");
    assert!(d_prompt.dirty_rows.contains(&1), "prompt flag change must mark row 1 dirty");
    assert!(d_prompt.dirty_rows.contains(&3));

    // Scroll by 1 twice on blank bottom rows -> hashes match, so ONLY `r >= keep` marks bottom row 3 dirty!
    vt.feed(b"\x1b[1;1H\x1b[2J\x1b[4;1H\r\n", &mut ev);
    let _ = vt.take_dirty_viewport();
    vt.feed(b"\x1b[4;1H\r\n", &mut ev);
    let d3c = vt.take_dirty_viewport();
    assert!(!d3c.full_dirty);
    assert_eq!(d3c.scroll_delta, 1);
    assert_eq!(d3c.dirty_rows, vec![3]);

    // Cumulative multi-feed scroll (2 + 2 >= 4 rows) upgrades to `full_dirty = true, scroll_delta = 0`!
    vt.feed(b"\x1b[4;1H\r\n\r\n", &mut ev);
    vt.feed(b"\x1b[4;1H\r\n\r\n", &mut ev);
    let d4 = vt.take_dirty_viewport();
    assert!(d4.full_dirty);
    assert_eq!(d4.scroll_delta, 0);
    assert!(d4.dirty_rows.is_empty());

    // Clear screen (ED 2) triggers full dirty via render_state DIRTY::FULL
    let grid_before_ed = vt.generations().grid;
    vt.feed(b"\x1b[2J", &mut ev);
    let d5 = vt.take_dirty_viewport();
    assert!(d5.full_dirty);
    assert!(vt.generations().grid > grid_before_ed);

    // Cursor shapes (Block, Bar, Underline, Hollow) & hidden toggle
    vt.set_cursor_defaults(CursorShape::Bar, true);
    vt.feed(b"\x1b[0 q", &mut ev);
    assert_eq!(vt.meta().cursor.shape, CursorShape::Bar);
    vt.set_cursor_defaults(CursorShape::Underline, true);
    vt.feed(b"\x1b[0 q", &mut ev);
    assert_eq!(vt.meta().cursor.shape, CursorShape::Underline);
    assert!(!vt.meta().cursor.hidden);
    vt.set_cursor_defaults(CursorShape::Hollow, false);
    vt.feed(b"\x1b[0 q\x1b[?25l", &mut ev);
    assert_eq!(vt.meta().cursor.shape, CursorShape::Hollow);
    assert!(vt.meta().cursor.hidden);
    vt.feed(b"\x1b[?25h", &mut ev);
    assert!(!vt.meta().cursor.hidden);

    // Alt-screen enter, THEN scroll in SEPARATE feeds -> `first_active_line` MUST STAY 0!
    let modes_gen0 = vt.generations().modes;
    ev.clear();
    vt.feed(b"\x1b[?1049hALT", &mut ev);
    assert!(ev.contains(&VtEvent::EpochChanged));
    assert_eq!(vt.meta().epoch, 2);
    assert!(vt.meta().modes.alt_screen);
    assert_eq!(vt.meta().first_active_line, 0);
    assert_eq!(vt.generations().modes, modes_gen0 + 1);
    let _ = vt.take_dirty_viewport();
    ev.clear();
    vt.feed(b"\x1b[1;1HL0\x1b[2;1HL1\x1b[3;1HL2\x1b[4;1HL3", &mut ev);
    let _ = vt.take_dirty_viewport();
    vt.feed(b"\x1b[4;1H\r\n", &mut ev);
    assert_eq!(vt.meta().first_active_line, 0, "alt-screen scrolling must never advance first_active_line");
    assert_eq!(vt.meta().scrollback_lines, 0);
    let d_alt = vt.take_dirty_viewport();
    assert!(d_alt.full_dirty || d_alt.dirty_rows.contains(&0));
    ev.clear();
    vt.feed(b"\x1b[?1049l", &mut ev);
    assert!(ev.contains(&VtEvent::EpochChanged));
    assert_eq!(vt.meta().epoch, 3);
    assert!(!vt.meta().modes.alt_screen);
    assert_eq!(vt.generations().modes, modes_gen0 + 2);

    // Primary screen flood exceeding scrollback capacity in ONE feed (`active_top` evicted):
    // must bump `epoch` and emit `VtEvent::EpochChanged` instead of guessing scroll count!
    let mut cfg0 = GhosttyConfig::new(grid(80, 4));
    cfg0.scrollback_lines = 100;
    let mut vt0 = GhosttyEngine::new(cfg0).unwrap();
    ev.clear();
    let flood: String = (0..2_000).map(|i| format!("flood-line-{i:04} padding-text\r\n")).collect();
    vt0.feed(flood.as_bytes(), &mut ev);
    assert!(ev.contains(&VtEvent::EpochChanged), "evicting active_top in one feed must emit EpochChanged");
    // One bump per slice of the feed that evicted the tracked top.
    assert!(vt0.meta().epoch >= 2);
    assert_eq!(vt0.meta().first_active_line, vt0.meta().scrollback_lines);

    // Resize: identical (size, cell_px) is a no-op; cell_px-only does NOT bump epoch; grid change bumps epoch
    // AND drains synchronous mode 2048 size reports!
    let ep = vt.meta().epoch;
    ev.clear();
    vt.resize(grid(20, 4), CellPx::default(), &mut ev);
    assert_eq!(vt.meta().epoch, ep);
    vt.resize(grid(20, 4), CellPx { width: 9, height: 18 }, &mut ev);
    assert_eq!(vt.meta().epoch, ep);
    ev.clear();
    vt.feed(b"\x1b[16t\x1b[?2048h", &mut ev);
    assert!(ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b == b"\x1b[6;18;9t")));
    ev.clear();
    vt.resize(grid(24, 5), CellPx { width: 9, height: 18 }, &mut ev);
    assert_eq!(vt.meta().epoch, ep + 1);
    assert_eq!(vt.meta().size, grid(24, 5));
    assert!(
        ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b.starts_with(b"\x1b[48;"))),
        "mode 2048 size report must be drained immediately during resize (got {ev:?})"
    );
}

#[test]
fn scrollback_eviction_compression_word_delimiters_rect_wide_grapheme_and_search() {
    let mut cfg = GhosttyConfig::new(grid(80, 4));
    cfg.scrollback_lines = 100;
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    let mut ev = Vec::new();

    for i in 0..2_000 {
        vt.feed(format!("line-{i:04} foo/bar\r\n").as_bytes(), &mut ev);
    }
    let meta = vt.meta();
    assert!(meta.scrollback_lines < 1_000, "scrollback must evict old pages (got {})", meta.scrollback_lines);
    assert!(meta.first_active_line >= 1_990);
    let oldest = meta.oldest_line();
    assert!(oldest > 0);

    // Memory accounting & cooperative compression
    let mut fresh = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    assert_eq!(fresh.compress_step(2), CompressStep::Done);
    let before_bytes = vt.scrollback_bytes();
    assert!(before_bytes > 1024);
    assert_eq!(vt.compress_step(1), CompressStep::More);
    let mut steps = 0;
    while vt.compress_step(4) == CompressStep::More && steps < 64 {
        steps += 1;
    }
    assert!(steps < 64);

    // Out-of-range epoch line queries return empty/None cleanly
    assert!(vt.line_at(oldest - 1).is_none());
    assert!(vt.line_at(meta.total_lines()).is_none());
    let mut hist = Vec::new();
    vt.extract_history_rows(oldest, 2, usize::MAX, &mut hist);
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0].line, oldest);
    assert_eq!(hist[1].line, oldest + 1);

    // word_at honours custom `delimiters` (" " selects "foo/bar"; " /" selects "foo")!
    let w_space = vt.word_at(CellPos { line: oldest, col: 11 }, " ").unwrap();
    assert_eq!(vt.text_of(w_space, 4096), "foo/bar");
    let w_slash = vt.word_at(CellPos { line: oldest, col: 11 }, " /").unwrap();
    assert_eq!(vt.text_of(w_slash, 4096), "foo");
    let line_span = vt.line_at(oldest).unwrap();
    assert!(vt.text_of(line_span, 4096).contains("foo/bar"));

    // text_of_rect: handles wide CJK (no spurious spacer!), combining graphemes, Kitty placeholder -> ' ', and col clamping
    let mut rvt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    rvt.feed(format!("中文e\u{0301}{}Z\r\nline2\r\n", PLACEHOLDER).as_bytes(), &mut ev);
    let rect =
        rvt.text_of_rect(CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 1, col: 99 } }, 4096);
    assert_eq!(rect, "中文e\u{0301} Z\nline2");

    // Search edge cases: empty needle, empty range, zero limit
    let mut out = Vec::new();
    assert!(!vt.search_lines(oldest, meta.total_lines(), "", true, 10, &mut out));
    assert!(!vt.search_lines(oldest, oldest, "foo/bar", true, 10, &mut out));
    assert!(!vt.search_lines(oldest, meta.total_lines(), "foo/bar", true, 0, &mut out));
    assert!(out.is_empty());

    // Exact range boundary filtering (`[oldest+1, oldest+4)` -> exactly 3 matches)
    let trunc_none = vt.search_lines(oldest + 1, oldest + 4, "foo/bar", true, 3, &mut out);
    assert!(!trunc_none);
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].start.line, oldest + 1);
    assert_eq!(out[2].start.line, oldest + 3);

    // Truncation when matches > limit keeps the newest, still oldest first
    out.clear();
    let trunc_yes = vt.search_lines(oldest + 1, oldest + 4, "foo/bar", true, 2, &mut out);
    assert!(trunc_yes);
    assert_eq!(out.iter().map(|s| s.start.line).collect::<Vec<_>>(), [oldest + 2, oldest + 3]);

    // Case-sensitive miss vs case-insensitive hit, plus completely absent needle
    out.clear();
    assert!(!vt.search_lines(oldest + 1, oldest + 4, "ZZZZZZ", true, 10, &mut out));
    assert!(out.is_empty());
    assert!(!vt.search_lines(oldest + 1, oldest + 4, "FOO/BAR", true, 10, &mut out));
    assert!(out.is_empty());
    assert!(!vt.search_lines(oldest + 1, oldest + 4, "FOO/BAR", false, 10, &mut out));
    assert_eq!(out.len(), 3);

    // Multi-page search (>1 page of scrollback) + wrapped case-sensitive match
    let mut cfg_big = GhosttyConfig::new(grid(40, 4));
    cfg_big.scrollback_lines = 4_000;
    let mut big = GhosttyEngine::new(cfg_big).unwrap();
    let mut big_ev = Vec::new();
    big.feed(format!("{}WrappedCaseNeedle\r\n", "x".repeat(32)).as_bytes(), &mut big_ev);
    for i in 0..2_000 {
        big.feed(format!("mp-row-{i:04} filler-text-for-pages\r\n").as_bytes(), &mut big_ev);
    }
    let bm = big.meta();
    let mut wrapped_hits = Vec::new();
    assert!(!big.search_lines(bm.oldest_line(), bm.total_lines(), "WrappedCaseNeedle", true, 10, &mut wrapped_hits));
    assert_eq!(wrapped_hits.len(), 1);
    assert!(wrapped_hits[0].end.line > wrapped_hits[0].start.line);
    let mut mp_hits = Vec::new();
    assert!(!big.search_lines(bm.oldest_line(), bm.total_lines(), "mp-row-", true, 2_500, &mut mp_hits));
    assert_eq!(mp_hits.len(), 2_000);

    // >20_000 matches in buffer: empty range (`from == to`) MUST return `false` upfront rather than hitting `wanted`!
    let mut dense = GhosttyEngine::new(GhosttyConfig::new(grid(80, 4))).unwrap();
    let row80 = format!("{}\r\n", "a".repeat(80));
    for _ in 0..300 {
        dense.feed(row80.as_bytes(), &mut big_ev);
    }
    let mut dense_out = Vec::new();
    assert!(!dense.search_lines(5, 5, "a", true, 10, &mut dense_out));
    assert!(dense_out.is_empty());

    // One page of history can hold more matches than a search needs in all: the newest still come back.
    let mut full = GhosttyEngine::new(GhosttyConfig::new(grid(120, 4))).unwrap();
    full.feed(format!("{}\r\n", "a".repeat(120)).repeat(1_000).as_bytes(), &mut big_ev);
    let fm = full.meta();
    let mut full_out = Vec::new();
    assert!(full.search_lines(fm.oldest_line(), fm.total_lines(), "a", true, 250, &mut full_out));
    let newest = (0..250).map(|back| CellPos { line: 999 - back / 120, col: 119 - (back % 120) as u16 });
    assert_eq!(full_out.iter().map(|s| s.start).collect::<Vec<_>>(), newest.rev().collect::<Vec<_>>());

    // Audit-15: case-sensitive search must preserve trailing spaces and match
    // non-alphabetic / all-space needles (e.g. `"$ "`, `"Password: "`, `"   "`).
    let mut prompt_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 6))).unwrap();
    let mut prompt_ev = Vec::new();
    prompt_vt.feed(b"user@host:~$ echo hi\r\nPassword: ok\r\npassword: ok\r\na   b\r\n", &mut prompt_ev);
    let pm = prompt_vt.meta();
    let mut phits = Vec::new();
    assert!(!prompt_vt.search_lines(pm.oldest_line(), pm.total_lines(), "$ ", true, 10, &mut phits));
    assert_eq!(phits.len(), 1, "prompt needle \"$ \" must match case-sensitively");
    assert_eq!(phits[0].start.line, 0);

    phits.clear();
    assert!(!prompt_vt.search_lines(pm.oldest_line(), pm.total_lines(), "Password: ", true, 10, &mut phits));
    assert_eq!(phits.len(), 1, "needle \"Password: \" must match exactly one cased line");
    assert_eq!(phits[0].start.line, 1);

    phits.clear();
    assert!(!prompt_vt.search_lines(pm.oldest_line(), pm.total_lines(), "PASSWORD: ", true, 10, &mut phits));
    assert!(phits.is_empty(), "wrong-case needle \"PASSWORD: \" must not match case-sensitively");

    phits.clear();
    assert!(!prompt_vt.search_lines(pm.oldest_line(), pm.total_lines(), "   ", true, 10, &mut phits));
    assert_eq!(phits.len(), 1, "all-space needle \"   \" must match without plain-formatter blank-line stripping");
    assert_eq!(phits[0].start.line, 3);

    // PR #149 review: multi-line case-sensitive search with trailing spaces on earlier lines,
    // plus trailing-space needles spanning empty cells (`\t` / CUF) and trailing blank lines.
    let mut ml_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 8))).unwrap();
    let mut ml_ev = Vec::new();
    ml_vt.feed(b"foo  \r\nbar\r\nalpha\r\n   \r\nbeta\r\ntab\tend\r\nPass:\x1b[1Cok\r\n", &mut ml_ev);
    let mlm = ml_vt.meta();
    let mut ml_hits = Vec::new();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "foo\nbar", true, 10, &mut ml_hits));
    assert_eq!(ml_hits.len(), 1, "multi-line needle must match across trailing-space row");
    assert_eq!((ml_hits[0].start.line, ml_hits[0].end.line), (0, 1));

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "FOO\nbar", true, 10, &mut ml_hits));
    assert!(ml_hits.is_empty(), "wrong-case multi-line needle must not match");

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "alpha\n\nbeta", true, 10, &mut ml_hits));
    assert_eq!(ml_hits.len(), 1, "multi-line needle across space-filled blank middle line must match");

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "tab ", true, 10, &mut ml_hits));
    assert_eq!(ml_hits.len(), 1, "trailing-space needle over tab empty cell must match");
    assert_eq!(ml_hits[0].start.line, 5);

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "Pass: ", true, 10, &mut ml_hits));
    assert_eq!(ml_hits.len(), 1, "trailing-space needle over CUF empty cell must match");
    assert_eq!(ml_hits[0].start.line, 6);

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "PASS: ", true, 10, &mut ml_hits));
    assert!(ml_hits.is_empty(), "wrong-case CUF trailing-space needle must not match");

    ml_hits.clear();
    assert!(!ml_vt.search_lines(mlm.oldest_line(), mlm.total_lines(), "foo\n", true, 10, &mut ml_hits));
    assert_eq!(ml_hits.len(), 1, "needle ending in newline must match");
    assert_eq!(ml_hits[0].start.line, 0);

    // Multi-line needle ending in `\n ` where the trailing row has an explicit `0x20` space cell
    // (Ghostty flushes `\n` before trimming `' '`, returning `b"foo\n"`).
    let mut sp_nl_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 6))).unwrap();
    let mut sp_nl_ev = Vec::new();
    sp_nl_vt.feed(b"foo\r\n bar\r\n", &mut sp_nl_ev);
    let spm = sp_nl_vt.meta();
    let mut sp_hits = Vec::new();
    assert!(!sp_nl_vt.search_lines(spm.oldest_line(), spm.total_lines(), "foo\n ", true, 10, &mut sp_hits));
    assert_eq!(sp_hits.len(), 1, "needle \"foo\\n \" with explicit space cell on next row must match");
    assert_eq!((sp_hits[0].start.line, sp_hits[0].end.line), (0, 1));

    sp_hits.clear();
    assert!(!sp_nl_vt.search_lines(spm.oldest_line(), spm.total_lines(), "FOO\n ", true, 10, &mut sp_hits));
    assert!(sp_hits.is_empty(), "wrong-case needle \"FOO\\n \" must not match");
}

#[test]
fn a_case_sensitive_search_finds_a_needle_with_blanks_around_it_in_a_longer_run_of_them() {
    let lines_with = |text: &str, needle: &str| {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
        vt.feed(text.as_bytes(), &mut Vec::new());
        let mut found = Vec::new();
        assert!(!vt.search_lines(0, 5, needle, true, 10, &mut found));
        found.iter().map(|span| span.start.line).collect::<Vec<_>>()
    };
    // Written as spaces, skipped by a tab, and skipped by moving the cursor
    for before in ["x ", "x  ", "x    ", "   ", "x\t", "x\x1b[3C"] {
        let text = format!("{before}Foo   end\r\n{before}foo   end\r\n{before}FOO");
        assert_eq!(lines_with(&text, " Foo"), [0], "{before:?}");
        assert_eq!(lines_with(&text, " foo"), [1], "{before:?}");
        assert_eq!(lines_with(&text, " FOO"), [2], "{before:?}");
        assert_eq!(lines_with(&text, " foo "), [1], "{before:?}");
        assert_eq!(lines_with(&text, " fOO"), [0u64; 0], "{before:?}");
        assert_eq!(lines_with(&text, " foO"), [0u64; 0], "{before:?}");
    }
    assert_eq!(lines_with("x  Foo", "  Foo"), [0]);
    assert_eq!(lines_with("x Foo", "  Foo"), [0u64; 0], "one blank is not two");
    // Blanks and a line break both
    assert_eq!(lines_with("x\r\n\r\n   Foo", "\n   Foo").len(), 1);
    assert_eq!(lines_with("x\r\n\r\n   Foo", "\n   foo").len(), 0);
}

#[test]
fn callbacks_injection_safe_status_clear_osc133_escaping_coalescing_and_session_machine() {
    let mut cfg = GhosttyConfig::new(grid(40, 6));
    cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    let mut ev = Vec::new();

    assert!(!vt.meta().modes.mouse);

    // Base64 message containing hostile `;id=evil;state=done;app=spoof` MUST stay inside `message`!
    let hostile_msg = base64_encode(b"Allow?;id=evil;state=done;app=spoof");
    let title_b64 = base64_encode(b"Run;x=1");
    let stream = format!(
        concat!(
            "\x1b]2;old-title\x07\x1b]2;my-win\x07",
            "\x07\x07\x07\x07",
            "\x1b]7;file://localhost/tmp/hello%20world\x07",
            "\x1b]52;c;aGVsbG8=\x07",
            "\x1b]777;notify;Alert;Done!\x07",
            "\x1b]9;4;1;25\x07\x1b]9;4;1;75\x07",
            "\x1b]7501;state=blocked:kind=permission:progress=50:app=claude:title={}:msg={}\x1b\\",
            "\x1b]7501;state=clear\x1b\\",
            "\x1b[?2026h\x1b[?2026l",
            "\x1b[6n\x1b[16t",
            "\x1b]10;#112233\x07\x1b]4;1;#aa5500\x07",
        ),
        title_b64, hostile_msg,
    );
    vt.feed(stream.as_bytes(), &mut ev);

    // Coalescing verified: 2 consecutive titles -> 1 ("my-win"), 4 BELs -> 1 Bell, 2 consecutive progress -> 1 (75)!
    assert_eq!(ev.iter().filter(|e| matches!(e, VtEvent::Bell)).count(), 1);
    assert_eq!(ev.iter().filter(|e| matches!(e, VtEvent::Title(_))).count(), 1);
    assert!(ev.iter().any(|e| matches!(e, VtEvent::Title(t) if t == "my-win")));
    assert_eq!(ev.iter().filter(|e| matches!(e, VtEvent::Progress { .. })).count(), 1);
    assert!(ev.iter().any(|e| matches!(e, VtEvent::Progress { state: ProgressState::Running, percent: Some(75) })));

    assert!(ev.iter().any(|e| matches!(e, VtEvent::Cwd(c) if c == "/tmp/hello world")));
    assert!(
        ev.iter().any(|e| matches!(e, VtEvent::Clipboard { selection, data } if selection == "c" && data == "hello"))
    );
    assert!(
        ev.iter().any(|e| matches!(e, VtEvent::Notification { title, body } if title == "Alert" && body == "Done!"))
    );
    // Structured ProgramStatus: zero semicolon injection & explicit Clear!
    assert!(ev.iter().any(|e| matches!(
        e,
        VtEvent::ProgramStatus(ProgramStatusUpdate::Set {
            id,
            state: StatusState::Blocked,
            kind: Some(BlockedKind::Permission),
            progress: Some(50),
            app: Some(app),
            title: Some(title),
            message: Some(msg),
        }) if id.is_empty() && app == "claude" && title == "Run;x=1" && msg == "Allow?;id=evil;state=done;app=spoof"
    )));
    assert!(ev.iter().any(|e| matches!(e, VtEvent::ProgramStatus(ProgramStatusUpdate::Clear { id }) if id.is_empty())));
    assert!(ev.contains(&VtEvent::SyncOutput(true)));
    assert!(ev.contains(&VtEvent::SyncOutput(false)));
    assert!(ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b == b"\x1b[1;1R")));
    assert!(ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b == b"\x1b[6;16;8t")));

    let pal = vt.palette_overrides();
    assert_eq!(pal.fg, Some(apack_proto::types::Rgb([0x11, 0x22, 0x33])));
    assert!(pal.palette.contains(&(1, apack_proto::types::Rgb([0xAA, 0x55, 0x00]))));
    assert!(vt.generations().palette > 0);

    // OSC 7 file:// percent-decodes; bare path (OSC 9 / OSC 1337) is returned VERBATIM!
    assert_eq!(decode_cwd("file://host/a%2fb%2Fc%7ed%7Ee%0Af%zz%2", "host"), "/a/b/c~d~e\nf%zz%2");
    assert_eq!(decode_cwd("/bare/100%20literal%2f", "host"), "/bare/100%20literal%2f");

    // OSC 133 command escaping & truncated OSC 633 sanitization helpers
    assert_eq!(escape_osc633_field("echo 50%; C:\\foo\n\r"), "echo 50%25%3B C:\\foo%0A%0D");
    assert_eq!(sanitize_osc633_body("P;Cwd=/tmp", false).as_deref(), Some("P;Cwd=/tmp"));
    assert_eq!(sanitize_osc633_body("P;Cwd=/tmp", true), None);
    assert_eq!(
        sanitize_osc633_body("V;F;1;0123456789abcdef0123456789abcdef;0;/half/trunc", true).as_deref(),
        Some("V;F;1;0123456789abcdef0123456789abcdef;0;")
    );
    assert_eq!(
        sanitize_osc633_body("V;S;1;0123456789abcdef0123456789abcdef;cmd", true).as_deref(),
        Some("V;S;1;0123456789abcdef0123456789abcdef;cmd")
    );
    let mut coal = Vec::new();
    coalesce_feed_events(
        vec![
            VtEvent::Bell,
            VtEvent::Title("a".into()),
            VtEvent::Title("b".into()),
            VtEvent::Bell,
            VtEvent::Progress { state: ProgressState::Running, percent: Some(1) },
            VtEvent::Progress { state: ProgressState::Running, percent: Some(2) },
        ],
        &mut coal,
    );
    assert_eq!(
        coal,
        vec![
            VtEvent::Bell,
            VtEvent::Title("b".into()),
            VtEvent::Progress { state: ProgressState::Running, percent: Some(2) }
        ]
    );

    // End-to-end SessionMachine<GhosttyEngine> with keyed OSC 633;V marks in ONE chunk
    let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
    let vt2 = GhosttyEngine::new(GhosttyConfig::new(grid(40, 8))).unwrap();
    let mut sess = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt2,
        ResizePolicy::LatestActive,
        MarksMode::Keyed(key),
        CellPx::default(),
    );
    let k1 = (apack_core::lease::ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let att1 = apack_core::session::StreamAttachmentId::new(1).unwrap();
    let mut fx = Vec::new();
    sess.attach_stream(k1, att1, SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap(), None, &mut fx);
    fx.clear();

    let chunk = format!(
        "\x1b]633;V;S;1;{};echo hi\x07line-one\r\nline-two\r\n\x1b]633;V;F;1;{};0;/work\x07",
        key.as_str(),
        key.as_str()
    );
    sess.on_pty_output(
        chunk.as_bytes(),
        TimestampMs::from_millis(100),
        apack_core::time::WallMs::from_millis(100),
        &mut fx,
    );
    let mut out_fx = Vec::new();
    sess.handle_stream_msg(
        k1,
        att1,
        RequestId::from_raw(1),
        apack_proto::messages::ClientMsg::CommandOutput { command_id: 1, from: None },
        &mut out_fx,
    );
    assert!(out_fx.iter().any(|e| matches!(
        e,
        apack_core::session::SessionEffect::Send { msg: BrokerMsg::CommandOutputReply { text: Some(t), .. }, .. }
        if t.contains("line-one") && t.contains("line-two")
    )));
}

/// A directory on another machine keeps its host, whichever scheme named it, and one here loses it.
#[test]
fn a_reported_directory_is_a_path_only_when_it_is_on_this_machine() {
    for (raw, want) in [
        ("file:///a%20b", "/a b"),
        ("file://localhost/a%20b", "/a b"),
        ("file://LocalHost/a%20b", "/a b"),
        ("file://mac.local/a%20b", "/a b"),
        ("file://MAC.local/a%20b", "/a b"),
        ("file://mac/a%20b", "/a b"),
        ("kitty-shell-cwd://Mac/a%20b", "/a%20b"),
        ("file://mac.home.net/a%20b", "file://mac.home.net/a%20b"),
        ("file://web1/a%20b", "file://web1/a%20b"),
        // Kitty's paths are not percent-encoded, so one that looks it is a name with a `%` in it.
        ("kitty-shell-cwd:///a b", "/a b"),
        ("kitty-shell-cwd://mac.local/a%20b", "/a%20b"),
        ("kitty-shell-cwd://web1/a%20b c", "file://web1/a%2520b c"),
        // A Windows path in a URL has a slash before its drive.
        ("file:///C:/Users/me", "C:/Users/me"),
        ("file:///c:", "c:"),
        ("file:///c:x", "/c:x"),
        ("file:///1:/x", "/1:/x"),
        ("file://web1/C:/Users", "file://web1/C:/Users"),
        // Neither a URL with no path nor another scheme names a directory here.
        ("file://web1", "file://web1"),
        ("https://web1/a", "https://web1/a"),
        ("", ""),
    ] {
        assert_eq!(decode_cwd(raw, "mac.local"), want, "{raw}");
    }
    // A machine that goes by its short name may be reported with its domain, but not one of another name.
    for (raw, want) in [
        ("file://web1/a", "/a"),
        ("file://WEB1.example.net/a", "/a"),
        ("file://web10.example.net/a", "file://web10.example.net/a"),
        ("file://example.web1/a", "file://example.web1/a"),
    ] {
        assert_eq!(decode_cwd(raw, "web1"), want, "{raw}");
    }
    for raw in ["file://mac.local/a", "file://mac/a", "file://.local/a"] {
        assert_eq!(decode_cwd(raw, ""), raw, "no host is ours if ours is not known");
    }
}

/// The host the engine is given is the one its events go by, and an empty OSC 7 is passed on.
#[test]
fn an_empty_osc_7_reports_a_cleared_directory() {
    let mut cfg = GhosttyConfig::new(grid(20, 4));
    cfg.host_name = String::from("mac.local");
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    for (osc, want) in [
        ("\x1b]7;kitty-shell-cwd://mac.local/a%20b\x07", "/a%20b"),
        ("\x1b]7;file://web1/srv\x07", "file://web1/srv"),
        ("\x1b]7;\x07", ""),
        ("\x1b]9;9;/bare\x07", "/bare"),
        ("\x1b]7;file://mac.local/a%20b\x07", "/a b"),
    ] {
        let mut ev = Vec::new();
        vt.feed(osc.as_bytes(), &mut ev);
        assert_eq!(ev, [VtEvent::Cwd(String::from(want))], "{osc:?}");
    }

    assert_eq!(vt.host_name(), "mac.local");
    vt.set_host_name(String::from("web1"));
    assert_eq!(vt.host_name(), "web1");
    let mut ev = Vec::new();
    vt.feed(b"\x1b]7;file://web1/srv\x07\x1b]7;file://mac.local/srv\x07", &mut ev);
    assert_eq!(ev, ["/srv", "file://mac.local/srv"].map(|cwd| VtEvent::Cwd(String::from(cwd))));
}

/// A write with nothing in it clears the clipboard, and a program that asks is told of one that did nothing.
#[test]
fn clipboard_clears_are_delivered_and_dropped_writes_are_refused() {
    let kitty = |start: &str, data: &str| format!("\x1b]5522;type=write{start}\x1b\\{data}\x1b]5522;type=wdata\x1b\\");
    let wdata = |mime: &str, text: &str| {
        let (mime, text) = (base64_encode(mime.as_bytes()), base64_encode(text.as_bytes()));
        format!("\x1b]5522;type=wdata:mime={mime};{text}\x1b\\")
    };
    let plain = wdata("text/plain", "hello");
    let png = wdata("image/png", "hello");
    for (write, clipboard, status) in [
        (String::from("\x1b]52;c;aGVsbG8=\x07"), Some("hello"), None),
        (String::from("\x1b]52;c;\x07"), Some(""), None),
        (String::from("\x1b]52;p;aGVsbG8=\x07"), None, None),
        (String::from("\x1b]52;p;\x07"), None, None),
        (kitty("", &plain), Some("hello"), Some("DONE")),
        (kitty("", &format!("{png}{plain}")), Some("hello"), Some("DONE")),
        (kitty("", &wdata("text/plain", "")), Some(""), Some("DONE")),
        (kitty("", ""), Some(""), Some("DONE")),
        (kitty("", &png), None, Some("ENOSYS")),
        (kitty(":loc=primary", &plain), None, Some("ENOSYS")),
        (kitty(":loc=primary", ""), None, Some("ENOSYS")),
    ] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
        let mut ev = Vec::new();
        vt.feed(write.as_bytes(), &mut ev);
        let mut want = Vec::new();
        want.extend(
            clipboard.map(|text| VtEvent::Clipboard { selection: String::from("c"), data: String::from(text) }),
        );
        want.extend(
            status.map(|status| {
                VtEvent::DeviceResponse(format!("\x1b]5522;type=write:status={status}\x1b\\").into_bytes())
            }),
        );
        assert_eq!(ev, want, "{write:?}");
    }
}

/// What the program is sent follows the last mode it set or reset, in whatever order they came, and the view
/// is told that the program has the mouse exactly while a click is sent.
#[test]
fn mouse_events_follow_the_last_mode_set_or_reset() {
    let cell_px = CellPx { width: 8, height: 16 };
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(200, 6))).unwrap();
    let (mut tracking, mut format) = (0u16, 0u16);
    let mut check = |vt: &mut GhosttyEngine, mode: u16, set: bool| {
        vt.feed(format!("\x1b[?{mode}{}", if set { 'h' } else { 'l' }).as_bytes(), &mut Vec::new());
        match mode {
            9 | 1000..=1003 => tracking = if set { mode } else { 0 },
            _ => format = if set { mode } else { 0 },
        }
        let mut held = 0;
        let mut send = |action, button, x_px| {
            let mut out = Vec::new();
            let event = PointerInput { action, button, modifiers: 0, x_px, y_px: 16, cell_px };
            vt.encode_pointer(&event, &mut held, &mut out);
            out
        };
        let press = send(PointerAction::Press, 0, 1200);
        let drag = send(PointerAction::Motion, 0, 1208);
        let release = send(PointerAction::Release, 0, 1208);
        let hover = send(PointerAction::Motion, PointerInput::BUTTON_NONE, 1200);
        let written: &[u8] = match (tracking, format) {
            (0, _) => b"",
            (_, 1005) => b"\x1b[M \xc2\xb7\"",
            (_, 1006) => b"\x1b[<0;151;2M",
            (_, 1015) => b"\x1b[32;151;2M",
            (_, 1016) => b"\x1b[<0;1200;16M",
            _ => b"\x1b[M \xb7\"",
        };
        let now = format!("?{mode} set={set}: tracking {tracking}, format {format}");
        assert_eq!(press.escape_ascii().to_string(), written.escape_ascii().to_string(), "{now}");
        let sent = [!drag.is_empty(), !release.is_empty(), !hover.is_empty()];
        assert_eq!(sent, [tracking >= 1002, tracking >= 1000, tracking == 1003], "{now}");
        assert_eq!(vt.meta().modes.mouse, tracking != 0, "{now}");
    };
    for (mode, set) in [(1002, true), (1003, true), (1006, true), (1003, false), (1002, true)] {
        check(&mut vt, mode, set);
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    for _ in 0..5_000 {
        let turn = xorshift(&mut seed) as usize % 16;
        check(&mut vt, [9, 1000, 1002, 1003, 1005, 1006, 1015, 1016][turn / 2], turn.is_multiple_of(2));
    }
}

/// A motion is sent once per cell, with output coming between, but always to a program that asked for pixels.
#[test]
fn a_motion_inside_the_last_reported_cell_is_not_sent_again() {
    use PointerAction::{Motion, Press, Release};
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 6))).unwrap();
    let mut held = 0;
    let mut send = |vt: &mut GhosttyEngine, action, x_px, width| {
        let mut out = Vec::new();
        let cell_px = CellPx { width, height: 16 };
        let button = if action == Motion && held == 0 { PointerInput::BUTTON_NONE } else { 0 };
        let event = PointerInput { action, button, modifiers: 0, x_px, y_px: 16, cell_px };
        vt.encode_pointer(&event, &mut held, &mut out);
        vt.feed(b"x", &mut Vec::new());
        String::from_utf8(out).unwrap()
    };
    vt.feed(b"\x1b[?1003;1006h", &mut Vec::new());
    assert_eq!(send(&mut vt, Motion, 8, 8), "\x1b[<35;2;2M");
    assert_eq!(send(&mut vt, Motion, 15, 8), "");
    assert_eq!(send(&mut vt, Motion, 16, 8), "\x1b[<35;3;2M");
    assert_eq!(send(&mut vt, Motion, 8, 8), "\x1b[<35;2;2M", "back in the cell before");
    assert_eq!(send(&mut vt, Press, 8, 8), "\x1b[<0;2;2M");
    assert_eq!(send(&mut vt, Motion, 9, 8), "", "a click is a report in this cell too");
    assert_eq!(send(&mut vt, Release, 9, 8), "\x1b[<0;2;2m");
    assert_eq!(send(&mut vt, Motion, 9, 4), "\x1b[<35;3;2M", "the same place is another cell of a smaller font");
    assert_eq!(send(&mut vt, Motion, 9, 8), "\x1b[<35;2;2M", "and of a larger one");

    vt.feed(b"\x1b[?1016h", &mut Vec::new());
    assert_eq!(send(&mut vt, Motion, 10, 8), "\x1b[<35;10;16M");
    assert_eq!(send(&mut vt, Motion, 11, 8), "\x1b[<35;11;16M");

    // While motion is not asked for, none is sent, and where it went is not where the next one was reported.
    vt.feed(b"\x1b[?1000;1006h", &mut Vec::new());
    assert_eq!(send(&mut vt, Motion, 11, 8), "");
    vt.feed(b"\x1b[?1003h", &mut Vec::new());
    assert_eq!(send(&mut vt, Motion, 11, 8), "\x1b[<35;2;2M");
}

#[test]
fn input_encoders_keys_kitty_protocol_pointer_buttons_motion_wheel_focus_and_large_paste() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 10))).unwrap();
    let mut ev = Vec::new();
    let mut out = Vec::new();

    // Standard legacy keys: ArrowUp, Ctrl+C, AND cross-platform composed vs non-composed Alt+e!
    vt.encode_key(
        &KeyInput {
            code: "ArrowUp".into(),
            action: KeyAction::Press,
            modifiers: 0,
            text: String::new(),
            unshifted_codepoint: 0,
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\x1b[A");

    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "KeyC".into(),
            action: KeyAction::Press,
            modifiers: 2, // Ctrl
            text: "\x03".into(),
            unshifted_codepoint: u32::from('c'),
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\x03");

    // In legacy mode, `composed: true` with Alt+e consumes Alt -> emits `"é"` directly,
    // whereas `composed: false` does NOT consume Alt -> emits ESC-prefixed chord on ALL platforms!
    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "KeyE".into(),
            action: KeyAction::Press,
            modifiers: 4, // Alt
            text: "é".into(),
            unshifted_codepoint: u32::from('e'),
            composed: true,
        },
        &mut out,
    );
    let legacy_composed = out.clone();
    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "KeyE".into(),
            action: KeyAction::Press,
            modifiers: 4, // Alt
            text: "é".into(),
            unshifted_codepoint: u32::from('e'),
            composed: false,
        },
        &mut out,
    );
    assert_eq!(legacy_composed, "é".as_bytes());
    assert_ne!(legacy_composed, out);

    // Enable Kitty keyboard full flags (`\x1b[>31u`)
    vt.feed(b"\x1b[>31u", &mut ev);
    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "KeyA".into(),
            action: KeyAction::Release,
            modifiers: 0,
            text: "a".into(),
            unshifted_codepoint: u32::from('a'),
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\x1b[97;1:3u");

    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "KeyA".into(),
            action: KeyAction::Press,
            modifiers: 1, // Shift
            text: "A".into(),
            unshifted_codepoint: u32::from('a'),
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\x1b[97:65;2;65u");

    // macOS Private Use fn char filtered by `typed()` -> no `;63232` text suffix
    out.clear();
    vt.encode_key(
        &KeyInput {
            code: "F1".into(),
            action: KeyAction::Press,
            modifiers: 0,
            text: "\u{f704}".into(),
            unshifted_codepoint: 0,
            composed: false,
        },
        &mut out,
    );
    assert_eq!(out, b"\x1b[1;1:1P");

    // Focus off by default, on after CSI ?1004h
    out.clear();
    vt.encode_focus(true, &mut out);
    assert!(out.is_empty());
    vt.feed(b"\x1b[?1004h", &mut ev);
    vt.encode_focus(true, &mut out);
    vt.encode_focus(false, &mut out);
    assert_eq!(out, b"\x1b[I\x1b[O");

    // Direct `consumed()` unit tests covering every branch
    let mk_key = |text: &str, mods: u8, unshifted: u32, composed: bool| KeyInput {
        code: "KeyA".into(),
        action: KeyAction::Press,
        modifiers: mods,
        text: text.into(),
        unshifted_codepoint: unshifted,
        composed,
    };
    assert_eq!(consumed(&mk_key("", 1, u32::from('a'), false)), 0);
    assert_eq!(consumed(&mk_key("ab", 1, u32::from('a'), false)), 0);
    assert_eq!(consumed(&mk_key("A", 1, 0, false)), 0);
    assert_eq!(consumed(&mk_key("a", 1, u32::from('a'), false)), 0);
    assert_eq!(consumed(&mk_key("\x01", 1, u32::from('a'), false)), 0);
    assert_eq!(consumed(&mk_key("A", 1 | 2, u32::from('a'), false)), 0);
    assert_eq!(consumed(&mk_key("A", 1 | 4, u32::from('a'), false)), 1);
    assert_eq!(consumed(&mk_key("é", 1 | 4, u32::from('e'), true)), 1 | 4);
    assert_eq!(consumed(&mk_key("é", 4, u32::from('e'), true)), 4);

    // Pointer: SGR button-event mode (?1002;1006h) verifies buttons 0/1/2, per-view `held_buttons` bitmask, motion, wheel!
    assert!(!vt.meta().modes.mouse);
    vt.feed(b"\x1b[?1002;1006h", &mut ev);
    assert!(vt.meta().modes.mouse);
    let cell_px = CellPx { width: 8, height: 16 };
    let mk_ptr = |action, button, x_px, y_px| PointerInput { action, button, modifiers: 0, x_px, y_px, cell_px };
    let mut held = 0u8;

    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Motion, 0, 400, 16), &mut held, &mut out);
    assert!(out.is_empty());

    // Press right (2) -> drag outside clamps to col 40 -> release right (2) -> outside drag silent
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Press, 2, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<2;2;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Motion, 2, 400, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<34;40;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Release, 2, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<2;2;2m");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Motion, 2, 400, 16), &mut held, &mut out);
    assert!(out.is_empty());

    // Press left (0) + press middle (1), release middle (1) -> left (0) STILL holds outside drag -> release left (0) -> silent!
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Press, 0, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<0;2;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Press, 1, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<1;2;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Release, 1, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<1;2;2m");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Motion, 0, 400, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<32;40;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Release, 0, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<0;2;2m");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::Motion, 0, 400, 16), &mut held, &mut out);
    assert!(out.is_empty());

    for unnamed in [3u8, 5] {
        out.clear();
        vt.encode_pointer(&mk_ptr(PointerAction::Press, unnamed, 8, 16), &mut held, &mut out);
        vt.encode_pointer(&mk_ptr(PointerAction::Motion, 0, 400, 16), &mut held, &mut out);
        assert!(out.is_empty());
    }

    // Wheel up/down
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::WheelUp, 0, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<64;2;2M");
    out.clear();
    vt.encode_pointer(&mk_ptr(PointerAction::WheelDown, 0, 8, 16), &mut held, &mut out);
    assert_eq!(out, b"\x1b[<65;2;2M");

    // Paste: unsafe `\n` and `\r` blocked without bracketed paste; safe passes; large >128B bracketed paste exercises `sized()` retry
    assert_eq!(vt.encode_paste("safe", false), PasteEncode::Bytes(b"safe".to_vec()));
    assert_eq!(vt.encode_paste("rm -rf /\n", false), PasteEncode::Unsafe);
    assert_eq!(vt.encode_paste("rm -rf /\r", false), PasteEncode::Unsafe);
    vt.feed(b"\x1b[?2004h", &mut ev);
    assert!(vt.meta().modes.bracketed_paste);
    let big = "x".repeat(200);
    let encoded = vt.encode_paste(&big, false);
    assert_eq!(encoded, PasteEncode::Bytes(format!("\x1b[200~{big}\x1b[201~").into_bytes()));
    assert_eq!(vt.encode_paste("bad\x1b[201~cmd", false), PasteEncode::Unsafe);
}

/// What a picture takes once decoded is told from its header, whatever pixels follow it.
#[test]
fn the_store_tells_how_large_a_picture_is_once_decoded() {
    let mut store = ImageStore::default();
    let rgb = store.insert_pixels(3, 2, 3, &[7; 18]).unwrap();
    assert_eq!(store.decoded_len(rgb), Some(3 * 2 * 4), "RGBA, whatever it is stored as");
    assert_eq!(ImageStore::default().decoded_len(rgb), None);
    let mut header_only = Vec::new();
    let mut encoder = png::Encoder::new(&mut header_only, 5000, 5000);
    encoder.set_color(png::ColorType::Rgba);
    drop(encoder.write_header().unwrap());
    for never_decoded in [header_only, b"no picture".to_vec()] {
        let stored = store.insert_encoded(ImageEncoding::Png, never_decoded).unwrap();
        assert_eq!(store.decoded_len(stored), None);
    }
}

#[test]
fn image_store_o1_lru_eviction_recovery_placeholder_dirtying_and_hostile_rejection() {
    // 1. PNG codec & pixel budget
    assert!(encode_png_pixels(0, 2, 4, &[]).is_none());
    assert!(encode_png_pixels(2, 0, 4, &[]).is_none());
    assert!(encode_png_pixels(2, 2, 5, &[0; 20]).is_none());
    let rgb_png = encode_png_pixels(2, 1, 3, &[10, 20, 30, 40, 50, 60]).unwrap();
    let (w, h, rgba) = decode_png_rgba(&rgb_png).unwrap();
    assert_eq!((w, h), (2, 1));
    assert_eq!(rgba, vec![10, 20, 30, 255, 40, 50, 60, 255]);

    let ga_png = encode_test_png(
        2,
        2,
        png::ColorType::GrayscaleAlpha,
        png::BitDepth::Eight,
        &[10, 100, 20, 150, 30, 200, 40, 250],
    );
    let (gw, gh, grgba) = decode_png_rgba(&ga_png).unwrap();
    assert_eq!((gw, gh), (2, 2));
    assert_eq!(grgba, vec![10, 10, 10, 100, 20, 20, 20, 150, 30, 30, 30, 200, 40, 40, 40, 250]);

    let mut big_hdr = Vec::new();
    {
        let mut enc = png::Encoder::new(&mut big_hdr, 5000, 5000);
        enc.set_color(png::ColorType::Rgba);
        enc.set_depth(png::BitDepth::Eight);
        let _ = enc.write_header().unwrap();
    }
    assert!(decode_png_rgba(&big_hdr).is_none());
    let mut bad = rgb_png.clone();
    bad[0] = 0;
    assert!(decode_png_rgba(&bad).is_none());

    assert_eq!(png_rgba_pixel_count(0, 10, 64), None);
    assert_eq!(png_rgba_pixel_count(4, 4, 64), Some(16));
    assert_eq!(png_rgba_pixel_count(4, 4, 63), None);
    assert_eq!(png_rgba_pixel_count(u32::MAX, u32::MAX, u64::MAX), None);

    // 2. O(1) ImageStore LRU: touch(), dedup, get_chunk, queue compaction (including ENTRY_OVERHEAD)
    let ov = crate::image_store::IMAGE_STORE_ENTRY_OVERHEAD;
    let mut store = ImageStore::new(3 * (5 + ov));
    assert!(store.is_empty());
    assert_eq!(store.len(), 0);
    assert_eq!(store.used_bytes(), 0);
    assert!(store.insert_encoded(ImageEncoding::Png, Vec::new()).is_none());
    assert!(store.insert_encoded(ImageEncoding::Png, vec![1; 3 * (5 + ov) - ov + 1]).is_none());

    let h1 = store.insert_encoded(ImageEncoding::Png, vec![1; 5]).unwrap();
    let h2 = store.insert_encoded(ImageEncoding::Png, vec![2; 5]).unwrap();
    let h3 = store.insert_encoded(ImageEncoding::Png, vec![3; 5]).unwrap();
    assert!(!store.is_empty());
    assert_eq!(store.len(), 3);
    assert_eq!(store.used_bytes(), 3 * (5 + ov));
    assert!(store.touch(h1));
    assert!(!store.touch(apack_proto::types::BlobHash([0xFF; 32])));

    // Promote h2 via dedup insert -> h3 MUST be evicted when h4 arrives!
    let c1 = store.get_chunk(h1, 0, 3).unwrap();
    assert_eq!(c1.data, vec![1, 1, 1]);
    assert_eq!(store.insert_encoded(ImageEncoding::Png, vec![2; 5]), Some(h2));
    let h4 = store.insert_encoded(ImageEncoding::Png, vec![4; 5]).unwrap();
    assert!(store.get_chunk(h1, 0, 5).is_some());
    assert!(store.get_chunk(h2, 0, 5).is_some());
    assert!(store.get_chunk(h3, 0, 5).is_none());
    assert!(store.get_chunk(h4, 0, 5).is_some());

    // Repeated touches exercise lazy LRU compaction cleanly without losing order
    for _ in 0..80 {
        assert!(store.touch(h2));
        assert!(store.touch(h4));
    }
    let h5 = store.insert_encoded(ImageEncoding::Png, vec![5; 5]).unwrap();
    assert!(store.get_chunk(h1, 0, 5).is_none());
    assert!(store.get_chunk(h2, 0, 5).is_some());
    assert!(store.get_chunk(h4, 0, 5).is_some());
    assert!(store.get_chunk(h5, 0, 5).is_some());

    // Pure `get_chunk()`-only LRU promotion (kills `clock += 1` -> `-=` / `*=` in `get_chunk`) & `insert_pixels`!
    let mut s_chunk = ImageStore::new(2 * (5 + ov));
    let ga = s_chunk.insert_encoded(ImageEncoding::Png, vec![41; 5]).unwrap();
    let gb = s_chunk.insert_encoded(ImageEncoding::Png, vec![42; 5]).unwrap();
    assert!(s_chunk.get_chunk(ga, 0, 5).is_some());
    assert!(s_chunk.get_chunk(gb, 0, 5).is_some()); // gb is now strictly newer than ga; with `clock *= 1`, gb keeps stale stamp 2 and gets evicted!
    let _gc = s_chunk.insert_encoded(ImageEncoding::Png, vec![43; 5]).unwrap();
    assert!(s_chunk.get_chunk(gb, 0, 5).is_some() && s_chunk.get_chunk(ga, 0, 5).is_none());
    let mut s_px = ImageStore::new(4096);
    let px_hash = s_px.insert_pixels(2, 1, 3, &[10, 20, 30, 40, 50, 60]).unwrap();
    assert!(s_px.get_chunk(px_hash, 0, 1024).is_some());

    // Pure `touch()`-only LRU promotion (kills `clock += 1` -> `*= 1` in `touch`) & exact `push_lru` compaction threshold!
    let mut s_touch = ImageStore::new(2 * (5 + ov));
    let ta = s_touch.insert_encoded(ImageEncoding::Png, vec![11; 5]).unwrap();
    let tb = s_touch.insert_encoded(ImageEncoding::Png, vec![22; 5]).unwrap();
    assert!(s_touch.touch(ta));
    let _tc = s_touch.insert_encoded(ImageEncoding::Png, vec![33; 5]).unwrap();
    assert!(s_touch.get_chunk(ta, 0, 5).is_some() && s_touch.get_chunk(tb, 0, 5).is_none());

    let mut s_cmp = ImageStore::new(2 * (5 + ov));
    let cm = s_cmp.insert_encoded(ImageEncoding::Png, vec![7; 5]).unwrap(); // blobs=1 -> threshold = 1*4 + 64 = 68
    for _ in 0..67 {
        assert!(s_cmp.touch(cm));
    }
    assert_eq!(s_cmp.lru_len(), 68, "68 entries == threshold must NOT compact yet");
    assert!(s_cmp.touch(cm));
    assert_eq!(s_cmp.lru_len(), 1, "69th entry > threshold must compact stale LRU duplicates");

    // Pure insert-only LRU promotion in both orders
    let mut s_ab = ImageStore::new(2 * (5 + ov));
    let ka = s_ab.insert_encoded(ImageEncoding::Png, vec![10; 5]).unwrap();
    let kb = s_ab.insert_encoded(ImageEncoding::Png, vec![20; 5]).unwrap();
    assert_eq!(s_ab.insert_encoded(ImageEncoding::Png, vec![10; 5]), Some(ka));
    let _kc = s_ab.insert_encoded(ImageEncoding::Png, vec![30; 5]).unwrap();
    assert!(s_ab.get_chunk(ka, 0, 5).is_some() && s_ab.get_chunk(kb, 0, 5).is_none());

    let single_max = 3 * (5 + ov) - ov;
    let h6 = store.insert_encoded(ImageEncoding::Png, vec![6; single_max]).unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(store.used_bytes(), 3 * (5 + ov));
    assert!(store.get_chunk(h6, 0, single_max as u32).is_some());

    // 3. GhosttyEngine: hostile t=f rejected, raw RGB + replacement, post-eviction recovery, AND placeholder dirtying!
    let shared = Arc::new(Mutex::new(ImageStore::new(4096)));
    let mut cfg = GhosttyConfig::new(grid(20, 6));
    cfg.cell_px = CellPx { width: 8, height: 16 };
    cfg.image_store = Some(Arc::clone(&shared));
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    assert!(Arc::ptr_eq(vt.image_store(), &shared));
    let mut ev = Vec::new();

    let hostile = format!("\x1b_Ga=T,t=f,f=100,i=99;{}\x1b\\", base64_encode(b"/etc/passwd"));
    vt.feed(hostile.as_bytes(), &mut ev);
    assert!(vt.images().is_empty());

    let raw_rgb = [255u8, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0];
    let direct_rgb = format!("\x1b_Ga=T,f=24,s=2,v=2,i=7;{}\x1b\\", base64_encode(&raw_rgb));
    vt.feed(direct_rgb.as_bytes(), &mut ev);
    let imgs1 = vt.images();
    assert_eq!(imgs1.len(), 1);
    let blob1 = imgs1[0].blob;

    // Simulate another session evicting `blob1` from the shared global `ImageStore`:
    // 1. `vt.images()` and `vt.extract_viewport_rows` MUST stay 100% lock-free (zero ImageStore lock!).
    // 2. On cache miss in `FetchImageBlob`, `vt.rehydrate_image_blob(blob1)` re-encodes and restores it!
    {
        let mut s = shared.lock().unwrap();
        let _ = s.insert_encoded(ImageEncoding::Png, vec![0xAA; 4096 - ov]).unwrap();
        assert!(s.get_chunk(blob1, 0, 64).is_none());
        // Holding `shared` lock while calling `&self` read paths proves zero mutex contention!
        let imgs_lockfree = vt.images();
        assert_eq!(imgs_lockfree.len(), 1);
        assert_eq!(imgs_lockfree[0].blob, blob1);
        let mut lockfree_rows = Vec::new();
        vt.extract_viewport_rows(&[0], &mut lockfree_rows);
        assert_eq!(lockfree_rows.len(), 1);
    }
    assert!(vt.rehydrate_image_blob(blob1), "evicted live image must rehydrate into ImageStore");
    assert!(!vt.rehydrate_image_blob(apack_proto::types::BlobHash([0xFF; 32])), "unknown blob must return false");
    assert!(shared.lock().unwrap().get_chunk(blob1, 0, 64).is_some(), "rehydrated live image must be in ImageStore");

    // Re-transmit image id=7 with DIFFERENT pixels -> generation bumps and new blob replaces old
    let raw_rgb2 = [0u8, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110];
    let direct_rgb2 = format!("\x1b_Ga=T,f=24,s=2,v=2,i=7;{}\x1b\\", base64_encode(&raw_rgb2));
    vt.feed(direct_rgb2.as_bytes(), &mut ev);
    let imgs2 = vt.images();
    assert_eq!(imgs2.len(), 1);
    assert_ne!(imgs2[0].blob, blob1);

    // Put U+10EEEE placeholders on screen FIRST, drain dirty, THEN upload virtual image id=11 ->
    // placeholder-bearing rows MUST be marked dirty automatically when `images_gen` changes!
    let place_rows = format!(
        "\r\n\x1b[38;2;0;0;11;58;2;0;0;3m{}\x1b[0m\r\n\x1b[38;2;0;0;11;58;2;0;0;3m{}\u{030D}\u{030D}\x1b[0m",
        PLACEHOLDER, PLACEHOLDER
    );
    vt.feed(place_rows.as_bytes(), &mut ev);
    let row_b = vt.meta().cursor.row;
    let row_a = row_b - 1;
    let _ = vt.take_dirty_viewport();

    let g_before_virt = vt.generations().grid;
    let png_virt = encode_png_rgba(16, 32, &[99u8; 16 * 32 * 4]).unwrap();
    let virt_upload = format!("\x1b_Ga=T,U=1,f=100,i=11,p=3,c=2,r=2;{}\x1b\\", base64_encode(&png_virt));
    vt.feed(virt_upload.as_bytes(), &mut ev);
    let d_virt = vt.take_dirty_viewport();
    assert!(!d_virt.full_dirty);
    assert!(d_virt.dirty_rows.contains(&row_a) && d_virt.dirty_rows.contains(&row_b));
    assert!(!d_virt.dirty_rows.contains(&0), "non-placeholder row 0 must NOT be marked dirty");
    assert_eq!(vt.generations().grid, g_before_virt + 2);

    let mut rows = Vec::new();
    vt.extract_viewport_rows(&[row_a, row_b], &mut rows);
    assert_eq!(rows.len(), 2);
    assert!(rows[0].flags & PackedRow::FLAG_HAS_PLACEHOLDER != 0);
    assert_eq!(rows[0].pieces.len(), 1);
    assert_eq!(rows[0].pieces[0].src_rect, [0, 0, 8, 16]);
    assert!(rows[1].flags & PackedRow::FLAG_HAS_PLACEHOLDER != 0);
    assert_eq!(rows[1].pieces.len(), 1);
    assert_eq!(rows[1].pieces[0].src_rect, [8, 16, 8, 16]);
}

#[test]
fn placeholder_run_and_fit_geometry_comprehensive() {
    let st_rgb = PackedStyle { fg: 0x01_00_00_05, bg: 0, underline_color: 10, flags: 0 };
    let st_pal = PackedStyle { fg: 6, bg: 0, underline_color: 0, flags: 0 };
    let s0 = Said::of(&st_rgb, ['\u{0305}', '\u{030D}', '\u{030E}']);
    let mut run = PlaceholderRun::begin(3, s0);
    assert_eq!(run.image(), 5 + (2 << 24));
    assert_eq!(run.placement(), 9);
    assert_eq!(run.image_row, 0);
    assert_eq!(run.image_column, 1);

    assert!(!run.takes(5, Said::of(&st_rgb, [])));
    assert!(!run.takes(4, Said::of(&PackedStyle { fg: 0x01_00_00_06, ..st_rgb }, [])));
    assert!(!run.takes(4, Said::of(&PackedStyle { underline_color: 11, ..st_rgb }, [])));
    assert!(!run.takes(4, Said::of(&st_rgb, ['\u{030D}'])));
    assert!(!run.takes(4, Said::of(&st_rgb, ['\u{0305}', '\u{0305}'])));
    assert!(!run.takes(4, Said::of(&st_rgb, ['\u{0305}', '\u{030E}', '\u{0305}'])));
    assert!(run.takes(4, Said::of(&st_rgb, ['\u{0305}', '\u{030E}', '\u{030E}'])));
    assert_eq!(run.width, 2);

    let run_pal = PlaceholderRun::begin(0, Said::of(&st_pal, ['X']));
    assert_eq!(run_pal.image(), 5);
    assert_eq!(run_pal.placement(), 0);

    let mk_run = |row: u32, col: u32, width: u16| {
        let mut r = PlaceholderRun::begin(0, Said::of(&st_pal, []));
        r.image_row = row;
        r.image_column = col;
        r.width = width;
        r
    };
    assert!(fit(&mk_run(0, 0, 1), (2, 2), (10, 10), (0, 10)).is_none());
    assert!(fit(&mk_run(0, 0, 1), (2, 2), (10, 10), (10, 0)).is_none());
    assert!(fit(&mk_run(0, 0, 1), (2, 2), (0, 10), (10, 10)).is_none());
    assert!(fit(&mk_run(0, 0, 1), (2, 2), (10, 0), (10, 10)).is_none());

    let f_auto = fit(&mk_run(0, 0, 2), (0, 0), (15, 25), (10, 10)).unwrap();
    assert_eq!(f_auto.dst_px, [18, 10]);

    assert!(fit(&mk_run(0, 0, 5), (5, 5), (100, 20), (10, 10)).is_none());
    assert!(fit(&mk_run(4, 0, 5), (5, 5), (100, 20), (10, 10)).is_none());
    let f_mid_w = fit(&mk_run(2, 0, 5), (5, 5), (100, 20), (10, 10)).unwrap();
    assert_eq!(f_mid_w.src_rect, [0, 0, 100, 20]);
    assert_eq!(f_mid_w.dst_px, [50, 10]);

    let f_top = fit(&mk_run(1, 0, 5), (5, 5), (100, 30), (10, 10)).unwrap();
    assert_eq!(f_top.src_rect, [0, 0, 100, 5]);
    assert_eq!(f_top.dst_px, [50, 3]);
    let f_int_y = fit(&mk_run(2, 0, 5), (5, 5), (100, 30), (10, 10)).unwrap();
    assert_eq!(f_int_y.src_rect, [0, 5, 100, 20]);
    assert_eq!(f_int_y.dst_px, [50, 10]);
    let f_bot = fit(&mk_run(3, 0, 5), (5, 5), (100, 30), (10, 10)).unwrap();
    assert_eq!(f_bot.src_rect, [0, 25, 100, 5]);
    assert_eq!(f_bot.dst_px, [50, 3]);

    let f_clamp_y = fit(&mk_run(0, 0, 4), (4, 1), (100, 10), (10, 20)).unwrap();
    assert_eq!(f_clamp_y.src_rect, [0, 0, 100, 10]);
    assert_eq!(f_clamp_y.dst_px, [40, 4]);

    assert!(fit(&mk_run(0, 0, 1), (5, 5), (30, 100), (10, 10)).is_none());
    let f_left = fit(&mk_run(0, 1, 1), (5, 5), (30, 100), (10, 10)).unwrap();
    assert_eq!(f_left.src_rect, [0, 0, 5, 20]);
    assert_eq!(f_left.dst_px, [3, 10]);
    let f_int_x = fit(&mk_run(0, 2, 1), (5, 5), (30, 100), (10, 10)).unwrap();
    assert_eq!(f_int_x.src_rect, [5, 0, 20, 20]);
    assert_eq!(f_int_x.dst_px, [10, 10]);
    let f_right = fit(&mk_run(0, 3, 1), (5, 5), (30, 100), (10, 10)).unwrap();
    assert_eq!(f_right.src_rect, [25, 0, 5, 20]);
    assert_eq!(f_right.dst_px, [3, 10]);
    let f_clamp_x = fit(&mk_run(0, 0, 5), (5, 5), (30, 100), (10, 10)).unwrap();
    assert_eq!(f_clamp_x.src_rect, [0, 0, 30, 20]);
    assert_eq!(f_clamp_x.dst_px, [15, 10]);
}

#[test]
fn snapshot_export_mid_sequence_at_ground_corrupt_rejection_and_blink_preservation() {
    let mut src = GhosttyEngine::new(GhosttyConfig::new(grid(80, 4))).unwrap();
    let mut ev = Vec::new();
    assert!(src.at_ground());
    for i in 0..1_500 {
        src.feed(format!("snap-line-{i:04} padding-to-fill-multiple-64k-pages-cleanly\r\n").as_bytes(), &mut ev);
    }
    // Enable cursor blink (DEC mode 12) in source snapshot, and verify mid-CSI `at_ground() == false` still exports!
    src.feed(b"\x1b[?12h\x1b[38;2;", &mut ev);
    assert!(!src.at_ground());
    let snap = src.export_snapshot(1024 * 1024).unwrap();
    assert!(!snap.is_empty());
    // The library's records, then the engine's trailer.
    let trailer = crate::engine::KITTY_TRAILER_LEN;
    assert_eq!(last_snapshot_record_end(&snap[..snap.len() - trailer]), snap.len() - trailer);

    let mut synth = vec![0u8; 25];
    synth[12..16].copy_from_slice(&50u32.to_le_bytes());
    assert_eq!(last_snapshot_record_end(&synth), 10);
    assert_eq!(last_snapshot_record_end(&snap[..5]), 5);

    // Exceeding `max_bytes` must fail with `OUT_OF_SPACE` rather than returning an unrestorable truncated snapshot.
    for max in [0, snap.len() / 2, snap.len() - 1] {
        assert_eq!(src.export_snapshot(max).unwrap_err().code, ghostty_vt_rs_sys::Result::OUT_OF_SPACE, "{max}");
    }
    assert!(src.export_snapshot(snap.len()).unwrap() == snap);

    // Destination has `cursor_defaults = (Bar, false)` -> restoring MUST preserve `src`'s blinking=true
    // WITHOUT corrupting the in-flight `\x1b[38;2;` CSI continuation!
    let mut dst_cfg = GhosttyConfig::new(grid(10, 2));
    dst_cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut dst = GhosttyEngine::new(dst_cfg).unwrap();
    dst.set_cursor_defaults(CursorShape::Bar, false);

    // Corrupting a trailing record CRC MUST fail `restore_snapshot` AND leave `dst` completely intact!
    let mut corrupt = snap.clone();
    let last = corrupt.len() - 1 - trailer;
    corrupt[last] ^= 0xFF;
    assert!(dst.restore_snapshot(&corrupt).is_err());
    assert_eq!(dst.meta().epoch, 1);
    assert_eq!(dst.meta().size, grid(10, 2));

    // Valid restore succeeds twice (epoch 1 -> 2 -> 3), preserves blink=true, continuation tracking, & cell_px!
    dst.restore_snapshot(&snap).unwrap();
    assert_eq!(dst.meta().epoch, 2);
    assert_eq!(dst.meta().size, grid(80, 4));
    assert!(dst.meta().cursor.blinking, "restore_snapshot must preserve restored DEC mode 12 blink state");
    assert!(dst.meta().scrollback_lines >= 1_490);
    assert!(!dst.at_ground(), "restored mid-CSI terminal must retain continuation tracking");
    // Re-exporting mid-sequence right after restore must succeed because RETAIN_CONTINUATION was configured!
    assert!(dst.export_snapshot(1024 * 1024).is_ok());
    ev.clear();
    // Finish the mid-CSI sequence from `snap` (`0;0;0m`) then query cell pixel size via CSI 16t!
    dst.feed(b"0;0;0m\x1b[16t", &mut ev);
    assert!(dst.at_ground());
    assert!(ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b == b"\x1b[6;16;8t")));
    let mut active = Vec::new();
    dst.extract_viewport_rows(&[0, 1, 2, 3], &mut active);
    assert!(
        active.iter().all(|r| !r.text.contains("0;0;0m")),
        "mid-CSI continuation must not be broken by injected DEC mode 12 bytes: {active:?}"
    );
    let mut hist = Vec::new();
    dst.extract_history_rows(0, 2, usize::MAX, &mut hist);
    assert!(hist[0].text.starts_with("snap-line-0000"));
    assert!(hist[1].text.starts_with("snap-line-0001"));

    dst.restore_snapshot(&snap).unwrap();
    assert_eq!(dst.meta().epoch, 3);

    // Verify `restore_snapshot` resets `InputEncoders` cached `last_cell` on identical-size/mode restore!
    let mut m_src = GhosttyEngine::new(GhosttyConfig::new(grid(10, 4))).unwrap();
    m_src.feed(b"\x1b[?1002;1006h", &mut ev);
    let m_snap = m_src.export_snapshot(64 * 1024).unwrap();
    let mut m_dst = GhosttyEngine::new(GhosttyConfig::new(grid(10, 4))).unwrap();
    m_dst.feed(b"\x1b[?1002;1006h", &mut ev);
    let cell_px = CellPx { width: 8, height: 16 };
    let mut held = 0u8;
    let mut pout = Vec::new();
    let press = PointerInput { action: PointerAction::Press, button: 0, modifiers: 0, x_px: 8, y_px: 16, cell_px };
    let drag = PointerInput { action: PointerAction::Motion, button: 0, modifiers: 0, x_px: 24, y_px: 16, cell_px };
    m_dst.encode_pointer(&press, &mut held, &mut pout);
    m_dst.encode_pointer(&drag, &mut held, &mut pout);
    pout.clear();
    // Same cell again is deduplicated before restore
    m_dst.encode_pointer(&drag, &mut held, &mut pout);
    assert!(pout.is_empty());
    // Restore same-size/same-mode snapshot -> `reset_cache()` forgets `last_cell`, so `(24,16)` emits again!
    m_dst.restore_snapshot(&m_snap).unwrap();
    m_dst.encode_pointer(&drag, &mut held, &mut pout);
    assert_eq!(pout, b"\x1b[<32;4;2M");
}

#[test]
fn review_mutants_batched_text_cell_px_resize_placeholder_bg_long_grapheme_and_search_truncation() {
    let mut ev = Vec::new();
    // 1. text_of_batched across soft-wrapped logical lines, multi-byte UTF-8, and max_bytes boundaries
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(6, 10))).unwrap();
    // Line 0: "hi"; Lines 1-2: soft-wrapped 10-char line "abcdefghij"; Line 3: "éé"; Line 4: "world"
    vt.feed(b"hi\r\nabcdefghij\r\n\xc3\xa9\xc3\xa9\r\nworld", &mut ev);
    let full = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 4, col: 3 } };
    assert_eq!(vt.text_of_batched(full, 0, 2), "");
    assert_eq!(
        vt.text_of_batched(CellSpan { start: CellPos { line: 3, col: 0 }, end: CellPos { line: 1, col: 0 } }, 64, 2),
        ""
    );
    // With batch_lines=2: batch 1 starts at line 0 and initially ends at line 1 (mid soft-wrap!),
    // so `line_at(1)` MUST expand batch_end to 2 so "abcdefghij" is NOT split by a spurious '\n'!
    let expected = vt.text_of_batched(full, 1024, 256);
    assert_eq!(expected, "hi\nabcdefghij\n\u{00e9}\u{00e9}\nworl");
    assert_eq!(vt.text_of_batched(full, 1024, 2), expected);
    // Exact length of batch 1 ("hi\nabcdefghij" = 13 bytes): must stop without appending trailing '\n'!
    assert_eq!(vt.text_of_batched(full, 13, 2), "hi\nabcdefghij");
    // Exact byte cap mid-2-byte UTF-8 char
    let t_trunc = vt.text_of_batched(full, 15, 2);
    assert!(t_trunc.len() <= 15);
    assert_eq!(t_trunc, &expected[..expected.floor_char_boundary(15)]);
    // text_of_rect respects max_bytes cleanly
    let rect = vt.text_of_rect(CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 2, col: 4 } }, 4);
    assert!(rect.len() <= 4);
    assert_eq!(rect, "hi\na");

    // 2. >16-codepoint grapheme cluster exercises read_grapheme_codepoints OUT_OF_SPACE heap retry!
    let mut g_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    let mut cluster = String::from("a");
    for _ in 0..20 {
        cluster.push('\u{0301}');
    }
    g_vt.feed(cluster.as_bytes(), &mut ev);
    let mut g_rows = Vec::new();
    g_vt.extract_viewport_rows(&[0], &mut g_rows);
    assert!(
        g_rows[0].text.chars().count() >= 18,
        "long grapheme cluster (>16 codepoints) must survive OUT_OF_SPACE retry, got {} chars",
        g_rows[0].text.chars().count()
    );

    // 3. U+10EEEE placeholder (both bare CODEPOINT and CODEPOINT_GRAPHEME with combining diacritic)
    //    preserves non-default RGB bg while stripping fg/flags, AND cell_px-only resize bumps
    //    both `gens.grid` and `gens.images` cleanly!
    let mut p_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    // 3a. Terminal with ZERO images: cell_px-only resize must NOT bump images_gen!
    let no_img_gen = p_vt.generations().images;
    p_vt.resize(grid(20, 4), CellPx { width: 9, height: 18 }, &mut ev);
    assert_eq!(p_vt.generations().images, no_img_gen);
    // 3b. Direct (non-placeholder) Kitty placement: cell_px-only resize still bumps images_gen!
    let px_b64 = base64_encode(&[255, 0, 0, 255]);
    p_vt.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=2,c=2,r=1,q=2;{px_b64}\x1b\\").as_bytes(), &mut ev);
    let direct_gen = p_vt.generations().images;
    p_vt.resize(grid(20, 4), CellPx { width: 10, height: 20 }, &mut ev);
    assert!(p_vt.generations().images > direct_gen, "direct Kitty placement must bump images_gen on cell_px resize");
    // 3c. Unicode placeholder (bare on row 0, grapheme with combining U+0305 on row 1)
    p_vt.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=1,U=1,c=2,r=1,q=2;{px_b64}\x1b\\").as_bytes(), &mut ev);
    p_vt.feed(
        "\r\n\x1b[1;38;5;1;48;2;10;20;30m\u{10EEEE}\x1b[0m\r\n\x1b[1;38;5;1;48;2;40;50;60m\u{10EEEE}\u{0305}\x1b[0m"
            .as_bytes(),
        &mut ev,
    );
    let _ = p_vt.take_dirty_viewport();
    let mut p_rows = Vec::new();
    p_vt.extract_viewport_rows(&[1, 2], &mut p_rows);
    let bg1 = 0x01_00_00_00 | (10 << 16) | (20 << 8) | 30;
    let bg2 = 0x01_00_00_00 | (40 << 16) | (50 << 8) | 60;
    assert!(p_rows[0].styles.iter().any(|s| s.bg == bg1 && s.fg == 0 && s.flags == 0));
    assert!(p_rows[1].styles.iter().any(|s| s.bg == bg2 && s.fg == 0 && s.flags == 0));
    let gen_before = p_vt.generations();
    p_vt.resize(grid(20, 4), CellPx { width: 12, height: 24 }, &mut ev);
    let gen_after = p_vt.generations();
    assert!(gen_after.images > gen_before.images, "cell_px-only resize must bump images_gen");
    assert_eq!(gen_after.grid, gen_before.grid + 2, "each placeholder row must increment gens.grid by 1");
    let dirty = p_vt.take_dirty_viewport();
    assert!(dirty.dirty_rows.contains(&1) && dirty.dirty_rows.contains(&2));

    // 4. set_cursor_defaults toggles blinking cleanly at ground
    let mut c_vt = GhosttyEngine::new(GhosttyConfig::new(grid(10, 4))).unwrap();
    c_vt.set_cursor_defaults(CursorShape::Bar, true);
    assert!(c_vt.meta().cursor.blinking);
    c_vt.set_cursor_defaults(CursorShape::Bar, false);
    assert!(!c_vt.meta().cursor.blinking);

    // 5. search_lines_bounded enforces max_alloc without OOM (signalling truncated=true) and
    //    returns all matches when total <= max_alloc!
    let mut s_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 10))).unwrap();
    for _ in 0..5 {
        s_vt.feed(b"xxxxxxxxxx\r\n", &mut ev);
    }
    let mut found = Vec::new();
    // 50 matches, max_alloc = 50 -> exact boundary succeeds with 50 matches and truncated = false!
    assert!(!s_vt.search_lines_bounded(0, s_vt.meta().total_lines(), "x", false, 100, 100, 50, &mut found));
    assert_eq!(found.len(), 50);
    // 50 matches, max_alloc = 49 -> refuses unbounded allocation and reports truncated = true!
    found.clear();
    assert!(s_vt.search_lines_bounded(0, s_vt.meta().total_lines(), "x", false, 100, 100, 49, &mut found));
    assert!(found.is_empty());

    // 6. text_of_batched preserves separating '\n' when the first batch formats to empty string!
    let mut b_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    b_vt.feed(b"\r\nhello", &mut ev);
    let b_span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 1, col: 19 } };
    assert_eq!(b_vt.text_of_batched(b_span, 1024, 1), "\nhello");

    // 7. feed_until_apc, feed_named_probe (re-disabling mediums on drop), and set_kitty_command_bytes
    let mut a_cfg = GhosttyConfig::new(grid(20, 4));
    a_cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut a_vt = GhosttyEngine::new(a_cfg).unwrap();
    ev.clear();
    assert_eq!(a_vt.feed_until_apc(b"hello", &mut ev), (5, false));
    // OSC, SOS (ESC X), and PM (ESC ^) boundaries must NOT be mistaken for APC_START!
    assert_eq!(a_vt.feed_until_apc(b"\x1b]0;hi\x07ok", &mut ev), (9, false));
    assert_eq!(a_vt.feed_until_apc(b"\x1bXGa=T,f=32,s=1,v=1,t=f;L2E=\x1b\\ok", &mut ev), (32, false));
    assert_eq!(a_vt.feed_until_apc(b"\x1b^Ga=T,f=32,s=1,v=1,t=f;L2E=\x1b\\ok", &mut ev), (32, false));
    // C1 8-bit APC (0x9f) mid-sequence must ALSO trigger APC_START, then close cleanly with ST.
    let c1_stream = b"\x1b[1\x9fG\x1b\\";
    let (used_c1, c1_hit) = a_vt.feed_until_apc(c1_stream, &mut ev);
    assert!(c1_hit, "feed_until_apc must stop at mid-sequence C1 0x9f APC");
    assert_eq!(&c1_stream[..used_c1], b"\x1b[1\x9f");
    a_vt.feed(b"\x1b\\", &mut ev);
    let stream = b"AB\x1b_Ga=t,f=32,s=1,v=1,i=7,t=f;L2E=\x1b\\CD";
    let (used_apc, apc_hit) = a_vt.feed_until_apc(stream, &mut ev);
    assert!(apc_hit, "feed_until_apc must stop at ESC _");
    assert_eq!(&stream[..used_apc], b"AB\x1b_");
    // Feed validated NUL-payload probe while sitting inside the open APC string -> returns EINVAL: invalid data
    ev.clear();
    let probe = NamedImageProbe::parse(b"Ga=t,f=32,s=1,v=1,i=7,t=f;AA==\x1b\\\x1b_".to_vec()).expect("valid probe");
    a_vt.feed_named_probe(&probe, &mut ev);
    let probe_reply = ev.iter().find_map(|e| match e {
        VtEvent::DeviceResponse(b) => Some(String::from_utf8_lossy(b).into_owned()),
        _ => None,
    });
    assert!(
        probe_reply.as_deref().is_some_and(|r| r.ends_with(";EINVAL: invalid data\x1b\\")),
        "expected EINVAL: invalid data from feed_named_probe, got {probe_reply:?}"
    );
    // Close the trailing open APC.
    ev.clear();
    a_vt.feed(b"\x1b\\CD", &mut ev);
    // `set_kitty_command_bytes` actually enforces a tighter command-byte cap, and `None` restores it.
    a_vt.set_kitty_command_bytes(Some(4));
    ev.clear();
    a_vt.feed(b"\x1b_Ga=q,f=32,s=1,v=1,i=10,t=d;AQIDBA==\x1b\\", &mut ev);
    assert!(
        !ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b.ends_with(b";OK\x1b\\"))),
        "tightened APC_MAX_BYTES_KITTY must reject over-limit query"
    );
    a_vt.set_kitty_command_bytes(None);
    ev.clear();
    a_vt.feed(b"\x1b_Ga=q,f=32,s=1,v=1,i=10,t=d;AQIDBA==\x1b\\", &mut ev);
    assert!(
        ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b.ends_with(b";OK\x1b\\"))),
        "restored APC_MAX_BYTES_KITTY must accept query"
    );
    // Feeding a real readable 4-byte RGBA file with `t=f` after `feed_named_probe` must STILL be
    // refused (proves `DisableNamedMediums::drop` re-disabled file mediums!).
    let tmp_path = std::env::temp_dir().join(format!("apack-vt-probe-{}.rgba", std::process::id()));
    std::fs::write(&tmp_path, [1u8, 2, 3, 255]).unwrap();
    let raw_path = tmp_path.to_string_lossy();
    let b64_table = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64_path = String::new();
    for chunk in raw_path.as_bytes().chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
        let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (b0 << 16) | (b1 << 8) | b2;
        b64_path.push(b64_table[((n >> 18) & 63) as usize] as char);
        b64_path.push(b64_table[((n >> 12) & 63) as usize] as char);
        b64_path.push(if chunk.len() > 1 { b64_table[((n >> 6) & 63) as usize] as char } else { '=' });
        b64_path.push(if chunk.len() > 2 { b64_table[(n & 63) as usize] as char } else { '=' });
    }
    ev.clear();
    a_vt.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=9,t=f;{b64_path}\x1b\\").as_bytes(), &mut ev);
    let _ = std::fs::remove_file(&tmp_path);
    assert!(a_vt.images().is_empty(), "file medium must remain disabled after feed_named_probe");
    assert!(
        !ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b.ends_with(b";OK\x1b\\"))),
        "file medium must not return OK after feed_named_probe"
    );
    ev.clear();
    a_vt.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=11,t=s;AA==\x1b\\", &mut ev);
    assert!(
        !ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(b) if b.ends_with(b";EINVAL: invalid data\x1b\\"))),
        "shared-memory medium must remain disabled after feed_named_probe"
    );
}

#[test]
fn packed_row_text_cap_and_checked_image_placement_bounds() {
    use apack_proto::codec::{Reader, Writer};
    use apack_proto::types::BlobHash;

    // 1. Exact boundary unit tests for `fits_row_text`.
    assert!(fits_row_text(0, 0, 0));
    assert!(!fits_row_text(0, 1, 0));
    assert!(fits_row_text(65_534, 1, 65_535));
    assert!(!fits_row_text(65_535, 1, 65_535));
    assert!(fits_row_text(65_533, 2, 65_535));
    assert!(!fits_row_text(65_534, 2, 65_535));

    // 2. Real `GhosttyEngine` row extraction caps `PackedRow.text` at `MAX_PACKED_ROW_TEXT_BYTES`
    //    without silent glyph corruption, mid-row holes, or orphan links.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(1000, 3))).unwrap();
    let mut ev = Vec::new();
    // 1 ASCII base + 64 3-byte combining marks (`U+20D0`) = 193 bytes/cell; 339 cells = 65,427 bytes
    // (108 bytes left). Cell 339 is a styled 193-byte grapheme that hits the cap and MUST stop
    // row text emission cleanly (no space corruption, no mid-row hole, no trailing orphan link).
    let mut cluster = String::from("a");
    for _ in 0..64 {
        cluster.push('\u{20D0}');
    }
    let mut row0 = String::with_capacity(400 * cluster.len() + 256);
    for _ in 0..339 {
        row0.push_str(&cluster);
    }
    row0.push_str("\x1b[31m");
    row0.push_str(&cluster); // 340th grapheme exceeds cap while styled -> must NOT become ' '
    row0.push_str("ZZZ"); // trailing ASCII after cap -> must NOT emit past a mid-row hole
    row0.push_str("\x1b]8;;https://orphan.example\x1b\\L\x1b]8;;\x1b\\"); // orphan link past cap -> must NOT intern
    row0.push_str("\x1b[0m\r\n");

    // Row 1: exact 65,533 bytes (339 * 193 = 65,427 + 106 ASCII 'A' = 65,533, 2 bytes left),
    // followed by styled wide CJK `'中'` (3 UTF-8 bytes) -> MUST NOT turn `'中'` into a styled `' '`.
    let mut row1 = String::with_capacity(339 * cluster.len() + 256);
    for _ in 0..339 {
        row1.push_str(&cluster);
    }
    row1.push_str(&"A".repeat(106));
    row1.push_str("\x1b[32m中\x1b[0m\r\n");

    // Row 2: exact 65,535 bytes (339 * 193 = 65,427 + 108 ASCII 'B' = 65,535),
    // followed by ECH styled blanks (`BG_COLOR_PALETTE`) + hyperlinked blank -> all dropped cleanly.
    let mut row2 = String::with_capacity(339 * cluster.len() + 256);
    for _ in 0..339 {
        row2.push_str(&cluster);
    }
    row2.push_str(&"B".repeat(108));
    row2.push_str("\x1b[41m\x1b[20X\x1b[0m");

    vt.feed(row0.as_bytes(), &mut ev);
    vt.feed(row1.as_bytes(), &mut ev);
    vt.feed(row2.as_bytes(), &mut ev);

    let mut rows = Vec::new();
    vt.extract_viewport_rows(&[0, 1, 2], &mut rows);
    assert_eq!(rows.len(), 3);

    // Row 0 assertions: stopped cleanly at 339 * 193 = 65,427 bytes; no 'Z', no ' ', no orphan link.
    assert_eq!(rows[0].text.len(), 339 * 193);
    assert!(!rows[0].text.contains('Z'), "must not emit cells after cap creating a mid-row hole");
    assert!(!rows[0].text.contains(' '), "styled grapheme at cap must not degrade to space");
    assert!(rows[0].links.is_empty(), "dropped cells past cap must not intern orphan links");

    // Row 1 assertions: stopped cleanly at 65,533 bytes; styled `'中'` did NOT degrade to `' '`.
    assert_eq!(rows[1].text.len(), 65_533);
    assert!(rows[1].text.ends_with('A'));
    assert!(!rows[1].text.ends_with(' '), "styled multibyte char at cap must not degrade to space");

    // Row 2 assertions: saturated at exact 65,535 bytes; trailing styled blanks dropped.
    assert_eq!(rows[2].text.len(), apack_proto::MAX_PACKED_ROW_TEXT_BYTES);
    assert!(rows[2].text.ends_with('B'));

    for row in &rows {
        let mut w = Writer::new();
        row.encode(&mut w);
        let mut r = Reader::new(w.as_slice());
        assert_eq!(PackedRow::decode(&mut r).unwrap(), *row);
    }

    // 3. `checked_image_placement` rejects any zero dimension or source_rect overflow and clamps oversized spans.
    let blob = BlobHash([0x22; 32]);
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 0, 10], [0, 0], [10, 10], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 10, 0], [0, 0], [10, 10], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [u32::MAX, 0, 1, 10], [0, 0], [10, 10], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, u32::MAX, 10, 1], [0, 0], [10, 10], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 10, 10], [0, 0], [0, 10], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 10, 10], [0, 0], [10, 0], 2, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 10, 10], [0, 0], [10, 10], 0, 2, 0).is_none());
    assert!(checked_image_placement(blob, 1, 2, [0, 0, 10, 10], [0, 0], [10, 10], 2, 0, 0).is_none());
    let ok = checked_image_placement(blob, 5, -1, [4, 8, 120, 80], [2, 3], [240, 160], u32::MAX, 70_000, -3).unwrap();
    assert_eq!(ok.source_rect, [4, 8, 120, 80]);
    assert_eq!(ok.cell_offset, [2, 3]);
    assert_eq!(ok.pixel_size, [240, 160]);
    assert_eq!(ok.cell_span, [u16::MAX, u16::MAX]);
    assert_eq!(ok.z_index, -3);
}

#[test]
fn vt_ghostty_seams_placement_geometry_bounded_batch_ffi_guard_poison_and_sealed_probe() {
    // 1. NamedImageProbe validation rejects oversize, non-G, non-NUL payload, secondary APC/ESC, and control chars.
    assert!(NamedImageProbe::parse(b"Ga=t,t=f,i=1,z=-2,X=+1;AA==\x1b\\\x1b_".to_vec()).is_some());
    assert!(NamedImageProbe::parse(b"G;AA==\x1b\\\x1b_".to_vec()).is_some());
    assert!(NamedImageProbe::parse(b"Xa=t;AA==\x1b\\\x1b_".to_vec()).is_none());
    assert!(NamedImageProbe::parse(b"Ga=t;L2V0Yy9wYXNz\x1b\\\x1b_".to_vec()).is_none());
    assert!(NamedImageProbe::parse(b"Ga=t;L2V0Yy9wYXNz\x1b\\\x1b_Ga=t;AA==\x1b\\\x1b_".to_vec()).is_none());
    assert!(NamedImageProbe::parse(b"Ga=t, ;AA==\x1b\\\x1b_".to_vec()).is_none());
    // Exact MAX_BYTES (4096) passes; MAX_BYTES + 1 (4097) fails.
    let suffix = b";AA==\x1b\\\x1b_";
    let mut exact = Vec::with_capacity(NamedImageProbe::MAX_BYTES);
    exact.push(b'G');
    exact.extend(std::iter::repeat_n(b'a', NamedImageProbe::MAX_BYTES - 1 - suffix.len()));
    exact.extend_from_slice(suffix);
    assert_eq!(exact.len(), NamedImageProbe::MAX_BYTES);
    assert!(NamedImageProbe::parse(exact).is_some());

    let mut over = Vec::with_capacity(NamedImageProbe::MAX_BYTES + 1);
    over.push(b'G');
    over.extend(std::iter::repeat_n(b'a', NamedImageProbe::MAX_BYTES - suffix.len()));
    over.extend_from_slice(suffix);
    assert_eq!(over.len(), NamedImageProbe::MAX_BYTES + 1);
    assert!(NamedImageProbe::parse(over).is_none());

    // `resolve_drawn_pixel_size` exact boundary checks.
    assert_eq!(resolve_drawn_pixel_size(true, 23, 30, [10, 8]), [23, 30]);
    assert_eq!(resolve_drawn_pixel_size(false, 23, 30, [10, 8]), [10, 8]);
    assert_eq!(resolve_drawn_pixel_size(true, 0, 30, [10, 8]), [10, 8]);
    assert_eq!(resolve_drawn_pixel_size(true, 23, 0, [10, 8]), [10, 8]);

    // Placement & virtual-cache cap enforcement (`images_capped` and `sync_images_cache_capped`).
    let mut cap_cfg = GhosttyConfig::new(grid(20, 6));
    cap_cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut cap_vt = GhosttyEngine::new(cap_cfg).unwrap();
    let mut cap_ev = Vec::new();
    let px1 = base64_encode(&[10u8, 20, 30, 255]);
    let px2 = base64_encode(&[40u8, 50, 60, 255]);
    let px3 = base64_encode(&[70u8, 80, 90, 255]);
    cap_vt.feed(
        format!(
            "\x1b_Ga=T,f=32,s=1,v=1,i=1;{px1}\x1b\\\x1b_Ga=T,f=32,s=1,v=1,i=2;{px2}\x1b\\\x1b_Ga=T,f=32,s=1,v=1,i=3;{px3}\x1b\\"
        )
        .as_bytes(),
        &mut cap_ev,
    );
    assert_eq!(cap_vt.images().len(), 3);
    assert_eq!(cap_vt.images_capped(2).len(), 2);
    // Also exercise `resync_images_capped(2)` with 3 virtual placements + 1 non-virtual placement.
    let mut vcap_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 6))).unwrap();
    vcap_vt.feed(
        format!(
            "\x1b_Ga=T,U=1,f=32,s=1,v=1,i=1,p=1,c=1,r=1;{px1}\x1b\\\
             \x1b_Ga=T,U=1,f=32,s=1,v=1,i=2,p=2,c=1,r=1;{px2}\x1b\\\
             \x1b_Ga=T,U=1,f=32,s=1,v=1,i=3,p=3,c=1,r=1;{px3}\x1b\\"
        )
        .as_bytes(),
        &mut cap_ev,
    );
    assert_eq!(vcap_vt.resync_images_capped(2), (2, 2));
    assert_eq!(vcap_vt.images_capped(0).len(), 0);
    // 3 direct placements capped at 2 admit exactly 2 direct blobs and 0 virtual entries.
    assert_eq!(cap_vt.resync_images_capped(2), (2, 0));
    // Independent direct vs virtual placement caps: 2 virtual placements must NOT starve a direct placement!
    let mut mixed_cfg = GhosttyConfig::new(grid(20, 6));
    mixed_cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut mixed_vt = GhosttyEngine::new(mixed_cfg.clone()).unwrap();
    mixed_vt.feed(
        format!(
            "\x1b_Ga=T,U=1,f=32,s=1,v=1,i=1,p=1,c=1,r=1;{px1}\x1b\\\
             \x1b_Ga=T,U=1,f=32,s=1,v=1,i=2,p=2,c=1,r=1;{px2}\x1b\\\
             \x1b_Ga=T,f=32,s=1,v=1,i=3;{px3}\x1b\\"
        )
        .as_bytes(),
        &mut cap_ev,
    );
    assert_eq!(mixed_vt.resync_images_capped(2), (3, 2));
    assert_eq!(mixed_vt.images().len(), 1, "virtual placements must not starve direct placements");
    // Conversely, 2 direct placements must NOT starve a virtual placement (nor leave orphaned virtual entries).
    let mut mixed_vt2 = GhosttyEngine::new(mixed_cfg).unwrap();
    mixed_vt2.feed(
        format!(
            "\x1b_Ga=T,f=32,s=1,v=1,i=1;{px1}\x1b\\\
             \x1b_Ga=T,f=32,s=1,v=1,i=2;{px2}\x1b\\\
             \x1b_Ga=T,U=1,f=32,s=1,v=1,i=3,p=1,c=1,r=1;{px3}\x1b\\"
        )
        .as_bytes(),
        &mut cap_ev,
    );
    assert_eq!(mixed_vt2.resync_images_capped(2), (3, 1));
    assert_eq!(mixed_vt2.images().len(), 2);

    // 2. ffi_guard catches panics without unwinding across C FFI and returns default; check_decode_loop_outcome enforces NO_VALUE.
    assert!(ffi_guard(false, || true));
    assert!(!ffi_guard(false, || panic!("simulated panic in FFI callback")));
    assert!(check_decode_loop_outcome(true, None).is_ok());
    assert!(check_decode_loop_outcome(false, None).is_err());
    let err = GhosttyError { call: "test", code: ghostty_vt_rs_sys::Result::OUT_OF_MEMORY };
    assert_eq!(check_decode_loop_outcome(true, Some(err)).unwrap_err().code, ghostty_vt_rs_sys::Result::OUT_OF_MEMORY);

    // 3. H10 (VT): real Kitty placement extracts exact source_rect, cell_offset, drawn pixel_size, cell_span, and z_index.
    let mut cfg = GhosttyConfig::new(grid(20, 6));
    cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    let mut ev = Vec::new();
    let rgba16 = vec![0x80u8; 16 * 16 * 4];
    let cmd =
        format!("\x1b_Ga=T,f=32,s=16,v=16,i=4,x=2,y=3,w=10,h=8,X=1,Y=2,c=3,r=2,z=-5;{}\x1b\\", base64_encode(&rgba16));
    vt.feed(cmd.as_bytes(), &mut ev);
    let placements = vt.images();
    assert_eq!(placements.len(), 1);
    assert_eq!(placements[0].source_rect, [2, 3, 10, 8]);
    assert_eq!(placements[0].cell_offset, [1, 2]);
    // 3 cols * 8 px - X_OFFSET(1) = 23, 2 rows * 16 px - Y_OFFSET(2) = 30
    assert_eq!(placements[0].pixel_size, [23, 30]);
    assert_eq!(placements[0].cell_span, [3, 2]);
    assert_eq!(placements[0].z_index, -5);

    // Headless (`cell_px = 0x0`) placement falls back cleanly to non-zero source_rect dimensions for pixel_size.
    let mut h_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 6))).unwrap();
    h_vt.feed(cmd.as_bytes(), &mut ev);
    let h_placements = h_vt.images();
    assert_eq!(h_placements.len(), 1);
    assert_eq!(h_placements[0].source_rect, [2, 3, 10, 8]);
    assert_eq!(h_placements[0].pixel_size, [10, 8]);

    // 4. H5: `text_of_batched` bounds logical-line extension across batches WITHOUT injecting spurious '\n'
    //    OR stripping interior spaces at a mid-wrap batch cut, while trimming BOTH preceding and trailing
    //    unwrapped lines cleanly.
    let mut w_vt = GhosttyEngine::new(GhosttyConfig::new(grid(10, 20))).unwrap();
    let wrapped_line = "aaaaaaaaaabbbbbbbbbbccccccccccdddd      eeeeeeeeee";
    // Preceding unwrapped line (`"FIRST   "`) shares the initial batch range with `wrapped_line`;
    // batching must split before the wrapped line so `TRIM = false` never leaks onto `"FIRST   "`.
    let input = format!("FIRST   \r\n{wrapped_line}\r\nSECOND   ");
    w_vt.feed(input.as_bytes(), &mut ev);
    assert!(!w_vt.row_wraps(0));
    assert!(w_vt.row_wraps(4));
    assert!(!w_vt.row_wraps(5));
    let meta = w_vt.meta();
    let full_span = CellSpan {
        start: CellPos { line: 0, col: 0 },
        end: CellPos { line: meta.total_lines() - 1, col: meta.size.cols.get() - 1 },
    };
    let extracted = w_vt.text_of_batched(full_span, 10_000, 2);
    assert_eq!(extracted, format!("FIRST\n{wrapped_line}\nSECOND"));
    // Even a caller span ending mid-wrap (row 4 = `"dddd      "`) MUST still trim preceding `"FIRST   "`
    // while preserving the interior spaces at the end of row 4!
    let mid_wrap_span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 4, col: 9 } };
    assert_eq!(w_vt.text_of(mid_wrap_span, 10_000), "FIRST\naaaaaaaaaabbbbbbbbbbccccccccccdddd      ");

    // 5. Poison-tolerant ImageStore mutex recovery: a poisoned shared ImageStore must never panic GhosttyEngine!
    let poisoned = Arc::new(Mutex::new(ImageStore::default()));
    let p_clone = Arc::clone(&poisoned);
    let _ = std::thread::spawn(move || {
        let _g = p_clone.lock().unwrap();
        panic!("poison ImageStore mutex");
    })
    .join();
    assert!(poisoned.is_poisoned());
    let mut p_cfg = GhosttyConfig::new(grid(20, 6));
    p_cfg.cell_px = CellPx { width: 8, height: 16 };
    p_cfg.image_store = Some(Arc::clone(&poisoned));
    let mut p_vt = GhosttyEngine::new(p_cfg).unwrap();
    p_vt.feed(cmd.as_bytes(), &mut ev);
    assert_eq!(p_vt.images().len(), 1);
    assert!(p_vt.rehydrate_image_blob(p_vt.images()[0].blob));

    // 6. Empty OSC 52 clipboard write (`contents_len == 0` / empty payload) does not panic/UB.
    ev.clear();
    p_vt.feed(b"\x1b]52;c;\x07", &mut ev);

    // 7. ImageStore::get_blob (including LRU recency refresh!) & GhosttyEngine::ensure_min_epoch coverage.
    let b1_raw = crate::encode_png_rgba(2, 2, &[10u8; 16]).unwrap();
    let b2_raw = crate::encode_png_rgba(2, 2, &[20u8; 16]).unwrap();
    let b3_raw = crate::encode_png_rgba(2, 2, &[30u8; 16]).unwrap();
    let ov = crate::image_store::IMAGE_STORE_ENTRY_OVERHEAD;
    let cap = (b1_raw.len() + ov) + (b2_raw.len() + ov);
    let mut store = ImageStore::new(cap);
    let h1 = store.insert_encoded(ImageEncoding::Png, b1_raw.clone()).expect("insert h1");
    let h2 = store.insert_encoded(ImageEncoding::Png, b2_raw).expect("insert h2");
    // Touch h1, then touch h2 via get_blob: h2 is most-recent ONLY if each get_blob strictly advances `clock`!
    let (enc, blob_bytes) = store.get_blob(h1).expect("get_blob h1");
    assert_eq!(enc, ImageEncoding::Png);
    assert_eq!(blob_bytes, b1_raw);
    assert!(store.get_blob(h2).is_some());
    let _h3 = store.insert_encoded(ImageEncoding::Png, b3_raw).expect("insert h3");
    assert!(store.get_blob(h2).is_some(), "most recently get_blob-touched h2 must survive LRU eviction");
    assert!(store.get_blob(h1).is_none(), "older h1 must be evicted before h2");
    assert!(store.get_blob(apack_proto::types::BlobHash([0xAB; 32])).is_none());

    let e0 = p_vt.meta().epoch;
    p_vt.ensure_min_epoch(e0);
    assert_eq!(p_vt.meta().epoch, e0);
    p_vt.ensure_min_epoch(e0 + 5);
    assert_eq!(p_vt.meta().epoch, e0 + 5);
    p_vt.ensure_min_epoch(e0 + 2);
    assert_eq!(p_vt.meta().epoch, e0 + 5);

    // 8. `GhosttyEngine::active_image_blobs` returns deduplicated live blobs (including duplicates & virtual U=1).
    let dup_png = crate::encode_png_rgba(1, 1, &[99, 88, 77, 255]).unwrap();
    let dup_b64 = base64_encode(&dup_png);
    let mut blob_vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 6))).unwrap();
    let mut b_ev = Vec::new();
    blob_vt.feed(format!("\x1b_Ga=T,f=100,i=51,q=2;{dup_b64}\x1b\\").as_bytes(), &mut b_ev);
    blob_vt.feed(format!("\x1b_Ga=T,U=1,f=100,i=52,p=1,c=1,r=1,q=2;{dup_b64}\x1b\\").as_bytes(), &mut b_ev);
    let active_blobs = blob_vt.active_image_blobs();
    assert_eq!(active_blobs.len(), 1, "identical blobs across direct + virtual images must be deduplicated");
    assert_eq!(active_blobs[0], crate::image_store::hash_bytes(&dup_png));
}

#[test]
fn pr114_round2_scrollback_caps_resize_rollback_and_history_budget() {
    use crate::engine::{cols_aware_batch_rows, commit_resize_state};
    use ghostty_vt_rs_sys as sys;

    // 1. B1: Per-session scrollback byte cap is 256 MiB and
    //    `GhosttyEngine::new` clamps oversized `scrollback_lines` cleanly.
    assert_eq!(crate::SCROLLBACK_MAX_BYTES, 256 << 20);
    let mut big_cfg = GhosttyConfig::new(grid(80, 10));
    big_cfg.scrollback_lines = usize::MAX;
    let mut vt = GhosttyEngine::new(big_cfg).unwrap();
    let mut ev = Vec::new();
    for i in 0..30u32 {
        vt.feed(format!("history-line-{i:02}-payload\r\n").as_bytes(), &mut ev);
    }
    let meta = vt.meta();
    assert!(meta.scrollback_lines >= 20);

    // 2. Budget-aware `extract_history_rows`: always returns at least 1 row even with `max_bytes = 1`,
    //    stops strictly within `max_bytes`, and returns all requested rows when budget permits.
    //    It answers `true` exactly when it stopped for the budget with a row left unextracted.
    let mut all_hist = Vec::new();
    assert!(!vt.extract_history_rows(0, 10, usize::MAX, &mut all_hist));
    assert_eq!(all_hist.len(), 10);

    let mut min_one = Vec::new();
    assert!(vt.extract_history_rows(0, 10, 1, &mut min_one));
    assert_eq!(min_one.len(), 1, "tight budget must still return first row");

    let total = meta.first_active_line + u64::from(meta.size.rows.get());
    let mut past_end = Vec::new();
    assert!(
        !vt.extract_history_rows(total - 2, 10, usize::MAX, &mut past_end),
        "running out of lines is not truncation"
    );
    assert_eq!(past_end.len(), 2);

    let mut w0 = apack_proto::codec::Writer::new();
    all_hist[0].encode(&mut w0);
    let r0 = w0.as_slice().len();
    let mut w1 = apack_proto::codec::Writer::new();
    all_hist[1].encode(&mut w1);
    let r1 = w1.as_slice().len();
    let mut exact_two = Vec::new();
    assert!(vt.extract_history_rows(0, 10, 32 + r0 + r1, &mut exact_two));
    assert_eq!(exact_two.len(), 2, "exact 2-row budget must emit 2 rows");
    let mut just_two = Vec::new();
    assert!(!vt.extract_history_rows(0, 2, 32 + r0 + r1, &mut just_two), "a range that fits exactly is not truncated");
    assert_eq!(just_two.len(), 2);
    let mut under_two = Vec::new();
    assert!(vt.extract_history_rows(0, 10, 32 + r0 + r1 - 1, &mut under_two));
    assert_eq!(under_two.len(), 1, "1 byte under 2-row budget must stop at 1 row");

    // 3. M11: `commit_resize_state` commits only on SUCCESS and rolls back on failure.
    let next_sz = grid(120, 40);
    let next_px = CellPx { width: 9, height: 18 };
    assert_eq!(commit_resize_state(sys::Result::SUCCESS, next_sz, next_px), Some((next_sz, next_px)));
    assert_eq!(commit_resize_state(sys::Result::OUT_OF_MEMORY, next_sz, next_px), None);
    assert_eq!(commit_resize_state(sys::Result::INVALID_VALUE, next_sz, next_px), None);

    // 4. `cols_aware_batch_rows` bounds wide terminals inversely by column width.
    assert_eq!(cols_aware_batch_rows(80, 64), 64);
    assert_eq!(cols_aware_batch_rows(80, 256), 64);
    assert_eq!(cols_aware_batch_rows(80, 2), 2);
    assert_eq!(cols_aware_batch_rows(80, 0), 1);
    assert_eq!(cols_aware_batch_rows(1_000, 256), 5);
    assert_eq!(cols_aware_batch_rows(1_000, 2), 2);
    assert_eq!(cols_aware_batch_rows(0, 64), 64);
}

#[test]
fn pr114_round3_deccolm_reconcile_row_col_bounds_and_event_coalescing() {
    use crate::engine::{clamp_row_cols, coalesce_feed_events, resolve_reconciled_size};
    use ghostty_vt_rs_sys as sys;

    // 1. B1: Hostile DECCOLM 80-col shrink on a wide (120x24) terminal with styled/grapheme/linked
    //    row + scrollback + mode 2048 must NOT OOB-read, must restore broker-authoritative 120x24,
    //    bump epoch, preserve scrollback-relative first_active_line, and not leak mode-2048 replies.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(120, 24))).unwrap();
    let mut ev = Vec::new();
    for i in 0..35u32 {
        vt.feed(
            format!("sb-{i:02} \x1b[31mstyled\x1b[0m \x1b]8;;https://example.com\x07link\x1b]8;;\x07 e\u{0301}\r\n")
                .as_bytes(),
            &mut ev,
        );
    }
    vt.feed(b"\x1b[?2048h", &mut ev);
    let epoch_before = vt.meta().epoch;
    ev.clear();
    vt.feed(b"\x1b[?40;3hafter-deccolm", &mut ev);
    assert_eq!(vt.meta().size, grid(120, 24));
    assert_eq!(vt.live_cols_rows(), (120, 24));
    assert!(vt.meta().epoch > epoch_before, "DECCOLM reconciliation must bump epoch");
    assert!(ev.iter().any(|e| matches!(e, VtEvent::EpochChanged)));
    let meta = vt.meta();
    assert_eq!(meta.first_active_line, meta.scrollback_lines);

    // Ensure no leaked mode-2048 DeviceResponse arrives on the next unrelated feed.
    ev.clear();
    vt.feed(b"ok", &mut ev);
    assert!(!ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(_))));

    // Extract viewport, history, and rect across the full 120-column width safely.
    let mut rows = Vec::new();
    vt.extract_viewport_rows(&(0..24).collect::<Vec<_>>(), &mut rows);
    assert_eq!(rows.len(), 24);
    let mut hist = Vec::new();
    let oldest = meta.first_active_line.saturating_sub(meta.scrollback_lines);
    vt.extract_history_rows(oldest, 5, apack_proto::MAX_FRAME_PAYLOAD, &mut hist);
    assert!(!hist.is_empty());
    let rect = vt.text_of_rect(
        CellSpan {
            start: CellPos { line: meta.first_active_line, col: 0 },
            end: CellPos { line: meta.first_active_line, col: 119 },
        },
        4096,
    );
    assert!(rect.contains("after-deccolm"));
    let exact_rect = vt.text_of_rect(
        CellSpan {
            start: CellPos { line: meta.first_active_line, col: 0 },
            end: CellPos { line: meta.first_active_line, col: 4 },
        },
        4096,
    );
    assert_eq!(exact_rect, "after");

    // DECCOLM in alt-screen keeps `first_active_line == 0` and restores 120x24.
    ev.clear();
    vt.feed(b"\x1b[?1049h\x1b[?40h\x1b[?3l", &mut ev);
    assert_eq!(vt.meta().size, grid(120, 24));
    assert_eq!(vt.live_cols_rows(), (120, 24));
    assert_eq!(vt.meta().first_active_line, 0);

    // Cross-chunk DEC mode 2026 + DECCOLM must emit `SyncOutput(false)` while suppressing mode-2048 replies.
    ev.clear();
    vt.feed(b"\x1b[?2026h", &mut ev);
    assert!(ev.contains(&VtEvent::SyncOutput(true)));
    ev.clear();
    vt.feed(b"\x1b[?40;3h", &mut ev);
    assert!(ev.contains(&VtEvent::SyncOutput(false)), "cross-chunk DECCOLM must release SyncOutput(false)");
    assert!(!ev.iter().any(|e| matches!(e, VtEvent::DeviceResponse(_))));

    // Same-slice DEC mode 2026 + DECCOLM must emit `SyncOutput(false)` AFTER `SyncOutput(true)`.
    ev.clear();
    vt.feed(b"\x1b[?2026h\x1b[?40;3h", &mut ev);
    let syncs: Vec<bool> = ev
        .iter()
        .filter_map(|e| match e {
            VtEvent::SyncOutput(v) => Some(*v),
            _ => None,
        })
        .collect();
    assert_eq!(syncs, vec![true, false], "same-chunk DECCOLM must release SyncOutput(false) after true");

    // 2. B1 grow direction: DECCOLM 132-col on a narrow (40x24) terminal restores 40x24 so
    //    subsequent `vt.resize(40x24, ...)` never hits a stale-size no-op.
    let mut narrow = GhosttyEngine::new(GhosttyConfig::new(grid(40, 24))).unwrap();
    ev.clear();
    narrow.feed(b"\x1b[?40;3hwide?", &mut ev);
    assert_eq!(narrow.meta().size, grid(40, 24));
    assert_eq!(narrow.live_cols_rows(), (40, 24));
    assert!(narrow.resize(grid(40, 24), CellPx::default(), &mut ev));
    assert_eq!(narrow.live_cols_rows(), (40, 24));

    // 3. `resolve_reconciled_size`, `clamp_row_cols`, and `safe_row_col_limit` bounds.
    let desired = grid(120, 24);
    assert_eq!(resolve_reconciled_size(sys::Result::SUCCESS, desired, 80, 20), desired);
    assert_eq!(resolve_reconciled_size(sys::Result::OUT_OF_MEMORY, desired, 80, 20), grid(80, 20));
    assert_eq!(resolve_reconciled_size(sys::Result::OUT_OF_MEMORY, desired, 0, 0), desired);

    assert_eq!(clamp_row_cols(0, |_| true), 0);
    let mut fast_probes = 0usize;
    assert_eq!(
        clamp_row_cols(120, |x| {
            fast_probes += 1;
            x < 120
        }),
        120
    );
    assert_eq!(fast_probes, 1, "full-width row must take O(1) single-probe fast path");
    assert_eq!(clamp_row_cols(120, |x| x < 80), 80);
    assert_eq!(clamp_row_cols(120, |x| x < 1), 1);
    assert_eq!(clamp_row_cols(120, |_| false), 0);
    assert_eq!(vt.safe_active_row_cols(0, 200), 120);
    assert_eq!(vt.safe_active_row_cols(0, 50), 50);

    // 4. L3: `coalesce_feed_events` coalesces non-adjacent interleaved Title/Progress/Bell floods
    //    while preserving marks/epochs/replies.
    use apack_proto::types::ProgressState;
    let raw = vec![
        VtEvent::Title("t1".to_owned()),
        VtEvent::Progress { state: ProgressState::Running, percent: Some(10) },
        VtEvent::Bell,
        VtEvent::Title("t2".to_owned()),
        VtEvent::EpochChanged,
        VtEvent::Progress { state: ProgressState::Running, percent: Some(50) },
        VtEvent::Bell,
        VtEvent::Title("t3".to_owned()),
        VtEvent::Progress { state: ProgressState::None, percent: None },
    ];
    let mut coalesced = Vec::new();
    coalesce_feed_events(raw, &mut coalesced);
    assert_eq!(
        coalesced,
        vec![
            VtEvent::Bell,
            VtEvent::EpochChanged,
            VtEvent::Title("t3".to_owned()),
            VtEvent::Progress { state: ProgressState::None, percent: None },
        ]
    );

    // 5. M7: Same-width 132x24 DECCOLM (`size_diverged == false`) and round-trip DECCOLM clear DEC
    //    mode 2026 silently inside `libghostty-vt`; `GhosttyEngine` must still emit `SyncOutput(false)`.
    let mut vt132 = GhosttyEngine::new(GhosttyConfig::new(grid(132, 24))).unwrap();
    let mut ev132 = Vec::new();
    vt132.feed(b"\x1b[?2026h\x1b[?40;3h", &mut ev132);
    assert!(ev132.contains(&VtEvent::SyncOutput(true)), "mode 2026h must emit SyncOutput(true): {ev132:?}");
    assert_eq!(
        ev132.iter().filter(|e| **e == VtEvent::SyncOutput(false)).count(),
        1,
        "same-width 132-col DECCOLM must release mode 2026 with exactly one SyncOutput(false): {ev132:?}"
    );
    // Round-trip DECCOLM on 80x24: hold in slice 1, compound DECCOLM in slice 2.
    let mut vt80 = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev80 = Vec::new();
    vt80.feed(b"\x1b[?2026h", &mut ev80);
    assert_eq!(ev80, vec![VtEvent::SyncOutput(true)]);
    ev80.clear();
    vt80.feed(b"\x1b[?40;3h\x1b[?3l", &mut ev80);
    assert!(ev80.contains(&VtEvent::SyncOutput(false)), "round-trip DECCOLM must emit SyncOutput(false): {ev80:?}");
    // Explicit resize while mode 2026 is held must also emit SyncOutput(false), and restore_snapshot
    // must sync `sync_output_held` from the restored handle so a pre-restore hold cannot leak across
    // snapshot restore and emit a spurious SyncOutput(false) on the next plain feed.
    let snap_clean = vt80.export_snapshot(64 * 1024).expect("export clean snapshot");
    ev80.clear();
    vt80.feed(b"\x1b[?2026h", &mut ev80);
    ev80.clear();
    assert!(vt80.resize(grid(90, 24), CellPx::default(), &mut ev80));
    assert!(
        ev80.contains(&VtEvent::SyncOutput(false)),
        "explicit resize clearing mode 2026 must emit SyncOutput(false)"
    );
    // Resizing when mode 2026 is NOT held must NOT emit a spurious SyncOutput(false).
    ev80.clear();
    assert!(vt80.resize(grid(92, 24), CellPx::default(), &mut ev80));
    assert!(
        !ev80.contains(&VtEvent::SyncOutput(false)),
        "resize while mode 2026 is not held must not emit spurious SyncOutput(false): {ev80:?}"
    );
    // Arm mode 2026h again, then restore `snap_clean` (where mode 2026 is false).
    ev80.clear();
    vt80.feed(b"\x1b[?2026h", &mut ev80);
    vt80.restore_snapshot(&snap_clean).expect("restore snapshot");
    ev80.clear();
    vt80.feed(b"hello", &mut ev80);
    assert!(
        !ev80.contains(&VtEvent::SyncOutput(false)),
        "restore_snapshot must resync sync_output_held to false so plain feed emits no spurious SyncOutput(false): {ev80:?}"
    );

    // 6. L9: Out-of-range `text_of_rect` and `text_of_batched` spans clamp cleanly to `[oldest, total)`
    //    without emitting spurious blank newlines.
    let mut vt_clamp = GhosttyEngine::new(GhosttyConfig::new(grid(20, 4))).unwrap();
    let mut ev_clamp = Vec::new();
    vt_clamp.feed(b"row0\r\nrow1\r\nrow2\r\nrow3", &mut ev_clamp);
    let fully_oob = CellSpan { start: CellPos { line: 100, col: 0 }, end: CellPos { line: 105, col: 10 } };
    assert_eq!(vt_clamp.text_of_rect(fully_oob, 1024), "");
    assert_eq!(vt_clamp.text_of_batched(fully_oob, 1024, 64), "");
    let partial_oob = CellSpan { start: CellPos { line: 2, col: 1 }, end: CellPos { line: 10, col: 3 } };
    assert_eq!(vt_clamp.text_of_rect(partial_oob, 1024), "ow2\now3");
    assert_eq!(vt_clamp.text_of_batched(partial_oob, 1024, 64), "ow2\nrow3");
    let oob_cols = CellSpan { start: CellPos { line: 0, col: 25 }, end: CellPos { line: 3, col: 30 } };
    assert_eq!(vt_clamp.text_of_rect(oob_cols, 1024), "");
    assert_eq!(vt_clamp.text_of_batched(oob_cols, 1024, 64), "row1\nrow2\nrow3");
    let inverted_same_line = CellSpan { start: CellPos { line: 0, col: 3 }, end: CellPos { line: 0, col: 1 } };
    assert_eq!(vt_clamp.text_of_batched(inverted_same_line, 1024, 64), "");
    let single_cell = CellSpan { start: CellPos { line: 0, col: 1 }, end: CellPos { line: 0, col: 1 } };
    assert_eq!(vt_clamp.text_of_batched(single_cell, 1024, 64), "o");
    let clamped_same_line = CellSpan { start: CellPos { line: 0, col: 1 }, end: CellPos { line: 0, col: 99 } };
    assert_eq!(vt_clamp.text_of_batched(clamped_same_line, 1024, 64), "ow0");
    let single_col = CellSpan { start: CellPos { line: 0, col: 1 }, end: CellPos { line: 1, col: 1 } };
    assert_eq!(vt_clamp.text_of_rect(single_col, 1024), "o\no");

    // Round-6 L3: 4-col grid where col 3 holds non-space '0' — strictly right-of-grid and inverted
    // OOB spans must NEVER pull in col 3.
    let mut vt_narrow = GhosttyEngine::new(GhosttyConfig::new(grid(4, 2))).unwrap();
    vt_narrow.feed(b"row0\r\nrow1", &mut ev_clamp);
    assert_eq!(
        vt_narrow.text_of_batched(
            CellSpan { start: CellPos { line: 0, col: 25 }, end: CellPos { line: 0, col: 30 } },
            1024,
            64
        ),
        ""
    );
    assert_eq!(
        vt_narrow.text_of_batched(
            CellSpan { start: CellPos { line: 0, col: 30 }, end: CellPos { line: 0, col: 25 } },
            1024,
            64
        ),
        ""
    );
    assert_eq!(
        vt_narrow.text_of_batched(
            CellSpan { start: CellPos { line: 0, col: 25 }, end: CellPos { line: 1, col: 3 } },
            1024,
            64
        ),
        "row1"
    );
}

fn screen_text(vt: &GhosttyEngine) -> String {
    let meta = vt.meta();
    let span = CellSpan {
        start: CellPos { line: meta.first_active_line, col: 0 },
        end: CellPos {
            line: meta.first_active_line + u64::from(meta.size.rows.get()) - 1,
            col: meta.size.cols.get() - 1,
        },
    };
    vt.text_of(span, 1 << 16)
}

/// Audit B3: `feed_paced` takes each slice's size from `pace`, tells it what the slice before
/// took, stops where `pace` answers `0`, and leaves the terminal as one whole feed would.
#[test]
fn audit_b3_feed_paced_slices_as_told_and_stops_where_told() {
    let bytes = b"hello \x1b]2;title\x07world\r\nsecond line";
    let mut whole = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut evs = Vec::new();
    whole.feed(bytes, &mut evs);

    // Slices of 4: an OSC end cuts one short.
    let mut paced = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut told = Vec::new();
    let mut evs = Vec::new();
    let (consumed, apc) = paced.feed_paced(bytes, false, &mut evs, &mut |fed| {
        told.push(fed);
        4
    });
    assert_eq!((consumed, apc), (bytes.len(), false));
    assert_eq!(told[0], 0, "the first slice is asked for with nothing fed");
    assert!(told[1..].iter().all(|&n| (1..=4).contains(&n)), "{told:?}");
    assert_eq!(told[1..].iter().sum::<usize>(), bytes.len(), "the last call reports the last slice: {told:?}");
    assert!(told[1..].contains(&2), "the OSC end (`\\x07` at byte 18) cut a slice short: {told:?}");
    assert!(evs.iter().any(|e| matches!(e, VtEvent::Title(t) if t == "title")));
    assert_eq!(screen_text(&paced), screen_text(&whole));

    // Answering 0 stops the feed; the rest can be fed later.
    let mut stopped = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut calls = 0;
    let (consumed, _) = stopped.feed_paced(bytes, false, &mut Vec::new(), &mut |_| {
        calls += 1;
        if calls <= 2 { 3 } else { 0 }
    });
    assert_eq!(consumed, 6, "two slices of 3, then stopped");
    let (zero, _) = stopped.feed_paced(&bytes[consumed..], false, &mut Vec::new(), &mut |_| 0);
    assert_eq!(zero, 0);
    let (rest, _) = stopped.feed_paced(&bytes[consumed..], false, &mut Vec::new(), &mut |_| usize::MAX);
    assert_eq!(consumed + rest, bytes.len());
    assert_eq!(screen_text(&stopped), screen_text(&whole));

    // With `stop_on_apc`, the feed ends having entered the APC.
    let mut apc_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let with_apc = b"ab\x1b_Gi=1;AAAA\x1b\\cd";
    let (consumed, entered) = apc_vt.feed_paced(with_apc, true, &mut Vec::new(), &mut |_| 1);
    assert_eq!((consumed, entered), (4, true), "stops right after the APC introducer");
}

/// Audit B3: a slice holds at most two `ESC` bytes however large `pace` lets it be, so cheap
/// output cannot make room for a slice of hundreds of costly sequences (`DECCOLM`), and where the
/// slices are cut leaves the terminal as one whole feed would.
#[test]
fn audit_b3_a_slice_holds_at_most_two_escapes() {
    assert_eq!(MAX_FEED_SLICE_ESCAPES, 2);
    assert_eq!(feed_slice_len(b"", true), 0);
    assert_eq!(feed_slice_len(b"plain text", true), 10);
    assert_eq!(feed_slice_len(b"\x1b\x1b", true), 2, "two is one slice");
    assert_eq!(feed_slice_len(b"\x1b\x1b\x1b", true), 2, "the third starts the next");
    assert_eq!(feed_slice_len(b"a\x1b[1mb\x1b[0mc\x1b[2md", true), 11);
    assert_eq!(feed_slice_len(b"\x9b?3h\x9b?3h\x9b?3h\x9b?3h\x9b?3h", true), 20, "an 8-bit CSI at ground is text");
    assert_eq!(feed_slice_len(b"?\x1b[1m\x1b[0m", true), 9, "'?' before first ESC must not trigger private cap");
    assert_eq!(feed_slice_len(b"\x1b[?40;3h\x1b[?3;40l", true), 8, "private CSI ends before second ESC");
    assert_eq!(feed_slice_len(b"[?40;3h\x1b[?3;40l", false), 7, "off-ground slice ends before next ESC");
    assert_eq!(feed_slice_len(b"\x1b[?3l", false), 5, "off-ground slice starting with ESC consumes it");

    let mut bytes = vec![b'a'; 4000];
    for _ in 0..50 {
        bytes.extend_from_slice(b"\x1b[?40h\x1b[?3h\x1b[?3l");
    }
    bytes.extend_from_slice(b"\x1b[1mbold\x1b[0m done");
    let mut whole = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    whole.feed(&bytes, &mut Vec::new());

    let mut paced = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut told = Vec::new();
    let (consumed, _) = paced.feed_paced(&bytes, false, &mut Vec::new(), &mut |fed| {
        told.push(fed);
        usize::MAX
    });
    assert_eq!(consumed, bytes.len());
    let mut at = 0;
    for &n in &told[1..] {
        let escapes = bytes[at..at + n].iter().filter(|&&b| b == 0x1b).count();
        assert!(escapes <= MAX_FEED_SLICE_ESCAPES, "a slice of {n} bytes at {at} holds {escapes}");
        at += n;
    }
    assert_eq!(at, bytes.len());
    assert!(told[1..].len() >= 150 / MAX_FEED_SLICE_ESCAPES, "{} slices", told.len() - 1);
    assert_eq!(screen_text(&paced), screen_text(&whole));
}

fn kitty_px(rgba: [u8; 4]) -> String {
    base64_encode(&rgba)
}

/// Feeds `output` and returns whether the engine then said its images changed, and where each starts.
fn images_after(vt: &mut GhosttyEngine, output: &str) -> (bool, Vec<(u64, i32)>) {
    let before = vt.generations().images;
    vt.feed(output.as_bytes(), &mut Vec::new());
    (vt.generations().images != before, vt.images().iter().map(|image| (image.line, image.col)).collect())
}

/// An 8-row engine with 8x16 cells.
fn image_engine() -> GhosttyEngine {
    let mut cfg = GhosttyConfig::new(grid(20, 8));
    cfg.cell_px = CellPx { width: 8, height: 16 };
    GhosttyEngine::new(cfg).unwrap()
}

/// Sends image 1, which each screen keeps its own of, and places it at the cursor, which stays there.
const PLACE: &str = "\x1b_Ga=T,f=32,s=1,v=1,i=1,p=1,c=2,r=2,q=2,C=1;CQkJCQ==\x1b\\";

/// A view reads the images again only when told that they changed, so a program that moves them must say so,
/// and output that scrolls them into the history, on the lines they have, must not.
#[test]
fn images_change_when_their_lines_do() {
    let mut vt = image_engine();
    assert_eq!(images_after(&mut vt, &format!("\x1b[?1049h\x1b[4;3H{PLACE}")), (true, vec![(3, 2)]));
    assert_eq!(images_after(&mut vt, "\x1b[8;1Hx"), (false, vec![(3, 2)]));
    assert_eq!(images_after(&mut vt, "\n"), (true, vec![(2, 2)]), "the alternate screen scrolls");
    assert_eq!(images_after(&mut vt, "\n\n"), (true, vec![(0, 2)]));

    // Scrolling only the rows above it puts them in the history: it stays in its row, a line further down.
    const SCROLL_ABOVE: &str = "\x1b[1;2r\x1b[2;1H\n\x1b[r\x1b[8;1H";
    let mut vt = image_engine();
    assert_eq!(images_after(&mut vt, &format!("\x1b[4;1H{PLACE}")), (true, vec![(3, 0)]));
    assert_eq!(images_after(&mut vt, SCROLL_ABOVE), (true, vec![(4, 0)]));
    // The whole screen scrolling leaves every line its number, on the screen and in the history.
    assert_eq!(images_after(&mut vt, "\n"), (false, vec![(4, 0)]));
    assert_eq!(images_after(&mut vt, "\n\n"), (false, vec![(4, 0)]));
    assert_eq!(vt.meta().first_active_line, 4);
    let reads = vt.image_cell_reads();
    assert_eq!(images_after(&mut vt, "\n"), (false, vec![(4, 0)]));
    assert_eq!(vt.image_cell_reads(), reads + 1, "the first row is on the screen");
    for _ in 0..20 {
        assert_eq!(images_after(&mut vt, "x\r\n"), (false, vec![(4, 0)]));
    }
    assert_eq!(vt.image_cell_reads(), reads + 1, "images in the history cost nothing");

    // A taller grid takes lines back from the history, and with them an image that output can move again.
    assert!(vt.resize(grid(20, 60), CellPx { width: 8, height: 16 }, &mut Vec::new()));
    assert_eq!((vt.meta().first_active_line, vt.images()[0].line), (0, 4));
    assert_eq!(images_after(&mut vt, SCROLL_ABOVE), (true, vec![(5, 0)]));
}

/// Whatever output moves an image, on either screen and with any scroll region, the engine says so.
#[test]
fn no_output_moves_an_image_unsaid() {
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    let mut moved = 0;
    for _ in 0..300 {
        let mut vt = image_engine();
        let mut fed = Vec::new();
        for _ in 0..40 {
            let mut pick = |n: u64| xorshift(&mut seed) % n;
            let (row, rows, col) = (pick(8) + 1, pick(8) + 1, pick(20) + 1);
            let output = match pick(18) {
                0 | 1 => String::from("\n\n"),
                2 => String::from("\x1bM"),
                3 => format!("\x1b[{rows}S"),
                4 => format!("\x1b[{rows}T"),
                5 => format!("\x1b[{};{}r", row.min(rows), row.max(rows)),
                6 => String::from("\x1b[r"),
                7 => format!("\x1b[{rows}L"),
                8 => format!("\x1b[{rows}M"),
                9 | 10 => format!("\x1b[{row};{col}H"),
                11 => String::from("\x1b[?1049h"),
                12 => String::from("\x1b[?1049l"),
                13 | 14 => String::from(PLACE),
                15 => format!("\x1b_Ga=p,i=1,p=2,P=1,Q=1,H={},V={},c=2,r=2,q=2\x1b\\", col as i64 - 10, row as i64 - 4),
                16 => String::from("\x1b[2J"),
                _ => "wrapped ".repeat(rows as usize),
            };
            let (epoch, before) = (vt.meta().epoch, images_after(&mut vt, "").1);
            let (said, after) = images_after(&mut vt, &output);
            fed.push(output);
            if vt.meta().epoch == epoch && before != after {
                moved += 1;
                assert!(said, "{before:?} became {after:?} after {fed:?}");
            }
        }
    }
    assert!(moved > 500, "only {moved} moves");
}

/// A placement relative to another stands where its parent and its offsets put it, wherever that is, and goes
/// where the parent goes.
#[test]
fn a_relative_placement_stands_by_its_parent() {
    let relative = |p: u32, parent: u32, h: i32, v: i32| {
        format!("\x1b_Ga=p,i=1,p={p},P=1,Q={parent},H={h},V={v},c=2,r=2,q=2\x1b\\")
    };
    for (h, v) in [(1, 1), (0, 0), (-2, -3), (-5, 0), (-3, -1), (30, 0), (0, 10)] {
        let mut vt = image_engine();
        let (_, mut cells) = images_after(&mut vt, &format!("\x1b[4;3H{PLACE}{}\x1b[8;1H", relative(2, 1, h, v)));
        cells.sort_unstable();
        let mut want = vec![(3, 2), (3u64.checked_add_signed(v.into()).unwrap(), 2 + h)];
        want.sort_unstable();
        assert_eq!(cells, want, "H={h},V={v}");
        // Scrolled into the history and out of view, both keep their lines.
        let (said, mut cells) = images_after(&mut vt, &"\n".repeat(40));
        cells.sort_unstable();
        assert_eq!((said, cells), (false, want), "H={h},V={v} in the history");
    }

    // One relative to that one, and all of them following the first.
    let mut vt = image_engine();
    let family = format!("\x1b[?1049h\x1b[4;3H{PLACE}{}{}\x1b[8;1H", relative(2, 1, 1, 1), relative(3, 2, 2, 1));
    let sorted = |(said, mut cells): (bool, Vec<(u64, i32)>)| {
        cells.sort_unstable();
        (said, cells)
    };
    assert_eq!(sorted(images_after(&mut vt, &family)), (true, vec![(3, 2), (4, 3), (5, 5)]));
    assert_eq!(sorted(images_after(&mut vt, "\n")), (true, vec![(2, 2), (3, 3), (4, 5)]));

    // There is no line above the first of the alternate screen for one to start on.
    let mut vt = image_engine();
    let above = format!("\x1b[?1049h\x1b[1;1H{PLACE}{}", relative(2, 1, 0, -1));
    assert_eq!(images_after(&mut vt, &above), (true, vec![(0, 0)]));
}

/// The library gives no place for a placement relative to a virtual one, so it is not listed at all, wherever
/// the placeholders are, instead of at the first cell.
#[test]
fn a_placement_relative_to_a_virtual_one_is_never_listed() {
    let mut vt = image_engine();
    let virtual_parent = "\x1b_Ga=T,U=1,f=32,s=1,v=1,i=1,p=1,c=2,r=2,q=2;CQkJCQ==\x1b\\";
    let child = "\x1b_Ga=p,i=1,p=2,P=1,Q=1,H=1,V=1,c=2,r=2,q=2\x1b\\";
    let grandchild = "\x1b_Ga=p,i=1,p=3,P=1,Q=2,H=1,V=1,c=2,r=2,q=2\x1b\\";
    let placeholders = "\x1b[4;3H\x1b[38;5;1m\u{10eeee}\u{0305}\u{0305}\u{10eeee}\u{0305}\u{030d}\x1b[m";
    vt.feed(format!("{virtual_parent}{child}{grandchild}{placeholders}").as_bytes(), &mut Vec::new());
    assert_eq!(vt.active_image_blobs().len(), 1);
    assert_eq!(vt.images(), []);
    for _ in 0..12 {
        assert_eq!(images_after(&mut vt, "\x1b[8;1H\n"), (false, vec![]));
    }
}

/// Audit B2 (`b_placements_quadratic`): however a program sends them, the active screen keeps at
/// most `MAX_IMAGE_PLACEMENTS` Kitty placements, so the library's own per-placement work stays
/// bounded; the placements cut are the flooding image's, not another image's.
#[test]
fn audit_b2_kitty_placements_are_capped_whatever_the_feed() {
    let cap = crate::MAX_IMAGE_PLACEMENTS;
    let flood = |vt: &mut GhosttyEngine, from: usize, to: usize, per_feed: usize| {
        let mut ev = Vec::new();
        let cmds: Vec<String> = (from..to).map(|k| format!("\x1b_Ga=p,i=1,p={k},q=2,C=1\x1b\\")).collect();
        for chunk in cmds.chunks(per_feed) {
            vt.feed(chunk.concat().as_bytes(), &mut ev);
        }
    };
    // Every feed ends inside the ST of a command (off ground): deletion waits for ground, which
    // the next feed reaches after one byte.
    let mut split = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    split.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{}\x1b", kitty_px([7, 7, 7, 255])).as_bytes(), &mut ev);
    for k in 1..=(cap + 500) {
        split.feed(format!("\\\x1b_Ga=p,i=1,p={k},q=2,C=1\x1b").as_bytes(), &mut ev);
        assert!(split.placement_counts().values().sum::<usize>() <= cap + 1, "deletion waited past ground");
    }
    split.feed(b"\\", &mut ev);
    assert!(split.placement_counts().values().sum::<usize>() <= cap);
    assert!(!screen_text(&split).contains('\\'), "a delete written off ground split a command's ST");

    for per_feed in [10_000, 64] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
        let mut ev = Vec::new();
        let (keep, spam) = (kitty_px([1, 2, 3, 255]), kitty_px([4, 5, 6, 255]));
        vt.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=2,p=1,q=2,C=1;{keep}\x1b\\").as_bytes(), &mut ev);
        vt.feed(b"\x1b_Ga=p,i=2,p=2,q=2,C=1\x1b\\\x1b_Ga=p,i=2,p=3,q=2,C=1\x1b\\", &mut ev);
        vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{spam}\x1b\\").as_bytes(), &mut ev);
        flood(&mut vt, 1, 10_001, per_feed);
        assert!(!screen_text(&vt).contains('\\'), "a delete written off ground split a command's ST");
        let counts = vt.placement_counts();
        let total: usize = counts.values().sum();
        assert!(total <= cap, "{total} placements kept after a flood fed {per_feed} at a time (cap {cap})");
        assert_eq!(counts.get(&2), Some(&3), "another image's placements must be kept");
        // Still capped as the flood goes on, and placements below the cap still work.
        flood(&mut vt, 10_001, 12_000, per_feed);
        assert!(vt.placement_counts().values().sum::<usize>() <= cap);
        vt.feed(b"\x1b_Ga=p,i=2,p=4,q=2,C=1\x1b\\", &mut ev);
        assert_eq!(vt.placement_counts().get(&2), Some(&4));
    }
}

/// Audit B2: the image cache is synced when it is read (once per frame or `images()` call), not
/// on every feed that changes an image.
#[test]
fn audit_b2_the_image_cache_syncs_when_read_not_per_feed() {
    let mut cfg = GhosttyConfig::new(grid(80, 24));
    cfg.cell_px = CellPx { width: 8, height: 16 };
    let mut vt = GhosttyEngine::new(cfg).unwrap();
    let mut ev = Vec::new();
    let px = kitty_px([9, 9, 9, 255]);
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    let before = vt.image_syncs();
    let gens = vt.generations().images;
    for k in 1..=50 {
        vt.feed(format!("\x1b_Ga=p,i=1,p={k},q=2,C=1\x1b\\").as_bytes(), &mut ev);
    }
    assert!(vt.generations().images > gens, "image changes are still announced per feed");
    assert_eq!(vt.image_syncs(), before, "no feed syncs the image cache");
    assert_eq!(vt.images().len(), 50);
    assert_eq!(vt.image_syncs(), before + 1, "reading syncs it once");
    let _ = vt.images();
    let _ = vt.active_image_blobs();
    let mut rows = Vec::new();
    vt.extract_viewport_rows(&[0, 1], &mut rows);
    assert_eq!(vt.image_syncs(), before + 1, "and not again until an image changes");
}

/// Stream 5's `snapshot` fuzz find: a 1.7 KB snapshot whose header makes the decoder ask for
/// `malloc(2,942,293,935)`. Whatever a snapshot declares, its decode holds at most
/// `SNAPSHOT_DECODE_MAX_BYTES` at once, refusing the rest, and the restore fails leaving the
/// engine as it was; a real snapshot restores within the cap.
#[test]
fn snapshot_decode_holds_at_most_its_cap_whatever_the_snapshot_declares() {
    let hostile = include_bytes!("testdata/snapshot_decode_oom.bin");
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    vt.feed(b"still here", &mut ev);
    let (res, (peak, refused)) = vt.restore_snapshot_capped(hostile, crate::engine::SNAPSHOT_DECODE_MAX_BYTES);
    assert!(res.is_err(), "a snapshot asking for gigabytes must not restore");
    assert!(refused >= 1, "the decode must have been refused what it asked for past the cap");
    assert!(peak <= crate::engine::SNAPSHOT_DECODE_MAX_BYTES, "held {peak} bytes");
    assert!(vt.restore_snapshot(hostile).is_err());
    assert!(screen_text(&vt).contains("still here"), "a failed restore leaves the engine as it was");

    // Any cap holds: a small one refuses a real snapshot too, which then fails cleanly.
    let mut src_cfg = GhosttyConfig::new(grid(80, 24));
    src_cfg.scrollback_lines = 10_000;
    let mut src = GhosttyEngine::new(src_cfg.clone()).unwrap();
    let lines: Vec<u8> = (0..5_000).flat_map(|i| format!("\x1b[3{}mline {i}\x1b[m\r\n", i % 8).into_bytes()).collect();
    src.feed(&lines, &mut ev);
    src.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=1,q=2;{}\x1b\\", kitty_px([1, 2, 3, 255])).as_bytes(), &mut ev);
    let snap = src.export_snapshot(8 << 20).unwrap();
    let mut small = GhosttyEngine::new(src_cfg.clone()).unwrap();
    let (res, (peak, refused)) = small.restore_snapshot_capped(&snap, 64 * 1024);
    assert!(res.is_err() && refused >= 1 && peak <= 64 * 1024, "peak {peak}, refused {refused}");

    // Within the real cap it restores, and keeps working past the cap once decoded.
    let mut dst = GhosttyEngine::new(src_cfg).unwrap();
    let (res, (peak, refused)) = dst.restore_snapshot_capped(&snap, crate::engine::SNAPSHOT_DECODE_MAX_BYTES);
    assert!(res.is_ok(), "{res:?}");
    assert_eq!(refused, 0);
    assert!(peak > 0, "the decoded terminal allocates through the capped allocator");
    eprintln!("a {}-byte snapshot of 5,000 lines and an image held {peak} bytes while decoded", snap.len());
    assert_eq!(screen_text(&dst), screen_text(&src));
    dst.feed(&lines, &mut ev);
    assert!(screen_text(&dst).contains("line 4999"));
}

/// Audit M7 (`hyperlink_scroll_cost`): a viewport refresh hashes each hyperlink URI once per run of
/// cells under it, not once per cell, and extracting rows decodes it once per run too; a URI that
/// changes from one cell to the next is still read as a new one.
#[test]
fn audit_m7_hyperlink_uris_are_hashed_and_decoded_once_per_run() {
    let (cols, rows) = (80u16, 24u16);
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(cols, rows))).unwrap();
    let mut ev = Vec::new();
    let uri = format!("http://x/{}", "A".repeat(2000));
    let mut fill = format!("\x1b]8;;{uri}\x07").into_bytes();
    fill.extend(std::iter::repeat_n(b'L', usize::from(cols) * usize::from(rows)));
    vt.feed(&fill, &mut ev);
    let mut line = b"\r\n".to_vec();
    line.extend(std::iter::repeat_n(b'L', usize::from(cols)));
    for _ in 0..3 {
        vt.feed(&line, &mut ev);
        let _ = vt.take_dirty_viewport();
    }
    // One scrolled line refreshes every row; each row is one run under the one link.
    let before = vt.uri_reads();
    vt.feed(&line, &mut ev);
    let d = vt.take_dirty_viewport();
    assert_eq!(d.scroll_delta, 1);
    let read = vt.uri_reads() - before;
    assert!(
        (1..=u64::from(rows)).contains(&read),
        "{read} URIs hashed for one refresh of {rows} rows under one link (cells: {})",
        u32::from(cols) * u32::from(rows)
    );

    let before = vt.uri_reads();
    let mut out = Vec::new();
    vt.extract_viewport_rows(&(0..rows).collect::<Vec<_>>(), &mut out);
    let read = vt.uri_reads() - before;
    assert!((1..=u64::from(rows)).contains(&read), "{read} URIs decoded extracting {rows} rows under one link");
    assert!(out.iter().all(|r| r.links.get(1).is_some_and(|l| *l == uri)), "every row keeps its link");

    // Alternating links: every cell starts a run, and each one is read.
    let mut alt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 2))).unwrap();
    let mut bytes = Vec::new();
    for k in 0..8 {
        bytes.extend(format!("\x1b]8;;http://{}\x07X", if k % 2 == 0 { "a" } else { "b" }).into_bytes());
    }
    alt.feed(&bytes, &mut ev);
    let before = alt.uri_reads();
    let mut out = Vec::new();
    alt.extract_viewport_rows(&[0], &mut out);
    assert_eq!(alt.uri_reads() - before, 8, "each change of link is read");
    let idx: Vec<u16> = out[0].runs.iter().map(|r| r.link_idx).collect();
    assert_eq!(idx, vec![1, 2, 1, 2, 1, 2, 1, 2]);
}

/// Audit M5: `libghostty-vt` reports overlapping matches (`aa` three times in `aaaa`), as `VtEngine::search_lines`
/// promises: a line's matches do not depend on where its logical line starts, so evicting the head of a wrapped
/// line leaves the tail's matches as they were.
#[test]
fn audit_m5_libghostty_search_reports_overlapping_matches() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    vt.feed(b"aaaa\r\nxaaax", &mut Vec::new());
    let m = vt.meta();
    let mut out = Vec::new();
    let _ = vt.search_lines(m.oldest_line(), m.total_lines(), "aa", true, 100, &mut out);
    let at: Vec<(u64, u16)> = out.iter().map(|s| (s.start.line, s.start.col)).collect();
    assert_eq!(at, vec![(0, 0), (0, 1), (0, 2), (1, 1), (1, 2)]);
}

/// One Kitty continuation chunk (`m=1`) of 4,096 base64 bytes.
fn kitty_continuation() -> String {
    format!("\x1b_Gm=1;{}\x1b\\", "A".repeat(4096))
}

/// A Kitty transfer of `base64` sent in 4,096-byte chunks, the first carrying `keys`.
fn kitty_chunked(keys: &str, base64: &str) -> Vec<u8> {
    let chunks: Vec<&[u8]> = base64.as_bytes().chunks(4096).collect();
    let mut out = Vec::with_capacity(base64.len() + chunks.len() * 16);
    for (n, chunk) in chunks.iter().enumerate() {
        let more = u8::from(n + 1 < chunks.len());
        if n == 0 {
            out.extend(format!("\x1b_G{keys},m={more};").into_bytes());
        } else {
            out.extend(format!("\x1b_Gm={more};").into_bytes());
        }
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\x1b\\");
    }
    out
}

/// Base64 of `len` zero bytes.
fn zeros_base64(len: usize) -> String {
    let mut out = "A".repeat(len / 3 * 4);
    match len % 3 {
        1 => out.push_str("AA=="),
        2 => out.push_str("AAA="),
        _ => {}
    }
    out
}

/// Audit H1 (`a_kitty_incomplete_plateau`): a chunked transfer that never ends is ended once its
/// screen has been written more Kitty APC bytes than an image that fits the storage limit could
/// take, so the library's buffer for it stops growing, and a transfer after it still loads.
#[test]
fn audit_h1_an_endless_chunked_transfer_is_ended_at_the_storage_limit() {
    // The base64 size of the 64 MiB storage limit (89,478,488) plus a sixteenth (5,592,405).
    let cap: u64 = 95_070_893;
    assert_eq!(crate::KITTY_TRANSFER_MAX_BYTES, cap);
    let chunk = kitty_continuation();
    let block = chunk.repeat(256);
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    vt.feed(format!("\x1b_Gi=1,f=32,s=1,v=1,m=1;{}\x1b\\", "A".repeat(4096)).as_bytes(), &mut ev);
    let mut most = 0;
    for _ in 0..(cap as usize / block.len() + 16) {
        vt.feed(block.as_bytes(), &mut ev);
        most = most.max(vt.kitty_transfer_bytes());
        assert!(vt.kitty_transfer_bytes() <= cap + chunk.len() as u64, "{} bytes in flight", vt.kitty_transfer_bytes());
    }
    assert!(most > cap - block.len() as u64, "the transfer must have reached the limit ({most})");
    assert_eq!(vt.kitty_transfers_aborted(), 1, "ended once, at the limit");

    // Once the program ends its own transfer, another one loads.
    vt.feed(b"\x1b_Gm=0,q=2;\x1b\\", &mut ev);
    let image = kitty_chunked("a=T,f=32,s=2,v=2,i=2,C=1,q=2", &zeros_base64(16));
    vt.feed(&image, &mut ev);
    assert_eq!(vt.placement_counts().get(&2), Some(&1));
}

/// Audit H1: an image the size of the storage limit (4096 x 4096 RGBA, 64 MiB, about 89.7 MB of
/// base64 in 4 KiB chunks with their keys) loads, and so do several images whose transfers add up
/// past the limit.
#[test]
fn audit_h1_images_under_the_storage_limit_load_however_many() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    let limit = crate::SESSION_IMAGE_STORAGE_BYTES as usize;
    assert_eq!(4096 * 4096 * 4, limit);
    let big = kitty_chunked("a=T,f=32,s=4096,v=4096,i=9,C=1,q=2", &zeros_base64(limit));
    assert!(big.len() > limit.div_ceil(3) * 4, "the transfer is more than the limit's base64");
    for piece in big.chunks(1 << 20) {
        vt.feed(piece, &mut ev);
    }
    assert_eq!(vt.kitty_transfers_aborted(), 0);
    assert_eq!(vt.placement_counts().get(&9), Some(&1), "the image must have loaded");
    assert_eq!(vt.kitty_transfer_bytes(), 0, "a stored image ends its transfer");

    // Five 16 MB images: 107 MB of transfers, each ending when its image is stored.
    let base64 = zeros_base64(2000 * 2000 * 4);
    for id in 10..15 {
        let image = kitty_chunked(&format!("a=T,f=32,s=2000,v=2000,i={id},C=1,q=2"), &base64);
        for piece in image.chunks(1 << 20) {
            vt.feed(piece, &mut ev);
        }
        assert_eq!(vt.placement_counts().get(&id), Some(&1), "image {id} must have loaded");
    }
    assert_eq!(vt.kitty_transfers_aborted(), 0);
}

/// Audit H1: each screen counts its own transfer (switching screens leaves the other's load in
/// the library), and a full reset (RIS) ends both.
#[test]
fn audit_h1_transfers_are_counted_per_screen_and_ended_by_a_full_reset() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    let start = format!("\x1b_Gi=1,f=32,s=1,v=1,m=1;{}\x1b\\", "A".repeat(4096));
    vt.feed(start.as_bytes(), &mut ev);
    vt.feed(kitty_continuation().repeat(16).as_bytes(), &mut ev);
    let primary = vt.kitty_transfer_bytes();
    assert!(primary > 16 * 4096);
    vt.feed(b"\x1b[?1049h", &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), 0, "the alternate screen has no transfer yet");
    vt.feed(start.as_bytes(), &mut ev);
    vt.feed(kitty_continuation().repeat(4).as_bytes(), &mut ev);
    let alternate = vt.kitty_transfer_bytes();
    assert!(alternate > 4 * 4096);
    vt.feed(b"\x1b[?1049l", &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), primary, "the primary screen's transfer is still counted");
    vt.feed(b"\x1b[?1049h", &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), alternate);
    vt.feed(b"\x1bc", &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), 0, "a full reset ends the transfers");
    vt.feed(b"\x1b[?1049h", &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), 0);
    assert_eq!(vt.kitty_transfers_aborted(), 0);
}

/// Audit H1 (`a_kitty_incomplete_plateau`), measured: what an endless chunked transfer adds to the
/// process's resident memory (about 430 MB before the library's own limit without the cut).
#[test]
#[ignore]
fn audit_h1_rss_of_an_endless_chunked_transfer() {
    fn rss_mb() -> f64 {
        let out = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().parse::<f64>().unwrap_or(0.0) / 1024.0
    }
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let mut ev = Vec::new();
    let block = kitty_continuation().repeat(2000);
    let base = rss_mb();
    vt.feed(format!("\x1b_Gi=1,f=32,s=1,v=1,m=1;{}\x1b\\", "A".repeat(4096)).as_bytes(), &mut ev);
    let mut most = 0.0f64;
    for round in 0..75 {
        vt.feed(block.as_bytes(), &mut ev);
        let grown = rss_mb() - base;
        most = most.max(grown);
        if round % 15 == 14 {
            println!(
                "fed {} MB: rss +{grown:.0} MB, ended {}",
                ((round + 1) * block.len()) >> 20,
                vt.kitty_transfers_aborted()
            );
        }
    }
    assert!(most < 300.0, "an endless transfer grew RSS by {most:.0} MB");
}

/// Audit B3/B2: a write stops at APC starts and ends and at OSC ends, and nowhere else unless a
/// deletion waits for ground: an SGR sequence does not cut a slice.
#[test]
fn audit_b3_feed_paced_slices_are_not_cut_at_ground_unless_something_waits_for_it() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut told = Vec::new();
    let (n, _) = vt.feed_paced(b"ab\x1b[1mcd", false, &mut Vec::new(), &mut |fed| {
        told.push(fed);
        4
    });
    assert_eq!(n, 8);
    assert_eq!(told, vec![0, 4, 4]);
}

/// Audit M7: rows that differ only in which link their cells carry hash differently, for every
/// last byte of the URI.
#[test]
fn audit_m7_rows_differing_only_in_their_link_hash_differently() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(10, 3))).unwrap();
    let mut hashes = std::collections::HashSet::new();
    for last in b'A'..=b'z' {
        let uri = format!("http://x/{}", char::from(last));
        vt.feed(format!("\x1b[H\x1b]8;;{uri}\x07XY\x1b]8;;\x07").as_bytes(), &mut Vec::new());
        assert!(hashes.insert(vt.viewport_row_hash(0)), "two links hashed the same row alike ({uri})");
    }
}

/// libghostty-vt keeps an OSC 8 URI of at most 2,046 bytes (the OSC buffer is 2,048 bytes with
/// `8;`): a longer one, and an empty one, links nothing. So a linked cell's URI is never empty and
/// never longer than `ROW_LINK_BYTES` (64 KiB); `LinkReader::read`'s guards for those are
/// defensive (`.cargo/mutants.toml`), and this pins the library behaviour they rely on.
#[test]
fn osc8_uris_the_library_keeps_are_short_and_never_empty() {
    let links_of = |seq: &[u8]| {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 3))).unwrap();
        vt.feed(seq, &mut Vec::new());
        let mut out = Vec::new();
        vt.extract_viewport_rows(&[0], &mut out);
        (out[0].links.iter().map(String::len).collect::<Vec<_>>(), vt.uri_reads())
    };
    let uri = |n: usize| {
        let mut b = b"\x1b]8;;http://".to_vec();
        b.extend(std::iter::repeat_n(b'A', n - 7));
        b.extend(b"\x07X\x1b]8;;\x07");
        b
    };
    assert_eq!(links_of(&uri(2046)).0, vec![0, 2046]);
    assert_eq!(links_of(&uri(2047)), (vec![], 0));
    assert_eq!(links_of(&uri(crate::rows::ROW_LINK_BYTES + 1)), (vec![], 0));
    for empty in [&b"\x1b]8;;\x07X"[..], b"\x1b]8;id=1;\x07X", b"\x1b]8;id=1:a=b;\x1b\\X"] {
        assert_eq!(links_of(empty), (vec![], 0), "an empty URI links nothing");
    }
}

/// The snapshot decode cap is what a live session's terminal may hold: scrollback, both screens'
/// images, and 64 MiB more.
#[test]
fn snapshot_decode_cap_is_a_sessions_terminal_and_64_mib() {
    assert_eq!(crate::engine::SNAPSHOT_DECODE_MAX_BYTES, 448 << 20);
    assert_eq!(crate::SCROLLBACK_MAX_BYTES + 2 * (SESSION_IMAGE_STORAGE_BYTES as usize) + (64 << 20), 448 << 20);
    assert_eq!(crate::engine::LIVE_TERMINAL_MAX_BYTES, 512 << 20);
}

/// A restored terminal is held to the decode cap only while it is decoded: afterwards it stores
/// an image larger than the cap was. Every engine frees its allocator when dropped.
#[test]
fn a_restored_terminal_allocates_past_the_decode_cap_and_frees_its_allocator() {
    let base = crate::engine::live_allocators();
    let mut src = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    src.feed(b"restored", &mut Vec::new());
    let snap = src.export_snapshot(1 << 20).unwrap();
    let mut probe = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    let (res, (peak, _)) = probe.restore_snapshot_capped(&snap, usize::MAX);
    assert!(res.is_ok());
    let cap = peak + (64 << 10);

    let mut dst = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    let (res, (_, refused)) = dst.restore_snapshot_capped(&snap, cap);
    assert!(res.is_ok() && refused == 0);
    // 512 x 512 RGBA: 1 MiB of pixels, far past the cap the decode had.
    let image = kitty_chunked("a=T,f=32,s=512,v=512,i=3,C=1,q=2", &zeros_base64(512 * 512 * 4));
    dst.feed(&image, &mut Vec::new());
    assert_eq!(dst.placement_counts().get(&3), Some(&1), "the restored terminal must store the image");

    assert_eq!(crate::engine::live_allocators(), base + 3, "three engines hold three allocators");
    drop((src, probe, dst));
    assert_eq!(crate::engine::live_allocators(), base, "each engine's allocator is freed with it");
}

/// Audit H1: the count is reset by what the screen stores, against what was stored when the
/// count started: after a full reset, an image the size of one stored before the reset still
/// ends the count.
#[test]
fn audit_h1_a_stored_image_ends_the_count_after_a_full_reset() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    let mut ev = Vec::new();
    let image = |id: u32| kitty_chunked(&format!("a=t,f=32,s=1,v=1,i={id},q=2"), &zeros_base64(4));
    vt.feed(&image(1), &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), 0);
    // The reset and the next image in one feed: what the reset cleared is not what counts.
    let mut both = b"\x1bc".to_vec();
    both.extend(image(2));
    vt.feed(&both, &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), 0, "storing an image after the reset ends the count");
}

/// Audit H1: after restoring a terminal that holds an image, a transfer is counted from its first
/// byte: the image the snapshot brought is what is stored, not a change to it.
#[test]
fn audit_h1_a_transfer_after_restoring_stored_images_is_counted_in_full() {
    let mut src = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    src.feed(&kitty_chunked("a=T,f=32,s=1,v=1,i=1,C=1,q=2", &zeros_base64(4)), &mut Vec::new());
    let snap = src.export_snapshot(1 << 20).unwrap();
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    vt.restore_snapshot(&snap).unwrap();
    assert_eq!(vt.placement_counts().get(&1), Some(&1));
    // A count takes an APC from `G` through the byte that ends it: all but `ESC _` and `\`.
    let chunk = format!("\x1b_Gi=2,f=32,s=1,v=1,m=1,q=2;{}\x1b\\", "A".repeat(4096));
    vt.feed(chunk.as_bytes(), &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), chunk.len() as u64 - 3);
    // A placement moves the storage generation without storing anything.
    let place = b"\x1b_Ga=p,i=1,p=2,q=2\x1b\\";
    vt.feed(place, &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), (chunk.len() + place.len()) as u64 - 6);
}

/// Audit H1: a terminal restored from a snapshot has no transfer in flight, whatever the engine
/// was counting before, and counts ended transfers anew.
#[test]
fn audit_h1_a_restored_terminal_counts_no_transfer() {
    let src = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    let snap = src.export_snapshot(1 << 20).unwrap();
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    vt.feed(format!("\x1b_Gi=1,f=32,s=1,v=1,m=1;{}\x1b\\", "A".repeat(4096)).as_bytes(), &mut Vec::new());
    assert!(vt.kitty_transfer_bytes() > 4096);
    vt.restore_snapshot(&snap).unwrap();
    assert_eq!(vt.kitty_transfer_bytes(), 0);
    assert_eq!(vt.kitty_transfers_aborted(), 0);
    // And it counts from what the restored terminal stores.
    vt.feed(&kitty_chunked("a=t,f=32,s=1,v=1,i=5,q=2", &zeros_base64(4)), &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), 0);
}

/// Kitty APC bytes as the count takes them: from `G` through the byte that ends the string.
fn kitty_query(body_len: usize) -> Vec<u8> {
    let head = "Ga=q,q=2;";
    let mut b = format!("\x1b_{head}").into_bytes();
    b.extend(std::iter::repeat_n(b'A', body_len - head.len()));
    b.extend_from_slice(b"\x1b\\");
    b
}

/// Writes queries until the count is `target` exactly (it counts each APC's body and its end).
fn kitty_count_to(vt: &mut GhosttyEngine, target: u64) {
    let mut ev = Vec::new();
    while vt.kitty_transfer_bytes() + 2 * 4097 < target {
        vt.feed(&kitty_query(4096), &mut ev);
    }
    let left = target - vt.kitty_transfer_bytes();
    vt.feed(&kitty_query(left as usize - 1), &mut ev);
    assert_eq!(vt.kitty_transfer_bytes(), target);
}

/// Audit H1: reaching the limit exactly ends nothing; a byte past it ends the transfer.
#[test]
fn audit_h1_the_transfer_is_ended_only_past_the_limit() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    kitty_count_to(&mut vt, crate::KITTY_TRANSFER_MAX_BYTES);
    assert_eq!(vt.kitty_transfers_aborted(), 0);
    vt.feed(&kitty_query(16), &mut Vec::new());
    assert_eq!(vt.kitty_transfers_aborted(), 1);
    assert_eq!(vt.kitty_transfer_bytes(), 0);
}

/// Audit H1: an image whose last command takes the count past the limit, and is stored by it,
/// has ended its own transfer: nothing is ended for it.
#[test]
fn audit_h1_an_image_stored_by_the_command_that_passes_the_limit_is_not_ended() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(20, 5))).unwrap();
    // One command: the whole transfer.
    let image = kitty_chunked("a=T,f=32,s=1,v=1,i=4,C=1,q=2", &zeros_base64(4));
    kitty_count_to(&mut vt, crate::KITTY_TRANSFER_MAX_BYTES - 10);
    assert!(image.len() > 20);
    vt.feed(&image, &mut Vec::new());
    assert_eq!(vt.placement_counts().get(&4), Some(&1));
    assert_eq!(vt.kitty_transfers_aborted(), 0, "a stored image needs no ending");
}

/// Output that makes the engine write its own Kitty commands: a placement flood that passes
/// `MAX_IMAGE_PLACEMENTS` by one placement of image 2, then gives image 1 more (had the cap been
/// checked a command late, image 1 would tie with image 2 and be deleted instead), then queries
/// up to just under `KITTY_TRANSFER_MAX_BYTES`, a chunked image (3) that crosses the limit and so is
/// ended, and an image (4) after it, which loads. Text between each part.
fn engine_writes_stream() -> Vec<u8> {
    let cap = crate::MAX_IMAGE_PLACEMENTS;
    let place = |i: u32, p: usize| format!("\x1b_Ga=p,i={i},p={p},q=2,C=1\x1b\\");
    let mut s = Vec::new();
    for i in [1u32, 2] {
        s.extend(format!("\x1b_Ga=t,f=32,s=1,v=1,i={i},q=2;{}\x1b\\", kitty_px([i as u8, 2, 3, 255])).into_bytes());
    }
    s.extend_from_slice(b"PLACING\r\n");
    for p in 1..=cap / 2 {
        s.extend(place(1, p).into_bytes());
        s.extend(place(2, p).into_bytes());
    }
    s.extend(place(2, cap / 2 + 1).into_bytes());
    for p in cap / 2 + 1..cap / 2 + 53 {
        s.extend(place(1, p).into_bytes());
    }
    s.extend_from_slice(b"QUERYING\r\n");
    let counted = |s: &[u8]| -> u64 {
        // What the transfer count takes of `s`: each Kitty APC from `G` through its end, all but `ESC _` and `\`.
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
        vt.feed(s, &mut Vec::new());
        vt.kitty_transfer_bytes()
    };
    let before = counted(&s);
    let query = |body: usize| {
        let mut q = b"\x1b_Ga=q,q=2;".to_vec();
        q.extend(std::iter::repeat_n(b'A', body));
        q.extend_from_slice(b"\x1b\\");
        q
    };
    let mut left = crate::KITTY_TRANSFER_MAX_BYTES - before - 6000;
    while left > 4200 {
        let q = query(4096);
        left -= q.len() as u64 - 3;
        s.extend(q);
    }
    s.extend(query(left as usize - 10));
    s.extend_from_slice(b"TRANSFER\r\n");
    s.extend(kitty_chunked("a=T,f=32,s=40,v=40,i=3,C=1,q=2", &zeros_base64(40 * 40 * 4)));
    s.extend_from_slice(b"\r\nAFTER\r\n");
    s.extend(kitty_chunked("a=T,f=32,s=2,v=2,i=4,C=1,q=2", &zeros_base64(16)));
    s.extend_from_slice(b"\r\nDONE");
    s
}

/// What the engine shows and counts, to compare two engines fed the same output.
fn engine_state(vt: &GhosttyEngine) -> (String, Vec<(u32, usize)>, Vec<apack_proto::types::ImagePlacement>, u64, u64) {
    let mut counts: Vec<(u32, usize)> = vt.placement_counts().into_iter().collect();
    counts.sort_unstable();
    (screen_text(vt), counts, vt.images(), vt.kitty_transfers_aborted(), vt.kitty_transfer_bytes())
}

/// A small xorshift, so each chunking is the same on every run.
fn xorshift(seed: &mut u64) -> u64 {
    *seed ^= *seed << 13;
    *seed ^= *seed >> 7;
    *seed ^= *seed << 17;
    *seed
}

/// Audit finding 28: the Kitty commands the engine writes itself (placements over the cap
/// deleted, a transfer past the limit ended) are written at the same place in the output however
/// it is cut into feeds and slices, so a recording, which joins and cuts output its own way,
/// replays to the screen the live session showed.
#[test]
fn audit_m28_engine_writes_are_the_same_however_output_is_cut() {
    let stream = engine_writes_stream();
    let fresh = || GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();

    let mut whole = fresh();
    whole.feed(&stream, &mut Vec::new());
    let expected = engine_state(&whole);
    let cap = crate::MAX_IMAGE_PLACEMENTS;
    assert_eq!(expected.1, vec![(1, cap / 2 + 52), (4, 1)], "image 2 is the one deleted at the cap");
    assert_eq!(expected.3, 1, "the transfer past the limit is ended, once");
    assert!(expected.2.iter().all(|p| p.source_rect[2] != 40), "the ended transfer stores nothing");
    assert!(expected.0.contains("DONE"));

    // The queries that bring the transfer up to its limit are 95 MB: past the first of them, and up to the last,
    // the cuts are far apart.
    let dense = |at: usize| at < 1_000_000 || at + 200_000 > stream.len();

    // Feeds of random sizes, small ones where the placement cap is passed.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut cut = fresh();
    let mut at = 0;
    while at < stream.len() {
        let most = match at {
            0..200_000 => 97,
            _ if dense(at) => 9_000,
            _ => 90_000,
        };
        let n = (1 + xorshift(&mut seed) as usize % most).min(stream.len() - at);
        cut.feed(&stream[at..at + n], &mut Vec::new());
        at += n;
    }
    assert_eq!(engine_state(&cut), expected, "fed in random feeds");

    // One feed, in slices of random sizes (as the shard's VT budget cuts them).
    let mut paced = fresh();
    let mut seed = 7u64;
    let mut at = 0;
    let (n, _) = paced.feed_paced(&stream, false, &mut Vec::new(), &mut |taken| {
        at += taken;
        1 + xorshift(&mut seed) as usize % if dense(at) { 700 } else { 90_000 }
    });
    assert_eq!(n, stream.len());
    assert_eq!(engine_state(&paced), expected, "fed in random slices");
}

/// Audit finding 28: a snapshot (a recording's keyframe) carries what the engine has counted of
/// the Kitty transfer in flight, so a terminal restored from it and fed the rest of the output
/// ends that transfer where the terminal it was taken from did, wherever the snapshot was taken:
/// at ground before the transfer, between two of its chunks, or inside one.
#[test]
fn audit_m28_a_restored_terminal_ends_a_transfer_where_the_live_one_did() {
    let stream = engine_writes_stream();
    let fresh = || GhosttyEngine::new(GhosttyConfig::new(grid(80, 24))).unwrap();
    let find = |from: usize, what: &[u8]| from + stream[from..].windows(what.len()).position(|w| w == what).unwrap();
    let at_transfer = find(0, b"TRANSFER\r\n") + 10;
    let first_chunk_end = find(at_transfer, b"\x1b\\") + 2;
    // The second chunk takes the count past the limit about 1,880 bytes in.
    let before_crossing = first_chunk_end + 1_000;
    let in_second_chunk = first_chunk_end + 2_000;
    let in_placements = find(0, b"PLACING") + 100_000;
    let second_opened = first_chunk_end + 2;
    // The stream is about 95 MB (it takes the count to the limit), so the source is fed once, a
    // snapshot taken at each split on the way, and is the live terminal once fed to the end.
    let mut splits = [in_placements, at_transfer, first_chunk_end, second_opened, before_crossing, in_second_chunk];
    splits.sort_unstable();
    let mut live = fresh();
    let mut fed = 0;
    let mut restored_states = Vec::new();
    let mut at_second_chunk = None;
    for split in splits {
        live.feed(&stream[fed..split], &mut Vec::new());
        fed = split;
        let snap = live.export_snapshot(8 << 20).unwrap();
        let mut restored = fresh();
        restored.restore_snapshot(&snap).unwrap();
        assert_eq!(restored.kitty_transfer_bytes(), live.kitty_transfer_bytes(), "restored at {split}");
        restored.feed(&stream[split..], &mut Vec::new());
        restored_states.push((split, engine_state(&restored)));
        if split == in_second_chunk {
            assert!(live.export_snapshot(snap.len() - 1).is_err(), "the trailer counts against the limit");
            assert!(live.export_snapshot(snap.len()).is_ok());
            at_second_chunk = Some((snap, live.kitty_transfer_bytes()));
        }
    }
    live.feed(&stream[fed..], &mut Vec::new());
    let (text, counts, images, aborted, in_flight) = engine_state(&live);
    assert_eq!(aborted, 1);
    for (split, state) in restored_states {
        assert_eq!(
            (state.0, state.1, state.2, state.4),
            (text.clone(), counts.clone(), images.clone(), in_flight),
            "restored at {split}"
        );
        assert_eq!(state.3, 1, "restored at {split}: the transfer is ended once, after the restore");
    }

    // The trailer: what is counted, the screen whose transfer is to be ended, and the parser's
    // place; a snapshot without one (or with a byte out of range) restores with nothing counted.
    use crate::engine::{ApcState, KITTY_TRAILER_LEN, KittyTrailer, MAX_TRAILER_STORED_IDS};
    let (snap, counted) = at_second_chunk.unwrap();
    let (library, trailer) = KittyTrailer::split(&snap);
    assert_eq!(library.len() + trailer.encoded_len(), snap.len());
    let footer_at = snap.len() - KITTY_TRAILER_LEN;
    assert_eq!(trailer.bytes, [counted, 0]);
    // The second chunk took the count past the limit; the ending waits for ground.
    assert_eq!((trailer.abort_pending, trailer.apc), ([true, false], ApcState::Kitty));
    assert_eq!(KITTY_TRAILER_LEN, 57);
    for (at, byte) in
        [(16, 64u8), (17, 4), (18, 12 << 4), (19, 7), (20, 128), (49, b'X'), (KITTY_TRAILER_LEN - 1, 0xFF)]
    {
        let mut bad = snap.clone();
        bad[footer_at + at] = byte;
        let (whole, nothing) = KittyTrailer::split(&bad);
        assert!(whole.len() == bad.len() && nothing == KittyTrailer::default(), "byte {at} = {byte}");
    }
    for (at, byte, abort, chunked, saw_frame, apc) in [
        (16, 0u8, [false, false], [false, false], [false, false], ApcState::Kitty),
        (16, 2, [false, true], [false, false], [false, false], ApcState::Kitty),
        (16, 3, [true, true], [false, false], [false, false], ApcState::Kitty),
        (16, 4, [false, false], [true, false], [false, false], ApcState::Kitty),
        (16, 8, [false, false], [false, true], [false, false], ApcState::Kitty),
        (16, 15, [true, true], [true, true], [false, false], ApcState::Kitty),
        (16, 16, [false, false], [false, false], [true, false], ApcState::Kitty),
        (16, 32, [false, false], [false, false], [false, true], ApcState::Kitty),
        (16, 63, [true, true], [true, true], [true, true], ApcState::Kitty),
        (17, 0, [true, false], [true, false], [false, false], ApcState::Outside),
        (17, 1, [true, false], [true, false], [false, false], ApcState::Opened),
        (17, 3, [true, false], [true, false], [false, false], ApcState::Other),
    ] {
        let mut other = snap.clone();
        other[footer_at + at] = byte;
        let (_, t) = KittyTrailer::split(&other);
        assert_eq!(
            (t.abort_pending, t.in_chunked_transmit, t.chunked_saw_frame, t.apc),
            (abort, chunked, saw_frame, apc),
            "byte {at} = {byte}"
        );
        let mut reencoded = library.to_vec();
        reencoded.extend_from_slice(&t.encode());
        let (_, rt) = KittyTrailer::split(&reencoded);
        assert_eq!(rt, t, "KittyTrailer encode/split roundtrip failed for byte {at} = {byte}");
    }
    // Round-trip explicit `stored_image_ids`, `in_chunked_transmit`, `chunked_saw_frame`, and `is_frame` across both screens.
    let mut frame_cmd = crate::engine::KittyCmd::default();
    frame_cmd.feed(b"a=f,i=7,m=1;");
    assert_eq!(crate::engine::KittyCmd::decode(frame_cmd.encode()), Some(frame_cmd));
    let rich_trailer = KittyTrailer {
        bytes: [11, 22],
        abort_pending: [true, false],
        in_chunked_transmit: [true, true],
        chunked_saw_frame: [true, false],
        apc: ApcState::Kitty,
        cmd: frame_cmd,
        active_transmit_id: [7, 9],
        stored_images_auto: [3, 4],
        stored_image_ids: [vec![1, 5, 9], vec![42]],
    };
    let mut with_ids = library.to_vec();
    with_ids.extend_from_slice(&rich_trailer.encode());
    let (split_lib, split_rich) = KittyTrailer::split(&with_ids);
    assert_eq!(split_lib, library);
    assert_eq!(split_rich, rich_trailer);
    let mut bad_len_ids = with_ids.clone();
    let footer_start = bad_len_ids.len() - KITTY_TRAILER_LEN;
    bad_len_ids[footer_start + 45..footer_start + 47]
        .copy_from_slice(&((MAX_TRAILER_STORED_IDS as u16) + 1).to_le_bytes());
    assert_eq!(KittyTrailer::split(&bad_len_ids).1, KittyTrailer::default());
    // Also reject oversized len1 and truncated id tables, while accepting exact `MAX_TRAILER_STORED_IDS`!
    let mut bad_len1 = with_ids.clone();
    bad_len1[footer_start + 47..footer_start + 49]
        .copy_from_slice(&((MAX_TRAILER_STORED_IDS as u16) + 1).to_le_bytes());
    assert_eq!(KittyTrailer::split(&bad_len1).1, KittyTrailer::default());
    assert_eq!(MAX_TRAILER_STORED_IDS, crate::engine::MAX_STORED_IMAGES_PER_SCREEN + 16);
    let max_trailer = KittyTrailer {
        stored_image_ids: [vec![1u32; MAX_TRAILER_STORED_IDS], vec![2u32; MAX_TRAILER_STORED_IDS]],
        ..KittyTrailer::default()
    };
    let max_encoded = max_trailer.encode();
    let (_, max_decoded) = KittyTrailer::split(&max_encoded);
    assert_eq!(max_decoded.stored_image_ids[0].len(), MAX_TRAILER_STORED_IDS);
    assert_eq!(max_decoded.stored_image_ids[1].len(), MAX_TRAILER_STORED_IDS);
    let mut trunc_ids = rich_trailer.encode();
    trunc_ids.drain(0..4);
    assert_eq!(KittyTrailer::split(&trunc_ids).1, KittyTrailer::default());
    assert_eq!(KittyTrailer::split(&snap[..KITTY_TRAILER_LEN - 1]).1, KittyTrailer::default());
    let mut no_trailer = fresh();
    no_trailer.restore_snapshot(library).unwrap();
    assert_eq!(no_trailer.kitty_transfer_bytes(), 0);
    let mut restored = fresh();
    restored.restore_snapshot(&snap).unwrap();
    assert_eq!(restored.kitty_transfer_bytes(), counted);

    // Restored at ground, text after it is not taken for a Kitty command.
    let mut src = fresh();
    src.feed(&stream[..at_transfer], &mut Vec::new());
    let mut restored = fresh();
    restored.restore_snapshot(&src.export_snapshot(8 << 20).unwrap()).unwrap();
    for vt in [&mut src, &mut restored] {
        vt.feed(b"GHOSTS\r\n", &mut Vec::new());
    }
    assert_eq!(restored.kitty_transfer_bytes(), src.kitty_transfer_bytes());

    // A chunk that takes the count past the limit and is cut short by an escape sequence leaves the
    // parser off ground with the ending pending: a terminal restored there ends the transfer at the
    // next ground, as the live one does, before the program's last chunk could store the image.
    let mut cut_short = Vec::new();
    let mut src = fresh();
    kitty_count_to(&mut src, crate::KITTY_TRANSFER_MAX_BYTES - 100);
    let first = format!("\x1b_Ga=T,f=32,s=2,v=2,i=6,C=1,q=2,m=1;{}\x1b", "A".repeat(200));
    src.feed(first.as_bytes(), &mut Vec::new());
    assert!(!src.at_ground());
    let snap = src.export_snapshot(8 << 20).unwrap();
    assert_eq!(KittyTrailer::split(&snap).1.abort_pending, [true, false]);
    cut_short.extend_from_slice(b"[0mBETWEEN\r\n");
    cut_short.extend_from_slice(format!("\x1b_Gm=0;{}\x1b\\", "A".repeat(24)).as_bytes());
    cut_short.extend_from_slice(b"END");
    let mut restored = fresh();
    restored.restore_snapshot(&snap).unwrap();
    src.feed(&cut_short, &mut Vec::new());
    restored.feed(&cut_short, &mut Vec::new());
    assert_eq!(src.kitty_transfers_aborted(), 1);
    let (a, b) = (engine_state(&src), engine_state(&restored));
    assert_eq!((a.0, a.1, a.2, a.4), (b.0, b.1, b.2, b.4));
    assert_eq!(restored.kitty_transfers_aborted(), 1, "the pending ending is carried");
}

/// Audit-7 follow-up: off-ground chained APCs (`\x1b_G...\x1b_G...` without `\`), alt-screen
/// toggles around ground, `0x9C` ST bitmask under `wait_ground`, `a=d` deleting an unrelated image,
/// and DECCOLM mode-40 disarming must all hold without bypasses.
#[test]
fn audit7_kitty_offground_chains_alt_toggle_bitmask_delete_and_deccolm_disarm() {
    let px = kitty_px([1, 2, 3, 255]);

    let total_placements = |vt: &GhosttyEngine| -> usize { vt.placement_counts().values().sum() };

    // 1. Off-ground chained placement APCs (`\x1b_Ga=p,...\x1b_Ga=p,...`, never hitting ground).
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    let mut chain = Vec::new();
    for p in 1..=(crate::MAX_IMAGE_PLACEMENTS + 150) {
        chain.extend_from_slice(format!("\x1b_Ga=p,i=1,p={p},q=2,C=1").as_bytes());
    }
    vt.feed(&chain, &mut Vec::new());
    assert!(
        total_placements(&vt) <= crate::MAX_IMAGE_PLACEMENTS + 1,
        "off-ground chained APCs must not bypass placement cap: got {}",
        total_placements(&vt)
    );

    // 2. Alt-screen toggle immediately after exceeding primary placement cap.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    let mut setup = Vec::new();
    for p in 1..=crate::MAX_IMAGE_PLACEMENTS {
        setup.extend_from_slice(format!("\x1b_Ga=p,i=1,p={p},q=2,C=1\x1b\\").as_bytes());
    }
    vt.feed(&setup, &mut Vec::new());
    assert_eq!(total_placements(&vt), crate::MAX_IMAGE_PLACEMENTS);
    // Placement #4097 cut off-ground directly into alt-screen switch, then bounce back & forth.
    vt.feed(b"\x1b_Ga=p,i=1,p=9001,q=2,C=1\x1b[?1049h", &mut Vec::new());
    for p in 9002..9012 {
        let toggle = format!("\x1b[?1049l\x1b_Ga=p,i=1,p={p},q=2,C=1\x1b[?1049h");
        vt.feed(toggle.as_bytes(), &mut Vec::new());
    }
    vt.feed(b"\x1b[?1049l", &mut Vec::new());
    assert!(
        total_placements(&vt) <= crate::MAX_IMAGE_PLACEMENTS,
        "alt-screen toggle must not clear primary placement_cap_pending: got {}",
        total_placements(&vt)
    );

    // Build ONE near-cap snapshot (calling `kitty_count_to` once instead of repeating 95 MiB feeds)
    // and reuse it across all transfer sub-checks so debug/mutant builds stay well under 2s.
    let mut base_vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    kitty_count_to(&mut base_vt, crate::KITTY_TRANSFER_MAX_BYTES - 64);
    let near_cap_snap = base_vt.export_snapshot(8 << 20).unwrap();
    let restore_near_cap = || {
        let mut e = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
        e.restore_snapshot(&near_cap_snap).unwrap();
        e
    };

    // 3. Off-ground chained `m=1` chunks across APC (`\x1b_`), SOS (`\x1bX`), and PM (`\x1b^`)
    //    must abort IMMEDIATELY at the bridge introducer without needing a later `\x1b_` or ground,
    //    and keep reopened SOS/PM bodies off the screen.
    for (label, bridge) in [("APC", "\x1b_Gm=1;AAAA"), ("SOS", "\x1bXHIDDEN_SOS"), ("PM", "\x1b^HIDDEN_PM")] {
        let mut vt = restore_near_cap();
        let chained_m1 = format!("\x1b_Ga=T,f=32,s=2,v=2,i=7,q=2,m=1;{}{bridge}", "A".repeat(128));
        vt.feed(chained_m1.as_bytes(), &mut Vec::new());
        assert_eq!(vt.kitty_transfers_aborted(), 1, "{label}: chained off-ground m=1 must abort at bridge introducer");
        vt.feed(format!("\x1b_Gm=0;{}\x1b\\", "A".repeat(24)).as_bytes(), &mut Vec::new());
        assert!(vt.images().is_empty(), "{label}: aborted chained transfer must not store image");
        assert!(!screen_text(&vt).contains("HIDDEN_"), "{label}: reopened SOS/PM must swallow its body, not print it");
    }

    // 3b. `wait_ground` with ONLY `abort_pending[0]` (no `placement_cap_pending`) must stop at
    //     ground on the very byte (`\`) that completes ST rather than consuming trailing text first.
    let mut vt_wg = restore_near_cap();
    vt_wg.feed(format!("\x1b_Ga=T,f=32,s=2,v=2,i=7,q=2,m=1;{}\x1b", "A".repeat(128)).as_bytes(), &mut Vec::new());
    assert_eq!(vt_wg.kitty_transfers_aborted(), 0);
    let mut slices = Vec::new();
    vt_wg.feed_paced(b"\\HELLO", false, &mut Vec::new(), &mut |fed| {
        slices.push(fed);
        64
    });
    assert_eq!(vt_wg.kitty_transfers_aborted(), 1);
    assert_eq!(slices, vec![0, 1, 5], "wait_ground must stop immediately at GROUND ('\\\\') before 'HELLO'");

    // 3c. Snapshot round-trip preserves alt-screen `abort_pending = [false, true]` and `[true, true]`.
    let make_screen_near_cap = |primary_bytes: u64, alt_bytes: u64, on_alt: bool| {
        let mut e = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
        if on_alt {
            e.feed(b"\x1b[?1049h", &mut Vec::new());
        }
        let mut snap = e.export_snapshot(8 << 20).unwrap();
        let trailer_start = snap.len() - crate::engine::KITTY_TRAILER_LEN;
        snap[trailer_start..trailer_start + 8].copy_from_slice(&primary_bytes.to_le_bytes());
        snap[trailer_start + 8..trailer_start + 16].copy_from_slice(&alt_bytes.to_le_bytes());
        e.restore_snapshot(&snap).unwrap();
        e
    };
    let mut vt_alt = make_screen_near_cap(0, crate::KITTY_TRANSFER_MAX_BYTES - 32, true);
    vt_alt.feed(format!("\x1b_Ga=T,f=32,s=2,v=2,i=9,q=2,m=1;{}", "A".repeat(64)).as_bytes(), &mut Vec::new());
    let alt_snap = vt_alt.export_snapshot(8 << 20).unwrap();
    assert_eq!(crate::engine::KittyTrailer::split(&alt_snap).1.abort_pending, [false, true]);
    vt_alt.feed(b"\x1b\\", &mut Vec::new());
    assert_eq!(vt_alt.kitty_transfers_aborted(), 1);

    let mut vt_both =
        make_screen_near_cap(crate::KITTY_TRANSFER_MAX_BYTES - 32, crate::KITTY_TRANSFER_MAX_BYTES - 32, false);
    vt_both
        .feed(format!("\x1b_Ga=T,f=32,s=2,v=2,i=9,q=2,m=1;{}\x1b[?1049h", "A".repeat(64)).as_bytes(), &mut Vec::new());
    vt_both.feed(format!("\x1b_Ga=T,f=32,s=2,v=2,i=9,q=2,m=1;{}", "A".repeat(64)).as_bytes(), &mut Vec::new());
    let both_snap = vt_both.export_snapshot(8 << 20).unwrap();
    assert_eq!(crate::engine::KittyTrailer::split(&both_snap).1.abort_pending, [true, true]);

    // 4. Final transmits (including smaller/same-size overwrites and `a=T`) reset the transfer
    //    counter, whereas `a=d` deletes and `a=p` placements during an in-flight `m=1` must not.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let px4x4 = zeros_base64(4 * 4 * 4);
    vt.feed(format!("\x1b_Ga=t,f=32,s=4,v=4,i=2,q=2;{px4x4}\x1b\\").as_bytes(), &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), 0);
    // Smaller overwrite (4x4 -> 1x1) on the same image ID resets the transfer counter.
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), 0, "smaller overwrite must reset transfer counter");
    // Same-size overwrite with `a=T`, fed 1 byte per slice, also resets the transfer counter.
    let overwrite_display = format!("\x1b_Ga=T,f=32,s=1,v=1,i=2,q=2,C=1;{px}\x1b\\");
    vt.feed_paced(overwrite_display.as_bytes(), false, &mut Vec::new(), &mut |_| 1);
    assert_eq!(vt.kitty_transfer_bytes(), 0, "same-size a=T overwrite must reset transfer counter");
    // Keep image i=4 alive so we can place it (`a=p`) during an in-flight `m=1` transfer.
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=4,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), 0);
    vt.feed(b"\x1b_Ga=T,f=32,s=2,v=2,i=3,q=2,m=1;AAAAAAAA\x1b\\", &mut Vec::new());
    let mid = vt.kitty_transfer_bytes();
    assert!(mid > 0);
    vt.feed(b"\x1b_Ga=p,i=4,q=2,C=1\x1b\\", &mut Vec::new());
    assert!(
        vt.kitty_transfer_bytes() >= mid,
        "placing image i=4 (a=p) must not reset in-flight transfer counter (was {mid}, now {})",
        vt.kitty_transfer_bytes()
    );
    vt.feed(b"\x1b_Ga=d,d=I,i=2,q=2\x1b\\", &mut Vec::new());
    assert!(
        vt.kitty_transfer_bytes() >= mid,
        "deleting unrelated image i=2 must not reset in-flight transfer counter (was {mid}, now {})",
        vt.kitty_transfer_bytes()
    );

    // 4b. Direct coverage of `KittyCmd` streaming parser states (header terminators, passed-over
    //     bytes, numeric keys, animation frames, malformed fail-closed, split slices, codec).
    let mut cmd = crate::engine::KittyCmd::default();
    assert!(!cmd.is_final_transmit(), "empty header without `;` must be refused");
    cmd.feed(b";");
    assert!(cmd.is_final_transmit(), "empty header with `;` parses as final transmit");
    cmd.reset();
    cmd.feed(b"a=t\x1b\\");
    assert!(cmd.is_final_transmit(), "ESC terminator must finish a=t without overwriting action");
    cmd.reset();
    cmd.feed(b"i=1;,m=1");
    assert!(cmd.is_final_transmit(), "semicolon must stop header parsing before payload");
    cmd.reset();
    cmd.feed(b"i=1;");
    cmd.feed(b"a=d,m=1");
    assert!(cmd.is_final_transmit(), "Payload state must persist across split slices");
    cmd.reset();
    cmd.feed(b"z=-1,a=T,m=1,m=0;AAAA");
    assert!(cmd.is_final_transmit(), "negative z-index and m=1,m=0 with a=T must parse as final transmit");
    cmd.reset();
    cmd.feed(b"a=116,m=00;AAAA");
    assert!(cmd.is_final_transmit(), "numeric a=116 ('t') and m=00 must parse as final transmit");
    cmd.reset();
    cmd.feed(b"a=84,m=01;AAAA");
    assert!(!cmd.is_final_transmit(), "numeric m=01 must parse as more=true");
    cmd.reset();
    cmd.feed(b"a=f,m=0;AAAA");
    assert!(cmd.is_final_transmit(), "a=f animation frame final chunk must parse as final transmit");
    cmd.reset();
    cmd.feed(b"\xffa=p,i=1,q=2\x1b\\");
    assert!(!cmd.is_final_transmit(), "passed-over 0xff before a=p must not misclassify as transmit");
    cmd.reset();
    cmd.feed(b" =1,a=p,i=1,q=2\x1b\\");
    assert!(!cmd.is_final_transmit(), "unknown 1-byte space key before a=p must not hide a=p");
    cmd.reset();
    cmd.feed(b";=1,a=p");
    assert!(cmd.is_final_transmit(), "leading semicolon in Key0 must stop header parsing before payload");
    cmd.reset();
    cmd.feed(b"a=p,xx=1,a=t\x1b\\");
    assert!(
        !cmd.is_final_transmit(),
        "multi-byte key enters sticky ValueIgnored/KeyIgnored so trailing a=t is ignored"
    );
    cmd.reset();
    cmd.feed(b"a=p,z=111111111111,a=t\x1b\\");
    assert!(!cmd.is_final_transmit(), "overlong >11-byte value enters sticky ValIgnored so trailing a=t is ignored");
    cmd.reset();
    cmd.feed(b"a=p,a=000000000084\x1b\\");
    assert!(!cmd.is_final_transmit(), "overlong >11-byte numeric a= enters ValIgnored without committing");
    cmd.reset();
    cmd.feed(b"a=p,=1,a=t;AAAA");
    assert!(!cmd.is_final_transmit(), "empty key '=' enters sticky ValIgnored so trailing a=t is ignored");
    cmd.reset();
    cmd.feed(b"=1\x1b\\");
    assert!(cmd.is_final_transmit(), "empty key '=' enters ValIgnored (not KeyIgnored) and keeps default a=t");
    cmd.reset();
    cmd.feed(b"xx=1\x1b\\");
    assert!(cmd.is_final_transmit(), "multi-byte key '=' enters sticky ValIgnored and keeps default a=t at ST");
    cmd.reset();
    cmd.feed(b"abcdefghijkl=1\x1b\\");
    assert!(cmd.is_final_transmit(), "KeyIgnored (>11-byte key) '=' enters ValIgnored and keeps default a=t at ST");
    cmd.reset();
    cmd.feed(b"abcdefghijkl=1,yy\x1b\\");
    assert!(!cmd.is_final_transmit(), "ValIgnored ',' transitions to KeyIgnored, which fails closed at ST without '='");
    cmd.reset();
    cmd.feed(b"abcdefghijkl=1,yy;AAAA\x1b\\");
    assert!(!cmd.is_final_transmit(), "KeyIgnored ignores ';' (matching libghostty-vt) and fails closed at ST");
    cmd.reset();
    cmd.feed(b"abcdefghijkl=1;,yy\x1b\\");
    assert!(cmd.is_final_transmit(), "ValIgnored ';' enters Payload so trailing ',yy' is payload not KeyIgnored");
    cmd.reset();
    cmd.feed(b"a=t,xx=1;AAAA");
    assert!(cmd.is_final_transmit(), "ValIgnored ending at ';' preserves previously committed a=t");
    cmd.reset();
    cmd.feed(b"a=t,xx;AAAA");
    assert!(cmd.is_final_transmit(), "short KeyOther (<=11 bytes) ending at ';' enters Payload like libghostty-vt");
    cmd.reset();
    cmd.feed(b"a=t,abcdefghijk;AAAA");
    assert!(cmd.is_final_transmit(), "exact 11-byte key ending at ';' still enters Payload like libghostty-vt");
    cmd.reset();
    cmd.feed(b"a=t,x;AAAA");
    assert!(cmd.is_final_transmit(), "1-byte stray key before ';' enters Payload like libghostty-vt");
    cmd.reset();
    cmd.feed(b"a;AAAA");
    assert!(cmd.is_final_transmit(), "1-byte 'a' key before ';' enters Payload keeping default a=t");
    cmd.reset();
    cmd.feed(b"a=+116,m=+0;AAAA");
    assert!(cmd.is_final_transmit(), "Zig parseInt leading '+' numeric syntax accepted");
    cmd.reset();
    cmd.feed(b"a=1_16,m=0_0;AAAA");
    assert!(cmd.is_final_transmit(), "Zig parseInt '_' digit separator accepted");
    // Comma inside a key is appended to the key buffer in `libghostty-vt` (`Parser.feed`):
    // `,a=t` / `a,m=0` enter multi-byte `ValIgnored` (keeping default `a=t`), and `,,;` enters `Payload`.
    for ok_comma_key in [&b",a=t"[..], b"a,m=0", b"a=t,,;AAAA", b"a=t,k,;AAAA"] {
        cmd.reset();
        cmd.feed(ok_comma_key);
        assert!(
            cmd.is_final_transmit(),
            "comma-in-key header {:?} matches libghostty-vt Parser.feed as final transmit",
            String::from_utf8_lossy(ok_comma_key)
        );
    }
    // Fail-closed on malformed headers.
    for bad in [
        &b"xx\x1b\\"[..],
        b"abcdefghijkl;AAAA",
        b"a=t,i=1,",
        b"a\x1b\\",
        b"a=;AAAA",
        b"a=+;AAAA",
        b"a=+x;AAAA",
        b"a=x84;AAAA",
        b"a=tx;AAAA",
        b"a=116@;AAAA",
        b"a=10@;AAAA",
        b"m=0@;AAAA",
        b"m=2;AAAA",
        b"m=x;AAAA",
        b"m=+;AAAA",
        b"m=;AAAA",
    ] {
        cmd.reset();
        cmd.feed(bad);
        assert!(!cmd.is_final_transmit(), "malformed Kitty header {:?} must fail closed", String::from_utf8_lossy(bad));
    }
    cmd.reset();
    cmd.feed(b"m=1");
    assert!(!cmd.is_final_transmit(), "m=1 continuation must not be classified as final transmit");
    cmd.reset();
    cmd.feed(b"a=d,m=1");
    assert!(!cmd.is_final_transmit());
    cmd.reset();
    assert!(!cmd.is_final_transmit(), "reset restores Key0 (refused without `;`)");
    cmd.feed(b";");
    assert!(cmd.is_final_transmit(), "reset + `;` restores default final-transmit state");
    for hdr in 0u8..=15 {
        for piece_len in [0u8, 1, 11] {
            for vs in 0u8..=6 {
                for flags in [0u8, 1, 2, 4, 8, 16, 32, 64, 127] {
                    let mut raw = [0u8; crate::engine::KittyCmd::ENCODED_LEN];
                    raw[0] = hdr + piece_len * 16;
                    raw[1] = vs;
                    raw[2] = flags;
                    raw[3..7].copy_from_slice(&116u32.to_le_bytes());
                    raw[7..11].copy_from_slice(&42u32.to_le_bytes());
                    let decoded = crate::engine::KittyCmd::decode(raw).expect("valid KittyCmd must decode");
                    assert_eq!(decoded.encode(), raw, "KittyCmd round-trip failed for {raw:?}");
                }
            }
        }
    }
    let mut bad_len = [0u8; crate::engine::KittyCmd::ENCODED_LEN];
    bad_len[0] = 12 << 4;
    assert!(crate::engine::KittyCmd::decode(bad_len).is_none());
    let mut bad_vs = [0u8; crate::engine::KittyCmd::ENCODED_LEN];
    bad_vs[1] = 7;
    assert!(crate::engine::KittyCmd::decode(bad_vs).is_none());
    let mut bad_flags = [0u8; crate::engine::KittyCmd::ENCODED_LEN];
    bad_flags[2] = 128;
    assert!(crate::engine::KittyCmd::decode(bad_flags).is_none());

    // 5. `0x18` (CAN) under `wait_ground` returns `APC_END | GROUND` and must clear `ApcState::Kitty`,
    //    and `OSC_END` followed immediately by `G` must not enter `ApcState::Kitty`.
    let mut vt = restore_near_cap();
    let open = format!("\x1b_Ga=T,f=32,s=2,v=2,i=8,q=2,m=1;{}", "A".repeat(128));
    vt.feed(open.as_bytes(), &mut Vec::new());
    let mut tail = vec![0x18u8];
    tail.extend_from_slice(b"PLAIN_STDOUT_TEXT_NOT_KITTY");
    vt.feed(&tail, &mut Vec::new());
    assert_eq!(vt.kitty_transfers_aborted(), 1);
    assert_eq!(vt.kitty_transfer_bytes(), 0, "plain stdout after CAN under wait_ground must not count as Kitty");
    vt.feed(b"\x1b]0;title\x07GHOSTS_AFTER_OSC\r\n", &mut Vec::new());
    assert_eq!(vt.kitty_transfer_bytes(), 0, "OSC_END followed by 'G' must not be misclassified as APC_START");

    // 6. DECCOLM reconciliation disarms DEC mode 40 so a later `\x1b[?3l` without `?40h` does not resize.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(120, 24))).unwrap();
    let mut ev = Vec::new();
    vt.feed(b"\x1b[?40h\x1b[?3l", &mut ev);
    assert!(ev.contains(&VtEvent::EpochChanged));
    ev.clear();
    vt.feed(b"\x1b[?3l", &mut ev);
    assert!(
        !ev.contains(&VtEvent::EpochChanged),
        "mode 40 must be disarmed after DECCOLM reconcile so bare CSI ?3l does not reflow"
    );
}

/// Builds a valid RFC 1950 zlib stream that inflates to `uncompressed_len` zero bytes using fixed
/// Huffman deflate (length=258, distance=1 back-references: ~13 bits per 258 zeros).
fn zlib_zeros(uncompressed_len: usize) -> Vec<u8> {
    fn put_bits(out: &mut Vec<u8>, acc: &mut u32, nbits: &mut u32, val: u32, count: u32) {
        *acc |= val << *nbits;
        *nbits += count;
        while *nbits >= 8 {
            out.push((*acc & 0xff) as u8);
            *acc >>= 8;
            *nbits -= 8;
        }
    }
    let mut out = vec![0x78u8, 0x01]; // zlib header: CMF=0x78, FLG=0x01
    let (mut acc, mut nbits) = (0u32, 0u32);
    put_bits(&mut out, &mut acc, &mut nbits, 1, 1); // BFINAL = 1
    put_bits(&mut out, &mut acc, &mut nbits, 1, 2); // BTYPE = 01 (fixed Huffman)
    if uncompressed_len > 0 {
        // Literal 0 -> 8-bit fixed code 00110000 reversed = 0x0c.
        put_bits(&mut out, &mut acc, &mut nbits, 0x0c, 8);
        let mut rem = uncompressed_len - 1;
        while rem >= 258 {
            // Length 258 = symbol 285 -> 8-bit fixed code 11000101 reversed = 0xa3; dist 1 = code 0 (5 bits).
            put_bits(&mut out, &mut acc, &mut nbits, 0xa3, 8);
            put_bits(&mut out, &mut acc, &mut nbits, 0, 5);
            rem -= 258;
        }
        while rem > 0 {
            put_bits(&mut out, &mut acc, &mut nbits, 0x0c, 8);
            rem -= 1;
        }
    }
    // End-of-block symbol 256 -> 7-bit fixed code 0000000.
    put_bits(&mut out, &mut acc, &mut nbits, 0, 7);
    if nbits > 0 {
        out.push((acc & 0xff) as u8);
    }
    // Adler-32 of N zero bytes: s1 = 1, s2 = (1 + N) mod 65521.
    let s1: u32 = 1;
    let s2: u32 = (1u64 + uncompressed_len as u64).rem_euclid(65521) as u32;
    let adler = (s2 << 16) | s1;
    out.extend_from_slice(&adler.to_be_bytes());
    out
}

/// Audit-8 Slice 1 regressions: B1 (`o=z` zlib bomb live allocator cap), B2 (passed-over bytes
/// before `G` + SOS/PM ignore), H1 (`KittyCmd` differentials mid-transfer), H2 (compound 80-col
/// `DECCOLM`), M1 (placement-cap hysteresis), M2 (mode 2026 preserved across snapshot restore),
/// and L2 (off-ground `preserve_blink` preserves `DEFAULT_CURSOR_BLINK`).
#[test]
fn audit8_slice1_vt_kitty_zlib_passed_over_deccolm_hysteresis_and_restore_modes() {
    // B1: Live allocator refuses 400 MiB `o=z` RGBA and PNG zlib bombs without RSS spike (both
    // on fresh terminals and on terminals restored from a snapshot).
    let tiny_zlib_b64 = base64_encode(&zlib_zeros(64));
    let raw_bomb = format!("\x1b_Ga=t,f=32,s=10000,v=10000,i=1,o=z,q=2;{tiny_zlib_b64}\x1b\\");
    let png_bomb_b64 = base64_encode(&zlib_zeros(160 << 20));
    let png_bomb = format!("\x1b_Ga=t,f=100,i=2,o=z,q=2;{png_bomb_b64}\x1b\\");

    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt.feed(raw_bomb.as_bytes(), &mut Vec::new());
    let (peak1, refused1) = vt.alloc_usage();
    assert!(refused1 > 0, "400 MiB o=z RGBA allocation must be refused by live allocator");
    assert!(peak1 < 128 << 20, "400 MiB o=z RGBA peak {peak1} exceeded live cap");
    vt.feed(png_bomb.as_bytes(), &mut Vec::new());
    let (peak2, refused2) = vt.alloc_usage();
    assert!(refused2 > refused1, "160 MiB o=z PNG doubling must be refused by live allocator");
    assert!(peak2 <= crate::engine::LIVE_TERMINAL_MAX_BYTES);
    // Legitimate image still loads cleanly afterwards.
    let px = kitty_px([11, 22, 33, 255]);
    vt.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=5,q=2,C=1;{px}\x1b\\").as_bytes(), &mut Vec::new());
    assert_eq!(vt.placement_counts().get(&5), Some(&1));

    // Restored terminal also keeps live allocator caps active (`set_live_caps`, never `usize::MAX`).
    let snap = vt.export_snapshot(8 << 20).unwrap();
    let mut restored = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    restored.restore_snapshot(&snap).unwrap();
    restored.feed(raw_bomb.as_bytes(), &mut Vec::new());
    let (r_peak, r_refused) = restored.alloc_usage();
    assert!(r_refused > 0, "restored terminal must keep live allocator cap active");
    assert!(r_peak < 128 << 20, "restored terminal peak {r_peak} exceeded live cap");

    // B2: Passed-over bytes (`0xff`, `0x98`) before `G` inside an APC, AND SOS (`\x1bX`) / PM
    // (`\x1b^`) strings (which `libghostty-vt` executes as Kitty APCs too), must all enter
    // `ApcState::Kitty` and accumulate transfer bytes (even split 1 byte per slice).
    let mut vt_po = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt_po.feed(format!("\x1bXGa=T,f=32,s=1,v=1,i=1,q=2,C=1;{px}\x1b\\").as_bytes(), &mut Vec::new());
    assert_eq!(vt_po.placement_counts().get(&1), Some(&1), "libghostty-vt executes Kitty inside SOS");
    vt_po.feed(b"\x1bXGa=t,m=1;AAAAAAAA\x1b\\", &mut Vec::new());
    let after_sos = vt_po.kitty_transfer_bytes();
    assert!(after_sos > 0, "SOS Kitty transfer must count toward kitty_transfer_bytes");
    vt_po.feed(b"\x1b^Ga=t,m=1;AAAAAAAA\x1b\\", &mut Vec::new());
    assert!(vt_po.kitty_transfer_bytes() > after_sos, "PM Kitty transfer must count toward kitty_transfer_bytes");
    let before_po = vt_po.kitty_transfer_bytes();
    vt_po.feed_paced(b"\x1b_\xff\x98Ga=T,f=32,s=2,v=2,i=3,q=2,m=1;AAAAAAAA\x1b\\", false, &mut Vec::new(), &mut |_| 1);
    assert!(
        vt_po.kitty_transfer_bytes() > before_po,
        "passed-over bytes before 'G' must still enter ApcState::Kitty and accumulate transfer bytes"
    );

    // Crafted snapshot with `ApcState::Opened` mid-CSI + `\x9fG` must not panic on `cmd_offset > consumed`.
    let mut vt_desync = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt_desync.feed(b"\x1b[1", &mut Vec::new());
    let mut bad_snap = vt_desync.export_snapshot(1 << 20).unwrap();
    let apc_idx = bad_snap.len() - crate::engine::KITTY_TRAILER_LEN + 17;
    bad_snap[apc_idx] = 1; // ApcState::Opened while library is in csi_param
    let mut vt_desync2 = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt_desync2.restore_snapshot(&bad_snap).unwrap();
    vt_desync2.feed(b"\x9fG", &mut Vec::new());
    // At-ground snapshot with forged `ApcState::Opened` must sanitize to `ApcState::Outside`.
    let mut vt_gnd = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut gnd_snap = vt_gnd.export_snapshot(1 << 20).unwrap();
    let gnd_apc_idx = gnd_snap.len() - crate::engine::KITTY_TRAILER_LEN + 17;
    gnd_snap[gnd_apc_idx] = 1;
    vt_gnd.restore_snapshot(&gnd_snap).unwrap();
    vt_gnd.feed(b"G_NOT_KITTY", &mut Vec::new());
    assert_eq!(vt_gnd.kitty_transfer_bytes(), 0, "at-ground restore must sanitize ApcState::Opened to Outside");

    // H1: Header differentials (`0xff`, leading ` =1`, sticky `ValIgnored`/`KeyIgnored`, >11-byte
    // value/numeric `a=`) must NOT reset an in-flight `m=1` transfer byte counter.
    let mut vt_h1 = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut Vec::new());
    vt_h1.feed(b"\x1b_Ga=T,f=32,s=2,v=2,i=3,q=2,m=1;AAAAAAAA\x1b\\", &mut Vec::new());
    let mid = vt_h1.kitty_transfer_bytes();
    assert!(mid > 0);
    for bypass in [
        &b"\x1b_G\xffa=p,i=1,q=2,C=1\x1b\\"[..],
        b"\x1b_G =1,a=p,i=1,q=2,C=1\x1b\\",
        b"\x1b_Ga=p,i=1,q=2,C=1,xx=1,a=t\x1b\\",
        b"\x1b_Ga=p,i=1,q=2,C=1,z=111111111111,a=t\x1b\\",
        b"\x1b_Ga=p,i=1,q=2,C=1,a=000000000084\x1b\\",
        b"\x1b_G\xffa=d,d=I,i=2,q=2\x1b\\",
        b"\x1b_G =1,a=d,d=I,i=1,q=2\x1b\\",
    ] {
        vt_h1.feed(bypass, &mut Vec::new());
        assert!(
            vt_h1.kitty_transfer_bytes() >= mid,
            "H1 bypass {:?} reset in-flight transfer counter (was {mid}, now {})",
            String::from_utf8_lossy(bypass),
            vt_h1.kitty_transfer_bytes()
        );
    }

    // H2: Compound `\x1b[?40;3h\x1b[?3l`, `\x1b[?40;3h\x1b[?3;40l` (80-col), `\x1b[?40;3h\x1b[?40l`
    // (132-col), and split-feed `\x1b` + `[?40;3h\x1b[?3;40l` must all disarm mode 40 and emit
    // `EpochChanged`.
    for (cols, seqs) in [
        (80u16, vec![&b"\x1b[?40;3h\x1b[?3l"[..]]),
        (80, vec![&b"\x1b[?40;3h\x1b[?3;40l"[..]]),
        (132, vec![&b"\x1b[?40;3h\x1b[?40l"[..]]),
        (80, vec![&b"\x1b"[..], &b"[?40;3h\x1b[?3;40l"[..]]),
    ] {
        let mut vtc = GhosttyEngine::new(GhosttyConfig::new(grid(cols, 24))).unwrap();
        let mut ev = Vec::new();
        for s in seqs {
            vtc.feed(s, &mut ev);
        }
        assert!(ev.contains(&VtEvent::EpochChanged), "H2 {cols}-col compound DECCOLM must emit EpochChanged: {ev:?}");
        ev.clear();
        vtc.feed(b"\x1b[?3h", &mut ev);
        assert!(
            !ev.contains(&VtEvent::EpochChanged),
            "mode 40 must be disarmed after H2 {cols}-col DECCOLM so bare CSI ?3h does not resize"
        );
    }

    // M1: Exactly MAX_IMAGE_PLACEMENTS (4096) does not evict; 4097 evicts with hysteresis to <= 3/4.
    let mut vt_m1 = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    let mut batch = Vec::new();
    for id in 1..=(crate::MAX_IMAGE_PLACEMENTS as u32) {
        use std::io::Write as _;
        let _ = write!(batch, "\x1b_Ga=T,f=32,s=1,v=1,i={id},q=2,C=1;{px}\x1b\\");
    }
    vt_m1.feed(&batch, &mut Vec::new());
    assert_eq!(vt_m1.placement_counts().values().sum::<usize>(), crate::MAX_IMAGE_PLACEMENTS);
    let extra = format!("\x1b_Ga=T,f=32,s=1,v=1,i={},q=2,C=1;{px}\x1b\\", crate::MAX_IMAGE_PLACEMENTS as u32 + 1);
    vt_m1.feed(extra.as_bytes(), &mut Vec::new());
    let remaining: usize = vt_m1.placement_counts().values().sum();
    assert!(
        remaining <= crate::MAX_IMAGE_PLACEMENTS * 3 / 4,
        "placement cap must evict with hysteresis to <= {} (got {remaining})",
        crate::MAX_IMAGE_PLACEMENTS * 3 / 4
    );

    // M2: Snapshot restore preserves DEC mode 2026 (`sync_output_held`) for both zero and non-zero cell_px.
    let mut vt_m2 = GhosttyEngine::new(GhosttyConfig::new(grid(40, 5))).unwrap();
    vt_m2.feed(b"\x1b[?2026h", &mut Vec::new());
    let snap_2026 = vt_m2.export_snapshot(1 << 20).unwrap();
    for cell_px in [CellPx::default(), CellPx { width: 8, height: 16 }] {
        let mut cfg = GhosttyConfig::new(grid(40, 5));
        cfg.cell_px = cell_px;
        let mut r = GhosttyEngine::new(cfg).unwrap();
        r.restore_snapshot(&snap_2026).unwrap();
        let mut rev = Vec::new();
        r.feed(b"\x1b[?2026l", &mut rev);
        assert!(
            rev.contains(&VtEvent::SyncOutput(false)),
            "restored mode 2026 must remain active until CSI ?2026l (cell_px={cell_px:?}): {rev:?}"
        );
    }

    // L2: Off-ground restore with `cursor_defaults = Some((Block, false))` and active mode 12=true
    // preserves mode 12=true AND keeps `DEFAULT_CURSOR_BLINK = false` so CSI 0 q resets to false.
    let cfg_l2 = GhosttyConfig::new(grid(40, 5));
    let mut vt_l2 = GhosttyEngine::new(cfg_l2.clone()).unwrap();
    vt_l2.set_cursor_defaults(CursorShape::Block, false);
    vt_l2.feed(b"\x1b[?12h\x1b[", &mut Vec::new()); // off-ground mid-CSI
    assert!(!vt_l2.at_ground());
    let snap_l2 = vt_l2.export_snapshot(1 << 20).unwrap();
    let mut r_l2 = GhosttyEngine::new(cfg_l2).unwrap();
    r_l2.set_cursor_defaults(CursorShape::Block, false);
    r_l2.restore_snapshot(&snap_l2).unwrap();
    assert!(r_l2.meta().cursor.blinking, "restored mode 12=true must be preserved off-ground");
    r_l2.feed(b"0m\x1b[0 q", &mut Vec::new()); // finish CSI, then DECSCUSR 0 (reset to default)
    assert!(!r_l2.meta().cursor.blinking, "CSI 0 q must restore DEFAULT_CURSOR_BLINK=false after off-ground restore");
}

#[test]
fn audit9_vt_png_dim_image_store_unplaced_prune_placement_stride_osc52_and_probe_abandon() {
    use crate::image_store::{IMAGE_STORE_ENTRY_OVERHEAD, MAX_PNG_DIMENSION, png_rgba_pixel_count};

    // B1: Per-axis PNG dimension cap rejects 10_001×1 and 1×10_001 before `UnfilteringBuffer` runs.
    assert_eq!(
        png_rgba_pixel_count(MAX_PNG_DIMENSION, 1, crate::SESSION_IMAGE_STORAGE_BYTES),
        Some(MAX_PNG_DIMENSION as usize)
    );
    assert_eq!(
        png_rgba_pixel_count(1, MAX_PNG_DIMENSION, crate::SESSION_IMAGE_STORAGE_BYTES),
        Some(MAX_PNG_DIMENSION as usize)
    );
    assert_eq!(png_rgba_pixel_count(MAX_PNG_DIMENSION + 1, 1, crate::SESSION_IMAGE_STORAGE_BYTES), None);
    assert_eq!(png_rgba_pixel_count(1, MAX_PNG_DIMENSION + 1, crate::SESSION_IMAGE_STORAGE_BYTES), None);

    // H2: ImageStore charges `IMAGE_STORE_ENTRY_OVERHEAD` and shrinks `lru` capacity after compaction.
    let mut big_store = ImageStore::new(1000 * (4 + IMAGE_STORE_ENTRY_OVERHEAD));
    let mut hashes = Vec::new();
    for i in 0u32..500 {
        hashes.push(big_store.insert_encoded(ImageEncoding::Png, i.to_le_bytes().to_vec()).unwrap());
    }
    assert_eq!(big_store.used_bytes(), 500 * (4 + IMAGE_STORE_ENTRY_OVERHEAD));
    // Insert one big blob occupying the entire cap -> evicts all 500 tiny blobs; next touch compacts & shrinks.
    let huge = big_store
        .insert_encoded(
            ImageEncoding::Png,
            vec![0xAA; 1000 * (4 + IMAGE_STORE_ENTRY_OVERHEAD) - IMAGE_STORE_ENTRY_OVERHEAD],
        )
        .unwrap();
    assert_eq!(big_store.len(), 1);
    for _ in 0..70 {
        assert!(big_store.touch(huge));
    }
    assert!(big_store.lru_capacity() <= 256, "lru capacity must shrink after compaction: {}", big_store.lru_capacity());

    // H1: `MAX_STORED_IMAGES_PER_SCREEN` bounds unplaced `a=t`/`a=f` floods deterministically per
    // screen without touching the other screen or relying on non-deterministic `alloc.live_bytes`.
    assert_eq!(crate::engine::MAX_STORED_IMAGES_PER_SCREEN, 8192);
    let img_store = Arc::new(Mutex::new(ImageStore::default()));
    let mk_vt = || {
        let mut cfg = GhosttyConfig::new(grid(40, 6));
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(Arc::clone(&img_store));
        GhosttyEngine::new(cfg).unwrap()
    };
    let mut vt_h1 = mk_vt();
    let baseline = vt_h1.alloc_live_bytes();
    assert!(baseline > 1, "live terminal must report real live allocator bytes (got {baseline})");
    let px = kitty_px([1, 2, 3, 255]);
    let mut ev = Vec::new();
    // Exact boundary (`stored_images == max_stored_images`) must NOT prune existing images, and
    // repeatedly overwriting the same explicit `i=1` (e.g. 60 FPS video) must keep tracked count = 1.
    vt_h1.set_max_stored_images(2);
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt_h1.feed(b"\x1b_Ga=p,i=1,p=1,q=2,C=1\x1b\\", &mut ev);
    for _ in 0..10 {
        vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    assert_eq!(vt_h1.stored_images_tracked(), 1, "overwriting explicit i=1 must not grow tracked count");
    // Failed m=0 after m=1 (i=1) MUST clear stale active_transmit_id so a later auto-assigned `a=t`
    // (i=0) counts as a brand-new stored image instead of aliasing `i=1` (Verifier #1)!
    vt_h1.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2,m=1;AQ==\x1b\\\x1b_Gm=0,q=2;\x1b\\", &mut ev);
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_h1.stored_images_tracked(), 2, "failed m=0 must not leak stale i=1 onto auto-assigned a=t");
    // Reset to clean state and verify 3-chunk overwrite of i=1 keeps tracked count == 1.
    vt_h1 = mk_vt();
    vt_h1.set_max_stored_images(2);
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt_h1.feed(
        b"\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2,m=1;AQ==\x1b\\\x1b_Gm=1,q=2;Ag==\x1b\\\x1b_Gm=0,q=2;AwQ=\x1b\\",
        &mut ev,
    );
    assert_eq!(vt_h1.stored_images_tracked(), 1, "3-chunk overwrite of i=1 must propagate explicit id");
    // Untrusted `a=d,d=A` must NOT wipe tracked unplaced stored-image counts (Verifier #2)!
    vt_h1.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=2,q=2,C=1;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_h1.stored_images_tracked(), 2);
    vt_h1.feed(b"\x1b_Ga=d,d=A,q=2\x1b\\", &mut ev);
    assert_eq!(vt_h1.stored_images_tracked(), 2, "untrusted d=A must not zero tracked unplaced image count");
    // Snapshot + restore preserves exact explicit `stored_image_ids` on BOTH screens (Verifier #3):
    // overwriting unplaced i=1 after restore must keep tracked count == 2 (never 3)!
    let snap_det = vt_h1.export_snapshot(4 << 20).expect("export deterministic snapshot");
    let mut vt_det = mk_vt();
    vt_det.set_max_stored_images(2);
    vt_det.restore_snapshot(&snap_det).expect("restore deterministic snapshot");
    vt_det.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_det.stored_images_tracked(), 2, "restored engine must retain exact explicit stored_image_ids");
    vt_h1.feed(b"\x1b_Ga=p,i=1,p=1,q=2,C=1\x1b\\", &mut ev);
    assert_eq!(vt_h1.images().len(), 1, "stored_images == max_stored_images must NOT prune");

    // Mid-APC (`!handle_at_ground`) with stored_images > max_stored_images defers pruning until ground!
    // Must not execute `delete_all` while in `escape` state between `\x1b` and `\\` (which would leave
    // the trailing `\\` printed as a literal backslash on screen!).
    vt_h1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=3,q=2;{px}\x1b\\\x1b_Gopen_apc").as_bytes(), &mut ev);
    assert!(!vt_h1.at_ground(), "deferred mid-APC prune must not corrupt an open APC");
    vt_h1.feed(b"\x1b\\", &mut ev);
    assert!(vt_h1.at_ground());
    assert!(vt_h1.images().is_empty(), "deferred prune must execute once parser returns to ground");
    assert_eq!(vt_h1.stored_images_tracked(), 0);
    let full_h1 = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 5, col: 39 } };
    assert!(
        !vt_h1.text_of(full_h1, 256).contains('\\'),
        "deferred prune must wait for ground and never leak a stray ST backslash: {:?}",
        vt_h1.text_of(full_h1, 256)
    );

    // Unplaced 1×1 `a=t` flood (both explicit distinct IDs and auto-assigned omitted `i=`) past
    // `max_stored_images` prunes deterministically per screen without touching the other screen!
    vt_h1.set_max_stored_images(32);
    // Upload an image on alternate screen first (`?47h`/`?47l` preserves alt screen contents),
    // then return to primary and flood primary.
    vt_h1.feed(format!("\x1b[?47h\x1b_Ga=T,f=32,s=1,v=1,i=77,q=2,C=1;{px}\x1b\\\x1b[?47l").as_bytes(), &mut ev);
    for id in 1u32..=256 {
        let cmd = format!("\x1b_Ga=t,f=32,s=1,v=1,i={id},q=2;{px}\x1b\\");
        vt_h1.feed(cmd.as_bytes(), &mut ev);
    }
    for _ in 0..100 {
        let cmd = format!("\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\");
        vt_h1.feed(cmd.as_bytes(), &mut ev);
    }
    assert!(vt_h1.stored_images_tracked() <= 32, "tracked stored images must stay <= cap");
    assert_eq!(vt_h1.alloc_usage().1, 0, "pruning must prevent allocator OOM refusals");
    // Prove image i=1 was actually pruned on primary.
    vt_h1.feed(b"\x1b_Ga=p,i=1,p=99,q=2,C=1\x1b\\", &mut ev);
    assert!(vt_h1.images().is_empty(), "pruned unplaced image i=1 must no longer exist");
    // Prove alt-screen image i=77 survived untouched (per-screen cap, no alt-screen blackout!).
    vt_h1.feed(b"\x1b[?47h", &mut ev);
    assert_eq!(vt_h1.images().len(), 1, "primary flood must never prune alt-screen images");
    // Snapshot + restore preserves deterministic stored-image counter across Keyframe.
    let snap = vt_h1.export_snapshot(4 << 20).expect("export snapshot");
    let mut vt_restored = mk_vt();
    vt_restored.set_max_stored_images(32);
    vt_restored.restore_snapshot(&snap).expect("restore snapshot");
    assert_eq!(vt_restored.stored_images_tracked(), vt_h1.stored_images_tracked());

    // M1 & Review #3: At exact `MAX_IMAGE_PLACEMENTS - 256` (3840), repeated updates do NOT trigger
    // near-cap eviction; at `MAX_IMAGE_PLACEMENTS` (4096) with distinct images `i=1..=4096`:
    //   1. Pure alt-screen toggles (`\x1b[?1049h\x1b[?1049l` × 10) trigger ZERO scans and ZERO
    //      evictions (`placement_cap_gen` is per-screen `[u64; 2]`).
    //   2. 3 near-cap Kitty updates keep 4096 and the 4th evicts down to `<= 3072` with hysteresis,
    //      leaving surviving images whose 500 subsequent in-place updates advance `images_gen` while
    //      amortizing `placement_total` scans!
    let mut vt_m1 = mk_vt();
    vt_m1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    let mut batch = String::new();
    for p in 1..=(crate::MAX_IMAGE_PLACEMENTS - 256) {
        batch.push_str(&format!("\x1b_Ga=p,i=1,p={p},q=2,C=1\x1b\\"));
    }
    vt_m1.feed(batch.as_bytes(), &mut ev);
    let mut boundary_spam = String::new();
    for _ in 0..1_100 {
        boundary_spam.push_str("\x1b_Ga=p,i=1,p=1,q=2,C=1\x1b\\");
    }
    vt_m1.feed(boundary_spam.as_bytes(), &mut ev);
    assert_eq!(
        vt_m1.images().len(),
        crate::MAX_IMAGE_PLACEMENTS - 256,
        "exact MAX_IMAGE_PLACEMENTS - 256 boundary must NOT trigger near-cap eviction"
    );

    let mut vt_m1_exact = mk_vt();
    let mut fill_all = String::new();
    for id in 1..=crate::MAX_IMAGE_PLACEMENTS {
        fill_all.push_str(&format!("\x1b_Ga=T,f=32,s=1,v=1,i={id},p=1,q=2,C=1;{px}\x1b\\"));
    }
    vt_m1_exact.feed(fill_all.as_bytes(), &mut ev);
    assert_eq!(vt_m1_exact.images().len(), crate::MAX_IMAGE_PLACEMENTS);

    // 10 pure alt-screen toggles must cause 0 scans and delete 0 primary images (Review #3).
    let scans_before_toggles = vt_m1_exact.placement_total_scans();
    for _ in 0..10 {
        vt_m1_exact.feed(b"\x1b[?1049h\x1b[?1049l", &mut ev);
    }
    assert_eq!(
        vt_m1_exact.placement_total_scans(),
        scans_before_toggles,
        "pure alt-screen toggles without Kitty commands must never scan placements"
    );
    assert_eq!(
        vt_m1_exact.images().len(),
        crate::MAX_IMAGE_PLACEMENTS,
        "pure alt-screen toggles must never delete valid primary images"
    );

    let mut updates_until_evict = 0usize;
    while vt_m1_exact.images().len() == crate::MAX_IMAGE_PLACEMENTS && updates_until_evict < 10 {
        vt_m1_exact.feed(b"\x1b_Ga=p,i=4096,p=1,q=2,C=1\x1b\\", &mut ev);
        updates_until_evict += 1;
    }
    assert_eq!(updates_until_evict, 4, "at exact cap, near-cap scans #1..#3 keep 4096 and scan #4 (4th update) evicts");
    assert_eq!(
        vt_m1_exact.images().len(),
        crate::MAX_IMAGE_PLACEMENTS * 3 / 4,
        "hysteresis eviction of 1-placement-per-image set must retain exact 3/4 cap (3072)"
    );
    // Pick a genuinely surviving image ID (highest IDs survive deterministic tie-break sort).
    let surviving_id = *vt_m1_exact.placement_counts().keys().next().expect("surviving image after 3/4 eviction");
    let gen_before = vt_m1_exact.generations().images;
    let scans_before = vt_m1_exact.placement_total_scans();
    let mut spam = String::new();
    for _ in 0..500 {
        spam.push_str(&format!("\x1b_Ga=p,i={surviving_id},p=1,q=2,C=1\x1b\\"));
    }
    vt_m1_exact.feed(spam.as_bytes(), &mut ev);
    assert!(
        vt_m1_exact.generations().images > gen_before,
        "spamming a surviving image ID must actually advance images generation"
    );
    let scans_delta = vt_m1_exact.placement_total_scans() - scans_before;
    assert_eq!(
        scans_delta, 0,
        "500 in-place updates after 1024-headroom hysteresis eviction must require 0 placement scans (got {scans_delta})"
    );

    // M2 & Verifier #7: `copy_ghostty_string_capped` bounds both length AND heap capacity to
    // `max_bytes` even when `text.len < max_bytes` (pure invalid or mixed invalid+valid UTF-8).
    for sample in [vec![0xFFu8; 4], vec![0xFFu8; 64], b"\xFFabcde".to_vec()] {
        let gs = ghostty_vt_rs_sys::String { ptr: sample.as_ptr(), len: sample.len() };
        // SAFETY: `sample` is live for this call.
        let capped = unsafe { crate::engine::copy_ghostty_string_capped(&gs, 10) }.unwrap();
        assert!(capped.len() <= 10, "capped clipboard string must stay <= max_bytes (got {})", capped.len());
        assert!(
            capped.capacity() <= 10,
            "capped clipboard string (len={}) must not exceed max_bytes capacity (got {})",
            sample.len(),
            capped.capacity()
        );
    }
    let mut coalesced = Vec::new();
    coalesce_feed_events(
        vec![
            VtEvent::Clipboard { selection: String::from("c"), data: String::from("first") },
            VtEvent::Clipboard { selection: String::from("c"), data: String::from("second") },
        ],
        &mut coalesced,
    );
    assert_eq!(coalesced, vec![VtEvent::Clipboard { selection: String::from("c"), data: String::from("second") }]);

    // L1 & Review #17/#19: non-query `feed_named_probe` abandons an in-flight `m=1` direct
    // transfer (even one that already holds a complete 4-byte 1×1 RGBA pixel payload!), whereas
    // an `a=q` query probe does NOT clobber an unrelated in-flight `m=1` transfer.
    let mut vt_l1 = mk_vt();
    let mut l1_ev = Vec::new();
    vt_l1.feed(b"\x1b_Ga=T,f=32,s=1,v=1,i=1,t=d,C=1,m=1;AQIDBA==\x1b\\", &mut l1_ev);
    let (consumed, entered) = vt_l1.feed_until_apc(b"\x1b_", &mut l1_ev);
    assert_eq!(consumed, 2);
    assert!(entered);
    l1_ev.clear();
    // First send an `a=q` query probe: must NOT abort i=1's in-flight `m=1` transfer!
    let q_probe = crate::NamedImageProbe::parse(b"Ga=q,f=32,i=9,s=1,t=102,v=1;AA==\x1b\\\x1b_".to_vec()).unwrap();
    assert!(q_probe.is_query());
    vt_l1.feed_named_probe(&q_probe, &mut l1_ev);
    // Close the re-opened APC with empty m=0 on i=1 -> i=1 must STILL commit cleanly!
    vt_l1.feed(b"Gm=0,q=2;\x1b\\", &mut l1_ev);
    assert_eq!(vt_l1.images().len(), 1, "a=q probe must not clobber an unrelated in-flight m=1 transfer");

    // Now start a second in-flight m=1 transfer (i=3, complete 4-byte RGBA) and send a non-query
    // `a=t` probe for i=2: i=3 MUST be abandoned (not committed) and reply must be for i=2.
    vt_l1.feed(b"\x1b_Ga=T,f=32,s=1,v=1,i=3,t=d,C=1,m=1;AQIDBA==\x1b\\", &mut l1_ev);
    let (consumed2, entered2) = vt_l1.feed_until_apc(b"\x1b_", &mut l1_ev);
    assert_eq!(consumed2, 2);
    assert!(entered2);
    l1_ev.clear();
    let probe = crate::NamedImageProbe::parse(b"Ga=116,f=32,i=2,s=1,t=102,v=1;AA==\x1b\\\x1b_".to_vec()).unwrap();
    assert!(!probe.is_query());
    vt_l1.feed_named_probe(&probe, &mut l1_ev);
    let replies: Vec<String> = l1_ev
        .iter()
        .filter_map(|e| match e {
            VtEvent::DeviceResponse(b) => Some(String::from_utf8_lossy(b).into_owned()),
            _ => None,
        })
        .collect();
    assert!(
        replies.iter().all(|r| !r.contains("i=3;OK")),
        "in-flight m=1 transfer for i=3 must be abandoned before probing i=2: {replies:?}"
    );
    assert!(replies.iter().any(|r| r.contains("i=2;")), "probe must produce native reply for i=2: {replies:?}");
    assert_eq!(vt_l1.images().len(), 1, "abandoned i=3 must not have been committed");
}

#[test]
fn audit9_r2_vt_h1_bypasses_and_b4_wrapped_tail_blank() {
    let px = "AQIDBA=="; // 4-byte 1x1 RGBA
    let mk_vt = |cols: u16| {
        let store = Arc::new(Mutex::new(ImageStore::new(4 << 20)));
        GhosttyEngine::new(GhosttyConfig {
            size: GridSize {
                cols: std::num::NonZeroU16::new(cols).unwrap(),
                rows: std::num::NonZeroU16::new(6).unwrap(),
            },
            cell_px: CellPx { width: 8, height: 16 },
            scrollback_lines: 64,
            allow_images: true,
            terminfo_name: String::from("xterm-256color"),
            image_store: Some(store),
            host_name: String::new(),
        })
        .unwrap()
    };

    // 1. Comma-in-key (`,,;` and `,k,;`) over APC and SOS MUST count toward stored_images_tracked
    // and prune at max_stored_images, while trailing comma without `;` is refused.
    let mut cmd_trailing = crate::engine::KittyCmd::default();
    cmd_trailing.feed(b"a=t,i=1,m=1,");
    assert_eq!(cmd_trailing.outcome(), crate::engine::KittyCmdOutcome::Refused);
    let mut vt = mk_vt(40);
    vt.set_max_stored_images(3);
    let mut ev = Vec::new();
    vt.feed(format!("\x1bXGa=t,f=32,s=1,v=1,q=2,,;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 1, "SOS comma-in-key `,,;` must be counted");
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,q=2,k,;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 2, "APC comma-in-key `,k,;` must be counted");
    vt.feed(format!("\x1bXGa=t,f=32,s=1,v=1,q=2,,;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 3);
    vt.feed(format!("\x1bXGa=t,f=32,s=1,v=1,q=2,,;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 0, "4th comma-in-key commit must trigger prune");

    // 2. `a=f` animation-frame flood (single-chunk and chunked) on explicit `i=1` MUST increment
    // stored_images_tracked (never deduplicate under i=1) and trigger pruning.
    let mut vt_f = mk_vt(40);
    vt_f.set_max_stored_images(3);
    vt_f.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 1);
    vt_f.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 2, "single-chunk a=f must increment tracked count");
    vt_f.feed(b"\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2,m=1;AQ==\x1b\\\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 3, "chunked a=f must increment tracked count");
    vt_f.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 0, "a=f flood must prune past max_stored_images");

    // 3. All 3 `active_transmit_id` spoofing/poisoning vectors MUST fail closed and count every
    // auto-assigned image (both live and after snapshot/restore + screen switch!).
    let mut vt_s = mk_vt(40);
    vt_s.set_max_stored_images(10);
    vt_s.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=1,q=2,C=1;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_s.stored_images_tracked(), 1);
    // Vector 3a: continuation-chunk `i=1` spoofing on an auto-assigned `m=1` transfer.
    vt_s.feed(b"\x1b_Ga=t,f=32,s=1,v=1,q=2,m=1;AQ==\x1b\\\x1b_Gm=0,i=1,q=2;AgME\x1b\\", &mut ev);
    assert_eq!(vt_s.stored_images_tracked(), 2, "continuation i=1 spoof must not alias i=1");
    // Vector 3b: rejected `m=1` (`f=999,i=1`) followed by single-chunk auto `a=t`.
    vt_s.feed(format!("\x1b_Ga=t,f=999,i=1,m=1,q=2;\x1b\\\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_s.stored_images_tracked(), 3, "rejected m=1 must not poison next auto a=t");
    // Vector 3c: CAN (0x18)-aborted `m=1` (`i=1`) followed by non-Kitty APC (`\x1b_Xhello\x1b\\`)
    // MUST NOT poison `in_chunked_transmit` (kills `&& -> ||` in `feed_paced`) or next auto `a=t`!
    vt_s.feed(
        format!("\x1b_Ga=t,i=1,m=1\x18\x1b_Xhello\x1b\\\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(),
        &mut ev,
    );
    assert_eq!(vt_s.stored_images_tracked(), 4, "CAN-aborted m=1 + non-Kitty APC must not poison i=2");
    vt_s.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_s.stored_images_tracked(), 4, "overwriting i=2 must stay deduplicated at 4");
    vt_s.feed(format!("\x1b_Ga=t,i=1,m=1\x18\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_s.stored_images_tracked(), 5, "CAN-aborted m=1 must not poison next auto a=t");
    // Direct test of fail-closed `KittyCmdOutcome::Refused` commit increment.
    vt_s.simulate_refused_kitty_commit();
    assert_eq!(vt_s.stored_images_tracked(), 6, "Refused commit advancing images_gen must fail closed");
    // Post-restore hydration on BOTH active and inactive screens using `?47h`/`?47l` (which keeps
    // alt-screen Kitty images alive across screen switches, unlike `?1049h` which clears alt!).
    vt_s.feed(b"\x1b[?47h", &mut ev);
    vt_s.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=7,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    // Export snapshot while ALT screen is active (tests active_screen == 1 hydration in restore;
    // `libghostty-vt` snapshots only the active screen's Kitty graphics storage).
    let snap_alt_active = vt_s.export_snapshot(4 << 20).expect("export alt-active");
    let mut vt_alt_r = mk_vt(40);
    vt_alt_r.set_max_stored_images(10);
    vt_alt_r.restore_snapshot(&snap_alt_active).expect("restore alt-active");
    vt_alt_r
        .feed(format!("\x1b_Ga=t,f=999,i=7,m=1,q=2;\x1b\\\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_alt_r.stored_images_tracked(), 2, "alt-active restore must hydrate i=7 gen immediately");
    // Switch back from ALT to inactive PRIMARY (?47l): rejected m=1 poisoning i=1 must still count!
    vt_alt_r.feed(b"\x1b[?47l", &mut ev);
    assert_eq!(vt_alt_r.stored_images_tracked(), 6);
    vt_alt_r
        .feed(format!("\x1b_Ga=t,f=999,i=1,m=1,q=2;\x1b\\\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(
        vt_alt_r.stored_images_tracked(),
        7,
        "switching from alt-active restore to inactive primary via ?47l must still count poisoned auto a=t"
    );
    // DECCOLM (`?40h`) + `?47l` in the same slice triggers `reconcile_pty_size_divergence`
    // and returns early before `update_scroll_and_screen` — poisoned auto a=t must still count!
    let mut vt_deccolm = mk_vt(40);
    vt_deccolm.set_max_stored_images(10);
    vt_deccolm.restore_snapshot(&snap_alt_active).expect("restore alt-active for DECCOLM switch");
    vt_deccolm.feed(b"\x1b[?40h\x1b[?47l", &mut ev);
    assert_eq!(vt_deccolm.stored_images_tracked(), 6);
    vt_deccolm
        .feed(format!("\x1b_Ga=t,f=999,i=1,m=1,q=2;\x1b\\\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(
        vt_deccolm.stored_images_tracked(),
        7,
        "DECCOLM + ?47l switch through reconcile_pty_size_divergence must still count poisoned auto a=t"
    );
    // Also verify primary-active restore hydrates primary i=1 immediately.
    vt_s.feed(b"\x1b[?47l", &mut ev);
    let snap = vt_s.export_snapshot(4 << 20).expect("export");
    let mut vt_r = mk_vt(40);
    vt_r.set_max_stored_images(10);
    vt_r.restore_snapshot(&snap).expect("restore");
    vt_r.feed(format!("\x1b_Ga=t,f=999,i=1,m=1,q=2;\x1b\\\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_r.stored_images_tracked(), 7, "post-restore active screen must hydrate i=1 gen");

    // 4. B4 wrapped tail cell distinction: true `SPACER_HEAD` is omitted at col `cols - 1`,
    // whereas unresolved Kitty placeholder (`U+10EEEE`) and `ECH 1`-erased cell emit an explicit `' '`.
    let mut vt_w = mk_vt(20);
    vt_w.feed("https://example.com\u{FF0E}evil.com".as_bytes(), &mut ev);
    let mut rows = Vec::new();
    vt_w.extract_viewport_rows(&[0, 1], &mut rows);
    assert_ne!(rows[0].flags & PackedRow::FLAG_WRAPPED, 0);
    assert_ne!(rows[0].flags & PackedRow::FLAG_WRAP_SPACER, 0, "true SPACER_HEAD must set FLAG_WRAP_SPACER");
    let spacer_end = rows[0].runs.last().map_or(0, |r| r.col_start + r.col_len);
    assert_eq!(spacer_end, 19, "true SPACER_HEAD at cols-1 must remain omitted");

    // Styled `SPACER_HEAD` (non-default background) must BOTH emit the styled tail run for
    // painting AND set `FLAG_WRAP_SPACER` so local text/word/link extractors skip column `cols - 1`.
    let mut vt_styled = mk_vt(10);
    vt_styled.feed("\x1b[44mabcdefghi界".as_bytes(), &mut ev);
    rows.clear();
    vt_styled.extract_viewport_rows(&[0, 1], &mut rows);
    assert_ne!(rows[0].flags & PackedRow::FLAG_WRAPPED, 0);
    assert_ne!(rows[0].flags & PackedRow::FLAG_WRAP_SPACER, 0, "styled SPACER_HEAD must set FLAG_WRAP_SPACER");
    let styled_end = rows[0].runs.last().map_or(0, |r| r.col_start + r.col_len);
    assert_eq!(styled_end, 10, "styled SPACER_HEAD run must be emitted for background painting");

    let mut vt_ph = mk_vt(20);
    vt_ph.feed(format!("https://example.com{PLACEHOLDER}\u{FF0E}evil.com").as_bytes(), &mut ev);
    rows.clear();
    vt_ph.extract_viewport_rows(&[0, 1], &mut rows);
    assert_ne!(rows[0].flags & PackedRow::FLAG_WRAPPED, 0);
    assert_eq!(rows[0].flags & PackedRow::FLAG_WRAP_SPACER, 0, "unresolved placeholder must not set FLAG_WRAP_SPACER");
    assert!(rows[0].pieces.is_empty(), "unresolved placeholder has no piece");
    let ph_end = rows[0].runs.last().map_or(0, |r| r.col_start + r.col_len);
    assert_eq!(ph_end, 20, "unresolved placeholder at cols-1 must emit explicit space run");
    assert!(rows[0].text.ends_with(' '));

    let mut vt_ech = mk_vt(20);
    vt_ech.feed("https://example.comX\u{FF0E}evil.com\x1b[1;20H\x1b[1X".as_bytes(), &mut ev);
    rows.clear();
    vt_ech.extract_viewport_rows(&[0, 1], &mut rows);
    // Either `ECH 1` clears `FLAG_WRAPPED` (preventing any join) or keeps it with an explicit `' '` run.
    let ech_end = rows[0].runs.last().map_or(0, |r| r.col_start + r.col_len);
    assert!(
        (rows[0].flags & PackedRow::FLAG_WRAPPED) == 0 || ech_end == 20,
        "ECH 1 at cols-1 must not leave an omitted wrapped tail cell"
    );
}

/// Round-3 adversarial fixes:
/// 1. BLOCKER: `a=a` animation frame switch bumping `image[1].generation` + poisoned `active_transmit_id = 1`
///    MUST NOT bypass `H1` (`img_gen > prev_gen` required for explicit `i=` deduplication).
/// 2. HIGH: PTY-sent `a=d` and internal `enforce_placement_cap` `a=d` reset `in_chunked_transmit`,
///    `active_transmit_id`, `kitty.bytes`, and `abort_pending`.
/// 3. MEDIUM: Explicit single-chunk `a=f` resolves `eff_id = 0` even when `in_chunked_transmit` is set.
/// 4. MEDIUM: `KittyCmd` parser matches `libghostty-vt` on `m=2`/`m=x`, `t=f`/`t=d`, trailing/double `_`,
///    and checked `u32` overflow.
#[test]
fn audit9_r3_vt_kitty_anim_delete_frame_and_parser_fixes() {
    use crate::engine::{KittyCmd, KittyCmdOutcome};

    let px = "AQIDBA=="; // 4-byte 1x1 RGBA
    let mk_vt = || {
        let mut cfg = GhosttyConfig::new(grid(40, 10));
        cfg.allow_images = true;
        GhosttyEngine::new(cfg).unwrap()
    };

    // 1. BLOCKER: `a=a` generation mutation + poisoned `active_transmit_id` must NOT freeze tracked count!
    let mut vt = mk_vt();
    vt.set_max_stored_images(8);
    let mut ev = Vec::new();
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 2);
    for round in 0..5u32 {
        let frame = if round % 2 == 0 { 2 } else { 1 };
        // Use `a=t,o=x,i=1,m=1` (valid 1-char `o=` in `KittyCmd`, rejected by `libghostty-vt`
        // `Transmission.parse` BEFORE touching `ImageStorage`) to poison
        // `in_chunked_transmit = true, active_transmit_id = 1` while keeping stored image `i=1`
        // alive so `query_image_generation_by_id(1)` returns `Some(G_anim) == Some(prev_gen)`
        // (directly exercising `img_gen > prev_gen`!).
        let poison = format!("\x1b_Ga=a,i=1,c={frame},q=2\x1b\\\x1b_Ga=t,o=x,i=1,m=1,q=2;\x1b\\");
        vt.feed(poison.as_bytes(), &mut ev);
        assert_eq!(
            vt.chunked_transmit_state(),
            (true, 1),
            "poison sequence must enter in_chunked_transmit with active_transmit_id=1 (non-vacuous H1 precondition)"
        );
        let auto_commit = format!("\x1b_Ga=t,f=32,s=1,v=1,q=2;{px}\x1b\\");
        vt.feed(auto_commit.as_bytes(), &mut ev);
    }
    assert_eq!(
        vt.stored_images_tracked(),
        7,
        "a=a + poisoned active_transmit_id must charge every auto-assigned a=t commit"
    );
    // Genuine explicit overwrite of `i=1` (even after `a=a`) still deduplicates!
    vt.feed(format!("\x1b_Ga=a,i=1,c=2,q=2\x1b\\\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt.stored_images_tracked(), 7, "legitimate i=1 overwrite must still deduplicate");

    // 2a. HIGH: PTY-sent `a=d` aborts `storage.loading` in libghostty-vt -> clears chunk ID state
    // while keeping `kitty_transfer_bytes` monotonic (fail-closed against malformed `a=d`!).
    let mut vt_del = mk_vt();
    vt_del.set_max_stored_images(20);
    vt_del.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_del.stored_images_tracked(), 1);
    vt_del.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2,m=1;AQ==\x1b\\", &mut ev);
    let mid_del = vt_del.kitty_transfer_bytes();
    assert!(mid_del > 0);
    vt_del.feed(b"\x1b_Ga=d,d=i,i=999,q=2\x1b\\", &mut ev);
    assert!(vt_del.kitty_transfer_bytes() >= mid_del, "PTY a=d must not reset KITTY_TRANSFER_MAX_BYTES");
    // Now a legitimate chunked overwrite of `i=2` must capture `active_transmit_id = 2` and deduplicate!
    vt_del.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2,m=1;AQ==\x1b\\\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
    assert_eq!(vt_del.stored_images_tracked(), 1, "chunked overwrite of i=2 after a=d must deduplicate");
    assert_eq!(vt_del.kitty_transfer_bytes(), 0, "committing i=2 resets kitty_transfer_bytes");

    // 2b. HIGH: Internal `enforce_placement_cap` `delete_all` and `d=I` clear chunk transfer state & bytes!
    let mut vt_cap = mk_vt();
    vt_cap.set_max_stored_images(4);
    vt_cap.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt_cap.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt_cap.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=9,q=2,m=1;AQ==\x1b\\", &mut ev);
    assert!(vt_cap.kitty_transfer_bytes() > 0);
    vt_cap.set_max_stored_images(1);
    vt_cap.feed(b" ", &mut ev);
    assert_eq!(vt_cap.kitty_transfer_bytes(), 0, "enforce_placement_cap delete_all must reset kitty_transfer_bytes");
    assert_eq!(vt_cap.stored_images_tracked(), 0);
    // Also verify `d=I` placement-cap eviction clears `kitty_transfer_bytes`.
    let mut vt_pcap = mk_vt();
    vt_pcap.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    let mut flood = String::new();
    for p in 1..=(crate::MAX_IMAGE_PLACEMENTS as u32) {
        use std::fmt::Write;
        let _ = write!(flood, "\x1b_Ga=p,i=1,p={p},q=2\x1b\\");
    }
    vt_pcap.feed(flood.as_bytes(), &mut ev);
    // Open an `m=1` transfer (`kitty_transfer_bytes > 0`), then add 1 more placement -> triggers `d=I`!
    vt_pcap.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=9,q=2,m=1;AQ==\x1b\\", &mut ev);
    assert!(vt_pcap.kitty_transfer_bytes() > 0);
    vt_pcap.feed(b"\x1b_Ga=p,i=1,p=99999,q=2\x1b\\", &mut ev);
    assert_eq!(vt_pcap.kitty_transfer_bytes(), 0, "enforce_placement_cap d=I must reset kitty_transfer_bytes");

    // 3. MEDIUM: Explicit single-chunk `a=f` must resolve `eff_id = 0` even when `in_chunked_transmit` is set!
    // Use `a=t,o=x,i=1,m=1` to poison `in_chunked_transmit = true, active_transmit_id = 1`
    // without touching stored image `i=1`, then send single-chunk `a=f` targeting `i=1` (which
    // bumps `image[1].generation` via frame addition and MUST charge `stored_images_auto`).
    let mut vt_f = mk_vt();
    vt_f.set_max_stored_images(20);
    vt_f.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 1);
    vt_f.feed(b"\x1b_Ga=t,o=x,i=1,m=1,q=2;\x1b\\", &mut ev);
    assert_eq!(vt_f.chunked_transmit_state(), (true, 1), "non-vacuous H1 precondition");
    vt_f.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_f.stored_images_tracked(), 2, "explicit single-chunk a=f must always charge stored_images_auto");

    // 4. MEDIUM: `KittyCmd` parser differentials (`m=2`/`m=x`, `t=f`/`t=d`, `_` rules, checked `u32` overflow, `a=d`).
    let parse = |hdr: &[u8]| {
        let mut c = KittyCmd::default();
        c.feed(hdr);
        c.outcome()
    };
    assert_eq!(parse(b"a=t,i=1,m=2;"), KittyCmdOutcome::MoreTransmit { id: 1, is_frame: false });
    assert_eq!(parse(b"a=t,i=1,m=x;"), KittyCmdOutcome::MoreTransmit { id: 1, is_frame: false });
    assert_eq!(parse(b"a=t,i=1,m=0;"), KittyCmdOutcome::FinalTransmit { id: 1, is_frame: false, non_direct: false });
    assert_eq!(parse(b"a=t,t=f,i=1,m=1;"), KittyCmdOutcome::FinalTransmit { id: 1, is_frame: false, non_direct: true });
    assert_eq!(parse(b"a=t,t=s,i=1,m=1;"), KittyCmdOutcome::FinalTransmit { id: 1, is_frame: false, non_direct: true });
    assert_eq!(parse(b"a=t,t=t,i=1,m=1;"), KittyCmdOutcome::FinalTransmit { id: 1, is_frame: false, non_direct: true });
    assert_eq!(parse(b"a=t,t=x,i=1,m=1;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,t=x,t=d,i=1,m=1;"), KittyCmdOutcome::MoreTransmit { id: 1, is_frame: false });
    assert_eq!(
        parse(b"a=t,t=x,t=f,i=1,m=1;"),
        KittyCmdOutcome::FinalTransmit { id: 1, is_frame: false, non_direct: true }
    );
    assert_eq!(parse(b"a=d,d=a,t=x;"), KittyCmdOutcome::Delete);
    assert_eq!(parse(b"a=t,t=f,t=d,i=1,m=1;"), KittyCmdOutcome::MoreTransmit { id: 1, is_frame: false });
    assert_eq!(parse(b"a=t,t=100,i=1,m=1;"), KittyCmdOutcome::MoreTransmit { id: 1, is_frame: false });
    assert_eq!(parse(b"a=d,d=i,i=1"), KittyCmdOutcome::Delete);
    assert_eq!(parse(b"a=100,d=i,i=1"), KittyCmdOutcome::Delete);
    assert_eq!(parse(b"a=d,a=t,i=3;"), KittyCmdOutcome::FinalTransmit { id: 3, is_frame: false, non_direct: false });
    assert_eq!(parse(b"a=t,i=1_0;"), KittyCmdOutcome::FinalTransmit { id: 10, is_frame: false, non_direct: false });
    assert_eq!(parse(b"a=t,i=1__0;"), KittyCmdOutcome::FinalTransmit { id: 10, is_frame: false, non_direct: false });
    assert_eq!(parse(b"a=t,i=+1__0;"), KittyCmdOutcome::FinalTransmit { id: 10, is_frame: false, non_direct: false });
    assert_eq!(parse(b"a=t,i=1_;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,i=_1;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,i=+_1;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,i=1x0;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,i=9999999999;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,m=1_;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,t=;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"a=t,t=1_;"), KittyCmdOutcome::Refused);
    assert_eq!(parse(b"t"), KittyCmdOutcome::Refused);
    // Live `m=2` chunked overwrite of `i=1` must deduplicate instead of charging `stored_images_auto`!
    let mut vt_m2 = mk_vt();
    vt_m2.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_m2.stored_images_tracked(), 1);
    vt_m2.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2,m=2;AQ==\x1b\\\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
    assert_eq!(vt_m2.stored_images_tracked(), 1, "m=2 chunked overwrite of i=1 must deduplicate");
    // `t=f,m=1` must NOT poison `in_chunked_transmit`!
    vt_m2.feed(
        format!("\x1b_Ga=t,t=f,i=99,m=1,q=2;AA==\x1b\\\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(),
        &mut ev,
    );
    assert_eq!(vt_m2.stored_images_tracked(), 2);
    vt_m2.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_m2.stored_images_tracked(), 2, "t=f,m=1 must not poison subsequent i=2 overwrite");
}

#[test]
fn audit10_vt_snapshot_kitty_caps_continuations_cmd_differentials_and_probe_query() {
    use crate::engine::{ApcState, KittyCmd, KittyCmdOutcome, NamedImageProbe, derive_continuation_kitty_state};

    let px = "AQIDBA=="; // 1x1 RGBA
    let mk_vt = || {
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        GhosttyEngine::new(cfg).unwrap()
    };
    let mut ev = Vec::new();

    // 1. Audit-10 #1: Hostile snapshot with stripped KittyTrailer cannot zero out stored_images_tracked
    //    or bypass `max_stored_images + 16`, nor hide a mid-Kitty-APC continuation!
    let mut src = mk_vt();
    for i in 1..=25u32 {
        src.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i={i},q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    let full_snap = src.export_snapshot(4 << 20).unwrap();
    // Strip the KittyTrailer by keeping only the libghostty-vt prefix (the last `KITTY_TRAILER_LEN + 25*4` bytes).
    let raw_snap = &full_snap[..full_snap.len() - crate::engine::KITTY_TRAILER_LEN - 25 * 4];
    // (a) Restoring into an engine with `max_stored_images = 4` (cap = 4 + 16 = 20 < 25) MUST fail,
    //     while `max_stored_images = 9` (exact boundary cap = 9 + 16 = 25) MUST succeed!
    let mut small = mk_vt();
    small.set_max_stored_images(4);
    assert!(
        small.restore_snapshot(raw_snap).is_err(),
        "snapshot declaring 25 Kitty images must be rejected when max_stored_images + 16 = 20"
    );
    let mut exact_primary = mk_vt();
    exact_primary.set_max_stored_images(9);
    exact_primary.restore_snapshot(raw_snap).unwrap();
    assert_eq!(exact_primary.stored_images_tracked(), 25, "exact boundary cap=25 must restore and track all 25");

    // (a2) Alternate-screen cap enforcement (exact boundary passes, +2 rejects) AND inactive-screen
    //      lazy hydration (primary explicit IDs must NOT double-count when restored while on alt-screen!).
    let mut alt_src = mk_vt();
    for i in 1..=6u32 {
        alt_src.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i={i},q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    alt_src.feed(b"\x1b[?1049h", &mut ev);
    for i in 1..=22u32 {
        alt_src.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i={i},q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    let alt_full_snap = alt_src.export_snapshot(4 << 20).unwrap();
    let alt_raw_snap = &alt_full_snap[..alt_full_snap.len() - crate::engine::KITTY_TRAILER_LEN - (6 + 22) * 4];
    let mut alt_too_small = mk_vt();
    alt_too_small.set_max_stored_images(4); // cap = 20 < 22 (strictly +2 over cap)
    assert!(
        alt_too_small.restore_snapshot(alt_raw_snap).is_err(),
        "alt-screen snapshot declaring 22 Kitty images must be rejected when cap=20"
    );
    let mut alt_exact = mk_vt();
    alt_exact.set_max_stored_images(6); // exact cap = 6 + 16 = 22
    alt_exact.restore_snapshot(&alt_full_snap).unwrap();
    assert_eq!(alt_exact.stored_images_tracked(), 22);
    // Exiting alt-screen must hydrate primary lazily WITHOUT double-counting its 6 explicit IDs!
    alt_exact.feed(b"\x1b[?1049l", &mut ev);
    assert_eq!(
        alt_exact.stored_images_tracked(),
        6,
        "valid trailer must NOT double-count primary explicit IDs after alt-screen restore"
    );
    // Stripped trailer on alt-screen must STILL hydrate primary to 6 upon switching back, including
    // when the exit slice also triggers `reconcile_pty_size_divergence` via DEC mode 40 (`\x1b[?40h`)!
    for exit_seq in [b"\x1b[?1049l".as_slice(), b"\x1b[?1049l\x1b[?40h".as_slice()] {
        let mut alt_stripped = mk_vt();
        alt_stripped.set_max_stored_images(6);
        alt_stripped.restore_snapshot(alt_raw_snap).unwrap();
        assert_eq!(alt_stripped.stored_images_tracked(), 22);
        alt_stripped.feed(exit_seq, &mut ev);
        assert_eq!(
            alt_stripped.stored_images_tracked(),
            6,
            "stripped trailer must hydrate all 6 primary images on first switch back via {exit_seq:?}"
        );
    }
    // Full reset (`ESC c`) clears pending `restored_kitty_floor` as well.
    let mut alt_reset = mk_vt();
    alt_reset.set_max_stored_images(6);
    alt_reset.restore_snapshot(alt_raw_snap).unwrap();
    alt_reset.feed(b"\x1bc", &mut ev);
    assert_eq!(alt_reset.stored_images_tracked(), 0);

    // (b) Restoring into an engine with `max_stored_images = 10` (cap = 26 >= 25) succeeds and floors
    //     `stored_images_tracked()` to >= 25 even with the trailer stripped!
    let mut ok_dst = mk_vt();
    ok_dst.set_max_stored_images(10);
    ok_dst.restore_snapshot(raw_snap).unwrap();
    assert!(
        ok_dst.stored_images_tracked() >= 25,
        "stripped trailer must still account for all 25 restored Kitty images, got {}",
        ok_dst.stored_images_tracked()
    );
    // (c) Mid-Kitty-APC/SOS/PM snapshot with stripped trailer must derive `ApcState::Kitty` from
    //     the continuation buffer so finishing the control string counts `stored_images_tracked()`!
    for open in [
        b"\x1b_Ga=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1bXGa=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1b^Ga=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1b[1;2\x1b_Ga=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1b\x9fGa=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1b_Gfirst\x1b\x9fGa=t,f=32,s=1,v=1,q=2;".as_slice(),
        b"\x1b\x7f_Ga=t,f=32,s=1,v=1,q=2;".as_slice(),
    ] {
        let mut mid = mk_vt();
        mid.feed(open, &mut ev);
        let mid_snap = mid.export_snapshot(4 << 20).unwrap();
        let mid_raw = &mid_snap[..mid_snap.len() - crate::engine::KITTY_TRAILER_LEN];
        let mut mid_dst = mk_vt();
        mid_dst.restore_snapshot(mid_raw).unwrap();
        mid_dst.feed(format!("{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(
            mid_dst.stored_images_tracked(),
            1,
            "mid-Kitty snapshot with stripped trailer must still track committed image for {open:?}"
        );
    }
    // Direct oracle checks for `derive_continuation_kitty_state` (matches libghostty-vt VT500
    // semantics: C1 at ground/OSC/DCS is UTF-8/content, C1 inside escape/CSI opens APC, DEL in
    // escape preserves escape state, passed-over bytes, CAN/SUB/C1/ST exits).
    assert_eq!(derive_continuation_kitty_state(b"").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b[1;2").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\xf0\x9f").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x9f").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x98").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x9e").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b]0;\xc3\x9fGa=t,i=1,m=1;").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1bPq\xc3\x9fGa=t,i=1;").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t;\x9d0;\xc3\x9fGa=t;").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_").0, ApcState::Opened);
    assert_eq!(derive_continuation_kitty_state(b"\x1b[1;\x9f").0, ApcState::Opened);
    assert_eq!(derive_continuation_kitty_state(b"\x1b[1;\x98").0, ApcState::Opened);
    assert_eq!(derive_continuation_kitty_state(b"\x1b[1;\x9e").0, ApcState::Opened);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_\x9fG").0, ApcState::Kitty);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_XGa=t,i=7;").0, ApcState::Other);
    let (other_apc, other_cmd) = derive_continuation_kitty_state(b"\x1b_Xa=t,i=7;");
    assert_eq!(other_apc, ApcState::Other);
    assert_eq!(other_cmd.encode(), KittyCmd::default().encode());
    assert_eq!(ok_dst.continuation_buf_for_test(4096), Some(Vec::new()));
    let mut mid_probe = mk_vt();
    mid_probe.feed(b"\x1b_Ga=t,i=1;", &mut ev);
    let cont_full = mid_probe.continuation_buf_for_test(4096).expect("full continuation fits");
    assert_eq!(cont_full, b"\x1b_Ga=t,i=1;");
    assert_eq!(
        mid_probe.continuation_buf_for_test(cont_full.len()),
        Some(cont_full.clone()),
        "exact max_bytes == written must succeed"
    );
    assert_eq!(
        mid_probe.continuation_buf_for_test(cont_full.len() - 1),
        None,
        "written > max_bytes must return None instead of zero-filled bytes"
    );
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x1b").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x18").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x1a").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x9c").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x9b1;2").0, ApcState::Outside);
    assert_eq!(derive_continuation_kitty_state(b"\x1b_Ga=t,i=7;\x9d0;title").0, ApcState::Outside);
    let (apc_del, cmd_del) = derive_continuation_kitty_state(b"\x1b\x7f_Ga=t,i=7;");
    assert_eq!(apc_del, ApcState::Kitty);
    assert_eq!(cmd_del.outcome(), KittyCmdOutcome::FinalTransmit { id: 7, is_frame: false, non_direct: false });
    let (apc_double_esc, cmd_double_esc) = derive_continuation_kitty_state(b"\x1b\x1b_Ga=t,i=7;");
    assert_eq!(apc_double_esc, ApcState::Kitty);
    assert_eq!(cmd_double_esc.outcome(), KittyCmdOutcome::FinalTransmit { id: 7, is_frame: false, non_direct: false });
    let (apc_chained, cmd_chained) = derive_continuation_kitty_state(b"\x1b_Ga=t,i=1;\x1b^Ga=t,i=9;");
    assert_eq!(apc_chained, ApcState::Kitty);
    assert_eq!(cmd_chained.outcome(), KittyCmdOutcome::FinalTransmit { id: 9, is_frame: false, non_direct: false });

    // 2. Audit-10 #6 + PR #145 R5: Live `libghostty-vt` differential oracle tests!
    // (a) Non-direct (`t=t` / `t=f`) during an in-flight `m=1` transfer aborts `storage.loading` in
    //     `libghostty-vt` (`Transmission.parse` + `Handler.apcEnd`), so `track_kitty_transfers` must
    //     clear `in_chunked_transmit` and `active_transmit_id` instead of aliasing `i=2` onto `i=1`.
    for mid_chunk in [&b"\x1b_Gt=t,m=1,q=2;Ag==\x1b\\"[..], &b"\x1b_Gt=f,m=1,q=2;Ag==\x1b\\"[..]] {
        let mut vt_cont = mk_vt();
        vt_cont.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        vt_cont.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_cont.stored_images_tracked(), 2);
        for _ in 0..8 {
            vt_cont.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,m=1,q=2;AQ==\x1b\\", &mut ev);
            vt_cont.feed(mid_chunk, &mut ev);
            vt_cont.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=2,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        }
        assert_eq!(
            vt_cont.stored_images_tracked(),
            2,
            "non-direct chunk during m=1 must clear in_chunked_transmit so subsequent i=2 deduplicates"
        );
        assert_eq!(vt_cont.kitty_transfer_bytes(), 0, "subsequent i=2 commit must reset kitty_transfer_bytes");
    }
    // Also verify `t=t,m=0,i=2` mid-transfer does NOT alias onto `active_transmit_id=1`, while
    // invalid medium `t=x,m=1` is rejected by `libghostty-vt` WITHOUT clearing `storage.loading`.
    {
        let mut vt_nd0 = mk_vt();
        vt_nd0.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        vt_nd0.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,m=1,q=2;AQ==\x1b\\", &mut ev);
        vt_nd0.feed(b"\x1b_Ga=t,t=t,i=2,m=0,q=2;Ag==\x1b\\", &mut ev);
        vt_nd0.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_nd0.stored_images_tracked(), 1);
        for _ in 0..8 {
            vt_nd0.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=1,m=1,q=2;AQ==\x1b\\", &mut ev);
            vt_nd0.feed(b"\x1b_Gt=x,m=1,q=2;Ag==\x1b\\", &mut ev);
            vt_nd0.feed(b"\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
        }
        assert_eq!(
            vt_nd0.stored_images_tracked(),
            1,
            "invalid t=x during m=1 must preserve in_chunked_transmit like libghostty-vt"
        );
        assert!(!NamedImageProbe::parse(b"Ga=q,t=x;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query());
    }
    // (b) Poisoned `in_chunked_transmit` + chunked `a=f,i=1,r=1,m=1` must clear `active_transmit_id` to 0!
    let mut vt_af = mk_vt();
    vt_af.set_max_stored_images(20);
    vt_af.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_af.stored_images_tracked(), 1);
    vt_af.feed(b"\x1b_Ga=t,o=x,i=1,m=1,q=2;\x1b\\", &mut ev);
    assert_eq!(vt_af.chunked_transmit_state(), (true, 1), "non-vacuous H1 precondition");
    vt_af.feed(b"\x1b_Ga=f,f=32,s=1,v=1,i=1,r=1,m=1,q=2;AQ==\x1b\\\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
    assert_eq!(
        vt_af.stored_images_tracked(),
        2,
        "chunked a=f after poisoned in_chunked_transmit must clear active_transmit_id and charge stored_images_auto"
    );
    // (b2) PR #146 adversarial bypass: chunked `a=f,m=1` followed by rejected `o=x`/`d=x` commands
    //      that clear `in_chunked_transmit` and re-poison `active_transmit_id=1` (even across a
    //      snapshot/restore boundary) must NOT downgrade the closing `m=0` into an uncounted `i=1`
    //      overwrite — sticky `chunked_saw_frame` forces `eff_id = 0` until the commit advances
    //      `images_generation`, after which normal `i=1` overwrites deduplicate again.
    {
        let mut vt_bypass = mk_vt();
        vt_bypass.set_max_stored_images(20);
        vt_bypass.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_bypass.stored_images_tracked(), 1);
        for round in 0..3 {
            vt_bypass.feed(b"\x1b_Ga=f,f=32,s=1,v=1,i=1,m=1,q=2;AQ==\x1b\\", &mut ev);
            vt_bypass.feed(b"\x1b_Ga=t,o=x,m=0,q=2;\x1b\\", &mut ev);
            vt_bypass.feed(b"\x1b_Ga=d,d=j,q=2\x1b\\", &mut ev);
            vt_bypass.feed(b"\x1b_Ga=t,o=x,i=1,m=1,q=2;\x1b\\", &mut ev);
            assert_eq!(vt_bypass.chunked_transmit_state(), (true, 1));
            if round == 1 {
                let snap = vt_bypass.export_snapshot(4 * 1024 * 1024).expect("export mid-a=f snapshot");
                let mut restored = mk_vt();
                restored.set_max_stored_images(20);
                restored.restore_snapshot(&snap).expect("restore mid-a=f snapshot");
                vt_bypass = restored;
            }
            vt_bypass.feed(b"\x1b_Gm=0,q=2;AgME\x1b\\", &mut ev);
            assert_eq!(
                vt_bypass.stored_images_tracked(),
                2 + round,
                "round {round}: sticky chunked_saw_frame must charge stored_images_auto on a=f commit"
            );
        }
        // Once the frame commit cleared `chunked_saw_frame`, normal `a=t,i=1` overwrites deduplicate.
        vt_bypass.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_bypass.stored_images_tracked(), 4, "normal i=1 overwrite after committed a=f must deduplicate");
        // After `a=f,m=1` latches `chunked_saw_frame` and `a=d,d=i,i=999` aborts `storage.loading`
        // (clearing `in_chunked_transmit`), a subsequent `a=t,i=1,m=0` still fails closed (`eff_id = 0`,
        // charging +1 and clearing the latch), after which the next `a=t,i=1` deduplicates normally.
        vt_bypass.feed(b"\x1b_Ga=f,f=32,s=1,v=1,i=1,m=1,q=2;AQ==\x1b\\", &mut ev);
        vt_bypass.feed(b"\x1b_Ga=d,d=i,i=999,q=2\x1b\\", &mut ev);
        vt_bypass.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_bypass.stored_images_tracked(), 5, "latched chunked_saw_frame must fail closed on a=t,i=1");
        vt_bypass.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
        assert_eq!(vt_bypass.stored_images_tracked(), 5, "committed a=t must clear chunked_saw_frame");
    }
    // (c) Single-char `i=a` (= 97) and consecutive-underscore integers (`1__0`, `-1__0`, `-0__0`)
    //     must match `libghostty-vt`'s Zig `std.fmt.parseInt` live!
    let mut cmd_ia = KittyCmd::default();
    cmd_ia.feed(b"a=t,i=a;");
    assert_eq!(
        cmd_ia.outcome(),
        KittyCmdOutcome::FinalTransmit { id: u32::from(b'a'), is_frame: false, non_direct: false }
    );
    let mut cmd_da = KittyCmd::default();
    cmd_da.feed(b"a=d,d=i,i=a;");
    assert_eq!(cmd_da.outcome(), KittyCmdOutcome::Delete);
    let mut vt_ia = mk_vt();
    vt_ia.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=a,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    vt_ia.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=a,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_ia.stored_images_tracked(), 1, "repeated i=a overwrites must deduplicate");
    assert_eq!(vt_ia.kitty_transfer_bytes(), 0, "i=a commit must reset kitty_transfer_bytes");
    // Live differential oracle for consecutive underscores (`i=1__0`, `z=-1__0`, `a=d,d=a,x=1__0`):
    let mut vt_us = mk_vt();
    vt_us.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=10,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_us.stored_images_tracked(), 1);
    for _ in 0..8 {
        vt_us.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1__0,z=-1__0,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    assert_eq!(vt_us.stored_images_tracked(), 1, "i=1__0 / z=-1__0 must deduplicate onto i=10 like libghostty-vt");
    assert_eq!(vt_us.kitty_transfer_bytes(), 0, "i=1__0 / z=-1__0 commit must reset kitty_transfer_bytes");
    // `a=d,d=a,x=1__0` during `m=1` clears `storage.loading` in `libghostty-vt` and must clear `in_chunked_transmit`!
    vt_us.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=20,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(vt_us.stored_images_tracked(), 2);
    vt_us.feed(b"\x1b_Ga=t,f=32,s=1,v=1,i=10,m=1,q=2;AQ==\x1b\\", &mut ev);
    vt_us.feed(b"\x1b_Ga=d,d=a,x=1__0,q=2\x1b\\", &mut ev);
    vt_us.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=20,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert_eq!(
        vt_us.stored_images_tracked(),
        2,
        "a=d,d=a,x=1__0 during m=1 must clear in_chunked_transmit so i=20 deduplicates"
    );
    // 8-bit ST (`0x9c`) with `wait_ground && !at_ground` sets `APC_END | GROUND` in `stop.reached`
    // and must still commit Kitty transfer tracking on the active screen.
    let mut vt_c1 = mk_vt();
    vt_c1.feed(b"\x1b[?1049h", &mut ev);
    let mut c1_snap = vt_c1.export_snapshot(8 << 20).unwrap();
    let c1_flags_idx = c1_snap.len() - crate::engine::KITTY_TRAILER_LEN + 16;
    c1_snap[c1_flags_idx] |= 0b01; // abort_pending[0] = true -> wait_ground = true on alt screen
    vt_c1.restore_snapshot(&c1_snap).unwrap();
    vt_c1.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=7,q=2;{px}").as_bytes(), &mut ev);
    vt_c1.feed(&[0x9c], &mut ev);
    assert_eq!(vt_c1.stored_images_tracked(), 1, "8-bit ST (0x9c) with APC_END|GROUND must commit tracked Kitty image");

    // 3. Audit-10 #14: NamedImageProbe::is_query must follow libghostty-vt PIECE_BYTES=11 / multi-char key rules!
    assert!(NamedImageProbe::parse(b"Ga=q,t=f;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query());
    assert!(NamedImageProbe::parse(b"Ga=113,t=f;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query());
    assert!(
        !NamedImageProbe::parse(b"Gx=123456789012,a=q;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query(),
        ">11-byte value enters sticky ValueIgnored so subsequent a=q is ignored by libghostty-vt"
    );
    assert!(
        !NamedImageProbe::parse(b"Gxx=1,a=q;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query(),
        "multi-char key enters sticky KeyIgnored so subsequent a=q is ignored by libghostty-vt"
    );
    assert!(
        !NamedImageProbe::parse(b"Ga=q,i=9999999999;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query(),
        "refused query header must not report is_query=true"
    );
    assert!(
        NamedImageProbe::parse(b"Ga=q,abcdefghijkl;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query(),
        "KeyIgnored trailing key transitions to ValIgnored on AA== padding in libghostty-vt"
    );
    // Verifier A: Zig `std.fmt.parseInt(u32, "-0", 10) == 0` and all 1-byte keys are validated
    // (signed i32 for `H`/`V`/`z`, unsigned u32 for all other 1-byte keys).
    assert!(NamedImageProbe::parse(b"Ga=q,m=-0;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query());
    assert!(NamedImageProbe::parse(b"Ga=q,i=-00;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query());
    assert!(
        NamedImageProbe::parse(b"Ga=q,z=-1,H=-2147483648,V=2147483647;AA==\x1b\\\x1b_".to_vec()).unwrap().is_query()
    );
    for invalid_query in [
        &b"Ga=q,s=9999999999;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,f=bad;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,x=;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,x=-1;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=abc;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=a0;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=-a;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=-1a;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=-1a0;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=3000000000;AA==\x1b\\\x1b_"[..],
        &b"Ga=q,z=-2147483649;AA==\x1b\\\x1b_"[..],
    ] {
        assert!(
            !NamedImageProbe::parse(invalid_query.to_vec()).unwrap().is_query(),
            "malformed 1-byte key value must not report is_query=true: {:?}",
            String::from_utf8_lossy(invalid_query)
        );
    }
    for good_neg_u in [&b"a=q,z=-1_0;"[..], &b"a=q,z=-1__0;"[..], &b"a=q,z=-0__0;"[..]] {
        let mut cmd = crate::engine::KittyCmd::default();
        cmd.feed(good_neg_u);
        assert!(
            cmd.is_query(),
            "valid negative underscore must be accepted: {:?}",
            String::from_utf8_lossy(good_neg_u)
        );
    }
    for bad_neg_u in [&b"a=q,z=-1_;"[..], &b"a=q,z=-_1;"[..], &b"a=q,z=+_1;"[..], &b"a=q,z=_1;"[..]] {
        let mut cmd = crate::engine::KittyCmd::default();
        cmd.feed(bad_neg_u);
        assert!(!cmd.is_query(), "bad negative underscore must be refused: {:?}", String::from_utf8_lossy(bad_neg_u));
    }

    // 4. `read_decoder_u32` returns Ok(0) on NO_VALUE ONLY for `DecoderU32Key::KittyImagesAlternate`,
    //    and propagates NO_VALUE as Err for `DecoderU32Key::KittyImagesPrimary`.
    let mut raw_dec = std::ptr::null_mut();
    // SAFETY: `raw_dec` is a valid out-pointer and `ghostty_snapshot_decoder_new_buf` uses the default allocator with empty input.
    let new_res = unsafe {
        ghostty_vt_rs_sys::ghostty_snapshot_decoder_new_buf(std::ptr::null(), &raw mut raw_dec, std::ptr::null(), 0)
    };
    assert_eq!(new_res, ghostty_vt_rs_sys::Result::SUCCESS);
    // SAFETY: `raw_dec` is a live `SnapshotDecoder` created above.
    let alt_count =
        unsafe { crate::engine::read_decoder_u32(raw_dec, crate::engine::DecoderU32Key::KittyImagesAlternate) }
            .expect("NO_VALUE is allowed for KittyImagesAlternate");
    assert_eq!(alt_count, 0);
    // SAFETY: `raw_dec` is still live until freed below.
    let err = unsafe { crate::engine::read_decoder_u32(raw_dec, crate::engine::DecoderU32Key::KittyImagesPrimary) }
        .expect_err("NO_VALUE must fail for KittyImagesPrimary");
    assert_eq!(err.code, ghostty_vt_rs_sys::Result::NO_VALUE);
    // SAFETY: `raw_dec` was allocated by `ghostty_snapshot_decoder_new_buf` above and is freed once here.
    unsafe { ghostty_vt_rs_sys::ghostty_snapshot_decoder_free(raw_dec) };
}

#[test]
fn audit12_png_exif_cap_image_store_encoding_and_snapshot_anim_frames() {
    use crate::image_store::{ImageStore, decode_png_rgba, encode_png_rgba};

    fn ieee_crc32(chunks: &[&[u8]]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for chunk in chunks {
            for &b in *chunk {
                crc ^= u32::from(b);
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
        }
        !crc
    }

    let make_vt = |store: Arc<Mutex<ImageStore>>| {
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.scrollback_lines = 100;
        cfg.image_store = Some(store);
        GhosttyEngine::new(cfg).unwrap()
    };

    // 1. Standard 40 KiB `eXIf` metadata chunk on a 64x1 PNG succeeds (no false rejection under
    //    `png 0.18` buffer-doubling + scanline reservation), while a hostile 300 KiB `eXIf` chunk
    //    is rejected before global-heap amplification.
    let splice_exif = |png_bytes: &[u8], payload_len: usize| {
        let mut out = Vec::with_capacity(png_bytes.len() + payload_len + 12);
        out.extend_from_slice(&png_bytes[..33]);
        let payload = vec![0u8; payload_len];
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(b"eXIf");
        out.extend_from_slice(&payload);
        out.extend_from_slice(&ieee_crc32(&[b"eXIf", &payload]).to_be_bytes());
        out.extend_from_slice(&png_bytes[33..]);
        out
    };
    let valid_png = encode_png_rgba(1, 1, &[1, 2, 3, 255]).expect("encode 1x1 png");
    assert!(decode_png_rgba(&valid_png).is_some());
    let wide_png = encode_png_rgba(64, 1, &vec![255u8; 64 * 4]).expect("encode 64x1 png");
    let ok_exif_png = splice_exif(&wide_png, 40 * 1024);
    assert!(decode_png_rgba(&ok_exif_png).is_some(), "standard 40 KiB eXIf on 64px PNG must decode cleanly");
    let bad_exif_png = splice_exif(&valid_png, 300 * 1024);
    assert!(decode_png_rgba(&bad_exif_png).is_none(), "oversized eXIf chunk must be rejected by tight png::Limits");

    // 2. `ImageStore::insert_encoded` rejects encoding mismatch on identical content hash.
    let mut store = ImageStore::new(1024 * 1024);
    let h1 = store.insert_encoded(ImageEncoding::Png, valid_png.clone()).expect("insert png");
    assert_eq!(store.insert_encoded(ImageEncoding::Png, valid_png.clone()), Some(h1));
    assert_eq!(
        store.insert_encoded(ImageEncoding::ZstdRgba, valid_png),
        None,
        "conflicting ImageEncoding for same hash must return None"
    );

    // 3. `sync_images_cache_capped` drops stale `cache.blobs` when re-insertion into ImageStore fails.
    let tiny_store = Arc::new(Mutex::new(ImageStore::new(16)));
    let mut vt_tiny = make_vt(tiny_store);
    let mut ev = Vec::new();
    let px = "AQID/w==";
    vt_tiny.feed(format!("\x1b_Ga=T,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    assert!(vt_tiny.images().is_empty(), "image failing ImageStore cap must not remain in cache.blobs");

    // 4. `restore_snapshot` counts Kitty animation frames (`frame >= 2`) per screen against `max_restored`
    //    and folds them into `restored_kitty_floor` even when `KittyTrailer` is stripped.
    let mut vt = make_vt(Arc::new(Mutex::new(ImageStore::new(1024 * 1024))));
    vt.set_max_stored_images(100);
    vt.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    for _ in 0..20 {
        vt.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    let snap = vt.export_snapshot(4 * 1024 * 1024).expect("export animated snapshot");
    let (lib_only, _) = crate::engine::KittyTrailer::split(&snap);

    // Exact-boundary snapshot: 1 base + 17 frames == 18 == max_restored(2) MUST succeed!
    let mut vt_exact = make_vt(Arc::new(Mutex::new(ImageStore::new(1024 * 1024))));
    vt_exact.set_max_stored_images(100);
    vt_exact.feed(format!("\x1b_Ga=t,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    for _ in 0..17 {
        vt_exact.feed(format!("\x1b_Ga=f,f=32,s=1,v=1,i=1,q=2;{px}\x1b\\").as_bytes(), &mut ev);
    }
    let snap_exact = vt_exact.export_snapshot(4 * 1024 * 1024).expect("export exact-cap animated snapshot");
    let (lib_exact, _) = crate::engine::KittyTrailer::split(&snap_exact);
    let mut vt_at_cap = make_vt(Arc::new(Mutex::new(ImageStore::new(1024 * 1024))));
    vt_at_cap.set_max_stored_images(2);
    vt_at_cap.restore_snapshot(lib_exact).expect("1 base + 17 frames == max_restored(18) must succeed");
    assert_eq!(vt_at_cap.stored_images_tracked(), 18);

    // Restoring into an engine with `max_stored_images = 2` (`max_restored = 18`) must reject 1 base + 20 frames = 21!
    let mut vt_small_cap = make_vt(Arc::new(Mutex::new(ImageStore::new(1024 * 1024))));
    vt_small_cap.set_max_stored_images(2);
    let err = vt_small_cap.restore_snapshot(lib_only).expect_err("21 base+frames must exceed max_restored=18");
    assert_eq!(err.call, "restore_snapshot(kitty_image_frames)");

    // Restoring into a higher-cap engine must preserve the full floor (1 base + 20 frames = 21) even without trailer.
    let mut vt_ok = make_vt(Arc::new(Mutex::new(ImageStore::new(1024 * 1024))));
    vt_ok.set_max_stored_images(100);
    vt_ok.restore_snapshot(lib_only).expect("restore trailerless animated snapshot");
    assert!(
        vt_ok.stored_images_tracked() >= 21,
        "trailerless snapshot must count base + animation frames, got {}",
        vt_ok.stored_images_tracked()
    );
}

#[test]
fn audit_16_text_of_batched_chunk_invariance_and_ris_resets_title() {
    let mut ev = Vec::new();

    // 1. Chunk-invariance law: `text_of_batched(span, cap, k)` must equal single-batch output
    //    across interior blank lines, leading blank lines, trailing blank lines, soft-wrapped
    //    trailing spaces, and wide-terminal (`1000` cols -> 5-row batch) boundaries.
    let cases: &[(&str, u16, u16, &[u8])] = &[
        ("utf8_at_byte_cap", 10, 4, "é\r\nx".as_bytes()),
        ("interior_blanks", 20, 10, b"hello\r\n\r\n\r\n\r\n\r\nworld"),
        ("leading_blanks", 20, 10, b"\r\n\r\n\r\nhello"),
        ("trailing_blanks", 20, 10, b"hello\r\n\r\n\r\n\r\n"),
        ("all_blanks", 20, 8, b"\r\n\r\n\r\n"),
        ("mixed_blanks_and_wrap", 10, 12, b"\r\n\r\nalpha\r\n\r\n\r\n1234567890abcdef\r\n\r\n\r\nomega\r\n\r\n"),
        ("soft_wrapped_trailing_spaces", 10, 10, b"hi\r\nabc          \r\ndef\r\n"),
        ("soft_wrapped_3row_trailing_spaces", 10, 10, b"hi\r\nabc                      \r\ndef\r\n"),
        ("soft_wrapped_only_spaces", 10, 10, b"hi\r\n               \r\ndef\r\n"),
        ("soft_wrapped_only_spaces_at_end", 10, 10, b"hi\r\n               "),
        ("written_spaces_trailing", 10, 10, b"hi\r\n   \r\n   \r\n"),
        ("written_spaces_only", 10, 10, b"   \r\n   \r\n"),
        ("wrapped_from_line_zero", 10, 5, b"1234567890123456789012345"),
        ("wide_1000_cols", 1000, 12, b"hello\r\n\r\n\r\n\r\n\r\nworld\r\n\r\n"),
    ];
    for &(name, cols, rows, stream) in cases {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(cols, rows))).unwrap();
        vt.feed(stream, &mut ev);
        let meta = vt.meta();
        let full = CellSpan {
            start: CellPos { line: 0, col: 0 },
            end: CellPos { line: meta.total_lines() - 1, col: cols - 1 },
        };
        let reference = vt.text_of_batched(full, 65_536, u64::MAX);
        for &batch_lines in &[1u64, 2, 3, 4, 5, 64] {
            let got = vt.text_of_batched(full, 65_536, batch_lines);
            assert_eq!(got, reference, "chunk-invariance violated for case `{name}` with batch_lines={batch_lines}");
        }
        // Also verify `vt.text_of` (production entry point) matches the single-batch reference.
        assert_eq!(vt.text_of(full, 65_536), reference, "text_of diverged for `{name}`");
        // Verify byte-cap truncation consistency across batch sizes.
        for cap in [0usize, 1, 3, 7, 12] {
            let expected_cap = &reference[..reference.floor_char_boundary(cap)];
            for &batch_lines in &[1u64, 2, 3, 5] {
                let got_cap = vt.text_of_batched(full, cap, batch_lines);
                assert_eq!(
                    got_cap, expected_cap,
                    "truncated chunk-invariance violated for `{name}` cap={cap} batch_lines={batch_lines}"
                );
            }
        }
    }

    // Explicit sanity checks for the exact Audit-16 repros:
    let mut vt_wide = GhosttyEngine::new(GhosttyConfig::new(grid(1000, 10))).unwrap();
    vt_wide.feed(b"hello\r\n\r\n\r\n\r\n\r\nworld", &mut ev);
    assert_eq!(
        vt_wide.text_of(CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 5, col: 999 } }, 4096),
        "hello\n\n\n\n\nworld"
    );

    // 2. Dirty-everything RIS (`ESC c`) test: emits `VtEvent::Reset` (so `SessionMachine` clears
    //    title and, in Claimed mode, CWD/running command), releases SyncOutput, clears palette/modes,
    //    and preserves subsequent title changes in the same feed.
    let mut vt_ris = GhosttyEngine::new(GhosttyConfig::new(grid(40, 8))).unwrap();
    ev.clear();
    vt_ris.feed(b"\x1b]2;my-title\x07\x1b]4;1;rgb:11/22/33\x07\x1b[?2004h\x1b[?2026hhello", &mut ev);
    assert!(ev.iter().any(|e| matches!(e, VtEvent::Title(t) if t == "my-title")));
    assert!(vt_ris.meta().modes.bracketed_paste);
    assert!(!vt_ris.palette_overrides().palette.is_empty());

    ev.clear();
    vt_ris.feed(b"\x1bc", &mut ev);
    assert!(
        ev.iter().any(|e| matches!(e, VtEvent::Reset)),
        "RIS must emit VtEvent::Reset so SessionMachine clears title and Claimed CWD; got {ev:?}"
    );
    assert!(ev.iter().any(|e| matches!(e, VtEvent::SyncOutput(false))), "RIS must release held SyncOutput; got {ev:?}");
    assert!(!vt_ris.meta().modes.bracketed_paste);
    assert!(vt_ris.palette_overrides().palette.is_empty());

    // RIS followed by a new OSC 2 title in the same feed must preserve Reset before the fresh title.
    ev.clear();
    vt_ris.feed(b"\x1b]2;old\x07\x1bc\x1b]2;fresh\x07", &mut ev);
    let reset_pos = ev.iter().position(|e| matches!(e, VtEvent::Reset)).expect("Reset emitted");
    let fresh_pos = ev.iter().position(|e| matches!(e, VtEvent::Title(t) if t == "fresh")).expect("fresh title");
    assert!(reset_pos < fresh_pos, "Reset must precede subsequent Title(\"fresh\"); got {ev:?}");
}

// Rebuild what a view sees from the initial reply and every patch before the stream ends.
#[track_caller]
fn check_search_watch(initial: &[u8], query: &str, edit: &[u8], exit: bool, before: usize, after: usize) {
    check_cased_search_watch(true, initial, query, edit, exit, before, after);
}

fn check_cased_search_watch(
    case_sensitive: bool,
    initial: &[u8],
    query: &str,
    edit: &[u8],
    exit: bool,
    before: usize,
    after: usize,
) {
    use apack_core::lease::ConnId;
    use apack_core::session::{SessionEffect, StreamAttachmentId};
    use apack_core::time::WallMs;
    use apack_proto::messages::ClientMsg;

    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(16, 24))).unwrap();
    vt.feed(initial, &mut Vec::new());
    vt.take_dirty_viewport();
    let mut session = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let key = (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let att = StreamAttachmentId::new(1).unwrap();
    let mut effects = Vec::new();
    let flags = SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap();
    session.attach_stream(key, att, flags, None, &mut effects);
    session.handle_stream_msg(
        key,
        att,
        RequestId::from_raw(1),
        ClientMsg::SetSearch { query: query.into(), case_sensitive },
        &mut effects,
    );
    let Some(SessionEffect::Send { msg: BrokerMsg::SearchMatches { matches: mut shown, .. }, .. }) = effects.pop()
    else {
        panic!("missing initial search reply");
    };
    assert_eq!(shown.len(), before);
    effects.clear();
    let ts = TimestampMs::from_millis;
    session.on_pty_output(edit, ts(1), WallMs::from_millis(1), &mut effects);
    let deadline = ts(1 + apack_core::SEARCH_COALESCE_MS);
    assert_eq!(session.next_deadline(), Some(deadline));
    if exit {
        session.on_process_exit(Some(0), None, Vec::new(), WallMs::from_millis(2), &mut effects);
    } else {
        session.poll_timers(deadline, &mut effects);
    }
    let mut ended = false;
    for effect in effects {
        if let SessionEffect::Send { msg, .. } = effect {
            assert!(!ended, "message after exit: {msg:?}");
            match msg {
                BrokerMsg::SearchMatches { matches, .. } => shown = matches,
                BrokerMsg::SearchDelta { from_line, to_line, added, .. } => {
                    shown.retain(|m| m.end.line < from_line || m.start.line >= to_line);
                    shown.extend(added);
                }
                BrokerMsg::Exited { .. } => ended = true,
                _ => {}
            }
        }
    }
    assert_eq!(ended, exit);
    let mut fresh = Vec::new();
    let meta = session.vt().meta();
    let (oldest, total) = (meta.oldest_line(), meta.total_lines());
    assert!(!session.vt().search_lines(oldest, total, query, case_sensitive, 100, &mut fresh));
    assert_eq!(fresh.len(), after);
    shown.sort_by_key(|m| (m.start.line, m.start.col));
    assert_eq!(shown, fresh, "watch for {query:?} after {edit:?}");
    assert_eq!(session.next_deadline(), None);
}

#[test]
fn search_watch_includes_edits_just_before_exit() {
    check_search_watch(b"", "FINAL", b"FINAL", true, 0, 1);
    check_search_watch(b"FINAL", "FINAL", b"\rX", true, 1, 0);
}

#[test]
fn search_watch_tracks_edits_on_either_side_of_a_hard_break() {
    check_search_watch(b"A\r\n", "A\nB", b"B", false, 0, 1);
    check_search_watch(b"X\r\nB\x1b[H", "A\nB", b"A", false, 0, 1);
    check_search_watch(b"A\r\nB\r\nA\r\nB", "A\nB", b"\x1b[HX", false, 2, 1);
    check_search_watch(b"A\r\n\r\n", "A\n\nB", b"B", true, 0, 1);
}

/// Ghostty's own selection of a logical line leaves out the blank rows it begins with, and a match can begin
/// there.
#[test]
fn search_watch_finds_a_match_on_the_blank_rows_a_wrapped_line_begins_with() {
    check_cased_search_watch(false, &[b' '; 17], "  abc", b"abc", false, 0, 1);
    check_cased_search_watch(false, &[b' '; 33], " abc", b"\x1b[3;1Habc", false, 0, 1);
}

#[test]
fn text_waits_match_the_formatted_screen_across_blank_rows_at_scan_boundaries() {
    use apack_core::lease::ConnId;
    use apack_core::session::SessionEffect;
    use apack_proto::types::{WaitCondition, WaitOutcome};

    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(16, 260))).unwrap();
    // The first 128-row scan ends with a blank. The second ends with one
    // written-space row, followed only by unwritten blanks.
    vt.feed(b"\x1b[127;1HA\x1b[129;1HB\x1b[255;1HC\x1b[256;1H  ", &mut Vec::new());
    let text = vt.text_of(CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 259, col: 15 } }, 4096);
    assert!(text.contains("A\n\nB"));
    assert!(text.ends_with('C'));

    let mut session = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut effects = Vec::new();
    for (id, needle) in [(1, "A\n\nB"), (2, "A\nB"), (3, "C\n")] {
        session.register_wait(
            ConnId::new(1).unwrap(),
            RequestId::from_raw(id),
            WaitCondition::Text(needle.into()),
            10,
            TimestampMs::from_millis(0),
            &mut effects,
        );
    }
    session.poll_timers(TimestampMs::from_millis(10), &mut effects);
    let answers: Vec<_> = effects
        .into_iter()
        .filter_map(|e| match e {
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome }, .. } => Some((req_id, outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(
        answers,
        [
            (RequestId::from_raw(1), WaitOutcome::Met),
            (RequestId::from_raw(2), WaitOutcome::Timeout),
            (RequestId::from_raw(3), WaitOutcome::Timeout),
        ]
    );
}

#[test]
fn text_wait_ending_in_newline_checks_for_distant_content_after_a_dirty_row() {
    use apack_core::lease::ConnId;
    use apack_core::session::SessionEffect;
    use apack_core::time::WallMs;
    use apack_proto::types::{WaitCondition, WaitOutcome};

    for (first, second) in
        [(b"\x1b[20;1HB\x1b[H".as_slice(), b"A".as_slice()), (b"A".as_slice(), b"\x1b[20;1HB".as_slice())]
    {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(16, 24))).unwrap();
        vt.feed(first, &mut Vec::new());
        vt.take_dirty_viewport();
        let mut session = SessionMachine::new(
            SessionId::new(1).unwrap(),
            vt,
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let mut events = Vec::new();
        session.register_wait(
            ConnId::new(1).unwrap(),
            RequestId::from_raw(1),
            WaitCondition::Text("A\n".into()),
            500,
            TimestampMs::from_millis(0),
            &mut events,
        );
        assert!(events.is_empty());
        session.on_pty_output(second, TimestampMs::from_millis(1), WallMs::from_millis(1), &mut events);
        session.poll_timers(TimestampMs::from_millis(1 + apack_core::SEARCH_COALESCE_MS), &mut events);
        assert!(
            events.iter().any(|event| matches!(
                event,
                SessionEffect::Send { msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            )),
            "first {first:?}, second {second:?}: {events:?}"
        );
        assert_eq!(session.next_deadline(), None);
    }
}

// Compare a waiter observing the last write with one registered against the finished
// screen. Its short deadline must flush any deferred scan before reporting a timeout.
#[track_caller]
fn check_text_wait(first: &str, last: &str, needle: &str, expected: bool) {
    use apack_core::lease::ConnId;
    use apack_core::session::SessionEffect;
    use apack_core::time::WallMs;
    use apack_proto::types::{WaitCondition, WaitOutcome};

    // Leave space for both the original 24-row cases and the multi-batch runs.
    let rows = 24.max(u16::try_from((first.len() + last.len()) / 16).unwrap() + 4);
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(16, rows))).unwrap();
    vt.feed(first.as_bytes(), &mut Vec::new());
    vt.take_dirty_viewport();
    let mut session = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let mut events = Vec::new();
    let ts = TimestampMs::from_millis;
    let register = |session: &mut SessionMachine<_>, id, now, events: &mut Vec<_>| {
        session.register_wait(
            ConnId::new(1).unwrap(),
            RequestId::from_raw(id),
            WaitCondition::Text(needle.into()),
            10,
            ts(now),
            events,
        );
    };
    register(&mut session, 1, 0, &mut events);
    assert!(events.is_empty(), "already matched {needle:?} before the final write");
    session.on_pty_output(last.as_bytes(), ts(1), WallMs::from_millis(1), &mut events);
    let span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: u64::from(rows - 1), col: 15 } };
    let text = session.vt().text_of(span, 4096);
    assert_eq!(text.contains(needle), expected, "needle {needle:?} in {text:?}");
    session.poll_timers(ts(10), &mut events);
    assert_eq!(session.next_deadline(), None);
    let mut control = Vec::new();
    register(&mut session, 2, 10, &mut control);
    assert_eq!(!control.is_empty(), expected, "registration for {needle:?} in {text:?}");
    session.poll_timers(ts(20), &mut control);
    events.extend(control);
    let outcome = if expected { WaitOutcome::Met } else { WaitOutcome::Timeout };
    for id in [1, 2] {
        let answers: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome }, .. }
                    if *req_id == RequestId::from_raw(id) =>
                {
                    Some(*outcome)
                }
                _ => None,
            })
            .collect();
        assert_eq!(answers, [outcome], "request {id}, {needle:?} in {text:?}");
    }
    assert_eq!(session.next_deadline(), None);
}

#[track_caller]
fn check_resize_text_wait(resize: apack_proto::messages::ClientMsg) {
    use apack_core::lease::ConnId;
    use apack_core::session::{SessionEffect, StreamAttachmentId};
    use apack_core::time::WallMs;
    use apack_proto::types::{WaitCondition, WaitOutcome};

    // The alternate screen clips its right edge on resize. Dropping E joins D
    // to the hard line break, so the match exists only until the next repaint.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 5))).unwrap();
    vt.feed(b"\x1b[?1049hABCDE\r\nY", &mut Vec::new());
    vt.take_dirty_viewport();
    let mut session = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let key = (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let att = StreamAttachmentId::new(1).unwrap();
    let mut effects = Vec::new();
    session.attach_stream(key, att, SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut effects);
    effects.clear();
    let ts = TimestampMs::from_millis;
    let wait = WaitCondition::Text("ABCD\nY".into());
    session.register_wait(key.0, RequestId::from_raw(1), wait.clone(), 10, ts(0), &mut effects);
    assert!(effects.is_empty());
    session.handle_stream_msg(key, att, RequestId::from_raw(2), resize, &mut effects);
    assert_eq!(session.current_size(), grid(4, 5));
    session.register_wait(key.0, RequestId::from_raw(3), wait, 10, ts(1), &mut effects);
    session.on_pty_output(b"\x1b[2J", ts(2), WallMs::from_millis(2), &mut effects);
    session.poll_timers(ts(11), &mut effects);
    let answers: Vec<_> = effects
        .into_iter()
        .filter_map(|e| match e {
            SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome }, .. } => Some((req_id, outcome)),
            _ => None,
        })
        .collect();
    assert_eq!(answers, [(RequestId::from_raw(1), WaitOutcome::Met), (RequestId::from_raw(3), WaitOutcome::Met)]);
    assert_eq!(session.next_deadline(), None);
}

#[test]
fn text_wait_matches_on_explicit_resize_before_repaint() {
    check_resize_text_wait(apack_proto::messages::ClientMsg::ExplicitResize {
        size: grid(4, 5),
        cell_px: CellPx::default(),
    });
}

#[test]
fn text_wait_matches_on_viewport_resize_before_repaint() {
    check_resize_text_wait(apack_proto::messages::ClientMsg::ViewportHint(apack_proto::types::ViewportHint {
        size: grid(4, 5),
        cell_px: CellPx::default(),
        visible: true,
        focused: true,
    }));
}

#[test]
fn text_wait_matches_before_resize_clips_a_deferred_match() {
    use apack_core::lease::ConnId;
    use apack_core::session::{SessionEffect, StreamAttachmentId};
    use apack_core::time::WallMs;
    use apack_proto::messages::ClientMsg;
    use apack_proto::types::{WaitCondition, WaitOutcome};

    // Wrapped spaces trim away before B, leaving the A outside the dirty scan's margin.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 24))).unwrap();
    vt.feed(format!("\x1b[?1049hA{}\r\n", " ".repeat(64)).as_bytes(), &mut Vec::new());
    vt.take_dirty_viewport();
    let mut session = SessionMachine::new(
        SessionId::new(1).unwrap(),
        vt,
        ResizePolicy::LatestActive,
        MarksMode::Claimed,
        CellPx::default(),
    );
    let key = (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap());
    let att = StreamAttachmentId::new(1).unwrap();
    let mut effects = Vec::new();
    session.attach_stream(key, att, SubFlags::from_bits(SubFlags::VIEW).unwrap(), None, &mut effects);
    let ts = TimestampMs::from_millis;
    session.register_wait(key.0, RequestId::from_raw(1), WaitCondition::Text("A\nB".into()), 500, ts(0), &mut effects);
    session.on_pty_output(b"B", ts(1), WallMs::from_millis(1), &mut effects);
    assert_eq!(session.next_deadline(), Some(ts(1 + apack_core::SEARCH_COALESCE_MS)));
    effects.clear();
    session.handle_stream_msg(
        key,
        att,
        RequestId::from_raw(2),
        ClientMsg::ExplicitResize { size: grid(8, 3), cell_px: CellPx::default() },
        &mut effects,
    );
    assert_eq!(session.current_size(), grid(8, 3));
    assert!(effects.iter().any(|e| matches!(
        e,
        SessionEffect::Send { req_id, msg: BrokerMsg::Waited { outcome: WaitOutcome::Met }, .. }
            if *req_id == RequestId::from_raw(1)
    )));
    assert_eq!(session.next_deadline(), None);
}

#[test]
fn text_wait_matches_substrings_inside_space_runs_and_graphemes() {
    for (text, needle) in [("A  B", " B"), ("A\tB", "  B"), ("A\u{301}", "A"), ("A\u{301}BC", "\u{301}B")] {
        check_text_wait("", text, needle, true);
        check_text_wait("", text, &needle.to_ascii_lowercase(), false);
    }
}

#[test]
fn text_wait_counts_a_wide_glyph_once_across_formatter_batches() {
    // 64 rows per batch at this width. The last cell of row 63 is padding for 日 on row 64.
    let text = format!("{}日本語", "x".repeat(16 * 64 - 1));
    check_text_wait("", &text, "日日", false);
    check_text_wait("", &text, "x日本語", true);
}

#[test]
fn text_wait_preserves_unwritten_blanks_before_a_wrap_spacer() {
    let initial = format!("{}\x1b[2C", "x".repeat(16 * 64 - 3));
    check_text_wait(&initial, "日本語", "x  日", true);
    check_text_wait(&initial, "日本語", "x日", false);
    check_text_wait("\x1b[15C", "日本語", "  日", true);
    check_text_wait("\x1b[15C", "日本語", "\n日", false);
    for prefix in ["ABCD\r\n", "ABCD\r\n\r\n", "ABCD\r\nABC\r\n"] {
        let locate = format!("{prefix}\x1b[15C");
        check_text_wait(&locate, "日本語", "               日", true);
        check_text_wait(&locate, "日本語", "\n               日", true);
        check_text_wait(&locate, "日本語", "                日", false);
    }
}

#[test]
fn text_wait_after_overwriting_a_wrapped_wide_glyph() {
    // CR + A replaces 日 and clears the spacer on the previous, still wrapped row.
    // The next 日 forces a formatter cut just after the blank hard line.
    let first = "\x1b[15C日\r";
    let last = "A\r\n\r\n\x1b[15C日\r\nX";
    check_text_wait(first, last, "A\n\n", true);
    check_text_wait(first, last, "\nA", false);
    check_text_wait(first, last, "                A\n\n               日\nX", true);
    // A cut at the internal 64-row boundary must preserve the same gap.
    let initial = format!("{}B\x1b[14C日\r", "x".repeat(16 * 63));
    check_text_wait(&initial, "A", "B               A", true);
    check_text_wait(&initial, "A", "BA", false);
}

#[test]
fn erased_spacer_row_continues_the_preceding_wrap() {
    let first = format!("{}x\r\x1b[2K\x1b[15C日\r", "ABCDEFGHIJKLMNOP".repeat(64));
    check_text_wait(&first, "本", " 本", true);
    check_text_wait(&first, "本", "\n本", false);
    let span = CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: 2, col: 7 } };
    for (suffix, expected) in [("", "ABCDEFGH       日"), ("\rA", "ABCDEFGH        A")] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 4))).unwrap();
        vt.feed(format!("ABCDEFGHx\r\x1b[2K\x1b[7C日{suffix}").as_bytes(), &mut Vec::new());
        for batch in [1, 2, 3, 64] {
            assert_eq!(vt.text_of_batched(span, 128, batch), expected, "batch {batch}");
        }
    }
}

#[test]
fn unpadded_wraps_stay_in_one_formatter_batch() {
    for row in ["abcdefgh", "日本語日"] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 24))).unwrap();
        let text = row.repeat(20);
        vt.feed(text.as_bytes(), &mut Vec::new());
        let mut chunks = Vec::new();
        vt.visit_text(0, 24, 64, &mut |newlines, spaces, body| {
            chunks.push((newlines, spaces, body.to_owned()));
            true
        });
        assert_eq!(chunks, [(0, 0, text)]);
    }
}

#[test]
fn overwritten_wrap_spacer_preserves_gaps_and_hard_breaks_across_batches() {
    let span = |line, col| CellSpan { start: CellPos { line, col }, end: CellPos { line: 8, col: 7 } };
    for (before, gap) in [("", 8), ("B", 7), ("日", 6), ("B  ", 5), ("B\u{301}", 7)] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 9))).unwrap();
        let input = format!("top\r\n\r\n{before}\x1b[7C日\rA\r\n\r\n\x1b[7C日\r\nX");
        vt.feed(input.as_bytes(), &mut Vec::new());
        let expected = format!("top\n\n{before}{}A\n\n       日\nX", " ".repeat(gap));
        for batch in [1, 2, 3, 4, 5, 64] {
            assert_eq!(vt.text_of_batched(span(0, 0), 128, batch), expected, "{before:?}, batch {batch}");
            assert_eq!(vt.text_of_batched(span(2, 5), 128, batch), "   A\n\n       日\nX");
            assert_eq!(vt.text_of_batched(span(3, 0), 128, batch), "A\n\n       日\nX");
        }
    }
}

#[test]
fn text_wrap_spacer_never_imports_the_next_rows_glyph() {
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 4))).unwrap();
    vt.feed("1234567日本語".as_bytes(), &mut Vec::new());
    let span = |start, line, col| CellSpan { start: CellPos { line: 0, col: start }, end: CellPos { line, col } };
    assert_eq!(vt.text_of(span(0, 0, 7), 64), "1234567");
    assert_eq!(vt.text_of(span(7, 0, 7), 64), "");
    for batch in [1, 2, 64] {
        assert_eq!(vt.text_of_batched(span(7, 1, 0), 64, batch), "日");
        assert_eq!(vt.text_of_batched(span(6, 1, 7), 64, batch), "7日本語");
        assert_eq!(vt.text_of_batched(span(6, 1, 7), 6, batch), "7日");
    }
    let mut partial = String::new();
    vt.visit_text(0, 1, 1, &mut |_, _, body| {
        partial.push_str(body);
        true
    });
    assert_eq!(partial, "1234567");

    // Preserve the cells just before the spacer, including a wide tail or real spaces.
    for (prefix, suffix) in [("12345日", "本語"), ("12345  ", "日語")] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 4))).unwrap();
        let text = format!("{prefix}{suffix}");
        vt.feed(text.as_bytes(), &mut Vec::new());
        assert_eq!(vt.text_of_batched(span(0, 1, 7), 64, 1), text);
    }
    // Cursor movement leaves unwritten cells. Preserve the gap even when the
    // next row starts with a wide grapheme made up of multiple code points.
    let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 4))).unwrap();
    vt.feed("12345\x1b[2C日\u{301}本語".as_bytes(), &mut Vec::new());
    assert_eq!(vt.text_of(span(0, 0, 7), 64), "12345  ");
    for batch in [1, 2] {
        assert_eq!(vt.text_of_batched(span(4, 1, 7), 64, batch), "5  日\u{301}本語");
        assert_eq!(vt.text_of_batched(span(5, 1, 7), 64, batch), "  日\u{301}本語");
    }
    assert_eq!(vt.text_of(span(5, 0, 7), 64), "  ");
}

#[test]
fn text_wait_spans_trimmed_soft_wraps_on_either_side_of_a_dirty_row() {
    // The short needle has a three-row margin. Include the exact cut, both sides of it,
    // and a run longer than the 128-row scan batch.
    for count in [0, 8, 32, 47, 48, 49, 64, 128, 256, 2080] {
        let spaces = " ".repeat(count);
        check_text_wait(&format!("A{spaces}\r\n"), "B", "A\nB", true);
        check_text_wait(&format!("X{spaces}\r\nB\x1b[H"), "A", "A\nB", true);
    }
    // Neither edge is wrapped, but the middle blank line occupies the entire margin.
    let spaces = " ".repeat(64);
    check_text_wait(&format!("A\r\n{spaces}\r\n"), "B", "A\n\nB", true);
    check_text_wait(&format!("X\r\n{spaces}\r\nB\x1b[H"), "A", "A\n\nB", true);
}

#[test]
fn text_wait_only_matches_wrapped_spaces_with_following_content() {
    for count in [32, 64, 128, 256, 2080] {
        let spaces = " ".repeat(count);
        let first = format!("X\r\nZ{spaces}\r\n\x1b[2;1H");
        check_text_wait(&first, "A", "X\nA", true);
        check_text_wait(&format!("Z\r\n{spaces}\r\n\x1b[H"), "X", "X\n", false);
        for needle in ["A ", "X\nA "] {
            check_text_wait(&first, "A", needle, false);
            check_text_wait(&format!("X\r\nZ{spaces}B\x1b[2;1H"), "A", needle, true);
            check_text_wait(&format!("X\r\nA{spaces}"), "B", needle, true);
        }
    }
}

/// Erasing the wide character that did not fit on a row leaves the row wrapping and empty.
#[test]
fn a_span_that_ends_on_an_empty_wrapped_row_keeps_the_blanks_before_it() {
    let rows = |to| CellSpan { start: CellPos { line: 0, col: 0 }, end: CellPos { line: to, col: 7 } };
    for (before, blanks, empty) in [("         \x1b[1K", "\n        ", 2), ("", "", 1)] {
        let mut vt = GhosttyEngine::new(GhosttyConfig::new(grid(8, 5))).unwrap();
        vt.feed(format!("hi\r\n{before}\x1b[7C日\x1b[1K\x1b[C日").as_bytes(), &mut Vec::new());
        assert!((1..=empty).all(|row| vt.row_wraps(row)) && !vt.row_wraps(empty + 1));
        for batch in [1, 2, 64] {
            assert_eq!(vt.text_of_batched(rows(empty), 64, batch), format!("hi{blanks}"));
            let line = if blanks.is_empty() { "\n" } else { blanks };
            assert_eq!(vt.text_of_batched(rows(empty + 1), 64, batch), format!("hi{line}   日"));
        }
    }
}

/// The pages of a text put together are the text, over wraps, wide characters, marks and blank rows, and no page
/// splits a character.
#[test]
fn the_pages_of_a_text_are_the_whole_text() {
    const PIECES: &[&str] = &[
        "a",
        "b c",
        "日",
        "日本語",
        "e\u{301}\u{302}",
        "é",
        "👨\u{200d}👩",
        " ",
        "      ",
        "         ",
        "x        ",
        "\t",
        "\r\n",
        "\r\n\r\n",
        "\x1b[2;3H",
        "\x1b[4;7H",
        "\x1b[K",
        "\x1b[1K",
        "\x1b[P",
        "\x1b[2@",
    ];
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut below = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 8) % n
    };
    let mut paged = 0;
    for round in 0..300 {
        let mut vt =
            GhosttyEngine::new(GhosttyConfig { scrollback_lines: 30, ..GhosttyConfig::new(grid(7, 4)) }).unwrap();
        for _ in 0..120 {
            vt.feed(PIECES[below(PIECES.len() as u64) as usize].as_bytes(), &mut Vec::new());
        }
        let meta = vt.meta();
        let first = CellPos { line: meta.oldest_line(), col: 0 };
        let last = CellPos { line: meta.total_lines() - 1, col: 6 };
        let start = CellPos { line: first.line + below(last.line - first.line), col: below(7) as u16 };
        let end = CellPos { line: start.line + 1 + below(last.line - start.line), col: below(7) as u16 };
        for whole in [CellSpan { start: first, end: last }, CellSpan { start, end }] {
            let (text, block) = (vt.text_of(whole, usize::MAX), vt.text_of_rect(whole, usize::MAX));
            // No row of seven cells comes to more than 60 bytes
            for max in 60..130 {
                for (is_block, text) in [(false, &text), (true, &block)] {
                    let mut span = whole;
                    let mut pages = String::new();
                    loop {
                        let (page, next) =
                            if is_block { vt.text_page_of_rect(span, max) } else { vt.text_page(span, max) };
                        assert!(page.len() <= max);
                        pages.push_str(&page);
                        let Some(next) = next else { break };
                        assert!(span.start.line < next.line && next.line <= span.end.line);
                        span.start = next;
                        paged += 1;
                    }
                    assert_eq!(&pages, text, "round {round}, {whole:?}, block {is_block}, pages of {max}");
                }
            }
        }
    }
    assert!(paged > 1_000, "{paged} pages that were not the last");
}
