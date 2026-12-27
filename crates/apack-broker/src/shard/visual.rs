//! Redraws a terminal from what a keyframe records of its screens, for one whose engine checkpoint
//! this build cannot restore.
//!
//! What a keyframe holds is as untrusted as the recording it comes from: nothing of it reaches the
//! engine but text without control characters, numbers, and pictures as base64.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use apack_core::vt::VtEngine;
use apack_proto::types::{BlobHash, CellPx, CursorShape, CursorState, ImagePlacement, PackedRow, PackedStyle, Rgb};
use apack_vt_ghostty::{GhosttyEngine, SESSION_IMAGE_STORAGE_BYTES};
use apack_wal::VisualKeyframe;

/// Most base64 bytes of a picture sent in one Kitty graphics command.
const PICTURE_CHUNK_BYTES: usize = 4096;

/// Most pictures placed on one screen, the lowest ones: near its own cap the engine deletes a picture
/// with everything placed of it.
pub(super) const MAX_PLACED: usize = apack_vt_ghostty::MAX_IMAGE_PLACEMENTS * 3 / 4;

/// Draws `visual` in `engine`, a new one: its screens with their styles, links and pictures (as far as
/// the engine's image store has them), its cursors, colours and modes.
pub(super) fn redraw(engine: &mut GhosttyEngine, visual: &VisualKeyframe) {
    engine.resize(visual.size, visual.cell_px, &mut Vec::new());
    let cols = visual.size.cols.get();
    let mut screen =
        Redraw { engine, cell_px: visual.cell_px, pictures: HashMap::new(), next_picture: u32::MAX, unplaced: 0 };
    screen.colours(visual);
    let primary_images = if visual.active_alt_screen { &visual.primary_images } else { &visual.images };
    screen.primary_rows(&visual.primary_rows, primary_images, cols);
    if visual.active_alt_screen {
        if let Some(cursor) = &visual.primary_cursor {
            screen.cursor(cursor);
        }
        screen.feed("\x1b[?1049h");
        let rows = &visual.alt_rows[..visual.alt_rows.len().min(usize::from(visual.size.rows.get()))];
        screen.alt_rows(rows, &visual.images, cols);
    }
    for (on, mode) in [
        (visual.modes.reverse_video, "\x1b[?5h"),
        (visual.modes.bracketed_paste, "\x1b[?2004h"),
        (visual.modes.mouse, "\x1b[?1000;1006h"),
    ] {
        if on {
            screen.feed(mode);
        }
    }
    screen.cursor(&visual.cursor);
}

struct Redraw<'a> {
    engine: &'a mut GhosttyEngine,
    cell_px: CellPx,
    /// The Kitty image ID of each picture sent to the screen in use; `None` for one that is gone, or is left
    /// out ([`Self::begin_screen`]).
    pictures: HashMap<BlobHash, Option<u32>>,
    next_picture: u32,
    /// How many of the next pictures are left out ([`MAX_PLACED`]).
    unplaced: usize,
}

impl Redraw<'_> {
    fn feed(&mut self, sequence: &str) {
        self.engine.feed(sequence.as_bytes(), &mut Vec::new());
    }

    /// Starts on the screen `rows` and `images` are of. Each has pictures of its own, the lowest on it of as
    /// many as the engine keeps for one screen.
    fn begin_screen(&mut self, rows: &[PackedRow], images: &[ImagePlacement]) {
        self.pictures.clear();
        let pieces = rows.iter().flat_map(|row| row.pieces.iter().map(|piece| (row.line, piece.blob)));
        let mut placed: Vec<(u64, BlobHash)> =
            images.iter().map(|image| (image.line, image.blob)).chain(pieces).collect();
        self.unplaced = placed.len().saturating_sub(MAX_PLACED);
        placed.sort_unstable_by_key(|&(line, _)| Reverse(line));
        let store = self.engine.image_store().lock().unwrap_or_else(|e| e.into_inner());
        let mut left = SESSION_IMAGE_STORAGE_BYTES;
        let mut seen = HashSet::new();
        for (_, blob) in placed {
            if seen.insert(blob) {
                match store.decoded_len(blob).and_then(|len| left.checked_sub(len)) {
                    Some(rest) => left = rest,
                    None => _ = self.pictures.insert(blob, None),
                }
            }
        }
    }

    fn colours(&mut self, visual: &VisualKeyframe) {
        let mut out = String::new();
        let palette = &visual.palette;
        for (key, colour) in [("10", palette.fg), ("11", palette.bg), ("12", palette.cursor)] {
            if let Some(rgb) = colour {
                write_colour(&mut out, key, rgb);
            }
        }
        for &(index, rgb) in &palette.palette {
            write_colour(&mut out, &format!("4;{index}"), rgb);
        }
        self.feed(&out);
    }

    /// Feeds the rows from the top, so those before the last screenful become history.
    fn primary_rows(&mut self, rows: &[PackedRow], images: &[ImagePlacement], cols: u16) {
        self.begin_screen(rows, images);
        let mut images = by_line(images);
        let mut wraps = true;
        for row in rows {
            if !wraps {
                self.feed("\r\n");
            }
            let (text, end_col) = reconstruct_visual_row(row, cols, apack_proto::MAX_PACKED_ROW_TEXT_BYTES);
            self.feed(&text);
            self.row_images(row, &mut images);
            // Wrapping onto the next row takes a full one, or one a wide character did not fit on.
            let filled = end_col + u16::from(row.flags & PackedRow::FLAG_WRAP_SPACER != 0);
            wraps = row.flags & PackedRow::FLAG_WRAPPED != 0 && filled >= cols;
        }
    }

    fn alt_rows(&mut self, rows: &[PackedRow], images: &[ImagePlacement], cols: u16) {
        self.begin_screen(rows, images);
        let mut images = by_line(images);
        // Without auto-wrap, an overlong run on the bottom row cannot scroll the rows above it away.
        self.feed("\x1b[?7l");
        for (idx, row) in rows.iter().enumerate() {
            let (text, _) = reconstruct_visual_row(row, cols, apack_proto::MAX_PACKED_ROW_TEXT_BYTES);
            self.feed(&format!("\x1b[{};1H{text}", idx + 1));
            self.row_images(row, &mut images);
        }
        self.feed("\x1b[?7h");
    }

    /// Places the pictures that start on `row`, which the cursor is on: those of `images` (which a
    /// placement leaves for good, so each is placed once), and the pieces of ones the program had
    /// placed with Unicode placeholders, each as a picture of its own.
    fn row_images<'a>(
        &mut self,
        row: &PackedRow,
        images: &mut std::iter::Peekable<impl Iterator<Item = &'a ImagePlacement>>,
    ) {
        while let Some(image) = images.next_if(|image| image.line <= row.line) {
            if image.line == row.line {
                self.place(image);
            }
        }
        for piece in &row.pieces {
            self.place(&ImagePlacement {
                blob: piece.blob,
                line: row.line,
                col: i32::from(piece.col_start),
                source_rect: piece.src_rect,
                cell_offset: [0, 0],
                pixel_size: piece.dst_px,
                cell_span: [piece.col_len, 1],
                z_index: 0,
            });
        }
    }

    fn place(&mut self, image: &ImagePlacement) {
        if self.unplaced != 0 {
            self.unplaced -= 1;
            return;
        }
        let Some(id) = self.picture(image.blob) else {
            return;
        };
        let [x, y, w, h] = image.source_rect;
        let [offset_x, offset_y] = image.cell_offset;
        let scale = scaling(image, self.cell_px);
        // The cursor goes back to where the row's text left it, about to wrap included.
        self.feed(&format!(
            "\x1b7\x1b[{}G\x1b_Ga=p,i={id},x={x},y={y},w={w},h={h},X={offset_x},Y={offset_y},z={}{scale},C=1,q=2\x1b\\\x1b8",
            image.col.saturating_add(1),
            image.z_index,
        ));
    }

    /// The ID the screen in use knows the picture `blob` by, sending it if it is the first time.
    fn picture(&mut self, blob: BlobHash) -> Option<u32> {
        if let Some(&known) = self.pictures.get(&blob) {
            return known;
        }
        let png = self.engine.image_store().lock().unwrap_or_else(|e| e.into_inner()).get_blob(blob);
        let id = png.map(|(_, png)| {
            let id = self.next_picture;
            self.next_picture -= 1;
            let payload = apack_os::image_sources::encoded(&png);
            let mut chunks = payload.chunks(PICTURE_CHUNK_BYTES).peekable();
            let mut keys = format!("a=t,f=100,i={id},q=2,");
            while let Some(chunk) = chunks.next() {
                let more = u8::from(chunks.peek().is_some());
                let command = [format!("\x1b_G{keys}m={more};").as_bytes(), chunk, b"\x1b\\"].concat();
                self.engine.feed(&command, &mut Vec::new());
                keys.clear();
            }
            id
        });
        self.pictures.insert(blob, id);
        id
    }

    fn cursor(&mut self, cursor: &CursorState) {
        let steady = match cursor.shape {
            CursorShape::Block | CursorShape::Hollow => 2,
            CursorShape::Underline => 4,
            CursorShape::Bar => 6,
        };
        let shape = steady - u8::from(cursor.blinking);
        let shown = if cursor.hidden { 'l' } else { 'h' };
        let (row, col) = (cursor.row.saturating_add(1), cursor.col.saturating_add(1));
        self.feed(&format!("\x1b[{row};{col}H\x1b[{shape} q\x1b[?25{shown}"));
    }
}

fn write_colour(out: &mut String, key: &str, Rgb([r, g, b]): Rgb) {
    let _ = write!(out, "\x1b]{key};rgb:{r:02x}/{g:02x}/{b:02x}\x1b\\");
}

/// `images` from the top line down.
fn by_line(images: &[ImagePlacement]) -> std::iter::Peekable<std::vec::IntoIter<&ImagePlacement>> {
    let mut images: Vec<&ImagePlacement> = images.iter().collect();
    images.sort_by_key(|image| image.line);
    images.into_iter().peekable()
}

/// The keys that draw `image` at its size: Kitty scales a picture to a number of cells, one way with the
/// other following from its shape or both, and draws it at its own size without either.
fn scaling(image: &ImagePlacement, cell_px: CellPx) -> String {
    if image.source_rect[2..] == image.pixel_size {
        return String::new();
    }
    let [cols, rows] = image.cell_span.map(u32::from);
    // What is left of the cells past the offset the picture starts at.
    let [offset_x, offset_y] = image.cell_offset;
    let left = [
        (cols * u32::from(cell_px.width)).saturating_sub(offset_x),
        (rows * u32::from(cell_px.height)).saturating_sub(offset_y),
    ];
    match [image.pixel_size[0] == left[0], image.pixel_size[1] == left[1]] {
        [true, false] => format!(",c={cols}"),
        [false, true] => format!(",r={rows}"),
        _ => format!(",c={cols},r={rows}"),
    }
}

/// Appends what makes `next` the style of the text that follows.
fn write_style(out: &mut String, next: PackedStyle) {
    out.push_str("\x1b[0");
    for (flag, code) in [
        (PackedStyle::FLAG_BOLD, 1),
        (PackedStyle::FLAG_FAINT, 2),
        (PackedStyle::FLAG_ITALIC, 3),
        (PackedStyle::FLAG_BLINK, 5),
        (PackedStyle::FLAG_INVERSE, 7),
        (PackedStyle::FLAG_INVISIBLE, 8),
        (PackedStyle::FLAG_STRIKETHROUGH, 9),
        (PackedStyle::FLAG_OVERLINE, 53),
    ] {
        if next.flags & flag != 0 {
            let _ = write!(out, ";{code}");
        }
    }
    let underline = (next.flags & PackedStyle::FLAG_UNDERLINE_MASK) >> PackedStyle::UNDERLINE_SHIFT;
    if underline != 0 {
        let _ = write!(out, ";4:{underline}");
    }
    for (key, colour) in [(38, next.fg), (48, next.bg), (58, next.underline_color)] {
        let [_, r, g, b] = colour.to_be_bytes();
        let _ = match colour {
            0 => Ok(()),
            1..=PackedStyle::MAX_PALETTE_COLOR => write!(out, ";{key};5;{}", colour - 1),
            _ => write!(out, ";{key};2;{r};{g};{b}"),
        };
    }
    out.push('m');
}

/// What prints `row`'s text in its styles and links, and the column it ends at.
///
/// Strips all C0 (`< 0x20`, `0x7F`) and C1 (`U+0080..=U+009F`) control characters, clamps column
/// offsets to `cols`, skips overlapping and out-of-order runs, and bounds the text scanned by
/// `max_bytes`, and the links, each written again wherever it goes on after another, by as much: past that
/// the text is no link. The end column is 0 for a row whose text cannot be trusted to fill its columns.
pub(super) fn reconstruct_visual_row(row: &PackedRow, cols: u16, max_bytes: usize) -> (String, u16) {
    let mut budget_used = 0usize;
    if row.runs.is_empty() {
        let mut out = String::new();
        let mut emitted_chars = 0usize;
        for ch in row.text.chars() {
            budget_used = budget_used.saturating_add(ch.len_utf8());
            if budget_used > max_bytes {
                break;
            }
            if ch.is_control() {
                continue;
            }
            if emitted_chars >= usize::from(cols) {
                break;
            }
            out.push(ch);
            emitted_chars += 1;
        }
        return (out, 0);
    }
    let mut out = String::with_capacity(row.text.len().min(max_bytes));
    let mut pen = Pen::default();
    let mut link_bytes = 0usize;
    let mut cur_col = 0u16;
    let mut had_any_control = false;
    for run in &row.runs {
        if run.col_start >= cols || run.col_start < cur_col {
            continue;
        }
        let start = run.byte_offset as usize;
        let end = start.saturating_add(run.byte_len as usize);
        let Some(slice) = row.text.get(start..end) else {
            continue;
        };
        let pad = usize::from(run.col_start - cur_col);
        budget_used = budget_used.saturating_add(pad);
        if budget_used > max_bytes {
            break;
        }
        if pad != 0 {
            pen.take(&mut out, Pen::default());
            out.extend(std::iter::repeat_n(' ', pad));
        }
        cur_col = run.col_start;
        let mut link = row.link(run.link_idx);
        if !same_link(link, pen.link) {
            link_bytes = link_bytes.saturating_add(link.len());
            if link_bytes > max_bytes || link.contains(char::is_control) {
                link = "";
            }
        }
        pen.take(&mut out, Pen { style: row.style(run.style_idx), link });
        let mut hit_budget = false;
        for ch in slice.chars() {
            budget_used = budget_used.saturating_add(ch.len_utf8());
            if budget_used > max_bytes {
                hit_budget = true;
                break;
            }
            if ch.is_control() {
                had_any_control = true;
                continue;
            }
            out.push(ch);
        }
        if hit_budget {
            break;
        }
        cur_col = cur_col.saturating_add(run.col_len).min(cols);
    }
    pen.take(&mut out, Pen::default());
    (out, if had_any_control { 0 } else { cur_col })
}

/// Whether these are the same link of a row, or both none. Not told by their text, which can be long and
/// would be compared for every run.
fn same_link(a: &str, b: &str) -> bool {
    (a.is_empty() && b.is_empty()) || std::ptr::eq(a, b)
}

/// What the text being written looks like.
#[derive(Default)]
struct Pen<'a> {
    style: PackedStyle,
    link: &'a str,
}

impl<'a> Pen<'a> {
    fn take(&mut self, out: &mut String, next: Pen<'a>) {
        if next.style != self.style {
            write_style(out, next.style);
        }
        if !same_link(next.link, self.link) {
            let _ = write!(out, "\x1b]8;;{}\x1b\\", next.link);
        }
        *self = next;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use apack_core::marks::MarksMode;
    use apack_core::session::SessionMachine;
    use apack_proto::types::{GridSize, ImagePiece, PackedRun, ResizePolicy, SessionId};
    use apack_vt_ghostty::{GhosttyConfig, ImageStore, encode_png_rgba};

    use super::*;
    use crate::shard::capture_keyframe;

    const CELL: CellPx = CellPx { width: 10, height: 20 };

    fn engine(store: &Arc<Mutex<ImageStore>>) -> GhosttyEngine {
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 6).unwrap());
        cfg.cell_px = CELL;
        cfg.scrollback_lines = 1_000;
        cfg.image_store = Some(Arc::clone(store));
        GhosttyEngine::new(cfg).unwrap()
    }

    fn visual_of(engine: GhosttyEngine) -> VisualKeyframe {
        let id = SessionId::new(1).unwrap();
        let machine = SessionMachine::new(id, engine, ResizePolicy::ExplicitOverride, MarksMode::Claimed, CELL);
        capture_keyframe(&machine, &[0; 32]).visual
    }

    /// What a terminal that was sent `bytes` shows, and one drawn from that.
    fn drawn(bytes: &[u8]) -> (VisualKeyframe, VisualKeyframe) {
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let mut sent = engine(&store);
        sent.feed(bytes, &mut Vec::new());
        let visual = visual_of(sent);
        let mut again = engine(&store);
        redraw(&mut again, &visual);
        (visual, visual_of(again))
    }

    /// Sends a picture of `width` by `height` pixels under the keys `keys`.
    fn picture(keys: &str, width: u32, height: u32) -> String {
        let png = encode_png_rgba(width, height, &[40, 80, 120, 255].repeat((width * height) as usize)).unwrap();
        let payload = String::from_utf8(apack_os::image_sources::encoded(&png)).unwrap();
        format!("\x1b_G{keys},f=100,q=2;{payload}\x1b\\")
    }

    #[test]
    fn styles_links_and_wrapped_rows_are_drawn_as_they_were() {
        let mut text = String::new();
        for style in ["1", "2", "3", "4", "4:2", "4:3", "4:4", "4:5", "5", "7", "8", "9", "1;3;9"] {
            text += &format!("\x1b[{style}ms{style}\x1b[0m ");
        }
        text +=
            "\r\n\x1b[31;42;58;5;9;4mpalette\x1b[0;38;5;255mlast\x1b[38;2;1;2;3;48;2;4;5;6;58;2;7;8;9;4mrgb\x1b[0m\r\n";
        text += "\x1b]8;;https://a.example/;x?y=1\x1b\\one\x1b]8;;https://b.example/\x1b\\two\x1b]8;;\x1b\\ none\r\n";
        // Past the end of the row, onto the next: narrow, and wide with a column to spare.
        text += "0123456789012345678901234\r\n0123456789012345678\u{4e2d}\u{4e2d}\r\n";
        // Coloured to the end of the row without any text.
        text += "\x1b[44m\x1b[K\x1b[0m\r\nlast\x1b[1;4Hin";
        let (visual, again) = drawn(text.as_bytes());
        let flags = |flag| visual.primary_rows.iter().any(|row| row.flags & flag != 0);
        assert!(flags(PackedRow::FLAG_WRAPPED) && flags(PackedRow::FLAG_WRAP_SPACER));
        assert!(visual.primary_rows.len() > 6, "some of it is history");
        assert_eq!(again, visual);
    }

    #[test]
    fn colours_modes_and_every_cursor_are_as_they_were() {
        for cursor in 1..=6 {
            let (visual, again) = drawn(
                format!(
                    "\x1b]10;#010203\x07\x1b]12;#a0b0c0\x07\x1b]4;0;#0d0e0f;200;#fffefd\x07\x1b[?2004h\x1b[{cursor} q\x1b[3;4H"
                )
                .as_bytes(),
            );
            assert_eq!(visual.palette.palette.len(), 2);
            assert!(visual.modes.bracketed_paste && !visual.modes.mouse && !visual.modes.reverse_video);
            assert_eq!(visual.cursor.blinking, cursor % 2 == 1);
            assert_eq!(again, visual);
        }
        let (visual, again) = drawn(b"\x1b]11;#111213\x07\x1b[?1000h\x1b[?5h\x1b[?25l");
        assert!(visual.modes.mouse && visual.modes.reverse_video && visual.cursor.hidden);
        assert_eq!(again, visual);
    }

    #[test]
    fn pictures_are_drawn_at_the_place_and_size_they_were() {
        let mut text = String::new();
        // At its own size, off the corner of its cell; part of it; and scaled to cells across, down and both.
        for keys in ["X=3,Y=4", "x=5,y=6,w=12,h=17", "c=4", "r=1", "c=3,r=2,z=-7", "c=3,r=1,X=2,Y=5"] {
            text += &format!("\r\n {}", picture(&format!("a=T,C=1,i=9,{keys}"), 33, 45));
        }
        // One picture placed twice, and one in the middle of a row that goes on over the next.
        text += &format!("\r\n{}\x1b_Ga=p,i=1,p=2,c=2,C=1,q=2\x1b\\", picture("a=T,C=1,i=1,p=1", 8, 8));
        text += &format!("\r\n0123456789{}01234567890", picture("a=T,C=1,i=2", 9, 8));
        let (mut visual, mut again) = drawn(text.as_bytes());
        assert_eq!(visual.images.len(), 4, "sending a picture under an ID in use replaces it");
        for visual in [&mut visual, &mut again] {
            visual.images.sort_by_key(|image| (image.line, image.col, image.pixel_size));
        }
        assert_eq!(again, visual);
        for keys in ["X=3,Y=4", "x=5,y=6,w=12,h=17", "c=4", "r=1", "c=3,r=2,z=-7", "c=3,r=1,X=2,Y=5"] {
            let (visual, again) = drawn(picture(&format!("a=T,C=1,i=9,{keys}"), 33, 45).as_bytes());
            assert_eq!(visual.images.len(), 1);
            assert_eq!(again, visual, "{keys}");
        }
    }

    /// Pictures placed with Unicode placeholders are drawn as the pieces of them each row shows.
    #[test]
    fn pieces_of_pictures_are_drawn_where_their_rows_show_them() {
        let mut text = picture("a=T,U=1,i=42,c=4,r=2", 40, 40);
        for row in ["\u{305}", "\u{30d}"] {
            text += "\x1b[38;5;42m";
            for col in ["\u{305}", "\u{30d}", "\u{30e}", "\u{310}"] {
                text += &format!("\u{10EEEE}{row}{col}");
            }
            text += "\x1b[0m|\r\n";
        }
        let (visual, mut again) = drawn(text.as_bytes());
        again.images.sort_by_key(|image| image.line);
        assert!(visual.images.is_empty());
        let shown: Vec<_> =
            visual.primary_rows.iter().flat_map(|row| row.pieces.iter().map(|p| (row.line, p))).collect();
        assert_eq!(shown.len(), 2);
        assert_eq!(again.images.len(), 2);
        for ((line, piece), image) in shown.into_iter().zip(&again.images) {
            assert_eq!(image.blob, piece.blob);
            assert_eq!((image.line, image.col), (line, i32::from(piece.col_start)));
            assert_eq!((image.source_rect, image.pixel_size), (piece.src_rect, piece.dst_px));
            assert_eq!(image.cell_span, [piece.col_len, 1]);
        }
        assert_eq!(again.primary_rows[0].text.trim_start(), "|", "and the text after them where it was");
        assert_eq!(again.primary_rows[0].runs.last().unwrap().col_start, 0);
        assert_eq!(again.primary_rows[0].runs.last().unwrap().col_len, 5);
    }

    #[test]
    fn a_picture_that_is_gone_costs_only_itself() {
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let mut sent = engine(&store);
        sent.feed(picture("a=T,C=1,i=1", 20, 20).as_bytes(), &mut Vec::new());
        sent.feed(b"text", &mut Vec::new());
        let visual = visual_of(sent);
        let mut again = engine(&Arc::new(Mutex::new(ImageStore::default())));
        redraw(&mut again, &visual);
        let again = visual_of(again);
        assert!(again.images.is_empty());
        assert_eq!(again.primary_rows, visual.primary_rows);
    }

    /// The engine keeps only so many pixels for one screen, so no more are sent, whatever a recording says is
    /// on it. The lowest pictures are the ones to keep.
    #[test]
    fn pictures_past_the_pixels_of_a_screen_are_left_out() {
        /// A PNG said to be `width` by `height`, with the pixels of a much smaller one.
        fn claiming(width: u32, height: u32) -> Vec<u8> {
            let mut png = encode_png_rgba(1, 1, &[1, 2, 3, 255]).unwrap();
            png[16..20].copy_from_slice(&width.to_be_bytes());
            png[20..24].copy_from_slice(&height.to_be_bytes());
            let mut crc = u32::MAX;
            for &byte in &png[12..29] {
                crc ^= u32::from(byte);
                for _ in 0..8 {
                    crc = if crc & 1 == 0 { crc >> 1 } else { crc >> 1 ^ 0xEDB8_8320 };
                }
            }
            png[29..33].copy_from_slice(&(!crc).to_be_bytes());
            png
        }
        let shown = |top_height: u32| {
            let store = Arc::new(Mutex::new(ImageStore::default()));
            let mut visual = visual_of(engine(&store));
            let picture = |width, height| {
                encode_png_rgba(width, height, &[9, 8, 7, 255].repeat((width * height) as usize)).unwrap()
            };
            // From the top: one of `top_height`, one that leaves 16 KiB of the screen's pixels, a small one.
            let pictures = [picture(63, top_height), claiming(4_096, 4_095), picture(8, 8)];
            let blobs = pictures
                .map(|png| store.lock().unwrap().insert_encoded(apack_proto::types::ImageEncoding::Png, png).unwrap());
            let placed = |(line, blob)| ImagePlacement {
                blob,
                line,
                col: 0,
                source_rect: [0, 0, 1, 1],
                cell_offset: [0, 0],
                pixel_size: [1, 1],
                cell_span: [1, 1],
                z_index: 0,
            };
            visual.images = (0..).zip(blobs).map(placed).collect();
            let mut again = engine(&store);
            redraw(&mut again, &visual);
            let mut lines: Vec<u64> = again.images().iter().map(|image| image.line).collect();
            lines.sort_unstable();
            lines
        };
        assert_eq!(shown(64), [0, 2], "63 * 64 * 4 + 8 * 8 * 4 is 16 KiB");
        assert_eq!(shown(65), [2]);
    }

    /// The engine deletes pictures near its cap on placements, all that is placed of one at once. Those
    /// lowest on the screen are the ones to keep.
    #[test]
    fn the_highest_row_of_too_many_pictures_is_left_out() {
        redraw_a_row_too_many(0, 1, 16);
    }

    #[test]
    fn the_first_of_a_row_is_left_out_for_one_picture_more() {
        redraw_a_row_too_many(1, 1, 15);
    }

    #[test]
    fn two_rows_are_left_out_for_a_row_of_pictures_more() {
        redraw_a_row_too_many(16, 2, 16);
    }

    /// Redraws rows of 16 pieces of a picture, a row more than there may be, and `extra` pictures on the
    /// lowest: `on_highest` are left on the row `highest`, none above it, and all below.
    fn redraw_a_row_too_many(extra: usize, highest: u64, on_highest: usize) {
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let png = encode_png_rgba(1, 1, &[1, 2, 3, 255]).unwrap();
        let blob = store.lock().unwrap().insert_encoded(apack_proto::types::ImageEncoding::Png, png).unwrap();
        let mut visual = visual_of(engine(&store));
        let rows = MAX_PLACED as u64 / 16 + 1;
        visual.primary_rows = (0..rows)
            .map(|line| PackedRow {
                line,
                flags: PackedRow::FLAG_HAS_PLACEHOLDER,
                text: String::new(),
                runs: vec![],
                styles: vec![],
                links: vec![],
                pieces: (0..16)
                    .map(|col| ImagePiece { blob, col_start: col, col_len: 1, src_rect: [0, 0, 1, 1], dst_px: [1, 1] })
                    .collect(),
            })
            .collect();
        visual.images = vec![
            ImagePlacement {
                blob,
                line: rows - 1,
                col: 17,
                source_rect: [0, 0, 1, 1],
                cell_offset: [0, 0],
                pixel_size: [1, 1],
                cell_span: [1, 1],
                z_index: 0,
            };
            extra
        ];
        let mut again = engine(&store);
        redraw(&mut again, &visual);
        let images = again.images();
        assert_eq!(images.len(), MAX_PLACED);
        assert_eq!(images.iter().map(|image| image.line).min(), Some(highest));
        assert_eq!(images.iter().filter(|image| image.line == highest).count(), on_highest);
        // There is room for what the program draws next, which deletes none of them.
        again.feed(picture("a=T,C=1,i=1", 1, 1).as_bytes(), &mut Vec::new());
        assert_eq!(again.images().len(), MAX_PLACED + 1);
    }

    #[test]
    fn a_row_that_cannot_have_wrapped_and_a_picture_above_every_row_are_not_taken_at_their_word() {
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let mut sent = engine(&store);
        sent.feed(picture("a=T,C=1,i=1", 5, 5).as_bytes(), &mut Vec::new());
        sent.feed(b"0123456789012345678\r\nnext", &mut Vec::new());
        let mut visual = visual_of(sent);
        // One column short of the edge, with no wide character said to have been moved on from it.
        visual.primary_rows[0].flags = PackedRow::FLAG_WRAPPED;
        let above = ImagePlacement { line: 0, ..visual.images[0] };
        for row in &mut visual.primary_rows {
            row.line += 1;
        }
        visual.images = vec![above, ImagePlacement { line: 2, ..above }];
        let mut again = engine(&store);
        redraw(&mut again, &visual);
        let again = visual_of(again);
        assert_eq!(again.primary_rows[0].text, "0123456789012345678");
        assert_eq!(again.primary_rows[1].text, "next");
        assert_eq!(again.images.iter().map(|image| image.line).collect::<Vec<_>>(), [1]);
    }

    /// Links that take turns are written out again at each, so a row holds only so many bytes of them.
    #[test]
    fn a_row_repeats_links_only_so_often() {
        let run = |col: u16| PackedRun {
            col_start: col,
            col_len: 1,
            byte_offset: 0,
            byte_len: 1,
            style_idx: 0,
            link_idx: 1 + col % 2,
            flags: 0,
        };
        let row = PackedRow {
            line: 0,
            flags: 0,
            text: String::from("a"),
            runs: (0..10).map(run).collect(),
            styles: vec![],
            links: vec![String::new(), String::from("x:0123"), String::from("y:0123")],
            pieces: vec![],
        };
        for (most, linked) in [(60, 10), (59, 9), (17, 2)] {
            let (text, end) = reconstruct_visual_row(&row, 20, most);
            assert_eq!(text.matches(":0123").count(), linked, "{most}");
            assert_eq!((text.matches("\\a").count(), end), (linked + usize::from(linked < 10), 10), "{text:?}");
        }
        // One that goes on is written once.
        let row = PackedRow { runs: (0..10).map(|col| PackedRun { link_idx: 1, ..run(col) }).collect(), ..row };
        assert_eq!(
            reconstruct_visual_row(&row, 20, 10).0,
            format!("\x1b]8;;x:0123\x1b\\{}\x1b]8;;\x1b\\", "a".repeat(10))
        );
    }

    #[test]
    fn a_link_with_control_characters_in_it_is_no_link() {
        let run = |col: u16, link_idx| PackedRun {
            col_start: col,
            col_len: 1,
            byte_offset: u32::from(col),
            byte_len: 1,
            style_idx: 0,
            link_idx,
            flags: 0,
        };
        let row = PackedRow {
            line: 0,
            flags: 0,
            text: String::from("abc"),
            runs: vec![run(0, 1), run(1, 2), run(2, 1)],
            styles: vec![],
            links: vec![String::new(), String::from("x:y"), String::from("x:\x1b\\\x1b[?1049h")],
            pieces: vec![],
        };
        let (text, end) = reconstruct_visual_row(&row, 20, 64);
        assert_eq!(text, "\x1b]8;;x:y\x1b\\a\x1b]8;;\x1b\\b\x1b]8;;x:y\x1b\\c\x1b]8;;\x1b\\");
        assert_eq!(end, 3);
    }
}
