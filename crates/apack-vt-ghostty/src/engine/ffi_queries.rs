//! Stateless `libghostty-vt` FFI query, row hashing, and Kitty image pixel-copy helpers.

use std::ptr::NonNull;

use apack_proto::types::{BlobHash, ImagePlacement, PaletteOverrides, Rgb};
use ghostty_vt_rs_sys as sys;

use crate::error::GhosttyError;
use crate::rows::{LinkRead, LinkReader, pack_color, pack_style_flags};

use super::callbacks::percent_decode;

const CLUSTER_CODEPOINTS: usize = 16;

// --- Helper FFI queries ---

/// Hashes all visually observable state of viewport row `row` (wrap/prompt flags, cells, AND
/// side-table styles, grapheme continuations, and hyperlink URIs guarded by fast row-level flags).
///
/// A run of cells under one hyperlink hashes its URI once ([`LinkReader`]).
pub(super) fn hash_viewport_row(handle: sys::Terminal, row: u32, cols: u16, links: &mut LinkReader) -> u64 {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let point = sys::Point {
        tag: sys::PointTag::ACTIVE,
        value: sys::PointValue { coordinate: sys::PointCoordinate { x: 0, y: row } },
    };
    let mut grid_ref = sys::GridRef::default();
    // SAFETY: `grid_ref` is a valid out-pointer on live `handle`.
    if unsafe { sys::ghostty_terminal_grid_ref(handle, point, &raw mut grid_ref) } != sys::Result::SUCCESS {
        return 0;
    }
    let mut raw_row: sys::Row = 0;
    let mut wrapped = false;
    let mut prompt: sys::RowSemanticPrompt::Type = sys::RowSemanticPrompt::NONE;
    let mut row_styled = false;
    let mut row_grapheme = false;
    let mut row_hyperlink = false;
    // SAFETY: `grid_ref` was just populated; each `RowData` key matches its documented out-pointer type.
    unsafe {
        if sys::ghostty_grid_ref_row(&raw const grid_ref, &raw mut raw_row) == sys::Result::SUCCESS {
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::WRAP, (&raw mut wrapped).cast());
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::SEMANTIC_PROMPT, (&raw mut prompt).cast());
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::STYLED, (&raw mut row_styled).cast());
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::GRAPHEME, (&raw mut row_grapheme).cast());
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::HYPERLINK, (&raw mut row_hyperlink).cast());
        }
    }
    let mut h: u64 =
        0xcbf2_9ce4_8422_2325u64.wrapping_add(u64::from(wrapped)).wrapping_mul(PRIME).wrapping_add(u64::from(prompt));
    let safe_cols = safe_row_col_limit(handle, sys::PointTag::ACTIVE, row, cols);
    links.forget();
    let mut link_digest = 0u64;
    for col in 0..safe_cols {
        grid_ref.x = col;
        let mut cell: sys::Cell = 0;
        // SAFETY: `grid_ref` names a valid column in the resolved row.
        if unsafe { sys::ghostty_grid_ref_cell(&raw const grid_ref, &raw mut cell) } != sys::Result::SUCCESS {
            continue;
        }
        h = h.wrapping_mul(PRIME).wrapping_add(cell);

        if row_styled {
            let mut styled = false;
            // SAFETY: `HAS_STYLING` writes a `bool`.
            let _ = unsafe { sys::ghostty_cell_get(cell, sys::CellData::HAS_STYLING, (&raw mut styled).cast()) };
            if styled {
                let mut st = sys::Style::default();
                // SAFETY: `grid_ref` is live and `st` is a valid out-pointer.
                let _ = unsafe { sys::ghostty_grid_ref_style(&raw const grid_ref, &raw mut st) };
                h = h
                    .wrapping_mul(PRIME)
                    .wrapping_add(u64::from(pack_color(st.fg_color)))
                    .wrapping_mul(PRIME)
                    .wrapping_add(u64::from(pack_color(st.bg_color)))
                    .wrapping_mul(PRIME)
                    .wrapping_add(u64::from(pack_color(st.underline_color)))
                    .wrapping_mul(PRIME)
                    .wrapping_add(u64::from(pack_style_flags(st.flags)));
            }
        }
        if row_grapheme {
            let mut content: sys::CellContentTag::Type = sys::CellContentTag::CODEPOINT;
            // SAFETY: `CONTENT_TAG` writes a `GhosttyCellContentTag`.
            let _ = unsafe { sys::ghostty_cell_get(cell, sys::CellData::CONTENT_TAG, (&raw mut content).cast()) };
            if content == sys::CellContentTag::CODEPOINT_GRAPHEME {
                let mut cluster = Vec::new();
                if read_grapheme_codepoints(&grid_ref, &mut cluster) {
                    for &cp in &cluster {
                        h = h.wrapping_mul(PRIME).wrapping_add(u64::from(cp));
                    }
                }
            }
        }
        if row_hyperlink {
            let mut linked = false;
            // SAFETY: `HAS_HYPERLINK` writes a `bool`.
            let _ = unsafe { sys::ghostty_cell_get(cell, sys::CellData::HAS_HYPERLINK, (&raw mut linked).cast()) };
            if linked {
                match links.read(&grid_ref) {
                    LinkRead::None => {}
                    LinkRead::Same => h = h.wrapping_mul(PRIME).wrapping_add(link_digest),
                    LinkRead::New(uri) => {
                        link_digest =
                            uri.iter().fold(0xcbf2_9ce4_8422_2325u64, |d, &b| (d ^ u64::from(b)).wrapping_mul(PRIME));
                        h = h.wrapping_mul(PRIME).wrapping_add(link_digest);
                    }
                }
            }
        }
    }
    h
}

pub(super) fn viewport_row_has_placeholder(handle: sys::Terminal, row: u32) -> bool {
    let point = sys::Point {
        tag: sys::PointTag::ACTIVE,
        value: sys::PointValue { coordinate: sys::PointCoordinate { x: 0, y: row } },
    };
    let mut grid_ref = sys::GridRef::default();
    // SAFETY: `grid_ref` is a valid out-pointer on live `handle`.
    if unsafe { sys::ghostty_terminal_grid_ref(handle, point, &raw mut grid_ref) } != sys::Result::SUCCESS {
        return false;
    }
    let mut raw_row: sys::Row = 0;
    let mut has = false;
    // SAFETY: `KITTY_VIRTUAL_PLACEHOLDER` writes a `bool`.
    unsafe {
        if sys::ghostty_grid_ref_row(&raw const grid_ref, &raw mut raw_row) == sys::Result::SUCCESS {
            let _ = sys::ghostty_row_get(raw_row, sys::RowData::KITTY_VIRTUAL_PLACEHOLDER, (&raw mut has).cast());
        }
    }
    has
}

pub(super) fn track_active_top(handle: sys::Terminal) -> Result<sys::TrackedGridRef, GhosttyError> {
    track_active_cell(handle, 0, 0)
}

/// Tracks the cell at `(col, row)` of the grid of the screen now showing. The caller frees the reference.
pub(super) fn track_active_cell(
    handle: sys::Terminal,
    col: u16,
    row: u16,
) -> Result<sys::TrackedGridRef, GhosttyError> {
    let point = sys::Point {
        tag: sys::PointTag::ACTIVE,
        value: sys::PointValue { coordinate: sys::PointCoordinate { x: col, y: u32::from(row) } },
    };
    let mut mark: sys::TrackedGridRef = std::ptr::null_mut();
    // SAFETY: `handle` is live and `mark` is a valid out-pointer.
    let res = unsafe { sys::ghostty_terminal_grid_ref_track(handle, point, &raw mut mark) };
    GhosttyError::check("ghostty_terminal_grid_ref_track", res)?;
    if mark.is_null() {
        return Err(GhosttyError { call: "ghostty_terminal_grid_ref_track", code: sys::Result::OUT_OF_MEMORY });
    }
    Ok(mark)
}

pub(super) fn tracked_screen_row(mark: sys::TrackedGridRef) -> Option<u32> {
    tracked_screen_row_col(mark).map(|(row, _)| row)
}

pub(super) fn tracked_screen_row_col(mark: sys::TrackedGridRef) -> Option<(u32, u16)> {
    let mut pt = sys::PointCoordinate { x: 0, y: 0 };
    // SAFETY: `mark` is live and `pt` is a valid out-pointer.
    let res = unsafe { sys::ghostty_tracked_grid_ref_point(mark, sys::PointTag::SCREEN, &raw mut pt) };
    (res == sys::Result::SUCCESS).then_some((pt.y, pt.x))
}

pub(super) fn read_u16(handle: sys::Terminal, key: sys::TerminalData::Type) -> Option<u16> {
    let mut val = 0u16;
    // SAFETY: caller passes only `u16`-typed `TerminalData` keys (`COLS`, `ROWS`, `CURSOR_X`, `CURSOR_Y`).
    let res = unsafe { sys::ghostty_terminal_get(handle, key, (&raw mut val).cast()) };
    (res == sys::Result::SUCCESS).then_some(val)
}

pub(super) fn query_alt_screen(handle: sys::Terminal) -> bool {
    let mut screen: sys::TerminalScreen::Type = sys::TerminalScreen::PRIMARY;
    // SAFETY: `ACTIVE_SCREEN` writes a `GhosttyTerminalScreen`.
    let res = unsafe { sys::ghostty_terminal_get(handle, sys::TerminalData::ACTIVE_SCREEN, (&raw mut screen).cast()) };
    res == sys::Result::SUCCESS && screen == sys::TerminalScreen::ALTERNATE
}

pub(super) fn query_scrollback_rows(handle: sys::Terminal) -> u64 {
    let mut rows: usize = 0;
    // SAFETY: `SCROLLBACK_ROWS` writes a `size_t`.
    let res = unsafe { sys::ghostty_terminal_get(handle, sys::TerminalData::SCROLLBACK_ROWS, (&raw mut rows).cast()) };
    if res == sys::Result::SUCCESS { rows as u64 } else { 0 }
}

pub(super) fn query_mouse_tracking(handle: sys::Terminal) -> bool {
    let mut tracking = false;
    // SAFETY: `MOUSE_TRACKING` writes a `bool`.
    if unsafe { sys::ghostty_terminal_get(handle, sys::TerminalData::MOUSE_TRACKING, (&raw mut tracking).cast()) }
        == sys::Result::SUCCESS
    {
        tracking
    } else {
        false
    }
}

pub(super) fn query_color(handle: sys::Terminal, key: sys::TerminalData::Type) -> Option<Rgb> {
    let mut c = sys::ColorRgb { r: 0, g: 0, b: 0 };
    // SAFETY: colour keys write a `GhosttyColorRgb`.
    let res = unsafe { sys::ghostty_terminal_get(handle, key, (&raw mut c).cast()) };
    (res == sys::Result::SUCCESS).then_some(Rgb([c.r, c.g, c.b]))
}

pub(super) fn query_palette_overrides(handle: sys::Terminal) -> PaletteOverrides {
    use sys::TerminalData as D;
    let diff = |now_k: D::Type, def_k: D::Type| {
        let now = query_color(handle, now_k)?;
        (Some(now) != query_color(handle, def_k)).then_some(now)
    };
    let mut now_pal = [sys::ColorRgb { r: 0, g: 0, b: 0 }; 256];
    let mut def_pal = [sys::ColorRgb { r: 0, g: 0, b: 0 }; 256];
    // SAFETY: `COLOR_PALETTE` and `COLOR_PALETTE_DEFAULT` each write 256 `GhosttyColorRgb` entries.
    let _ = unsafe {
        let _ = sys::ghostty_terminal_get(handle, D::COLOR_PALETTE, now_pal.as_mut_ptr().cast());
        sys::ghostty_terminal_get(handle, D::COLOR_PALETTE_DEFAULT, def_pal.as_mut_ptr().cast())
    };
    let palette = (0..=u8::MAX)
        .zip(now_pal.iter().zip(def_pal.iter()))
        .filter(|(_, (n, d))| (n.r, n.g, n.b) != (d.r, d.g, d.b))
        .map(|(idx, (n, _))| (idx, Rgb([n.r, n.g, n.b])))
        .collect();
    PaletteOverrides {
        fg: diff(D::COLOR_FOREGROUND, D::COLOR_FOREGROUND_DEFAULT),
        bg: diff(D::COLOR_BACKGROUND, D::COLOR_BACKGROUND_DEFAULT),
        cursor: diff(D::COLOR_CURSOR, D::COLOR_CURSOR_DEFAULT),
        palette,
    }
}

pub(super) fn query_graphics(handle: sys::Terminal) -> Option<sys::KittyGraphics> {
    let mut graphics: sys::KittyGraphics = std::ptr::null_mut();
    // SAFETY: `KITTY_GRAPHICS` writes a `GhosttyKittyGraphics`.
    let _ = unsafe { sys::ghostty_terminal_get(handle, sys::TerminalData::KITTY_GRAPHICS, (&raw mut graphics).cast()) };
    (!graphics.is_null()).then_some(graphics)
}

pub(super) fn query_images_generation(handle: sys::Terminal) -> u64 {
    let Some(graphics) = query_graphics(handle) else { return 0 };
    let mut generation: u64 = 0;
    // SAFETY: `GENERATION` writes a `uint64_t`.
    let res = unsafe {
        sys::ghostty_kitty_graphics_get(graphics, sys::KittyGraphicsData::GENERATION, (&raw mut generation).cast())
    };
    if res == sys::Result::SUCCESS { generation } else { 0 }
}

pub(super) fn query_image_generation(img: sys::KittyGraphicsImage) -> u64 {
    let mut generation: u64 = 0;
    // SAFETY: `GENERATION` writes a `uint64_t`.
    let _ = unsafe {
        sys::ghostty_kitty_graphics_image_get(
            img,
            sys::KittyGraphicsImageData::GENERATION,
            (&raw mut generation).cast(),
        )
    };
    generation
}

/// Returns the current `KittyGraphicsImageData::GENERATION` for explicit `image_id` on the
/// active screen, or `None` if no image with that ID is currently stored.
pub(super) fn query_image_generation_by_id(handle: sys::Terminal, image_id: u32) -> Option<u64> {
    let graphics = query_graphics(handle)?;
    // SAFETY: `graphics` is live for `handle`; returns NULL when `image_id` is absent.
    let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, image_id) };
    (!img.is_null()).then(|| query_image_generation(img))
}

pub(super) fn read_placement_u32(
    iter: sys::KittyGraphicsPlacementIterator,
    key: sys::KittyGraphicsPlacementData::Type,
) -> Option<u32> {
    let mut val = 0u32;
    // SAFETY: caller passes only `uint32_t`-typed placement keys.
    let res = unsafe { sys::ghostty_kitty_graphics_placement_get(iter, key, (&raw mut val).cast()) };
    (res == sys::Result::SUCCESS).then_some(val)
}

/// Counts the active screen's Kitty placements per image ID (`None` if they cannot be read).
pub(super) fn placement_counts(handle: sys::Terminal) -> Option<std::collections::HashMap<u32, usize>> {
    let mut counts = std::collections::HashMap::new();
    for_each_placement(handle, |iter| {
        if let Some(id) = read_placement_u32(iter, sys::KittyGraphicsPlacementData::IMAGE_ID) {
            *counts.entry(id).or_insert(0usize) += 1;
        }
    })
    .then_some(counts)
}

/// How many Kitty placements the active screen holds, or `None` if the library could not say.
/// Cheaper than [`placement_counts`]: nothing is read of each placement.
pub(super) fn placement_total(handle: sys::Terminal) -> Option<usize> {
    let mut total = 0usize;
    for_each_placement(handle, |_| total += 1).then_some(total)
}

/// Calls `each` with the iterator positioned on each of the active screen's Kitty placements, and
/// returns whether the library gave the placements to iterate.
pub(super) fn for_each_placement(
    handle: sys::Terminal,
    mut each: impl FnMut(sys::KittyGraphicsPlacementIterator),
) -> bool {
    let Some(graphics) = query_graphics(handle) else {
        return false;
    };
    let mut iter: sys::KittyGraphicsPlacementIterator = std::ptr::null_mut();
    // SAFETY: `iter` is a valid out-pointer; freed below.
    if unsafe { sys::ghostty_kitty_graphics_placement_iterator_new(std::ptr::null(), &raw mut iter) }
        != sys::Result::SUCCESS
    {
        return false;
    }
    // SAFETY: `PLACEMENT_ITERATOR` fills `iter` from `graphics`, which is live for this call.
    let filled = unsafe {
        sys::ghostty_kitty_graphics_get(graphics, sys::KittyGraphicsData::PLACEMENT_ITERATOR, (&raw mut iter).cast())
    };
    if filled == sys::Result::SUCCESS {
        // SAFETY: iterating placements while nothing writes to `handle`.
        while unsafe { sys::ghostty_kitty_graphics_placement_next(iter) } {
            each(iter);
        }
    }
    // SAFETY: freeing the iterator once.
    unsafe { sys::ghostty_kitty_graphics_placement_iterator_free(iter) };
    filled == sys::Result::SUCCESS
}

pub(super) fn copy_kitty_pixels(img: sys::KittyGraphicsImage) -> Option<(u32, u32, u8, Vec<u8>)> {
    let mut width = 0u32;
    let mut height = 0u32;
    let mut format: sys::KittyImageFormat::Type = sys::KittyImageFormat::RGBA;
    let mut pixels = sys::String::default();
    // SAFETY: each out-pointer matches its documented `KittyGraphicsImageData` type.
    unsafe {
        let _ = sys::ghostty_kitty_graphics_image_get(img, sys::KittyGraphicsImageData::WIDTH, (&raw mut width).cast());
        let _ =
            sys::ghostty_kitty_graphics_image_get(img, sys::KittyGraphicsImageData::HEIGHT, (&raw mut height).cast());
        let _ =
            sys::ghostty_kitty_graphics_image_get(img, sys::KittyGraphicsImageData::FORMAT, (&raw mut format).cast());
        let _ =
            sys::ghostty_kitty_graphics_image_get(img, sys::KittyGraphicsImageData::PIXELS, (&raw mut pixels).cast());
    }
    if pixels.ptr.is_null() {
        return None;
    }
    let channels = match format {
        sys::KittyImageFormat::RGB => 3,
        sys::KittyImageFormat::RGBA => 4,
        _ => return None,
    };
    // SAFETY: `pixels.ptr` is non-null and readable for `pixels.len` bytes while terminal is immutable.
    let slice = unsafe { std::slice::from_raw_parts(pixels.ptr, pixels.len) };
    Some((width, height, channels, slice.to_vec()))
}

/// `text` without the spaces and line breaks around it.
fn without_outer_blanks(text: &[u8]) -> &[u8] {
    let blank = |byte: &u8| matches!(byte, b' ' | b'\n');
    let start = text.iter().position(|byte| !blank(byte)).unwrap_or(text.len());
    let end = text.iter().rposition(|byte| !blank(byte)).map_or(start, |last| last + 1);
    &text[start..end]
}

/// Whether `sel`, a match of `needle` with the case of ASCII letters ignored, has the letters' case too.
///
/// The blanks around are left out of the comparison: the search has matched them, and what `sel` holds of them
/// is not what `needle` does. The library starts or ends a match anywhere in the run of blanks the needle's
/// own are part of, and leaves out those the text ends with.
pub(super) fn selection_matches_exact(formatter: sys::Formatter, sel: &sys::Selection, needle: &[u8]) -> bool {
    let mut ptr: *mut u8 = std::ptr::null_mut();
    let mut len: usize = 0;
    // SAFETY: `formatter` is live; `SELECTION` copies `sel`; output buffer freed below.
    let res = unsafe {
        let mut r =
            sys::ghostty_formatter_set(formatter, sys::FormatterOption::SELECTION, std::ptr::from_ref(sel).cast());
        if r == sys::Result::SUCCESS {
            r = sys::ghostty_formatter_format_alloc(formatter, std::ptr::null(), &raw mut ptr, &raw mut len);
        }
        r
    };
    let expected = without_outer_blanks(needle);
    let matched = match NonNull::new(ptr).filter(|_| res == sys::Result::SUCCESS) {
        None => expected.is_empty(),
        // SAFETY: `ptr` is non-null and initialized for `len` bytes.
        Some(nn) => unsafe { without_outer_blanks(std::slice::from_raw_parts(nn.as_ptr(), len)) == expected },
    };
    // SAFETY: `ghostty_free` accepts null pointers.
    unsafe { sys::ghostty_free(std::ptr::null(), ptr, len) };
    matched
}

/// Whether `host`, which a shell reported, is the machine of the name `host_name`.
///
/// Prompts often report the name without its domain (`%m` in zsh, `hostname -s`), or with it where the system goes
/// by the short one (`hostname -f`), so where one of the two has no domain, the other's is not compared.
fn same_machine(host: &str, host_name: &str) -> bool {
    let first_label = |name: &str| name.split('.').next().unwrap_or_default().to_ascii_lowercase();
    let either_is_short = !host.contains('.') || !host_name.contains('.');
    host.eq_ignore_ascii_case(host_name)
        || (either_is_short && !host_name.is_empty() && first_label(host) == first_label(host_name))
}

/// Decodes a reported working directory, on a machine of the name `host_name`.
///
/// One on this machine is given as its path. One on another machine keeps its host, as a `file://host/path`
/// URL, so that nothing takes it for a path here. Bare paths (OSC 9 / OSC 1337) are returned verbatim.
pub(crate) fn decode_cwd(raw: &str, host_name: &str) -> String {
    // Kitty's scheme differs from `file` in that the path is not percent-encoded.
    let (url, encoded) = match raw.strip_prefix("kitty-shell-cwd://") {
        Some(rest) => (Some(rest), false),
        None => (raw.strip_prefix("file://"), true),
    };
    let Some((host, path)) = url.and_then(|url| Some(url.split_at(url.find('/')?))) else {
        return raw.to_owned();
    };
    if !["", "localhost"].iter().any(|local| host.eq_ignore_ascii_case(local)) && !same_machine(host, host_name) {
        return if encoded { raw.to_owned() } else { format!("file://{host}{}", path.replace('%', "%25")) };
    }
    let path = if encoded { percent_decode(path) } else { path.to_owned() };
    match path.as_bytes() {
        // A URL writes the Windows path `C:/dir` as `/C:/dir`.
        [b'/', drive, b':'] | [b'/', drive, b':', b'/', ..] if drive.is_ascii_alphabetic() => path[1..].to_owned(),
        _ => path,
    }
}

/// Maximum grapheme cluster codepoints read on retry when a cluster exceeds `CLUSTER_CODEPOINTS`.
const MAX_CLUSTER_CODEPOINTS: usize = 256;

/// Returns `true` when `handle`'s VT parser and UTF-8 decoder have no pending continuation bytes.
pub(super) fn handle_at_ground(handle: sys::Terminal) -> bool {
    let mut written = 0usize;
    // SAFETY: passing null buffer with length 0 queries continuation byte length cleanly.
    if unsafe { sys::ghostty_terminal_continuation_buf(handle, std::ptr::null_mut(), 0, &raw mut written) }
        == sys::Result::SUCCESS
    {
        written == 0
    } else {
        false
    }
}

/// Reads `handle`'s retained parser continuation bytes (up to `max_bytes`). Returns `None` if
/// querying fails or the continuation exceeds `max_bytes`, or `Some(Vec::new())` when at ground.
pub(super) fn read_continuation_buf(handle: sys::Terminal, max_bytes: usize) -> Option<Vec<u8>> {
    let mut written = 0usize;
    // SAFETY: passing null buffer with length 0 queries continuation byte length cleanly
    // (`SUCCESS` when empty/at-ground, `OUT_OF_SPACE` with `written = required_len` when non-empty).
    let probe = unsafe { sys::ghostty_terminal_continuation_buf(handle, std::ptr::null_mut(), 0, &raw mut written) };
    match probe {
        sys::Result::SUCCESS => return Some(Vec::new()),
        sys::Result::OUT_OF_SPACE => {}
        _ => return None,
    }
    if written > max_bytes {
        return None;
    }
    let mut buf = vec![0u8; written];
    let mut copied = 0usize;
    // SAFETY: `buf` has exact length `written` reported by the probe above.
    let res = unsafe { sys::ghostty_terminal_continuation_buf(handle, buf.as_mut_ptr(), buf.len(), &raw mut copied) };
    if res != sys::Result::SUCCESS {
        return None;
    }
    buf.truncate(copied.min(written));
    Some(buf)
}

/// Reads grapheme cluster codepoints from `grid_ref` into `out`, retrying on `OUT_OF_SPACE` up to
/// [`MAX_CLUSTER_CODEPOINTS`] so clusters with `> 16` codepoints are never silently dropped.
pub(crate) fn read_grapheme_codepoints(grid_ref: &sys::GridRef, out: &mut Vec<u32>) -> bool {
    out.clear();
    let mut stack = [0u32; CLUSTER_CODEPOINTS];
    let mut written = 0usize;
    // SAFETY: `stack` has length `CLUSTER_CODEPOINTS` matching the passed capacity.
    let res = unsafe { sys::ghostty_grid_ref_graphemes(grid_ref, stack.as_mut_ptr(), stack.len(), &raw mut written) };
    if res == sys::Result::SUCCESS {
        out.extend_from_slice(&stack[..written.min(stack.len())]);
        return true;
    }
    if res == sys::Result::OUT_OF_SPACE {
        let cap = written.clamp(stack.len(), MAX_CLUSTER_CODEPOINTS);
        let mut heap = vec![0u32; cap];
        let mut retry_written = 0usize;
        // SAFETY: `heap` has length `cap` matching the passed capacity.
        let retry =
            unsafe { sys::ghostty_grid_ref_graphemes(grid_ref, heap.as_mut_ptr(), heap.len(), &raw mut retry_written) };
        if retry == sys::Result::SUCCESS {
            out.extend_from_slice(&heap[..retry_written.min(heap.len())]);
            return true;
        }
    }
    false
}

/// Resolves the drawn pixel dimensions of an image placement, falling back to `fallback` when headless.
pub(crate) fn resolve_drawn_pixel_size(drawn_ok: bool, px_w: u32, px_h: u32, fallback: [u32; 2]) -> [u32; 2] {
    if drawn_ok && px_w > 0 && px_h > 0 { [px_w, px_h] } else { fallback }
}

/// Builds a wire-valid [`ImagePlacement`], returning `None` for degenerate zero-sized or overflowing placements.
#[allow(clippy::too_many_arguments)]
pub(crate) fn checked_image_placement(
    blob: BlobHash,
    line: u64,
    col: i32,
    source_rect: [u32; 4],
    cell_offset: [u32; 2],
    pixel_size: [u32; 2],
    cols: u32,
    rows: u32,
    z_index: i32,
) -> Option<ImagePlacement> {
    let span_cols = cols.min(u32::from(u16::MAX)) as u16;
    let span_rows = rows.min(u32::from(u16::MAX)) as u16;
    if source_rect[2] == 0
        || source_rect[3] == 0
        || source_rect[0].checked_add(source_rect[2]).is_none()
        || source_rect[1].checked_add(source_rect[3]).is_none()
        || pixel_size[0] == 0
        || pixel_size[1] == 0
        || span_cols == 0
        || span_rows == 0
    {
        return None;
    }
    Some(ImagePlacement {
        blob,
        line,
        col,
        source_rect,
        cell_offset,
        pixel_size,
        cell_span: [span_cols, span_rows],
        z_index,
    })
}

/// Maximum physical rows formatted in a single `libghostty-vt` formatter call on an 80-column grid.
pub(super) const MAX_FORMAT_BATCH_ROWS: u64 = 64;

/// Computes a bounded formatter batch height scaled inversely by terminal column width so wide
/// (e.g. 1000-column) hostile grids cannot spike C formatter allocations to hundreds of MiB.
pub(crate) fn cols_aware_batch_rows(cols: u16, requested: u64) -> u64 {
    let cols_cap = (MAX_FORMAT_BATCH_ROWS * 80 / u64::from(cols.max(1))).clamp(1, MAX_FORMAT_BATCH_ROWS);
    requested.clamp(1, cols_cap)
}

/// Validates a `ghostty_terminal_resize` return code and resolves the `(size, cell_px)` to commit
/// (or `None` to roll back on failure so `self.size` never diverges from the underlying Zig grid).
pub(crate) fn commit_resize_state(
    res: sys::Result::Type,
    next_size: apack_proto::types::GridSize,
    next_cell_px: apack_proto::types::CellPx,
) -> Option<(apack_proto::types::GridSize, apack_proto::types::CellPx)> {
    (res == sys::Result::SUCCESS).then_some((next_size, next_cell_px))
}

/// Resolves the grid size to commit after attempting to restore `desired` following a PTY-driven
/// resize (e.g. `DECCOLM`). Keeps `desired` on `SUCCESS`, or reconciles to live `(live_cols,
/// live_rows)` if restoring failed (e.g. OOM) so `self.size` never outstrips the underlying grid.
pub(crate) fn resolve_reconciled_size(
    restore_res: sys::Result::Type,
    desired: apack_proto::types::GridSize,
    live_cols: u16,
    live_rows: u16,
) -> apack_proto::types::GridSize {
    if restore_res == sys::Result::SUCCESS {
        return desired;
    }
    apack_proto::types::GridSize {
        cols: std::num::NonZeroU16::new(live_cols).unwrap_or(desired.cols),
        rows: std::num::NonZeroU16::new(live_rows).unwrap_or(desired.rows),
    }
}

/// Binary-searches the largest valid column count in `0..=limit` admitted by `probe(x)`,
/// returning in O(1) on the fast path where `probe(limit - 1)` succeeds.
pub(crate) fn clamp_row_cols(limit: u16, mut probe: impl FnMut(u16) -> bool) -> u16 {
    if limit == 0 || probe(limit - 1) {
        return limit;
    }
    let (mut lo, mut hi) = (0u16, limit);
    for _ in 0..16 {
        if lo == hi {
            break;
        }
        let mid = lo + (hi - lo) / 2;
        if probe(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

/// Queries live `TerminalData::COLS` and verifies via `ghostty_terminal_grid_ref` that every
/// column in `0..safe_cols` is in-bounds on the resolved page at `(tag, raw_row)` before any
/// `grid_ref.x = col` mutation.
pub(crate) fn safe_row_col_limit(
    handle: sys::Terminal,
    tag: sys::PointTag::Type,
    raw_row: u32,
    requested_cols: u16,
) -> u16 {
    let upper = read_u16(handle, sys::TerminalData::COLS).map_or(requested_cols, |live| requested_cols.min(live));
    clamp_row_cols(upper, |x| {
        let pt = sys::Point { tag, value: sys::PointValue { coordinate: sys::PointCoordinate { x, y: raw_row } } };
        let mut gr = sys::GridRef::default();
        // SAFETY: `gr` is a valid out-pointer on live `handle`.
        unsafe { sys::ghostty_terminal_grid_ref(handle, pt, &raw mut gr) == sys::Result::SUCCESS }
    })
}

/// Returns the exact wire-encoded byte length of `row` using a reusable scratch writer.
pub(super) fn packed_row_wire_bytes(
    row: &apack_proto::types::PackedRow,
    scratch: &mut apack_proto::codec::Writer,
) -> usize {
    scratch.clear();
    row.encode(scratch);
    scratch.as_slice().len()
}

/// Appends `packed` to `out` iff it is the first emitted row or fits within `max_bytes`.
pub(super) fn push_row_within_budget(
    packed: apack_proto::types::PackedRow,
    initial_len: usize,
    used_bytes: &mut usize,
    max_bytes: usize,
    scratch: &mut apack_proto::codec::Writer,
    out: &mut Vec<apack_proto::types::PackedRow>,
) -> bool {
    let row_bytes = packed_row_wire_bytes(&packed, scratch);
    if out.len() > initial_len && used_bytes.saturating_add(row_bytes) > max_bytes {
        return false;
    }
    *used_bytes = used_bytes.saturating_add(row_bytes);
    out.push(packed);
    true
}
