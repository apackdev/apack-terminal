//! Incremental VT feeding, viewport render-state refresh, image cache sync, and coordinate mapping.

use std::collections::{BTreeSet, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::ptr::NonNull;

use apack_core::vt::VtEvent;
use apack_proto::types::{BlobHash, CellPos, CellSpan, CursorShape, CursorState, ImageEncoding, ViewModes};
use ghostty_vt_rs_sys as sys;

use crate::image_store::encode_png_pixels;
use crate::input::query_mode;
use crate::rows::VirtualImageInfo;
use crate::{KITTY_TRANSFER_MAX_BYTES, MAX_FEED_SLICE_BYTES, MAX_IMAGE_PLACEMENTS, feed_slice_len};

use super::ffi_queries::{
    copy_kitty_pixels, for_each_placement, handle_at_ground, hash_viewport_row, placement_counts, placement_total,
    query_alt_screen, query_graphics, query_image_generation, query_image_generation_by_id, query_images_generation,
    query_mouse_tracking, query_palette_overrides, query_scrollback_rows, read_placement_u32, track_active_top,
    tracked_screen_row, viewport_row_has_placeholder,
};
use super::vt_impl::coalesce_feed_events;
use super::{ApcState, GhosttyEngine, NamedImageProbe};

const REVERSE_VIDEO_MODE: u16 = 5;
const BRACKETED_PASTE_MODE: u16 = 2004;

#[derive(PartialEq, Eq)]
enum WrapPadding {
    Spacer,
    Blank,
}

/// Silent `q=2` APC prefix prepended before a [`NamedImageProbe`] to abandon any in-flight `m=1`
/// direct transfer so it cannot hijack the probe's `AA==` payload (shared with WAL recording so
/// live VT and replay stay bit-for-bit identical).
pub const NAMED_PROBE_ABANDON: &[u8] = b"Ga=t,t=116,q=2\x1b\\\x1b_";

impl GhosttyEngine {
    pub(super) fn update_scroll_and_screen(
        &mut self,
        events: &mut Vec<VtEvent>,
        post_events: &mut Vec<VtEvent>,
    ) -> u64 {
        if self.reconcile_pty_size_divergence(events, post_events) {
            return 0;
        }

        let after_alt = query_alt_screen(self.handle);
        let after_sb = query_scrollback_rows(self.handle);
        if after_alt != self.alt_screen {
            self.alt_screen = after_alt;
            self.anchors.switch_screen();
            self.scrollback_lines = after_sb;
            self.first_active_line = if after_alt { 0 } else { after_sb };
            let first = self.first_active_line;
            self.callbacks.with_mut(|cb| cb.first_active_line = first);
            self.epoch += 1;
            self.full_dirty = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            self.reset_active_top_mark();
            events.push(VtEvent::EpochChanged);
            return 0;
        }

        // Alternate screen has zero scrollback and fixed `first_active_line == 0`.
        if self.alt_screen {
            self.scrollback_lines = 0;
            self.first_active_line = 0;
            if tracked_screen_row(self.active_top).is_none() {
                self.full_dirty = true;
                self.dirty_rows.clear();
                self.scroll_delta = 0;
                self.reset_active_top_mark();
            }
            return 0;
        }

        // Measure exact lines scrolled up since last step using `active_top` TrackedGridRef.
        let Some(row) = tracked_screen_row(self.active_top) else {
            // The line that was at the top of the screen has left the history:
            // bump epoch rather than guessing scroll count and silently renumbering surviving lines!
            self.scrollback_lines = after_sb;
            self.first_active_line = after_sb;
            self.callbacks.with_mut(|cb| cb.first_active_line = after_sb);
            self.epoch += 1;
            self.full_dirty = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            self.reset_active_top_mark();
            events.push(VtEvent::EpochChanged);
            return 0;
        };

        let scrolled_up = after_sb.saturating_sub(u64::from(row));
        self.scrollback_lines = after_sb;
        let mut applied_scroll = 0u64;
        if scrolled_up != 0 {
            self.first_active_line = self.first_active_line.saturating_add(scrolled_up);
            let first = self.first_active_line;
            self.callbacks.with_mut(|cb| cb.first_active_line = first);
            let cumulative = u64::try_from(self.scroll_delta).unwrap_or(0).saturating_add(scrolled_up);
            if self.full_dirty || cumulative >= u64::from(self.size.rows.get()) {
                self.full_dirty = true;
                self.dirty_rows.clear();
                self.scroll_delta = 0;
            } else {
                let shift = scrolled_up as i32;
                let mut shifted = BTreeSet::new();
                for &r in &self.dirty_rows {
                    let moved = i32::from(r) - shift;
                    if moved >= 0 {
                        shifted.insert(moved as u16);
                    }
                }
                self.dirty_rows = shifted;
                self.scroll_delta = self.scroll_delta.saturating_add(shift);
                applied_scroll = scrolled_up;
            }
        }
        self.reset_active_top_mark();
        applied_scroll
    }

    pub(super) fn ends_in_wrap_padding(&self, line: u64) -> bool {
        self.screen_grid_ref(CellPos { line, col: self.size.cols.get() - 1 }).and_then(Self::wrap_padding).is_some()
    }

    fn wrap_padding(grid_ref: sys::GridRef) -> Option<WrapPadding> {
        let mut cell: sys::Cell = 0;
        let mut has_text = true;
        let mut wide = sys::CellWide::NARROW;
        // SAFETY: grid_ref is live for this read. HAS_TEXT writes a bool and WIDE a CellWide.
        unsafe {
            if sys::ghostty_grid_ref_cell(&raw const grid_ref, &raw mut cell) != sys::Result::SUCCESS {
                return None;
            }
            let _ = sys::ghostty_cell_get(cell, sys::CellData::HAS_TEXT, (&raw mut has_text).cast());
            if has_text {
                return None;
            }
            let _ = sys::ghostty_cell_get(cell, sys::CellData::WIDE, (&raw mut wide).cast());
        }
        match wide {
            sys::CellWide::SPACER_HEAD => Some(WrapPadding::Spacer),
            sys::CellWide::NARROW => Some(WrapPadding::Blank),
            _ => None, // The second cell of a wide glyph is already accounted for.
        }
    }

    pub(super) fn format_span_raw(&self, span: CellSpan, trim: bool) -> String {
        let (Some(start_ref), Some(end_ref)) = (self.screen_grid_ref(span.start), self.screen_grid_ref(span.end))
        else {
            return String::new();
        };
        let mut text = self.format_selection(start_ref, end_ref, trim);
        if trim {
            return text;
        }
        match Self::wrap_padding(end_ref) {
            Some(WrapPadding::Spacer) => {
                // Ghostty includes the next row's wide glyph. Strip exactly that grapheme,
                // including combining marks, without losing unwritten cells before it.
                let extra = self.format_selection(end_ref, end_ref, trim);
                if let Some(prefix) = text.strip_suffix(&extra) {
                    text.truncate(prefix.len());
                }
                // Starting inside the gap makes Ghostty emit a newline for the blank row.
                if text.starts_with('\n') {
                    text.replace_range(..1, &" ".repeat(usize::from(span.end.col - span.start.col)));
                }
            }
            Some(WrapPadding::Blank) => {
                // Overwriting the wide glyph clears its spacer but leaves a soft wrap.
                // Ghostty omits unwritten cells at a selection's end, even without trim.
                let blanks = (span.start.col..=end_ref.x)
                    .rev()
                    .take_while(|&x| Self::wrap_padding(sys::GridRef { x, ..end_ref }) == Some(WrapPadding::Blank));
                text.extend(blanks.map(|_| ' '));
            }
            None => {}
        }
        text
    }

    fn format_selection(&self, start_ref: sys::GridRef, end_ref: sys::GridRef, trim: bool) -> String {
        let sel = sys::Selection { start: start_ref, end: end_ref, rectangle: false };
        let mut formatter: sys::Formatter = std::ptr::null_mut();
        // SAFETY: `formatter` is a valid out-pointer and `self.handle` outlives it.
        if unsafe { sys::ghostty_formatter_terminal_new(std::ptr::null(), &raw mut formatter, self.handle) }
            != sys::Result::SUCCESS
        {
            return String::new();
        }
        let unwrap = true;
        let mut ptr: *mut u8 = std::ptr::null_mut();
        let mut len: usize = 0;
        // SAFETY: `SELECTION` takes `GhosttySelection*`, `UNWRAP` and `TRIM` take `bool*`; buffer freed below.
        let res = unsafe {
            let mut r = sys::ghostty_formatter_set(formatter, sys::FormatterOption::SELECTION, (&raw const sel).cast());
            if r == sys::Result::SUCCESS {
                r = sys::ghostty_formatter_set(formatter, sys::FormatterOption::UNWRAP, (&raw const unwrap).cast());
            }
            if r == sys::Result::SUCCESS {
                r = sys::ghostty_formatter_set(formatter, sys::FormatterOption::TRIM, (&raw const trim).cast());
            }
            if r == sys::Result::SUCCESS {
                r = sys::ghostty_formatter_format_alloc(formatter, std::ptr::null(), &raw mut ptr, &raw mut len);
            }
            r
        };
        let out = match NonNull::new(ptr).filter(|_| res == sys::Result::SUCCESS) {
            // SAFETY: `ptr` is non-null and initialized for `len` bytes by `ghostty_formatter_format_alloc`.
            Some(nn) => String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(nn.as_ptr(), len) }).into_owned(),
            None => String::new(),
        };
        // SAFETY: freeing allocated buffer and formatter handle once.
        unsafe {
            sys::ghostty_free(std::ptr::null(), ptr, len);
            sys::ghostty_formatter_free(formatter);
        }
        out
    }

    pub(super) fn reset_active_top_mark(&mut self) {
        let point = sys::Point {
            tag: sys::PointTag::ACTIVE,
            value: sys::PointValue { coordinate: sys::PointCoordinate { x: 0, y: 0 } },
        };
        if tracked_screen_row(self.active_top).is_some() {
            // SAFETY: `active_top` is live and attached to `self.handle`.
            let _ = unsafe { sys::ghostty_tracked_grid_ref_set(self.active_top, self.handle, point) };
            return;
        }
        if let Ok(fresh) = track_active_top(self.handle) {
            let old = std::mem::replace(&mut self.active_top, fresh);
            // SAFETY: freeing replaced tracked grid ref while terminal handle is still live.
            unsafe { sys::ghostty_tracked_grid_ref_free(old) };
        }
    }

    pub(super) fn refresh_render_state(&mut self, force_full: bool, scrolled_up: u64) {
        // SAFETY: both handles are live and owned exclusively by `&mut self`.
        if unsafe { sys::ghostty_render_state_update(self.render_state, self.handle) } != sys::Result::SUCCESS {
            return;
        }
        let rows_count = usize::from(self.size.rows.get());
        let cols_count = self.size.cols.get();
        if self.viewport_hashes.len() != rows_count {
            self.viewport_hashes.resize(rows_count, 0);
        }
        let mut dirty: sys::RenderStateDirty::Type = sys::RenderStateDirty::FULL;
        // SAFETY: `DIRTY` writes a `GhosttyRenderStateDirty`.
        let _ = unsafe {
            sys::ghostty_render_state_get(self.render_state, sys::RenderStateData::DIRTY, (&raw mut dirty).cast())
        };
        if force_full || (dirty == sys::RenderStateDirty::FULL && (scrolled_up == 0 || self.full_dirty)) {
            self.full_dirty = true;
            self.dirty_rows.clear();
            self.scroll_delta = 0;
            self.gens.grid += 1;
            for r in 0..rows_count {
                self.viewport_hashes[r] = hash_viewport_row(self.handle, r as u32, cols_count, &mut self.link_reader);
            }
        } else if dirty == sys::RenderStateDirty::FULL {
            // `libghostty-vt` reports FULL on viewport scroll; preserve scroll-blit delta by
            // shifting our per-row hashes (including side-table styles/graphemes/links) and marking
            // only newly revealed or modified rows dirty.
            let shift = usize::try_from(scrolled_up).unwrap_or(rows_count).min(rows_count);
            self.viewport_hashes.copy_within(shift..rows_count, 0);
            let keep = rows_count - shift;
            for r in 0..rows_count {
                let h = hash_viewport_row(self.handle, r as u32, cols_count, &mut self.link_reader);
                if r >= keep || h != self.viewport_hashes[r] {
                    self.dirty_rows.insert(r as u16);
                    self.viewport_hashes[r] = h;
                }
            }
            self.gens.grid += 1;
        } else if dirty == sys::RenderStateDirty::PARTIAL {
            // SAFETY: `ROW_ITERATOR` fills `self.render_rows` for this render state snapshot.
            if unsafe {
                sys::ghostty_render_state_get(
                    self.render_state,
                    sys::RenderStateData::ROW_ITERATOR,
                    (&raw mut self.render_rows).cast(),
                )
            } == sys::Result::SUCCESS
            {
                let mut row_idx = 0u16;
                // SAFETY: iterating over the freshly populated row iterator.
                while unsafe { sys::ghostty_render_state_row_iterator_next(self.render_rows) } {
                    let mut is_dirty = false;
                    // SAFETY: `DIRTY` writes a `bool` for the current row.
                    let _ = unsafe {
                        sys::ghostty_render_state_row_get(
                            self.render_rows,
                            sys::RenderStateRowData::DIRTY,
                            (&raw mut is_dirty).cast(),
                        )
                    };
                    if is_dirty {
                        self.dirty_rows.insert(row_idx);
                        if let Some(slot) = self.viewport_hashes.get_mut(usize::from(row_idx)) {
                            *slot =
                                hash_viewport_row(self.handle, u32::from(row_idx), cols_count, &mut self.link_reader);
                        }
                        self.gens.grid += 1;
                    }
                    row_idx = row_idx.saturating_add(1);
                }
            }
        }

        // Update resolved cursor from render state.
        let mut rc =
            sys::RenderStateCursor { size: std::mem::size_of::<sys::RenderStateCursor>(), ..Default::default() };
        // SAFETY: `CURSOR` writes a sized `GhosttyRenderStateCursor`.
        let _ = unsafe {
            sys::ghostty_render_state_get(self.render_state, sys::RenderStateData::CURSOR, (&raw mut rc).cast())
        };
        if rc.viewport_has_value {
            let shape = match rc.visual_style {
                sys::CursorStyle::BAR => CursorShape::Bar,
                sys::CursorStyle::UNDERLINE => CursorShape::Underline,
                sys::CursorStyle::BLOCK_HOLLOW => CursorShape::Hollow,
                _ => CursorShape::Block,
            };
            self.cursor = CursorState {
                col: rc.viewport_x,
                row: rc.viewport_y,
                shape,
                blinking: rc.blinking,
                hidden: !rc.visible,
            };
        }

        // Clean render state so the next `feed` only reports newly mutated rows.
        // SAFETY: `render_state` is live.
        let _ = unsafe { sys::ghostty_render_state_clean(self.render_state) };

        // Refresh view modes and generation counters.
        let new_modes = ViewModes {
            alt_screen: self.alt_screen,
            mouse: query_mouse_tracking(self.handle) && self.encoders.reports_mouse(self.handle),
            reverse_video: query_mode(self.handle, REVERSE_VIDEO_MODE),
            bracketed_paste: query_mode(self.handle, BRACKETED_PASTE_MODE),
        };
        if new_modes != self.modes {
            self.modes = new_modes;
            self.gens.modes += 1;
        }

        let new_palette = query_palette_overrides(self.handle);
        if new_palette != self.palette {
            self.palette = new_palette;
            self.gens.palette += 1;
        }

        let new_images_gen = query_images_generation(self.handle);
        let images_changed = new_images_gen != self.raw_images_gen;
        if self.images_moved(images_changed) || images_changed {
            self.gens.images = self.gens.images.saturating_add(1);
        }
        if images_changed {
            // The image cache itself is synced when next read (`ensure_images_synced`).
            self.raw_images_gen = new_images_gen;
            // When images upload/replace/delete after U+10EEEE placeholders are already on screen,
            // mark placeholder-bearing viewport rows dirty so `PackedRow.pieces` updates!
            if !self.full_dirty {
                for r in 0..rows_count {
                    if viewport_row_has_placeholder(self.handle, r as u32) {
                        self.dirty_rows.insert(r as u16);
                        self.gens.grid += 1;
                    }
                }
            }
        }
    }

    /// Whether an image stands on another line or column than when this last looked, which nothing in the
    /// library's storage tells: a program scrolling the alternate screen or a scroll region moves the images
    /// in it. The cells are read only when they can have changed, so that output scrolling past images in the
    /// history costs nothing. `changed` says that the images themselves did.
    fn images_moved(&mut self, changed: bool) -> bool {
        let mut placements_gen = 0u64;
        // SAFETY: `IMAGE_PLACEMENTS_GENERATION` writes a `uint64_t`.
        let _ = unsafe {
            sys::ghostty_render_state_get(
                self.render_state,
                sys::RenderStateData::IMAGE_PLACEMENTS_GENERATION,
                (&raw mut placements_gen).cast(),
            )
        };
        let seen = &self.images_seen;
        let scrolled = placements_gen != seen.placements_gen || self.first_active_line != seen.first_active_line;
        if !(changed || self.epoch != seen.epoch || seen.on_screen && scrolled) {
            return false;
        }
        let mut cells = DefaultHasher::new();
        let mut on_screen = false;
        if let Some(graphics) = query_graphics(self.handle) {
            for_each_placement(self.handle, |iter| {
                let cell = self.placement_cell(graphics, iter);
                on_screen |= cell.is_some_and(|(line, _)| line >= self.first_active_line);
                cell.hash(&mut cells);
            });
        }
        let cells = cells.finish();
        let seen = &mut self.images_seen;
        let moved = cells != seen.cells;
        (seen.cells, seen.on_screen, seen.placements_gen) = (cells, on_screen, placements_gen);
        (seen.epoch, seen.first_active_line) = (self.epoch, self.first_active_line);
        #[cfg(test)]
        {
            seen.reads += 1;
        }
        moved
    }

    /// Syncs the image cache with the screen's Kitty storage if an image changed since it was
    /// last synced: what every read of images, rows or blobs calls first.
    pub(super) fn ensure_images_synced(&self) {
        self.sync_images_cache_capped(MAX_IMAGE_PLACEMENTS);
    }

    #[cfg(test)]
    pub(crate) fn resync_images_capped(&mut self, max_placements: usize) -> (usize, usize) {
        self.image_cache.get_mut().images_gen = 0;
        self.sync_images_cache_capped(max_placements);
        let cache = self.image_cache.borrow();
        (cache.blobs.len(), cache.virtual_named.len())
    }

    /// Rebuilds the image cache from the placements on screen: reads them through the library
    /// without the shared [`ImageStore`] lock, then takes the lock only to touch blobs already stored
    /// and, after pixels are copied and encoded outside it, to insert new ones.
    pub(crate) fn sync_images_cache_capped(&self, max_placements: usize) {
        let cur_gen = query_images_generation(self.handle);
        let mut cache = self.image_cache.borrow_mut();
        if cache.images_gen == cur_gen {
            return;
        }

        let Some(graphics) = query_graphics(self.handle) else {
            cache.images_gen = cur_gen;
            cache.blobs.clear();
            cache.virtual_named.clear();
            cache.virtual_lowest.clear();
            return;
        };

        let mut iter: sys::KittyGraphicsPlacementIterator = std::ptr::null_mut();
        // SAFETY: `iter` is a valid out-pointer; freed unconditionally below.
        if unsafe { sys::ghostty_kitty_graphics_placement_iterator_new(std::ptr::null(), &raw mut iter) }
            != sys::Result::SUCCESS
        {
            return;
        }
        // SAFETY: `PLACEMENT_ITERATOR` fills `iter` from `graphics`.
        let filled = unsafe {
            sys::ghostty_kitty_graphics_get(
                graphics,
                sys::KittyGraphicsData::PLACEMENT_ITERATOR,
                (&raw mut iter).cast(),
            )
        };
        if filled != sys::Result::SUCCESS {
            // SAFETY: freeing iterator on transient query error without latching `images_gen`.
            unsafe { sys::ghostty_kitty_graphics_placement_iterator_free(iter) };
            return;
        }

        self.image_syncs.set(self.image_syncs.get().saturating_add(1));
        cache.images_gen = cur_gen;
        cache.virtual_named.clear();
        cache.virtual_lowest.clear();

        let mut direct_keys: HashSet<(u32, u64)> = HashSet::new();
        // Images with an admitted placement, in the order first seen.
        let mut active: Vec<(u32, u64)> = Vec::new();
        let mut active_keys: HashSet<(u32, u64)> = HashSet::new();
        // SAFETY: iterating placements while nothing writes to `self.handle` (`&self`).
        while unsafe { sys::ghostty_kitty_graphics_placement_next(iter) } {
            let Some(image_id) = read_placement_u32(iter, sys::KittyGraphicsPlacementData::IMAGE_ID) else {
                continue;
            };
            let mut is_virtual = false;
            // SAFETY: `IS_VIRTUAL` writes a `bool`.
            let _ = unsafe {
                sys::ghostty_kitty_graphics_placement_get(
                    iter,
                    sys::KittyGraphicsPlacementData::IS_VIRTUAL,
                    (&raw mut is_virtual).cast(),
                )
            };
            // SAFETY: `graphics` is live for `&self`.
            let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, image_id) };
            if img.is_null() {
                continue;
            }
            let key = (image_id, query_image_generation(img));

            // Direct and virtual placements enforce independent caps so virtual placements
            // never starve `vt.images()` and every cached virtual entry has its blob cached.
            let admitted = if is_virtual {
                if cache.virtual_named.len() < max_placements {
                    let pid = read_placement_u32(iter, sys::KittyGraphicsPlacementData::PLACEMENT_ID).unwrap_or(0);
                    let cols = read_placement_u32(iter, sys::KittyGraphicsPlacementData::COLUMNS).unwrap_or(0);
                    let rows = read_placement_u32(iter, sys::KittyGraphicsPlacementData::ROWS).unwrap_or(0);
                    let grid = (cols, rows);
                    cache.virtual_named.insert((image_id, pid), grid);
                    cache
                        .virtual_lowest
                        .entry(image_id)
                        .and_modify(|e| *e = (*e).min((pid, grid)))
                        .or_insert((pid, grid));
                    true
                } else {
                    false
                }
            } else if direct_keys.contains(&key) {
                true
            } else if direct_keys.len() < max_placements {
                direct_keys.insert(key);
                true
            } else {
                false
            };
            if admitted && active_keys.insert(key) {
                active.push(key);
            }
        }
        // SAFETY: freeing iterator once.
        unsafe { sys::ghostty_kitty_graphics_placement_iterator_free(iter) };

        // Evict deleted/replaced image metadata so the cache never outgrows what is on screen.
        cache.blobs.retain(|k, _| active_keys.contains(k));
        let stored: Vec<((u32, u64), BlobHash)> =
            active.iter().filter_map(|k| cache.blobs.get(k).map(|&(hash, _, _)| (*k, hash))).collect();
        let resident: HashSet<(u32, u64)> = {
            let mut store = self.image_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            stored.into_iter().filter(|&(_, hash)| store.touch(hash)).map(|(k, _)| k).collect()
        };

        // Copy and encode each non-resident image OUTSIDE the global `ImageStore` lock, inserting
        // one at a time so we never buffer all encoded PNGs simultaneously on the global heap, and
        // removing any stale `cache.blobs` entry when encoding or insertion fails.
        for &key in active.iter().filter(|k| !resident.contains(*k)) {
            // SAFETY: `graphics` is live for `&self`.
            let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, key.0) };
            let inserted = if !img.is_null()
                && let Some((w, h, ch, px)) = copy_kitty_pixels(img)
                && let Some(png) = encode_png_pixels(w, h, ch, &px)
            {
                let mut store = self.image_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                store.insert_encoded(ImageEncoding::Png, png).map(|hash| (hash, w, h))
            } else {
                None
            };
            if let Some(entry) = inserted {
                cache.blobs.insert(key, entry);
            } else {
                cache.blobs.remove(&key);
            }
        }
    }

    /// Re-encodes a live session image back into the shared [`ImageStore`] if another session
    /// evicted it under global LRU pressure, keeping `&self` row/placement reads completely lock-free.
    pub fn rehydrate_image_blob(&mut self, blob: BlobHash) -> bool {
        self.ensure_images_synced();
        let Some(image_id) =
            self.image_cache.get_mut().blobs.iter().find_map(|(&(id, _), &(hash, _, _))| (hash == blob).then_some(id))
        else {
            return false;
        };
        let Some(graphics) = query_graphics(self.handle) else {
            return false;
        };
        // SAFETY: `graphics` is live for `&mut self`.
        let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, image_id) };
        if img.is_null() {
            return false;
        }
        let Some((w, h, ch, px)) = copy_kitty_pixels(img) else {
            return false;
        };
        let Some(png) = encode_png_pixels(w, h, ch, &px) else {
            return false;
        };
        let mut store = self.image_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        store.insert_encoded(ImageEncoding::Png, png) == Some(blob)
    }

    /// Resolves a virtual placement from the image cache, which the caller has synced
    /// (`ensure_images_synced`) before extracting rows.
    pub(super) fn resolve_virtual(&self, image_id: u32, placement_id: u32) -> Option<VirtualImageInfo> {
        let graphics = query_graphics(self.handle)?;
        // SAFETY: `graphics` is live for `&self`.
        let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, image_id) };
        if img.is_null() {
            return None;
        }
        let img_gen = query_image_generation(img);
        let cache = self.image_cache.borrow();
        let &(blob, w, h) = cache.blobs.get(&(image_id, img_gen))?;
        let grid = match placement_id {
            0 => cache.virtual_lowest.get(&image_id).map(|(_, g)| *g)?,
            pid => *cache.virtual_named.get(&(image_id, pid))?,
        };
        Some(VirtualImageInfo { blob, picture_px: (w, h), grid })
    }

    pub(super) fn screen_row_is_wrapped(&self, abs_line: u64) -> bool {
        let Some(grid_ref) = self.screen_grid_ref(CellPos { line: abs_line, col: 0 }) else {
            return false;
        };
        let mut raw_row: sys::Row = 0;
        let mut wrapped = false;
        // SAFETY: `grid_ref` was resolved on live `self.handle`; `WRAP` writes a `bool`.
        unsafe {
            if sys::ghostty_grid_ref_row(&raw const grid_ref, &raw mut raw_row) == sys::Result::SUCCESS {
                let _ = sys::ghostty_row_get(raw_row, sys::RowData::WRAP, (&raw mut wrapped).cast());
            }
        }
        wrapped
    }

    pub(super) fn epoch_to_screen_row(&self, abs_line: u64) -> Option<u32> {
        let oldest = self.first_active_line.saturating_sub(self.scrollback_lines);
        let total = self.first_active_line.saturating_add(u64::from(self.size.rows.get()));
        if abs_line < oldest || abs_line >= total {
            return None;
        }
        u32::try_from(abs_line - oldest).ok()
    }

    pub(super) fn screen_row_to_epoch(&self, screen_y: u32) -> u64 {
        let oldest = self.first_active_line.saturating_sub(self.scrollback_lines);
        oldest.saturating_add(u64::from(screen_y))
    }

    pub(super) fn screen_grid_ref(&self, pos: CellPos) -> Option<sys::GridRef> {
        let y = self.epoch_to_screen_row(pos.line)?;
        let point = sys::Point {
            tag: sys::PointTag::SCREEN,
            value: sys::PointValue { coordinate: sys::PointCoordinate { x: pos.col, y } },
        };
        let mut grid_ref = sys::GridRef::default();
        // SAFETY: `grid_ref` is a valid out-pointer; `self.handle` is live.
        let res = unsafe { sys::ghostty_terminal_grid_ref(self.handle, point, &raw mut grid_ref) };
        (res == sys::Result::SUCCESS).then_some(grid_ref)
    }

    /// The line and column of the first cell of the placement `iter` is at; the column is negative for one
    /// that starts left of the screen. `None` for one with no place of its own: a virtual placement (its
    /// pieces are in the rows that hold its placeholders), a placement relative to a virtual one, and one
    /// whose lines have left the history.
    pub(super) fn placement_cell(
        &self,
        graphics: sys::KittyGraphics,
        iter: sys::KittyGraphicsPlacementIterator,
    ) -> Option<(u64, i32)> {
        let id = read_placement_u32(iter, sys::KittyGraphicsPlacementData::IMAGE_ID)?;
        // SAFETY: `graphics` is the live storage `iter` is of.
        let img = unsafe { sys::ghostty_kitty_graphics_image(graphics, id) };
        if img.is_null() {
            return None;
        }
        let mut rect = sys::Selection::default();
        // SAFETY: `iter` is at a placement of `img` and nothing wrote to `self.handle` since.
        if unsafe { sys::ghostty_kitty_graphics_placement_rect(iter, img, self.handle, &raw mut rect) }
            == sys::Result::SUCCESS
        {
            let start = self.selection_to_span(&rect)?.start;
            return Some((start.line, i32::from(start.col)));
        }
        // The library gives no rectangle of a placement relative to another, only its cell on the screen.
        let mut info = sys::KittyGraphicsPlacementRenderInfo {
            size: std::mem::size_of::<sys::KittyGraphicsPlacementRenderInfo>(),
            ..Default::default()
        };
        // SAFETY: as above; `info` is sized.
        let res = unsafe { sys::ghostty_kitty_graphics_placement_render_info(iter, img, self.handle, &raw mut info) };
        // One whose place it cannot find is out of view at the first cell, where any image would be in view.
        // One out of view anywhere else has its true cell, though the header does not promise it.
        if res != sys::Result::SUCCESS || !info.viewport_visible && (info.viewport_row, info.viewport_col) == (0, 0) {
            return None;
        }
        Some((self.first_active_line.checked_add_signed(i64::from(info.viewport_row))?, info.viewport_col))
    }

    pub(super) fn selection_to_span(&self, sel: &sys::Selection) -> Option<CellSpan> {
        let mut start_pt = sys::PointCoordinate { x: 0, y: 0 };
        let mut end_pt = sys::PointCoordinate { x: 0, y: 0 };
        // SAFETY: both `GridRef`s came from `self.handle` and no write occurred since.
        let ok = unsafe {
            sys::ghostty_terminal_point_from_grid_ref(
                self.handle,
                &raw const sel.start,
                sys::PointTag::SCREEN,
                &raw mut start_pt,
            ) == sys::Result::SUCCESS
                && sys::ghostty_terminal_point_from_grid_ref(
                    self.handle,
                    &raw const sel.end,
                    sys::PointTag::SCREEN,
                    &raw mut end_pt,
                ) == sys::Result::SUCCESS
        };
        if !ok {
            return None;
        }
        let a = CellPos { line: self.screen_row_to_epoch(start_pt.y), col: start_pt.x };
        let b = CellPos { line: self.screen_row_to_epoch(end_pt.y), col: end_pt.x };
        Some(CellSpan { start: a.min(b), end: a.max(b) })
    }
}

impl GhosttyEngine {
    /// Temporarily overrides `libghostty-vt`'s per-command Kitty graphics APC byte limit
    /// (`Some(n)` for large `a=q` queries, `None` to restore the library default).
    pub fn set_kitty_command_bytes(&mut self, bytes: Option<usize>) {
        let ptr = bytes.as_ref().map_or(std::ptr::null(), |b| std::ptr::from_ref(b).cast::<std::ffi::c_void>());
        // SAFETY: `self.handle` is live for `&mut self`; `APC_MAX_BYTES_KITTY` takes `*const usize` or null.
        let _ = unsafe { sys::ghostty_terminal_set(self.handle, sys::TerminalOption::APC_MAX_BYTES_KITTY, ptr) };
    }

    /// Feeds a validated single-command NUL-payload Kitty graphics probe ([`NamedImageProbe`])
    /// with file and shared-memory mediums temporarily enabled so `libghostty-vt` validates all
    /// command keys and returns its native reply without ever opening a real path, unconditionally
    /// disabling both mediums again before returning.
    pub fn feed_named_probe(&mut self, probe: &NamedImageProbe, events: &mut Vec<VtEvent>) {
        struct DisableNamedMediums(sys::Terminal);
        impl Drop for DisableNamedMediums {
            fn drop(&mut self) {
                let disabled = false;
                let ptr = (&raw const disabled).cast::<std::ffi::c_void>();
                // SAFETY: `self.0` stays live for the duration of `feed_named_probe`.
                unsafe {
                    let _ = sys::ghostty_terminal_set(self.0, sys::TerminalOption::KITTY_IMAGE_MEDIUM_FILE, ptr);
                    let _ = sys::ghostty_terminal_set(self.0, sys::TerminalOption::KITTY_IMAGE_MEDIUM_SHARED_MEM, ptr);
                }
            }
        }
        // L1: abandon any in-flight `m=1` direct transfer before non-query probes so the probe's
        // `AA==` payload cannot be absorbed into an unrelated chunked transfer. Queries (`a=q`)
        // must never abort an in-flight `m=1` transfer.
        if !probe.is_query() {
            let _ = self.feed_inner(NAMED_PROBE_ABANDON, false, &mut Vec::new());
        }

        let enabled = true;
        let ptr = (&raw const enabled).cast::<std::ffi::c_void>();
        // SAFETY: `self.handle` is live for `&mut self`; `DisableNamedMediums` restores `false` on exit.
        unsafe {
            let _ = sys::ghostty_terminal_set(self.handle, sys::TerminalOption::KITTY_IMAGE_MEDIUM_FILE, ptr);
            let _ = sys::ghostty_terminal_set(self.handle, sys::TerminalOption::KITTY_IMAGE_MEDIUM_SHARED_MEM, ptr);
        }
        let _guard = DisableNamedMediums(self.handle);
        let _ = self.feed_inner(probe.as_bytes(), false, events);
    }

    /// Feeds `bytes` up to the first APC/SOS/PM string introducer (`TerminalBoundary::APC_START`),
    /// returning `(bytes_consumed, entered_apc)`.
    ///
    /// When `entered_apc` is `true`, `libghostty-vt` has consumed the introducer and sits at the
    /// start of the string body so an external scanner can inspect named Kitty graphics commands.
    pub fn feed_until_apc(&mut self, bytes: &[u8], events: &mut Vec<VtEvent>) -> (usize, bool) {
        self.feed_inner(bytes, true, events)
    }

    pub(super) fn feed_inner(&mut self, bytes: &[u8], stop_on_apc: bool, events: &mut Vec<VtEvent>) -> (usize, bool) {
        self.feed_paced(bytes, stop_on_apc, events, &mut |_| MAX_FEED_SLICE_BYTES)
    }

    /// Follows the Kitty transfers and stored-image counts in flight ([`super::KittyTransfers`])
    /// after a write: a full reset ends both screens' transfers and stored images, a final
    /// transmit (`a=t`/`a=T`/`a=f`, `m=0`) that advances the screen's Kitty storage generation
    /// ends that screen's transfer and records the stored image deterministically per screen, and a
    /// transfer past [`KITTY_TRANSFER_MAX_BYTES`] is ended at ground with an empty final chunk.
    pub(super) fn track_kitty_transfers(&mut self, completed_cmd: Option<(usize, super::KittyCmdOutcome)>) {
        if self.callbacks.with_mut(|cb| std::mem::take(&mut cb.full_reset)) {
            self.kitty.bytes = [0, 0];
            self.kitty.abort_pending = [false; 2];
            self.kitty.in_chunked_transmit = [false; 2];
            self.kitty.chunked_saw_frame = [false; 2];
            self.kitty.active_transmit_id = [0, 0];
            self.stored_image_gens = [std::collections::HashMap::new(), std::collections::HashMap::new()];
            self.stored_images_auto = [0, 0];
            self.restored_kitty_floor = [0, 0];
        }
        let screen = usize::from(self.alt_screen);
        self.hydrate_restored_screen(screen);
        let mut final_transmit = None;
        let mut refused_cmd = false;
        match completed_cmd {
            Some((cmd_screen, super::KittyCmdOutcome::MoreTransmit { id, is_frame })) => {
                // Only direct (`t=d`) `m=1` chunks open or continue a chunked transfer; non-direct
                // (`t != d`) transmits force `more_chunks = false` and abort `storage.loading` in
                // `libghostty-vt` so `outcome()` routes them through `FinalTransmit { non_direct: true }`.
                // Latch `chunked_saw_frame` whenever an explicit `a=f` chunk arrives so no
                // parser-differential command (`o=x`, `d=x`, `f=99`) can downgrade a still-open
                // `storage.loading` frame transfer into an explicit `i=` overwrite (`H1`).
                if is_frame {
                    self.kitty.chunked_saw_frame[cmd_screen] = true;
                }
                if self.kitty.in_chunked_transmit[cmd_screen] {
                    if is_frame {
                        self.kitty.active_transmit_id[cmd_screen] = 0;
                    }
                } else {
                    self.kitty.in_chunked_transmit[cmd_screen] = true;
                    self.kitty.active_transmit_id[cmd_screen] = if is_frame { 0 } else { id };
                }
            }
            Some((cmd_screen, super::KittyCmdOutcome::FinalTransmit { id, is_frame, non_direct })) => {
                // Always consume and reset in-flight `m=1` metadata on ANY `m=0` or `non_direct`
                // command (even if `libghostty-vt` rejects the transfer without advancing
                // `images_generation`) so a failed `m=0`, `t != d` abort, or `NAMED_PROBE_ABANDON`
                // can never leak a stale `i=` onto a later commit (`H1`). Non-direct (`t != d`)
                // commands abort `storage.loading` in `libghostty-vt` and execute with their own
                // `id` rather than `active_transmit_id`; explicit `a=f` frames (or any commit
                // while `chunked_saw_frame` is latched) always resolve to `0`.
                let eff_id = if is_frame || self.kitty.chunked_saw_frame[cmd_screen] {
                    0
                } else if !non_direct && self.kitty.in_chunked_transmit[cmd_screen] {
                    self.kitty.active_transmit_id[cmd_screen]
                } else {
                    id
                };
                self.kitty.in_chunked_transmit[cmd_screen] = false;
                self.kitty.active_transmit_id[cmd_screen] = 0;
                final_transmit = Some((cmd_screen, eff_id));
            }
            Some((cmd_screen, super::KittyCmdOutcome::Delete)) => {
                // `libghostty-vt` unconditionally aborts `storage.loading` on valid `a=d` commands;
                // clear chunked-transmit ID tracking (fail-closed if `a=d` was malformed) while
                // keeping `kitty.bytes` and `chunked_saw_frame` monotonic until a real commit or
                // internal abort/delete so malformed `a=d` (or unrelated deletes) cannot reset
                // `KITTY_TRANSFER_MAX_BYTES` or clear a live `a=f` latch.
                self.kitty.in_chunked_transmit[cmd_screen] = false;
                self.kitty.active_transmit_id[cmd_screen] = 0;
            }
            Some((_, super::KittyCmdOutcome::Refused)) => {
                refused_cmd = true;
            }
            Some((_, super::KittyCmdOutcome::Other)) | None => {}
        }
        let prev_gen = self.kitty.generation[screen];
        let generation = query_images_generation(self.handle);
        if generation != prev_gen {
            self.kitty.generation[screen] = generation;
            match final_transmit {
                Some((cmd_screen, eff_id)) => {
                    self.kitty.bytes[cmd_screen] = 0;
                    self.kitty.abort_pending[cmd_screen] = false;
                    self.kitty.chunked_saw_frame[cmd_screen] = false;
                    // Ground-truth explicit `i=` deduplication against `libghostty-vt`'s
                    // `KittyGraphicsImageData::GENERATION` (`H1`): only deduplicate when `eff_id`
                    // actually exists AND its generation was bumped by THIS commit (`img_gen > prev_gen`,
                    // preventing prior `a=a` animation mutations from disguising an auto-assigned image
                    // behind a poisoned `active_transmit_id`).
                    let dedup_gen = (eff_id != 0).then(|| query_image_generation_by_id(self.handle, eff_id)).flatten();
                    if let Some(img_gen) = dedup_gen
                        && img_gen > prev_gen
                        && self.stored_image_gens[cmd_screen].get(&eff_id).copied().flatten() != Some(img_gen)
                    {
                        self.stored_image_gens[cmd_screen].insert(eff_id, Some(img_gen));
                    } else {
                        self.stored_images_auto[cmd_screen] = self.stored_images_auto[cmd_screen].saturating_add(1);
                    }
                }
                None if refused_cmd => {
                    // Fail closed if any header `KittyCmd` refused still committed in `libghostty-vt`.
                    self.stored_images_auto[screen] = self.stored_images_auto[screen].saturating_add(1);
                }
                None => {}
            }
        }
        if self.kitty.abort_pending[screen] && handle_at_ground(self.handle) {
            let end = b"\x1b_Gm=0,q=2;\x1b\\";
            // SAFETY: `self.handle` is live for `&mut self` and the parser is at ground, so this
            // whole command is parsed on its own and cannot split a sequence from the PTY.
            unsafe { sys::ghostty_terminal_vt_write(self.handle, end.as_ptr(), end.len()) };
            // Nothing the ending raises is the program's: drop it.
            self.callbacks.with_mut(|cb| cb.events.clear());
            self.kitty.bytes[screen] = 0;
            self.kitty.abort_pending[screen] = false;
            self.kitty.in_chunked_transmit[screen] = false;
            self.kitty.chunked_saw_frame[screen] = false;
            self.kitty.active_transmit_id[screen] = 0;
            self.kitty.aborted = self.kitty.aborted.saturating_add(1);
            self.kitty.generation[screen] = query_images_generation(self.handle);
        }
    }

    /// Keeps the active screen's Kitty placements within [`MAX_IMAGE_PLACEMENTS`] and prunes
    /// stored images deterministically per screen when unplaced `a=t`/`a=f` floods exceed
    /// `max_stored_images` (`H1`), while amortizing `placement_total` scans (`M1`).
    fn enforce_placement_cap(&mut self) {
        if !self.allow_images {
            return;
        }
        let screen = usize::from(self.alt_screen);
        let stored_over_cap = self.stored_images_total(screen) > self.max_stored_images;
        let generation = query_images_generation(self.handle);
        if !stored_over_cap && !self.placement_cap_pending[screen] && generation == self.placement_cap_gen[screen] {
            return;
        }
        self.placement_cap_gen[screen] = generation;

        // H1: unplaced 1×1 `a=t` / `a=f` floods never raise `placement_total`, yet millions of
        // tiny images can exhaust `LIVE_TERMINAL_MAX_BYTES` while pixel storage stays << 64 MiB.
        // Prune deterministically per screen once tracked stored images exceed `max_stored_images`.
        if stored_over_cap {
            if !handle_at_ground(self.handle) {
                self.placement_cap_pending[screen] = true;
                return;
            }
            let delete_all = b"\x1b_Ga=d,d=R,x=1,y=4294967295,q=2\x1b\\";
            // SAFETY: `self.handle` is live for `&mut self` and the parser is at ground.
            unsafe { sys::ghostty_terminal_vt_write(self.handle, delete_all.as_ptr(), delete_all.len()) };
            self.callbacks.with_mut(|cb| cb.events.clear());
            self.kitty.in_chunked_transmit[screen] = false;
            self.kitty.chunked_saw_frame[screen] = false;
            self.kitty.active_transmit_id[screen] = 0;
            self.kitty.bytes[screen] = 0;
            self.kitty.abort_pending[screen] = false;
            self.stored_image_gens[screen].clear();
            self.stored_images_auto[screen] = 0;
            self.placement_cap_pending[screen] = false;
            self.placement_check_budget[screen] = 0;
            self.placement_near_cap_scans[screen] = 0;
            let next_gen = query_images_generation(self.handle);
            self.placement_cap_gen[screen] = next_gen;
            self.kitty.generation[screen] = next_gen;
            return;
        }

        // M1: skip scanning `placement_total` while we still have guaranteed headroom below the cap.
        if !self.placement_cap_pending[screen] && self.placement_check_budget[screen] > 0 {
            self.placement_check_budget[screen] -= 1;
            return;
        }

        // Counted first without reading any placement: under the cap, as almost always, that is all.
        #[cfg(test)]
        self.placement_total_scans.set(self.placement_total_scans.get().saturating_add(1));
        let Some(total) = placement_total(self.handle) else {
            return;
        };
        const NEAR_CAP_MARGIN: usize = 256;
        const MAX_NEAR_CAP_SCANS: u8 = 4;
        if total <= MAX_IMAGE_PLACEMENTS {
            if total > MAX_IMAGE_PLACEMENTS - NEAR_CAP_MARGIN {
                self.placement_near_cap_scans[screen] = self.placement_near_cap_scans[screen].saturating_add(1);
                if self.placement_near_cap_scans[screen] < MAX_NEAR_CAP_SCANS {
                    self.placement_cap_pending[screen] = false;
                    self.placement_check_budget[screen] = (MAX_IMAGE_PLACEMENTS - total) as u16;
                    return;
                }
            } else {
                self.placement_near_cap_scans[screen] = 0;
                self.placement_cap_pending[screen] = false;
                self.placement_check_budget[screen] = (MAX_IMAGE_PLACEMENTS - total) as u16;
                return;
            }
        }
        if !handle_at_ground(self.handle) {
            self.placement_cap_pending[screen] = true;
            return;
        }
        let Some(counts) = placement_counts(self.handle) else {
            return;
        };
        let mut total: usize = counts.values().sum();
        // Evict with hysteresis down to 3/4 of the cap so 1-placement-per-image floods amortize
        // scans across >= 1,024 placements rather than rescanning every command.
        let target = MAX_IMAGE_PLACEMENTS * 3 / 4;
        let mut by_count: Vec<(u32, usize)> = counts.into_iter().collect();
        by_count.sort_unstable_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        let mut deleted_any = false;
        for (image_id, placements) in by_count {
            if total <= target {
                break;
            }
            // H1: uppercase `d=I` frees unreferenced stored image data along with its placements.
            let delete = format!("\x1b_Ga=d,d=I,i={image_id},q=2\x1b\\");
            // SAFETY: `self.handle` is live for `&mut self` and the parser is at ground, so this
            // whole command is parsed on its own and cannot split a sequence from the PTY.
            unsafe { sys::ghostty_terminal_vt_write(self.handle, delete.as_ptr(), delete.len()) };
            deleted_any = true;
            self.stored_image_gens[screen].remove(&image_id);
            total = total.saturating_sub(placements);
        }
        if deleted_any {
            self.kitty.in_chunked_transmit[screen] = false;
            self.kitty.chunked_saw_frame[screen] = false;
            self.kitty.active_transmit_id[screen] = 0;
            self.kitty.bytes[screen] = 0;
            self.kitty.abort_pending[screen] = false;
        }
        // Nothing a delete raises is the program's: drop it.
        self.callbacks.with_mut(|cb| cb.events.clear());
        self.placement_cap_pending[screen] = false;
        self.placement_near_cap_scans[screen] = 0;
        self.placement_check_budget[screen] = MAX_IMAGE_PLACEMENTS.saturating_sub(total) as u16;
        let next_gen = query_images_generation(self.handle);
        self.placement_cap_gen[screen] = next_gen;
        self.kitty.generation[screen] = next_gen;
    }

    /// Runs pending Kitty placement deletions / chunked-transfer aborts when a hostile stream chains
    /// back-to-back APCs (`\x1b_G...\x1b_G...` without `\`) so the parser transitions
    /// `apc_string -> escape -> apc_string` without ever reaching ground.
    ///
    /// Called immediately after `APC_START`, when the parser has just entered an empty control
    /// string (zero payload bytes consumed): injecting `CAN (0x18)` returns to ground cleanly,
    /// runs the pending ground-only cleanup, and re-opens the empty control string for the PTY's
    /// upcoming payload bytes.
    fn flush_pending_kitty_at_apc_start(&mut self, introducer_byte: u8) {
        let reopen: &[u8] = match introducer_byte {
            b'_' | 0x9f => b"\x1b_",
            b'X' | 0x98 => b"\x1bX",
            b'^' | 0x9e => b"\x1b^",
            _ => return,
        };
        let can = [0x18u8];
        // SAFETY: `self.handle` is live for `&mut self`; `CAN` aborts the empty newly-opened
        // string and returns the parser to ground.
        unsafe { sys::ghostty_terminal_vt_write(self.handle, can.as_ptr(), can.len()) };
        self.callbacks.with_mut(|cb| cb.events.clear());
        self.enforce_placement_cap();
        self.track_kitty_transfers(None);
        // SAFETY: `self.handle` is live for `&mut self` and at ground; re-open the same empty
        // control string so subsequent PTY bytes parse identically.
        unsafe { sys::ghostty_terminal_vt_write(self.handle, reopen.as_ptr(), reopen.len()) };
        self.callbacks.with_mut(|cb| cb.events.clear());
    }

    /// Feeds `bytes` in slices, stopping at the first APC/SOS/PM introducer when `stop_on_apc`
    /// (as [`Self::feed_until_apc`]), and returns `(bytes_consumed, entered_apc)`.
    ///
    /// `pace` is asked before every slice how many bytes that slice may take, being told how many
    /// the slice before took (`0` before the first); answering `0` stops the feed there, so fewer
    /// than `bytes.len()` may be consumed. It is asked once more after the last slice, to be told
    /// what that slice took, and that answer is ignored. A slice ends early at an OSC end (and at an
    /// APC introducer when `stop_on_apc`), and before an `ESC` past [`crate::MAX_FEED_SLICE_ESCAPES`].
    pub fn feed_paced(
        &mut self,
        bytes: &[u8],
        stop_on_apc: bool,
        events: &mut Vec<VtEvent>,
        pace: &mut dyn FnMut(usize) -> usize,
    ) -> (usize, bool) {
        let mut rest = bytes;
        let mut total_consumed = 0usize;
        let mut entered_apc = false;
        let mut total_scrolled = 0u64;
        let mut raw_events: Vec<VtEvent> = Vec::new();
        // APC starts and ends are always stops: they delimit the Kitty commands a transfer is
        // counted from (`KittyTransfers`).
        let base_boundaries =
            sys::TerminalBoundary::OSC_END | sys::TerminalBoundary::APC_START | sys::TerminalBoundary::APC_END;
        let mut last_slice = 0usize;
        loop {
            let allowed = pace(last_slice);
            if rest.is_empty() || entered_apc || allowed == 0 {
                break;
            }
            let at_ground = handle_at_ground(self.handle);
            let window = &rest[..rest.len().min(allowed).min(MAX_FEED_SLICE_BYTES)];
            let window = &window[..feed_slice_len(window, at_ground)];
            let screen = usize::from(self.alt_screen);
            // An APC just opened is classified by its first non-passed-over byte (`0x98 | 0x9e..=0xff`
            // are silently discarded by `libghostty-vt` inside `apc_string`), before it is written.
            let mut cmd_offset = 0usize;
            if self.kitty.apc == ApcState::Opened
                && let Some(pos) = window.iter().position(|&b| !super::is_apc_passed_over(b))
            {
                if window[pos] == b'G' {
                    self.kitty.apc = ApcState::Kitty;
                    self.kitty.cmd.reset();
                    cmd_offset = pos + 1;
                } else {
                    self.kitty.apc = ApcState::Other;
                }
            }
            let region = self.kitty.apc;
            // Placements over the cap, or a transfer to end on either screen, wait for ground.
            let wait_ground =
                self.placement_cap_pending.iter().any(|&p| p) || self.kitty.abort_pending.iter().any(|&p| p);
            let boundaries = if wait_ground && !at_ground {
                base_boundaries | sys::TerminalBoundary::GROUND
            } else {
                base_boundaries
            };
            let mut stop =
                sys::TerminalWriteStop { size: std::mem::size_of::<sys::TerminalWriteStop>(), ..Default::default() };
            // SAFETY: `self.handle` is live for `&mut self`, `window` outlives the call, `stop` is sized.
            let res = unsafe {
                sys::ghostty_terminal_vt_write_until(
                    self.handle,
                    window.as_ptr(),
                    window.len(),
                    boundaries,
                    &raw mut stop,
                )
            };
            let consumed = match res {
                sys::Result::SUCCESS => stop.consumed.clamp(1, window.len()),
                sys::Result::NO_VALUE => window.len(),
                _ => {
                    // SAFETY: fallback plain write when `vt_write_until` returns an unexpected code.
                    unsafe { sys::ghostty_terminal_vt_write(self.handle, window.as_ptr(), window.len()) };
                    window.len()
                }
            };
            rest = &rest[consumed..];
            total_consumed = total_consumed.saturating_add(consumed);
            last_slice = consumed;
            if region == ApcState::Kitty {
                if let Some(hdr) = window.get(cmd_offset..consumed) {
                    self.kitty.cmd.feed(hdr);
                }
                let bytes = &mut self.kitty.bytes[screen];
                *bytes = bytes.saturating_add(consumed as u64);
                if *bytes > KITTY_TRANSFER_MAX_BYTES && self.allow_images {
                    self.kitty.abort_pending[screen] = true;
                }
            }
            let hit_apc_start = res == sys::Result::SUCCESS && (stop.reached & sys::TerminalBoundary::APC_START) != 0;
            // `libghostty-vt` maps `_`/`0x9f` (APC), `X`/`0x98` (SOS), and `^`/`0x9e` (PM) all to
            // the same `apc_string` handler and executes Kitty commands inside all three.
            let completed_cmd = if hit_apc_start {
                self.kitty.apc = ApcState::Opened;
                None
            } else if res == sys::Result::SUCCESS {
                // `boundaries` only requests `OSC_END`, `APC_START`, `APC_END`, and `GROUND`:
                // every non-`APC_START` stop leaves the parser outside any APC string. Only true
                // APC execution terminators (`0x1b` ESC or `0x9c` 8-bit ST) execute the command in
                // `libghostty-vt`; `CAN (0x18)` / `SUB (0x1a)` / other C1 drops abort without executing.
                self.kitty.apc = ApcState::Outside;
                (region == ApcState::Kitty
                    && (stop.reached & sys::TerminalBoundary::APC_END) == sys::TerminalBoundary::APC_END
                    && matches!(stop.byte, 0x1b | 0x9c))
                .then(|| (screen, self.kitty.cmd.outcome()))
            } else {
                None
            };

            // Synchronize the screen BEFORE anchoring the marks of this slice: an anchor is of the one now showing.
            let mut pending = self.callbacks.with_mut(|cb| std::mem::take(&mut cb.events));
            let mut post_events = Vec::new();
            total_scrolled =
                total_scrolled.saturating_add(self.update_scroll_and_screen(&mut raw_events, &mut post_events));
            // A slice ends where an OSC does, so its marks all arrived with the cursor where it is now.
            let mut cursor = None;
            for ev in &mut pending {
                match ev {
                    VtEvent::Osc133 { at, .. } | VtEvent::Osc633 { at, .. } => {
                        *at = *cursor.get_or_insert_with(|| self.anchor_cursor());
                    }
                    VtEvent::SyncOutput(held) => {
                        self.sync_output_held = *held;
                    }
                    _ => {}
                }
            }
            for ev in &post_events {
                if let VtEvent::SyncOutput(held) = ev {
                    self.sync_output_held = *held;
                }
            }
            if self.sync_output_held && !crate::input::query_mode(self.handle, super::SYNC_OUTPUT_MODE) {
                self.sync_output_held = false;
                post_events.push(VtEvent::SyncOutput(false));
            }
            raw_events.extend(pending);
            raw_events.extend(post_events);

            entered_apc = stop_on_apc && hit_apc_start && matches!(stop.byte, b'_' | 0x9f);
            self.track_kitty_transfers(completed_cmd);
            self.enforce_placement_cap();
            if hit_apc_start {
                let cur_screen = usize::from(self.alt_screen);
                if self.placement_cap_pending[cur_screen] || self.kitty.abort_pending[cur_screen] {
                    self.flush_pending_kitty_at_apc_start(stop.byte);
                }
            }
        }
        coalesce_feed_events(raw_events, events);
        if total_consumed != 0 {
            self.refresh_render_state(false, total_scrolled);
        }
        (total_consumed, entered_apc)
    }
}
