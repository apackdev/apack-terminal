//! Binary snapshot export/restore and `libghostty-vt` handle configuration.

use std::sync::Arc;

use apack_core::vt::VtEngine;
use apack_proto::MAX_STRING_BYTES;
use apack_proto::types::{BlobHash, GridSize, ImageEncoding};
use ghostty_vt_rs_sys as sys;

use crate::error::GhosttyError;
use crate::image_store::encode_png_pixels;
use crate::input::query_mode;
use crate::{SESSION_IMAGE_STORAGE_BYTES, UNKNOWN_OSC_MAX_BYTES};

use super::alloc::CappedAllocator;
use super::callbacks::{
    cb_bell, cb_clipboard_write, cb_notification, cb_program_status, cb_progress, cb_pwd_changed, cb_render_hold,
    cb_reset, cb_semantic_prompt, cb_size, cb_title_changed, cb_unknown_sequence, cb_write_pty, ffi_guard,
};
use super::ffi_queries::{
    handle_at_ground, query_alt_screen, query_scrollback_rows, read_continuation_buf, read_u16, track_active_top,
};
use super::snapshot_cut::{CutSnapshot, ElidedPixels, ScreensOnly, SnapshotCut, SnapshotSource};
use super::vt_impl::apply_cursor_defaults;
use super::{ApcState, CURSOR_BLINK_MODE, CallbackState, GhosttyEngine, KittyCmd};

const CONTINUATION_MAX_BYTES: usize = 4096;

/// Derives authoritative `(ApcState, KittyCmd)` from a restored terminal's retained continuation
/// bytes by feeding `cont` through `libghostty-vt`'s own `ghostty_terminal_vt_write_until`
/// boundary state machine on a tiny `1x1` scratch terminal (images disabled).
///
/// Running `libghostty-vt` directly eliminates any shadow VT500 parser differential across C0/C1,
/// UTF-8, OSC, DCS, ESC, and APC/SOS/PM transitions. Empty continuations (~99.9% of snapshots)
/// return immediately without allocating a scratch terminal.
pub(crate) fn derive_continuation_kitty_state(cont: &[u8]) -> (ApcState, KittyCmd) {
    if cont.is_empty() {
        return (ApcState::Outside, KittyCmd::default());
    }
    let mut scratch: sys::Terminal = std::ptr::null_mut();
    // SAFETY: `scratch` is a valid out-pointer; freed unconditionally before returning.
    let new_res = unsafe { sys::ghostty_terminal_new(std::ptr::null(), &raw mut scratch, 1, 1) };
    if new_res != sys::Result::SUCCESS {
        return (ApcState::Outside, KittyCmd::default());
    }
    let image_limit: u64 = 0;
    // SAFETY: `scratch` is live and `KITTY_IMAGE_STORAGE_LIMIT` takes `const uint64_t *`.
    unsafe {
        let _ = sys::ghostty_terminal_set(
            scratch,
            sys::TerminalOption::KITTY_IMAGE_STORAGE_LIMIT,
            (&raw const image_limit).cast(),
        );
    }

    let boundaries = sys::TerminalBoundary::APC_START | sys::TerminalBoundary::APC_END;
    let mut apc = ApcState::Outside;
    let mut cmd = KittyCmd::default();
    let mut rest = cont;
    while !rest.is_empty() {
        let mut cmd_offset = 0usize;
        if apc == ApcState::Opened
            && let Some(pos) = rest.iter().position(|&b| !super::is_apc_passed_over(b))
        {
            if rest[pos] == b'G' {
                apc = ApcState::Kitty;
                cmd.reset();
                cmd_offset = pos + 1;
            } else {
                apc = ApcState::Other;
            }
        }
        let region = apc;
        let mut stop =
            sys::TerminalWriteStop { size: std::mem::size_of::<sys::TerminalWriteStop>(), ..Default::default() };
        // SAFETY: `scratch` is live, `rest` outlives the call, and `stop` is sized.
        let res = unsafe {
            sys::ghostty_terminal_vt_write_until(scratch, rest.as_ptr(), rest.len(), boundaries, &raw mut stop)
        };
        let consumed = match res {
            sys::Result::SUCCESS => stop.consumed.clamp(1, rest.len()),
            sys::Result::NO_VALUE => rest.len(),
            _ => break,
        };
        if region == ApcState::Kitty
            && let Some(hdr) = rest.get(cmd_offset..consumed)
        {
            cmd.feed(hdr);
        }
        if res == sys::Result::SUCCESS {
            if (stop.reached & sys::TerminalBoundary::APC_START) != 0 {
                apc = ApcState::Opened;
            } else {
                apc = ApcState::Outside;
            }
            cmd.reset();
        }
        rest = &rest[consumed..];
    }
    // SAFETY: `scratch` was created by `ghostty_terminal_new` above and is freed once here.
    unsafe { sys::ghostty_terminal_free(scratch) };
    (apc, cmd)
}

/// Closed set of `uint32_t`-valued `SnapshotDecoderData` queries so callers can never pass an
/// 8-byte query tag into a 4-byte stack destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecoderU32Key {
    KittyImagesPrimary,
    KittyImagesAlternate,
}

/// Queries a `uint32_t` field from `decoder`.
///
/// # Safety
/// `decoder` must be a live `sys::SnapshotDecoder` handle created by `libghostty-vt` and not yet freed.
pub(crate) unsafe fn read_decoder_u32(decoder: sys::SnapshotDecoder, key: DecoderU32Key) -> Result<u32, GhosttyError> {
    let (raw_key, allow_no_value) = match key {
        DecoderU32Key::KittyImagesPrimary => (sys::SnapshotDecoderData::KITTY_IMAGES_PRIMARY, false),
        DecoderU32Key::KittyImagesAlternate => (sys::SnapshotDecoderData::KITTY_IMAGES_ALTERNATE, true),
    };
    let mut val = 0u32;
    // SAFETY: caller guarantees `decoder` is live, and `DecoderU32Key` restricts `raw_key` to `uint32_t` queries.
    let res = unsafe { sys::ghostty_snapshot_decoder_get(decoder, raw_key, (&raw mut val).cast()) };
    if res == sys::Result::SUCCESS {
        Ok(val)
    } else if allow_no_value && res == sys::Result::NO_VALUE {
        Ok(0)
    } else {
        Err(GhosttyError { call: "ghostty_snapshot_decoder_get", code: res })
    }
}

/// Ends the engine's trailer on a snapshot ([`KittyTrailer`]).
const KITTY_TRAILER_MAGIC: [u8; 8] = *b"APKKTX3\0";

/// Fixed footer bytes of [`KittyTrailer`]: preceded by `stored_id_lens[0] + stored_id_lens[1]`
/// little-endian `u32` explicit stored-image IDs so both screens' exact `stored_image_ids` sets
/// round-trip bit-for-bit deterministically across `KeyframeV2` snapshot/restore.
///
/// Footer layout: `bytes` (`2 × u64` LE), 6-bit flags (`abort_pending[0..2]` in bits `0..=1`,
/// `in_chunked_transmit[0..2]` in bits `2..=3`, `chunked_saw_frame[0..2]` in bits `4..=5`; valid
/// `0..=63`), `apc` (`0..=3`), `KittyCmd` (`11`
/// bytes), `active_transmit_id` (`2 × u32` LE), `stored_images_auto` (`2 × u32` LE),
/// `stored_id_lens` (`2 × u16` LE), then [`KITTY_TRAILER_MAGIC`] (`8` bytes).
const CMD_START: usize = 18;
const CMD_END: usize = CMD_START + super::KittyCmd::ENCODED_LEN;
const ACTIVE_ID_END: usize = CMD_END + 8;
const STORED_AUTO_END: usize = ACTIVE_ID_END + 8;
const STORED_LENS_END: usize = STORED_AUTO_END + 4;
pub(crate) const KITTY_TRAILER_LEN: usize = STORED_LENS_END + KITTY_TRAILER_MAGIC.len();

/// Maximum explicit stored-image IDs accepted per screen in [`KittyTrailer`] (includes small
/// headroom above [`super::MAX_STORED_IMAGES_PER_SCREEN`] for a mid-escape deferred prune).
pub(crate) const MAX_TRAILER_STORED_IDS: usize = super::MAX_STORED_IMAGES_PER_SCREEN + 16;

/// What the engine counts of the Kitty transfers and stored images in flight
/// ([`super::KittyTransfers`]), appended to the library's snapshot so a terminal restored from it
/// enforces identical transfer and stored-image caps: a recording replayed from a keyframe then
/// matches the live session bit-for-bit. The library's snapshot keeps the transfer itself
/// (`RETAIN_CONTINUATION`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct KittyTrailer {
    pub(crate) bytes: [u64; 2],
    pub(crate) abort_pending: [bool; 2],
    pub(crate) in_chunked_transmit: [bool; 2],
    pub(crate) chunked_saw_frame: [bool; 2],
    pub(crate) apc: ApcState,
    pub(crate) cmd: super::KittyCmd,
    pub(crate) active_transmit_id: [u32; 2],
    pub(crate) stored_images_auto: [u32; 2],
    pub(crate) stored_image_ids: [Vec<u32>; 2],
}

impl KittyTrailer {
    pub(crate) fn encoded_len(&self) -> usize {
        KITTY_TRAILER_LEN
            .saturating_add(self.stored_image_ids[0].len().saturating_mul(4))
            .saturating_add(self.stored_image_ids[1].len().saturating_mul(4))
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.encoded_len());
        for ids in &self.stored_image_ids {
            for &id in ids {
                out.extend_from_slice(&id.to_le_bytes());
            }
        }
        let mut footer = [0u8; KITTY_TRAILER_LEN];
        footer[0..8].copy_from_slice(&self.bytes[0].to_le_bytes());
        footer[8..16].copy_from_slice(&self.bytes[1].to_le_bytes());
        footer[16] = u8::from(self.abort_pending[0])
            + u8::from(self.abort_pending[1]) * 2
            + u8::from(self.in_chunked_transmit[0]) * 4
            + u8::from(self.in_chunked_transmit[1]) * 8
            + u8::from(self.chunked_saw_frame[0]) * 16
            + u8::from(self.chunked_saw_frame[1]) * 32;
        footer[17] = match self.apc {
            ApcState::Outside => 0,
            ApcState::Opened => 1,
            ApcState::Kitty => 2,
            ApcState::Other => 3,
        };
        footer[CMD_START..CMD_END].copy_from_slice(&self.cmd.encode());
        footer[CMD_END..CMD_END + 4].copy_from_slice(&self.active_transmit_id[0].to_le_bytes());
        footer[CMD_END + 4..ACTIVE_ID_END].copy_from_slice(&self.active_transmit_id[1].to_le_bytes());
        footer[ACTIVE_ID_END..ACTIVE_ID_END + 4].copy_from_slice(&self.stored_images_auto[0].to_le_bytes());
        footer[ACTIVE_ID_END + 4..STORED_AUTO_END].copy_from_slice(&self.stored_images_auto[1].to_le_bytes());
        let len0 = u16::try_from(self.stored_image_ids[0].len()).unwrap_or(u16::MAX);
        let len1 = u16::try_from(self.stored_image_ids[1].len()).unwrap_or(u16::MAX);
        footer[STORED_AUTO_END..STORED_AUTO_END + 2].copy_from_slice(&len0.to_le_bytes());
        footer[STORED_AUTO_END + 2..STORED_LENS_END].copy_from_slice(&len1.to_le_bytes());
        footer[STORED_LENS_END..].copy_from_slice(&KITTY_TRAILER_MAGIC);
        out.extend_from_slice(&footer);
        out
    }

    /// Splits `snapshot` into the library's snapshot and the engine's trailer; one without a
    /// trailer (or with a screen, APC, ID-list length, or cmd byte out of range) is all the
    /// library's, with nothing counted.
    pub(crate) fn split(snapshot: &[u8]) -> (&[u8], Self) {
        let Some(footer_at) = snapshot.len().checked_sub(KITTY_TRAILER_LEN) else {
            return (snapshot, Self::default());
        };
        let (before_footer, footer) = snapshot.split_at(footer_at);
        if footer[STORED_LENS_END..] != KITTY_TRAILER_MAGIC {
            return (snapshot, Self::default());
        }
        if footer[16] > 63 {
            return (snapshot, Self::default());
        }
        let abort_pending = [(footer[16] & 1) != 0, (footer[16] & 2) != 0];
        let in_chunked_transmit = [(footer[16] & 4) != 0, (footer[16] & 8) != 0];
        let chunked_saw_frame = [(footer[16] & 16) != 0, (footer[16] & 32) != 0];
        let apc = match footer[17] {
            0 => ApcState::Outside,
            1 => ApcState::Opened,
            2 => ApcState::Kitty,
            3 => ApcState::Other,
            _ => return (snapshot, Self::default()),
        };
        let cmd_raw: [u8; super::KittyCmd::ENCODED_LEN] =
            footer[CMD_START..CMD_END].try_into().expect("KittyCmd::ENCODED_LEN bytes");
        let Some(cmd) = super::KittyCmd::decode(cmd_raw) else {
            return (snapshot, Self::default());
        };
        let len0 = usize::from(u16::from_le_bytes([footer[STORED_AUTO_END], footer[STORED_AUTO_END + 1]]));
        let len1 = usize::from(u16::from_le_bytes([footer[STORED_AUTO_END + 2], footer[STORED_AUTO_END + 3]]));
        if len0 > MAX_TRAILER_STORED_IDS || len1 > MAX_TRAILER_STORED_IDS {
            return (snapshot, Self::default());
        }
        let ids_bytes = (len0 + len1) * 4;
        let Some(ids_at) = before_footer.len().checked_sub(ids_bytes) else {
            return (snapshot, Self::default());
        };
        let (library, ids_raw) = before_footer.split_at(ids_at);
        let count_u64 = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
        let count_u32 = |b: &[u8]| u32::from_le_bytes(b.try_into().expect("4 bytes"));
        let (raw0, raw1) = ids_raw.split_at(len0 * 4);
        let ids0: Vec<u32> = raw0.as_chunks::<4>().0.iter().map(|&c| u32::from_le_bytes(c)).collect();
        let ids1: Vec<u32> = raw1.as_chunks::<4>().0.iter().map(|&c| u32::from_le_bytes(c)).collect();
        (
            library,
            Self {
                bytes: [count_u64(&footer[0..8]), count_u64(&footer[8..16])],
                abort_pending,
                in_chunked_transmit,
                chunked_saw_frame,
                apc,
                cmd,
                active_transmit_id: [
                    count_u32(&footer[CMD_END..CMD_END + 4]),
                    count_u32(&footer[CMD_END + 4..ACTIVE_ID_END]),
                ],
                stored_images_auto: [
                    count_u32(&footer[ACTIVE_ID_END..ACTIVE_ID_END + 4]),
                    count_u32(&footer[ACTIVE_ID_END + 4..STORED_AUTO_END]),
                ],
                stored_image_ids: [ids0, ids1],
            },
        )
    }
}

/// What a keyframe records of a terminal ([`GhosttyEngine::export_keyframe`]).
pub struct KeyframeExport {
    /// For [`GhosttyEngine::restore_snapshot`]. `None` if the screens alone, without any history or
    /// image pixels, are over the size asked for.
    pub snapshot: Option<Vec<u8>>,
    /// Images whose pixels were left out of the snapshot, those of the screen in use first: an engine
    /// restoring it needs them in its [`ImageStore`](crate::ImageStore).
    pub blobs: Vec<BlobHash>,
    /// The snapshot is without an image still being sent. Once it has arrived whole
    /// ([`GhosttyEngine::kitty_transfer_open`]), another snapshot can hold it.
    pub transfer_dropped: bool,
    /// While the alternate screen is in use, a terminal showing the primary one it covers, with the
    /// newest of its history.
    pub primary: Option<GhosttyEngine>,
}

impl GhosttyEngine {
    /// Has the library encode its snapshot into `sink`, which returns `false` to end it early.
    fn encode_into(&self, mut sink: &mut dyn FnMut(&[u8]) -> bool) -> sys::Result::Type {
        // SAFETY: called synchronously by `ghostty_snapshot_encode` with `userdata` pointing to `sink`.
        unsafe extern "C" fn write_cb(userdata: *mut std::ffi::c_void, data: *const u8, len: usize) -> bool {
            ffi_guard(false, || {
                if userdata.is_null() || (len > 0 && data.is_null()) {
                    return false;
                }
                if len == 0 {
                    return true;
                }
                // SAFETY: `userdata` is a valid `&mut &mut dyn FnMut` alive for the encode call.
                let sink = unsafe { &mut *userdata.cast::<&mut dyn FnMut(&[u8]) -> bool>() };
                // SAFETY: `data` is non-null and readable for `len` bytes.
                sink(unsafe { std::slice::from_raw_parts(data, len) })
            })
        }
        let writer = sys::Writer { write: Some(write_cb), userdata: (&raw mut sink).cast() };
        // SAFETY: `handle` is live for `&self` and `sink` outlives the synchronous encode call.
        unsafe { sys::ghostty_snapshot_encode(self.handle, writer) }
    }

    fn kitty_trailer(&self) -> KittyTrailer {
        KittyTrailer {
            bytes: self.kitty.bytes,
            abort_pending: self.kitty.abort_pending,
            in_chunked_transmit: self.kitty.in_chunked_transmit,
            chunked_saw_frame: self.kitty.chunked_saw_frame,
            apc: self.kitty.apc,
            cmd: self.kitty.cmd,
            active_transmit_id: self.kitty.active_transmit_id,
            stored_images_auto: self.stored_images_auto,
            stored_image_ids: self.stored_image_gens.each_ref().map(|gens| {
                let mut ids: Vec<u32> = gens.keys().copied().collect();
                ids.sort_unstable();
                ids
            }),
        }
    }

    /// Encodes a bounded binary `libghostty-vt` snapshot of the whole terminal (at most `max_bytes`),
    /// followed by the engine's [`KittyTrailer`].
    ///
    /// Fails with `OUT_OF_SPACE` if the snapshot exceeds `max_bytes` (never returns a truncated,
    /// unrestorable snapshot missing its `FINISH` record). [`Self::export_keyframe`] leaves out what
    /// does not fit instead.
    pub fn export_snapshot(&self, max_bytes: usize) -> Result<Vec<u8>, GhosttyError> {
        let trailer = self.kitty_trailer().encode();
        // What is left of `max_bytes`, and nothing from the first piece on that does not fit.
        let mut room = max_bytes.checked_sub(trailer.len());
        let mut out = Vec::new();
        let res = self.encode_into(&mut |data| {
            room = room.and_then(|left| left.checked_sub(data.len()));
            if room.is_some() {
                out.extend_from_slice(data);
            }
            room.is_some()
        });
        if room.is_none() {
            return Err(GhosttyError { call: "export_snapshot", code: sys::Result::OUT_OF_SPACE });
        }
        GhosttyError::check("ghostty_snapshot_encode", res)?;
        out.extend_from_slice(&trailer);
        Ok(out)
    }

    /// What a keyframe records of the terminal, its snapshot at most `max_bytes`.
    ///
    /// A snapshot over the size is cut to it, never at the cost of what is on the screens: the
    /// oldest history is left out first, then image pixels, which are stored in the engine's
    /// [`ImageStore`] instead (some older history stays if there is room left after them).
    pub fn export_keyframe(&self, max_bytes: usize) -> KeyframeExport {
        let mut memo = self.elided_blobs.borrow_mut();
        let known = std::mem::take(&mut *memo);
        let mut store = |head: &[u8; ElidedPixels::HEAD], (width, height): (u32, u32), pixels: &[u8]| {
            let lock = || self.image_store.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let resident = known.get(head).copied().filter(|&blob| lock().touch(blob));
            let blob = resident.or_else(|| {
                let channels = if pixels.len() as u64 == u64::from(width) * u64::from(height) * 3 { 3 } else { 4 };
                let png = encode_png_pixels(width, height, channels, pixels)?;
                lock().insert_encoded(ImageEncoding::Png, png)
            })?;
            memo.insert(*head, blob);
            Some(blob)
        };

        let mut cut = SnapshotCut::new(max_bytes);
        let encoded = self.encode_into(&mut |data| cut.write(data, &mut store)) == sys::Result::SUCCESS;
        let primary =
            if encoded && self.alt_screen { cut.screens_only(&mut store).and_then(|v| self.primary(&v)) } else { None };
        let mut trailer = self.kitty_trailer();
        let cut = if encoded { cut.finish(trailer.encoded_len(), &mut store) } else { None };
        let Some(CutSnapshot { mut bytes, blobs, transfer_dropped }) = cut else {
            return KeyframeExport { snapshot: None, blobs: Vec::new(), transfer_dropped: false, primary };
        };
        for screen in (0..2).filter(|&screen| transfer_dropped[screen]) {
            trailer.bytes[screen] = 0;
            trailer.abort_pending[screen] = false;
            trailer.in_chunked_transmit[screen] = false;
            trailer.chunked_saw_frame[screen] = false;
            trailer.active_transmit_id[screen] = 0;
        }
        bytes.extend_from_slice(&trailer.encode());
        KeyframeExport { snapshot: Some(bytes), blobs, transfer_dropped: transfer_dropped.contains(&true), primary }
    }

    /// A terminal showing the primary screen of `screens`, exported while the alternate one is in use.
    fn primary(&self, screens: &ScreensOnly) -> Option<Self> {
        let mut engine = Self::new(super::GhosttyConfig {
            size: self.size,
            cell_px: self.cell_px,
            scrollback_lines: self.scrollback_lines_limit,
            allow_images: self.allow_images,
            terminfo_name: self.terminfo_name.clone(),
            // It is sent no output that could report a directory.
            host_name: String::new(),
            image_store: Some(Arc::clone(&self.image_store)),
        })
        .ok()?;
        engine.restore_snapshot(&screens.bytes).ok()?;
        // Ends whatever sequence the program was in the middle of, then leaves the alternate screen.
        engine.feed(b"\x18\x1b[?1049l", &mut Vec::new());
        let handle = engine.handle;
        engine.image_cache.get_mut().blobs.extend(screens.images.iter().filter_map(|&(id, blob, (width, height))| {
            Some(((id, super::ffi_queries::query_image_generation_by_id(handle, id)?), (blob, width, height)))
        }));
        Some(engine)
    }

    /// Whether an image is being sent to either screen in chunks.
    pub fn kitty_transfer_open(&self) -> bool {
        self.kitty.in_chunked_transmit.contains(&true)
    }

    /// Atomically restores terminal state from a binary snapshot produced by [`Self::export_snapshot`]
    /// or [`Self::export_keyframe`]. An image whose pixels were left out of it is restored from its
    /// blob if the engine's [`ImageStore`] has it, and is not drawn otherwise.
    ///
    /// All-or-nothing: validates geometry, decodes all records, re-applies hardened broker settings
    /// (preserving restored DEC mode 12 cursor blink state), and swaps handles only after every step
    /// succeeds, leaving `self` completely intact on any error.
    ///
    /// Whatever sizes the snapshot declares, decoding it holds at most
    /// [`SNAPSHOT_DECODE_MAX_BYTES`](super::alloc::SNAPSHOT_DECODE_MAX_BYTES) (a decode that would
    /// hold more fails with `OUT_OF_MEMORY`).
    pub fn restore_snapshot(&mut self, snapshot: &[u8]) -> Result<(), GhosttyError> {
        self.restore_snapshot_capped(snapshot, super::alloc::SNAPSHOT_DECODE_MAX_BYTES).0
    }

    /// [`Self::restore_snapshot`] decoding within `max_bytes`; also returns the most bytes the
    /// decode held at once and the allocations it was refused.
    pub(crate) fn restore_snapshot_capped(
        &mut self,
        snapshot: &[u8],
        max_bytes: usize,
    ) -> (Result<(), GhosttyError>, (usize, u64)) {
        let alloc = CappedAllocator::new(max_bytes);
        self.restore_snapshot_with(snapshot, alloc)
    }

    fn restore_snapshot_with(
        &mut self,
        snapshot: &[u8],
        alloc: CappedAllocator,
    ) -> (Result<(), GhosttyError>, (usize, u64)) {
        let res = self.restore_snapshot_inner(snapshot, &alloc);
        let usage = alloc.usage();
        match res {
            Ok((new_handle, new_mark, new_size, trailer, restored_kitty_images)) => {
                // Commit swap atomically with allocator ownership: free old mark and old handle
                // strictly before replacing `self.alloc`, and install `alloc` immediately so no
                // unwind after installing `new_handle` can drop `alloc` while `self.handle` uses it.
                // The text the anchors were in goes with the old handle.
                self.anchors.clear();
                let old_mark = std::mem::replace(&mut self.active_top, new_mark);
                let old_handle = std::mem::replace(&mut self.handle, new_handle);
                // SAFETY: freeing old mark before its owning terminal handle.
                unsafe {
                    sys::ghostty_tracked_grid_ref_free(old_mark);
                    sys::ghostty_terminal_free(old_handle);
                }
                alloc.set_live_caps();
                self.alloc = alloc;

                self.size = new_size;
                self.alt_screen = query_alt_screen(self.handle);
                self.sync_output_held = crate::input::query_mode(self.handle, super::SYNC_OUTPUT_MODE);
                self.scrollback_lines = query_scrollback_rows(self.handle);
                self.first_active_line = if self.alt_screen { 0 } else { self.scrollback_lines };
                let first_active = self.first_active_line;
                self.callbacks.with_mut(|cb| {
                    cb.cols = new_size.cols.get();
                    cb.rows = new_size.rows.get();
                    cb.first_active_line = first_active;
                    cb.events.clear();
                });
                self.epoch += 1;
                self.full_dirty = true;
                self.dirty_rows.clear();
                self.scroll_delta = 0;
                self.encoders.reset_cache();
                let cache = self.image_cache.get_mut();
                cache.images_gen = 0;
                cache.blobs.clear();
                cache.virtual_named.clear();
                cache.virtual_lowest.clear();
                self.gens.images = self.gens.images.saturating_add(1);
                self.raw_images_gen = super::ffi_queries::query_images_generation(self.handle);
                let active_screen = usize::from(self.alt_screen);
                let mut kitty_gen = [0u64; 2];
                kitty_gen[active_screen] = self.raw_images_gen;
                // Reconcile non-ground APC/KittyCmd state directly against `libghostty-vt`'s
                // retained continuation buffer so a missing/forged trailer cannot hide an open
                // Kitty APC/SOS/PM continuation (`Audit-10 #1`).
                let (apc, cmd) = match read_continuation_buf(self.handle, CONTINUATION_MAX_BYTES) {
                    Some(cont) => derive_continuation_kitty_state(&cont),
                    None => {
                        if handle_at_ground(self.handle) {
                            (ApcState::Outside, KittyCmd::default())
                        } else {
                            (trailer.apc, trailer.cmd)
                        }
                    }
                };
                self.kitty = super::KittyTransfers {
                    apc,
                    cmd,
                    bytes: trailer.bytes,
                    generation: kitty_gen,
                    abort_pending: trailer.abort_pending,
                    in_chunked_transmit: trailer.in_chunked_transmit,
                    chunked_saw_frame: trailer.chunked_saw_frame,
                    active_transmit_id: trailer.active_transmit_id,
                    aborted: 0,
                };
                // Preserve trailer explicit IDs for both screens, immediately hydrate & floor the
                // active screen against `restored_kitty_images[active_screen]`, and defer hydrating
                // the inactive screen until the first screen switch so explicit IDs on the inactive
                // screen are never double-counted against `stored_images_auto` (`Audit-10 #1`).
                let [ids0, ids1] = trailer.stored_image_ids;
                self.stored_image_gens =
                    [ids0.into_iter().map(|id| (id, None)).collect(), ids1.into_iter().map(|id| (id, None)).collect()];
                self.stored_images_auto = trailer.stored_images_auto;
                self.restored_kitty_floor = restored_kitty_images;
                self.hydrate_restored_screen(active_screen);
                // The restored placements are checked against the cap on the next feed.
                self.placement_cap_gen = [0; 2];
                self.placement_cap_pending = [false; 2];
                self.placement_check_budget = [0; 2];
                self.placement_near_cap_scans = [0; 2];
                self.refresh_render_state(true, 0);
                (Ok(()), usage)
            }
            Err(err) => (Err(err), usage),
        }
    }

    pub(super) fn hydrate_restored_screen(&mut self, screen: usize) {
        let floor = std::mem::take(&mut self.restored_kitty_floor[screen]);
        if floor == 0 {
            return;
        }
        let mut live_mapped = 0u32;
        for (&id, slot) in &mut self.stored_image_gens[screen] {
            *slot = super::ffi_queries::query_image_generation_by_id(self.handle, id);
            if slot.is_some() {
                live_mapped = live_mapped.saturating_add(1);
            }
        }
        let missing = floor.saturating_sub(live_mapped);
        self.stored_images_auto[screen] = self.stored_images_auto[screen].max(missing);
    }

    fn restore_snapshot_inner(
        &self,
        snapshot: &[u8],
        alloc: &CappedAllocator,
    ) -> Result<(sys::Terminal, sys::TrackedGridRef, GridSize, KittyTrailer, [u32; 2]), GhosttyError> {
        // SAFETY: called synchronously by the decoder below with `userdata` pointing to `source`.
        unsafe extern "C" fn read_cb(
            userdata: *mut std::ffi::c_void,
            buffer: *mut u8,
            capacity: usize,
            out_read: *mut usize,
        ) -> bool {
            ffi_guard(false, || {
                if userdata.is_null() || buffer.is_null() || out_read.is_null() {
                    return false;
                }
                // SAFETY: `userdata` is a valid `&mut SnapshotSource` alive as long as the decoder.
                let source = unsafe { &mut *userdata.cast::<SnapshotSource<'_>>() };
                // SAFETY: `buffer` is non-null and writable for `capacity` bytes, and is only written to.
                let buffer = unsafe { std::slice::from_raw_parts_mut(buffer, capacity) };
                // SAFETY: `out_read` is non-null and valid for the call.
                unsafe { *out_read = source.read(buffer) };
                true
            })
        }
        let (library, trailer) = KittyTrailer::split(snapshot);
        let (library, elided) = ElidedPixels::split(library);
        let mut source = SnapshotSource::new(library, elided, Arc::clone(&self.image_store));
        let reader = sys::Reader { read: Some(read_cb), userdata: (&raw mut source).cast() };
        let mut decoder: sys::SnapshotDecoder = std::ptr::null_mut();
        // SAFETY: `decoder` is a valid out-pointer; `source` outlives the decoder below, and `alloc`
        // outlives the decoder and the terminal it returns (moved into `self.alloc` immediately on
        // commit, or dropped by `restore_snapshot_with` only after both are freed on failure).
        GhosttyError::check("ghostty_snapshot_decoder_new", unsafe {
            sys::ghostty_snapshot_decoder_new(alloc.as_ptr(), &raw mut decoder, reader)
        })?;
        let image_limit: u64 = if self.allow_images { SESSION_IMAGE_STORAGE_BYTES } else { 0 };
        let continuation_cap: usize = CONTINUATION_MAX_BYTES;
        let retain_continuation = true;
        let compress_history = true;
        let opts: [(sys::SnapshotDecoderOption::Type, *const core::ffi::c_void); 4] = [
            (sys::SnapshotDecoderOption::KITTY_IMAGE_STORAGE_LIMIT, (&raw const image_limit).cast()),
            (sys::SnapshotDecoderOption::MAX_CONTINUATION_BYTES, (&raw const continuation_cap).cast()),
            (sys::SnapshotDecoderOption::RETAIN_CONTINUATION, (&raw const retain_continuation).cast()),
            (sys::SnapshotDecoderOption::COMPRESS_HISTORY, (&raw const compress_history).cast()),
        ];
        // SAFETY: option pointer types match `libghostty-vt` `SnapshotDecoderOption` contracts.
        let mut set_res = sys::Result::SUCCESS;
        for (opt, ptr) in opts {
            // SAFETY: `decoder` is live and `ptr` points to the exact option type.
            set_res = unsafe { sys::ghostty_snapshot_decoder_set(decoder, opt, ptr) };
            if set_res != sys::Result::SUCCESS {
                break;
            }
        }
        if let Err(e) = GhosttyError::check("ghostty_snapshot_decoder_set", set_res) {
            // SAFETY: freeing decoder on setup failure.
            unsafe { sys::ghostty_snapshot_decoder_free(decoder) };
            return Err(e);
        }
        let mut new_handle: sys::Terminal = std::ptr::null_mut();
        // SAFETY: `decoder` is live and `new_handle` is a valid out-pointer.
        let ready_res = unsafe { sys::ghostty_snapshot_decoder_ready(decoder, &raw mut new_handle) };
        if let Err(e) = GhosttyError::check("ghostty_snapshot_decoder_ready", ready_res) {
            // SAFETY: freeing decoder on decode failure.
            unsafe { sys::ghostty_snapshot_decoder_free(decoder) };
            return Err(e);
        }
        if new_handle.is_null() {
            // SAFETY: freeing decoder on null handle error.
            unsafe { sys::ghostty_snapshot_decoder_free(decoder) };
            return Err(GhosttyError { call: "ghostty_snapshot_decoder_ready", code: sys::Result::OUT_OF_MEMORY });
        }
        // Validate grid geometry and declared Kitty image counts immediately after READY BEFORE
        // decoding history/image records (`Audit-10 #1`).
        let Some(new_size) = read_u16(new_handle, sys::TerminalData::COLS)
            .zip(read_u16(new_handle, sys::TerminalData::ROWS))
            .and_then(|(c, r)| GridSize::new(c, r))
        else {
            // SAFETY: freeing both decoder and handle on invalid grid dimensions.
            unsafe {
                sys::ghostty_snapshot_decoder_free(decoder);
                sys::ghostty_terminal_free(new_handle);
            }
            return Err(GhosttyError { call: "restore_snapshot(grid_size)", code: sys::Result::INVALID_VALUE });
        };
        // SAFETY: `decoder` is live after READY until freed below.
        let (primary_imgs, alt_imgs) = match unsafe { read_decoder_u32(decoder, DecoderU32Key::KittyImagesPrimary) }
            // SAFETY: `decoder` remains live after the primary query above.
            .and_then(|p| unsafe { read_decoder_u32(decoder, DecoderU32Key::KittyImagesAlternate) }.map(|a| (p, a)))
        {
            Ok(counts) => counts,
            Err(err) => {
                // SAFETY: freeing both decoder and handle on decoder query failure.
                unsafe {
                    sys::ghostty_snapshot_decoder_free(decoder);
                    sys::ghostty_terminal_free(new_handle);
                }
                return Err(err);
            }
        };
        let max_restored = self.max_stored_images.saturating_add(16).min(MAX_TRAILER_STORED_IDS);
        if usize::try_from(primary_imgs).unwrap_or(usize::MAX) > max_restored
            || usize::try_from(alt_imgs).unwrap_or(usize::MAX) > max_restored
        {
            // SAFETY: freeing both decoder and handle on excessive Kitty image count.
            unsafe {
                sys::ghostty_snapshot_decoder_free(decoder);
                sys::ghostty_terminal_free(new_handle);
            }
            return Err(GhosttyError { call: "restore_snapshot(kitty_images)", code: sys::Result::INVALID_VALUE });
        }

        // SAFETY: decode all remaining history/image records while both `decoder` and `new_handle` are live.
        let mut finished = false;
        let mut decode_err: Option<GhosttyError> = None;
        let base_imgs = [primary_imgs, alt_imgs];
        let mut extra_frames = [0u32; 2];
        for _ in 0..=snapshot.len() {
            // SAFETY: `decoder` and the `new_handle` it restores into are both live until the free below.
            let next_res = unsafe { sys::ghostty_snapshot_decoder_next(decoder) };
            if next_res == sys::Result::NO_VALUE {
                finished = true;
                break;
            }
            if next_res != sys::Result::SUCCESS {
                decode_err = Some(GhosttyError { call: "ghostty_snapshot_decoder_next", code: next_res });
                break;
            }
            let mut kind: sys::SnapshotDecoderProgressKind::Type = 0;
            // SAFETY: `decoder` just returned `SUCCESS`; `kind` is initialized to `0` (`HEADER`)
            // and is a valid out-pointer for `PROGRESS_KIND`.
            let _ = unsafe {
                sys::ghostty_snapshot_decoder_get(
                    decoder,
                    sys::SnapshotDecoderData::PROGRESS_KIND,
                    (&raw mut kind).cast(),
                )
            };
            if kind == sys::SnapshotDecoderProgressKind::IMAGE {
                let mut frame: u32 = 0;
                let mut screen: sys::TerminalScreen::Type = 0;
                // SAFETY: `PROGRESS_KIND == IMAGE` guarantees `PROGRESS_IMAGE_FRAME` and `PROGRESS_SCREEN` are valid.
                let (frame_res, scr_res) = unsafe {
                    (
                        sys::ghostty_snapshot_decoder_get(
                            decoder,
                            sys::SnapshotDecoderData::PROGRESS_IMAGE_FRAME,
                            (&raw mut frame).cast(),
                        ),
                        sys::ghostty_snapshot_decoder_get(
                            decoder,
                            sys::SnapshotDecoderData::PROGRESS_SCREEN,
                            (&raw mut screen).cast(),
                        ),
                    )
                };
                if frame_res == sys::Result::SUCCESS && scr_res == sys::Result::SUCCESS && frame >= 2 {
                    let idx = usize::from(screen == sys::TerminalScreen::ALTERNATE);
                    extra_frames[idx] = extra_frames[idx].saturating_add(1);
                    if usize::try_from(base_imgs[idx].saturating_add(extra_frames[idx])).unwrap_or(usize::MAX)
                        > max_restored
                    {
                        decode_err = Some(GhosttyError {
                            call: "restore_snapshot(kitty_image_frames)",
                            code: sys::Result::INVALID_VALUE,
                        });
                        break;
                    }
                }
            }
        }
        // SAFETY: decoder is no longer needed once all records are decoded or failed.
        unsafe { sys::ghostty_snapshot_decoder_free(decoder) };
        if let Err(err) = check_decode_loop_outcome(finished, decode_err) {
            // SAFETY: freeing decoded handle on corrupt/incomplete record failure without touching `self`.
            unsafe { sys::ghostty_terminal_free(new_handle) };
            return Err(err);
        }

        // Allocate `new_mark` BEFORE `configure_handle`/`resize` so any failure leaves `self` and
        // `self.callbacks` completely untouched.
        let new_mark = match track_active_top(new_handle) {
            Ok(m) => m,
            Err(e) => {
                // SAFETY: freeing decoded handle if mark creation fails.
                unsafe { sys::ghostty_terminal_free(new_handle) };
                return Err(e);
            }
        };

        // Configure `new_handle` BEFORE swapping so any error leaves `self` completely intact!
        if let Err(e) = self.configure_handle(new_handle, true) {
            // SAFETY: freeing mark strictly before its owning decoded handle on settings failure.
            unsafe {
                sys::ghostty_tracked_grid_ref_free(new_mark);
                sys::ghostty_terminal_free(new_handle);
            }
            return Err(e);
        }
        let prev_sync = crate::input::query_mode(new_handle, super::SYNC_OUTPUT_MODE);
        // SAFETY: `new_handle` is live; restores pixel cell geometry without changing grid cols/rows.
        let _ = unsafe {
            sys::ghostty_terminal_resize(
                new_handle,
                new_size.cols.get(),
                new_size.rows.get(),
                u32::from(self.cell_px.width),
                u32::from(self.cell_px.height),
            )
        };
        if prev_sync {
            crate::input::set_mode(new_handle, super::SYNC_OUTPUT_MODE, true);
        }

        Ok((
            new_handle,
            new_mark,
            new_size,
            trailer,
            [primary_imgs.saturating_add(extra_frames[0]), alt_imgs.saturating_add(extra_frames[1])],
        ))
    }

    pub(super) fn configure_handle(&self, handle: sys::Terminal, preserve_blink: bool) -> Result<(), GhosttyError> {
        let cb_ptr: *mut CallbackState = self.callbacks.as_ptr();
        // SAFETY: `USERDATA` stores `cb_ptr` from `CallbackBox` (never `Box<T>` `noalias`), valid
        // until after `handle` is freed in `Drop`.
        GhosttyError::check("ghostty_terminal_set(USERDATA)", unsafe {
            sys::ghostty_terminal_set(handle, sys::TerminalOption::USERDATA, cb_ptr.cast())
        })?;

        for (opt, func, name) in [
            (sys::TerminalOption::WRITE_PTY, cb_write_pty as *const std::ffi::c_void, "WRITE_PTY"),
            (sys::TerminalOption::SEMANTIC_PROMPT, cb_semantic_prompt as *const std::ffi::c_void, "SEMANTIC_PROMPT"),
            (sys::TerminalOption::PWD_CHANGED, cb_pwd_changed as *const std::ffi::c_void, "PWD_CHANGED"),
            (sys::TerminalOption::SIZE, cb_size as *const std::ffi::c_void, "SIZE"),
            (sys::TerminalOption::RENDER_HOLD, cb_render_hold as *const std::ffi::c_void, "RENDER_HOLD"),
            (sys::TerminalOption::TITLE_CHANGED, cb_title_changed as *const std::ffi::c_void, "TITLE_CHANGED"),
            (sys::TerminalOption::BELL, cb_bell as *const std::ffi::c_void, "BELL"),
            (sys::TerminalOption::CLIPBOARD_WRITE, cb_clipboard_write as *const std::ffi::c_void, "CLIPBOARD_WRITE"),
            (
                sys::TerminalOption::DESKTOP_NOTIFICATION,
                cb_notification as *const std::ffi::c_void,
                "DESKTOP_NOTIFICATION",
            ),
            (sys::TerminalOption::PROGRESS_REPORT, cb_progress as *const std::ffi::c_void, "PROGRESS_REPORT"),
            (sys::TerminalOption::PROGRAM_STATUS, cb_program_status as *const std::ffi::c_void, "PROGRAM_STATUS"),
            (sys::TerminalOption::UNKNOWN_SEQUENCE, cb_unknown_sequence as *const std::ffi::c_void, "UNKNOWN_SEQUENCE"),
            (sys::TerminalOption::RESET, cb_reset as *const std::ffi::c_void, "RESET"),
        ] {
            // SAFETY: each callback matches the exact `extern "C"` signature for its `TerminalOption`.
            GhosttyError::check(name, unsafe { sys::ghostty_terminal_set(handle, opt, func) })?;
        }

        let sb_lines = self.scrollback_lines_limit.min(apack_proto::MAX_SCROLLBACK_LINES as usize);
        let sb_bytes = crate::SCROLLBACK_MAX_BYTES;
        let unknown_cap = UNKNOWN_OSC_MAX_BYTES;
        let clipboard_cap = MAX_STRING_BYTES;
        let continuation_cap = CONTINUATION_MAX_BYTES;
        let image_limit: u64 = if self.allow_images { SESSION_IMAGE_STORAGE_BYTES } else { 0 };
        let no_files = false;
        let term_name = sys::String::from(self.terminfo_name.as_str());

        // SAFETY: each option pointer matches the documented C type (`size_t*`, `uint64_t*`, `bool*`, `NULL`, `GhosttyString*`).
        unsafe {
            GhosttyError::check(
                "SCROLLBACK_MAX_LINES",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::SCROLLBACK_MAX_LINES,
                    (&raw const sb_lines).cast(),
                ),
            )?;
            GhosttyError::check(
                "SCROLLBACK_MAX_BYTES",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::SCROLLBACK_MAX_BYTES,
                    (&raw const sb_bytes).cast(),
                ),
            )?;
            GhosttyError::check(
                "UNKNOWN_MAX_BYTES",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::UNKNOWN_MAX_BYTES,
                    (&raw const unknown_cap).cast(),
                ),
            )?;
            GhosttyError::check(
                "CLIPBOARD_WRITE_MAX_BYTES",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::CLIPBOARD_WRITE_MAX_BYTES,
                    (&raw const clipboard_cap).cast(),
                ),
            )?;
            GhosttyError::check(
                "CONTINUATION_MAX_BYTES",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::CONTINUATION_MAX_BYTES,
                    (&raw const continuation_cap).cast(),
                ),
            )?;
            GhosttyError::check(
                "KITTY_IMAGE_STORAGE_LIMIT",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::KITTY_IMAGE_STORAGE_LIMIT,
                    (&raw const image_limit).cast(),
                ),
            )?;
            // Hostile-PTY security invariant: VT core NEVER opens files, temp files, or shared memory!
            GhosttyError::check(
                "KITTY_IMAGE_MEDIUM_FILE",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::KITTY_IMAGE_MEDIUM_FILE,
                    (&raw const no_files).cast(),
                ),
            )?;
            GhosttyError::check(
                "KITTY_IMAGE_MEDIUM_TEMP_FILE",
                sys::ghostty_terminal_set(handle, sys::TerminalOption::KITTY_IMAGE_MEDIUM_TEMP_FILE, std::ptr::null()),
            )?;
            GhosttyError::check(
                "KITTY_IMAGE_MEDIUM_SHARED_MEM",
                sys::ghostty_terminal_set(
                    handle,
                    sys::TerminalOption::KITTY_IMAGE_MEDIUM_SHARED_MEM,
                    (&raw const no_files).cast(),
                ),
            )?;
            GhosttyError::check(
                "TERMINFO_NAME",
                sys::ghostty_terminal_set(handle, sys::TerminalOption::TERMINFO_NAME, (&raw const term_name).cast()),
            )?;
        }

        if let Some((shape, blinking)) = self.cursor_defaults {
            if preserve_blink {
                let prev_blink = query_mode(handle, CURSOR_BLINK_MODE);
                apply_cursor_defaults(handle, shape, blinking);
                crate::input::set_mode(handle, CURSOR_BLINK_MODE, prev_blink);
            } else {
                apply_cursor_defaults(handle, shape, blinking);
            }
        }
        Ok(())
    }
}

/// Validates that the snapshot decode loop exited cleanly with `NO_VALUE` and zero errors.
pub(crate) fn check_decode_loop_outcome(finished: bool, decode_err: Option<GhosttyError>) -> Result<(), GhosttyError> {
    if let Some(err) = decode_err {
        return Err(err);
    }
    if !finished {
        return Err(GhosttyError { call: "ghostty_snapshot_decoder_next", code: sys::Result::INVALID_VALUE });
    }
    Ok(())
}

/// Computes the byte offset of the end of the last complete record in a `libghostty-vt` snapshot.
#[cfg(test)]
pub(crate) fn last_snapshot_record_end(snapshot: &[u8]) -> usize {
    const RECORD_HEAD: usize = 10;
    let mut at = 10.min(snapshot.len());
    while let Some(head) = snapshot.get(at..at + RECORD_HEAD) {
        let len = u32::from_le_bytes([head[2], head[3], head[4], head[5]]) as usize;
        match RECORD_HEAD.checked_add(len).and_then(|step| at.checked_add(step)) {
            Some(next) if next <= snapshot.len() => at = next,
            _ => break,
        }
    }
    at
}
