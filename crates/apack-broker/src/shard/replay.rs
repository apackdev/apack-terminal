//! WAL keyframe capture, image-blob persistence/hydration, and transactional VT replay helpers.

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use apack_core::marks::MarksMode;
use apack_core::session::{Replay, ReplayFinish, ReplayRecord, RestoreKeyframe, SessionEffect, SessionMachine};
use apack_core::time::WallMs;
use apack_core::vt::VtEngine;
use apack_proto::types::{CellPx, GridSize, ImageEncoding, MarksKey, PackedRow, ResizePolicy, SessionId};
use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine, GhosttyError, ImageStore};
use apack_wal::{
    EngineCheckpoint, KeyframeV2, MAX_ENGINE_SNAPSHOT_BYTES, MAX_KEYFRAME_HISTORY_ROWS, MAX_KEYFRAME_UNCOMPRESSED,
    MAX_RECORD_PAYLOAD, RecordingRegistry, SeekSlice, TimedRecord, VisualKeyframe, WalHandle, WalReader, WalReaper,
    WalRecord,
};

use crate::{now_unix_ms, now_wall_ms};

use super::LiveSession;

/// Detaches a permanently failed [`WalHandle`] off-shard via `wal_reaper` so hot-shard output
/// turns never spin locking `ImageStore` or capturing keyframes for a dead recorder.
pub(super) fn detach_failed_wal(sess: &mut LiveSession, wal_reaper: &WalReaper) -> bool {
    if !sess.wal.as_ref().is_some_and(WalHandle::is_failed) {
        return false;
    }
    if let Some(wal) = sess.wal.take() {
        wal_reaper.close_async(wal);
    }
    sess.wal_has_segment = false;
    sess.pending_wal_rollover = false;
    sess.wal_written_blobs.clear();
    sess.wal_blob_retry_needed = false;
    true
}

/// Returns `true` when `len` falls within WAL's valid blob file bounds (`1..=max_blob_bytes`).
pub(crate) fn is_wal_persistable_blob_under(len: usize, max_blob_bytes: u64) -> bool {
    len > 0 && (len as u64) <= max_blob_bytes
}

/// Persists any newly created image blobs (direct + virtual `U=1`) referenced by `sess.machine`
/// into `sess.wal` (`<dir>/blobs/`), rehydrating from `GhosttyEngine` on `ImageStore` eviction
/// and retrying automatically if `WalWorker` is transiently backlogged.
pub(super) fn sync_wal_image_blobs(
    sess: &mut LiveSession,
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
) {
    sync_wal_image_blobs_with(sess, image_store, wal_reaper, apack_wal::MAX_BLOB_FILE_BYTES, |wal, enc, bytes| {
        wal.write_blob(enc, bytes)
    });
}

fn load_wal_blob_payload(
    sess: &mut LiveSession,
    blob: apack_proto::types::BlobHash,
    image_store: &Arc<Mutex<ImageStore>>,
    max_blob_bytes: u64,
) -> Option<(apack_proto::types::ImageEncoding, Vec<u8>)> {
    let loaded = {
        let mut store = image_store.lock().unwrap_or_else(|e| e.into_inner());
        store.get_blob(blob)
    }
    .or_else(|| {
        sess.machine.vt_mut().rehydrate_image_blob(blob);
        let mut store = image_store.lock().unwrap_or_else(|e| e.into_inner());
        store.get_blob(blob)
    });
    loaded.filter(|(_, bytes)| is_wal_persistable_blob_under(bytes.len(), max_blob_bytes))
}

/// Persists every blob in `blobs` that is not currently recorded in `sess.wal_written_blobs`,
/// returning `true` iff every persistable blob was accepted by `write_blob`. A blob larger than
/// `max_blob_bytes` or than the recording keeps ([`WalHandle::max_blob_bytes`]) is never written.
fn persist_wal_blob_set(
    sess: &mut LiveSession,
    blobs: &[apack_proto::types::BlobHash],
    image_store: &Arc<Mutex<ImageStore>>,
    max_blob_bytes: u64,
    write_blob: &mut impl FnMut(&WalHandle, apack_proto::types::ImageEncoding, Vec<u8>) -> bool,
) -> bool {
    let Some(wal) = &sess.wal else {
        return true;
    };
    let max_blob_bytes = max_blob_bytes.min(wal.max_blob_bytes());
    let mut all_persisted = true;
    for &blob in blobs {
        if sess.wal_written_blobs.contains_key(&blob) {
            continue;
        }
        match load_wal_blob_payload(sess, blob, image_store, max_blob_bytes) {
            Some((encoding, bytes)) => {
                if let Some(wal) = &sess.wal
                    && write_blob(wal, encoding, bytes)
                {
                    let seq = wal.blob_write_seq();
                    sess.wal_written_blobs.insert(blob, seq);
                } else {
                    all_persisted = false;
                }
            }
            // Permanently unpersistable (evicted without rehydration, empty, or larger than the
            // recording keeps): record as skipped (`seq = 0`) so `wal_images_gen` advances and
            // rollover/seal never wedge in a 50 Hz clone/lock spin.
            None => {
                sess.wal_written_blobs.insert(blob, 0);
            }
        }
    }
    all_persisted
}

fn collect_wal_blob_payloads(
    sess: &mut LiveSession,
    blobs: &std::collections::BTreeSet<apack_proto::types::BlobHash>,
    image_store: &Arc<Mutex<ImageStore>>,
    max_blob_bytes: u64,
    completed_seq: u64,
) -> (Vec<(apack_proto::types::ImageEncoding, Vec<u8>)>, Vec<apack_proto::types::BlobHash>) {
    let Some(wal) = &sess.wal else {
        return (Vec::new(), Vec::new());
    };
    let max_blob_bytes = max_blob_bytes.min(wal.max_blob_bytes());
    let mut payloads = Vec::new();
    let mut hashes = Vec::new();
    let mut total_bytes = 0u64;
    for &blob in blobs {
        // Only skip a blob when `WalWorker` has already finished its enqueued write (`seq <= completed_seq`)
        // without refusing it, or it was permanently unpersistable (`seq == 0`). Unconfirmed in-flight
        // writes (`seq > completed_seq`) are bundled so a same-turn rollover/close cannot race with
        // `LIVE_BLOB_REFUSAL` against the outgoing segment (`Round-3 #3`).
        if sess.wal_written_blobs.get(&blob).is_some_and(|&seq| seq <= completed_seq) {
            continue;
        }
        match load_wal_blob_payload(sess, blob, image_store, max_blob_bytes) {
            Some((enc, bytes)) => {
                let len = bytes.len() as u64;
                if total_bytes.saturating_add(len) > max_blob_bytes {
                    continue;
                }
                total_bytes = total_bytes.saturating_add(len);
                payloads.push((enc, bytes));
                hashes.push(blob);
            }
            None => {
                sess.wal_written_blobs.insert(blob, 0);
            }
        }
    }
    (payloads, hashes)
}

fn drain_refused_wal_blobs(sess: &mut LiveSession) {
    let Some(wal) = &sess.wal else {
        return;
    };
    match wal.take_refused_live_blobs() {
        apack_wal::RefusedLiveBlobs::Hashes(hashes) => {
            for hash in hashes {
                sess.wal_written_blobs.remove(&hash);
            }
        }
        apack_wal::RefusedLiveBlobs::Overflowed => {
            sess.wal_written_blobs.clear();
        }
    }
}

/// Single live-WAL persistence gate: detaches any failed WAL and refuses both segment rollover and
/// image-blob syncing whenever no WAL is attached or a replay is still in flight.
fn ready_for_live_wal_io(sess: &mut LiveSession, wal_reaper: &WalReaper) -> bool {
    !detach_failed_wal(sess, wal_reaper) && sess.wal.is_some() && sess.replay.is_none()
}

pub(crate) fn sync_wal_image_blobs_with(
    sess: &mut LiveSession,
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
    max_blob_bytes: u64,
    mut write_blob: impl FnMut(&WalHandle, apack_proto::types::ImageEncoding, Vec<u8>) -> bool,
) {
    if !ready_for_live_wal_io(sess, wal_reaper) {
        return;
    }
    // Read `headroom_freed` BEFORE draining `refused_live_blobs` (matching the worker's
    // release-acquire store order: refuse blob -> free headroom) so a race cannot consume
    // `headroom_freed` while the refused hash is still absent from `wal_written_blobs` (`L4`).
    let headroom_freed = sess.wal.as_ref().is_some_and(WalHandle::take_live_blob_headroom_freed);
    drain_refused_wal_blobs(sess);
    let cur_gen = sess.machine.vt().generations().images;
    if cur_gen == sess.wal_images_gen && !headroom_freed && !sess.wal_blob_retry_needed {
        return;
    }
    let blobs = sess.machine.vt().active_image_blobs();
    // Notify the writer of the new live set BEFORE writing replacement blobs so departing blobs
    // are evicted from `pending_blobs` first and do not crowd out incoming blobs near `live_blob_cap`.
    if cur_gen != sess.wal_images_gen
        && let Some(wal) = &sess.wal
        && !wal.set_live_blobs(blobs.iter().copied())
    {
        sess.wal_blob_retry_needed = true;
        return;
    }
    let all_persisted = persist_wal_blob_set(sess, &blobs, image_store, max_blob_bytes, &mut write_blob);
    let active: HashSet<_> = blobs.into_iter().collect();
    sess.wal_written_blobs.retain(|h, _| active.contains(h));
    sess.wal_blob_retry_needed = !all_persisted;
    if all_persisted {
        sess.wal_images_gen = cur_gen;
    }
}

/// Checks for pending WAL rollover and starts a fresh keyframe segment once the VT is at ground
/// and all image blobs referenced by the keyframe are bundled for atomic post-seal persistence.
pub(super) fn maybe_rollover_wal(
    sess: &mut LiveSession,
    now_ms: u64,
    at_ground: bool,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
) {
    maybe_rollover_wal_with(
        sess,
        now_ms,
        at_ground,
        abi_hash,
        image_store,
        wal_reaper,
        WalHandle::can_accept_segment,
        capture_keyframe,
    );
}

/// Runs `maybe_rollover_wal` followed by `sync_wal_image_blobs` in canonical order so any pending
/// or threshold-triggered segment rollover bundles unconfirmed keyframe blobs in a single queue
/// charge first, and `sync_wal_image_blobs` becomes an `O(1)` no-op when all active blobs were
/// covered (or immediately persists any remaining virtual `U=1`, alt-screen, or `> 16 MiB` blobs).
pub(super) fn flush_wal_rollover_and_blobs(
    sess: &mut LiveSession,
    now_ms: u64,
    at_ground: bool,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
) {
    maybe_rollover_wal(sess, now_ms, at_ground, abi_hash, image_store, wal_reaper);
    sync_wal_image_blobs(sess, image_store, wal_reaper);
}

fn reconcile_post_rollover_blobs(
    sess: &mut LiveSession,
    seq: u64,
    missing_hashes: Vec<apack_proto::types::BlobHash>,
    kf_refs: &std::collections::BTreeSet<apack_proto::types::BlobHash>,
) {
    // `start_segment_with_blobs` writes `missing_blobs` after sealing the previous active segment
    // and sweeps any blob absent from retained keyframes' `referenced_blobs()`.
    for h in missing_hashes {
        sess.wal_written_blobs.insert(h, seq);
    }
    sess.wal_written_blobs.retain(|h, _| kf_refs.contains(h));
    if sess.machine.vt().active_image_blobs().iter().all(|h| sess.wal_written_blobs.contains_key(h)) {
        sess.wal_images_gen = sess.machine.vt().generations().images;
        sess.wal_blob_retry_needed = false;
    } else {
        sess.wal_blob_retry_needed = true;
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn maybe_rollover_wal_with(
    sess: &mut LiveSession,
    now_ms: u64,
    at_ground: bool,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
    mut can_accept: impl FnMut(&WalHandle) -> bool,
    capture: impl FnOnce(&SessionMachine<GhosttyEngine>, &[u8; 32]) -> KeyframeV2,
) {
    // Refuse rollover on failed/missing WAL or while a replay is still in flight (a keyframe of a
    // replay part way would record a screen the session never showed).
    if !ready_for_live_wal_io(sess, wal_reaper) {
        return;
    }
    // Leave the hint armed through capture and backpressure. Only admitting the
    // keyframe closes this request, so earlier writes cannot wake the shard again.
    if sess.wal.as_ref().is_some_and(WalHandle::rollover_needed) {
        sess.pending_wal_rollover = true;
    }
    if !at_ground || !sess.pending_wal_rollover {
        return;
    }
    // Load `completed_blob_seq` BEFORE draining `refused_live_blobs` (matching the worker's
    // Release order: record refusal -> store `completed_blob_seq`) so any blob with
    // `seq <= completed` that was refused is guaranteed to be removed from `wal_written_blobs`.
    let completed = sess.wal.as_ref().map_or(0, WalHandle::completed_blob_seq);
    drain_refused_wal_blobs(sess);
    if !sess.wal.as_ref().is_some_and(&mut can_accept) {
        return;
    }
    // `capture` populates `kf.referenced_blobs()` (syncing any newly placed images into
    // `ImageStore`), and `start_segment_with_blobs` bundles every unconfirmed referenced blob
    // atomically in a single queue charge without double-charging `queued_bytes` via a separate
    // pre-rollover `sync_wal_image_blobs`.
    let kf = capture(&sess.machine, abi_hash);
    let kf_refs = kf.referenced_blobs();
    let (missing_blobs, missing_hashes) =
        collect_wal_blob_payloads(sess, &kf_refs, image_store, apack_wal::MAX_BLOB_FILE_BYTES, completed);
    if let Some(wal) = &sess.wal
        && wal.start_segment_with_blobs(now_ms, kf, missing_blobs)
    {
        let seq = wal.blob_write_seq();
        sess.wal_has_segment = true;
        sess.pending_wal_rollover = false;
        reconcile_post_rollover_blobs(sess, seq, missing_hashes, &kf_refs);
    }
}

/// Non-blockingly finalizes and detaches a session's [`WalHandle`] on exit/teardown:
/// 1. If a rollover keyframe (e.g. from a shed `> 16 MiB` `t=f`/`t=s` image or deferred initial
///    segment) is pending, commits one terminal keyframe via `start_segment_on_close_with_blobs`
///    bundling any unconfirmed or backpressure-deferred referenced blobs in a single queue charge.
/// 2. Syncs any remaining live image blobs not covered by the closing keyframe.
/// 3. Seals the active segment if there is one (sealing none is a no-op), whether or not that
///    keyframe could be committed.
/// 4. Hands the worker thread to `wal_reaper` without blocking the shard thread.
pub(super) fn close_session_wal(
    sess: &mut LiveSession,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
) {
    close_session_wal_with(sess, abi_hash, image_store, wal_reaper, |wal, enc, bytes| wal.write_blob(enc, bytes));
}

pub(crate) fn close_session_wal_with(
    sess: &mut LiveSession,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    wal_reaper: &WalReaper,
    mut write_blob: impl FnMut(&WalHandle, apack_proto::types::ImageEncoding, Vec<u8>) -> bool,
) {
    if sess.wal.as_ref().is_some_and(WalHandle::rollover_needed) {
        sess.pending_wal_rollover = true;
    }
    if sess.pending_wal_rollover && sess.replay.is_none() && !detach_failed_wal(sess, wal_reaper) && sess.wal.is_some()
    {
        let completed = sess.wal.as_ref().map_or(0, WalHandle::completed_blob_seq);
        drain_refused_wal_blobs(sess);
        let now_ms = now_unix_ms();
        let kf = capture_keyframe(&sess.machine, abi_hash);
        let kf_refs = kf.referenced_blobs();
        let (missing_blobs, missing_hashes) =
            collect_wal_blob_payloads(sess, &kf_refs, image_store, apack_wal::MAX_BLOB_FILE_BYTES, completed);
        if let Some(wal) = &sess.wal
            && wal.start_segment_on_close_with_blobs(now_ms, kf, missing_blobs)
        {
            let seq = wal.blob_write_seq();
            sess.wal_has_segment = true;
            sess.pending_wal_rollover = false;
            reconcile_post_rollover_blobs(sess, seq, missing_hashes, &kf_refs);
        }
    }
    sync_wal_image_blobs_with(sess, image_store, wal_reaper, apack_wal::MAX_BLOB_FILE_BYTES, &mut write_blob);
    if let Some(wal) = sess.wal.take() {
        let _ = wal.seal();
        wal_reaper.close_async(wal);
    }
    sess.wal_has_segment = false;
    sess.pending_wal_rollover = false;
    sess.wal_written_blobs.clear();
    sess.wal_blob_retry_needed = false;
}

/// Hard wire-byte budget for history rows extracted into a single WAL `VisualKeyframe` (`16 MiB`).
const MAX_KEYFRAME_HISTORY_BYTES: usize = 16 << 20;

/// Captures a dual-layer [`KeyframeV2`] (broker-owned [`VisualKeyframe`] + ABI-hashed Ghostty snapshot).
pub(crate) fn capture_keyframe(machine: &SessionMachine<GhosttyEngine>, abi_hash: &[u8; 32]) -> KeyframeV2 {
    let vt = machine.vt();
    let meta = vt.meta();
    let vp_indices: Vec<u16> = (0..meta.size.rows.get()).collect();
    let mut primary_rows = Vec::new();
    let mut alt_rows = Vec::new();
    if meta.modes.alt_screen {
        vt.extract_viewport_rows(&vp_indices, &mut alt_rows);
    } else {
        let hist_take = meta.scrollback_lines.min(MAX_KEYFRAME_HISTORY_ROWS as u64);
        if hist_take != 0 {
            let from_line = meta.first_active_line.saturating_sub(hist_take);
            vt.extract_history_rows(from_line, hist_take as u32, MAX_KEYFRAME_HISTORY_BYTES, &mut primary_rows);
        }
        vt.extract_viewport_rows(&vp_indices, &mut primary_rows);
    }

    let visual = VisualKeyframe {
        size: meta.size,
        cell_px: machine.current_cell_px(),
        active_alt_screen: meta.modes.alt_screen,
        cursor: meta.cursor,
        modes: meta.modes,
        palette: vt.palette_overrides(),
        primary_rows,
        alt_rows,
        images: vt.images(),
        marks_key: machine.marks_key(),
        marks_last_seq: machine.marks_last_seq(),
        marks_active_vouched_seq: machine.marks_active_vouched_seq(),
        marks_refused: machine.marks_refused(),
        last_cwd: machine.cwd().map(str::to_owned),
        commands: machine.commands(),
    };

    let engine = vt
        .export_snapshot(MAX_ENGINE_SNAPSHOT_BYTES)
        .ok()
        .map(|snapshot_bytes| EngineCheckpoint { engine_abi_hash: *abi_hash, snapshot_bytes });

    let mut kf = KeyframeV2 { visual, engine };
    kf.degrade_to_limits(MAX_KEYFRAME_UNCOMPRESSED, MAX_RECORD_PAYLOAD);
    kf
}

/// Loads every image blob referenced by `slice.keyframe` (direct placements AND virtual `U=1`
/// row pieces) from `<dir>/blobs/` into `image_store`.
pub(crate) fn hydrate_slice_blobs(reader: &WalReader, slice: &SeekSlice, image_store: &Arc<Mutex<ImageStore>>) {
    for blob in slice.keyframe.referenced_blobs() {
        let already = {
            let mut store = image_store.lock().unwrap_or_else(|e| e.into_inner());
            store.touch(blob)
        };
        if !already && let Ok(bytes) = reader.read_blob(blob, ImageEncoding::Png) {
            let mut store = image_store.lock().unwrap_or_else(|e| e.into_inner());
            let _ = store.insert_encoded(ImageEncoding::Png, bytes);
        }
    }
}

/// Reads the moment `target_ms` of `reader`'s recording and loads its keyframe's blobs into
/// `image_store` while its segment is pinned, then releases the pin: a rewound session keeps its
/// reader, which pins nothing, so a recording still being written goes on evicting. Returns the
/// slice and the moment it landed on, which is later than `target_ms` when that moment has been
/// evicted since the recording was indexed (the oldest keyframe left). `None` once nothing is left.
pub(crate) fn read_moment(
    reader: &WalReader,
    target_ms: u64,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<Option<(SeekSlice, u64)>, apack_wal::WalError> {
    let Some(pinned) = reader.pin_moment(target_ms)? else {
        return Ok(None);
    };
    hydrate_slice_blobs(reader, &pinned, image_store);
    let slice = pinned.into_slice();
    let landed = target_ms.max(slice.keyframe_at_ms);
    Ok(Some((slice, landed)))
}

/// Reconstructs sanitized printable text for a [`PackedRow`], stripping all C0 (`< 0x20`, `0x7F`)
/// and C1 (`U+0080..=U+009F`) control characters, clamping column offsets to `cols`, skipping
/// overlapping/out-of-order runs, and bounding total scanned + emitted bytes by `max_bytes`.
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
        for _ in 0..pad {
            out.push(' ');
        }
        cur_col = run.col_start;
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
    (out, if had_any_control { 0 } else { cur_col })
}

fn feed_primary_visual_rows(engine: &mut GhosttyEngine, rows: &[PackedRow], cols: u16) {
    let mut events = Vec::new();
    let mut prev_wrapped_full = false;
    for (idx, row) in rows.iter().enumerate() {
        if idx > 0 && !prev_wrapped_full {
            events.clear();
            engine.feed(b"\r\n", &mut events);
        }
        let (clean, end_col) = reconstruct_visual_row(row, cols, apack_proto::MAX_PACKED_ROW_TEXT_BYTES);
        if !clean.is_empty() {
            events.clear();
            engine.feed(clean.as_bytes(), &mut events);
        }
        prev_wrapped_full = (row.flags & PackedRow::FLAG_WRAPPED) != 0 && end_col >= cols;
    }
}

fn feed_alt_visual_rows(engine: &mut GhosttyEngine, rows: &[PackedRow], cols: u16, max_rows: u16) {
    let mut events = Vec::new();
    // Disable DECAWM auto-wrap so wide chars or crafted overlong runs on the bottom alt row
    // can never wrap and scroll earlier alt-screen rows off screen.
    engine.feed(b"\x1b[?7l", &mut events);
    for (idx, row) in rows.iter().take(usize::from(max_rows)).enumerate() {
        let (clean, _) = reconstruct_visual_row(row, cols, apack_proto::MAX_PACKED_ROW_TEXT_BYTES);
        if !clean.is_empty() {
            let pos = format!("\x1b[{};1H", idx + 1);
            events.clear();
            engine.feed(pos.as_bytes(), &mut events);
            events.clear();
            engine.feed(clean.as_bytes(), &mut events);
        }
    }
    events.clear();
    engine.feed(b"\x1b[?7h", &mut events);
}

/// Reconstructs visible primary/alt screen text and cursor position safely when the `libghostty-vt`
/// binary snapshot ABI hash is absent or incompatible.
pub(crate) fn apply_visual_fallback(engine: &mut GhosttyEngine, visual: &VisualKeyframe) {
    let mut events = Vec::new();
    engine.resize(visual.size, visual.cell_px, &mut events);
    feed_primary_visual_rows(engine, &visual.primary_rows, visual.size.cols.get());
    if visual.active_alt_screen {
        events.clear();
        engine.feed(b"\x1b[?1049h", &mut events);
        feed_alt_visual_rows(engine, &visual.alt_rows, visual.size.cols.get(), visual.size.rows.get());
    }
    let move_cursor = format!("\x1b[{};{}H", visual.cursor.row.saturating_add(1), visual.cursor.col.saturating_add(1));
    events.clear();
    engine.feed(move_cursor.as_bytes(), &mut events);
}

pub(crate) fn build_keyframe_engine(
    slice: &SeekSlice,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    scrollback_lines: usize,
) -> Result<GhosttyEngine, GhosttyError> {
    let mut vt_cfg = GhosttyConfig::new(slice.keyframe.visual.size);
    vt_cfg.cell_px = slice.keyframe.visual.cell_px;
    vt_cfg.scrollback_lines = scrollback_lines;
    vt_cfg.image_store = Some(Arc::clone(image_store));
    let mut engine = GhosttyEngine::new(vt_cfg)?;
    let restored_lossless = slice
        .keyframe
        .engine_snapshot_if_compatible(abi_hash)
        .is_some_and(|snap| engine.restore_snapshot(snap).is_ok());
    if !restored_lossless {
        apply_visual_fallback(&mut engine, &slice.keyframe.visual);
    }
    Ok(engine)
}

fn restore_keyframe(visual: &VisualKeyframe) -> RestoreKeyframe {
    RestoreKeyframe {
        cell_px: visual.cell_px,
        marks_mode: visual.marks_key.map_or(MarksMode::Claimed, MarksMode::Keyed),
        marks_last_seq: visual.marks_last_seq,
        marks_active_vouched_seq: visual.marks_active_vouched_seq,
        marks_refused: visual.marks_refused,
        last_cwd: visual.last_cwd.clone(),
        commands: visual.commands.clone(),
    }
}

/// Replays `slice` into `machine` in one go, however long that takes: what the shard does a slice at
/// a time ([`PendingReplay`]), kept for checks that compare against it.
#[cfg(test)]
pub(crate) fn restore_machine_from_slice(
    machine: &mut SessionMachine<GhosttyEngine>,
    fresh_engine: GhosttyEngine,
    slice: &SeekSlice,
    trailing_resize: Option<(GridSize, CellPx)>,
    emit_status_events: bool,
    effects: &mut Vec<SessionEffect>,
) {
    let restore_kf = restore_keyframe(&slice.keyframe.visual);
    let replay = machine.restore_replaying(fresh_engine, restore_kf, emit_status_events, effects);
    for timed in &slice.tail_records {
        match &timed.record {
            WalRecord::Output(bytes) => {
                machine.replay_record(&ReplayRecord::Output { at_ms: WallMs::from_millis(timed.at_ms), bytes });
            }
            WalRecord::Resize { size, cell_px } => {
                machine.replay_record(&ReplayRecord::Resize { size: *size, cell_px: *cell_px });
            }
            WalRecord::Marks { key, last_seq } => {
                machine.replay_record(&ReplayRecord::Marks { key: *key, last_seq: *last_seq });
            }
            WalRecord::Gap { .. } => {
                if !machine.vt().at_ground() {
                    let _ = machine.replay_output_with(WallMs::from_millis(timed.at_ms), |vt, events| {
                        vt.feed(&[0x18], events);
                        1
                    });
                }
            }
            WalRecord::Keyframe(_) => {}
        }
    }
    if let Some((size, cell_px)) = trailing_resize {
        machine.replay_record(&ReplayRecord::Resize { size, cell_px });
    }
    machine.finish_replay(replay, ReplayFinish::Historical, effects);
}

/// A recording replayed into a session a slice at a time within the session's VT budget
/// ([`feed_replay`]): what a recording holds can cost the VT engine far more than its bytes (a
/// `DECCOLM` storm), and a client chooses the recording, so a `Rewind`, `Seek` or
/// `Spawn { restore_from }` never holds the shard's thread more than one slice past the budget a
/// turn. Holds the records after the keyframe, how far they are fed, and what follows them.
pub(crate) struct PendingReplay {
    records: Vec<TimedRecord>,
    /// The record fed next, and how many of its bytes (an output record's) are fed already.
    next: usize,
    offset: usize,
    trailing_resize: Option<(GridSize, CellPx)>,
    progress: Replay,
    /// For a session restored into a new shell: the marks mode the shell takes up once replayed.
    then_live: Option<MarksMode>,
}

impl PendingReplay {
    /// Records fed whole, and bytes of the next one fed.
    #[cfg(test)]
    pub(crate) fn fed(&self) -> (usize, usize) {
        (self.next, self.offset)
    }
}

/// Starts replaying `slice` into a new rewound session's machine built on `fresh_engine`.
pub(super) fn replaying_machine(
    session_id: SessionId,
    fresh_engine: GhosttyEngine,
    slice: SeekSlice,
) -> (SessionMachine<GhosttyEngine>, PendingReplay) {
    let keyframe = restore_keyframe(&slice.keyframe.visual);
    let (machine, progress) =
        SessionMachine::replaying(session_id, fresh_engine, ResizePolicy::ExplicitOverride, keyframe);
    let replay = PendingReplay {
        records: slice.tail_records,
        next: 0,
        offset: 0,
        trailing_resize: None,
        progress,
        then_live: None,
    };
    (machine, replay)
}

/// Starts replaying `slice` into `machine`, replacing its engine with `fresh_engine` now.
pub(crate) fn replay_into(
    machine: &mut SessionMachine<GhosttyEngine>,
    fresh_engine: GhosttyEngine,
    slice: SeekSlice,
    trailing_resize: Option<(GridSize, CellPx)>,
    emit_status_events: bool,
    effects: &mut Vec<SessionEffect>,
) -> PendingReplay {
    let keyframe = restore_keyframe(&slice.keyframe.visual);
    let progress = machine.restore_replaying(fresh_engine, keyframe, emit_status_events, effects);
    PendingReplay { records: slice.tail_records, next: 0, offset: 0, trailing_resize, progress, then_live: None }
}

/// Feeds `sess`'s pending replay within its VT budget for `turn`, as its PTY output is fed (in
/// slices, the clock read between them): stops once the budget is spent, to go on next turn.
/// Returns `true` once the replay is over and finished on the machine (its trailing resize applied,
/// and a restored shell's marks mode taken up), and `false` while some is left, or if there was none.
pub(super) fn feed_replay(sess: &mut LiveSession, turn: u64, effects: &mut Vec<SessionEffect>) -> bool {
    let Some(mut pending) = sess.replay.take() else {
        return false;
    };
    let budget = &mut sess.vt_budget;
    let machine = &mut sess.machine;
    budget.enter(turn);
    let mut last = Instant::now();
    while !budget.exhausted(turn)
        && let Some(timed) = pending.records.get(pending.next)
    {
        match &timed.record {
            WalRecord::Output(bytes) => {
                let rest = &bytes[pending.offset..];
                if !rest.is_empty() {
                    let fed = machine.replay_output_with(WallMs::from_millis(timed.at_ms), |vt, events| {
                        let mut pace = |fed: usize| {
                            let at = Instant::now();
                            if fed != 0 {
                                budget.charge_slice(fed, at.saturating_duration_since(last));
                                last = at;
                            }
                            budget.allowance(turn)
                        };
                        vt.feed_paced(rest, false, events, &mut pace).0
                    });
                    pending.offset += fed;
                    // Not all of it was fed: the budget ran out, and the rest waits for a turn.
                    if pending.offset != bytes.len() {
                        continue;
                    }
                }
            }
            WalRecord::Resize { size, cell_px } => {
                machine.replay_record(&ReplayRecord::Resize { size: *size, cell_px: *cell_px });
            }
            WalRecord::Marks { key, last_seq } => {
                machine.replay_record(&ReplayRecord::Marks { key: *key, last_seq: *last_seq });
            }
            WalRecord::Gap { .. } => {
                if !machine.vt().at_ground() {
                    // An off-ground gap (e.g. a shed >16 MiB named-source image or NonGroundCap drop)
                    // can leave the replay VT inside an unclosed APC/OSC; CAN (0x18) returns it to
                    // ground so subsequent recorded output records are never swallowed (`Audit-10 #11`).
                    let _ = machine.replay_output_with(WallMs::from_millis(timed.at_ms), |vt, events| {
                        vt.feed(&[0x18], events);
                        1
                    });
                }
            }
            WalRecord::Keyframe(_) => {}
        }
        pending.next += 1;
        pending.offset = 0;
        // What a record costs outside the engine's slices (a resize's reflow) counts too.
        let at = Instant::now();
        budget.charge(at.saturating_duration_since(last));
        last = at;
    }
    if pending.next < pending.records.len() {
        sess.replay = Some(pending);
        return false;
    }
    finish_replay(sess, pending, effects);
    true
}

/// Finishes `pending` on `sess`'s machine with whatever of it has been fed (its trailing resize is
/// one reflow at most, like one slice).
fn finish_replay(sess: &mut LiveSession, pending: PendingReplay, effects: &mut Vec<SessionEffect>) {
    if let Some((size, cell_px)) = pending.trailing_resize {
        sess.machine.replay_record(&ReplayRecord::Resize { size, cell_px });
    }
    if pending.then_live.is_some() && !sess.machine.vt().at_ground() {
        // Return the restored VT to ground before attaching the live shell (including when a
        // replay is abandoned partway through) so an unclosed APC/OSC at the end of a recording
        // cannot swallow live shell output or stall segment 0 (`M5`). It is replay cleanup, not
        // shell output, so it is not recorded.
        sess.machine.vt_mut().feed(&[0x18], &mut Vec::new());
    }
    let finish = match pending.then_live {
        Some(mode) => ReplayFinish::Live { mode, now: now_wall_ms() },
        None => ReplayFinish::Historical,
    };
    sess.machine.finish_replay(pending.progress, finish, effects);
}

/// Ends `sess`'s pending replay where it is (a session being ended stops replaying), finishing it
/// on the machine with what has been fed (`finish_replay` grounds any interrupted escape sequence
/// before transitioning to live). Returns `false` if there was none.
pub(super) fn abandon_replay(sess: &mut LiveSession, effects: &mut Vec<SessionEffect>) -> bool {
    let Some(pending) = sess.replay.take() else {
        return false;
    };
    finish_replay(sess, pending, effects);
    true
}

/// Reads the latest segment of the recording in `dir` and loads its keyframe's blobs into
/// `image_store`. `None` for a recording with no segment.
pub(super) fn read_latest(
    dir: &Path,
    registry: &RecordingRegistry,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<Option<SeekSlice>, apack_wal::WalError> {
    let reader = WalReader::open(dir, registry)?;
    let Some(pinned) = reader.pin_latest()? else {
        return Ok(None);
    };
    hydrate_slice_blobs(&reader, &pinned, image_store);
    Ok(Some(pinned.into_slice()))
}

/// Starts restoring `machine` from `slice`, the end of a recording ([`read_latest`]), for a new shell:
/// its keyframe now, the rest replayed by the shard within the session's VT budget (the returned
/// [`PendingReplay`]), then resized to `target_size` and given the live shell's marks mode.
#[allow(clippy::too_many_arguments)]
pub(super) fn restore_machine(
    machine: &mut SessionMachine<GhosttyEngine>,
    slice: SeekSlice,
    abi_hash: &[u8; 32],
    image_store: &Arc<Mutex<ImageStore>>,
    scrollback_lines: usize,
    live_marks_key: Option<MarksKey>,
    target_size: GridSize,
    target_cell_px: CellPx,
) -> Result<PendingReplay, apack_vt_ghostty::GhosttyError> {
    let fresh_engine = build_keyframe_engine(&slice, abi_hash, image_store, scrollback_lines)?;
    let mut effects = Vec::new();
    let mut replay =
        replay_into(machine, fresh_engine, slice, Some((target_size, target_cell_px)), false, &mut effects);
    replay.then_live = Some(live_marks_key.map_or(MarksMode::Claimed, MarksMode::Keyed));
    Ok(replay)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apack_proto::types::SessionId;
    use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine, ImageStore, encode_png_rgba};
    use apack_wal::{MAX_BLOB_FILE_BYTES, WalConfig, WalWorker, WalWriter};
    use std::collections::HashMap;
    use std::sync::atomic::AtomicUsize;
    use std::time::Instant;

    #[test]
    fn pr114_round3_unpersistable_image_blobs_do_not_spin_or_wedge_wal() {
        assert!(!is_wal_persistable_blob_under(0, MAX_BLOB_FILE_BYTES));
        assert!(is_wal_persistable_blob_under(1, MAX_BLOB_FILE_BYTES));
        assert!(is_wal_persistable_blob_under(MAX_BLOB_FILE_BYTES as usize, MAX_BLOB_FILE_BYTES));
        assert!(!is_wal_persistable_blob_under(MAX_BLOB_FILE_BYTES as usize + 1, MAX_BLOB_FILE_BYTES));

        let tmp = tempfile::tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let writer = WalWriter::open_or_create(tmp.path(), [1u8; 16], 1, WalConfig::default(), registry).unwrap();
        let wal = WalWorker::spawn(writer);
        let reaper = WalReaper::new();
        let store = Arc::new(Mutex::new(ImageStore::new(1024 * 1024)));
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 6).unwrap());
        cfg.image_store = Some(store.clone());
        let vt = GhosttyEngine::new(cfg).unwrap();
        let mut machine = SessionMachine::new(
            SessionId::new(9).unwrap(),
            vt,
            ResizePolicy::ExplicitOverride,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let png = encode_png_rgba(1, 1, &[10, 20, 30, 255]).unwrap();
        let b64 = apack_os::image_sources::encoded(&png);
        let cmd = format!("\x1b_Ga=T,f=100,i=7,q=2;{}\x1b\\", std::str::from_utf8(&b64).unwrap());
        let mut fx = Vec::new();
        machine.on_pty_output(cmd.as_bytes(), apack_core::time::TimestampMs::from_millis(1), now_wall_ms(), &mut fx);
        assert!(!machine.vt().active_image_blobs().is_empty());

        let mut sess = super::super::LiveSession {
            machine,
            pty: None,
            child: None,
            killer: None,
            tree: None,
            pid: None,
            kept: false,
            rewound: false,
            created_ms: 0,
            wal: Some(wal),
            wal_has_segment: false,
            wal_stage: Default::default(),
            pending_wal_rollover: true,
            wal_images_gen: 0,
            wal_written_blobs: HashMap::new(),
            wal_blob_retry_needed: false,
            rewind_reader: None,
            rewind_at_ms: 0,
            last_activity: Instant::now(),
            compressed_idle: false,
            paused_by_stream: false,
            paused_by_raw_flow: false,
            paused_by_pty_inflight: false,
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            ending: None,
            view_slot_free: HashSet::new(),
            raw: Default::default(),
            image_scanner: None,
            image_worker: None,
            image_ticket: 0,
            pending_image: None,
            pending_image_feed: None,
            pending_image_tail: Vec::new(),
            reaped_exit: None,
            tail_drained: false,
            exit_drain: None,
            wait_holds: std::collections::HashMap::new(),
            vt_budget: crate::shard::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay: None,
        };
        let abi_hash = [0u8; 32];

        // 1. Oversized blob (> max_blob_bytes) in the live store must be skipped WITHOUT invoking
        //    `wal.write_blob`, advancing `wal_images_gen` on pass 1.
        sync_wal_image_blobs_with(&mut sess, &store, &reaper, 8, |_wal, _enc, _bytes| {
            panic!("oversized blob must be skipped before calling wal.write_blob")
        });
        assert_eq!(sess.wal_images_gen, sess.machine.vt().generations().images);

        // 2. Missing/evicted blob (`loaded == None`) also advances `wal_images_gen` so rollover &
        //    close seal cleanly instead of spinning at 50 Hz.
        sess.wal_images_gen = 0;
        sess.wal_written_blobs.clear();
        sess.wal_blob_retry_needed = false;
        let empty_store = Arc::new(Mutex::new(ImageStore::new(1024)));
        sync_wal_image_blobs(&mut sess, &empty_store, &reaper);
        assert_eq!(
            sess.wal_images_gen,
            sess.machine.vt().generations().images,
            "unpersistable/missing blob must advance wal_images_gen instead of spinning forever"
        );
        maybe_rollover_wal(&mut sess, 100, true, &abi_hash, &empty_store, &reaper);
        assert!(sess.wal_has_segment && !sess.pending_wal_rollover, "rollover must not wedge on unpersistable blob");
        close_session_wal(&mut sess, &abi_hash, &empty_store, &reaper);
    }

    #[test]
    fn pr114_round6_swept_virtual_u1_image_blob_rewritten_on_placement() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("u1-virtual-rewrite");
        let reg = apack_wal::RecordingRegistry::new();
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let reaper = WalReaper::new();

        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(store.clone());
        let mut engine = GhosttyEngine::new(cfg).unwrap();
        // 1. Upload a 1x1 Kitty virtual placement (U=1, i=7, p=1) WITHOUT drawing any U+10EEEE cell.
        let mut vt_ev = Vec::new();
        engine.feed(b"\x1b_Ga=T,U=1,f=32,s=1,v=1,i=7,p=1,c=1,r=1,q=2;/wAA/w==\x1b\\", &mut vt_ev);
        let active_blobs = engine.active_image_blobs();
        assert_eq!(active_blobs.len(), 1, "U=1 virtual image must be cached in active_image_blobs");
        let blob_hash = active_blobs[0];
        assert!(engine.images().is_empty(), "U=1 virtual image must not be a direct placement");

        let machine = SessionMachine::new(
            SessionId::new(98).unwrap(),
            engine,
            apack_proto::types::ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let wal_writer =
            WalWriter::open_or_create(&rec_dir, [0x66; 16], 100, WalConfig::default(), reg.clone()).unwrap();
        let wal = WalWorker::spawn(wal_writer);
        let mut sess = LiveSession {
            machine,
            pty: None,
            child: None,
            killer: None,
            tree: None,
            pid: None,
            kept: false,
            rewound: false,
            created_ms: 0,
            wal: Some(wal),
            wal_has_segment: false,
            wal_stage: Default::default(),
            pending_wal_rollover: true,
            wal_images_gen: 0,
            wal_written_blobs: HashMap::new(),
            wal_blob_retry_needed: false,
            rewind_reader: None,
            rewind_at_ms: 0,
            last_activity: Instant::now(),
            compressed_idle: false,
            paused_by_stream: false,
            paused_by_raw_flow: false,
            paused_by_pty_inflight: false,
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            ending: None,
            view_slot_free: HashSet::new(),
            raw: Default::default(),
            image_scanner: None,
            image_worker: None,
            image_ticket: 0,
            pending_image: None,
            pending_image_feed: None,
            pending_image_tail: Vec::new(),
            reaped_exit: None,
            tail_drained: false,
            exit_drain: None,
            wait_holds: std::collections::HashMap::new(),
            vt_budget: crate::shard::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay: None,
        };
        let abi_hash = [0x42u8; 32];

        // 2. Roll over seg-1 while U=1 image has NO visible placeholder cell -> WalWriter sweeps
        //    the unreferenced blob from <dir>/blobs/ and replay.rs prunes wal_written_blobs.
        maybe_rollover_wal(&mut sess, 100, true, &abi_hash, &store, &reaper);
        assert!(sess.wal_has_segment && !sess.pending_wal_rollover);
        sess.wal.as_ref().unwrap().flush_barrier().unwrap();
        assert!(
            !sess.wal_written_blobs.contains_key(&blob_hash),
            "unreferenced U=1 blob must be pruned from wal_written_blobs on rollover"
        );
        let r_mid = WalReader::open(&rec_dir, &reg).unwrap();
        assert!(
            r_mid.read_blob(blob_hash, apack_proto::types::ImageEncoding::Png).is_err(),
            "seg-1 sweep must have removed unreferenced U=1 blob from disk"
        );
        drop(r_mid);

        // 3. Now draw a U+10EEEE placeholder cell referencing i=7, p=1 and roll over seg-2.
        let mut fx = Vec::new();
        sess.machine.on_pty_output(
            "\x1b[38;2;0;0;7;58;2;0;0;1m\u{10EEEE}\x1b[0m".as_bytes(),
            apack_core::time::TimestampMs::from_millis(200),
            apack_core::time::WallMs::from_millis(200),
            &mut fx,
        );
        // Verify that if `can_accept` is false, rollover defers cleanly (keeping
        // `pending_wal_rollover = true` without falsely marking `blob_hash` written).
        sess.pending_wal_rollover = true;
        maybe_rollover_wal_with(&mut sess, 200, true, &abi_hash, &store, &reaper, |_| false, capture_keyframe);
        assert!(sess.pending_wal_rollover, "rollover must defer when can_accept returns false");
        assert!(!sess.wal_written_blobs.contains_key(&blob_hash), "deferred rollover must not mark swept blob written");
        // Now commit seg-2 with capacity available (bundles swept U=1 blob atomically with StartSegment).
        maybe_rollover_wal(&mut sess, 200, true, &abi_hash, &store, &reaper);
        assert!(!sess.pending_wal_rollover);
        assert!(sess.wal_written_blobs.contains_key(&blob_hash));
        close_session_wal(&mut sess, &abi_hash, &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));

        // 4. Verify latest keyframe references blob_hash AND the blob was re-written to <dir>/blobs/
        //    so visual-fallback restore (different ABI hash) hydrates it without NotFound!
        let reader = WalReader::open(&rec_dir, &reg).unwrap();
        let slice = reader.latest_segment_records().unwrap().unwrap();
        assert!(
            slice.keyframe.referenced_blobs().contains(&blob_hash),
            "seg-2 keyframe must reference the placed U=1 virtual image blob"
        );
        assert!(
            reader.read_blob(blob_hash, apack_proto::types::ImageEncoding::Png).is_ok(),
            "swept U=1 blob must be re-persisted before seg-2 commits"
        );
        let fallback_store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        hydrate_slice_blobs(&reader, &slice, &fallback_store);
        assert!(fallback_store.lock().unwrap().get_blob(blob_hash).is_some());
        drop(reader);

        // 5. Verify sync_wal_image_blobs_with is a no-op when `sess.wal` is None,
        //    maybe_rollover_wal_with defers when `can_accept` is false, and close_session_wal_with
        //    still bundles swept/unsent blobs via `start_segment_on_close_with_blobs` even when
        //    `write_blob` hits transient backlog (`Round-3 #12`).
        let saved_gen = sess.wal_images_gen;
        sess.wal_images_gen = 0;
        sync_wal_image_blobs(&mut sess, &store, &reaper);
        assert_eq!(sess.wal_images_gen, 0, "sync_wal_image_blobs must not advance wal_images_gen when wal is None");
        sess.wal_images_gen = saved_gen;

        let rec_dir_stopped = tmp.path().join("u1-stopped-rollover");
        let wal_stopped_w =
            WalWriter::open_or_create(&rec_dir_stopped, [0x68; 16], 100, WalConfig::default(), reg.clone()).unwrap();
        let wal_stopped = WalWorker::spawn(wal_stopped_w);
        sess.wal = Some(wal_stopped);
        sess.wal_has_segment = false;
        sess.pending_wal_rollover = true;
        sess.wal_written_blobs.clear();
        sess.wal_blob_retry_needed = false;
        maybe_rollover_wal_with(&mut sess, 300, true, &abi_hash, &store, &reaper, |_| false, capture_keyframe);
        assert!(sess.pending_wal_rollover, "rollover must defer when can_accept returns false");
        if let Some(w) = sess.wal.take() {
            reaper.close_async(w);
        }

        let rec_dir_fail = tmp.path().join("u1-close-refuse");
        let wal_w2 =
            WalWriter::open_or_create(&rec_dir_fail, [0x67; 16], 100, WalConfig::default(), reg.clone()).unwrap();
        let wal2 = WalWorker::spawn(wal_w2);
        sess.wal = Some(wal2);
        sess.wal_has_segment = false;
        sess.pending_wal_rollover = true;
        sess.wal_images_gen = 0;
        sess.wal_written_blobs.clear();
        sess.wal_blob_retry_needed = false;
        close_session_wal_with(&mut sess, &abi_hash, &store, &reaper, |_w, _e, _b| false);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));
        let r_fail = WalReader::open(&rec_dir_fail, &reg).unwrap();
        assert_eq!(r_fail.segments().len(), 1, "close must commit terminal segment bundling unsent swept blob");
        assert!(r_fail.segments()[0].sealed, "terminal segment must be sealed on close");
        assert!(
            r_fail.read_blob(blob_hash, apack_proto::types::ImageEncoding::Png).is_ok(),
            "terminal close must persist swept U=1 blob via start_segment_on_close_with_blobs"
        );

        let rec_dir_retry = tmp.path().join("u1-close-retry-needed");
        let wal_w3 =
            WalWriter::open_or_create(&rec_dir_retry, [0x66; 16], 100, WalConfig::default(), reg.clone()).unwrap();
        sess.wal = Some(WalWorker::spawn(wal_w3));
        sess.wal_has_segment = false;
        sess.pending_wal_rollover = true;
        sess.wal_images_gen = sess.machine.vt().generations().images;
        sess.wal_written_blobs.clear();
        sess.wal_blob_retry_needed = true;
        close_session_wal_with(&mut sess, &abi_hash, &store, &reaper, |_w, _e, _b| false);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));
        let r_retry = WalReader::open(&rec_dir_retry, &reg).unwrap();
        assert_eq!(
            r_retry.segments().len(),
            1,
            "close with wal_blob_retry_needed=true must still commit terminal segment bundling unsent blob"
        );
        assert!(r_retry.segments()[0].sealed);
        assert!(
            r_retry.read_blob(blob_hash, apack_proto::types::ImageEncoding::Png).is_ok(),
            "close with wal_blob_retry_needed=true must persist bundled U=1 blob"
        );
    }

    fn dir_bytes(dir: &std::path::Path) -> u64 {
        let mut total = 0;
        for entry in std::fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let meta = entry.metadata().unwrap();
            total += if meta.is_dir() { dir_bytes(&entry.path()) } else { meta.len() };
        }
        total
    }

    fn live_session(machine: SessionMachine<GhosttyEngine>, wal: WalHandle) -> LiveSession {
        LiveSession {
            machine,
            pty: None,
            child: None,
            killer: None,
            tree: None,
            pid: None,
            kept: false,
            rewound: false,
            created_ms: 0,
            wal: Some(wal),
            wal_has_segment: false,
            wal_stage: Default::default(),
            pending_wal_rollover: true,
            wal_images_gen: 0,
            wal_written_blobs: HashMap::new(),
            wal_blob_retry_needed: false,
            rewind_reader: None,
            rewind_at_ms: 0,
            last_activity: Instant::now(),
            compressed_idle: false,
            paused_by_stream: false,
            paused_by_raw_flow: false,
            paused_by_pty_inflight: false,
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            ending: None,
            view_slot_free: HashSet::new(),
            raw: Default::default(),
            image_scanner: None,
            image_worker: None,
            image_ticket: 0,
            pending_image: None,
            pending_image_feed: None,
            pending_image_tail: Vec::new(),
            reaped_exit: None,
            tail_drained: false,
            exit_drain: None,
            wait_holds: std::collections::HashMap::new(),
            vt_budget: crate::shard::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay: None,
        }
    }

    /// Records 200 PTY reads each carrying a new image (`i=7`, replacing the last), each read
    /// ending inside an unterminated OSC when `never_ground`, through the same calls a shard makes
    /// per read and per idle tick. Returns `(bytes on disk, blob files on disk)`.
    fn record_images(budget: u64, never_ground: bool) -> (u64, usize) {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec");
        let reg = RecordingRegistry::new();
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let reaper = WalReaper::new();
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(store.clone());
        let machine = SessionMachine::new(
            SessionId::new(97).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let wal_cfg = WalConfig {
            segment_target_bytes: 4096,
            budget_bytes: budget,
            max_backlog_bytes: 16 << 20,
            max_non_ground_bytes: 8 * 1024,
        };
        let writer = WalWriter::open_or_create(&rec_dir, [0x66; 16], 100, wal_cfg, reg.clone()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        let abi_hash = [0x42u8; 32];
        maybe_rollover_wal(&mut sess, 100, true, &abi_hash, &store, &reaper);
        assert!(sess.wal_has_segment);
        let mut seed = 0x1234_5678u32;
        let mut max_disk = 0;
        for i in 0u64..200 {
            let mut px = vec![0u8; 16 * 16 * 4];
            for b in &mut px {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (seed >> 24) as u8;
            }
            let png = encode_png_rgba(16, 16, &px).unwrap();
            let b64 = apack_os::image_sources::encoded(&png);
            let mut chunk = Vec::new();
            if never_ground {
                chunk.extend_from_slice(b"\x1b\\");
            }
            chunk.extend_from_slice(
                format!("\x1b_Ga=T,f=100,i=7,q=2;{}\x1b\\", std::str::from_utf8(&b64).unwrap()).as_bytes(),
            );
            if never_ground {
                chunk.extend_from_slice(b"\x1b]0;x");
            }
            let mut fx = Vec::new();
            let now_ms = 200 + i;
            sess.machine.on_pty_output(
                &chunk,
                apack_core::time::TimestampMs::from_millis(now_ms),
                WallMs::from_millis(now_ms),
                &mut fx,
            );
            // What the shard does after feeding a read (`ingest_pty_bytes`)...
            let at_ground = sess.machine.vt().at_ground();
            assert_eq!(at_ground, !never_ground);
            sync_wal_image_blobs(&mut sess, &store, &reaper);
            if sess.wal_has_segment
                && let Some(wal) = &sess.wal
            {
                let _ = wal.write_output(now_ms, chunk.clone(), at_ground);
            }
            maybe_rollover_wal(&mut sess, now_ms, at_ground, &abi_hash, &store, &reaper);
            sess.wal.as_ref().unwrap().flush_barrier().unwrap();
            // ...and on an idle tick (`run_tier2`).
            maybe_rollover_wal(&mut sess, now_ms, at_ground, &abi_hash, &store, &reaper);
            sess.wal.as_ref().unwrap().flush_barrier().unwrap();
            max_disk = max_disk.max(dir_bytes(&rec_dir));
        }
        assert!(!sess.wal.as_ref().unwrap().is_failed());
        let blobs = std::fs::read_dir(rec_dir.join("blobs")).map(|d| d.count()).unwrap_or(0);
        close_session_wal(&mut sess, &abi_hash, &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(5)));
        (max_disk, blobs)
    }

    /// Audit H2: PTY output that never returns to ground (each read a complete image, then the
    /// start of an OSC) never lets a rollover keyframe come; the blobs it writes are still kept only
    /// while on screen, and the recording stays within its budget, as it does on ground.
    #[test]
    fn audit_hostile_output_never_at_ground_keeps_blobs_within_budget() {
        let budget = 64 * 1024;
        for never_ground in [false, true] {
            let (max_disk, blobs) = record_images(budget, never_ground);
            // The budget less the active segment, which is never evicted (a target of 4 KiB, then
            // the read that passed it).
            assert!(max_disk <= budget + 8 * 1024, "never_ground={never_ground}: {max_disk} bytes on disk");
            if never_ground {
                // No keyframe since the first: only the image on screen (and perhaps the one the
                // keyframe holds). On ground each retained keyframe keeps the image it showed.
                assert!(blobs <= 2, "{blobs} blob files");
            }
        }
    }

    /// Audit finding 18: an image larger than the recording keeps (half its budget) is skipped
    /// like any blob that can never be written, so it never wedges a rollover retrying it.
    #[test]
    fn audit_m18_an_image_larger_than_the_recording_keeps_is_skipped_not_retried() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec");
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let reaper = WalReaper::new();
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.image_store = Some(store.clone());
        let mut machine = SessionMachine::new(
            SessionId::new(96).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let mut seed = 7u32;
        let px: Vec<u8> = (0..32 * 32 * 4)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 24) as u8
            })
            .collect();
        let png = encode_png_rgba(32, 32, &px).unwrap();
        let wal_cfg = WalConfig { budget_bytes: png.len() as u64, ..WalConfig::default() };
        assert!(png.len() as u64 > wal_cfg.max_blob_bytes());
        let b64 = apack_os::image_sources::encoded(&png);
        let cmd = format!("\x1b_Ga=T,f=100,i=3,q=2;{}\x1b\\", std::str::from_utf8(&b64).unwrap());
        let mut fx = Vec::new();
        machine.on_pty_output(cmd.as_bytes(), apack_core::time::TimestampMs::from_millis(1), now_wall_ms(), &mut fx);
        assert_eq!(machine.vt().active_image_blobs().len(), 1);
        let writer = WalWriter::open_or_create(&rec_dir, [3; 16], 1, wal_cfg, RecordingRegistry::new()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        sync_wal_image_blobs(&mut sess, &store, &reaper);
        assert_eq!(sess.wal_images_gen, sess.machine.vt().generations().images, "skipped, not retried");
        maybe_rollover_wal(&mut sess, 10, true, &[0u8; 32], &store, &reaper);
        assert!(sess.wal_has_segment && !sess.pending_wal_rollover, "the rollover went ahead");
        close_session_wal(&mut sess, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(5)));
        assert_eq!(std::fs::read_dir(rec_dir.join("blobs")).map(|d| d.count()).unwrap_or(0), 0);
    }

    /// Audit finding 26 (replay): a session that ends while its final keyframe cannot be committed
    /// (a blob it references cannot be written) still seals the segment it was recording: that
    /// segment's own keyframe had its blobs written when it started, and the records after it carry
    /// their images as output.
    #[test]
    fn audit_m26_the_last_segment_is_sealed_when_the_final_keyframe_cannot_be_committed() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec");
        let reg = RecordingRegistry::new();
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let reaper = WalReaper::new();
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(store.clone());
        let machine = SessionMachine::new(
            SessionId::new(95).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx { width: 8, height: 16 },
        );
        let writer = WalWriter::open_or_create(&rec_dir, [5; 16], 1, WalConfig::default(), reg.clone()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        maybe_rollover_wal(&mut sess, 10, true, &[0u8; 32], &store, &reaper);
        assert!(sess.wal_has_segment);
        let png = encode_png_rgba(1, 1, &[1, 2, 3, 255]).unwrap();
        let b64 = apack_os::image_sources::encoded(&png);
        let cmd = format!("\x1b_Ga=T,f=100,i=4,c=1,r=1,q=2;{}\x1b\\", std::str::from_utf8(&b64).unwrap());
        let mut fx = Vec::new();
        sess.machine.on_pty_output(
            cmd.as_bytes(),
            apack_core::time::TimestampMs::from_millis(20),
            now_wall_ms(),
            &mut fx,
        );
        let _ = sess.wal.as_ref().unwrap().write_output(20, cmd.into_bytes(), true);
        let blob_hash = sess.machine.vt().active_image_blobs()[0];
        sess.pending_wal_rollover = true;
        // Round-3 #12: even when `write_blob` fails under transient backlog (`|_, _, _| false`),
        // `close_session_wal_with` must STILL bundle the unsent blob into
        // `start_segment_on_close_with_blobs`, commit the terminal keyframe, and seal cleanly!
        close_session_wal_with(&mut sess, &[0u8; 32], &store, &reaper, |_, _, _| false);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(5)));
        let reader = WalReader::open(&rec_dir, &reg).unwrap();
        assert_eq!(reader.segments().len(), 2, "terminal keyframe must commit on close even under write_blob backlog");
        assert!(reader.segments().iter().all(|s| s.sealed), "every segment must be sealed on close");
        assert!(
            reader.read_blob(blob_hash, apack_proto::types::ImageEncoding::Png).is_ok(),
            "terminal close must bundle unsent blob via start_segment_on_close_with_blobs"
        );
        drop(reader);

        // Round-3 #3 & #4:
        // (a) Same-turn in-flight `Blob(B)` (optimistically inserted in `wal_written_blobs` with
        //     `seq > completed_blob_seq`) that gets refused against Seg 1 MUST still be bundled by
        //     `collect_wal_blob_payloads` on rollover/close so Seg 2 never misses `blobs/<B>.png`.
        // (b) Cumulative cap in `collect_wal_blob_payloads`: multiple blobs each <= `max_blob_bytes`
        //     whose sum exceeds `max_blob_bytes` must be capped cumulatively (without marking
        //     skipped blobs as permanently unpersistable).
        let r3_dir = tmp.path().join("r3_wal_race");
        let make_noisy_png = |seed: u8, side: u32| -> Vec<u8> {
            let mut rgba = vec![0u8; (side * side * 4) as usize];
            let mut s: u32 = u32::from(seed).wrapping_mul(0x9E37_79B9).wrapping_add(1);
            for b in &mut rgba {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (s >> 24) as u8;
            }
            encode_png_rgba(side, side, &rgba).unwrap()
        };
        let png_a = make_noisy_png(11, 48);
        let png_b = make_noisy_png(22, 48);
        let max_ab = png_a.len().max(png_b.len()) as u64;
        assert!(png_a.len() + png_b.len() > (max_ab + 512) as usize);
        let r3_cfg = WalConfig {
            budget_bytes: (max_ab + 512) * 2, // live_blob_cap fits 1 image, not 2
            segment_target_bytes: 1 << 20,
            ..WalConfig::default()
        };
        let mut cfg_r3 = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg_r3.cell_px = CellPx { width: 8, height: 16 };
        cfg_r3.image_store = Some(store.clone());
        let machine_r3 = SessionMachine::new(
            SessionId::new(97).unwrap(),
            GhosttyEngine::new(cfg_r3).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx { width: 8, height: 16 },
        );
        let writer_r3 = WalWriter::open_or_create(&r3_dir, [7; 16], 1, r3_cfg, reg.clone()).unwrap();
        let mut sess_r3 = live_session(machine_r3, WalWorker::spawn(writer_r3));
        // Place A and commit Seg 1 pinning A.
        let b64_a = apack_os::image_sources::encoded(&png_a);
        let cmd_a = format!("\x1b_Ga=T,f=100,i=1,c=1,r=1,q=2;{}\x1b\\", std::str::from_utf8(&b64_a).unwrap());
        sess_r3.machine.on_pty_output(
            cmd_a.as_bytes(),
            apack_core::time::TimestampMs::from_millis(10),
            now_wall_ms(),
            &mut fx,
        );
        maybe_rollover_wal(&mut sess_r3, 10, true, &[0u8; 32], &store, &reaper);
        sess_r3.wal.as_ref().unwrap().flush_barrier().unwrap();
        // Now delete A, place B, sync + close in the SAME turn WITHOUT waiting for flush_barrier!
        // Also simulate an in-flight `seq = completed + 1` on `B` explicitly to exercise `seq <= completed`.
        let b64_b = apack_os::image_sources::encoded(&png_b);
        let cmd_swap = format!(
            "\x1b_Ga=d,d=I,i=1,q=2\x1b\\\x1b_Ga=T,f=100,i=2,c=1,r=1,q=2;{}\x1b\\",
            std::str::from_utf8(&b64_b).unwrap()
        );
        sess_r3.machine.on_pty_output(
            cmd_swap.as_bytes(),
            apack_core::time::TimestampMs::from_millis(20),
            now_wall_ms(),
            &mut fx,
        );
        let hash_b = sess_r3.machine.vt().active_image_blobs()[0];
        // Verify cumulative cap directly on `collect_wal_blob_payloads` with both A and B unconfirmed.
        let hash_a = apack_wal::blobs::hash_blob(&png_a);
        let both_set: std::collections::BTreeSet<_> = [hash_a, hash_b].into_iter().collect();
        let (capped_payloads, capped_hashes) =
            collect_wal_blob_payloads(&mut sess_r3, &both_set, &store, apack_wal::MAX_BLOB_FILE_BYTES, 0);
        let capped_sum: u64 = capped_payloads.iter().map(|(_, b)| b.len() as u64).sum();
        assert!(capped_sum <= max_ab + 512, "collect_wal_blob_payloads must cap cumulative bytes: {capped_sum}");
        assert_eq!(capped_hashes.len(), 1, "only one of the two >half-cap blobs fits cumulatively");
        // Verify that an already-confirmed blob (`seq <= completed`) IS skipped (kills `<= -> <`
        // and `<= -> ==`), and exact-boundary `max_blob_bytes == len` fits (kills `> -> >=`).
        sess_r3.wal_written_blobs.insert(hash_b, 5);
        let single_b: std::collections::BTreeSet<_> = [hash_b].into_iter().collect();
        assert!(
            collect_wal_blob_payloads(&mut sess_r3, &single_b, &store, apack_wal::MAX_BLOB_FILE_BYTES, 5).0.is_empty(),
            "confirmed blob (seq == completed) must be skipped"
        );
        assert!(
            collect_wal_blob_payloads(&mut sess_r3, &single_b, &store, apack_wal::MAX_BLOB_FILE_BYTES, 6).0.is_empty(),
            "confirmed blob (seq < completed) must be skipped"
        );
        assert_eq!(
            collect_wal_blob_payloads(&mut sess_r3, &single_b, &store, png_b.len() as u64, 4).0.len(),
            1,
            "in-flight unconfirmed blob (seq > completed) at exact max_blob_bytes boundary must be bundled"
        );
        sess_r3.wal_written_blobs.remove(&hash_b);
        sess_r3.pending_wal_rollover = true;
        close_session_wal(&mut sess_r3, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(5)));
        let r3_reader = WalReader::open(&r3_dir, &reg).unwrap();
        assert_eq!(r3_reader.segments().last().unwrap().id, 2, "segment 2 must commit on close");
        assert!(
            r3_reader.latest_segment_records().unwrap().unwrap().keyframe.referenced_blobs().contains(&hash_b),
            "segment 2 keyframe must reference B"
        );
        assert!(
            r3_reader.read_blob(hash_b, apack_proto::types::ImageEncoding::Png).is_ok(),
            "same-turn rollover/close must persist B even when earlier async Blob(B) was refused against Seg 1"
        );
    }

    /// Audit-7 follow-up (#6): replacing a large live image near `live_blob_cap` (`budget_bytes / 2`)
    /// must evict the departing image from `pending_blobs` BEFORE writing the replacement so the
    /// replacement is persisted on disk and present when the next keyframe commits.
    #[test]
    fn audit7_replacing_live_blob_near_cap_evicts_old_before_writing_new() {
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("rec");
        let reg = RecordingRegistry::new();
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let reaper = WalReaper::new();
        let mut cfg = GhosttyConfig::new(GridSize::new(20, 4).unwrap());
        cfg.image_store = Some(store.clone());
        let machine = SessionMachine::new(
            SessionId::new(96).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        // Two ~6 KiB noisy PNGs: each fits under `live_blob_cap = 10 KiB`, but together > 10 KiB.
        let make_png = |seed: u8| {
            let mut rgba = vec![0u8; 48 * 48 * 4];
            let mut s: u32 = u32::from(seed).wrapping_mul(0x9E37_79B9).wrapping_add(1);
            for b in &mut rgba {
                s = s.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *b = (s >> 24) as u8;
            }
            encode_png_rgba(48, 48, &rgba).unwrap()
        };
        let png_a = make_png(1);
        let png_b = make_png(2);
        let max_len = png_a.len().max(png_b.len()) as u64;
        assert!(png_a.len() + png_b.len() > (max_len + 1024) as usize);
        let wal_cfg =
            WalConfig { budget_bytes: (max_len + 1024) * 2, segment_target_bytes: 1 << 20, ..WalConfig::default() };
        let writer = WalWriter::open_or_create(&rec_dir, [6; 16], 1, wal_cfg, reg.clone()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        maybe_rollover_wal(&mut sess, 10, true, &[0u8; 32], &store, &reaper);

        let b64_a = apack_os::image_sources::encoded(&png_a);
        let cmd_a = format!("\x1b_Ga=T,f=100,i=1,q=2;{}\x1b\\", std::str::from_utf8(&b64_a).unwrap());
        let mut fx = Vec::new();
        sess.machine.on_pty_output(
            cmd_a.as_bytes(),
            apack_core::time::TimestampMs::from_millis(20),
            now_wall_ms(),
            &mut fx,
        );
        sync_wal_image_blobs(&mut sess, &store, &reaper);

        // Delete image 1 and replace with image 2 in the same segment before rollover.
        let b64_b = apack_os::image_sources::encoded(&png_b);
        let cmd_b =
            format!("\x1b_Ga=d,d=A,q=2\x1b\\\x1b_Ga=T,f=100,i=2,q=2;{}\x1b\\", std::str::from_utf8(&b64_b).unwrap());
        sess.machine.on_pty_output(
            cmd_b.as_bytes(),
            apack_core::time::TimestampMs::from_millis(30),
            now_wall_ms(),
            &mut fx,
        );
        let blobs_after = sess.machine.vt().active_image_blobs();
        assert_eq!(blobs_after.len(), 1);
        sync_wal_image_blobs(&mut sess, &store, &reaper);

        // Close & seal final keyframe referencing B: B MUST exist on disk!
        close_session_wal(&mut sess, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(5)));
        let reader = WalReader::open(&rec_dir, &reg).unwrap();
        let loaded = reader
            .read_blob(blobs_after[0], apack_proto::types::ImageEncoding::Png)
            .expect("replacement blob B must be persisted on disk");
        assert!(!loaded.is_empty(), "replacement blob B must not be dropped by live_blob_cap ordering");
    }

    #[test]
    fn audit10_wal_gap_returns_offground_replay_vt_to_ground() {
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let cfg = GhosttyConfig::new(GridSize::new(40, 4).unwrap());
        let machine = SessionMachine::new(
            SessionId::new(98).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let tmp = tempfile::tempdir().unwrap();
        let writer = WalWriter::open_or_create(
            tmp.path().join("gap_rec"),
            [0xaa; 16],
            1,
            WalConfig::default(),
            RecordingRegistry::new(),
        )
        .unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        let fresh = GhosttyEngine::new(GhosttyConfig::new(GridSize::new(40, 4).unwrap())).unwrap();
        let kf = capture_keyframe(&sess.machine, &[0u8; 32]);
        let mut fx = Vec::new();
        let progress = sess.machine.restore_replaying(fresh, restore_keyframe(&kf.visual), false, &mut fx);
        sess.replay = Some(PendingReplay {
            progress,
            records: vec![
                apack_wal::TimedRecord { at_ms: 10, record: WalRecord::Output(b"\x1b_Gopen_apc_without_st".to_vec()) },
                apack_wal::TimedRecord {
                    at_ms: 20,
                    record: WalRecord::Gap { dropped_bytes: 17 << 20, reason: apack_wal::GapReason::BacklogOverflow },
                },
                apack_wal::TimedRecord { at_ms: 30, record: WalRecord::Output(b"AFTER_GAP_VISIBLE".to_vec()) },
            ],
            next: 0,
            offset: 0,
            trailing_resize: None,
            then_live: None,
        });
        assert!(feed_replay(&mut sess, 1, &mut fx));
        assert!(sess.machine.vt().at_ground(), "replay VT must return to ground across an off-ground Gap");
        let text = sess.machine.vt().text_of(
            apack_proto::types::CellSpan {
                start: apack_proto::types::CellPos { line: 0, col: 0 },
                end: apack_proto::types::CellPos { line: 3, col: 39 },
            },
            1024,
        );
        assert!(text.contains("AFTER_GAP_VISIBLE"), "output after off-ground Gap must not be swallowed: {text:?}");
        let reaper = WalReaper::new();
        close_session_wal(&mut sess, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));
    }

    #[test]
    fn pr145_r2_rollover_keeps_blob_retry_for_unreferenced_virtual_u1_and_syncs_immediately() {
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let mut cfg = GhosttyConfig::new(GridSize::new(40, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(Arc::clone(&store));
        let machine = SessionMachine::new(
            SessionId::new(99).unwrap(),
            GhosttyEngine::new(cfg).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx { width: 8, height: 16 },
        );
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("u1_pre_tail");
        let reg = RecordingRegistry::new();
        let writer = WalWriter::open_or_create(&rec_dir, [0xbb; 16], 1, WalConfig::default(), reg.clone()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        let reaper = WalReaper::new();

        // Emit a U=1 virtual placement WITHOUT printing U+10EEEE placeholder cells yet (mirrors
        // `images.rs` rolling over before feeding `tail`).
        let mut ev = Vec::new();
        sess.machine.vt_mut().feed(b"\x1b_Ga=T,U=1,f=32,s=1,v=1,i=1,p=1,c=1,r=1,q=2;/wAA/w==\x1b\\", &mut ev);
        let active = sess.machine.vt().active_image_blobs();
        assert_eq!(active.len(), 1);
        let u1_hash = active[0];

        sess.pending_wal_rollover = true;
        maybe_rollover_wal(&mut sess, 10, true, &[0u8; 32], &store, &reaper);
        assert!(
            sess.wal_blob_retry_needed && sess.wal_images_gen == 0,
            "rollover whose kf_refs omits an active U=1 blob must keep wal_blob_retry_needed=true"
        );

        // `flush_wal_rollover_and_blobs` runs `sync_wal_image_blobs` immediately after and persists it.
        flush_wal_rollover_and_blobs(&mut sess, 11, true, &[0u8; 32], &store, &reaper);
        assert!(!sess.wal_blob_retry_needed);
        assert_eq!(sess.wal_images_gen, sess.machine.vt().generations().images);

        close_session_wal(&mut sess, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));
        let reader = WalReader::open(&rec_dir, &reg).unwrap();
        assert!(
            reader.read_blob(u1_hash, apack_proto::types::ImageEncoding::Png).is_ok(),
            "active U=1 blob omitted from rollover kf_refs must still be persisted to WAL"
        );
    }

    #[test]
    fn pr145_r4_sync_wal_blobs_waits_for_replay_and_oracle_mirrors_off_ground_gap() {
        let store = Arc::new(Mutex::new(ImageStore::new(16 << 20)));
        let mut cfg = GhosttyConfig::new(GridSize::new(40, 4).unwrap());
        cfg.cell_px = CellPx { width: 8, height: 16 };
        cfg.image_store = Some(Arc::clone(&store));
        let mut machine = SessionMachine::new(
            SessionId::new(100).unwrap(),
            GhosttyEngine::new(cfg.clone()).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx { width: 8, height: 16 },
        );
        // 1. Mid-replay guard: even when the VT has an active image blob, `sync_wal_image_blobs`
        //    and `flush_wal_rollover_and_blobs` must not write blobs while `sess.replay.is_some()`.
        let mut ev = Vec::new();
        machine.vt_mut().feed(b"\x1b_Ga=T,f=32,s=1,v=1,i=1,q=2;/wAA/w==\x1b\\", &mut ev);
        assert_eq!(machine.vt().active_image_blobs().len(), 1);
        let kf = capture_keyframe(&machine, &[0u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let rec_dir = tmp.path().join("mid_replay_guard");
        let reg = RecordingRegistry::new();
        let writer = WalWriter::open_or_create(&rec_dir, [0xcc; 16], 1, WalConfig::default(), reg.clone()).unwrap();
        let mut sess = live_session(machine, WalWorker::spawn(writer));
        let reaper = WalReaper::new();

        let fresh = GhosttyEngine::new(cfg.clone()).unwrap();
        let slice = SeekSlice {
            segment_id: 1,
            keyframe_at_ms: 1,
            keyframe: kf.clone(),
            tail_records: vec![
                TimedRecord { at_ms: 2, record: WalRecord::Output(b"\x1b_Ga=t,m=1;".to_vec()) },
                TimedRecord {
                    at_ms: 3,
                    record: WalRecord::Gap { reason: apack_wal::GapReason::NonGroundCap, dropped_bytes: 16 },
                },
                TimedRecord { at_ms: 4, record: WalRecord::Output(b"ORACLE_VISIBLE".to_vec()) },
            ],
        };
        let mut fx = Vec::new();
        sess.replay = Some(replay_into(&mut sess.machine, fresh, slice.clone(), None, false, &mut fx));
        sess.pending_wal_rollover = true;
        let mut writes = 0usize;
        sync_wal_image_blobs_with(&mut sess, &store, &reaper, apack_wal::MAX_BLOB_FILE_BYTES, |_, _, _| {
            writes += 1;
            true
        });
        assert_eq!(writes, 0, "sync_wal_image_blobs_with must not write blobs while sess.replay.is_some()");
        flush_wal_rollover_and_blobs(&mut sess, 10, true, &[0u8; 32], &store, &reaper);
        assert!(!sess.wal_has_segment && sess.wal_written_blobs.is_empty() && sess.wal_images_gen == 0);

        // Once replay finishes, `flush_wal_rollover_and_blobs` writes Segment 0 cleanly.
        assert!(feed_replay(&mut sess, 1, &mut fx));
        assert!(sess.replay.is_none());
        let at_ground = sess.machine.vt().at_ground();
        flush_wal_rollover_and_blobs(&mut sess, 20, at_ground, &[0u8; 32], &store, &reaper);
        assert!(sess.wal_has_segment);
        close_session_wal(&mut sess, &[0u8; 32], &store, &reaper);
        assert!(reaper.drain_bounded(std::time::Duration::from_secs(3)));

        // 2. Test oracle `restore_machine_from_slice` mirrors `feed_replay` on off-ground Gap.
        let mut oracle_machine = SessionMachine::new(
            SessionId::new(101).unwrap(),
            GhosttyEngine::new(cfg.clone()).unwrap(),
            ResizePolicy::LatestActive,
            MarksMode::Claimed,
            CellPx { width: 8, height: 16 },
        );
        let oracle_fresh = GhosttyEngine::new(cfg).unwrap();
        restore_machine_from_slice(&mut oracle_machine, oracle_fresh, &slice, None, false, &mut Vec::new());
        let text = oracle_machine.vt().text_of(
            apack_proto::types::CellSpan {
                start: apack_proto::types::CellPos { line: 0, col: 0 },
                end: apack_proto::types::CellPos { line: 3, col: 39 },
            },
            1024,
        );
        assert!(text.contains("ORACLE_VISIBLE"), "oracle must inject CAN on off-ground Gap: {text:?}");
    }
}
