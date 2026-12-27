//! Pure-Rust fuzz harnesses shared between `fuzz/fuzz_targets/*.rs` (libFuzzer) and
//! `tests/fuzz_corpus.rs` (cross-platform deterministic corpus replay on stable Rust).

use std::cell::RefCell;
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex};

use apack_core::auth::{AuthConfig, AuthSecret, compute_client_proof};
use apack_core::broker::{BrokerAction, BrokerCore, MAX_WIRE_FRAME_BYTES, SessionLifetime};
use apack_core::lease::ConnId;
use apack_core::marks::{MarkEffect, MarksMode, MarksTracker};
use apack_core::session::{FinalView, ReplayFinish, ReplayRecord, RestoreKeyframe, SessionMachine, StreamAttachmentId};
use apack_core::status::{StatusTable, confirm_foreground_app};
use apack_core::time::{TimestampMs, WallMs};
use apack_core::vt::{AnchorId, AnchorPos, MAX_ANCHORS, ProgramStatusUpdate, VtEngine};
use apack_os::image_sources::{Base64, Decoded, Load, PATH_BYTES, Scanner, Source, encoded, rules, shared_memory_name};
use apack_proto::codec::{Reader, Writer};
use apack_proto::frame::{DecodedFrame, FrameDecoder, encode_frame};
use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, SpawnSpec};
use apack_proto::types::{
    BlockedKind, CellPos, CellPx, CellSpan, CommandOutcome, CommandRecord, CursorShape, CursorState, FrameCredit,
    GridSize, KeyAction, KeyInput, LeaseGraceMs, LeaseKind, MarksKey, NonZeroStreamId, PackedRow, PackedStyle,
    RequestId, ResizePolicy, ResumeToken, SessionId, SignalKind, SignalScope, StatusState, StreamId, SubFlags,
    ViewModes, ViewportHint, WaitCondition, modifier,
};
use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine, ImageStore};
use apack_wal::crc32c::crc32c;
use apack_wal::format::{
    FORMAT_VERSION, MAX_WAL_TIMESTAMP_MS, META_LEN, META_MAGIC, RECORD_FLAG_ZLIB, RECORD_HEADER_LEN,
    RECORD_TRAILER_LEN, RecordingMeta, SEGMENT_FOOTER_LEN, SEGMENT_FOOTER_MAGIC, SegmentFooter, decode_one_record,
    encode_framed_record, hash_segment_records, scan_segment,
};

/// Fuzzes the v2 binary frame decoder across arbitrary chunk splits and directly exercises
/// both client and broker message decoders on raw payloads, verifying totality and round-trips.
pub fn fuzz_v2_wire(data: &[u8]) {
    let whole = decode_all(data, data.len().max(1));
    let by_one = decode_all(data, 1);
    assert_eq!(whole, by_one);

    if let Ok(frames) = whole {
        for frame in frames {
            if let DecodedFrame::Frame { header, payload } = frame {
                check_client(header.msg_type, &payload);
                check_broker(header.msg_type, &payload);
            }
        }
    }

    // Directly fuzz message decoders without needing a synchronized 4-byte frame length header.
    if data.len() >= 2 {
        let tag = u16::from_le_bytes([data[0], data[1]]);
        let body = &data[2..];
        check_client(tag, body);
        check_broker(tag, body);
    }
}

fn check_client(tag: u16, payload: &[u8]) {
    if let Ok(msg) = ClientMsg::decode(tag, payload) {
        let mut w = apack_proto::codec::Writer::new();
        msg.encode(&mut w);
        let reparsed = ClientMsg::decode(msg.msg_type(), w.as_slice()).expect("encoded ClientMsg must round-trip");
        assert_eq!(reparsed, msg);
    }
}

fn check_broker(tag: u16, payload: &[u8]) {
    if let Ok(msg) = BrokerMsg::decode(tag, payload) {
        let mut w = apack_proto::codec::Writer::new();
        msg.encode(&mut w);
        let reparsed = BrokerMsg::decode(msg.msg_type(), w.as_slice()).expect("encoded BrokerMsg must round-trip");
        assert_eq!(reparsed, msg);
    }
}

fn decode_all(data: &[u8], chunk_size: usize) -> Result<Vec<DecodedFrame>, apack_proto::codec::WireError> {
    let mut dec = FrameDecoder::new();
    let mut out = Vec::new();
    for chunk in data.chunks(chunk_size) {
        let mut rest = chunk;
        while !rest.is_empty() {
            let (used, frame) = dec.step(rest)?;
            assert!(used > 0);
            rest = &rest[used..];
            if let Some(f) = frame {
                out.push(f);
            }
        }
    }
    Ok(out)
}

fn check_wal_record(bytes: &[u8]) {
    if let Ok((timed, consumed)) = decode_one_record(bytes) {
        assert!(consumed <= bytes.len());
        let mut reencoded = Vec::new();
        if encode_framed_record(timed.at_ms, &timed.record, &mut reencoded).is_ok() {
            let (reparsed, re_consumed) = decode_one_record(&reencoded).expect("encoded WAL record must round-trip");
            assert_eq!(re_consumed, reencoded.len());
            assert_eq!(reparsed, timed);
        }
        if let apack_wal::format::WalRecord::Keyframe(mut kf) = timed.record {
            let _ = kf.estimated_memory_bytes();
            // Inject structural violations on a copy so `degrade_to_limits` exercises
            // `sanitize_structural` and prove the degraded keyframe always encodes & round-trips.
            if let Some(first) = kf.visual.primary_rows.first_mut() {
                first.flags = 0xFF;
            }
            let _ = kf.degrade_to_limits(8_192, 4_096);
            let mut deg_buf = Vec::new();
            let degraded_rec = apack_wal::format::WalRecord::Keyframe(kf);
            encode_framed_record(timed.at_ms, &degraded_rec, &mut deg_buf)
                .expect("degraded WAL keyframe must always encode within limits");
            let (deg_decoded, deg_consumed) =
                decode_one_record(&deg_buf).expect("degraded WAL keyframe must round-trip decode");
            assert_eq!(deg_consumed, deg_buf.len());
            assert_eq!(deg_decoded.record, degraded_rec);
        }
    }
}

fn build_repaired_wal_record(kind: u8, flags: u8, at_ms: u64, payload: &[u8]) -> Vec<u8> {
    let payload_len = u32::try_from(payload.len()).expect("capped payload fits u32");
    let mut framed = Vec::with_capacity(RECORD_HEADER_LEN + payload.len() + RECORD_TRAILER_LEN);
    framed.push(kind);
    framed.push(flags);
    framed.extend_from_slice(&0u16.to_le_bytes());
    framed.extend_from_slice(&at_ms.to_le_bytes());
    framed.extend_from_slice(&payload_len.to_le_bytes());
    framed.extend_from_slice(payload);
    let checksum = crc32c(&framed);
    framed.extend_from_slice(&checksum.to_le_bytes());
    framed
}

/// Fuzzes every v2 WAL on-disk decoder (`meta.apkm`, `SegmentFooter`, individual framed records,
/// and full segment scans with torn tails and zlib keyframe decompression caps), including a
/// CRC32C/SHA-256-repaired pass so libFuzzer mutations reach deep inner decoders directly.
pub fn fuzz_v2_wal(data: &[u8]) {
    // 1. Raw byte pass (covers framing errors, bad magic, bad CRC32C, torn tails, and SHA-256 mismatch).
    if let Ok(meta) = RecordingMeta::decode(data) {
        let encoded = meta.encode();
        assert_eq!(RecordingMeta::decode(&encoded).expect("meta round-trip"), meta);
    }

    if let Ok(footer) = SegmentFooter::decode(data) {
        let encoded = footer.encode();
        assert_eq!(SegmentFooter::decode(&encoded).expect("footer round-trip"), footer);
    }

    check_wal_record(data);

    let scan = scan_segment(data);
    assert!(scan.valid_records_end <= data.len());

    // 2. Checksum-repaired pass: synthesize valid magic + CRC32C + SHA-256 wrappers around fuzzed
    //    inner payloads so coverage-guided mutations explore `VisualKeyframe`, `KeyframeV2`, zlib
    //    inflation caps, `SegmentFooter` bounds, and sealed `scan_segment` paths without stalling on
    //    32-bit CRC32C or 256-bit SHA-256 walls.
    let mut meta_buf = [0u8; META_LEN];
    meta_buf[0..8].copy_from_slice(&META_MAGIC);
    let copy_meta = data.len().min(META_LEN - 12);
    meta_buf[8..8 + copy_meta].copy_from_slice(&data[..copy_meta]);
    let meta_crc = crc32c(&meta_buf[0..36]);
    meta_buf[36..40].copy_from_slice(&meta_crc.to_le_bytes());
    if let Ok(meta) = RecordingMeta::decode(&meta_buf) {
        assert_eq!(RecordingMeta::decode(&meta.encode()).expect("repaired meta round-trip"), meta);
    }
    meta_buf[8..10].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    meta_buf[10..12].copy_from_slice(&0u16.to_le_bytes());
    let meta_crc2 = crc32c(&meta_buf[0..36]);
    meta_buf[36..40].copy_from_slice(&meta_crc2.to_le_bytes());
    if let Ok(meta) = RecordingMeta::decode(&meta_buf) {
        assert_eq!(RecordingMeta::decode(&meta.encode()).expect("repaired meta v2 round-trip"), meta);
    }

    let mut ftr_buf = [0u8; SEGMENT_FOOTER_LEN];
    ftr_buf[0..8].copy_from_slice(&SEGMENT_FOOTER_MAGIC);
    let copy_ftr = data.len().min(SEGMENT_FOOTER_LEN - 12);
    ftr_buf[8..8 + copy_ftr].copy_from_slice(&data[..copy_ftr]);
    let ftr_crc = crc32c(&ftr_buf[0..68]);
    ftr_buf[68..72].copy_from_slice(&ftr_crc.to_le_bytes());
    if let Ok(footer) = SegmentFooter::decode(&ftr_buf) {
        assert_eq!(SegmentFooter::decode(&footer.encode()).expect("repaired footer round-trip"), footer);
    }

    if data.len() >= 2 {
        let kind = (data[0] % 5) + 1;
        let flags = data[1] & RECORD_FLAG_ZLIB;
        let mut ts_bytes = [0u8; 8];
        let ts_take = data.len().saturating_sub(2).min(8);
        ts_bytes[..ts_take].copy_from_slice(&data[2..2 + ts_take]);
        let raw_ts = u64::from_le_bytes(ts_bytes);
        let at_ms = if (data[1] & 2) == 0 { raw_ts & MAX_WAL_TIMESTAMP_MS } else { raw_ts };
        let payload_start = if (data[1] & 4) == 0 { 2 } else { (2 + ts_take).min(data.len()) };
        let payload = &data[payload_start..data.len().min(payload_start + 64 * 1024)];

        let framed = build_repaired_wal_record(kind, flags, at_ms, payload);
        check_wal_record(&framed);

        let clamped_ms = at_ms.min(MAX_WAL_TIMESTAMP_MS);
        let mut sealed = framed.clone();
        let mut record_count = 1u32;
        if (data[1] & 8) != 0 && payload.len() >= 2 {
            let rec2 = build_repaired_wal_record(2, 0, clamped_ms, &payload[..payload.len().min(64)]);
            sealed.extend_from_slice(&rec2);
            record_count = 2;
        }
        let records_end = sealed.len();
        let footer = SegmentFooter {
            first_ms: clamped_ms,
            last_ms: clamped_ms,
            records_end_offset: records_end as u64,
            record_count,
            records_sha256: hash_segment_records(&sealed),
        };
        sealed.extend_from_slice(&footer.encode());
        let repaired_scan = scan_segment(&sealed);
        assert!(repaired_scan.valid_records_end <= sealed.len());
    }
}

fn new_fuzz_vt(cols: u16, rows: u16, scrollback_lines: usize, image_bytes: usize) -> GhosttyEngine {
    let store = Arc::new(Mutex::new(ImageStore::new(image_bytes)));
    GhosttyEngine::new(GhosttyConfig {
        size: GridSize { cols: NonZeroU16::new(cols).unwrap(), rows: NonZeroU16::new(rows).unwrap() },
        cell_px: CellPx { width: 8, height: 16 },
        scrollback_lines,
        allow_images: true,
        terminfo_name: String::from("xterm-256color"),
        image_store: Some(store),
        host_name: String::from("host"),
    })
    .expect("fixed-size GhosttyEngine must construct")
}

/// Grid dimensions spanning narrow (`< 80`), standard (`80`), medium (`120`), and wide (`>= 132`)
/// widths so VT resizes like `DECCOLM` (80/132 cols) are exercised in both shrink and grow paths.
const FUZZ_GRID_SIZES: [(u16, u16); 6] = [(40, 12), (80, 24), (120, 24), (132, 16), (200, 8), (16, 4)];

fn fuzz_grid_at(index: usize) -> GridSize {
    let (cols, rows) = FUZZ_GRID_SIZES[index % FUZZ_GRID_SIZES.len()];
    GridSize { cols: NonZeroU16::new(cols).unwrap(), rows: NonZeroU16::new(rows).unwrap() }
}

/// Fuzzes the `libghostty-vt` FFI wrapper and PNG decoder against hostile byte streams, checking totality, mid-sequence chunk splits, bounded row/text extraction, and resizes.
pub fn fuzz_v2_vt(data: &[u8]) {
    let _ = apack_vt_ghostty::decode_png_rgba(data);

    let size_idx = usize::from(data.first().copied().unwrap_or(0));
    let (cols, rows) = FUZZ_GRID_SIZES[size_idx % FUZZ_GRID_SIZES.len()];
    let mut vt = new_fuzz_vt(cols, rows, 32, 256 * 1024);
    let mut events = Vec::new();
    // Split once at a data-derived offset so multi-byte CSI/OSC/DCS/UTF-8 sequences cross chunks.
    if data.len() >= 2 {
        let split = usize::from(data[1]) % data.len();
        vt.feed(&data[..split], &mut events);
        vt.feed(&data[split..], &mut events);
    } else {
        vt.feed(data, &mut events);
    }

    let meta = vt.meta();
    let _ = vt.palette_overrides();
    let _ = vt.images();
    let dirty = vt.take_dirty_viewport();
    let row_indices: Vec<u16> = if dirty.full_dirty { (0..meta.size.rows.get()).collect() } else { dirty.dirty_rows };
    let mut extracted = Vec::new();
    vt.extract_viewport_rows(&row_indices, &mut extracted);
    if meta.scrollback_lines > 0 {
        let mut sb_rows = Vec::new();
        let oldest = meta.first_active_line.saturating_sub(meta.scrollback_lines);
        let count = meta.scrollback_lines.min(8) as u32;
        vt.extract_history_rows(oldest, count, apack_proto::MAX_FRAME_PAYLOAD, &mut sb_rows);
        assert!(sb_rows.len() <= count as usize);
    }

    let end_line = meta.first_active_line.saturating_add(u64::from(meta.size.rows.get().saturating_sub(1)));
    let span = CellSpan {
        start: CellPos { line: meta.first_active_line, col: 0 },
        end: CellPos { line: end_line, col: meta.size.cols.get().saturating_sub(1) },
    };
    let _ = vt.text_of(span, 4096);
    let _ = vt.text_of_rect(span, 4096);
    let _ = vt.word_at(CellPos { line: meta.first_active_line, col: 0 }, " ");
    let _ = vt.line_at(meta.first_active_line);
    let mut matches = Vec::new();
    let _ = vt.search_lines(
        meta.first_active_line.saturating_sub(meta.scrollback_lines),
        end_line.saturating_add(1),
        "a",
        false,
        16,
        &mut matches,
    );
    let _ = vt.compress_step(2);
    // Snapshot export only: `restore_snapshot` has a target of its own (`fuzz_v2_snapshot`), which keeps
    // one engine for the whole run rather than building one per input as this target does.
    if data.len() >= 4 && (data[3] & 1) == 1 {
        let _ = vt.export_keyframe(64 * 1024);
    }

    if data.len() >= 3 && (data[2] & 1) == 1 {
        let next_size = fuzz_grid_at(size_idx + 1);
        let _ = vt.resize(next_size, CellPx { width: 8, height: 16 }, &mut events);
        let after_meta = vt.meta();
        let after_dirty = vt.take_dirty_viewport();
        let after_rows: Vec<u16> =
            if after_dirty.full_dirty { (0..after_meta.size.rows.get()).collect() } else { after_dirty.dirty_rows };
        extracted.clear();
        vt.extract_viewport_rows(&after_rows, &mut extracted);
        if after_meta.scrollback_lines > 0 {
            let mut after_sb = Vec::new();
            let oldest = after_meta.first_active_line.saturating_sub(after_meta.scrollback_lines);
            vt.extract_history_rows(
                oldest,
                after_meta.scrollback_lines.min(8) as u32,
                apack_proto::MAX_FRAME_PAYLOAD,
                &mut after_sb,
            );
        }
        let after_end =
            after_meta.first_active_line.saturating_add(u64::from(after_meta.size.rows.get().saturating_sub(1)));
        let after_span = CellSpan {
            start: CellPos { line: after_meta.first_active_line, col: 0 },
            end: CellPos { line: after_end, col: after_meta.size.cols.get().saturating_sub(1) },
        };
        let _ = vt.text_of_rect(after_span, 4096);
    }
}

/// Fuzzes the Kitty graphics APC scanner (`Scanner`, `Base64`, `rules`) and its integration with
/// `GhosttyEngine::feed_until_apc` without performing any host filesystem or shared-memory I/O.
pub fn fuzz_v2_kitty_apc(data: &[u8]) {
    // 1. Scanner chunk-split invariance: whole-slice scanning must match 1-byte streaming exactly.
    let whole = scan_once(data, data.len().max(1));
    let by_one = scan_once(data, 1);
    assert_eq!(whole, by_one);

    if let Some(load) = whole.1 {
        inspect_load_without_io(load);
    }

    // 2. Direct path-rule and base64 totality + round-trip invariants.
    let _ = rules::refused(data);
    let _ = rules::refused_once_opened(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = rules::split_windows_drive_path(text);
    }
    let _ = shared_memory_name(data);

    let mut b64 = Base64::default();
    for &b in data {
        b64.push(b);
    }
    let _ = b64.finish();

    if data.len() <= PATH_BYTES + 16 {
        let enc = encoded(data);
        let mut dec = Base64::default();
        for &b in &enc {
            dec.push(b);
        }
        match dec.finish() {
            Decoded::Name(out) => {
                assert!(data.len() <= PATH_BYTES);
                assert_eq!(out, data);
            }
            Decoded::TooLong => assert!(data.len() > PATH_BYTES),
            Decoded::Refused => panic!("encoded() output must always decode cleanly"),
        }
    }

    // 3. End-to-end `GhosttyEngine::feed_until_apc` + `Scanner` shard loop (zero host I/O).
    let (cols, rows) = FUZZ_GRID_SIZES[usize::from(data.first().copied().unwrap_or(0)) % FUZZ_GRID_SIZES.len()];
    let mut vt = new_fuzz_vt(cols, rows, 16, 256 * 1024);
    let mut scanner = Scanner::default();
    let mut events = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if !scanner.reading() {
            let (used, entered_apc) = vt.feed_until_apc(rest, &mut events);
            assert!(used > 0 || entered_apc, "feed_until_apc must make forward progress");
            rest = &rest[used..];
            if entered_apc {
                scanner.begin();
            }
        } else {
            let mut passthrough = Vec::new();
            let (used, maybe_load) = scanner.read(rest, |b| passthrough.extend_from_slice(b));
            assert!(used > 0 || !scanner.reading(), "scanner.read must make forward progress");
            rest = &rest[used..];
            if !passthrough.is_empty() {
                vt.feed(&passthrough, &mut events);
            }
            if let Some(load) = maybe_load {
                let refusal = apack_vt_ghostty::NamedImageProbe::parse(load.refusal())
                    .expect("Load::refusal must always be a valid NamedImageProbe");
                inspect_load_without_io(load);
                vt.feed_named_probe(&refusal, &mut events);
            }
        }
    }
    let meta = vt.meta();
    let row_indices: Vec<u16> = (0..meta.size.rows.get()).collect();
    let mut extracted = Vec::new();
    vt.extract_viewport_rows(&row_indices, &mut extracted);
    let _ = vt.images();
}

fn scan_once(data: &[u8], chunk_size: usize) -> (Vec<u8>, Option<Load>, usize) {
    let mut scanner = Scanner::default();
    scanner.begin();
    let mut passthrough = Vec::new();
    let mut consumed = 0usize;
    for chunk in data.chunks(chunk_size.max(1)) {
        let (used, load) = scanner.read(chunk, |b| passthrough.extend_from_slice(b));
        consumed += used;
        if load.is_some() || !scanner.reading() {
            return (passthrough, load, consumed);
        }
        assert_eq!(used, chunk.len());
    }
    (passthrough, None, consumed)
}

fn inspect_load_without_io(load: Load) {
    let _ = load.quiet();
    let _ = load.askable();
    let _ = load.read_unasked();
    let _ = load.refusal();
    let _ = load.asked();
    let _ = load.within_file_limit(4096);
    let _ = load.range(4096);
    let _ = load.range(0);
    match load.source() {
        Source::File(path) => {
            let _ = rules::refused(path);
            let _ = rules::refused_once_opened(path);
        }
        Source::SharedMemory(name) => {
            assert!(shared_memory_name(name));
        }
        Source::Unreadable => {}
    }
    assert!(load.refuse().body().is_err());
}

/// The most a fuzzed snapshot export may take
const SNAPSHOT_CAP: usize = 64 * 1024;

thread_local! {
    /// The one engine `fuzz_v2_snapshot` restores into, and the snapshot it is reset to between inputs.
    ///
    /// **Kept for the whole run, not built per input.** `restore_snapshot` holds the live and the restored
    /// `Terminal` together until it commits (each with a 400 KiB pool), and under ASan's large-allocation
    /// path an engine built and dropped per input grew RSS by about 940 KiB a call until libFuzzer's 2 GiB
    /// cap killed the run. One engine restored into frees the replaced `Terminal` on every success.
    static SNAPSHOT_VT: RefCell<Option<(GhosttyEngine, Vec<u8>)>> = const { RefCell::new(None) };
}

/// Fuzzes `GhosttyEngine::restore_snapshot` with arbitrary bytes, as a recording directory can hand it.
///
/// Holds it to what it promises: a snapshot it refuses leaves the engine exactly as it was, and one it
/// takes is a terminal whose own snapshot restores to itself (export, restore, export gives the same
/// bytes). Every input starts from the same baseline state, so a failure reproduces from its input alone.
pub fn fuzz_v2_snapshot(data: &[u8]) {
    SNAPSHOT_VT.with_borrow_mut(|slot| {
        let (vt, baseline) = slot.get_or_insert_with(|| {
            let mut vt = new_fuzz_vt(80, 24, 64, 256 * 1024);
            let mut events = Vec::new();
            vt.feed(b"\x1b[1;31mbaseline\x1b[0m\r\n\x1b]8;;https://example.test\x07link\x1b]8;;\x07\r\n", &mut events);
            let baseline = vt.export_snapshot(SNAPSHOT_CAP).expect("the baseline exports");
            (vt, baseline)
        });
        match vt.restore_snapshot(data) {
            Err(_) => {
                let after = vt.export_snapshot(SNAPSHOT_CAP).expect("an untouched engine exports");
                assert!(after == *baseline, "a refused snapshot must leave the engine as it was");
            }
            Ok(()) => {
                let meta = vt.meta();
                let rows: Vec<u16> = (0..meta.size.rows.get()).collect();
                let mut extracted = Vec::new();
                vt.extract_viewport_rows(&rows, &mut extracted);
                assert!(extracted.len() <= rows.len());
                let _ = vt.images();
                let _ = vt.palette_overrides();
                if let Ok(first) = vt.export_snapshot(SNAPSHOT_CAP) {
                    vt.restore_snapshot(&first).expect("a snapshot the engine exported restores");
                    let second = vt.export_snapshot(SNAPSHOT_CAP).expect("a restored snapshot exports again");
                    assert!(first == second, "export, restore, export must give the same snapshot");
                }
                vt.restore_snapshot(baseline).expect("the baseline restores");
            }
        }
    });
}

/// The marks key `fuzz_v2_marks` runs keyed sessions with; seeds carry it so vouched marks are reached
pub const MARKS_FUZZ_KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";

/// Fuzzes the shell-marks tracker (`OSC 633` and `OSC 133` bodies, cwd reports, epoch changes, exits,
/// WAL marks checkpoints and keyframe restores) and the restore of a `SessionMachine` from a keyframe and
/// a tail of PTY output, as a recording directory supplies them.
///
/// `data[0]`: bit 0 runs the session keyed, bit 1 picks the keyframe restore over the tracker ops. Every
/// command either side produces must reach a view intact (encode and decode to itself, which holds its
/// ids and timestamps to the wire's u64 range), the ring stays bounded, and an unkeyed tracker never
/// produces a vouched exit.
pub fn fuzz_v2_marks(data: &[u8]) {
    let Some((&flags, rest)) = data.split_first() else { return };
    let key = MarksKey::parse(MARKS_FUZZ_KEY).expect("the fuzz key is a valid marks key");
    let mode = if flags & 1 == 1 { MarksMode::Keyed(key) } else { MarksMode::Claimed };
    if flags & 2 == 0 {
        fuzz_marks_ops(mode, key, rest);
    } else {
        fuzz_marks_restore(mode, rest);
    }
}

fn check_commands(commands: &[CommandRecord]) {
    assert!(commands.len() <= apack_proto::MAX_COMMANDS);
    for record in commands {
        check_command(record);
    }
}

fn check_command(record: &CommandRecord) {
    let msg = BrokerMsg::CommandStarted(Box::new(record.clone()));
    let mut w = Writer::new();
    msg.encode(&mut w);
    let decoded = BrokerMsg::decode(msg.msg_type(), w.as_slice()).expect("a command the broker holds decodes");
    assert!(decoded == msg, "a command must reach a view as the broker holds it: {record:?}");
}

/// `[op][len][payload; len]...` applied to one tracker.
fn fuzz_marks_ops(mode: MarksMode, key: MarksKey, mut ops: &[u8]) {
    // Allow slightly more than `MAX_COMMANDS` (256) steps so ring eviction is reachable
    // while bounding worst-case work on 64 KiB fuzz-smoke inputs.
    const MAX_OPS: usize = apack_proto::MAX_COMMANDS + 32;
    let mut tracker = MarksTracker::new(mode);
    let mut effects = Vec::new();
    // Each mark's anchor is the line it was made on. The text before `gone` has left the history.
    let mut gone = 0u64;
    let place = |gone: u64| move |at: AnchorId| at.0.checked_sub(gone).map(|line| AnchorPos { line, col: 0 });
    let mut now = 1_700_000_000_000u64;
    let mut steps = 0usize;
    while let [op, len, tail @ ..] = ops {
        if steps >= MAX_OPS {
            break;
        }
        steps += 1;
        let (payload, next) = tail.split_at(usize::from(*len).min(tail.len()));
        ops = next;
        let text = String::from_utf8_lossy(payload);
        let at = Some(AnchorId(u64::from(*op) * 3));
        // Mostly forward in small steps, and now and then far ahead, as a hostile recording's stamps can be
        now =
            if op & 0x80 == 0 { now.saturating_add(u64::from(*len)) } else { now.saturating_mul(u64::from(*len) + 2) };
        let wall = WallMs::from_millis(now);
        let as_u64 = || {
            let mut bytes = [0u8; 8];
            let n = payload.len().min(8);
            bytes[..n].copy_from_slice(&payload[..n]);
            u64::from_le_bytes(bytes)
        };
        match op % 8 {
            0 => tracker.on_osc633(&text, at, wall, &mut effects),
            1 => tracker.on_osc133(&text, at, wall, &mut effects),
            2 => {
                let _ = tracker.on_cwd(&text);
            }
            3 => gone = u64::from(*len) * 3,
            4 => tracker.on_session_exit(wall, &mut effects),
            5 => tracker
                .apply_wal_marks(if payload.first().is_some_and(|b| b & 1 == 1) { Some(key) } else { None }, as_u64()),
            6 => {
                let restored_mode = tracker.mode();
                let (last_seq, active, refused) = (tracker.last_seq(), tracker.active_vouched_seq(), tracker.refused());
                let cwd = tracker.last_cwd().map(str::to_owned);
                tracker.restore_from_keyframe(
                    restored_mode,
                    last_seq,
                    active,
                    refused,
                    cwd,
                    tracker.commands(place(gone)),
                );
            }
            _ => tracker.prepare_for_live_after_restore(mode, wall),
        }
        for effect in effects.drain(..) {
            match effect {
                MarkEffect::CommandStarted(command) | MarkEffect::CommandFinished(command) => {
                    let record = command.resolve(place(gone));
                    check_command(&record);
                    if !matches!(tracker.mode(), MarksMode::Keyed(_)) {
                        assert!(
                            !matches!(record.outcome, CommandOutcome::Exited(_)),
                            "an unkeyed session never vouches for an exit: {record:?}"
                        );
                    }
                }
                MarkEffect::PromptArrived | MarkEffect::CwdChanged(_) => {}
            }
        }
    }
    assert!(tracker.anchors().len() <= MAX_ANCHORS);
    check_commands(&tracker.commands(place(gone)));
}

/// A keyframe's marks state and command ring, decoded as a recording holds them, restored into a
/// `SessionMachine` with the rest of the input replayed after it as PTY output.
fn fuzz_marks_restore(mode: MarksMode, data: &[u8]) {
    let mut r = Reader::new(data);
    let marks_last_seq = r.var_u64().unwrap_or(0);
    let marks_active_vouched_seq = r.opt(Reader::var_u64).unwrap_or(None);
    let marks_refused = r.var_u64().unwrap_or(0);
    let commands = r.vec_bounded(apack_proto::MAX_COMMANDS, "commands", CommandRecord::decode).unwrap_or_default();
    let output = &data[data.len() - r.remaining()..];
    let split = output.first().map_or(0, |&b| usize::from(b) % (output.len() + 1));
    let (first, second) = output.split_at(split);
    let keyframe = RestoreKeyframe {
        cell_px: CellPx { width: 8, height: 16 },
        marks_mode: mode,
        marks_last_seq,
        marks_active_vouched_seq,
        marks_refused,
        last_cwd: None,
        commands,
    };
    let tail = [
        ReplayRecord::Output { at_ms: WallMs::from_millis(1_700_000_000_000), bytes: first },
        ReplayRecord::Output { at_ms: WallMs::from_millis(u64::MAX), bytes: second },
    ];
    // The simulator's VT, which reports OSC 633/133 bodies as the real one does: this target is about the
    // marks and the restore, and an FFI engine per input only grew ASan's RSS (`fuzz_v2_vt` covers it)
    let vt = apack_sim::mock_vt::MockVt::new(
        GridSize { cols: NonZeroU16::new(40).unwrap(), rows: NonZeroU16::new(12).unwrap() },
        16,
    );
    let id = SessionId::new(1).expect("1 is a session id");
    let (mut machine, replay) = SessionMachine::replaying(id, vt, ResizePolicy::LatestActive, keyframe);
    for record in &tail {
        machine.replay_record(record);
    }
    machine.finish_replay(replay, ReplayFinish::Historical, &mut Vec::new());
    check_commands(&machine.commands());
}

fn encode_client_wire_frame(stream: StreamId, req_id: RequestId, msg: &ClientMsg) -> Vec<u8> {
    let mut w = Writer::new();
    msg.encode(&mut w);
    let mut framed = Vec::new();
    encode_frame(stream, msg.msg_type(), req_id, w.as_slice(), &mut framed).expect("client frame encodes");
    framed
}

fn check_outbound_broker_msg(msg: &BrokerMsg) {
    let mut w = Writer::new();
    msg.encode(&mut w);
    assert!(w.as_slice().len() <= apack_proto::MAX_FRAME_PAYLOAD, "broker message payload must stay within wire cap");
    let decoded = BrokerMsg::decode(msg.msg_type(), w.as_slice()).expect("outbound BrokerMsg must round-trip decode");
    assert_eq!(decoded, *msg);
}

fn check_broker_invariants(broker: &BrokerCore, conns: &[ConnId]) {
    let cap = broker.max_queue_bytes();
    for &conn in conns {
        if let Some(used) = broker.connection_budget_used(conn) {
            assert!(used <= cap, "connection budget used {used} exceeded cap {cap}");
        }
    }
    let _ = broker.metrics_snapshot();
}

/// Stateful sans-IO fuzzer for `BrokerCore`, `AuthConfig`, `LeaseTable`, `OutboundQueue`,
/// `MemoryBudget`, `FramePacer`, `RawOutputFlow`, and `degrade_frame_to_wire_cap`.
pub fn fuzz_v2_broker_core(data: &[u8]) {
    let Some((&config_byte, mut ops)) = data.split_first() else { return };
    let secret = AuthSecret::new([0x5A; 32]);
    let auth = if (config_byte & 1) == 1 { AuthConfig::Required(secret.clone()) } else { AuthConfig::None };
    let queue_cap = if (config_byte & 2) == 2 { 64 * 1024 } else { 512 * 1024 };
    let mut broker = BrokerCore::with_queue_cap(auth, queue_cap);

    let conn1 = ConnId::new(1).expect("1");
    let conn2 = ConnId::new(2).expect("2");
    let conns = [conn1, conn2];
    let sess1 = SessionId::new(1).expect("1");
    let sess2 = SessionId::new(2).expect("2");
    let sessions = [sess1, sess2];
    let mut now = TimestampMs::from_millis(1_000);
    let mut actions = Vec::new();
    let mut next_req = 1u32;

    let _ = broker.open_connection(conn1, [0x22; 32], now);
    let _ = broker.open_connection(conn2, [0x33; 32], now);
    broker.register_session(sess1, SessionLifetime::LeaseBound, false, &mut actions);
    broker.register_session(sess2, SessionLifetime::Kept, false, &mut actions);

    // Optional pre-authenticated fast path on conn1 so mutations immediately reach post-auth
    // lease, attach/detach, flow-control, and frame-degradation state transitions.
    if (config_byte & 4) != 0 {
        let client_nonce = [0x11; 32];
        let hello = encode_client_wire_frame(
            StreamId::CONTROL,
            RequestId::from_raw(next_req),
            &ClientMsg::Hello {
                protocol_version: apack_proto::PROTOCOL_VERSION,
                client_nonce,
                client_name: String::from("fuzz-core"),
            },
        );
        next_req = next_req.wrapping_add(1).max(1);
        broker.feed_bytes(conn1, &hello, now, &mut actions);
        if (config_byte & 1) == 1 {
            let proof = compute_client_proof(&secret, &client_nonce, &[0x22; 32]);
            let auth_frame = encode_client_wire_frame(
                StreamId::CONTROL,
                RequestId::from_raw(next_req),
                &ClientMsg::AuthProof { hmac: proof },
            );
            next_req = next_req.wrapping_add(1).max(1);
            broker.feed_bytes(conn1, &auth_frame, now, &mut actions);
        }
    }

    let grid = GridSize { cols: NonZeroU16::new(80).unwrap(), rows: NonZeroU16::new(24).unwrap() };
    let cell_px = CellPx { width: 8, height: 16 };
    let mut pending_attaches: Vec<(ConnId, NonZeroStreamId, StreamAttachmentId)> = Vec::new();
    let mut active_attaches: Vec<(ConnId, NonZeroStreamId, StreamAttachmentId)> = Vec::new();
    let mut oversized_remaining = 2usize;
    let mut steps = 0usize;

    while let [op, len, tail @ ..] = ops {
        if steps >= 128 {
            break;
        }
        steps += 1;
        let take = usize::from(*len).min(tail.len());
        let (payload, next) = tail.split_at(take);
        ops = next;

        let conn = conns[usize::from(*op >> 6) & 1];
        let sess = sessions[usize::from(*op >> 5) & 1];
        let stream_num = u32::from((*op >> 3) & 3) + 1;
        let stream_nz = NonZeroStreamId::new(stream_num).expect("1..=4");
        let stream_id = stream_nz.as_stream_id();

        match op & 0x07 {
            0 => {
                // Raw byte feeding (tests framing, FIN handling, handshake/auth errors, slow readers).
                broker.feed_bytes(conn, payload, now, &mut actions);
            }
            1 => {
                // Structured framed client operations.
                let sub_op = payload.first().copied().unwrap_or(0);
                let req = RequestId::from_raw(next_req);
                next_req = next_req.wrapping_add(1).max(1);
                let (target_stream, msg) = match sub_op % 12 {
                    0 => {
                        let bits = payload.get(1).copied().unwrap_or(SubFlags::VIEW | SubFlags::EVENTS);
                        let flags = SubFlags::from_bits(bits & SubFlags::ALL_MASK)
                            .unwrap_or_else(|| SubFlags::from_bits(SubFlags::VIEW).unwrap());
                        let credit = u32::from(payload.get(2).copied().unwrap_or(64)) * 1024;
                        let max_frames = u16::from(payload.get(3).copied().unwrap_or(4));
                        let max_bytes = u32::from(payload.get(4).copied().unwrap_or(64)) * 1024;
                        let vp_flags = payload.get(5).copied().unwrap_or(0);
                        (
                            StreamId::CONTROL,
                            ClientMsg::Attach {
                                session: sess,
                                stream_id: stream_nz,
                                flags,
                                initial_viewport: Some(ViewportHint {
                                    size: grid,
                                    cell_px,
                                    visible: (vp_flags & 1) == 0,
                                    focused: (vp_flags & 2) == 0,
                                }),
                                initial_output_credit: credit,
                                initial_frame_credit: FrameCredit { max_frames, max_bytes },
                            },
                        )
                    }
                    1 => (StreamId::CONTROL, ClientMsg::Detach { stream_id: stream_nz }),
                    2 => {
                        let kind = match payload.get(1).copied().unwrap_or(0) % 3 {
                            0 => LeaseKind::BrokerImmediate,
                            1 => LeaseKind::BrokerGrace {
                                grace_ms: LeaseGraceMs::new(500).expect("500ms valid"),
                                resume_token: ResumeToken::new([0x77; 32]).expect("non-zero token"),
                            },
                            _ => LeaseKind::Session(sess),
                        };
                        (StreamId::CONTROL, ClientMsg::AcquireLease { kind })
                    }
                    3 => {
                        let lease_id = u64::from(payload.get(1).copied().unwrap_or(1));
                        (StreamId::CONTROL, ClientMsg::ReleaseLease { lease_id })
                    }
                    4 => (
                        StreamId::CONTROL,
                        ClientMsg::Keep { session: sess, kept: payload.get(1).is_some_and(|&b| (b & 1) == 1) },
                    ),
                    5 => {
                        let seq = u64::from(payload.get(1).copied().unwrap_or(1));
                        let max_frames = u16::from(payload.get(2).copied().unwrap_or(4));
                        let max_bytes = u32::from(payload.get(3).copied().unwrap_or(64)) * 1024;
                        (stream_id, ClientMsg::FrameAck { seq, credit: FrameCredit { max_frames, max_bytes } })
                    }
                    6 => {
                        let bytes = u32::from(payload.get(1).copied().unwrap_or(64)) * 1024;
                        (stream_id, ClientMsg::OutputCredit { bytes })
                    }
                    7 => (StreamId::CONTROL, ClientMsg::ListSessions),
                    8 => (StreamId::CONTROL, ClientMsg::Metrics),
                    9 => (StreamId::CONTROL, ClientMsg::Kill { session: sess }),
                    10 => (
                        StreamId::CONTROL,
                        ClientMsg::Signal { session: sess, signal: SignalKind::Term, scope: SignalScope::Group },
                    ),
                    _ => (
                        StreamId::CONTROL,
                        ClientMsg::Spawn(Box::new(SpawnSpec {
                            argv: vec![String::from("/bin/sh")],
                            cwd: None,
                            env: Vec::new(),
                            size: grid,
                            cell_px,
                            scrollback_limit: 64,
                            marks_key: None,
                            resize_policy: ResizePolicy::LatestActive,
                            record_dir: None,
                            restore_from: None,
                            image_files: false,
                            kept: payload.get(1).is_some_and(|&b| (b & 1) == 1),
                        })),
                    ),
                };
                let frame = encode_client_wire_frame(target_stream, req, &msg);
                broker.feed_bytes(conn, &frame, now, &mut actions);
            }
            2 => {
                // Advance monotonic clock and poll timers (handshake timeouts + lease graces).
                let delta = u64::from(payload.first().copied().unwrap_or(50)) * 50;
                now = now.saturating_add(delta);
                broker.poll_timers(now, &mut actions);
            }
            3 => {
                // Drain outbound frames and verify strict wire cap + lossless round-trip.
                for _ in 0..8 {
                    let Some(qm) = broker.pop_outbound(conn) else { break };
                    assert!(
                        qm.encoded_bytes <= MAX_WIRE_FRAME_BYTES,
                        "outbound queued frame {} exceeded wire cap",
                        qm.encoded_bytes
                    );
                    check_outbound_broker_msg(&qm.msg);
                }
            }
            4 => {
                // Confirm pending attaches and publish view frames (including oversized degradation cases).
                for (c, s, att) in pending_attaches.drain(..) {
                    if broker.confirm_attach(c, s, att) {
                        active_attaches.push((c, s, att));
                    }
                }
                active_attaches.retain(|&(c, s, att)| broker.is_attachment_active(c, s, att));
                if let Some(&(c, s, att)) = active_attaches.last() {
                    let oversized = oversized_remaining > 0 && payload.first().is_some_and(|&b| (b & 1) == 1);
                    if oversized {
                        oversized_remaining -= 1;
                    }
                    let rows = if oversized {
                        // 65 rows x 1_024 links = 66_560 > MAX_TOTAL_PACKED_LINKS (65_536), so
                        // `degrade_frame_to_wire_cap` actually fires and shrinks the frame to fit
                        // cleanly within both `MAX_TOTAL_PACKED_LINKS` and `queue_cap`.
                        let mut links = Vec::with_capacity(1_024);
                        links.push(String::new());
                        for _ in 1..1_024 {
                            links.push(String::from("a"));
                        }
                        (0..65u64)
                            .map(|line| PackedRow {
                                line,
                                flags: 0,
                                text: String::from("x"),
                                runs: Vec::new(),
                                styles: vec![PackedStyle::default()],
                                links: links.clone(),
                                pieces: Vec::new(),
                            })
                            .collect()
                    } else {
                        let mut text = String::from_utf8_lossy(payload).into_owned();
                        if text.len() > apack_proto::MAX_PACKED_ROW_TEXT_BYTES {
                            text.truncate(text.floor_char_boundary(apack_proto::MAX_PACKED_ROW_TEXT_BYTES));
                        }
                        vec![PackedRow {
                            line: 0,
                            flags: 0,
                            text,
                            runs: Vec::new(),
                            styles: vec![PackedStyle::default()],
                            links: vec![String::new()],
                            pieces: Vec::new(),
                        }]
                    };
                    let frame = Box::new(FrameUpdate {
                        seq: 0,
                        epoch: 1,
                        size: grid,
                        first_active_line: 0,
                        scrollback_lines: 0,
                        scroll_delta: 0,
                        cursor: CursorState {
                            col: 0,
                            row: 0,
                            shape: CursorShape::Block,
                            blinking: false,
                            hidden: false,
                        },
                        modes: ViewModes::default(),
                        palette: None,
                        rows,
                        images_gen: 0,
                        full_sync: true,
                    });
                    if payload.get(1).is_some_and(|&b| (b & 1) == 1) {
                        broker.publish_final_view(c, s, att, &FinalView::new(*frame), now, &mut actions);
                    } else {
                        let _ = broker.try_publish_frame(c, s, att, frame, now, &mut actions);
                    }
                }
            }
            5 => {
                // Publish raw PTY output (exercises UTF-8 splitting, credit debt, and OutputDropped).
                broker.publish_raw_output(sess, payload, now, &mut actions);
            }
            6 => {
                // Re-open or close connection / update kept / unregister+re-register session.
                match payload.first().copied().unwrap_or(0) % 4 {
                    0 => broker.set_session_kept(sess, payload.get(1).is_some_and(|&b| (b & 1) == 1)),
                    1 => {
                        broker.unregister_session(sess, "fuzz-exit", now, &mut actions);
                        broker.register_session(sess, SessionLifetime::LeaseBound, false, &mut actions);
                    }
                    2 => {
                        if let Some((c, s, att)) = pending_attaches.pop() {
                            broker.abort_attach(c, s, att);
                        }
                    }
                    _ => {
                        let _ = broker.open_connection(conn, [0x44; 32], now);
                    }
                }
            }
            _ => {
                broker.close_connection(conn, apack_core::broker::CloseReason::TransportClosed, now, &mut actions);
                let _ = broker.open_connection(conn, [0x55; 32], now);
            }
        }

        for action in actions.drain(..) {
            if let BrokerAction::StreamAttached { conn, stream_id, attachment_id, .. } = action {
                pending_attaches.push((conn, stream_id, attachment_id));
            }
        }
        check_broker_invariants(&broker, &conns);
    }

    // Drain any remaining outbound messages on both connections and verify round-trips.
    for &conn in &conns {
        while let Some(qm) = broker.pop_outbound(conn) {
            assert!(qm.encoded_bytes <= MAX_WIRE_FRAME_BYTES);
            check_outbound_broker_msg(&qm.msg);
        }
    }
    check_broker_invariants(&broker, &conns);
}

fn check_status_table_invariants(table: &StatusTable) {
    let all = table.all();
    assert!(all.len() <= apack_proto::MAX_STATUSES, "StatusTable exceeded MAX_STATUSES: {}", all.len());
    for rec in all {
        if rec.state != StatusState::Blocked {
            assert!(rec.kind.is_none(), "non-Blocked StatusRecord must have kind == None: {rec:?}");
        }
        if let Some(p) = rec.progress {
            assert!(p <= 100, "StatusRecord progress must be <= 100: {p}");
        }
        check_outbound_broker_msg(&BrokerMsg::ProgramStatus(Box::new(rec)));
    }
}

/// A status report drawn from `payload`: a byte each for its state, kind and progress, then its id, app, title
/// and message, a NUL between two of them.
fn status_update(payload: &[u8]) -> ProgramStatusUpdate {
    let (head, text) = payload.split_at(payload.len().min(3));
    let [state, kind, progress] = std::array::from_fn(|i| head.get(i).copied().unwrap_or(0));
    let text = String::from_utf8_lossy(text);
    let mut fields = text.split('\0').map(str::to_owned);
    let id = fields.next().unwrap_or_default();
    let state = match state % 6 {
        0 => return ProgramStatusUpdate::Clear { id },
        1 => StatusState::Idle,
        2 => StatusState::Working,
        3 => StatusState::Done,
        4 => StatusState::Blocked,
        _ => StatusState::Error,
    };
    let kinds = [None, Some(BlockedKind::Permission), Some(BlockedKind::Question), Some(BlockedKind::Auth)];
    ProgramStatusUpdate::Set {
        id,
        state,
        kind: kinds[usize::from(kind % 4)],
        progress: (progress != 0).then_some(progress),
        app: fields.next(),
        title: fields.next(),
        message: fields.next(),
    }
}

/// Stateful sans-IO fuzzer for `SessionMachine` (live PTY feed, `SearchWatch` deltas,
/// `WaitCondition::Text`/`Status`/`Prompt`, `ViewSubscriber::apply_dirty`, `budget_frame_rows`,
/// resize arbitration, DEC 2026 sync holds) and `StatusTable` (reports, ancestor `app` inheritance, LRU eviction, freeze/unfreeze, and `confirm_foreground_app`).
pub fn fuzz_v2_session_status(data: &[u8]) {
    let Some((&flags, mut ops)) = data.split_first() else { return };

    // 1. A `StatusTable` of its own, given reports directly.
    let mut table = StatusTable::new();
    let mut status_effects = Vec::new();
    let mut wall = WallMs::from_millis(1_700_000_000_000);

    // 2. Live `SessionMachine<MockVt>` with two multiplexed streams.
    let policy = match flags % 3 {
        0 => ResizePolicy::LatestActive,
        1 => ResizePolicy::MinFit,
        _ => ResizePolicy::ExplicitOverride,
    };
    let grid = GridSize { cols: NonZeroU16::new(40).unwrap(), rows: NonZeroU16::new(12).unwrap() };
    let cell_px = CellPx { width: 8, height: 16 };
    let vt = apack_sim::mock_vt::MockVt::new(grid, 64);
    let mut session = SessionMachine::with_pty_write_cap(
        SessionId::new(1).expect("1"),
        vt,
        policy,
        MarksMode::Claimed,
        cell_px,
        8 * 1024,
    );
    let mut effects = Vec::new();
    let mut now = TimestampMs::from_millis(1_000);
    let conn1 = ConnId::new(1).expect("1");
    let conn2 = ConnId::new(2).expect("2");
    let s1 = (conn1, NonZeroStreamId::new(1).expect("1"));
    let s2 = (conn2, NonZeroStreamId::new(2).expect("2"));
    let att1 = StreamAttachmentId::new(1).expect("1");
    let att2 = StreamAttachmentId::new(2).expect("2");
    let view_flags = SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).expect("flags");
    session.attach_stream(
        s1,
        att1,
        view_flags,
        Some(ViewportHint { size: grid, cell_px, visible: true, focused: true }),
        &mut effects,
    );
    session.attach_stream(s2, att2, view_flags, None, &mut effects);

    let mut next_req = 1u32;
    let mut steps = 0usize;
    while let [op, len, tail @ ..] = ops {
        if steps >= 128 {
            break;
        }
        steps += 1;
        let take = usize::from(*len).min(tail.len());
        let (payload, next) = tail.split_at(take);
        ops = next;

        wall = WallMs::from_millis(wall.as_millis().saturating_add(u64::from(*len) + 1));
        let (key, att) = if (*op & 0x80) == 0 { (s1, att1) } else { (s2, att2) };
        let req = RequestId::from_raw(next_req);
        next_req = next_req.wrapping_add(1).max(1);

        match op & 0x0F {
            0 => {
                // Feed raw PTY output into SessionMachine (exercises VT, marks, OSC 7501, search dirtying, waiters).
                session.on_pty_output(payload, now, wall, &mut effects);
            }
            1 => {
                // A report for the standalone StatusTable.
                table.ingest_update(status_update(payload), wall, &mut status_effects);
                check_status_table_invariants(&table);
            }
            2 => {
                // Confirm foreground process on pending status entries + fuzz `confirm_foreground_app`.
                let text = String::from_utf8_lossy(payload);
                let argv: Vec<String> = text.split('\0').map(str::to_owned).collect();
                let confirmed = confirm_foreground_app(
                    argv.first().map_or("claude", String::as_str),
                    if argv.len() > 1 { Some(&argv[1..]) } else { None },
                );
                for (id, changed, _) in table.pending_fg_verifications() {
                    let _ = table.apply_confirmation(&id, changed, confirmed, &mut status_effects);
                }
                for (id, changed, _) in session.pending_fg_verifications() {
                    session.apply_status_confirmation(&id, changed, confirmed, now, &mut effects);
                }
                check_status_table_invariants(&table);
            }
            3 => {
                // StatusTable lifecycle boundaries: command finished, session exit, or clear_all.
                match payload.first().copied().unwrap_or(0) % 3 {
                    0 => table.clear_active_on_command_finished(&mut status_effects),
                    1 => table.on_session_exit(&mut status_effects),
                    _ => table.clear_all(&mut status_effects),
                }
                check_status_table_invariants(&table);
            }
            4 => {
                // Incremental SearchWatch registration/update/clear.
                let query = String::from_utf8_lossy(payload).into_owned();
                let case_sensitive = (*op & 0x40) != 0;
                session.handle_stream_msg(key, att, req, ClientMsg::SetSearch { query, case_sensitive }, &mut effects);
            }
            5 => {
                // Register reactive Wait (Text, Idle, Status, Exit).
                let cond = match payload.first().copied().unwrap_or(0) % 4 {
                    0 => WaitCondition::Text(String::from_utf8_lossy(&payload[1.min(payload.len())..]).into_owned()),
                    1 => WaitCondition::Idle,
                    2 => WaitCondition::Status(vec![StatusState::Blocked, StatusState::Done]),
                    _ => WaitCondition::Exit,
                };
                session.register_wait(key.0, req, cond, 250, now, &mut effects);
            }
            6 => {
                // ViewportHint arbitration / ExplicitResize.
                let cols = u16::from(payload.first().copied().unwrap_or(80)).clamp(4, 160);
                let rows = u16::from(payload.get(1).copied().unwrap_or(24)).clamp(2, 60);
                let size = GridSize { cols: NonZeroU16::new(cols).unwrap(), rows: NonZeroU16::new(rows).unwrap() };
                let msg = if (*op & 0x40) == 0 {
                    ClientMsg::ViewportHint(ViewportHint {
                        size,
                        cell_px,
                        visible: (*op & 0x20) == 0,
                        focused: (*op & 0x10) == 0,
                    })
                } else {
                    ClientMsg::ExplicitResize { size, cell_px }
                };
                session.handle_stream_msg(key, att, req, msg, &mut effects);
            }
            7 => {
                // Advance time and poll SessionMachine timers (sync hold, search coalesce, text wait, wait timeout).
                let delta = u64::from(payload.first().copied().unwrap_or(50)) * 20;
                now = now.saturating_add(delta);
                session.poll_timers(now, &mut effects);
            }
            8 => {
                // Publish view frame (exercises ViewSubscriber::apply_dirty + budget_frame_rows) and verify wire round-trip.
                let _ = session.try_publish_view(key, |frame| {
                    check_outbound_broker_msg(&BrokerMsg::Frame(frame));
                    true
                });
            }
            9 => {
                // PTY Write / Key / Paste + drain PTY write buffer.
                let msg = match payload.first().copied().unwrap_or(0) % 3 {
                    0 => ClientMsg::Write { data: payload.to_vec() },
                    1 => ClientMsg::Paste {
                        text: String::from_utf8_lossy(payload).into_owned(),
                        allow_unsafe: (*op & 0x40) != 0,
                    },
                    _ => ClientMsg::Key(KeyInput {
                        code: String::from("Enter"),
                        action: KeyAction::Press,
                        modifiers: modifier::CTRL,
                        text: String::from("\r"),
                        unshifted_codepoint: 13,
                        composed: false,
                    }),
                };
                session.handle_stream_msg(key, att, req, msg, &mut effects);
                let mut written = Vec::new();
                session.peek_pty_write(256, &mut written);
                session.consume_pty_write(written.len());
            }
            10 => {
                // FetchRows / TextOf / TextOfRect / WordAt / LineAt queries.
                let meta = session.vt().meta();
                let end_line = meta.first_active_line.saturating_add(u64::from(meta.size.rows.get().saturating_sub(1)));
                let span = CellSpan {
                    start: CellPos { line: meta.first_active_line, col: 0 },
                    end: CellPos { line: end_line, col: meta.size.cols.get().saturating_sub(1) },
                };
                let msg = match payload.first().copied().unwrap_or(0) % 5 {
                    0 => ClientMsg::FetchRows {
                        epoch: meta.epoch,
                        from_line: meta.first_active_line.saturating_sub(8),
                        count: 8,
                    },
                    1 => ClientMsg::TextOf { epoch: meta.epoch, span },
                    2 => ClientMsg::TextOfRect { epoch: meta.epoch, span },
                    3 => ClientMsg::WordAt { epoch: meta.epoch, pos: CellPos { line: meta.first_active_line, col: 0 } },
                    _ => ClientMsg::LineAt { epoch: meta.epoch, line: meta.first_active_line },
                };
                session.handle_stream_msg(key, att, req, msg, &mut effects);
            }
            11 => {
                // Pause / Resume / Detach + Re-attach.
                match payload.first().copied().unwrap_or(0) % 3 {
                    0 => session.handle_stream_msg(key, att, req, ClientMsg::Pause, &mut effects),
                    1 => session.handle_stream_msg(key, att, req, ClientMsg::Resume, &mut effects),
                    _ => {
                        session.detach_stream(key, &mut effects);
                        session.attach_stream(key, att, view_flags, None, &mut effects);
                    }
                }
            }
            12 => {
                // Process exit + cancel waiters.
                if (*op & 0x40) == 0 {
                    session.cancel_waiters_for_conn(key.0);
                } else {
                    session.on_process_exit(Some(0), None, Vec::new(), wall, &mut effects);
                }
            }
            _ => {
                // Synthesize an OSC 7501 status sequence directly into the live session's VT!
                let body = String::from_utf8_lossy(payload);
                let seq = format!("\x1b]7501;{body}\x07");
                session.on_pty_output(seq.as_bytes(), now, wall, &mut effects);
            }
        }

        effects.clear();
        status_effects.clear();
        assert!(session.active_statuses().len() <= apack_proto::MAX_STATUSES);
        assert!(session.commands().len() <= apack_proto::MAX_COMMANDS);
    }

    // Final view publish check on both streams.
    for key in [s1, s2] {
        let _ = session.try_publish_view(key, |frame| {
            check_outbound_broker_msg(&BrokerMsg::Frame(frame));
            true
        });
    }
    check_status_table_invariants(&table);
}
