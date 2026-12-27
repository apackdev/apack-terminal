use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::Duration;

use apack_proto::MAX_COMMANDS;
use apack_proto::codec::WireError;
use apack_proto::types::{
    BlobHash, CellPx, CommandOutcome, CommandRecord, CursorShape, CursorState, GridSize, ImageEncoding, ImagePiece,
    ImagePlacement, MarksKey, PackedRow, PackedRun, PackedStyle, PaletteOverrides, Rgb, ViewModes, VouchedExitCode,
};
use tempfile::tempdir;

use crate::blobs::{
    WalBlob, blob_filename, blobs_total_bytes, hash_blob, parse_blob_filename, read_blob, sweep_unreferenced,
    verify_existing_blob_hash, write_blob,
};
use crate::crc32c::{crc32c, crc32c_append};
use crate::directory::{
    META_FILENAME, RecordingRegistry, discover_segments, parse_segment_id, prepare_recording_dir, read_meta,
    segment_filename,
};
use crate::format::{
    EngineCheckpoint, FORMAT_VERSION, GapReason, Keyframe, MAX_CHECKPOINT_BLOBS, MAX_ENGINE_SNAPSHOT_BYTES,
    MAX_RECORD_PAYLOAD, MAX_VISUAL_ALT_ROWS, MAX_VISUAL_IMAGES, MAX_VISUAL_PRIMARY_ROWS, META_LEN, META_MAGIC,
    MIN_RECORD_LEN, RECORD_FLAG_ZLIB, RECORD_HEADER_LEN, RECORD_TRAILER_LEN, RecordingMeta, SEGMENT_FOOTER_LEN,
    SEGMENT_FOOTER_MAGIC, SegmentFooter, VisualKeyframe, WalRecord, check_payload_limit, decode_one_record,
    encode_framed_record, hash_segment_records, is_oversized_engine_snapshot, needs_zlib_limit_check, scan_segment,
};
use crate::reader::{WalReader, read_sealed_header_and_footer, try_read_footer};
use crate::reaper::{WalReaper, global_reaper};
use crate::safe_fs::{
    WIN_FILE_ATTRIBUTE_REPARSE_POINT, check_file_size, open_regular_rw, read_regular_file_bounded, sync_dir,
    validate_lstat, validate_reparse_attributes, validate_unix_dir_owner_mode,
};
use crate::writer::{
    CommandQueue, MAX_CONTROL_QUEUE_LEN, QUEUED_COMMAND_BYTES, RolloverHint, WalConfig, WalHandle, WalWorker,
    WalWriter, WorkerCmd, should_worker_wait, try_reserve_backlog, try_reserve_blob_backlog,
};
use crate::{
    DEFAULT_BUDGET_BYTES, DEFAULT_MAX_BACKLOG_BYTES, DEFAULT_MAX_NON_GROUND_BYTES, DEFAULT_SEGMENT_TARGET_BYTES,
    MAX_BLOB_FILE_BYTES, MAX_SEGMENT_FILE_BYTES, MIN_SEGMENT_TARGET_BYTES, WalError,
};

mod layout;
mod recovery;

fn sample_marks_key() -> MarksKey {
    MarksKey::parse(b"0123456789abcdef0123456789abcdef").expect("valid key")
}

fn sample_keyframe(blob_a: Option<BlobHash>, blob_b: Option<BlobHash>, abi: Option<[u8; 32]>) -> Keyframe {
    let mut pieces = Vec::new();
    let mut flags = PackedRow::FLAG_PROMPT;
    if let Some(b) = blob_b {
        flags |= PackedRow::FLAG_HAS_PLACEHOLDER;
        pieces.push(ImagePiece { blob: b, col_start: 0, col_len: 4, src_rect: [0, 0, 16, 16], dst_px: [16, 16] });
    }
    let primary_rows = vec![PackedRow {
        line: 42,
        flags,
        text: String::from("hello world"),
        runs: vec![PackedRun {
            col_start: 0,
            col_len: 11,
            byte_offset: 0,
            byte_len: 11,
            style_idx: 1,
            link_idx: 1,
            flags: 0,
        }],
        styles: vec![
            PackedStyle::default(),
            PackedStyle { fg: 0x01_11_22_33, bg: 0, underline_color: 0, flags: PackedStyle::FLAG_BOLD },
        ],
        links: vec![String::new(), String::from("https://example.test")],
        pieces,
    }];
    let images = blob_a
        .into_iter()
        .map(|blob| ImagePlacement {
            blob,
            line: 42,
            col: 0,
            source_rect: [0, 0, 64, 32],
            cell_offset: [0, 0],
            pixel_size: [64, 32],
            cell_span: [4, 2],
            z_index: 0,
        })
        .collect();
    let visual = VisualKeyframe {
        size: GridSize::new(80, 24).expect("valid grid"),
        cell_px: CellPx { width: 9, height: 18 },
        active_alt_screen: false,
        cursor: CursorState { col: 5, row: 1, shape: CursorShape::Bar, blinking: true, hidden: false },
        modes: ViewModes { alt_screen: false, mouse: true, reverse_video: false, bracketed_paste: true },
        palette: PaletteOverrides {
            fg: Some(Rgb([10, 20, 30])),
            bg: None,
            cursor: Some(Rgb([200, 210, 220])),
            palette: vec![(1, Rgb([255, 0, 0]))],
        },
        primary_rows,
        alt_rows: Vec::new(),
        images,
        primary_cursor: None,
        primary_images: Vec::new(),
        marks_key: Some(sample_marks_key()),
        marks_last_seq: 7,
        marks_active_vouched_seq: Some(7),
        marks_refused: 2,
        last_cwd: Some(String::from("/tmp")),
        host_name: String::from("mac.local"),
        commands: vec![CommandRecord {
            id: 1,
            command: Some(String::from("ls -la")),
            cwd: Some(String::from("/tmp")),
            started_ms: Some(1_000),
            finished_ms: Some(1_050),
            outcome: CommandOutcome::Exited(VouchedExitCode::from_vouched(0)),
            prompt_line: Some(41),
            output_line: Some(42),
            end_line: Some(43),
        }],
    };
    let engine = abi.map(|engine_abi_hash| EngineCheckpoint {
        engine_abi_hash,
        snapshot_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4],
        blobs: Vec::new(),
    });
    Keyframe { visual, engine }
}

#[test]
fn crc32c_matches_rfc3720_and_streaming_append() {
    assert_eq!(crc32c(b""), 0);
    // Standard RFC 3720 / iSCSI check value for ASCII "123456789".
    assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    let partial = crc32c(b"1234");
    assert_eq!(crc32c_append(partial, b"56789"), 0xE306_9283);
}

#[test]
fn recording_meta_roundtrip_and_corruption_rejection() {
    let uuid = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9, 10, 11, 12, 13, 14, 15, 16];
    let meta = RecordingMeta::new(1_700_000_123_456, uuid);
    let encoded = meta.encode();
    assert_eq!(encoded.len(), META_LEN);
    assert_eq!(&encoded[0..8], &META_MAGIC);
    assert_eq!(RecordingMeta::decode(&encoded).unwrap(), meta);

    assert!(matches!(RecordingMeta::decode(&encoded[..META_LEN - 1]), Err(WalError::InvalidFormat(_))));

    let mut bad_magic = encoded;
    bad_magic[0] ^= 0x01;
    assert!(matches!(RecordingMeta::decode(&bad_magic), Err(WalError::InvalidFormat(_))));

    let mut bad_crc = encoded;
    bad_crc[15] ^= 0x80;
    assert!(matches!(RecordingMeta::decode(&bad_crc), Err(WalError::ChecksumMismatch(_))));

    let mut bad_ver = encoded;
    bad_ver[8..10].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
    let crc = crc32c(&bad_ver[0..36]);
    bad_ver[36..40].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(RecordingMeta::decode(&bad_ver), Err(WalError::InvalidFormat(_))));

    let mut bad_flags = encoded;
    bad_flags[10..12].copy_from_slice(&1u16.to_le_bytes());
    let crc = crc32c(&bad_flags[0..36]);
    bad_flags[36..40].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(RecordingMeta::decode(&bad_flags), Err(WalError::InvalidFormat(_))));
}

#[test]
fn segment_footer_roundtrip_and_validation() {
    let sha = [0x33; 32];
    let footer =
        SegmentFooter { first_ms: 100, last_ms: 500, records_end_offset: 128, record_count: 12, records_sha256: sha };
    let encoded = footer.encode();
    assert_eq!(encoded.len(), SEGMENT_FOOTER_LEN);
    assert_eq!(&encoded[0..8], &SEGMENT_FOOTER_MAGIC);
    assert_eq!(SegmentFooter::decode(&encoded).unwrap(), footer);

    assert!(matches!(SegmentFooter::decode(&encoded[..10]), Err(WalError::InvalidFormat(_))));

    let mut bad_magic = encoded;
    bad_magic[7] = b'X';
    assert!(matches!(SegmentFooter::decode(&bad_magic), Err(WalError::InvalidFormat(_))));

    let mut bad_crc = encoded;
    bad_crc[20] ^= 0x01;
    assert!(matches!(SegmentFooter::decode(&bad_crc), Err(WalError::ChecksumMismatch(_))));

    let mut bad_sha_crc = encoded;
    bad_sha_crc[50] ^= 0x01;
    assert!(matches!(SegmentFooter::decode(&bad_sha_crc), Err(WalError::ChecksumMismatch(_))));

    // Inverted timestamps rejected
    let inv =
        SegmentFooter { first_ms: 500, last_ms: 499, records_end_offset: 64, record_count: 1, records_sha256: sha }
            .encode();
    assert!(matches!(SegmentFooter::decode(&inv), Err(WalError::CorruptSegment(_))));

    // Zero record count rejected
    let zero =
        SegmentFooter { first_ms: 100, last_ms: 100, records_end_offset: 64, record_count: 0, records_sha256: sha }
            .encode();
    assert!(matches!(SegmentFooter::decode(&zero), Err(WalError::CorruptSegment(_))));

    // records_end_offset < MIN_RECORD_LEN rejected
    let tiny = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: (MIN_RECORD_LEN - 1) as u64,
        record_count: 1,
        records_sha256: sha,
    }
    .encode();
    assert!(matches!(SegmentFooter::decode(&tiny), Err(WalError::CorruptSegment(_))));

    // Exact MIN_RECORD_LEN and equal timestamps accepted
    let exact = SegmentFooter {
        first_ms: 42,
        last_ms: 42,
        records_end_offset: MIN_RECORD_LEN as u64,
        record_count: 1,
        records_sha256: sha,
    };
    assert_eq!(SegmentFooter::decode(&exact.encode()).unwrap(), exact);
}

#[test]
fn all_wal_record_variants_roundtrip_and_abi_fallback() {
    let blob_a = BlobHash([0xAA; 32]);
    let blob_b = BlobHash([0xBB; 32]);
    let abi = [0x42; 32];
    let other_abi = [0x99; 32];

    let kf = sample_keyframe(Some(blob_a), Some(blob_b), Some(abi));
    assert_eq!(kf.engine_snapshot_if_compatible(&abi), Some(&[0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4][..]));
    assert_eq!(kf.engine_snapshot_if_compatible(&other_abi), None);
    let refs = kf.referenced_blobs();
    assert!(refs.contains(&blob_a));
    assert!(refs.contains(&blob_b));
    assert_eq!(refs.len(), 2);

    let records = vec![
        (1000u64, WalRecord::Keyframe(Box::new(kf.clone()))),
        (1005, WalRecord::Output(b"hello \x1b[31mred\x1b[0m\r\n".to_vec())),
        (1010, WalRecord::Resize { size: GridSize::new(120, 40).unwrap(), cell_px: CellPx { width: 10, height: 20 } }),
        (1015, WalRecord::Marks { key: Some(sample_marks_key()), last_seq: 99 }),
        (1020, WalRecord::Marks { key: None, last_seq: 0 }),
        (1025, WalRecord::Gap { dropped_bytes: 4096, reason: GapReason::NonGroundCap }),
        (1030, WalRecord::Gap { dropped_bytes: 8192, reason: GapReason::BacklogOverflow }),
        (1035, WalRecord::Gap { dropped_bytes: 0, reason: GapReason::DiskError }),
    ];

    let mut stream = Vec::new();
    for (at_ms, rec) in &records {
        encode_framed_record(*at_ms, rec, &mut stream).unwrap();
    }
    let records_end = stream.len() as u64;
    let footer = SegmentFooter {
        first_ms: 1000,
        last_ms: 1035,
        records_end_offset: records_end,
        record_count: records.len() as u32,
        records_sha256: hash_segment_records(&stream),
    };
    stream.extend_from_slice(&footer.encode());

    let scan = scan_segment(&stream);
    assert!(!scan.had_torn_tail);
    assert_eq!(scan.footer, Some(footer));
    assert_eq!(scan.records.len(), records.len());
    for ((at_ms, expected), actual) in records.iter().zip(scan.records.iter()) {
        assert_eq!(actual.at_ms, *at_ms);
        assert_eq!(&actual.record, expected);
    }

    // Keyframe without engine checkpoint works too.
    let kf_visual_only = sample_keyframe(None, None, None);
    assert_eq!(kf_visual_only.engine_snapshot_if_compatible(&abi), None);
    let mut single = Vec::new();
    encode_framed_record(50, &WalRecord::Keyframe(Box::new(kf_visual_only.clone())), &mut single).unwrap();
    let (decoded, consumed) = decode_one_record(&single).unwrap();
    assert_eq!(consumed, single.len());
    assert_eq!(decoded.record, WalRecord::Keyframe(Box::new(kf_visual_only)));
}

#[test]
fn decode_and_scan_reject_bombs_corrupt_headers_and_non_monotonic_records() {
    let mut buf = Vec::new();
    encode_framed_record(10, &WalRecord::Output(b"abc".to_vec()), &mut buf).unwrap();

    assert!(matches!(decode_one_record(&buf[..RECORD_HEADER_LEN]), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&buf[..buf.len() - 1]), Err(WalError::InvalidFormat(_))));

    let mut bad_crc = buf.clone();
    *bad_crc.last_mut().unwrap() ^= 0xFF;
    assert!(matches!(decode_one_record(&bad_crc), Err(WalError::ChecksumMismatch(_))));

    let frame = |kind: u8, flags: u8, reserved: u16, payload: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&reserved.to_le_bytes());
        out.extend_from_slice(&10u64.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(payload);
        let crc = crc32c(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        out
    };

    assert!(matches!(decode_one_record(&frame(2, 0, 1, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(2, 0x02, 0, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(2, RECORD_FLAG_ZLIB, 0, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(3, RECORD_FLAG_ZLIB, 0, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(4, RECORD_FLAG_ZLIB, 0, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(5, RECORD_FLAG_ZLIB, 0, b"a")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(decode_one_record(&frame(99, 0, 0, b"")), Err(WalError::InvalidFormat(_))));
    assert!(matches!(
        decode_one_record(&frame(1, RECORD_FLAG_ZLIB, 0, b"not-valid-zlib")),
        Err(WalError::DecompressFailed)
    ));
    assert!(matches!(decode_one_record(&frame(5, 0, 0, &[0, 99])), Err(WalError::Wire(_))));

    let mut oversized = [0u8; RECORD_HEADER_LEN + 4];
    oversized[0] = 2;
    oversized[12..16].copy_from_slice(&((MAX_RECORD_PAYLOAD as u32) + 1).to_le_bytes());
    assert!(matches!(decode_one_record(&oversized), Err(WalError::LimitExceeded(_))));

    // encode_framed_record validates VisualKeyframe bounds BEFORE writing (> MAX_COMMANDS refused)
    let mut bad_kf = sample_keyframe(None, None, None);
    let template_cmd = bad_kf.visual.commands[0].clone();
    bad_kf.visual.commands = vec![template_cmd; MAX_COMMANDS + 1];
    assert!(matches!(
        encode_framed_record(100, &WalRecord::Keyframe(Box::new(bad_kf)), &mut Vec::new()),
        Err(WalError::LimitExceeded(_))
    ));

    let mut bad_cwd_kf = sample_keyframe(None, None, None);
    bad_cwd_kf.visual.last_cwd = Some("x".repeat(apack_proto::MAX_STRING_BYTES + 1));
    assert!(matches!(
        encode_framed_record(100, &WalRecord::Keyframe(Box::new(bad_cwd_kf)), &mut Vec::new()),
        Err(WalError::LimitExceeded(_))
    ));

    // scan_segment rejects non-Keyframe at record 0
    let mut non_kf_stream = Vec::new();
    encode_framed_record(100, &WalRecord::Output(b"oops".to_vec()), &mut non_kf_stream).unwrap();
    let non_kf_scan = scan_segment(&non_kf_stream);
    assert!(non_kf_scan.had_torn_tail);
    assert!(non_kf_scan.records.is_empty());

    // scan_segment rejects a second Keyframe at record 1 (anti-zlib-amplification-bomb invariant!)
    let kf = sample_keyframe(None, None, None);
    let mut double_kf = Vec::new();
    encode_framed_record(100, &WalRecord::Keyframe(Box::new(kf.clone())), &mut double_kf).unwrap();
    let after_first = double_kf.len();
    encode_framed_record(110, &WalRecord::Keyframe(Box::new(kf.clone())), &mut double_kf).unwrap();
    let bomb_scan = scan_segment(&double_kf);
    assert!(bomb_scan.had_torn_tail);
    assert_eq!(bomb_scan.records.len(), 1);
    assert_eq!(bomb_scan.valid_records_end, after_first);

    // scan_segment rejects backwards timestamp on record 1
    let mut backwards = Vec::new();
    encode_framed_record(200, &WalRecord::Keyframe(Box::new(kf)), &mut backwards).unwrap();
    let first_end = backwards.len();
    encode_framed_record(199, &WalRecord::Output(b"back".to_vec()), &mut backwards).unwrap();
    let back_scan = scan_segment(&backwards);
    assert!(back_scan.had_torn_tail);
    assert_eq!(back_scan.records.len(), 1);
    assert_eq!(back_scan.valid_records_end, first_end);
}

#[test]
fn blobs_write_dedup_read_verify_and_gc_sweep() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path();

    let h1 = write_blob(dir, ImageEncoding::Png, b"fake-png-payload-1").unwrap();
    let h1_again = write_blob(dir, ImageEncoding::Png, b"fake-png-payload-1").unwrap();
    assert_eq!(h1, h1_again);
    assert_eq!(read_blob(dir, h1, ImageEncoding::Png).unwrap(), b"fake-png-payload-1");

    let h2 = write_blob(dir, ImageEncoding::ZstdRgba, b"fake-zst-payload-2").unwrap();
    assert_eq!(read_blob(dir, h2, ImageEncoding::ZstdRgba).unwrap(), b"fake-zst-payload-2");
    assert_eq!(blobs_total_bytes(dir).unwrap(), (b"fake-png-payload-1".len() + b"fake-zst-payload-2".len()) as u64);

    assert!(matches!(write_blob(dir, ImageEncoding::Png, b""), Err(WalError::InvalidFormat(_))));

    let name = blob_filename(h1, ImageEncoding::Png);
    assert_eq!(parse_blob_filename(&name), Some((h1, ImageEncoding::Png)));
    assert_eq!(parse_blob_filename("short.png"), None);
    assert_eq!(parse_blob_filename(&format!("{}.jpg", "a".repeat(64))), None);
    assert_eq!(parse_blob_filename(&format!("{}Z.png", "a".repeat(63))), None);
    assert_eq!(parse_blob_filename(&format!("{}A.png", "a".repeat(63))), None);

    // Bitrot detection on read
    let path_h2 = dir.join("blobs").join(blob_filename(h2, ImageEncoding::ZstdRgba));
    fs::write(&path_h2, b"tampered-payload!!").unwrap();
    assert!(matches!(read_blob(dir, h2, ImageEncoding::ZstdRgba), Err(WalError::CorruptBlob)));

    // Truncated existing blob is overwritten cleanly on rewrite
    fs::write(&path_h2, b"short").unwrap();
    let rewritten = write_blob(dir, ImageEncoding::ZstdRgba, b"fake-zst-payload-2").unwrap();
    assert_eq!(rewritten, h2);
    assert_eq!(read_blob(dir, h2, ImageEncoding::ZstdRgba).unwrap(), b"fake-zst-payload-2");

    // Leftover temp file + unreferenced blob swept, live blob kept.
    fs::write(dir.join("blobs").join(".tmp-999-1"), b"junk").unwrap();
    let live: HashSet<BlobHash> = [h1].into_iter().collect();
    let removed = sweep_unreferenced(dir, &live).unwrap();
    assert_eq!(removed, 2);
    assert!(dir.join("blobs").join(blob_filename(h1, ImageEncoding::Png)).exists());
    assert!(!path_h2.exists());
    assert!(!dir.join("blobs").join(".tmp-999-1").exists());
}

#[test]
fn directory_guards_refuse_foreign_dirs_symlinks_non_canonical_ids_and_recover_meta_tmp() {
    let tmp = tempdir().unwrap();

    // Non-empty directory without meta.apkm refused
    let foreign = tmp.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("important.txt"), b"do not touch").unwrap();
    assert!(matches!(prepare_recording_dir(&foreign), Err(WalError::ForeignDirectory)));

    // Directory containing ONLY leftover `.meta.tmp-*` crash staging files recovers cleanly!
    let crash_meta_dir = tmp.path().join("crash-meta");
    fs::create_dir(&crash_meta_dir).unwrap();
    fs::write(crash_meta_dir.join(".meta.tmp-1234-1"), b"half-written").unwrap();
    assert_eq!(prepare_recording_dir(&crash_meta_dir).unwrap(), None);
    assert!(!crash_meta_dir.join(".meta.tmp-1234-1").exists());

    // Regular file at recording path refused
    let reg_file = tmp.path().join("not-a-dir");
    fs::write(&reg_file, b"file").unwrap();
    assert!(matches!(prepare_recording_dir(&reg_file), Err(WalError::ForeignDirectory)));

    // Segment filename parsing enforces canonical format and rejects u64::MAX
    assert_eq!(segment_filename(1), "seg-000001.apks");
    assert_eq!(parse_segment_id("seg-000001.apks"), Some(1));
    assert_eq!(parse_segment_id("seg-1234567.apks"), Some(1_234_567));
    assert_eq!(parse_segment_id("seg-0000001.apks"), None);
    assert_eq!(parse_segment_id("seg-000000.apks"), None);
    assert_eq!(parse_segment_id("seg-00001.apks"), None);
    assert_eq!(parse_segment_id("seg-00000a.apks"), None);
    assert_eq!(parse_segment_id("other-000001.apks"), None);
    assert_eq!(parse_segment_id(&format!("seg-{}.apks", u64::MAX)), None);

    // Single-writer claim exclusivity + cross-platform read_meta & discover_segments
    let rec_dir = tmp.path().join("rec");
    let registry = RecordingRegistry::new();
    let writer = WalWriter::open_or_create(&rec_dir, [1; 16], 500, WalConfig::default(), registry.clone()).unwrap();
    assert!(rec_dir.join(META_FILENAME).exists());
    assert_eq!(read_meta(&rec_dir).unwrap().created_ms, 500);
    assert!(discover_segments(&rec_dir).unwrap().is_empty());
    assert!(registry.is_claimed(&rec_dir));
    assert!(matches!(
        WalWriter::open_or_create(&rec_dir, [1; 16], 500, WalConfig::default(), registry.clone()),
        Err(WalError::AlreadyClaimed)
    ));
    drop(writer);
    assert!(!registry.is_claimed(&rec_dir));

    // Directory named like a segment file is rejected by discover_segments (non-regular file)
    let bad_seg_dir = tmp.path().join("dir-as-seg");
    fs::create_dir(&bad_seg_dir).unwrap();
    fs::create_dir(bad_seg_dir.join("seg-000001.apks")).unwrap();
    assert!(matches!(discover_segments(&bad_seg_dir), Err(WalError::InvalidFormat(_))));

    // Symlink refusal on Unix across root, meta, segments, and blobs/
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let link_dir = tmp.path().join("sym-rec");
        symlink(&rec_dir, &link_dir).unwrap();
        assert!(matches!(prepare_recording_dir(&link_dir), Err(WalError::SymlinkRefused)));
        assert!(matches!(WalReader::open(&link_dir, &registry), Err(WalError::SymlinkRefused)));

        let meta_link_dir = tmp.path().join("meta-link");
        fs::create_dir(&meta_link_dir).unwrap();
        symlink(rec_dir.join(META_FILENAME), meta_link_dir.join(META_FILENAME)).unwrap();
        assert!(matches!(read_meta(&meta_link_dir), Err(WalError::SymlinkRefused)));

        let seg_link_dir = tmp.path().join("seg-link");
        fs::create_dir(&seg_link_dir).unwrap();
        symlink(&reg_file, seg_link_dir.join("seg-000001.apks")).unwrap();
        assert!(matches!(discover_segments(&seg_link_dir), Err(WalError::SymlinkRefused)));

        let victim_dir = tmp.path().join("victim");
        fs::create_dir(&victim_dir).unwrap();
        let victim_hash = hash_blob(b"do-not-delete");
        let victim_file = victim_dir.join(blob_filename(victim_hash, ImageEncoding::Png));
        fs::write(&victim_file, b"do-not-delete").unwrap();

        let sym_blobs_root = tmp.path().join("sym-blobs-root");
        fs::create_dir(&sym_blobs_root).unwrap();
        symlink(&victim_dir, sym_blobs_root.join("blobs")).unwrap();
        assert!(matches!(sweep_unreferenced(&sym_blobs_root, &HashSet::new()), Err(WalError::SymlinkRefused)));
        assert!(matches!(read_blob(&sym_blobs_root, victim_hash, ImageEncoding::Png), Err(WalError::SymlinkRefused)));
        assert!(matches!(blobs_total_bytes(&sym_blobs_root), Err(WalError::SymlinkRefused)));
        assert!(victim_file.exists(), "symlinked blobs/ must never be swept");
    }
}

#[test]
fn torn_tail_crash_recovery_at_every_byte_offset_and_earlier_unsealed_repair() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("crash-rec");
    let registry = RecordingRegistry::new();
    let kf = sample_keyframe(None, None, None);

    let mut writer = WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &kf).unwrap();
    writer.record_output(110, b"first-clean-output", true).unwrap();
    let clean_len = fs::metadata(rec_dir.join("seg-000001.apks")).unwrap().len() as usize;

    writer.record_output(120, b"torn-second-record-payload", true).unwrap();
    let full_bytes = fs::read(rec_dir.join("seg-000001.apks")).unwrap();
    drop(writer);
    assert!(full_bytes.len() > clean_len);

    // Truncate inside record 2 at every byte offset and confirm exact recovery.
    for cut in (clean_len + 1)..full_bytes.len() {
        fs::write(rec_dir.join("seg-000001.apks"), &full_bytes[..cut]).unwrap();
        let mut resumed =
            WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()).unwrap();
        assert_eq!(fs::metadata(rec_dir.join("seg-000001.apks")).unwrap().len() as usize, clean_len);
        resumed.record_output(130, b"recovered-ok", true).unwrap();
        drop(resumed);

        let reader = WalReader::open(&rec_dir, &registry).unwrap();
        let latest = reader.latest_segment_records().unwrap().unwrap();
        assert_eq!(latest.tail_records.len(), 2);
        assert_eq!(latest.tail_records[0].record, WalRecord::Output(b"first-clean-output".to_vec()));
        assert_eq!(latest.tail_records[1].record, WalRecord::Output(b"recovered-ok".to_vec()));
    }

    // Corrupt non-tail segments must NEVER be silently deleted or truncated (preserving timeline integrity).
    fs::write(rec_dir.join("seg-000001.apks"), &full_bytes[..clean_len]).unwrap(); // unsealed earlier
    fs::write(rec_dir.join("seg-000002.apks"), b"corrupt-earlier-seg").unwrap(); // corrupt earlier (bad record 0)
    fs::write(rec_dir.join("seg-000003.apks"), &full_bytes[..clean_len]).unwrap(); // active tail
    assert!(matches!(
        WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()),
        Err(WalError::CorruptSegment(_))
    ));
    assert!(rec_dir.join("seg-000002.apks").exists(), "corrupt non-tail segment must be preserved on disk");

    // Non-tail segment with valid record 0 + trailing garbage must ALSO fail without truncation!
    let mut corrupt_tail_seg = full_bytes[..clean_len].to_vec();
    corrupt_tail_seg.extend_from_slice(b"corrupt-trailing-garbage");
    let corrupt_len = corrupt_tail_seg.len() as u64;
    fs::write(rec_dir.join("seg-000002.apks"), &corrupt_tail_seg).unwrap();
    assert!(matches!(
        WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()),
        Err(WalError::CorruptSegment(_))
    ));
    assert_eq!(
        fs::metadata(rec_dir.join("seg-000002.apks")).unwrap().len(),
        corrupt_len,
        "corrupt non-tail segment must not be silently truncated"
    );

    // Once the corrupt middle segment is removed externally, an earlier unsealed segment repairs cleanly.
    fs::remove_file(rec_dir.join("seg-000002.apks")).unwrap();
    let resumed = WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(resumed.segment_count(), 2);
    assert_eq!(
        resumed.total_segment_bytes(),
        (clean_len + SEGMENT_FOOTER_LEN + clean_len) as u64,
        "repaired sealed segment size must include footer length"
    );
    assert!(try_read_footer(&rec_dir.join("seg-000001.apks")).unwrap().is_some(), "earlier unsealed segment sealed");
    drop(resumed);

    // Corrupting record 0 on the active TAIL segment removes the torn tail cleanly.
    fs::remove_file(rec_dir.join("seg-000001.apks")).unwrap();
    fs::write(rec_dir.join("seg-000003.apks"), &full_bytes[..10]).unwrap();
    let resumed2 = WalWriter::open_or_create(&rec_dir, [2; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(resumed2.active_segment_id(), None);
    assert!(!rec_dir.join("seg-000003.apks").exists());
}

#[test]
fn rollover_budget_eviction_pin_protection_live_blob_safety_and_gc() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("budget-rec");
    let registry = RecordingRegistry::new();

    let cfg = WalConfig {
        segment_target_bytes: MIN_SEGMENT_TARGET_BYTES,
        budget_bytes: 9_000,
        max_backlog_bytes: 64 * 1024,
        max_non_ground_bytes: 8 * 1024,
    };
    assert_eq!(cfg.effective_segment_target(), MIN_SEGMENT_TARGET_BYTES);
    assert_eq!(WalConfig { segment_target_bytes: 100, ..cfg }.effective_segment_target(), MIN_SEGMENT_TARGET_BYTES);

    let mut writer = WalWriter::open_or_create(&rec_dir, [3; 16], 1_000, cfg, registry.clone()).unwrap();
    let blob1 = writer.write_blob(ImageEncoding::Png, b"image-blob-seg-1").unwrap();
    let blob2 = writer.write_blob(ImageEncoding::Png, b"image-blob-seg-2").unwrap();
    let blob3 = writer.write_blob(ImageEncoding::Png, b"image-blob-seg-3").unwrap();

    // Segment 1 (referencing blob1; note blob2/blob3 were staged before seg-1, so rollover clears pending_blobs!)
    writer.start_segment_with_keyframe(1_000, &sample_keyframe(Some(blob1), None, None)).unwrap();
    assert!(
        !rec_dir.join("blobs").join(blob_filename(blob2, ImageEncoding::Png)).exists(),
        "unreferenced blob2 swept on rollover"
    );
    assert!(
        !rec_dir.join("blobs").join(blob_filename(blob3, ImageEncoding::Png)).exists(),
        "unreferenced blob3 swept on rollover"
    );

    // Re-stage blob2 mid-segment and confirm it stays pinned while seg-1 is active!
    let blob2 = writer.write_blob(ImageEncoding::Png, b"image-blob-seg-2").unwrap();
    let hint = writer.record_output(1_100, &vec![b'A'; 4_500], true).unwrap();
    assert_eq!(hint, RolloverHint::NeedKeyframe);

    // Pin seg-1 by holding a read of it BEFORE rolling over!
    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    assert_eq!(reader.segments().len(), 1);
    assert_eq!(reader.segments()[0].id, 1);
    let reader_pinning_seg1 = reader.pin_moment(1_000).unwrap().unwrap();
    assert_eq!(reader_pinning_seg1.segment_id, 1);

    let ev1 = writer.start_segment_with_keyframe(2_000, &sample_keyframe(Some(blob2), None, None)).unwrap();
    assert_eq!(ev1.evicted_segments, 0);
    writer.record_output(2_100, &vec![b'B'; 4_500], true).unwrap();

    // Stage blob3 right before rolling to seg-3 -> seg-1 is pinned, so eviction MUST STOP at seg-1
    // and keep seg-2 intact (no timeline hole!), preserving blob1, blob2, and blob3 until unpinned!
    let blob3 = writer.write_blob(ImageEncoding::Png, b"image-blob-seg-3").unwrap();
    let ev2 = writer.start_segment_with_keyframe(3_000, &sample_keyframe(Some(blob3), None, None)).unwrap();
    assert!(rec_dir.join("seg-000001.apks").exists(), "pinned seg-1 must not be unlinked");
    assert!(rec_dir.join("seg-000002.apks").exists(), "seg-2 must not be evicted past pinned seg-1 (no timeline hole)");
    assert_eq!(ev2.skipped_pinned, 1);
    assert_eq!(ev2.evicted_segments, 0);
    assert!(rec_dir.join("blobs").join(blob_filename(blob1, ImageEncoding::Png)).exists(), "blob1 kept for seg-1");
    assert!(rec_dir.join("blobs").join(blob_filename(blob2, ImageEncoding::Png)).exists(), "blob2 kept for seg-2");
    assert!(rec_dir.join("blobs").join(blob_filename(blob3, ImageEncoding::Png)).exists(), "blob3 kept for seg-3");

    // Once seg-1 is unpinned, chronological eviction removes seg-1 AND seg-2 and sweeps blob1 + blob2,
    // while keeping mid-segment live blob written during seg-3!
    let live_mid = writer.write_blob(ImageEncoding::Png, b"mid-segment-live-blob").unwrap();
    writer.record_output(3_100, &vec![b'C'; 4_500], true).unwrap();
    // While seg-1 stays pinned, active output cannot evict past it.
    assert!(rec_dir.join("seg-000001.apks").exists());
    assert!(rec_dir.join("seg-000002.apks").exists());
    drop(reader_pinning_seg1);
    let ev3 = writer.evict_to_budget();
    assert_eq!(ev3.evicted_segments, 2);
    assert_eq!(ev3.swept_blobs, 2); // blob1 + blob2 swept once seg-1 and seg-2 are gone!
    assert!(!rec_dir.join("seg-000001.apks").exists());
    assert!(!rec_dir.join("seg-000002.apks").exists());
    assert!(!rec_dir.join("blobs").join(blob_filename(blob1, ImageEncoding::Png)).exists());
    assert!(!rec_dir.join("blobs").join(blob_filename(blob2, ImageEncoding::Png)).exists());
    assert!(rec_dir.join("blobs").join(blob_filename(blob3, ImageEncoding::Png)).exists());
    assert!(
        rec_dir.join("blobs").join(blob_filename(live_mid, ImageEncoding::Png)).exists(),
        "live mid-segment blob must survive eviction sweep!"
    );
}

#[test]
fn seek_binary_search_sealed_integrity_and_monotonic_segment_validation() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("seek-rec");
    let registry = RecordingRegistry::new();

    let mut writer = WalWriter::open_or_create(&rec_dir, [4; 16], 100, WalConfig::default(), registry.clone()).unwrap();

    // Empty recording returns None
    {
        let r = WalReader::open(&rec_dir, &registry).unwrap();
        assert_eq!(r.span(), None);
        assert!(r.latest_segment_records().unwrap().is_none());
        assert!(r.records_for_moment(100).unwrap().is_none());
    }

    // Segment 1: t = 1000..1200 (clock rollback clamped to 1100)
    writer.start_segment_with_keyframe(1_000, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(1_100, b"s1-a", true).unwrap();
    writer.record_output(900, b"s1-rollback-clamped", true).unwrap();
    writer.record_output(1_200, b"s1-b", true).unwrap();

    // Segment 2: t = 2000..2200
    writer.start_segment_with_keyframe(2_000, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(2_100, b"s2-a", true).unwrap();
    writer.record_resize(2_150, GridSize::new(100, 30).unwrap(), CellPx { width: 8, height: 16 }).unwrap();
    writer.record_output(2_200, b"s2-b", true).unwrap();

    // Segment 3 (unsealed active tail): t = 3000..3100
    writer.start_segment_with_keyframe(3_000, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(3_100, b"s3-active", true).unwrap();
    drop(writer);

    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    assert_eq!(reader.segments().len(), 3);
    assert!(reader.segments()[0].sealed);
    assert!(reader.segments()[1].sealed);
    assert!(!reader.segments()[2].sealed);
    assert_eq!(reader.span(), Some((1_000, 3_100)));

    // Verify fast sealed header+footer reader works on seg-1
    let (hdr_rec, hdr_ftr, _) = read_sealed_header_and_footer(&rec_dir.join("seg-000001.apks")).unwrap().unwrap();
    assert_eq!(hdr_rec.at_ms, 1_000);
    assert_eq!(hdr_ftr.last_ms, 1_200);

    let before = reader.records_for_moment(500).unwrap().unwrap();
    assert_eq!(before.segment_id, 1);
    assert!(before.tail_records.is_empty());

    let mid1 = reader.records_for_moment(1_100).unwrap().unwrap();
    assert_eq!(mid1.segment_id, 1);
    assert_eq!(mid1.tail_records.len(), 2);
    assert_eq!(mid1.tail_records[1].at_ms, 1_100);

    let mid2 = reader.records_for_moment(2_150).unwrap().unwrap();
    assert_eq!(mid2.segment_id, 2);
    assert_eq!(mid2.tail_records.len(), 2);

    let end = reader.records_for_moment(9_999).unwrap().unwrap();
    assert_eq!(end.segment_id, 3);
    assert_eq!(end.tail_records.len(), 1);

    let latest = reader.latest_segment_records().unwrap().unwrap();
    assert_eq!(latest.segment_id, 3);
    assert_eq!(latest.tail_records.len(), 1);

    // Flip a byte inside sealed seg-2's body (footer intact): load_segment_slice must fail with CorruptSegment!
    let seg2_path = rec_dir.join("seg-000002.apks");
    let mut seg2_bytes = fs::read(&seg2_path).unwrap();
    let mid_byte = seg2_bytes.len() - SEGMENT_FOOTER_LEN - 10;
    seg2_bytes[mid_byte] ^= 0x55;
    fs::write(&seg2_path, &seg2_bytes).unwrap();
    assert!(matches!(reader.records_for_moment(2_150), Err(WalError::CorruptSegment(_))));
    drop(reader);

    // Non-monotonic segment timestamps across segments rejected by WalReader::open!
    let mut seg4 = Vec::new();
    encode_framed_record(500, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut seg4).unwrap();
    fs::write(rec_dir.join("seg-000004.apks"), &seg4).unwrap();
    assert!(matches!(WalReader::open(&rec_dir, &registry), Err(WalError::CorruptSegment(_))));
}

#[test]
fn non_ground_run_cap_emits_explicit_gap_marker_and_no_active_does_not_advance_clock() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("nonground-rec");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig { max_non_ground_bytes: 100, ..WalConfig::default() };

    let mut writer = WalWriter::open_or_create(&rec_dir, [5; 16], 100, cfg, registry.clone()).unwrap();
    // Errors before starting a segment must NOT advance monotonic last_at_ms!
    assert!(matches!(writer.record_output(9_999, b"hi", true), Err(WalError::CorruptSegment(_))));
    assert!(matches!(
        writer.record_resize(9_999, GridSize::new(80, 24).unwrap(), CellPx::default()),
        Err(WalError::CorruptSegment(_))
    ));
    assert!(matches!(writer.record_marks(9_999, None, 0), Err(WalError::CorruptSegment(_))));
    assert!(matches!(writer.record_gap(9_999, 1, GapReason::DiskError), Err(WalError::CorruptSegment(_))));

    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(110, &[b'x'; 80], false).unwrap();
    writer.record_output(120, &[b'y'; 50], false).unwrap();
    writer.record_output(130, &[b'z'; 70], false).unwrap();
    assert_eq!(writer.record_output(140, b"back", true).unwrap(), RolloverHint::NeedKeyframe);
    assert_eq!(writer.record_output(150, b"whole", true).unwrap(), RolloverHint::Continue);
    writer.seal_active().unwrap();
    drop(writer);

    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    let latest = reader.latest_segment_records().unwrap().unwrap();
    assert_eq!(latest.keyframe_at_ms, 100, "earlier errors must not have advanced clock to 9999");
    assert_eq!(latest.tail_records.len(), 4);
    assert_eq!(latest.tail_records[0].record, WalRecord::Output(vec![b'x'; 80]));
    assert_eq!(latest.tail_records[1].at_ms, 130, "the loss is dated at the last chunk before the one at ground");
    assert_eq!(latest.tail_records[1].record, WalRecord::Gap { dropped_bytes: 120, reason: GapReason::NonGroundCap });
    // The chunk that ended the run begins with the rest of a sequence that is not there.
    assert_eq!(latest.tail_records[2].record, WalRecord::Gap { dropped_bytes: 4, reason: GapReason::NonGroundCap });
    assert_eq!(latest.tail_records[3].record, WalRecord::Output(b"whole".to_vec()));
}

#[test]
fn seek_keeps_each_output_timestamp_even_when_the_worker_is_backlogged() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("queued-output");
    let registry = RecordingRegistry::new();
    let writer = WalWriter::open_or_create(&dir, [6; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(handle.start_segment(100, sample_keyframe(None, None, None)));
    for byte in 1..=64u8 {
        assert!(handle.write_output(100 + u64::from(byte), vec![byte], true));
    }
    assert!(handle.seal());
    handle.shutdown().unwrap();

    let reader = WalReader::open(&dir, &registry).unwrap();
    let slice = reader.records_for_moment(132).unwrap().unwrap();
    assert_eq!(slice.tail_records.len(), 32);
    for (byte, timed) in (1..=32u8).zip(slice.tail_records) {
        assert_eq!(timed.at_ms, 100 + u64::from(byte));
        assert_eq!(timed.record, WalRecord::Output(vec![byte]));
    }
}

#[test]
fn seek_keeps_non_ground_gaps_before_later_controls_and_output() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("gap-order");
    let registry = RecordingRegistry::new();
    let config = WalConfig { max_non_ground_bytes: 2, ..WalConfig::default() };
    let mut writer = WalWriter::open_or_create(&dir, [6; 16], 100, config, registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(110, b"abc", false).unwrap();
    writer.record_marks(120, None, 1).unwrap();
    writer.record_output(130, b"d", false).unwrap();
    writer.record_gap(140, 5, GapReason::BacklogOverflow).unwrap();
    writer.record_output(150, b"ef", false).unwrap();
    writer.record_output(160, b"ground", true).unwrap();
    writer.seal_active().unwrap();

    let reader = WalReader::open(&dir, &registry).unwrap();
    let slice = reader.records_for_moment(150).unwrap().unwrap();
    let gap = |dropped_bytes| WalRecord::Gap { dropped_bytes, reason: GapReason::NonGroundCap };
    assert_eq!(
        slice.tail_records.into_iter().map(|r| (r.at_ms, r.record)).collect::<Vec<_>>(),
        vec![
            (110, gap(3)),
            (120, WalRecord::Marks { key: None, last_seq: 1 }),
            (130, gap(1)),
            (140, WalRecord::Gap { dropped_bytes: 5, reason: GapReason::BacklogOverflow }),
            (150, gap(2)),
        ]
    );
}

#[test]
fn worker_flush_and_shutdown_persist_pending_loss_without_resetting_the_run() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("flush-gap");
    let registry = RecordingRegistry::new();
    let config = WalConfig { max_non_ground_bytes: 2, ..WalConfig::default() };
    let writer = WalWriter::open_or_create(&dir, [6; 16], 100, config, registry.clone()).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(handle.start_segment(100, sample_keyframe(None, None, None)));
    assert!(handle.write_output(110, b"abc".to_vec(), false));
    handle.flush_barrier().unwrap();

    let read = || WalReader::open(&dir, &registry).unwrap().latest_segment_records().unwrap().unwrap().tail_records;
    let gap = |at_ms, dropped_bytes| crate::TimedRecord {
        at_ms,
        record: WalRecord::Gap { dropped_bytes, reason: GapReason::NonGroundCap },
    };
    assert_eq!(read(), [gap(110, 3)]);
    assert!(handle.write_output(120, b"d".to_vec(), false));
    handle.shutdown().unwrap();
    assert_eq!(read(), [gap(110, 3), gap(120, 1)]);
}

#[test]
fn worker_flush_reports_an_unwritten_gap_until_rollover() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("full-gap");
    let registry = RecordingRegistry::new();
    let mut writer = WalWriter::open_or_create(&dir, [6; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let keyframe = sample_keyframe(None, None, None);
    writer.start_segment_with_keyframe(100, &keyframe).unwrap();
    let full = writer.total_segment_bytes() + SEGMENT_FOOTER_LEN as u64;
    let hint = writer.record_gap_capped(110, 5, GapReason::BacklogOverflow, full).unwrap();
    assert_eq!(hint, RolloverHint::NeedKeyframe);
    writer.seal_active_capped(full).unwrap();

    let (wake, wakes) = std::sync::mpsc::channel();
    let handle = WalWorker::spawn_with_wake(writer, move || wake.send(()).unwrap()).unwrap();
    assert!(handle.flush_barrier().is_err());
    assert!(handle.flush_barrier().is_err());
    assert_eq!(wakes.try_iter().count(), 1, "one wake for one outstanding request");
    assert!(!handle.is_failed());
    assert!(handle.take_rollover_needed());
    assert!(handle.flush_barrier().is_err());
    assert_eq!(wakes.try_iter().count(), 1, "a consumed request can wake the owner again");
    assert!(handle.start_segment(120, keyframe));
    handle.shutdown().unwrap();
    let latest = WalReader::open(&dir, &registry).unwrap().latest_segment_records().unwrap().unwrap();
    assert_eq!(latest.tail_records.len(), 1);
    assert_eq!(latest.tail_records[0].record, WalRecord::Gap { dropped_bytes: 5, reason: GapReason::BacklogOverflow });
}

#[test]
fn a_gap_flushed_by_empty_output_still_counts_towards_the_budget() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("gap-budget");
    let registry = RecordingRegistry::new();
    let keyframe = sample_keyframe(None, None, None);
    let mut writer = WalWriter::open_or_create(&dir, [6; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &keyframe).unwrap();
    writer.start_segment_with_keyframe(110, &keyframe).unwrap();
    let config =
        WalConfig { max_non_ground_bytes: 2, budget_bytes: writer.total_segment_bytes(), ..WalConfig::default() };
    drop(writer);

    let mut writer = WalWriter::open_or_create(&dir, [6; 16], 100, config, registry).unwrap();
    writer.record_output(120, b"abc", false).unwrap();
    assert_eq!(writer.segment_count(), 2);
    writer.record_output(130, b"", true).unwrap();
    assert_eq!(writer.segment_count(), 1);
    assert!(writer.total_segment_bytes() <= config.budget_bytes);
}

#[test]
fn async_worker_preserves_gap_order_reports_rollover_and_sheds_backlog() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("worker-rec");
    let registry = RecordingRegistry::new();
    let cfg =
        WalConfig { segment_target_bytes: MIN_SEGMENT_TARGET_BYTES, max_backlog_bytes: 8_000, ..WalConfig::default() };

    let writer = WalWriter::open_or_create(&rec_dir, [6; 16], 1_000, cfg, registry.clone()).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(!handle.is_failed());
    assert!(!handle.rollover_needed());
    assert!(!handle.take_rollover_needed());

    // Zero timeout returns Timeout (distinct from WorkerClosed), Duration::MAX never panics!
    assert!(matches!(handle.flush_barrier_timeout(Duration::ZERO), Err(WalError::Timeout)));

    let blob_data = b"worker-png-bytes".to_vec();
    let blob_hash = hash_blob(&blob_data);
    assert!(handle.write_blob(ImageEncoding::Png, blob_data.clone()));
    assert!(handle.start_segment(1_000, sample_keyframe(Some(blob_hash), None, None)));
    assert!(handle.write_output(1_010, b"before-gap".to_vec(), true));
    assert!(handle.write_resize(1_020, GridSize::new(90, 30).unwrap(), CellPx { width: 8, height: 16 }));
    assert!(handle.write_marks(1_030, Some(sample_marks_key()), 4));

    // Oversized output > max_backlog_bytes (8000) is shed in chronological order (after t=1030, never before!)
    assert!(!handle.write_output(1_040, vec![b'!'; 9_000], true));
    assert!(!handle.write_output(1_045, vec![b'?'; 9_000], true)); // coalesces into same tail BacklogGap!
    assert!(handle.write_output(1_050, vec![b'R'; 4_500], true)); // triggers RolloverHint::NeedKeyframe!
    handle.flush_barrier_timeout(Duration::MAX).unwrap();
    assert!(handle.rollover_needed(), "rollover_needed observes pending hint non-destructively");
    assert!(handle.rollover_needed(), "rollover_needed does not clear the hint");
    assert!(handle.take_rollover_needed(), "worker must surface RolloverHint::NeedKeyframe");
    assert!(!handle.rollover_needed(), "take_rollover_needed clears rollover_needed");
    assert!(!handle.take_rollover_needed(), "take_rollover_needed clears atomically");

    assert!(handle.seal());
    handle.shutdown().unwrap();

    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    assert_eq!(reader.read_blob(blob_hash, ImageEncoding::Png).unwrap(), blob_data);
    let latest = reader.latest_segment_records().unwrap().unwrap();
    // Exact chronological order: Output(1010), Resize(1020), Marks(1030), Gap(1045, 18000), Output(1050)
    assert_eq!(latest.tail_records.len(), 5);
    assert_eq!(latest.tail_records[0].at_ms, 1_010);
    assert_eq!(latest.tail_records[1].at_ms, 1_020);
    assert_eq!(latest.tail_records[2].at_ms, 1_030);
    assert_eq!(
        latest.tail_records[3].record,
        WalRecord::Gap { dropped_bytes: 18_000, reason: GapReason::BacklogOverflow }
    );
    assert_eq!(latest.tail_records[4].at_ms, 1_050);
}

#[test]
fn corrupted_footer_and_spoofed_pty_footer_rejected() {
    let mut stream = Vec::new();
    let kf = sample_keyframe(None, None, None);
    encode_framed_record(100, &WalRecord::Keyframe(Box::new(kf)), &mut stream).unwrap();
    let valid_end = stream.len();

    // Footer claiming wrong record_count (99 instead of 1) -> treated as torn tail.
    let valid_sha = hash_segment_records(&stream);
    let bad_count_footer = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: valid_end as u64,
        record_count: 99,
        records_sha256: valid_sha,
    }
    .encode();
    let mut s1 = stream.clone();
    s1.extend_from_slice(&bad_count_footer);
    let scan1 = scan_segment(&s1);
    assert!(scan1.had_torn_tail);
    assert_eq!(scan1.footer, None);
    assert_eq!(scan1.valid_records_end, valid_end);
    assert_eq!(scan1.records.len(), 1);

    // Footer with wrong SHA-256 digest -> treated as torn tail even when bounds & CRC32C match!
    let mut wrong_sha = valid_sha;
    wrong_sha[0] ^= 0xFF;
    let bad_sha_footer = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: valid_end as u64,
        record_count: 1,
        records_sha256: wrong_sha,
    }
    .encode();
    let mut s_sha = stream.clone();
    s_sha.extend_from_slice(&bad_sha_footer);
    let scan_sha = scan_segment(&s_sha);
    assert!(scan_sha.had_torn_tail);
    assert_eq!(scan_sha.footer, None);
    assert_eq!(scan_sha.valid_records_end, valid_end);

    // Footer claiming wrong records_end_offset -> treated as torn tail AND rejected by try_read_footer!
    let bad_off_footer = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: (valid_end + 1) as u64,
        record_count: 1,
        records_sha256: valid_sha,
    }
    .encode();
    let mut s2 = stream.clone();
    s2.extend_from_slice(&bad_off_footer);
    assert!(scan_segment(&s2).had_torn_tail);

    let tmp = tempdir().unwrap();
    let spoof_path = tmp.path().join("spoof.apks");
    fs::write(&spoof_path, &s2).unwrap();
    assert_eq!(try_read_footer(&spoof_path).unwrap(), None);

    // 72-byte file with zero records rejected by try_read_footer!
    let zero_rec_path = tmp.path().join("only-footer.apks");
    fs::write(
        &zero_rec_path,
        SegmentFooter { first_ms: 1, last_ms: 1, records_end_offset: 20, record_count: 1, records_sha256: [0; 32] }
            .encode(),
    )
    .unwrap();
    assert_eq!(try_read_footer(&zero_rec_path).unwrap(), None);
}

#[test]
fn non_ground_gap_flushed_on_seal_if_never_returned_to_ground() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("seal-gap");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig { max_non_ground_bytes: 10, ..WalConfig::default() };

    let mut writer = WalWriter::open_or_create(&rec_dir, [7; 16], 100, cfg, registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(110, &[b'a'; 25], false).unwrap();
    writer.seal_active().unwrap();
    drop(writer);

    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    let latest = reader.latest_segment_records().unwrap().unwrap();
    assert_eq!(latest.tail_records.len(), 1);
    assert_eq!(latest.tail_records[0].record, WalRecord::Gap { dropped_bytes: 25, reason: GapReason::NonGroundCap });
}

#[test]
fn corrupted_sealed_segment_trailing_garbage_is_detected_on_open() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("corrupt-seg");
    let registry = RecordingRegistry::new();
    let mut writer = WalWriter::open_or_create(&rec_dir, [8; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    writer.record_output(110, b"ok", true).unwrap();
    writer.seal_active().unwrap();
    drop(writer);

    let seg_path = rec_dir.join("seg-000001.apks");
    append_bytes(&seg_path, b"trailing-garbage-bytes");
    let reader = WalReader::open(&rec_dir, &registry).unwrap();
    assert_eq!(reader.segments().len(), 1);
    assert!(!reader.segments()[0].sealed);
    let latest = reader.latest_segment_records().unwrap().unwrap();
    assert_eq!(latest.tail_records.len(), 1);
}

fn append_bytes(path: &Path, extra: &[u8]) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    file.write_all(extra).unwrap();
}

#[test]
fn constants_and_error_display_and_registry_debug_are_exact() {
    assert_eq!(DEFAULT_SEGMENT_TARGET_BYTES, 2 * 1024 * 1024);
    assert_eq!(MIN_SEGMENT_TARGET_BYTES, 4096);
    assert_eq!(DEFAULT_BUDGET_BYTES, 32 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_BACKLOG_BYTES, 16 * 1024 * 1024);
    assert_eq!(DEFAULT_MAX_NON_GROUND_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_BLOB_FILE_BYTES, 65 * 1024 * 1024);
    assert_eq!(MAX_SEGMENT_FILE_BYTES, 64 * 1024 * 1024);
    assert_eq!(MAX_CONTROL_QUEUE_LEN, 1_024);

    let errors: Vec<WalError> = vec![
        WalError::Io(std::io::Error::other("disk")),
        WalError::Wire(WireError::UnexpectedEof),
        WalError::ChecksumMismatch("meta"),
        WalError::ForeignDirectory,
        WalError::SymlinkRefused,
        WalError::AlreadyClaimed,
        WalError::InvalidFormat("bad"),
        WalError::LimitExceeded("cap"),
        WalError::DecompressFailed,
        WalError::CorruptBlob,
        WalError::CorruptSegment("seg"),
        WalError::WorkerClosed,
        WalError::Timeout,
    ];
    for err in errors {
        assert!(!err.to_string().is_empty());
    }

    let reg = RecordingRegistry::new();
    assert!(format!("{reg:?}").contains("RecordingRegistry"));
}

#[test]
fn boundary_helpers_and_bounded_file_reads() {
    assert!(check_file_size(99, 100, "x").is_ok());
    assert!(check_file_size(100, 100, "x").is_ok());
    assert!(matches!(check_file_size(101, 100, "x"), Err(WalError::LimitExceeded(_))));

    assert!(check_payload_limit(99, 100, "x").is_ok());
    assert!(check_payload_limit(100, 100, "x").is_ok());
    assert!(matches!(check_payload_limit(101, 100, "x"), Err(WalError::LimitExceeded(_))));

    let tmp = tempdir().unwrap();
    let f = tmp.path().join("ten.bin");
    fs::write(&f, b"0123456789").unwrap();
    assert_eq!(read_regular_file_bounded(&f, 10, "ten").unwrap(), b"0123456789");
    assert!(matches!(read_regular_file_bounded(&f, 9, "ten"), Err(WalError::LimitExceeded(_))));
    assert!(matches!(read_regular_file_bounded(tmp.path(), 100, "dir"), Err(WalError::InvalidFormat(_))));

    // Exact minimum sealed length (MIN_RECORD_LEN + SEGMENT_FOOTER_LEN = 92 bytes) accepted; 91 rejected!
    let mut exact = vec![0u8; MIN_RECORD_LEN];
    let ftr = SegmentFooter {
        first_ms: 42,
        last_ms: 42,
        records_end_offset: MIN_RECORD_LEN as u64,
        record_count: 1,
        records_sha256: hash_segment_records(&exact),
    };
    exact.extend_from_slice(&ftr.encode());
    let short_path = tmp.path().join("short.apks");
    fs::write(&short_path, &exact[1..]).unwrap();
    assert_eq!(try_read_footer(&short_path).unwrap(), None);

    let exact_path = tmp.path().join("exact.apks");
    fs::write(&exact_path, &exact).unwrap();
    assert_eq!(try_read_footer(&exact_path).unwrap(), Some(ftr));

    // Directory passed to try_read_footer fails with InvalidFormat (cross-platform!)
    assert!(matches!(try_read_footer(tmp.path()), Err(WalError::InvalidFormat(_))));
    #[cfg(unix)]
    {
        let sym_seg = tmp.path().join("sym-seg.apks");
        std::os::unix::fs::symlink(&exact_path, &sym_seg).unwrap();
        assert!(matches!(try_read_footer(&sym_seg), Err(WalError::SymlinkRefused)));
    }
}

#[test]
fn directory_and_blobs_io_error_paths_and_multi_reader_pin_refcount() {
    let tmp = tempdir().unwrap();

    assert_eq!(sweep_unreferenced(tmp.path(), &HashSet::new()).unwrap(), 0);
    assert_eq!(blobs_total_bytes(tmp.path()).unwrap(), 0);

    let file_blobs_root = tmp.path().join("file-blobs");
    fs::create_dir(&file_blobs_root).unwrap();
    fs::write(file_blobs_root.join("blobs"), b"not-a-dir").unwrap();
    assert!(matches!(write_blob(&file_blobs_root, ImageEncoding::Png, b"x"), Err(WalError::InvalidFormat(_))));
    assert!(matches!(sweep_unreferenced(&file_blobs_root, &HashSet::new()), Err(WalError::InvalidFormat(_))));
    assert!(matches!(blobs_total_bytes(&file_blobs_root), Err(WalError::InvalidFormat(_))));

    let blocking_file = tmp.path().join("blocker");
    fs::write(&blocking_file, b"x").unwrap();
    assert!(matches!(prepare_recording_dir(&blocking_file.join("child")), Err(WalError::Io(_))));
    assert!(matches!(write_blob(&blocking_file, ImageEncoding::Png, b"x"), Err(WalError::InvalidFormat(_))));

    let rec_dir = tmp.path().join("refcount");
    let registry = RecordingRegistry::new();
    let mut writer = WalWriter::open_or_create(&rec_dir, [9; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(writer.segment_count(), 0);
    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(writer.segment_count(), 1);
    writer.record_marks(105, Some(sample_marks_key()), 12).unwrap();
    writer.seal_active().unwrap();
    assert_eq!(writer.segment_count(), 1);
    writer.start_segment_with_keyframe(200, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(writer.segment_count(), 2);

    let canonical = fs::canonicalize(&rec_dir).unwrap();
    let r1 = WalReader::open(&rec_dir, &registry).unwrap();
    let r2 = WalReader::open(&rec_dir, &registry).unwrap();
    assert!(!registry.is_pinned(&canonical, 1), "an open reader pins nothing");
    let p1 = r1.pin_moment(110).unwrap().unwrap();
    let p2 = r2.pin_moment(110).unwrap().unwrap();
    assert!(registry.is_pinned(&canonical, 1));
    assert!(!registry.is_pinned(&canonical, 2), "a read pins only the segment it reads");
    drop(p1);
    assert!(registry.is_pinned(&canonical, 1));
    drop(p2);
    assert!(!registry.is_pinned(&canonical, 1));
    let p3 = r1.pin_latest().unwrap().unwrap();
    assert!(registry.is_pinned(&canonical, 2) && !registry.is_pinned(&canonical, 1));
    let s3 = p3.into_slice();
    assert_eq!(s3.segment_id, 2);
    assert!(!registry.is_pinned(&canonical, 2), "a slice taken out of its pin is unpinned");
    drop((r1, r2));

    let r3 = WalReader::open(&rec_dir, &registry).unwrap();
    let s1 = r3.records_for_moment(110).unwrap().unwrap();
    assert_eq!(s1.tail_records.len(), 1);
    assert_eq!(s1.tail_records[0].record, WalRecord::Marks { key: Some(sample_marks_key()), last_seq: 12 });
}

#[test]
fn non_ground_exact_boundary_rollover_gate_and_budget_exact_boundary() {
    let tmp = tempdir().unwrap();
    let rec_dir = tmp.path().join("exact-bounds");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig {
        segment_target_bytes: MIN_SEGMENT_TARGET_BYTES,
        budget_bytes: 100_000,
        max_backlog_bytes: 1024,
        max_non_ground_bytes: 5_000,
    };
    let mut writer = WalWriter::open_or_create(&rec_dir, [10; 16], 100, cfg, registry.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();

    let hint = writer.record_output(110, &vec![b'a'; 5_000], false).unwrap();
    assert_eq!(hint, RolloverHint::Continue);
    let hint2 = writer.record_output(115, b"z", false).unwrap();
    assert_eq!(hint2, RolloverHint::Continue);
    let hint3 = writer.record_output(120, b"ok", true).unwrap();
    assert_eq!(hint3, RolloverHint::NeedKeyframe);
    writer.seal_active().unwrap();

    let exact_total = writer.total_segment_bytes();
    drop(writer);

    let exact_cfg = WalConfig { budget_bytes: exact_total, ..cfg };
    let mut w2 = WalWriter::open_or_create(&rec_dir, [10; 16], 100, exact_cfg, registry.clone()).unwrap();
    let ev = w2.evict_to_budget();
    assert_eq!(ev.evicted_segments, 0);
    assert!(rec_dir.join("seg-000001.apks").exists());

    fs::remove_file(rec_dir.join("seg-000001.apks")).unwrap();
    w2.start_segment_with_keyframe(300, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(w2.segment_count(), 1);
}

#[test]
fn should_worker_wait_truth_table() {
    assert!(should_worker_wait(true, false));
    assert!(!should_worker_wait(true, true));
    assert!(!should_worker_wait(false, false));
    assert!(!should_worker_wait(false, true));
}

#[test]
fn a_queued_command_is_charged_what_the_queue_takes_for_it() {
    let mut queue = CommandQueue::new();
    let mut dearest = 0;
    for queued in 1..=5_000 {
        queue.push_back((0, WorkerCmd::Seal));
        let taken = queue.capacity() * std::mem::size_of_val(&queue[0]);
        // The first few get a buffer of the smallest size there is.
        if queued > 4 {
            assert!(taken <= queued * QUEUED_COMMAND_BYTES, "{queued} commands take {taken} bytes");
            dearest = dearest.max(taken / queued);
        }
    }
    assert!(dearest > QUEUED_COMMAND_BYTES * 9 / 10, "charged {QUEUED_COMMAND_BYTES}, but at most {dearest} are taken");
}

#[test]
fn worker_backlog_accounting_failure_propagation_and_drop_cleanup() {
    let tmp = tempdir().unwrap();

    let rec1 = tmp.path().join("worker-bounds");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig { max_backlog_bytes: 100 + QUEUED_COMMAND_BYTES, ..WalConfig::default() };
    let writer1 = WalWriter::open_or_create(&rec1, [11; 16], 100, cfg, registry.clone()).unwrap();
    let h1 = WalWorker::spawn(writer1).unwrap();
    assert!(h1.start_segment(100, sample_keyframe(None, None, None)));
    h1.flush_barrier_timeout(Duration::from_secs(2)).unwrap();
    assert!(h1.write_output(110, vec![b'x'; 100], true));
    h1.flush_barrier_timeout(Duration::from_secs(2)).unwrap();
    assert!(h1.write_blob(ImageEncoding::Png, vec![b'p'; 100]));
    assert!(h1.write_resize(120, GridSize::new(100, 40).unwrap(), CellPx { width: 8, height: 16 }));
    assert!(h1.write_marks(130, Some(sample_marks_key()), 5));
    assert!(h1.seal());
    h1.flush_barrier_timeout(Duration::from_secs(2)).unwrap();

    drop(h1);
    assert!(!registry.is_claimed(&rec1), "Drop for WalHandle must stop thread and release WriterClaim");

    let reader = WalReader::open(&rec1, &registry).unwrap();
    assert!(reader.segments()[0].sealed, "seal() must seal the active segment");
    let slice = reader.latest_segment_records().unwrap().unwrap();
    assert!(!slice.tail_records.iter().any(|r| matches!(r.record, WalRecord::Gap { .. })));
    assert!(slice.tail_records.iter().any(|r| matches!(r.record, WalRecord::Resize { .. })));
    assert!(slice.tail_records.iter().any(|r| matches!(r.record, WalRecord::Marks { last_seq: 5, .. })));

    // Output there was no room for before the first segment is no failure: the keyframe to come has it.
    let early = tmp.path().join("worker-early");
    let cfg = WalConfig { max_backlog_bytes: 100, ..WalConfig::default() };
    let writer = WalWriter::open_or_create(&early, [13; 16], 100, cfg, registry.clone()).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(!handle.write_output(100, vec![b'x'; 101], true));
    handle.flush_barrier_timeout(Duration::from_secs(2)).unwrap();
    assert!(!handle.is_failed());
    assert!(handle.start_segment(110, sample_keyframe(None, None, None)));
    handle.flush_barrier_timeout(Duration::from_secs(2)).unwrap();
    drop(handle);
    let slice = WalReader::open(&early, &registry).unwrap().latest_segment_records().unwrap().unwrap();
    assert_eq!(slice.tail_records, []);

    // Worker failure propagation (invalid keyframe past validate_bounds fails worker cleanly).
    let rec2 = tmp.path().join("worker-fail");
    let writer2 = WalWriter::open_or_create(&rec2, [12; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let h2 = WalWorker::spawn(writer2).unwrap();
    let mut bad_kf = sample_keyframe(None, None, None);
    bad_kf.visual.last_cwd = Some("x".repeat(apack_proto::MAX_STRING_BYTES + 1));
    assert!(h2.start_segment(100, bad_kf));
    assert!(h2.flush_barrier_timeout(Duration::from_secs(2)).is_err());
    assert!(h2.is_failed());
    assert!(!h2.start_segment(110, sample_keyframe(None, None, None)), "the worker has not asked for another yet");
    assert!(h2.shutdown().is_err());
    assert!(!registry.is_claimed(&rec2));

    // Deterministic backlog reservation boundary checks (normal + empty-queue single large blob)
    let mut queued = 0usize;
    assert!(try_reserve_backlog(&mut queued, 60, 100));
    assert_eq!(queued, 60);
    assert!(try_reserve_backlog(&mut queued, 40, 100));
    assert_eq!(queued, 100);
    assert!(!try_reserve_backlog(&mut queued, 1, 100));
    assert_eq!(queued, 100);

    let mut blob_q = 0usize;
    assert!(try_reserve_blob_backlog(&mut blob_q, 512, 128), "empty queue admits single blob > max_backlog");
    assert_eq!(blob_q, 512);
    assert!(!try_reserve_blob_backlog(&mut blob_q, 512, 128), "second oversized blob refused while over budget");
    assert!(!try_reserve_blob_backlog(&mut blob_q, 10, 128), "non-empty over-budget queue enforces max_backlog");
    assert_eq!(blob_q, 512);
    // Exact boundary: queued == max_backlog still admits one oversized blob (cost > max_backlog),
    // whereas cost == max_backlog does NOT bypass when queued > 0.
    let mut boundary_q = 128usize;
    assert!(!try_reserve_blob_backlog(&mut boundary_q, 128, 128));
    assert_eq!(boundary_q, 128);
    assert!(try_reserve_blob_backlog(&mut boundary_q, 129, 128));
    assert_eq!(boundary_q, 257);
    assert!(!try_reserve_blob_backlog(&mut boundary_q, 129, 128));
}

#[test]
fn remaining_edge_cases_and_helper_invariants() {
    let tmp = tempdir().unwrap();

    // verify_existing_blob_hash true and false
    let h = hash_blob(b"abc");
    assert!(verify_existing_blob_hash(b"abc", h));
    assert!(!verify_existing_blob_hash(b"abd", h));

    // sync_dir succeeds on existing dir; on Unix fails on nonexistent path
    assert!(sync_dir(tmp.path()).is_ok());
    #[cfg(unix)]
    assert!(sync_dir(&tmp.path().join("does-not-exist")).is_err());

    // Two adjacent segments with identical `first_ms` are valid in WalReader::open
    let same_ms_dir = tmp.path().join("same-ms");
    let registry = RecordingRegistry::new();
    let mut w = WalWriter::open_or_create(&same_ms_dir, [14; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    // evict_to_budget sweeps orphaned blobs even when evicted_segments == 0 so cleared images
    // never leak disk space until budget exhaustion; a staging file a crash left is removed when
    // the recording is next opened for writing.
    let orphan = w.write_blob(ImageEncoding::Png, b"orphan").unwrap();
    assert_eq!(w.retain_live_blobs(&HashSet::from([orphan])), 0, "a blob still on screen is kept");
    let ev0 = w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(ev0.evicted_segments, 0);
    assert_eq!(ev0.swept_blobs, 1);
    assert!(!same_ms_dir.join("blobs").join(blob_filename(orphan, ImageEncoding::Png)).exists());
    drop(w);
    fs::write(same_ms_dir.join("blobs").join(".tmp-orphan"), b"x").unwrap();
    drop(WalWriter::open_or_create(&same_ms_dir, [14; 16], 100, WalConfig::default(), registry.clone()).unwrap());
    assert!(!same_ms_dir.join("blobs").join(".tmp-orphan").exists());

    let r = WalReader::open(&same_ms_dir, &registry).unwrap();
    assert_eq!(r.segments().len(), 3);

    // read_sealed_header_and_footer rejects non-keyframe record 0 and mismatched footer.first_ms
    let non_kf_path = tmp.path().join("non-kf-sealed.apks");
    let mut non_kf = Vec::new();
    encode_framed_record(100, &WalRecord::Output(b"not-a-kf".to_vec()), &mut non_kf).unwrap();
    let end1 = non_kf.len() as u64;
    let sha1 = hash_segment_records(&non_kf);
    non_kf.extend_from_slice(
        &SegmentFooter { first_ms: 100, last_ms: 100, records_end_offset: end1, record_count: 1, records_sha256: sha1 }
            .encode(),
    );
    fs::write(&non_kf_path, &non_kf).unwrap();
    assert_eq!(read_sealed_header_and_footer(&non_kf_path).unwrap(), None);

    let bad_ts_path = tmp.path().join("bad-ts-sealed.apks");
    let mut bad_ts = Vec::new();
    encode_framed_record(100, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut bad_ts).unwrap();
    let end2 = bad_ts.len() as u64;
    let sha2 = hash_segment_records(&bad_ts);
    bad_ts.extend_from_slice(
        &SegmentFooter { first_ms: 200, last_ms: 200, records_end_offset: end2, record_count: 1, records_sha256: sha2 }
            .encode(),
    );
    fs::write(&bad_ts_path, &bad_ts).unwrap();
    assert_eq!(read_sealed_header_and_footer(&bad_ts_path).unwrap(), None);

    // Small output on WalWorker must NOT set rollover_needed
    let small_dir = tmp.path().join("small-worker");
    let sw = WalWriter::open_or_create(&small_dir, [15; 16], 100, WalConfig::default(), registry).unwrap();
    let sh = WalWorker::spawn(sw).unwrap();
    assert!(sh.start_segment(100, sample_keyframe(None, None, None)));
    assert!(sh.write_output(110, b"tiny".to_vec(), true));
    sh.flush_barrier_timeout(Duration::from_secs(2)).unwrap();
    assert!(!sh.take_rollover_needed());
    sh.shutdown().unwrap();
}

#[test]
fn evict_credits_freed_blob_bytes_before_cascading_segments() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("blob-credit");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig { budget_bytes: 40_000, segment_target_bytes: 1_000_000, ..WalConfig::default() };
    let mut w = WalWriter::open_or_create(&dir, [21; 16], 100, cfg, registry.clone()).unwrap();

    // Segment 1 references a large 16 KiB image blob.
    let big_blob = vec![0xAB; 16_384];
    let hash = w.write_blob(ImageEncoding::Png, &big_blob).unwrap();
    let kf1 = sample_keyframe(Some(hash), None, None);
    w.start_segment_with_keyframe(100, &kf1).unwrap();

    // Segment 2 has no blobs (~small keyframe), plus 23.1 KiB of output so seg1+seg2+blob <= 40_000
    // while adding seg3 crosses 40_000 (and seg2+seg3 alone < 40_000).
    w.start_segment_with_keyframe(200, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(210, &vec![b'a'; 23_070], true).unwrap();
    let ev = w.start_segment_with_keyframe(300, &sample_keyframe(None, None, None)).unwrap();
    // Evicting seg1 sweeps the 16 KiB blob immediately and credits it to `total`, so seg2 MUST survive!
    assert_eq!(ev.evicted_segments, 1);
    assert_eq!(ev.swept_blobs, 1);
    assert_eq!(w.segment_count(), 2, "seg2 must not be cascade-evicted once seg1's blob is freed");
    drop(w);

    let r = WalReader::open(&dir, &registry).unwrap();
    assert_eq!(r.segments().len(), 2);
}

#[test]
fn corrupt_record0_payload_len_returns_ok_none_and_overlapping_segments_rejected() {
    let tmp = tempdir().unwrap();
    // 1. Sealed file whose record-0 header claims payload_len > MAX_RECORD_PAYLOAD must return Ok(None).
    let huge_rec0 = tmp.path().join("huge-rec0.apks");
    let mut bytes = Vec::new();
    encode_framed_record(100, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut bytes).unwrap();
    // Bytes 12..16 are u32 LE payload_len in RECORD_HEADER_LEN ([kind:1][flags:1][reserved:2][at_ms:8][len:4]).
    let huge_len = ((MAX_RECORD_PAYLOAD as u32) + 1).to_le_bytes();
    bytes[12..16].copy_from_slice(&huge_len);
    let end = bytes.len() as u64;
    let sha = hash_segment_records(&bytes);
    bytes.extend_from_slice(
        &SegmentFooter { first_ms: 100, last_ms: 100, records_end_offset: end, record_count: 1, records_sha256: sha }
            .encode(),
    );
    fs::write(&huge_rec0, &bytes).unwrap();
    assert_eq!(read_sealed_header_and_footer(&huge_rec0).unwrap(), None);

    // 2. Two sealed segments where seg2.first_ms < seg1.last_ms must be rejected by WalReader::open.
    let overlap_dir = tmp.path().join("overlap");
    let registry = RecordingRegistry::new();
    let mut w = WalWriter::open_or_create(&overlap_dir, [22; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(500, b"later", true).unwrap();
    w.seal_active().unwrap();
    drop(w);
    // Forge a second sealed segment with first_ms = 200 (< seg1.last_ms = 500).
    let mut seg2 = Vec::new();
    encode_framed_record(200, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut seg2).unwrap();
    let end2 = seg2.len() as u64;
    let sha2 = hash_segment_records(&seg2);
    seg2.extend_from_slice(
        &SegmentFooter { first_ms: 200, last_ms: 250, records_end_offset: end2, record_count: 1, records_sha256: sha2 }
            .encode(),
    );
    fs::write(overlap_dir.join(segment_filename(2)), &seg2).unwrap();
    match WalReader::open(&overlap_dir, &registry) {
        Err(WalError::CorruptSegment(_)) => {}
        Err(other) => panic!("expected CorruptSegment, got {other:?}"),
        Ok(_) => panic!("expected CorruptSegment, got Ok"),
    }
}

#[test]
fn wal_handle_coalesces_small_outputs_and_never_drops_seal() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("coalesce-seal");
    let registry = RecordingRegistry::new();
    let w = WalWriter::open_or_create(&dir, [23; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let h = WalWorker::spawn(w).unwrap();
    assert!(h.start_segment(100, sample_keyframe(None, None, None)));
    // Unit-check non-output hard segment cap.
    let sz = GridSize::new(80, 24).unwrap();
    let px = CellPx { width: 8, height: 16 };
    let cap_dir = tmp.path().join("cap-non-output");
    let cap_reg = RecordingRegistry::new();
    let mut cap_w = WalWriter::open_or_create(&cap_dir, [24; 16], 100, WalConfig::default(), cap_reg).unwrap();
    cap_w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let cur = cap_w.total_segment_bytes();
    assert!(!cap_w.append_record_capped(101, &WalRecord::Resize { size: sz, cell_px: px }, cur + 40).unwrap());
    assert!(cap_w.append_record_capped(101, &WalRecord::Resize { size: sz, cell_px: px }, cur + 512).unwrap());
    drop(cap_w);

    // Exercise empty ground-notification path and control_queued decrement across > MAX_CONTROL_QUEUE_LEN resizes,
    // including immediate empty->non-empty coalescing without leaking control slots.
    assert!(h.write_output(100, Vec::new(), true));
    assert!(h.write_output(100, b"coalesced".to_vec(), true));
    for i in 0..=MAX_CONTROL_QUEUE_LEN {
        if i % 256 == 0 {
            h.flush_barrier_timeout(Duration::from_secs(5)).unwrap();
        }
        assert!(h.write_resize(100 + i as u64, sz, px), "control_queued must decrement as worker drains");
    }
    for i in 0..2_000u64 {
        assert!(h.write_output(100 + i, b"x".to_vec(), true));
    }
    assert!(h.seal(), "seal must never be dropped behind coalesced output items");
    h.flush_barrier_timeout(Duration::from_secs(5)).unwrap();
    h.shutdown().unwrap();

    let r = WalReader::open(&dir, &registry).unwrap();
    assert_eq!(r.segments().len(), 1);
    assert!(r.segments()[0].sealed);
}

#[test]
fn review_mutants_wal_hard_cap_coalesce_control_slot_and_fifo_rejection() {
    use crate::writer::{try_coalesce_output, try_reserve_control_slot};

    // 1. try_reserve_control_slot exact boundaries
    let mut cq = MAX_CONTROL_QUEUE_LEN - 1;
    assert!(!try_reserve_control_slot(true, &mut cq));
    assert_eq!(cq, MAX_CONTROL_QUEUE_LEN - 1);
    assert!(try_reserve_control_slot(false, &mut cq));
    assert_eq!(cq, MAX_CONTROL_QUEUE_LEN);
    assert!(!try_reserve_control_slot(false, &mut cq));
    assert_eq!(cq, MAX_CONTROL_QUEUE_LEN);

    // 2. try_coalesce_output exact boundaries (ground mismatch & max_payload boundary)
    let mut prev = b"ab".to_vec();
    assert!(!try_coalesce_output(&mut prev, (1, true), b"cd", (1, false), 10));
    assert!(!try_coalesce_output(&mut prev, (1, true), b"cd", (2, true), 10));
    assert_eq!(prev, b"ab");
    assert!(try_coalesce_output(&mut prev, (1, true), b"cd", (1, true), 4), "exact max_payload must coalesce");
    assert_eq!(prev, b"abcd");
    assert!(!try_coalesce_output(&mut prev, (1, true), b"e", (1, true), 4), "max_payload + 1 must not coalesce");
    assert_eq!(prev, b"abcd");

    // 3. record_output_capped exact hard cap boundary + Gap emission + tight gap-room check
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("hard-cap");
    let registry = RecordingRegistry::new();
    let cfg = WalConfig { segment_target_bytes: 1_000_000, budget_bytes: 10_000_000, ..WalConfig::default() };
    let mut w = WalWriter::open_or_create(&dir, [24; 16], 100, cfg, registry.clone()).unwrap();
    w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let base_size = w.active_segment_size().unwrap();
    let chunk_len = 16usize;
    let framed_len = (RECORD_HEADER_LEN + chunk_len + crate::RECORD_TRAILER_LEN) as u64;
    // Choose max_file_bytes so hard_data_cap == base_size + framed_len (exact boundary admits chunk!)
    let exact_max = base_size + framed_len + (SEGMENT_FOOTER_LEN as u64) + 1024;
    assert_eq!(w.record_output_capped(110, &vec![b'a'; chunk_len], true, exact_max).unwrap(), RolloverHint::Continue);
    assert_eq!(w.active_segment_size().unwrap(), base_size + framed_len);
    // Next 1-byte chunk exceeds hard_data_cap -> emits Gap and returns NeedKeyframe!
    assert_eq!(w.record_output_capped(120, b"z", true, exact_max).unwrap(), RolloverHint::NeedKeyframe);
    let after_gap = w.active_segment_size().unwrap();
    assert!(after_gap > base_size + framed_len, "Gap record must be appended when room remains");
    assert!(after_gap + (SEGMENT_FOOTER_LEN as u64) <= exact_max);
    // When remaining room before SEGMENT_FOOTER_LEN is smaller than the encoded Gap record, skip appending it
    let gap_len = after_gap - (base_size + framed_len);
    let tight_max = after_gap + (SEGMENT_FOOTER_LEN as u64) + gap_len - 1;
    assert_eq!(w.record_output_capped(130, b"w", true, tight_max).unwrap(), RolloverHint::NeedKeyframe);
    assert_eq!(w.active_segment_size().unwrap(), after_gap);
    // Exact encoded Gap record room accepts it without exceeding max_file_bytes
    let exact_gap_max = after_gap + (SEGMENT_FOOTER_LEN as u64) + gap_len;
    assert_eq!(w.record_output_capped(131, b"w", true, exact_gap_max).unwrap(), RolloverHint::NeedKeyframe);
    assert_eq!(w.active_segment_size().unwrap(), after_gap + gap_len);
    drop(w);

    // 4. Cross-platform lstat classification + Unix FIFO/symlink refusal in safe_fs.
    assert!(matches!(validate_lstat(true, false, "x"), Err(WalError::SymlinkRefused)));
    assert!(matches!(validate_lstat(false, true, "dir"), Err(WalError::InvalidFormat("dir"))));
    assert!(validate_lstat(false, false, "reg").is_ok());

    #[cfg(unix)]
    {
        let fifo_path = tmp.path().join("named.fifo");
        let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().unwrap();
        assert!(status.success());
        let err = read_regular_file_bounded(&fifo_path, 1024, "fifo").unwrap_err();
        assert!(matches!(err, WalError::InvalidFormat(_)), "FIFO must fail with InvalidFormat, got {err:?}");
        assert!(matches!(open_regular_rw(&fifo_path, "fifo"), Err(WalError::InvalidFormat(_))));
        let sym_path = tmp.path().join("sym.file");
        std::os::unix::fs::symlink(&fifo_path, &sym_path).unwrap();
        let sym_err = read_regular_file_bounded(&sym_path, 1024, "sym").unwrap_err();
        assert!(matches!(sym_err, WalError::SymlinkRefused), "symlink must fail with SymlinkRefused, got {sym_err:?}");
        assert!(matches!(open_regular_rw(&sym_path, "sym"), Err(WalError::SymlinkRefused)));
    }
}

#[test]
fn seam4_sha256_footer_tail_validation_safe_rw_wal_blob_and_control_rollover_hint() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();

    // 1. H1: Spoofed CRC-valid footer on tail segment rejected by BOTH WalReader::open and WalWriter::open_or_create.
    let spoof_dir = tmp.path().join("spoof-tail");
    let mut w = WalWriter::open_or_create(&spoof_dir, [31; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(110, b"seg1", true).unwrap();
    w.start_segment_with_keyframe(200, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(210, b"seg2-live", true).unwrap();
    // Drop WITHOUT sealing seg-2 (simulates crash or hostile PTY bytes at EOF).
    drop(w);

    let seg2_path = spoof_dir.join(segment_filename(2));
    let seg2_clean = fs::read(&seg2_path).unwrap();
    let fake_footer = SegmentFooter {
        first_ms: 200,
        last_ms: 9_999,
        records_end_offset: seg2_clean.len() as u64,
        record_count: 2,
        records_sha256: [0xEE; 32], // wrong SHA-256, valid CRC32C + exact offset!
    };
    let mut seg2_spoofed = seg2_clean.clone();
    seg2_spoofed.extend_from_slice(&fake_footer.encode());
    fs::write(&seg2_path, &seg2_spoofed).unwrap();

    // Unclaimed reader MUST NOT trust O(1) footer fast path on tail seg-2!
    let r = WalReader::open(&spoof_dir, &registry).unwrap();
    assert_eq!(r.segments().len(), 2);
    assert!(r.segments()[0].sealed);
    assert!(!r.segments()[1].sealed, "spoofed tail footer must be rejected");
    assert_eq!(r.segments()[1].last_ms, 210);
    drop(r);

    // Claimed reader MUST NOT trust O(1) footer fast path even on non-tail seg-1!
    let seg1_path = spoof_dir.join(segment_filename(1));
    let seg1_orig = fs::read(&seg1_path).unwrap();
    let seg1_records_end = seg1_orig.len() - SEGMENT_FOOTER_LEN;
    let fake_seg1_footer = SegmentFooter {
        first_ms: 100,
        last_ms: 150,
        records_end_offset: seg1_records_end as u64,
        record_count: 2,
        records_sha256: [0xDD; 32],
    };
    let mut seg1_tampered = seg1_orig[..seg1_records_end].to_vec();
    seg1_tampered.extend_from_slice(&fake_seg1_footer.encode());
    fs::write(&seg1_path, &seg1_tampered).unwrap();
    // Unclaimed reader uses O(1) footer fast path on historical non-tail seg-1 (body SHA-256 verified on read),
    // while ALWAYS scanning tail seg-2!
    let r_unclaimed = WalReader::open(&spoof_dir, &registry).unwrap();
    assert!(r_unclaimed.segments()[0].sealed, "unclaimed non-tail seg-1 uses O(1) footer fast path");
    assert_eq!(r_unclaimed.segments()[0].last_ms, 150);
    assert!(!r_unclaimed.segments()[1].sealed, "tail seg-2 never uses O(1) footer fast path");
    drop(r_unclaimed);
    // Claimed reader MUST NOT trust O(1) footer fast path even on non-tail seg-1!
    {
        let _claim = registry.claim_writer(&spoof_dir).unwrap();
        let r_claimed = WalReader::open(&spoof_dir, &registry).unwrap();
        assert!(!r_claimed.segments()[0].sealed, "claimed WalReader::open must not trust O(1) footer");
        assert_eq!(r_claimed.segments()[0].last_ms, 110);
    }
    // Restore genuine seg-1 before testing WalWriter recovery on spoofed tail seg-2.
    fs::write(&seg1_path, &seg1_orig).unwrap();

    // Finding 1 regression: while a WalReader pins an unsealed/spoofed segment, WalWriter::open_or_create
    // MUST refuse once it has waited for the reader, rather than promoting an unsealed segment into `closed`!
    {
        let reader = WalReader::open(&spoof_dir, &registry).unwrap();
        assert!(!reader.segments()[1].sealed);
        let _pinned_tail = reader.pin_latest().unwrap().unwrap();
        assert!(matches!(
            WalWriter::open_or_create_within(
                &spoof_dir,
                [31; 16],
                100,
                WalConfig::default(),
                registry.clone(),
                MAX_SEGMENT_FILE_BYTES,
                Duration::from_millis(20),
            ),
            Err(WalError::Timeout)
        ));
    }

    // Once the reader drops, WalWriter::open_or_create must reject spoofed tail footer, truncate it,
    // reseed incremental SHA-256, append another record, and produce a genuine sealed SHA-256 footer!
    let mut w2 = WalWriter::open_or_create(&spoof_dir, [31; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(w2.active_segment_id(), Some(2));
    assert_eq!(w2.record_output(220, b"after-recover", true).unwrap(), RolloverHint::Continue);
    w2.seal_active().unwrap();
    drop(w2);

    let r2 = WalReader::open(&spoof_dir, &registry).unwrap();
    assert!(r2.segments()[1].sealed);
    assert_eq!(r2.segments()[1].last_ms, 220);
    assert_eq!(r2.segments()[1].record_count, 3);
    drop(r2);

    // Reopening a genuinely sealed tail segment keeps it closed (`active_segment_id() == None`).
    let w3 = WalWriter::open_or_create(&spoof_dir, [31; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(w3.active_segment_id(), None);
    assert_eq!(w3.segment_count(), 2);
    drop(w3);

    // 2. M2: open_regular_rw refuses directories cross-platform and accepts regular files;
    //    sync_dir refuses regular files and directory symlinks on Unix.
    assert!(matches!(open_regular_rw(tmp.path(), "dir"), Err(WalError::InvalidFormat("dir"))));
    let reg = tmp.path().join("rw.bin");
    fs::write(&reg, b"rw").unwrap();
    assert!(open_regular_rw(&reg, "reg").is_ok());
    #[cfg(unix)]
    {
        assert!(sync_dir(&reg).is_err(), "sync_dir must refuse regular files (O_DIRECTORY)");
        let sym_dir = tmp.path().join("sym-dir");
        std::os::unix::fs::symlink(tmp.path(), &sym_dir).unwrap();
        assert!(sync_dir(&sym_dir).is_err(), "sync_dir must refuse directory symlinks (O_NOFOLLOW)");
    }

    // 3. M3: WalBlob rejects empty payloads, WalHandle::write_blob rejects empty and post-close writes without bricking worker.
    assert!(matches!(WalBlob::new(ImageEncoding::Png, Vec::new()), Err(WalError::InvalidFormat(_))));
    let wb = WalBlob::new(ImageEncoding::ZstdRgba, b"abc".to_vec()).unwrap();
    assert_eq!(wb.encoding(), ImageEncoding::ZstdRgba);
    assert_eq!(wb.bytes(), b"abc");
    assert_eq!(wb.into_parts(), (ImageEncoding::ZstdRgba, b"abc".to_vec()));

    let blob_dir = tmp.path().join("blob-worker");
    let bw = WalWriter::open_or_create(&blob_dir, [32; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let mut bh = WalWorker::spawn(bw).unwrap();
    assert!(!bh.write_blob(ImageEncoding::Png, Vec::new()), "empty blob must be rejected at handle");
    assert!(!bh.is_failed(), "empty blob rejection must never brick WalWorker");
    assert!(bh.start_segment(100, sample_keyframe(None, None, None)));
    assert!(bh.write_blob(ImageEncoding::Png, b"valid-blob".to_vec()));
    bh.flush_barrier().unwrap();
    assert!(!bh.is_failed());
    bh.stop_thread();
    assert!(!bh.write_blob(ImageEncoding::Png, b"after-close".to_vec()), "closed handle must reject write_blob");

    // 4. L3: Control records and non-ground gap surface RolloverHint::NeedKeyframe when segment cap is hit.
    let cap_dir = tmp.path().join("cap-control");
    let cfg = WalConfig { max_non_ground_bytes: 10, ..WalConfig::default() };
    let mut cw = WalWriter::open_or_create(&cap_dir, [33; 16], 100, cfg, registry).unwrap();
    cw.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let cur = cw.active_segment_size().unwrap();
    let tight = cur + (SEGMENT_FOOTER_LEN as u64) + 5; // too small for any framed control record!
    assert_eq!(
        cw.record_control_capped(
            110,
            &WalRecord::Resize { size: GridSize::new(90, 30).unwrap(), cell_px: CellPx::default() },
            tight,
        )
        .unwrap(),
        RolloverHint::NeedKeyframe
    );
    assert_eq!(
        cw.record_resize(111, GridSize::new(90, 30).unwrap(), CellPx::default()).unwrap(),
        RolloverHint::Continue
    );
    assert_eq!(cw.record_marks(112, None, 1).unwrap(), RolloverHint::Continue);
    assert_eq!(cw.record_gap(113, 10, GapReason::DiskError).unwrap(), RolloverHint::Continue);
    // Trigger non-ground drop, then return to ground with a tight max_file_bytes so Gap cannot fit.
    assert_eq!(cw.record_output(114, &[b'x'; 20], false).unwrap(), RolloverHint::Continue);
    let cur2 = cw.active_segment_size().unwrap();
    assert_eq!(
        cw.record_output_capped(115, b"ok", true, cur2 + (SEGMENT_FOOTER_LEN as u64) + 5).unwrap(),
        RolloverHint::NeedKeyframe
    );
}

#[test]
fn pr4_async_close_reaper_panic_guard_backlog_atomic_degrade_and_security() {
    use std::sync::mpsc;
    use std::time::Instant;

    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();

    // 1. H1: Non-blocking `close_async_into` + `WalReaper` background reaping + clean drop.
    assert!(std::ptr::eq(global_reaper(), global_reaper()), "global_reaper must return the same singleton");
    let reaper = WalReaper::new();
    let reaper_probe = reaper.probe();
    assert!(format!("{reaper:?}").contains("WalReaper"));
    let _default_reaper = WalReaper::default();

    let (tx1, rx1) = mpsc::channel();
    let blocked1 = WalHandle::spawn_test_blocked(rx1);
    let t0 = Instant::now();
    reaper.close_async(blocked1);
    assert!(t0.elapsed() < Duration::from_millis(250), "close_async must return without blocking");
    assert!(!reaper.drain_bounded(Duration::from_millis(30)), "drain_bounded must return false while worker is hung");
    assert_eq!(reaper.pending_count(), 1);

    // Every hung worker is kept, so that a drain waits for each of them.
    let (tx2, rx2) = mpsc::channel();
    let (tx3, rx3) = mpsc::channel();
    reaper.close_async(WalHandle::spawn_test_blocked(rx2));
    reaper.close_async(WalHandle::spawn_test_blocked(rx3));
    assert_eq!(reaper.pending_count(), 3);

    // Unblock all 3 workers and confirm the background reaper loop itself reaps them (raw_pending_len == 0).
    let _ = tx1.send(());
    let _ = tx2.send(());
    let _ = tx3.send(());
    let deadline = Instant::now() + Duration::from_secs(2);
    while reaper.raw_pending_len() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(reaper.raw_pending_len(), 0, "background reaper thread must join completed workers");
    assert!(reaper.drain_bounded(Duration::from_millis(100)));
    assert!(!reaper_probe.is_shutting_down());
    assert!(reaper_probe.is_started(), "background reaper stays alive waiting while idle");
    drop(reaper);
    let stop_dl = Instant::now() + Duration::from_secs(2);
    while reaper_probe.is_started() && Instant::now() < stop_dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(reaper_probe.is_shutting_down(), "ReaperGuard::drop must signal shutting_down");
    assert!(!reaper_probe.is_started(), "background reaper thread must exit once WalReaper drops");

    // Standalone `WalHandle::close_async` on a blocked worker must return immediately (not join in Drop!).
    let (gtx, grx) = mpsc::channel();
    let t_global = Instant::now();
    WalHandle::spawn_test_blocked(grx).close_async();
    assert!(t_global.elapsed() < Duration::from_millis(250), "standalone close_async must not block");
    let _ = gtx.send(());

    // Standalone `WalHandle::close_async` on a real writer seals/finishes and releases WriterClaim asynchronously.
    let async_dir = tmp.path().join("async-close");
    let writer = WalWriter::open_or_create(&async_dir, [41; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(handle.start_segment(100, sample_keyframe(None, None, None)));
    assert!(handle.write_output(110, b"async-sealed".to_vec(), true));
    assert!(handle.seal());
    handle.close_async();
    let release_dl = Instant::now() + Duration::from_secs(3);
    while registry.is_claimed(&async_dir) && Instant::now() < release_dl {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(!registry.is_claimed(&async_dir), "async closed worker must exit and release WriterClaim");

    // 2. Panic RAII `DoneGuard`: panicking worker unblocks `flush_barrier_timeout` immediately with WorkerClosed.
    let panicking = WalHandle::spawn_test_panicking();
    let t_panic = Instant::now();
    let panic_res = panicking.flush_barrier_timeout(Duration::from_secs(5));
    assert!(matches!(panic_res, Err(WalError::WorkerClosed)), "expected WorkerClosed, got {panic_res:?}");
    assert!(t_panic.elapsed() < Duration::from_secs(2), "DoneGuard must unblock immediately on panic");

    // 3. `needs_zlib_limit_check`, `estimated_memory_bytes`, `fits_limits`, structural pre-clamping, & `degrade_to_limits`.
    assert!(!needs_zlib_limit_check(0, 64));
    assert!(needs_zlib_limit_check(0, 63));
    assert!(!needs_zlib_limit_check(80, 80 + 10 + 64));
    assert!(needs_zlib_limit_check(80, 80 + 10 + 63));
    assert!(!is_oversized_engine_snapshot(MAX_ENGINE_SNAPSHOT_BYTES));
    assert!(is_oversized_engine_snapshot(MAX_ENGINE_SNAPSHOT_BYTES + 1));
    assert!(is_oversized_engine_snapshot(MAX_ENGINE_SNAPSHOT_BYTES + 2));

    let small_kf = sample_keyframe(None, None, None);
    let small_est = small_kf.estimated_memory_bytes();
    let small_raw_len = small_kf.encode_uncompressed().len();
    assert!(small_est > 128);
    assert!(small_kf.fits_limits(small_raw_len, 1 << 20), "exact raw.len() == max_uncompressed must fit");
    assert!(!small_kf.fits_limits(small_raw_len - 1, 1 << 20), "raw.len() > max_uncompressed must not fit");
    // Exercise compressed-size branch when raw.len() > max_compressed (compressible payload still fits!).
    let mut comp_kf = sample_keyframe(None, None, None);
    comp_kf.visual.primary_rows = vec![PackedRow {
        line: 0,
        text: "A".repeat(4_000),
        styles: Vec::new(),
        runs: Vec::new(),
        flags: 0,
        links: Vec::new(),
        pieces: Vec::new(),
    }];
    let comp_raw = comp_kf.encode_uncompressed();
    let comp_zlen = miniz_oxide::deflate::compress_to_vec_zlib(&comp_raw, 4).len();
    assert!(comp_zlen < comp_raw.len());
    assert!(comp_kf.fits_limits(comp_raw.len(), comp_zlen), "exact compressed length must fit");
    assert!(!comp_kf.fits_limits(comp_raw.len(), comp_zlen - 1), "compressed length > max_compressed must fail");

    // Pre-clamping structural bounds (`images`, `commands`, `primary_rows`, `alt_rows`, `engine`)
    // must NOT wipe valid rows before clamping the over-bound field!
    let mut over_bound = sample_keyframe(Some(hash_blob(b"keep")), None, Some([0x77; 32]));
    over_bound.visual.primary_rows = vec![PackedRow {
        line: 0,
        text: String::from("MUST_SURVIVE_PRECLAMP"),
        styles: Vec::new(),
        runs: Vec::new(),
        flags: 0,
        links: Vec::new(),
        pieces: Vec::new(),
    }];
    let base_img = over_bound.visual.images[0];
    over_bound.visual.images = vec![base_img; MAX_VISUAL_IMAGES + 3];
    let base_cmd = over_bound.visual.commands[0].clone();
    over_bound.visual.commands = vec![base_cmd; MAX_COMMANDS + 2];
    over_bound.engine = Some(EngineCheckpoint {
        engine_abi_hash: [0x77; 32],
        snapshot_bytes: vec![0u8; MAX_ENGINE_SNAPSHOT_BYTES + 1],
        blobs: Vec::new(),
    });
    assert!(over_bound.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_bound.visual.images.len(), MAX_VISUAL_IMAGES);
    assert_eq!(over_bound.visual.commands.len(), MAX_COMMANDS);
    assert!(over_bound.engine.is_none());
    assert_eq!(
        over_bound.visual.primary_rows.len(),
        1,
        "pre-clamping over-bound images/commands/engine must preserve valid primary_rows"
    );
    assert_eq!(over_bound.visual.primary_rows[0].text, "MUST_SURVIVE_PRECLAMP");
    // Also cover each structural pre-clamp independently so `|=` vs `&=` is verified on every field.
    let empty_row = PackedRow {
        line: 0,
        text: String::new(),
        styles: Vec::new(),
        runs: Vec::new(),
        flags: 0,
        links: Vec::new(),
        pieces: Vec::new(),
    };
    let mut over_pri = sample_keyframe(None, None, None);
    over_pri.visual.primary_rows = vec![empty_row.clone(); MAX_VISUAL_PRIMARY_ROWS + 1];
    assert!(over_pri.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_pri.visual.primary_rows.len(), MAX_VISUAL_PRIMARY_ROWS);

    let mut over_alt = sample_keyframe(None, None, None);
    over_alt.visual.alt_rows = vec![empty_row; MAX_VISUAL_ALT_ROWS + 1];
    assert!(over_alt.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_alt.visual.alt_rows.len(), MAX_VISUAL_ALT_ROWS);

    let mut over_img_only = sample_keyframe(Some(hash_blob(b"i-only")), None, None);
    over_img_only.visual.images = vec![base_img; MAX_VISUAL_IMAGES + 1];
    assert!(over_img_only.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_img_only.visual.images.len(), MAX_VISUAL_IMAGES);

    let checkpoint = |blobs: usize| EngineCheckpoint {
        engine_abi_hash: [0x77; 32],
        snapshot_bytes: vec![1, 2, 3],
        blobs: vec![hash_blob(b"named"); blobs],
    };
    let mut over_named = sample_keyframe(None, None, None);
    over_named.engine = Some(checkpoint(MAX_CHECKPOINT_BLOBS + 1));
    assert!(over_named.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_named.engine.as_ref(), Some(&checkpoint(MAX_CHECKPOINT_BLOBS)));
    assert!(!over_named.degrade_to_limits(1 << 24, 1 << 24), "as many as are allowed stay");

    let mut unchanged = small_kf.clone();
    assert!(!unchanged.degrade_to_limits(small_raw_len, 1 << 20), "already-fitting keyframe must not degrade");
    assert_eq!(unchanged, small_kf);

    // 3a. History rows above viewport trimmed first (len=3, vp_rows=1 -> (3-1).div_ceil(2)=1 keeps 2 rows,
    //     whereas mutated (3/1).div_ceil(2)=2 would over-drop to 1 row!).
    let mut hist_kf = sample_keyframe(None, None, Some([0x33; 32]));
    hist_kf.visual.size = GridSize::new(80, 1).unwrap();
    hist_kf.visual.primary_rows = (0..3u64)
        .map(|i| PackedRow {
            line: i,
            text: format!("row-{i:02}-{}", "X".repeat(200)),
            styles: Vec::new(),
            runs: Vec::new(),
            flags: 0,
            links: Vec::new(),
            pieces: Vec::new(),
        })
        .collect();
    hist_kf.engine =
        Some(EngineCheckpoint { engine_abi_hash: [0x33; 32], snapshot_bytes: vec![0xAA; 64], blobs: Vec::new() });
    assert!(hist_kf.estimated_memory_bytes() > small_est);
    let mut keep_two_kf = hist_kf.clone();
    keep_two_kf.visual.primary_rows.drain(..1);
    let exact_two_raw = keep_two_kf.encode_uncompressed().len();
    assert!(hist_kf.degrade_to_limits(exact_two_raw, 1 << 20));
    assert_eq!(hist_kf.visual.primary_rows.len(), 2, "must drop exactly 1 history row and keep 2 rows");
    assert!(hist_kf.visual.primary_rows[0].text.starts_with("row-01-"));
    assert!(hist_kf.engine.is_some(), "engine snapshot preserved when trimming history suffices");

    // 3b. Engine checkpoint dropped before sacrificing viewport rows.
    let mut eng_kf = sample_keyframe(None, None, Some([0x44; 32]));
    eng_kf.visual.size = GridSize::new(80, 2).unwrap();
    eng_kf.visual.primary_rows = vec![
        PackedRow {
            line: 0,
            text: "P0".repeat(40),
            styles: Vec::new(),
            runs: Vec::new(),
            flags: 0,
            links: Vec::new(),
            pieces: Vec::new(),
        },
        PackedRow {
            line: 1,
            text: "P1".repeat(40),
            styles: Vec::new(),
            runs: Vec::new(),
            flags: 0,
            links: Vec::new(),
            pieces: Vec::new(),
        },
    ];
    eng_kf.engine =
        Some(EngineCheckpoint { engine_abi_hash: [0x44; 32], snapshot_bytes: vec![0xBB; 1024], blobs: Vec::new() });
    let mut no_eng = eng_kf.clone();
    no_eng.engine = None;
    let no_eng_raw = no_eng.encode_uncompressed().len();
    assert!(eng_kf.degrade_to_limits(no_eng_raw, 1 << 20));
    assert!(eng_kf.engine.is_none());
    assert_eq!(eng_kf.visual.primary_rows.len(), 2, "viewport rows preserved when dropping engine suffices");

    // 3c. Viewport `primary_rows` trimmed when alone over limit, preserving `images` & `commands`.
    let mut pri_kf = sample_keyframe(Some(hash_blob(b"i1")), None, None);
    pri_kf.visual.size = GridSize::new(80, 2).unwrap();
    pri_kf.visual.primary_rows = (0..2u64)
        .map(|i| PackedRow {
            line: i,
            text: format!("P{i}-{}", "Q".repeat(300)),
            styles: Vec::new(),
            runs: Vec::new(),
            flags: 0,
            links: Vec::new(),
            pieces: Vec::new(),
        })
        .collect();
    let mut pri_empty = pri_kf.clone();
    pri_empty.visual.primary_rows.clear();
    let pri_empty_raw = pri_empty.encode_uncompressed().len();
    assert!(pri_kf.degrade_to_limits(pri_empty_raw, 1 << 20));
    assert!(pri_kf.fits_limits(pri_empty_raw, 1 << 20));
    assert!(pri_kf.visual.primary_rows.is_empty());
    assert!(!pri_kf.visual.images.is_empty(), "images preserved when trimming primary_rows suffices");
    assert!(!pri_kf.visual.commands.is_empty(), "commands preserved when trimming primary_rows suffices");

    // 3d. `alt_rows` trimmed when alone over limit, preserving `images` & `commands`.
    let mut alt_kf = sample_keyframe(Some(hash_blob(b"i2")), None, None);
    alt_kf.visual.primary_rows.clear();
    alt_kf.visual.active_alt_screen = true;
    alt_kf.visual.alt_rows = (0..2u64)
        .map(|i| PackedRow {
            line: i,
            text: format!("A{i}-{}", "Z".repeat(300)),
            styles: Vec::new(),
            runs: Vec::new(),
            flags: 0,
            links: Vec::new(),
            pieces: Vec::new(),
        })
        .collect();
    let mut alt_empty = alt_kf.clone();
    alt_empty.visual.alt_rows.clear();
    let alt_empty_raw = alt_empty.encode_uncompressed().len();
    assert!(alt_kf.degrade_to_limits(alt_empty_raw, 1 << 20));
    assert!(alt_kf.fits_limits(alt_empty_raw, 1 << 20));
    assert!(alt_kf.visual.alt_rows.is_empty());
    assert!(!alt_kf.visual.images.is_empty());
    assert!(!alt_kf.visual.commands.is_empty());

    // 3e. `images` trimmed when alone over limit, preserving `commands`.
    let mut img_kf = sample_keyframe(Some(hash_blob(b"i3")), None, None);
    img_kf.visual.primary_rows.clear();
    img_kf.visual.alt_rows.clear();
    let mut img_empty = img_kf.clone();
    img_empty.visual.images.clear();
    let img_empty_raw = img_empty.encode_uncompressed().len();
    assert!(img_kf.degrade_to_limits(img_empty_raw, 1 << 20));
    assert!(img_kf.fits_limits(img_empty_raw, 1 << 20));
    assert!(img_kf.visual.images.is_empty());
    assert!(!img_kf.visual.commands.is_empty(), "commands preserved when trimming images suffices");

    // 3f. `commands` trimmed when alone over limit.
    let mut cmd_kf = img_empty.clone();
    let mut cmd_empty = cmd_kf.clone();
    cmd_empty.visual.commands.clear();
    let cmd_empty_raw = cmd_empty.encode_uncompressed().len();
    assert!(cmd_kf.degrade_to_limits(cmd_empty_raw, 1 << 20));
    assert!(cmd_kf.fits_limits(cmd_empty_raw, 1 << 20));
    assert!(cmd_kf.visual.commands.is_empty());
    assert_eq!(
        cmd_kf.visual.last_cwd.as_deref(),
        Some("/tmp"),
        "last_cwd must be preserved once trimming earlier sections fits within budget"
    );

    // 3g. PR #145 R3 #2: `last_cwd` pre-clamping (UTF-8 safe, preserving valid rows), exact-limit
    //     non-degradation, Step-5 shedding, and `estimated_memory_bytes` accounting.
    let mut over_cwd = sample_keyframe(None, None, None);
    let mut huge_utf8 = String::from("a");
    huge_utf8.push_str(&"é".repeat(apack_proto::MAX_STRING_BYTES / 2 + 4));
    let expected_rows = over_cwd.visual.primary_rows.len();
    over_cwd.visual.last_cwd = Some(huge_utf8);
    assert!(over_cwd.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_cwd.visual.primary_rows.len(), expected_rows, "oversized last_cwd must not wipe rows");
    let clamped_cwd = over_cwd.visual.last_cwd.as_deref().expect("clamped last_cwd retained");
    assert_eq!(clamped_cwd.len(), apack_proto::MAX_STRING_BYTES - 1, "must truncate on UTF-8 boundary");
    assert!(over_cwd.fits_limits(1 << 24, 1 << 24));

    let mut exact_cwd = sample_keyframe(None, None, None);
    exact_cwd.visual.last_cwd = Some("x".repeat(apack_proto::MAX_STRING_BYTES));
    assert!(!exact_cwd.degrade_to_limits(1 << 24, 1 << 24), "exact MAX_STRING_BYTES last_cwd must not degrade");
    let no_cwd_mem = {
        let mut copy = exact_cwd.clone();
        copy.visual.last_cwd = None;
        copy.estimated_memory_bytes()
    };
    assert_eq!(exact_cwd.estimated_memory_bytes() - no_cwd_mem, apack_proto::MAX_STRING_BYTES);

    // The name of the machine is held to the same bound, and counted.
    let mut over_name = sample_keyframe(None, None, None);
    over_name.visual.host_name = "n".repeat(apack_proto::MAX_STRING_BYTES + 1);
    assert!(matches!(
        encode_framed_record(100, &WalRecord::Keyframe(Box::new(over_name.clone())), &mut Vec::new()),
        Err(WalError::LimitExceeded(_))
    ));
    assert!(over_name.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(over_name.visual.host_name.len(), apack_proto::MAX_STRING_BYTES);
    assert!(!over_name.degrade_to_limits(1 << 24, 1 << 24), "a name of just the limit is kept");
    let named_mem = over_name.estimated_memory_bytes();
    over_name.visual.host_name.clear();
    assert_eq!(named_mem - over_name.estimated_memory_bytes(), apack_proto::MAX_STRING_BYTES);

    let mut shed_cwd = cmd_empty.clone();
    shed_cwd.visual.last_cwd = Some("/".to_owned() + &"z".repeat(512));
    let mut no_cwd = shed_cwd.clone();
    no_cwd.visual.last_cwd = None;
    let no_cwd_raw = no_cwd.encode_uncompressed().len();
    assert!(shed_cwd.degrade_to_limits(no_cwd_raw, 1 << 20));
    assert!(shed_cwd.visual.last_cwd.is_none(), "Step 5 must drop last_cwd when over byte budget");
    assert!(shed_cwd.fits_limits(no_cwd_raw, 1 << 20));

    // 4. Keyframe backlog charging (`start_segment`) + `write_output_atomic` + `record_backlog_gap`.
    let bl_dir = tmp.path().join("backlog-atomic");
    let bl_cap = 200 + 2 * QUEUED_COMMAND_BYTES;
    let bl_cfg = WalConfig { max_backlog_bytes: bl_cap, ..WalConfig::default() };
    let bl_writer = WalWriter::open_or_create(&bl_dir, [42; 16], 100, bl_cfg, registry.clone()).unwrap();
    let bl_handle = WalWorker::spawn(bl_writer).unwrap();
    assert_eq!(bl_handle.max_backlog_bytes(), bl_cap);
    // Single keyframe > max_backlog_bytes is admitted on an empty queue.
    assert!(bl_handle.start_segment(100, sample_keyframe(None, None, None)));
    bl_handle.flush_barrier().unwrap();

    // Atomic multi-chunk write within cap succeeds completely.
    assert!(bl_handle.write_output_atomic(110, vec![(vec![], false)]));
    assert!(bl_handle.write_output_atomic(
        111,
        vec![(b"\x1b_Gm=1;AAA".to_vec(), false), (b"\x1b\\\x1b_Gm=0;BBB\x1b\\".to_vec(), true)],
    ));
    // Atomic multi-chunk write exceeding cap writes ZERO chunks and emits ONE Gap for the total!
    assert!(!bl_handle.write_output_atomic(112, vec![(vec![b'1'; 120], false), (vec![b'2'; 120], true)],));
    // Explicit `record_backlog_gap` ignores 0 and coalesces non-zero gaps.
    assert!(!bl_handle.record_backlog_gap(113, 0));
    assert!(bl_handle.record_backlog_gap(114, 60));
    assert!(bl_handle.seal());
    bl_handle.shutdown().unwrap();

    let bl_reader = WalReader::open(&bl_dir, &registry).unwrap();
    let bl_slice = bl_reader.latest_segment_records().unwrap().unwrap();
    assert!(
        bl_slice.tail_records.len() == 3 || bl_slice.tail_records.len() == 4,
        "expected 2 outputs + 1 coalesced (or 2 separate) BacklogOverflow gaps, got {:?}",
        bl_slice.tail_records
    );
    assert_eq!(bl_slice.tail_records[0].record, WalRecord::Output(b"\x1b_Gm=1;AAA".to_vec()));
    assert_eq!(bl_slice.tail_records[1].record, WalRecord::Output(b"\x1b\\\x1b_Gm=0;BBB\x1b\\".to_vec()));
    let gap_total: u64 = bl_slice.tail_records[2..]
        .iter()
        .map(|r| match r.record {
            WalRecord::Gap { dropped_bytes, reason: GapReason::BacklogOverflow } => dropped_bytes,
            ref other => panic!("expected BacklogOverflow gap after outputs, got {other:?}"),
        })
        .sum();
    assert_eq!(gap_total, 300);
    drop(bl_reader);

    // Keyframe backlog rejection when queue is non-empty, plus control_queued accounting & closed check!
    let (block_tx, block_rx) = mpsc::channel();
    let blocked_kf = WalHandle::spawn_test_blocked(block_rx);
    assert!(blocked_kf.start_segment(100, sample_keyframe(None, None, None)));
    for i in 1..MAX_CONTROL_QUEUE_LEN {
        assert!(
            blocked_kf.write_resize(100 + i as u64, GridSize::new(80, 24).unwrap(), CellPx::default()),
            "control slot {i} must succeed"
        );
    }
    // `control_queued` is now exactly MAX_CONTROL_QUEUE_LEN (proving `start_segment` incremented it by 1).
    assert!(
        !blocked_kf.write_resize(9_999, GridSize::new(80, 24).unwrap(), CellPx::default()),
        "control queue must reject once start_segment + resizes fill MAX_CONTROL_QUEUE_LEN"
    );
    assert!(
        !blocked_kf.start_segment(10_000, sample_keyframe(None, None, None)),
        "start_segment must reject when control queue is full"
    );
    let _ = block_tx.send(());
    blocked_kf.close_async();

    // Separate blocked handle verifying over-budget backlog rejection (with control_queued < cap),
    // `start_segment_on_close` terminal bypass + control_queued/closed/failed bounds.
    let (block_tx2, block_rx2) = mpsc::channel();
    let mut blocked_kf2 = WalHandle::spawn_test_blocked(block_rx2);
    assert!(blocked_kf2.write_blob(ImageEncoding::Png, vec![0xAB; 2048]));
    assert!(
        !blocked_kf2.start_segment(101, sample_keyframe(None, None, None)),
        "start_segment must reject when queued_bytes > max_backlog_bytes"
    );
    assert!(
        blocked_kf2.start_segment_on_close(101, sample_keyframe(None, None, None)),
        "start_segment_on_close must admit a single terminal keyframe despite blob backlog"
    );
    for i in 1..MAX_CONTROL_QUEUE_LEN {
        assert!(blocked_kf2.write_resize(200 + i as u64, GridSize::new(80, 24).unwrap(), CellPx::default()));
    }
    assert!(
        !blocked_kf2.start_segment_on_close(9_999, sample_keyframe(None, None, None)),
        "start_segment_on_close must still respect MAX_CONTROL_QUEUE_LEN"
    );
    let _ = block_tx2.send(());
    blocked_kf2.stop_thread();
    assert!(
        !blocked_kf2.start_segment(102, sample_keyframe(None, None, None)),
        "closed handle must reject start_segment"
    );
    assert!(
        !blocked_kf2.start_segment_on_close(103, sample_keyframe(None, None, None)),
        "closed handle must reject start_segment_on_close"
    );
    // Also verify `start_segment_on_close` tries a failed recording once more, before it is due.
    let fail_close_dir = tmp.path().join("fail-close-kf");
    let fcw =
        WalWriter::open_or_create(&fail_close_dir, [47; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let fch = WalWorker::spawn(fcw).unwrap();
    let mut bad_fc_kf = sample_keyframe(None, None, None);
    bad_fc_kf.visual.last_cwd = Some("x".repeat(apack_proto::MAX_STRING_BYTES + 1));
    assert!(fch.start_segment(100, bad_fc_kf));
    assert!(fch.flush_barrier().is_err());
    assert!(!fch.can_accept_segment());
    assert!(fch.start_segment_on_close(101, sample_keyframe(None, None, None)));
    fch.flush_barrier().unwrap();
    assert!(!fch.is_failed());
    fch.close_async();

    // 5. Out-of-order `WalRecord::Gap` fix in `record_output_capped`:
    //    chunk 0 (16 MiB) exceeds hard_data_cap; trailing 100 bytes WOULD have fit but must be shed too!
    let gap_order_dir = tmp.path().join("gap-order");
    let mut gw =
        WalWriter::open_or_create(&gap_order_dir, [43; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    gw.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let cur_sz = gw.active_segment_size().unwrap();
    let tight_cap = cur_sz + (SEGMENT_FOOTER_LEN as u64) + 1024 + 500;
    let payload = vec![b'Q'; MAX_RECORD_PAYLOAD + 100];
    assert_eq!(gw.record_output_capped(110, &payload, true, tight_cap).unwrap(), RolloverHint::NeedKeyframe);
    gw.seal_active().unwrap();
    drop(gw);
    let gap_reader = WalReader::open(&gap_order_dir, &registry).unwrap();
    let gap_slice = gap_reader.latest_segment_records().unwrap().unwrap();
    assert_eq!(gap_slice.tail_records.len(), 1, "trailing small chunk must not be written ahead of Gap");
    assert_eq!(
        gap_slice.tail_records[0].record,
        WalRecord::Gap { dropped_bytes: (MAX_RECORD_PAYLOAD + 100) as u64, reason: GapReason::BacklogOverflow }
    );
    drop(gap_reader);

    // 6. `.meta.tmp-*` cleanup under `WriterClaim` + Unix owner/mode + Windows reparse checks.
    let race_dir = tmp.path().join("meta-tmp-claim-race");
    fs::create_dir(&race_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&race_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let live_tmp = race_dir.join(".meta.tmp-live-1");
    fs::write(&live_tmp, b"in-flight-meta").unwrap();
    let held_claim = registry.claim_writer(&race_dir).unwrap();
    assert!(matches!(
        WalWriter::open_or_create(&race_dir, [44; 16], 100, WalConfig::default(), registry.clone()),
        Err(WalError::AlreadyClaimed)
    ));
    assert!(live_tmp.exists(), "unclaimed writer must NEVER delete another writer's .meta.tmp-* file");
    drop(held_claim);
    // Once claim is released, stale `.meta.tmp-*` is cleaned cleanly under the new WriterClaim.
    let w_after = WalWriter::open_or_create(&race_dir, [44; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert!(!live_tmp.exists(), "claimed writer cleans stale .meta.tmp-*");
    drop(w_after);

    assert!(validate_unix_dir_owner_mode(1000, 1000, 0o700).is_ok());
    assert!(validate_unix_dir_owner_mode(1000, 1000, 0o755).is_ok());
    assert!(matches!(validate_unix_dir_owner_mode(1001, 1000, 0o700), Err(WalError::ForeignDirectory)));
    assert!(matches!(validate_unix_dir_owner_mode(1000, 1000, 0o775), Err(WalError::ForeignDirectory)));
    assert!(matches!(validate_unix_dir_owner_mode(1000, 1000, 0o757), Err(WalError::ForeignDirectory)));
    assert!(validate_reparse_attributes(0).is_ok());
    assert!(matches!(validate_reparse_attributes(WIN_FILE_ATTRIBUTE_REPARSE_POINT), Err(WalError::SymlinkRefused)));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let ww_dir = tmp.path().join("world-writable");
        fs::create_dir(&ww_dir).unwrap();
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(
            WalWriter::open_or_create(&ww_dir, [45; 16], 100, WalConfig::default(), registry.clone()),
            Err(WalError::ForeignDirectory)
        ));
        assert!(matches!(WalReader::open(&ww_dir, &registry), Err(WalError::ForeignDirectory)));
        fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o700)).unwrap();

        let bad_blobs_root = tmp.path().join("world-writable-blobs");
        assert_eq!(prepare_recording_dir(&bad_blobs_root).unwrap(), None);
        let blobs_dir = bad_blobs_root.join("blobs");
        fs::create_dir(&blobs_dir).unwrap();
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(matches!(write_blob(&bad_blobs_root, ImageEncoding::Png, b"png"), Err(WalError::ForeignDirectory)));
        assert!(matches!(sweep_unreferenced(&bad_blobs_root, &HashSet::new()), Err(WalError::ForeignDirectory)));
        fs::set_permissions(&blobs_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }
}

#[test]
fn open_or_create_seals_unsealed_non_tail_segment_with_exact_byte_len() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("unsealed-non-tail");
    let registry = RecordingRegistry::new();

    // Create seg-0001 via WalWriter and drop WITHOUT sealing so it stays unsealed on disk.
    let mut w1 = WalWriter::open_or_create(&dir, [77; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    w1.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    w1.record_output(150, b"seg1", true).unwrap();
    drop(w1);

    let seg1_path = dir.join(segment_filename(1));
    let seg1_valid_len = fs::metadata(&seg1_path).unwrap().len() as usize;

    // Write an unsealed seg-0002 directly on disk so seg-0001 is `!is_last` when reopened.
    let mut seg2_bytes = Vec::new();
    encode_framed_record(200, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut seg2_bytes)
        .unwrap();
    let seg2_path = dir.join(segment_filename(2));
    fs::write(&seg2_path, &seg2_bytes).unwrap();

    let writer = WalWriter::open_or_create(&dir, [77; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let seg1_on_disk = fs::metadata(&seg1_path).unwrap().len();
    assert_eq!(seg1_on_disk, (seg1_valid_len + SEGMENT_FOOTER_LEN) as u64);
    assert_eq!(writer.total_segment_bytes(), seg1_on_disk + seg2_bytes.len() as u64);
    drop(writer);

    let reader = WalReader::open(&dir, &registry).unwrap();
    assert_eq!(reader.segments().len(), 2);
    assert!(reader.segments()[0].sealed);
}

#[test]
fn pr114_round3_wal_finishing_handoff_non_tail_cap_gap_carryover_and_hygiene() {
    use std::sync::mpsc;
    use std::time::Instant;

    use crate::writer::seal_unsealed_non_tail_file;

    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();

    // 1. H3: WriterStage::{Recording, Finishing, Done} bounded settle handoff in RecordingRegistry.
    let dir_h3 = tmp.path().join("h3-handoff");
    fs::create_dir(&dir_h3).unwrap();
    let claim1 = registry.claim_writer(&dir_h3).unwrap();
    // Live `Recording` claim rejects immediately with `AlreadyClaimed` (never blocks for timeout).
    let t_live = Instant::now();
    assert!(matches!(
        registry.claim_writer_with_timeout(&dir_h3, Duration::from_secs(5)),
        Err(WalError::AlreadyClaimed)
    ));
    assert!(t_live.elapsed() < Duration::from_millis(250));
    // Live `Recording` claim lets `discover_and_pin` succeed immediately with `is_claimed == true`.
    let live_disc = registry.discover_and_pin_with_timeout(&dir_h3, Duration::from_secs(5)).unwrap();
    assert!(live_disc.is_claimed);
    drop(live_disc);

    // Transition to `Finishing`: hung writer times out cleanly on both `claim_writer` & `discover_and_pin`.
    claim1.mark_finishing();
    assert!(matches!(registry.claim_writer_with_timeout(&dir_h3, Duration::from_millis(25)), Err(WalError::Timeout)));
    assert!(matches!(
        registry.discover_and_pin_with_timeout(&dir_h3, Duration::from_millis(25)),
        Err(WalError::Timeout)
    ));

    // When the `Finishing` claim releases on another thread, both `claim_writer` and `discover_and_pin`
    // wake and succeed immediately without returning `AlreadyClaimed`.
    let state1 = claim1.state();
    assert!(format!("{state1:?}").contains("Finishing"));
    let dropper = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        drop(claim1);
    });
    let claim2 = registry.claim_writer_with_timeout(&dir_h3, Duration::from_secs(2)).unwrap();
    dropper.join().unwrap();
    // Calling `mark_finishing()` AFTER `Done` must NOT regress `Done -> Finishing`.
    state1.mark_finishing();
    assert!(format!("{state1:?}").contains("Done"));

    // Verify `discover_and_pin` also wakes cleanly on `Finishing -> Done` and sees `is_claimed == false`.
    claim2.mark_finishing();
    let dropper2 = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(25));
        drop(claim2);
    });
    let settled_disc = registry.discover_and_pin_with_timeout(&dir_h3, Duration::from_secs(2)).unwrap();
    dropper2.join().unwrap();
    assert!(!settled_disc.is_claimed);
    drop(settled_disc);

    // End-to-end async close (`WalHandle::close_async`) transitions to `Finishing`, so immediate
    // `WalReader::open` and `WalWriter::open_or_create` with zero sleep settle cleanly & see sealed data!
    let dir_async = tmp.path().join("h3-async-settle");
    let w_async = WalWriter::open_or_create(&dir_async, [81; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let h_async = WalWorker::spawn(w_async).unwrap();
    assert!(h_async.start_segment(100, sample_keyframe(None, None, None)));
    assert!(h_async.write_output(110, b"immediate-rewind".to_vec(), true));
    assert!(h_async.seal());
    h_async.close_async();
    // Immediate reader open (no sleep!): must wait for Finishing -> Done and observe sealed seg-0001!
    let r_immed = WalReader::open(&dir_async, &registry).unwrap();
    assert_eq!(r_immed.segments().len(), 1);
    assert!(r_immed.segments()[0].sealed);
    drop(r_immed);
    // Repeat with immediate writer reopen (`Spawn { record_dir }`) right after `close_async`!
    let w_async2 =
        WalWriter::open_or_create(&dir_async, [81; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    let h_async2 = WalWorker::spawn(w_async2).unwrap();
    assert!(h_async2.write_output(120, b"second-run".to_vec(), true));
    assert!(h_async2.seal());
    h_async2.close_async();
    let w_reopen =
        WalWriter::open_or_create(&dir_async, [81; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    assert_eq!(w_reopen.segment_count(), 1);
    drop(w_reopen);

    // 2. M3: Non-tail unsealed segment sealing enforces `max_file_bytes` and rolls back on write error.
    let dir_m3 = tmp.path().join("m3-non-tail-cap");
    let mut wm3 = WalWriter::open_or_create(&dir_m3, [82; 16], 100, WalConfig::default(), registry.clone()).unwrap();
    wm3.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    wm3.record_output(110, b"payload", true).unwrap();
    drop(wm3);
    let seg1_p = dir_m3.join(segment_filename(1));
    let seg1_len = fs::metadata(&seg1_p).unwrap().len() as usize;
    let mut seg2_raw = Vec::new();
    encode_framed_record(200, &WalRecord::Keyframe(Box::new(sample_keyframe(None, None, None))), &mut seg2_raw)
        .unwrap();
    fs::write(dir_m3.join(segment_filename(2)), &seg2_raw).unwrap();
    // 1 byte below `seg1_len + SEGMENT_FOOTER_LEN`: fails with `LimitExceeded` and leaves file untouched!
    let over_cap = (seg1_len + SEGMENT_FOOTER_LEN - 1) as u64;
    let err_m3 =
        WalWriter::open_or_create_capped(&dir_m3, [82; 16], 100, WalConfig::default(), registry.clone(), over_cap);
    assert!(matches!(err_m3, Err(WalError::LimitExceeded(_))));
    assert_eq!(fs::metadata(&seg1_p).unwrap().len(), seg1_len as u64);
    // Exact boundary `seg1_len + SEGMENT_FOOTER_LEN`: succeeds and seals cleanly!
    let exact_cap = (seg1_len + SEGMENT_FOOTER_LEN) as u64;
    let wm3_ok =
        WalWriter::open_or_create_capped(&dir_m3, [82; 16], 100, WalConfig::default(), registry.clone(), exact_cap)
            .unwrap();
    assert_eq!(fs::metadata(&seg1_p).unwrap().len(), exact_cap);
    drop(wm3_ok);
    // Read-only File write failure in `seal_unsealed_non_tail_file` returns `WalError::Io` without growing file.
    let ro_path = tmp.path().join("m3-ro.apks");
    fs::write(&ro_path, b"12345678").unwrap();
    let mut ro_file = fs::File::open(&ro_path).unwrap();
    let footer_bytes = [0u8; SEGMENT_FOOTER_LEN];
    assert!(matches!(seal_unsealed_non_tail_file(&mut ro_file, 8, &footer_bytes, 1024), Err(WalError::Io(_))));
    assert_eq!(fs::metadata(&ro_path).unwrap().len(), 8);

    // 3. M4: Unflushable Gap counts & output bytes are carried over across full-segment rollovers!
    let dir_m4 = tmp.path().join("m4-gap-carry");
    let cfg_m4 = WalConfig { max_non_ground_bytes: 4, ..WalConfig::default() };
    let mut wm4 = WalWriter::open_or_create(&dir_m4, [83; 16], 100, cfg_m4, registry.clone()).unwrap();
    let kf = sample_keyframe(None, None, None);
    wm4.start_segment_with_keyframe(100, &kf).unwrap();
    // Scenario 3a: a non-ground drop when segment reserve is too full for Gap carries into segment 2:
    // `NonGroundCap(12 + 9)`, the chunk that returned to ground ("lost-tail") included.
    assert_eq!(wm4.record_output(110, &[b'x'; 12], false).unwrap(), RolloverHint::Continue);
    let cur_a = wm4.active_segment_size().unwrap();
    let tight_a = cur_a + (SEGMENT_FOOTER_LEN as u64) + 5;
    assert_eq!(wm4.record_output_capped(120, b"lost-tail", true, tight_a).unwrap(), RolloverHint::NeedKeyframe);
    // So does whole output that finds the gap still pending: `BacklogOverflow(4)`.
    assert_eq!(wm4.record_output_capped(120, b"next", true, tight_a).unwrap(), RolloverHint::NeedKeyframe);
    // Also hit `record_gap_capped` when full for both `NonGroundCap` (+3) and `BacklogOverflow` (+7).
    assert_eq!(wm4.record_gap_capped(121, 3, GapReason::NonGroundCap, tight_a).unwrap(), RolloverHint::NeedKeyframe);
    assert_eq!(wm4.record_gap_capped(122, 7, GapReason::BacklogOverflow, tight_a).unwrap(), RolloverHint::NeedKeyframe);
    // Seal segment 1 under the same tight cap (cannot flush gaps into seg 1) and open segment 2 with room!
    wm4.seal_active_capped(tight_a).unwrap();
    wm4.start_segment_with_keyframe(130, &kf).unwrap();
    // Scenario 3b: `hit_hard_cap` when reserve cannot fit Gap -> carries `BacklogOverflow(5)` into segment 3!
    let cur_b = wm4.active_segment_size().unwrap();
    let tight_b = cur_b + (SEGMENT_FOOTER_LEN as u64) + 5;
    assert_eq!(wm4.record_output_capped(140, b"shed5", true, tight_b).unwrap(), RolloverHint::NeedKeyframe);
    wm4.seal_active_capped(tight_b).unwrap();
    wm4.start_segment_with_keyframe(150, &kf).unwrap();
    wm4.seal_active().unwrap();
    drop(wm4);

    let r_m4 = WalReader::open(&dir_m4, &registry).unwrap();
    assert_eq!(r_m4.segments().len(), 3);
    let s2 = r_m4.records_for_moment(130).unwrap().unwrap();
    assert!(
        s2.tail_records
            .iter()
            .any(|r| matches!(r.record, WalRecord::Gap { dropped_bytes: 24, reason: GapReason::NonGroundCap })),
        "expected carried NonGroundCap(12+9+3=24) in seg 2, got {:?}",
        s2.tail_records
    );
    assert!(
        s2.tail_records
            .iter()
            .any(|r| matches!(r.record, WalRecord::Gap { dropped_bytes: 11, reason: GapReason::BacklogOverflow })),
        "expected carried BacklogOverflow(4+7=11) in seg 2, got {:?}",
        s2.tail_records
    );
    let s3 = r_m4.records_for_moment(150).unwrap().unwrap();
    assert!(
        s3.tail_records
            .iter()
            .any(|r| matches!(r.record, WalRecord::Gap { dropped_bytes: 5, reason: GapReason::BacklogOverflow })),
        "expected carried BacklogOverflow(5) in seg 3, got {:?}",
        s3.tail_records
    );
    drop(r_m4);

    // 4. L5: `WalHandle::shutdown_timeout` hands off to `close_async` on `Timeout` instead of blocking in `join`.
    let (tx_blk, rx_blk) = mpsc::channel();
    let blocked = WalHandle::spawn_test_blocked(rx_blk);
    let t_shut = Instant::now();
    assert!(matches!(blocked.shutdown_timeout(Duration::from_millis(25)), Err(WalError::Timeout)));
    assert!(t_shut.elapsed() < Duration::from_millis(300), "shutdown_timeout must not block in join on Timeout");
    let _ = tx_blk.send(());

    // 5. L6: `existing_blobs_dir` propagates non-`NotFound` I/O errors instead of returning `Ok(None)`.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        use crate::blobs::blobs_total_bytes;

        struct RestorePerm(std::path::PathBuf);
        impl Drop for RestorePerm {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            }
        }

        let no_search = tmp.path().join("l6-no-search");
        fs::create_dir(&no_search).unwrap();
        fs::set_permissions(&no_search, fs::Permissions::from_mode(0o000)).unwrap();
        let _restore = RestorePerm(no_search.clone());
        if fs::symlink_metadata(no_search.join("blobs"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied)
        {
            assert!(matches!(
                blobs_total_bytes(&no_search),
                Err(WalError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied
            ));
            assert!(matches!(
                sweep_unreferenced(&no_search, &HashSet::new()),
                Err(WalError::Io(ref e)) if e.kind() == std::io::ErrorKind::PermissionDenied
            ));
        }
    }

    // 6. M6: `WalHandle::can_accept_segment()` & `start_segment()` obey the exact 1:1 monotonic
    //    `can_admit_segment_locked` predicate across zero-cap, partial-backlog, at-cap, over-cap,
    //    control-capped, closed, and failed states.
    let ctrl_cap = crate::writer::MAX_CONTROL_QUEUE_LEN;
    assert!(crate::writer::can_admit_segment_locked(false, 0, 0, 0));
    assert!(!crate::writer::can_admit_segment_locked(false, 0, 1, 0));
    assert!(crate::writer::can_admit_segment_locked(false, ctrl_cap - 1, 1024, 1024));
    assert!(!crate::writer::can_admit_segment_locked(false, ctrl_cap, 0, 1024));
    assert!(!crate::writer::can_admit_segment_locked(false, 0, 1025, 1024));
    assert!(!crate::writer::can_admit_segment_locked(true, 0, 0, 1024));

    let reg = RecordingRegistry::new();
    let zero_dir = tmp.path().join("m5-zero-cap");
    let zero_w = WalWriter::open_or_create(
        &zero_dir,
        [0x80; 16],
        100,
        WalConfig { max_backlog_bytes: 0, ..WalConfig::default() },
        reg.clone(),
    )
    .unwrap();
    let zero_h = WalWorker::spawn(zero_w).unwrap();
    assert!(zero_h.can_accept_segment(), "empty queue admits segment even when max_backlog_bytes == 0");
    zero_h.shutdown().unwrap();

    let (tx_sat, rx_sat) = mpsc::channel();
    let sat_h = WalHandle::spawn_test_blocked(rx_sat);
    assert!(sat_h.can_accept_segment(), "fresh blocked handle starts empty and can accept segment");
    assert!(sat_h.write_output(100, vec![b'a'; 512 - QUEUED_COMMAND_BYTES], true));
    assert!(sat_h.can_accept_segment(), "below max_backlog (512 <= 1024) accepts segment");
    assert!(sat_h.write_output(101, vec![b'b'; 512 - QUEUED_COMMAND_BYTES], true));
    assert!(sat_h.can_accept_segment(), "at max_backlog (1024 <= 1024) monotonically admits one segment");
    assert!(
        sat_h.start_segment(102, sample_keyframe(None, None, None)),
        "start_segment must agree 1:1 with can_accept_segment under partial/at-cap backlog"
    );
    assert!(!sat_h.can_accept_segment(), "once segment charges queued_bytes > max_backlog, preflight rejects");
    assert!(!sat_h.start_segment(103, sample_keyframe(None, None, None)), "second segment rejected over backlog");
    let _ = tx_sat.send(());
    sat_h.close_async();

    let (tx_ctrl, rx_ctrl) = mpsc::channel();
    let ctrl_h = WalHandle::spawn_test_blocked(rx_ctrl);
    for i in 0..(ctrl_cap - 1) {
        assert!(ctrl_h.write_resize(100 + i as u64, GridSize::new(80, 24).unwrap(), CellPx { width: 8, height: 16 }));
    }
    assert!(ctrl_h.can_accept_segment(), "control_queued == MAX_CONTROL_QUEUE_LEN - 1 still accepts segment");
    assert!(ctrl_h.write_resize(
        100 + ctrl_cap as u64,
        GridSize::new(80, 24).unwrap(),
        CellPx { width: 8, height: 16 }
    ));
    assert!(!ctrl_h.can_accept_segment(), "control_queued == MAX_CONTROL_QUEUE_LEN rejects segment preflight");
    let _ = tx_ctrl.send(());
    ctrl_h.close_async();

    let (tx_closed, rx_closed) = mpsc::channel();
    let closed_h = WalHandle::spawn_test_blocked(rx_closed);
    assert!(closed_h.can_accept_segment());
    closed_h.mark_closed_for_test();
    assert!(!closed_h.can_accept_segment(), "closed handle rejects segment preflight");
    let _ = tx_closed.send(());
    closed_h.close_async();

    let fail_dir = tmp.path().join("m5-failed-preflight");
    let fw = WalWriter::open_or_create(&fail_dir, [0x83; 16], 100, WalConfig::default(), reg.clone()).unwrap();
    let failed_h = WalWorker::spawn(fw).unwrap();
    let mut bad_preflight_kf = sample_keyframe(None, None, None);
    bad_preflight_kf.visual.last_cwd = Some("x".repeat(apack_proto::MAX_STRING_BYTES + 1));
    assert!(failed_h.start_segment(100, bad_preflight_kf));
    assert!(failed_h.flush_barrier().is_err());
    assert!(failed_h.is_failed());
    assert!(!failed_h.can_accept_segment(), "failed handle rejects segment preflight");
    failed_h.close_async();

    // 7. L1 & L2: `open_or_create_capped` checks footer-inclusive cap BEFORE truncating torn tails,
    //    and enforces `check_file_size` on the sealed non-tail fast path.
    let tail_cap_dir = tmp.path().join("l4-tail-cap");
    let mut tw = WalWriter::open_or_create(&tail_cap_dir, [0x81; 16], 100, WalConfig::default(), reg.clone()).unwrap();
    tw.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let seg_path = tail_cap_dir.join("seg-000001.apks");
    let seg_len = fs::metadata(&seg_path).unwrap().len();
    // Directly test `seal_active_capped` with cap = seg_len + 71 (1 byte short of footer).
    assert!(matches!(tw.seal_active_capped(seg_len + SEGMENT_FOOTER_LEN as u64 - 1), Err(WalError::LimitExceeded(_))));
    drop(tw);
    // Append a 5-byte torn tail: `open_or_create_capped` with cap = seg_len + 71 MUST reject
    // WITHOUT truncating or mutating the torn bytes on disk (`L1`).
    {
        let mut f = fs::OpenOptions::new().append(true).open(&seg_path).unwrap();
        f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01]).unwrap();
    }
    let torn_len = fs::metadata(&seg_path).unwrap().len();
    assert_eq!(torn_len, seg_len + 5);
    assert!(matches!(
        WalWriter::open_or_create_capped(
            &tail_cap_dir,
            [0x81; 16],
            100,
            WalConfig::default(),
            reg.clone(),
            seg_len + SEGMENT_FOOTER_LEN as u64 - 1,
        ),
        Err(WalError::LimitExceeded(_))
    ));
    assert_eq!(
        fs::metadata(&seg_path).unwrap().len(),
        torn_len,
        "oversized tail segment must NOT be truncated before LimitExceeded rejection"
    );
    // Reopening with exact cap = seg_len + 72 truncates torn tail, seeks to valid_records_end, and seals!
    let mut tw_ok = WalWriter::open_or_create_capped(
        &tail_cap_dir,
        [0x81; 16],
        100,
        WalConfig::default(),
        reg.clone(),
        seg_len + SEGMENT_FOOTER_LEN as u64,
    )
    .unwrap();
    tw_ok.seal_active_capped(seg_len + SEGMENT_FOOTER_LEN as u64).unwrap();
    // Start a second segment so seg-000001 becomes a sealed non-tail segment; reopening with
    // cap = sealed_seg1_len - 1 must reject on the sealed non-tail fast path (`L2`).
    tw_ok.start_segment_with_keyframe(101, &sample_keyframe(None, None, None)).unwrap();
    drop(tw_ok);
    let sealed_seg1_len = fs::metadata(&seg_path).unwrap().len();
    assert!(matches!(
        WalWriter::open_or_create_capped(
            &tail_cap_dir,
            [0x81; 16],
            100,
            WalConfig::default(),
            reg.clone(),
            sealed_seg1_len - 1,
        ),
        Err(WalError::LimitExceeded(_))
    ));

    // L4: `WalReaper::drain_bounded(Duration::MAX)` must NOT treat `Instant::checked_add` overflow as 0s timeout.
    let reaper = WalReaper::new();
    let (tx_r, rx_r) = mpsc::channel::<()>();
    reaper.reap(std::thread::spawn(move || {
        let _ = rx_r.recv_timeout(Duration::from_millis(20));
    }));
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        let _ = tx_r.send(());
    });
    assert!(reaper.drain_bounded(Duration::MAX), "Duration::MAX deadline overflow must poll instead of failing");
    releaser.join().unwrap();

    // 8. L5: `WalReader::open` (`try_read_footer_from_file`) rejects oversized (> MAX_SEGMENT_FILE_BYTES) non-tail segments upfront.
    let oversized_dir = tmp.path().join("l5-oversized-non-tail");
    let mut ow = WalWriter::open_or_create(&oversized_dir, [0x82; 16], 100, WalConfig::default(), reg.clone()).unwrap();
    ow.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    ow.start_segment_with_keyframe(200, &sample_keyframe(None, None, None)).unwrap();
    ow.seal_active().unwrap();
    drop(ow);
    // Extend sealed non-tail seg-000001.apks to MAX_SEGMENT_FILE_BYTES + 1 using a sparse file (0 disk blocks).
    let seg0_path = oversized_dir.join("seg-000001.apks");
    let seg0_file = fs::OpenOptions::new().read(true).write(true).open(&seg0_path).unwrap();
    seg0_file.set_len(crate::MAX_SEGMENT_FILE_BYTES + 1).unwrap();
    drop(seg0_file);
    assert!(
        matches!(WalReader::open(&oversized_dir, &reg), Err(WalError::LimitExceeded(_))),
        "WalReader::open must reject oversized non-tail segments upfront via try_read_footer_from_file"
    );
}

#[test]
fn pr114_round6_write_meta_atomic_symlink_and_tail_unlink_error() {
    let tmp = tempfile::tempdir().unwrap();

    // L5: Public `write_meta_atomic` rejects nonexistent/non-directory paths cross-platform
    // and symlinked target directories on Unix with `SymlinkRefused`.
    let missing_dir = tmp.path().join("does-not-exist");
    let meta = RecordingMeta::new(100, [0x61; 16]);
    assert!(crate::directory::write_meta_atomic(&missing_dir, &meta).is_err());

    #[cfg(unix)]
    {
        let real_dir = tmp.path().join("real-meta-dir");
        fs::create_dir(&real_dir).unwrap();
        let sym_dir = tmp.path().join("sym-meta-dir");
        std::os::unix::fs::symlink(&real_dir, &sym_dir).unwrap();
        assert!(
            matches!(crate::directory::write_meta_atomic(&sym_dir, &meta), Err(WalError::SymlinkRefused)),
            "write_meta_atomic must refuse symlinked recording directories"
        );
        assert!(!real_dir.join(crate::directory::META_FILENAME).exists());
    }

    // L4: `remove_file_if_present` treats NotFound as Ok(()) while `open_or_create_capped`
    // propagates non-NotFound `fs::remove_file` errors on corrupt/empty tail segments.
    assert!(crate::writer::remove_file_if_present(&tmp.path().join("already-gone.apks")).is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let reg = RecordingRegistry::new();
        let dir = tmp.path().join("tail-unlink-err");
        let mut w = WalWriter::open_or_create(&dir, [0x62; 16], 100, WalConfig::default(), reg.clone()).unwrap();
        w.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
        w.seal_active().unwrap();
        drop(w);
        // Plant a 0-byte corrupt tail segment and make the directory read-only so unlink fails.
        fs::write(dir.join("seg-000002.apks"), b"").unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        // Verify this user is subject to directory write permissions (root bypasses mode 0o500).
        let enforced = fs::write(dir.join(".ro-probe"), b"").is_err();
        let res = if enforced {
            Some(WalWriter::open_or_create(&dir, [0x62; 16], 100, WalConfig::default(), reg.clone()))
        } else {
            let _ = fs::remove_file(dir.join(".ro-probe"));
            None
        };
        // Always restore permissions before asserting so tempdir cleanup succeeds.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        if let Some(res) = res {
            assert!(
                matches!(res, Err(WalError::Io(_))),
                "non-NotFound tail unlink error must propagate instead of leaving a corrupt tail"
            );
        }
    }
}

/// Audit (routed from finding 15): every timestamp a recording holds reaches TypeScript peers, so
/// one past `2^53 - 1` is refused where it is read (`meta.apkm`, a footer, a record), and the writer
/// never writes one, whatever clock it is given.
#[test]
fn audit_wal_timestamps_past_2_pow_53_are_refused_and_never_written() {
    assert_eq!(crate::MAX_WAL_TIMESTAMP_MS, 9_007_199_254_740_991);
    let max = crate::MAX_WAL_TIMESTAMP_MS;

    let meta = RecordingMeta::new(max, [7; 16]);
    assert_eq!(RecordingMeta::decode(&meta.encode()).unwrap().created_ms, max);
    assert!(matches!(
        RecordingMeta::decode(&RecordingMeta::new(max + 1, [7; 16]).encode()),
        Err(WalError::InvalidFormat(_))
    ));

    let footer = |first_ms, last_ms| SegmentFooter {
        first_ms,
        last_ms,
        records_end_offset: 64,
        record_count: 1,
        records_sha256: [1; 32],
    };
    assert_eq!(SegmentFooter::decode(&footer(max, max).encode()).unwrap(), footer(max, max));
    assert!(matches!(SegmentFooter::decode(&footer(max, max + 1).encode()), Err(WalError::CorruptSegment(_))));
    assert!(matches!(SegmentFooter::decode(&footer(max + 1, max + 1).encode()), Err(WalError::CorruptSegment(_))));

    let record = |at_ms| {
        let mut out = Vec::new();
        encode_framed_record(at_ms, &WalRecord::Output(b"x".to_vec()), &mut out).unwrap();
        out
    };
    assert_eq!(decode_one_record(&record(max)).unwrap().0.at_ms, max);
    let mut rejected = Vec::new();
    assert!(matches!(
        encode_framed_record(max + 1, &WalRecord::Output(b"x".to_vec()), &mut rejected),
        Err(WalError::InvalidFormat(_))
    ));
    let mut patched_over = record(max);
    patched_over[4..12].copy_from_slice(&(max + 1).to_le_bytes());
    let crc_over = crc32c(&patched_over[..patched_over.len() - 4]);
    let tail_over = patched_over.len() - 4;
    patched_over[tail_over..].copy_from_slice(&crc_over.to_le_bytes());
    assert!(matches!(decode_one_record(&patched_over), Err(WalError::InvalidFormat(_))));
    let mut patched_max = record(max);
    patched_max[4..12].copy_from_slice(&u64::MAX.to_le_bytes());
    let crc_max = crc32c(&patched_max[..patched_max.len() - 4]);
    let tail_max = patched_max.len() - 4;
    patched_max[tail_max..].copy_from_slice(&crc_max.to_le_bytes());
    assert!(matches!(decode_one_record(&patched_max), Err(WalError::InvalidFormat(_))));

    // A writer given a clock past the bound writes the bound, and its recording reads back.
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let reg = RecordingRegistry::new();
    let mut w = WalWriter::open_or_create(&dir, [1; 16], u64::MAX, WalConfig::default(), reg.clone()).unwrap();
    assert_eq!(w.meta().created_ms, max);
    w.start_segment_with_keyframe(u64::MAX, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(u64::MAX, b"late", true).unwrap();
    w.start_segment_with_keyframe(u64::MAX, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(5, b"clock went back", true).unwrap();
    w.seal_active().unwrap();
    drop(w);
    let r = WalReader::open(&dir, &reg).unwrap();
    assert_eq!(r.meta().created_ms, max);
    assert_eq!(r.span(), Some((max, max)));
    let slice = r.latest_segment_records().unwrap().unwrap();
    assert_eq!(slice.keyframe_at_ms, max);
    assert!(slice.tail_records.iter().all(|t| t.at_ms == max));
    assert_eq!(slice.tail_records.len(), 1);
}

/// The output records of a recording's latest segment.
fn read_outputs(dir: &Path) -> Vec<Vec<u8>> {
    let r = WalReader::open(dir, &RecordingRegistry::new()).unwrap();
    let slice = r.latest_segment_records().unwrap().unwrap();
    slice
        .tail_records
        .into_iter()
        .filter_map(|t| match t.record {
            WalRecord::Output(b) => Some(b),
            _ => None,
        })
        .collect()
}

/// Audit finding 17: a second process (here a second registry, which opens the lock through a file
/// description of its own, as another process would) is refused a recording another writer holds,
/// instead of adopting its tail, and may take it once that writer is gone.
#[test]
fn audit_t3_a_second_writer_process_on_one_recording_is_refused() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let mut a = WalWriter::open_or_create(&dir, [1; 16], 1, WalConfig::default(), RecordingRegistry::new()).unwrap();
    a.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    a.record_output(2, b"A-first", true).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            WalWriter::open_or_create(&dir, [2; 16], 1, WalConfig::default(), RecordingRegistry::new()),
            Err(WalError::AlreadyClaimed)
        ));
    }
    a.record_output(4, b"A-after", true).unwrap();
    a.seal_active().unwrap();
    drop(a);
    assert_eq!(read_outputs(&dir), vec![b"A-first".to_vec(), b"A-after".to_vec()]);

    // Once the first writer is gone the lock is free; a worker's writer holds it until it ends.
    let b = WalWriter::open_or_create(&dir, [2; 16], 1, WalConfig::default(), RecordingRegistry::new()).unwrap();
    let handle = WalWorker::spawn(b).unwrap();
    assert!(matches!(
        WalWriter::open_or_create(&dir, [3; 16], 1, WalConfig::default(), RecordingRegistry::new()),
        Err(WalError::AlreadyClaimed)
    ));
    handle.shutdown().unwrap();
    drop(WalWriter::open_or_create(&dir, [3; 16], 1, WalConfig::default(), RecordingRegistry::new()).unwrap());

    // The lock file alone (a crash before `meta.apkm`) does not make a directory foreign, and a
    // foreign directory is refused before the lock file is written into it.
    let fresh = tmp.path().join("fresh");
    fs::create_dir(&fresh).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&fresh, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(fresh.join(crate::directory::LOCK_FILENAME), b"").unwrap();
    fs::write(fresh.join(".meta.tmp-1-1"), b"partial").unwrap();
    drop(WalWriter::open_or_create(&fresh, [4; 16], 1, WalConfig::default(), RecordingRegistry::new()).unwrap());
    assert!(!fresh.join(".meta.tmp-1-1").exists());
    let foreign = tmp.path().join("foreign");
    fs::create_dir(&foreign).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&foreign, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(foreign.join("notes.txt"), b"mine").unwrap();
    assert!(matches!(
        WalWriter::open_or_create(&foreign, [5; 16], 1, WalConfig::default(), RecordingRegistry::new()),
        Err(WalError::ForeignDirectory)
    ));
    assert!(!foreign.join(crate::directory::LOCK_FILENAME).exists(), "nothing is written into a foreign directory");
    assert_eq!(crate::directory::LOCK_FILENAME, ".lock");
}

/// Audit finding 17, second line: on Unix a record always lands at the end of its segment file, so
/// bytes another writer put there are never overwritten, in a segment created or adopted.
#[cfg(unix)]
#[test]
fn audit_t3_records_are_appended_past_bytes_another_writer_put_in_the_segment() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let foreign = b"FOREIGN-BYTES-FROM-ELSEWHERE";
    let reg = RecordingRegistry::new();
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, WalConfig::default(), reg.clone()).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    let seg1 = dir.join(segment_filename(1));
    append_bytes(&seg1, foreign);
    w.record_output(2, b"after-created", true).unwrap();
    let bytes = fs::read(&seg1).unwrap();
    assert!(bytes.windows(foreign.len()).any(|win| win == foreign), "a record overwrote another writer's bytes");
    drop(w);

    // An adopted tail is reopened for appending too.
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, WalConfig::default(), reg.clone()).unwrap();
    assert_eq!(w.active_segment_id(), Some(1));
    append_bytes(&seg1, foreign);
    w.record_output(3, b"after-adopted", true).unwrap();
    let bytes = fs::read(&seg1).unwrap();
    assert!(bytes.windows(foreign.len()).any(|win| win == foreign), "a record overwrote another writer's bytes");
}

/// Bytes under `dir`, recursively.
fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        total += if meta.is_dir() { dir_bytes(&entry.path()) } else { meta.len() };
    }
    total
}

/// Audit finding 16: a reader open on a live recording (a rewound session holds one for its life,
/// having read where it was put) does not stop the writer's budget eviction; a read pins its
/// segment only while its slice is held; and a segment evicted since the reader opened is history
/// the recording no longer has, so a read of it lands on the oldest segment still there.
#[test]
fn audit_t2_an_open_reader_does_not_disable_budget_eviction() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let reg = RecordingRegistry::new();
    let budget = 64 * 1024;
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: budget,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, reg.clone()).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(2, &[b'x'; 8192], true).unwrap();
    for i in 0u64..4 {
        w.start_segment_with_keyframe(10 + i, &sample_keyframe(None, None, None)).unwrap();
        w.record_output(10 + i, &[b'y'; 8192], true).unwrap();
    }
    // A rewound session: it opened the recording and read the moment it was put at.
    let reader = WalReader::open(&dir, &reg).unwrap();
    let first = reader.records_for_moment(2).unwrap().unwrap();
    assert_eq!((first.segment_id, first.tail_records.len()), (1, 1));
    let indexed = reader.segments().len();
    assert_eq!(indexed, 5);

    let mut skipped = 0;
    for i in 0u64..16 {
        let report = w.start_segment_with_keyframe(100 + i, &sample_keyframe(None, None, None)).unwrap();
        skipped += report.skipped_pinned;
        w.record_output(100 + i, &[b'y'; 8192], true).unwrap();
        // The active segment is never evicted: what is retained exceeds the budget by at most it.
        assert!(w.total_segment_bytes() <= budget + 9 * 1024, "{} bytes retained", w.total_segment_bytes());
    }
    assert_eq!(skipped, 0, "nothing was pinned");
    assert!(dir_bytes(&dir) <= budget + 10 * 1024, "{} bytes on disk", dir_bytes(&dir));
    assert!(!dir.join(segment_filename(5)).exists(), "every segment the reader indexed was evicted");

    // Every segment it indexed is gone: a read of any of them finds no history left.
    assert!(reader.pin_moment(2).unwrap().is_none());
    assert!(reader.pin_moment(u64::MAX).unwrap().is_none());
    assert!(reader.pin_latest().unwrap().is_none());
    assert!(reader.records_for_moment(12).unwrap().is_none());
    drop(reader);

    // A reader opened now, its oldest segments then evicted, lands on the oldest left.
    let reader = WalReader::open(&dir, &reg).unwrap();
    let oldest = reader.segments()[0].clone();
    let second = reader.segments()[1].clone();
    let canonical = fs::canonicalize(&dir).unwrap();
    // While a read is held its segment is pinned, and eviction stops there (no timeline hole).
    let held = reader.pin_moment(oldest.first_ms).unwrap().unwrap();
    assert_eq!(held.segment_id, oldest.id);
    assert!(reg.is_pinned(&canonical, oldest.id));
    let report = w.start_segment_with_keyframe(1_000, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(1_000, &[b'z'; 8192], true).unwrap();
    let report2 = w.start_segment_with_keyframe(1_001, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(1_001, &[b'z'; 8192], true).unwrap();
    assert_eq!(report2.skipped_pinned, 1);
    assert_eq!(report.evicted_segments + report2.evicted_segments, 0);
    assert!(dir.join(segment_filename(oldest.id)).exists());
    drop(held);
    let report = w.start_segment_with_keyframe(1_002, &sample_keyframe(None, None, None)).unwrap();
    assert!(report.evicted_segments >= 2, "{report:?}");
    assert!(!dir.join(segment_filename(oldest.id)).exists() && !dir.join(segment_filename(second.id)).exists());
    let landed = reader.pin_moment(oldest.first_ms).unwrap().unwrap();
    let survivor = reader.segments().iter().find(|s| dir.join(segment_filename(s.id)).exists()).unwrap();
    assert_eq!(landed.segment_id, survivor.id, "lands on the oldest indexed segment still there");
    assert_eq!(landed.keyframe_at_ms, survivor.first_ms);
    assert!(landed.tail_records.is_empty(), "nothing of it is at or before the moment asked for");
}

fn blob_file_count(dir: &Path) -> usize {
    fs::read_dir(dir.join("blobs")).map(|d| d.count()).unwrap_or(0)
}

/// A distinct `len`-byte blob.
fn numbered_blob(i: u32, len: usize) -> Vec<u8> {
    let mut img = vec![0u8; len];
    img[..4].copy_from_slice(&i.to_le_bytes());
    img
}

/// Audit H2: image blobs written while the terminal never returns to ground (so no rollover
/// keyframe comes) are kept only while on screen, and never take the recording past its budget.
#[test]
fn audit_t1_blobs_written_while_never_at_ground_stay_within_budget() {
    let budget = 64 * 1024;
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: budget,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 8 * 1024,
    };
    for broker_says_what_is_live in [true, false] {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("rec");
        let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, RecordingRegistry::new()).unwrap();
        w.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
        let mut refused = 0;
        for i in 0u32..20 {
            // A distinct 16 KiB image, the one on screen; the PTY read that carried it ends inside
            // an unterminated OSC, so the terminal is never at ground.
            let img = numbered_blob(i, 16 * 1024);
            match w.write_blob(ImageEncoding::Png, &img) {
                Ok(hash) => {
                    if broker_says_what_is_live {
                        w.retain_live_blobs(&HashSet::from([hash]));
                    }
                }
                Err(WalError::LimitExceeded(crate::writer::LIVE_BLOB_REFUSAL)) => refused += 1,
                Err(err) => panic!("{err:?}"),
            }
            assert_eq!(w.record_output(2 + u64::from(i), &img, false).unwrap(), RolloverHint::Continue);
            assert!(dir_bytes(&dir) <= budget, "{} bytes on disk after {i} images", dir_bytes(&dir));
        }
        if broker_says_what_is_live {
            assert_eq!(refused, 0, "the one image on screen is always kept");
            assert_eq!(blob_file_count(&dir), 1);
        } else {
            // Nothing says what left the screen: what is kept stops at half the budget.
            assert_eq!(blob_file_count(&dir), 2);
            assert_eq!(refused, 18);
        }
        assert_eq!(w.blob_bytes(), blob_file_count(&dir) as u64 * 16 * 1024);
    }
}

/// Audit finding 18: blobs the recording cannot evict (on screen since the latest keyframe, or
/// referenced by it) are held to half the budget, so one image larger than that (or several
/// together) is not kept rather than evicting all rewind history.
#[test]
fn audit_t4_images_on_screen_never_take_more_than_half_the_budget_from_history() {
    assert_eq!(WalConfig::default().live_blob_cap(), 16 << 20);
    assert_eq!(WalConfig::default().max_blob_bytes(), 16 << 20);
    assert_eq!(WalConfig { budget_bytes: 1 << 40, ..WalConfig::default() }.max_blob_bytes(), MAX_BLOB_FILE_BYTES);
    let budget = 256 * 1024;
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: budget,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let cap = cfg.live_blob_cap();
    assert_eq!(cap, 128 * 1024);
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, RecordingRegistry::new()).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    for i in 0u64..14 {
        w.record_output(2 + i, &[b'x'; 16 * 1024], true).unwrap();
        w.start_segment_with_keyframe(2 + i, &sample_keyframe(None, None, None)).unwrap();
    }
    let history = w.segment_count();
    assert!(w.total_segment_bytes() > budget - cap, "history takes more than the other half");
    let refused =
        |r: Result<BlobHash, WalError>| matches!(r, Err(WalError::LimitExceeded(crate::writer::LIVE_BLOB_REFUSAL)));

    // One image larger than half the budget is not kept, and evicts nothing.
    let big = vec![7u8; 300 * 1024];
    assert!(refused(w.write_blob(ImageEncoding::Png, &big)));
    assert_eq!(blob_file_count(&dir), 0);
    let report = w.start_segment_with_keyframe(100, &sample_keyframe(Some(hash_blob(&big)), None, None)).unwrap();
    assert_eq!(report.evicted_segments, 0);
    assert_eq!(w.segment_count(), history + 1);

    // A blob is charged to the budget when written: history over it is evicted at once.
    let before = w.segment_count();
    let fits = budget - w.total_segment_bytes() - w.blob_bytes();
    let over = numbered_blob(9, fits as usize + 1);
    let over_hash = w.write_blob(ImageEncoding::Png, &over).unwrap();
    assert_eq!(w.segment_count(), before - 1, "the oldest segment is evicted by the write");
    assert!(w.total_segment_bytes() + w.blob_bytes() <= budget);
    assert_eq!(w.retain_live_blobs(&HashSet::new()), 1);
    let _ = over_hash;

    // Exactly half is kept; a byte more on screen is not, until what is on screen leaves it.
    let half = numbered_blob(1, cap as usize);
    let half_hash = w.write_blob(ImageEncoding::Png, &half).unwrap();
    assert_eq!(w.write_blob(ImageEncoding::Png, &half).unwrap(), half_hash, "the same image again costs nothing");
    let one = numbered_blob(2, 4);
    assert!(refused(w.write_blob(ImageEncoding::Png, &one)));
    assert_eq!(w.retain_live_blobs(&HashSet::new()), 1);
    assert_eq!(w.blob_bytes(), 0);
    let one_hash = w.write_blob(ImageEncoding::Png, &one).unwrap();

    // An image in the latest keyframe and written again since is counted once.
    let third = numbered_blob(3, cap as usize / 2 + 1);
    let third_hash = w.write_blob(ImageEncoding::Png, &third).unwrap();
    w.start_segment_with_keyframe(200, &sample_keyframe(Some(third_hash), None, None)).unwrap();
    w.write_blob(ImageEncoding::Png, &third).unwrap();
    let small = numbered_blob(4, 8);
    let small_hash = w.write_blob(ImageEncoding::Png, &small).unwrap();
    // One referenced by the latest keyframe stays when the screen no longer shows it.
    w.retain_live_blobs(&HashSet::new());
    assert!(dir.join("blobs").join(blob_filename(third_hash, ImageEncoding::Png)).exists());
    assert!(!dir.join("blobs").join(blob_filename(small_hash, ImageEncoding::Png)).exists());
    assert!(!dir.join("blobs").join(blob_filename(one_hash, ImageEncoding::Png)).exists(), "swept at the keyframe");

    // Once only an older keyframe references it, it can be evicted, so writing it again takes
    // room on screen like any new image.
    w.start_segment_with_keyframe(300, &sample_keyframe(None, None, None)).unwrap();
    let filler = w.write_blob(ImageEncoding::Png, &numbered_blob(5, cap as usize / 2)).unwrap();
    assert!(refused(w.write_blob(ImageEncoding::Png, &third)));
    let filler2 = w.write_blob(ImageEncoding::Png, &numbered_blob(6, cap as usize / 2)).unwrap();

    // History keeps the other half whatever is on screen.
    for i in 0u64..16 {
        w.record_output(400 + i, &[b'y'; 16 * 1024], true).unwrap();
        w.start_segment_with_keyframe(400 + i, &sample_keyframe(Some(filler), Some(filler2), None)).unwrap();
        assert!(w.total_segment_bytes() + w.blob_bytes() <= budget + 18 * 1024);
    }
    assert!(w.total_segment_bytes() >= budget - cap - 18 * 1024, "{} bytes of history", w.total_segment_bytes());
    assert_eq!(w.blob_bytes(), cap, "only what is on screen is left");
}

/// Audit H2: blob files are accounted across a reopen, so one written before it is swept once
/// unreferenced, and a file that cannot be deleted stays accounted until it can be.
#[test]
fn audit_h2_blob_accounting_survives_reopen_and_a_failed_delete() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let reg = RecordingRegistry::new();
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 1 << 20,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, reg.clone()).unwrap();
    let a = w.write_blob(ImageEncoding::Png, &numbered_blob(1, 1000)).unwrap();
    let b = w.write_blob(ImageEncoding::ZstdRgba, &numbered_blob(2, 3000)).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(Some(a), Some(b), None)).unwrap();
    w.seal_active().unwrap();
    drop(w);
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, reg.clone()).unwrap();
    assert_eq!(w.blob_bytes(), 4000);
    w.start_segment_with_keyframe(2, &sample_keyframe(Some(a), None, None)).unwrap();
    assert_eq!(w.blob_bytes(), 4000, "both referenced by a retained keyframe");
    let c = w.write_blob(ImageEncoding::Png, &numbered_blob(3, 500)).unwrap();
    assert_eq!(w.blob_bytes(), 4500);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let blobs = dir.join("blobs");
        fs::set_permissions(&blobs, fs::Permissions::from_mode(0o500)).unwrap();
        assert_eq!(w.retain_live_blobs(&HashSet::new()), 0, "a file that cannot be deleted is not");
        assert_eq!(w.blob_bytes(), 4500, "and stays accounted");
        fs::set_permissions(&blobs, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(blobs.join(blob_filename(c, ImageEncoding::Png)).exists());
        let report = w.evict_to_budget();
        assert_eq!(report.swept_blobs, 1, "the next sweep deletes it");
    }
    #[cfg(not(unix))]
    assert_eq!(w.retain_live_blobs(&HashSet::new()), 1);
    assert!(!dir.join("blobs").join(blob_filename(c, ImageEncoding::Png)).exists());
    assert_eq!(w.blob_bytes(), 4000);
}

/// Audit H2: the worker applies what the broker says is on screen in order with blob writes, a
/// blob refused for its size never fails the recording, and live sets queued back to back take
/// one control slot.
#[test]
fn audit_h2_live_blob_sets_through_the_worker() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 64 * 1024,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let w = WalWriter::open_or_create(&dir, [1; 16], 1, cfg, RecordingRegistry::new()).unwrap();
    let h = WalWorker::spawn(w).unwrap();
    assert_eq!(h.max_blob_bytes(), 32 * 1024);
    assert!(!h.write_blob(ImageEncoding::Png, vec![1; 32 * 1024 + 1]), "larger than the recording keeps");
    assert!(h.start_segment(1, sample_keyframe(None, None, None)));
    let first = numbered_blob(1, 20 * 1024);
    assert!(h.write_blob(ImageEncoding::Png, first.clone()));
    // Within the largest blob, but past half the budget with the first on screen: not kept.
    assert_eq!(h.take_refused_live_blobs(), crate::RefusedLiveBlobs::Hashes(Vec::new()), "no refusal yet");
    let second = numbered_blob(2, 20 * 1024);
    let second_hash = hash_blob(&second);
    assert!(h.write_blob(ImageEncoding::Png, second.clone()));
    h.flush_barrier().unwrap();
    assert!(!h.is_failed(), "a refused blob does not fail the recording");
    assert_eq!(
        h.take_refused_live_blobs(),
        crate::RefusedLiveBlobs::Hashes(vec![second_hash]),
        "LIVE_BLOB_REFUSAL must report exact refused hash"
    );
    assert_eq!(
        h.take_refused_live_blobs(),
        crate::RefusedLiveBlobs::Hashes(Vec::new()),
        "take_refused_live_blobs() must drain atomically"
    );
    assert!(!h.has_live_blob_headroom_freed(), "no headroom freed yet");
    assert!(!h.take_live_blob_headroom_freed(), "no headroom freed yet");
    // Retaining the currently live blob changes `unevictable_blob_bytes` by 0 (`== before`): must NOT set flag.
    let first_hash = hash_blob(&first);
    assert!(h.set_live_blobs([first_hash]));
    h.flush_barrier().unwrap();
    assert!(!h.take_live_blob_headroom_freed(), "no-op set_live_blobs must not signal headroom_freed");
    assert_eq!(blob_file_count(&dir), 1);
    assert!(h.set_live_blobs([]));
    h.flush_barrier().unwrap();
    assert!(h.has_live_blob_headroom_freed(), "peek must observe headroom_freed without clearing");
    assert!(h.take_live_blob_headroom_freed(), "evicting departing blob must set take_live_blob_headroom_freed()");
    assert!(!h.has_live_blob_headroom_freed(), "take_live_blob_headroom_freed() must clear atomically");
    assert!(!h.take_live_blob_headroom_freed(), "take_live_blob_headroom_freed() must clear atomically");
    // Starting a segment whose keyframe increases `unevictable_blob_bytes` (0 -> 20K) must NOT
    // set `headroom_freed`, whereas a later segment dropping it (20K -> 0) MUST set `headroom_freed`.
    assert!(h.write_blob(ImageEncoding::Png, first.clone()));
    assert!(h.start_segment(2, sample_keyframe(None, None, None)));
    h.flush_barrier().unwrap();
    assert!(h.take_live_blob_headroom_freed(), "StartSegment dropping pending blob must signal headroom_freed");
    assert!(h.start_segment(3, sample_keyframe(None, None, None)));
    h.flush_barrier().unwrap();
    assert!(!h.take_live_blob_headroom_freed(), "StartSegment with 0 -> 0 unevictable bytes must not set flag");
    // Round-2 #7: Blob `second` refused against active segment's pinned `first` MUST be written
    // when `start_segment_with_blobs` seals the old segment and opens the replacement segment!
    assert!(h.write_blob(ImageEncoding::Png, first.clone()));
    assert!(h.start_segment(4, sample_keyframe(Some(first_hash), None, None)));
    assert!(h.write_blob(ImageEncoding::Png, second.clone()));
    h.flush_barrier().unwrap();
    assert_eq!(h.take_refused_live_blobs(), crate::RefusedLiveBlobs::Hashes(vec![second_hash]));
    assert!(!dir.join("blobs").join(blob_filename(second_hash, ImageEncoding::Png)).exists());
    assert!(h.start_segment_with_blobs(
        5,
        sample_keyframe(Some(second_hash), None, None),
        vec![(ImageEncoding::Png, second.clone())],
    ));
    h.flush_barrier().unwrap();
    assert!(
        dir.join("blobs").join(blob_filename(second_hash, ImageEncoding::Png)).exists(),
        "start_segment_with_blobs must persist replacement blob after sealing previous active segment"
    );
    assert_eq!(h.take_refused_live_blobs(), crate::RefusedLiveBlobs::Hashes(Vec::new()));
    // Round-3 #3/#4: verify monotonic `blob_write_seq` / `completed_blob_seq`, cumulative
    // `live_blob_cap` truncation in `filter_segment_blobs`, and worker refusal reporting when an
    // already-on-disk pinned blob (`20 KiB`) + bundled blob (`20 KiB`) exceed `live_blob_cap` (`32 KiB`).
    assert!(h.blob_write_seq() > 0 && h.completed_blob_seq() == h.blob_write_seq());
    let overflow_blob_a = numbered_blob(41, 20 * 1024);
    let overflow_blob_b = numbered_blob(42, 20 * 1024);
    let small_blob_c = numbered_blob(43, 12 * 1024); // 20 KiB + 12 KiB == exact 32 KiB cap
    let overflow_hash_a = hash_blob(&overflow_blob_a);
    let overflow_hash_b = hash_blob(&overflow_blob_b);
    let small_hash_c = hash_blob(&small_blob_c);
    let seq_before = h.blob_write_seq();
    assert!(h.start_segment_with_blobs(
        6,
        sample_keyframe(Some(overflow_hash_a), Some(small_hash_c), None),
        vec![
            (ImageEncoding::Png, overflow_blob_a.clone()),
            (ImageEncoding::Png, overflow_blob_b.clone()), // dropped by cumulative cap (`20+20 > 32 KiB`)
            (ImageEncoding::Png, small_blob_c),            // still fits (`20+12 == 32 KiB`)
            (ImageEncoding::Png, vec![7; 32 * 1024 + 1]),
        ],
    ));
    assert!(h.blob_write_seq() > seq_before);
    h.flush_barrier().unwrap();
    assert_eq!(h.completed_blob_seq(), h.blob_write_seq());
    assert!(dir.join("blobs").join(blob_filename(overflow_hash_a, ImageEncoding::Png)).exists());
    assert!(dir.join("blobs").join(blob_filename(small_hash_c, ImageEncoding::Png)).exists());
    assert!(
        !dir.join("blobs").join(blob_filename(overflow_hash_b, ImageEncoding::Png)).exists(),
        "filter_segment_blobs must enforce cumulative live_blob_cap before queuing"
    );
    assert_eq!(
        h.take_refused_live_blobs(),
        crate::RefusedLiveBlobs::Hashes(vec![overflow_hash_b]),
        "valid-sized blob dropped by cumulative cap in filter_segment_blobs must be reported in refused_live_blobs"
    );
    // Now with `overflow_hash_a` already on disk and pinned by the incoming keyframe, bundling
    // `overflow_blob_b` (`20 KiB <= 32 KiB`) triggers worker-side `LIVE_BLOB_REFUSAL` (`20+20 > 32 KiB`).
    assert!(h.start_segment_with_blobs(
        7,
        sample_keyframe(Some(overflow_hash_a), Some(overflow_hash_b), None),
        vec![(ImageEncoding::Png, overflow_blob_b)],
    ));
    h.flush_barrier().unwrap();
    assert_eq!(
        h.take_refused_live_blobs(),
        crate::RefusedLiveBlobs::Hashes(vec![overflow_hash_b]),
        "bundled blob exceeding live_blob_cap alongside already-on-disk pinned blob must be recorded as refused"
    );
    // Verifier #2: already-on-disk blob `A` (in `pending_blobs` only, NOT in `keyframe_refs`)
    // referenced alongside missing blob `B` by the incoming keyframe MUST remain pinned across
    // `start_segment_with_blobs`'s `write_blob(B)` -> `evict_to_budget()` sweep!
    let keep_a = numbered_blob(51, 10 * 1024);
    let keep_b = numbered_blob(52, 10 * 1024);
    let hash_keep_a = hash_blob(&keep_a);
    let hash_keep_b = hash_blob(&keep_b);
    assert!(h.start_segment(8, sample_keyframe(None, None, None)));
    assert!(h.write_blob(ImageEncoding::Png, keep_a));
    h.flush_barrier().unwrap();
    assert!(h.start_segment_with_blobs(
        9,
        sample_keyframe(Some(hash_keep_a), Some(hash_keep_b), None),
        vec![(ImageEncoding::Png, keep_b)],
    ));
    h.flush_barrier().unwrap();
    assert!(
        dir.join("blobs").join(blob_filename(hash_keep_a, ImageEncoding::Png)).exists(),
        "already-on-disk incoming keyframe blob A must not be swept during start_segment_with_blobs"
    );
    assert!(
        dir.join("blobs").join(blob_filename(hash_keep_b, ImageEncoding::Png)).exists(),
        "bundled incoming keyframe blob B must be written during start_segment_with_blobs"
    );
    // Exact `max_blob_bytes` (32 KiB) blob must be accepted by `start_segment_with_blobs` (kills `>` -> `>=`).
    let exact_max_blob = numbered_blob(53, 32 * 1024);
    let hash_exact_max = hash_blob(&exact_max_blob);
    assert!(h.start_segment_with_blobs(
        10,
        sample_keyframe(Some(hash_exact_max), None, None),
        vec![(ImageEncoding::Png, exact_max_blob)],
    ));
    h.flush_barrier().unwrap();
    assert!(
        dir.join("blobs").join(blob_filename(hash_exact_max, ImageEncoding::Png)).exists(),
        "exact max_blob_bytes blob must be accepted by start_segment_with_blobs"
    );
    assert!(h.start_segment(11, sample_keyframe(None, None, None)));
    h.flush_barrier().unwrap();
    let _ = h.take_live_blob_headroom_freed();
    // Unit-test `record_refused_live_blob` exact cap, deduplication, and overflow signaling (#6).
    let mut rec = crate::writer::RefusedBlobState::default();
    crate::writer::record_refused_live_blob(&mut rec, second_hash, 2);
    crate::writer::record_refused_live_blob(&mut rec, second_hash, 2);
    assert_eq!(rec.hashes.len(), 1, "duplicate refused hash must not be recorded twice");
    assert!(!rec.overflowed);
    let other_hash = first_hash;
    crate::writer::record_refused_live_blob(&mut rec, other_hash, 2);
    assert_eq!(rec.hashes.len(), 2);
    assert!(!rec.overflowed);
    crate::writer::record_refused_live_blob(&mut rec, hash_blob(b"third"), 2);
    assert!(rec.overflowed, "exceeding cap must flip overflowed so caller clears local cache");
    assert!(rec.hashes.is_empty());
    // End-to-end overflow on WalHandle (>256 distinct refused blobs -> RefusedLiveBlobs::Overflowed).
    assert!(h.write_blob(ImageEncoding::Png, first.clone()));
    for i in 0..260u32 {
        assert!(h.write_blob(ImageEncoding::Png, numbered_blob(1000 + i, 20 * 1024)));
        if i % 32 == 31 {
            h.flush_barrier().unwrap();
        }
    }
    h.flush_barrier().unwrap();
    assert_eq!(
        h.take_refused_live_blobs(),
        crate::RefusedLiveBlobs::Overflowed,
        ">256 distinct refused blobs must report Overflowed"
    );
    assert_eq!(h.take_refused_live_blobs(), crate::RefusedLiveBlobs::Hashes(Vec::new()));
    assert!(h.set_live_blobs([]));
    h.flush_barrier().unwrap();
    let _ = h.take_live_blob_headroom_freed();
    assert!(h.write_blob(ImageEncoding::Png, numbered_blob(3, 20 * 1024)));
    let third = hash_blob(&numbered_blob(3, 20 * 1024));
    assert!(h.set_live_blobs([third]));
    h.flush_barrier().unwrap();
    assert!(!dir.join("blobs").join(blob_filename(hash_blob(&first), ImageEncoding::Png)).exists());
    assert!(dir.join("blobs").join(blob_filename(third, ImageEncoding::Png)).exists());
    // Every live set takes its control slot back once applied.
    for i in 0..(MAX_CONTROL_QUEUE_LEN + 100) {
        assert!(h.set_live_blobs([third]), "live set {i} refused");
        assert!(h.write_resize(2, GridSize::new(20, 4).unwrap(), CellPx::default()), "resize {i} refused");
        if i % 128 == 0 {
            h.flush_barrier().unwrap();
        }
    }
    assert!(h.set_live_blobs([]));
    let largest = vec![9; 32 * 1024];
    assert!(h.write_blob(ImageEncoding::Png, largest.clone()), "exactly the largest blob is written");
    h.flush_barrier().unwrap();
    assert!(dir.join("blobs").join(blob_filename(hash_blob(&largest), ImageEncoding::Png)).exists());
    h.shutdown().unwrap();

    // Back to back, live sets replace the one queued last instead of taking another slot.
    let (release, rx) = std::sync::mpsc::channel();
    let blocked = WalHandle::spawn_test_blocked(rx);
    assert!(blocked.write_resize(1, GridSize::new(20, 4).unwrap(), CellPx::default()));
    for _ in 0..MAX_CONTROL_QUEUE_LEN * 2 {
        assert!(blocked.set_live_blobs([third]));
    }
    for _ in 0..MAX_CONTROL_QUEUE_LEN - 2 {
        assert!(blocked.write_resize(1, GridSize::new(20, 4).unwrap(), CellPx::default()));
    }
    assert!(!blocked.write_resize(1, GridSize::new(20, 4).unwrap(), CellPx::default()), "the control queue is full");
    assert!(!blocked.set_live_blobs([third]), "a live set after another control needs a slot");
    blocked.mark_closed_for_test();
    let _ = release.send(());
    drop(blocked);
}

/// Audit H2: how many kept keyframes reference each blob is rebuilt when a recording is opened
/// again, so evicting a keyframe then deletes the blobs only it referenced and keeps the ones a
/// kept keyframe still references.
#[test]
fn audit_h2_a_reopened_recording_keeps_the_blobs_a_kept_keyframe_references() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let reg = RecordingRegistry::new();
    let roomy = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 1 << 20,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, roomy, reg.clone()).unwrap();
    let a = w.write_blob(ImageEncoding::Png, &numbered_blob(1, 1000)).unwrap();
    let b = w.write_blob(ImageEncoding::ZstdRgba, &numbered_blob(2, 3000)).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(Some(a), Some(b), None)).unwrap();
    w.start_segment_with_keyframe(2, &sample_keyframe(Some(a), None, None)).unwrap();
    w.seal_active().unwrap();
    let segments = w.total_segment_bytes();
    drop(w);

    // One byte over: evicting the oldest keyframe, and the blob only it referenced, fits.
    let tight = WalConfig { budget_bytes: segments + 4000 - 1, ..roomy };
    let mut w = WalWriter::open_or_create(&dir, [1; 16], 1, tight, reg.clone()).unwrap();
    w.evict_to_budget();
    assert_eq!(w.segment_count(), 1);
    let blobs = dir.join("blobs");
    assert!(blobs.join(blob_filename(a, ImageEncoding::Png)).exists(), "the kept keyframe still references it");
    assert!(!blobs.join(blob_filename(b, ImageEncoding::ZstdRgba)).exists(), "nothing references it");
    assert_eq!(w.blob_bytes(), 1000);
}

/// Audit M17: a recording directory the lock file cannot be created in is refused with why, not
/// as a lock file that is not there.
#[cfg(unix)]
#[test]
fn audit_t3_a_lock_that_cannot_be_created_is_refused_with_why() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("ro");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let writable = fs::File::create(dir.join("probe")).is_ok();
    let got = crate::directory::lock_recording_dir(&dir);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    if writable {
        return; // Run as a user the permission does not stop (root).
    }
    assert!(matches!(got, Err(WalError::Io(e)) if e.kind() == std::io::ErrorKind::PermissionDenied));
}

/// Audit M16: a segment whose file cannot be looked at (here a path through a file) is an error,
/// not a segment eviction has taken.
#[cfg(unix)]
#[test]
fn audit_t2_a_segment_that_cannot_be_looked_at_is_an_error_not_evicted() {
    let tmp = tempdir().unwrap();
    let file = tmp.path().join("file");
    fs::write(&file, b"x").unwrap();
    let got = RecordingRegistry::new().pin_if_present(tmp.path(), 1, &file.join("seg"));
    assert!(matches!(got, Err(WalError::Io(_))));
}

/// Audit-8 H9: rollover keyframe blob pinning is capped at `live_blob_cap()`, and `write_blob`
/// accounts for all on-disk encodings of a hash when re-pinning an evictable blob.
#[test]
fn audit8_h9_keyframe_blob_cap_and_multi_encoding_accounting() {
    let budget = 200 * 1024;
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: budget,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let cap = cfg.live_blob_cap();
    assert_eq!(cap, 100 * 1024);

    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec-h9");
    let reg = RecordingRegistry::new();
    let mut w = WalWriter::open_or_create(&dir, [9; 16], 1, cfg, reg.clone()).unwrap();

    // 1. Keyframe rollover cap: write two 60 KiB blobs in separate segments so both exist on disk,
    //    then roll over with a keyframe referencing BOTH (120 KiB > 100 KiB cap). Only the subset
    //    fitting within `live_blob_cap()` may be pinned by the new active keyframe.
    let img_a = numbered_blob(10, 60 * 1024);
    let hash_a = w.write_blob(ImageEncoding::Png, &img_a).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(Some(hash_a), None, None)).unwrap();

    // Release hash_a from the active keyframe so hash_b can be written under cap (hash_a stays on
    // disk referenced only by closed seg-1).
    w.start_segment_with_keyframe(2, &sample_keyframe(None, None, None)).unwrap();
    let img_b = numbered_blob(11, 60 * 1024);
    let hash_b = w.write_blob(ImageEncoding::Png, &img_b).unwrap();
    w.start_segment_with_keyframe(3, &sample_keyframe(Some(hash_b), None, None)).unwrap();

    // Roll over referencing BOTH hash_a and hash_b (120 KiB > 100 KiB cap) while adding history
    // that forces eviction of seg-1 and seg-3.
    w.start_segment_with_keyframe(4, &sample_keyframe(Some(hash_a), Some(hash_b), None)).unwrap();
    for i in 0u64..18 {
        w.record_output(10 + i, &[b'z'; 8192], true).unwrap();
        w.start_segment_with_keyframe(10 + i, &sample_keyframe(Some(hash_a), Some(hash_b), None)).unwrap();
    }
    assert!(w.blob_bytes() <= cap, "keyframe blob cap must keep retained blobs <= {cap}, got {}", w.blob_bytes());
    assert_eq!(w.blob_bytes(), 60 * 1024, "exactly one 60 KiB blob fits under the 100 KiB cap");

    // Exact boundary check: a keyframe referencing blobs totaling *exactly* `live_blob_cap()` keeps both.
    let dir_exact = tmp.path().join("rec-h9-exact");
    let mut w_exact = WalWriter::open_or_create(&dir_exact, [14; 16], 1, cfg, reg.clone()).unwrap();
    w_exact.start_segment_with_keyframe(100, &sample_keyframe(None, None, None)).unwrap();
    let exact_a = numbered_blob(12, 40 * 1024);
    let exact_b = numbered_blob(13, 60 * 1024);
    let ha = w_exact.write_blob(ImageEncoding::Png, &exact_a).unwrap();
    let hb = w_exact.write_blob(ImageEncoding::Png, &exact_b).unwrap();
    w_exact.start_segment_with_keyframe(101, &sample_keyframe(Some(ha), Some(hb), None)).unwrap();
    assert_eq!(w_exact.blob_bytes(), cap, "blobs totaling exactly live_blob_cap() must both stay pinned");

    // 2. Multi-encoding accounting: write the SAME bytes under two encodings (40 KiB each = 80 KiB)
    //    so both files exist on disk under one hash, move it to an older closed segment (evictable),
    //    fill 30 KiB of live cap with another blob, then attempt to re-pin the 80 KiB multi-encoding
    //    hash (30 + 80 = 110 KiB > 100 KiB cap -> MUST be refused, whereas single-file accounting
    //    would have seen 30 + 40 = 70 KiB and accepted it!).
    let dir2 = tmp.path().join("rec-h9-multi");
    let mut w2 = WalWriter::open_or_create(&dir2, [10; 16], 1, cfg, reg).unwrap();
    let dual = numbered_blob(20, 40 * 1024);
    let dual_hash = w2.write_blob(ImageEncoding::Png, &dual).unwrap();
    assert_eq!(w2.write_blob(ImageEncoding::ZstdRgba, &dual).unwrap(), dual_hash);
    assert_eq!(w2.blob_bytes(), 80 * 1024);
    w2.start_segment_with_keyframe(1, &sample_keyframe(Some(dual_hash), None, None)).unwrap();
    w2.start_segment_with_keyframe(2, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(w2.blob_bytes(), 80 * 1024, "dual-encoding blob stays on disk via closed seg-1");

    // Pin 30 KiB live; now only 70 KiB of live_blob_cap remains.
    let _other = w2.write_blob(ImageEncoding::Png, &numbered_blob(21, 30 * 1024)).unwrap();
    let err = w2.write_blob(ImageEncoding::Png, &dual).expect_err("re-pinning 80 KiB hash past cap must fail");
    assert!(matches!(err, WalError::LimitExceeded(crate::writer::LIVE_BLOB_REFUSAL)));

    // Also test adding a second encoding of an evictable on-disk hash: 60 KiB Png on disk (evictable)
    // + writing ZstdRgba of same bytes pins BOTH files (120 KiB > 100 KiB cap) -> refused!
    let dir3 = tmp.path().join("rec-h9-second-enc");
    let mut w3 = WalWriter::open_or_create(&dir3, [11; 16], 1, cfg, RecordingRegistry::new()).unwrap();
    let sixty = numbered_blob(22, 60 * 1024);
    let sixty_hash = w3.write_blob(ImageEncoding::Png, &sixty).unwrap();
    w3.start_segment_with_keyframe(1, &sample_keyframe(Some(sixty_hash), None, None)).unwrap();
    w3.start_segment_with_keyframe(2, &sample_keyframe(None, None, None)).unwrap();
    let err2 = w3.write_blob(ImageEncoding::ZstdRgba, &sixty).expect_err("adding second encoding past cap must fail");
    assert!(matches!(err2, WalError::LimitExceeded(crate::writer::LIVE_BLOB_REFUSAL)));
    assert_eq!(w3.blob_bytes(), 60 * 1024, "refused second encoding must not write a file");

    // 3. Crash/reopen active keyframe cap: an unsealed active segment whose keyframe references
    //    blobs totaling > `live_blob_cap()` (either after a capped rollover or after reopening
    //    with a smaller budget) must be re-capped on `open_or_create` so excess blobs are swept.
    let dir4 = tmp.path().join("rec-h9-reopen-cap");
    let reg4 = RecordingRegistry::new();
    let roomy = WalConfig { budget_bytes: 400 * 1024, ..cfg };
    let mut w4 = WalWriter::open_or_create(&dir4, [16; 16], 1, roomy, reg4.clone()).unwrap();
    let r_a = w4.write_blob(ImageEncoding::Png, &numbered_blob(30, 60 * 1024)).unwrap();
    let r_b = w4.write_blob(ImageEncoding::Png, &numbered_blob(31, 60 * 1024)).unwrap();
    // Under roomy (cap 200 KiB), active seg-1 pins both (120 KiB) and stays unsealed (crash).
    w4.start_segment_with_keyframe(1, &sample_keyframe(Some(r_a), Some(r_b), None)).unwrap();
    assert_eq!(w4.blob_bytes(), 120 * 1024);
    drop(w4);

    // Reopen with `cfg` (budget 200 KiB -> live_blob_cap = 100 KiB): active seg-1 must cap its
    // referenced_blobs to 60 KiB and sweep the other 60 KiB blob immediately on reopen!
    let w4_reopen = WalWriter::open_or_create(&dir4, [16; 16], 1, cfg, reg4).unwrap();
    assert_eq!(
        w4_reopen.blob_bytes(),
        60 * 1024,
        "reopened active keyframe must cap referenced blobs to live_blob_cap() and sweep excess"
    );
}

/// Audit-8 M8: active-segment output growth enforces `budget_bytes` by evicting closed segments
/// immediately (even without rollover), and reopening with a smaller budget or orphan blobs evicts
/// and sweeps immediately inside `open_or_create`.
#[test]
fn audit8_m8_active_output_and_reopen_enforce_budget() {
    let tmp = tempdir().unwrap();
    let dir = tmp.path().join("rec-m8");
    let reg = RecordingRegistry::new();
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 24 * 1024,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let mut w = WalWriter::open_or_create(&dir, [12; 16], 1, cfg, reg.clone()).unwrap();
    w.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(2, &[b'a'; 6 * 1024], true).unwrap();
    w.start_segment_with_keyframe(3, &sample_keyframe(None, None, None)).unwrap();
    w.record_output(4, &[b'b'; 6 * 1024], true).unwrap();
    w.start_segment_with_keyframe(5, &sample_keyframe(None, None, None)).unwrap();
    assert_eq!(w.segment_count(), 3);
    assert!(dir.join(segment_filename(1)).exists());
    assert!(dir.join(segment_filename(2)).exists());

    // Grow the active segment WITHOUT rolling over (e.g. non-ground output or ignored rollover hint):
    // closed segments must be evicted immediately to stay within `budget_bytes`.
    for i in 0u64..5 {
        w.record_output(10 + i, &[b'c'; 4 * 1024], false).unwrap();
    }
    assert!(!dir.join(segment_filename(1)).exists(), "active output growth must evict closed seg-1");
    assert!(!dir.join(segment_filename(2)).exists(), "active output growth must evict closed seg-2");
    assert_eq!(w.segment_count(), 1);
    assert!(w.total_segment_bytes() <= cfg.budget_bytes);

    // Also test hard-cap path in `record_output_capped` evicts closed segments when the flushed
    // overflow gap record pushes total size past `budget_bytes`.
    let dir_hc = tmp.path().join("rec-m8-hardcap");
    let hc_cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 64 * 1024,
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let mut w_hc = WalWriter::open_or_create(&dir_hc, [15; 16], 1, hc_cfg, reg.clone()).unwrap();
    w_hc.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    w_hc.record_output(2, &[b'a'; 6 * 1024], true).unwrap();
    w_hc.start_segment_with_keyframe(3, &sample_keyframe(None, None, None)).unwrap();
    w_hc.record_output(4, &[b'b'; 5 * 1024], false).unwrap();
    let exact_before_gap = w_hc.total_segment_bytes();
    drop(w_hc);
    // Reopen with budget = exact_before_gap so flushing the hard-cap Gap record crosses budget.
    let mut w_hc = WalWriter::open_or_create(
        &dir_hc,
        [15; 16],
        1,
        WalConfig { budget_bytes: exact_before_gap, ..hc_cfg },
        reg.clone(),
    )
    .unwrap();
    assert_eq!(w_hc.segment_count(), 2);
    let hint = w_hc.record_output_capped(5, &[b'd'; 8 * 1024], false, 10 * 1024).unwrap();
    assert_eq!(hint, RolloverHint::NeedKeyframe);
    assert_eq!(w_hc.segment_count(), 1, "hard-cap output must still evict over-budget closed segments");

    // Reopen with a tighter budget + an orphan blob: `open_or_create` must evict and sweep immediately
    // without waiting for the caller to invoke `evict_to_budget()` or roll over.
    let dir2 = tmp.path().join("rec-m8-reopen");
    let roomy = WalConfig { budget_bytes: 256 * 1024, ..cfg };
    let mut w2 = WalWriter::open_or_create(&dir2, [13; 16], 1, roomy, reg.clone()).unwrap();
    w2.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    w2.record_output(2, &[b'x'; 8 * 1024], true).unwrap();
    w2.start_segment_with_keyframe(3, &sample_keyframe(None, None, None)).unwrap();
    w2.record_output(4, &[b'y'; 8 * 1024], true).unwrap();
    let orphan = w2.write_blob(ImageEncoding::Png, &numbered_blob(99, 2048)).unwrap();
    w2.seal_active().unwrap();
    let seg2_size = fs::metadata(dir2.join(segment_filename(2))).unwrap().len();
    drop(w2);

    // Reopen with budget that fits only seg-2 (and orphan blob is unreferenced since pending_blobs is empty).
    let tight = WalConfig { budget_bytes: seg2_size + 512, ..roomy };
    let w3 = WalWriter::open_or_create(&dir2, [13; 16], 1, tight, reg.clone()).unwrap();
    assert_eq!(w3.segment_count(), 1, "open_or_create must evict over-budget closed segments immediately");
    assert!(!dir2.join(segment_filename(1)).exists());
    assert!(dir2.join(segment_filename(2)).exists());
    assert_eq!(w3.total_segment_bytes(), seg2_size, "closed_bytes accounting must match remaining closed segment");
    assert!(
        !dir2.join("blobs").join(blob_filename(orphan, ImageEncoding::Png)).exists(),
        "orphan blob swept on reopen"
    );
    assert_eq!(w3.blob_bytes(), 0);

    // PR #143 review #12: `record_control_capped` (e.g. `record_resize`) must also evict closed
    // segments immediately once appending a control record pushes total size past `budget_bytes`.
    let dir_ctrl = tmp.path().join("rec-m8-ctrl-evict");
    let mut w_ctrl = WalWriter::open_or_create(&dir_ctrl, [16; 16], 1, hc_cfg, reg.clone()).unwrap();
    w_ctrl.start_segment_with_keyframe(1, &sample_keyframe(None, None, None)).unwrap();
    w_ctrl.record_output(2, &[b'a'; 6 * 1024], true).unwrap();
    w_ctrl.start_segment_with_keyframe(3, &sample_keyframe(None, None, None)).unwrap();
    let exact_before_resize = w_ctrl.total_segment_bytes();
    drop(w_ctrl);
    let mut w_ctrl = WalWriter::open_or_create(
        &dir_ctrl,
        [16; 16],
        1,
        WalConfig { budget_bytes: exact_before_resize, ..hc_cfg },
        reg,
    )
    .unwrap();
    assert_eq!(w_ctrl.segment_count(), 2);
    let hint = w_ctrl.record_resize(4, GridSize::new(100, 40).unwrap(), CellPx { width: 8, height: 16 }).unwrap();
    assert_eq!(hint, RolloverHint::Continue);
    assert_eq!(w_ctrl.segment_count(), 1, "record_resize pushing past budget must evict closed segment immediately");
}

#[test]
fn audit11_wal_truncated_blob_overwrite_nonblocking_registry_and_keyframe_degrade() {
    let tmp = tempdir().unwrap();
    let reg = RecordingRegistry::new();

    // 1. Overwriting a pre-existing truncated blob of the same `(hash, encoding)` enforces
    //    `live_blob_cap()` and updates `blob_bytes` to the true replacement file size.
    let dir = tmp.path().join("rec-trunc-blob");
    let cfg = WalConfig {
        segment_target_bytes: 4096,
        budget_bytes: 32 * 1024, // live_blob_cap = 16 KiB
        max_backlog_bytes: 1 << 20,
        max_non_ground_bytes: 1 << 20,
    };
    let full_small = numbered_blob(7, 4096);
    let small_hash = hash_blob(&full_small);
    let full_too_big = numbered_blob(8, 20 * 1024); // > 16 KiB live_blob_cap
    let big_hash = hash_blob(&full_too_big);
    let full_shrink = numbered_blob(9, 4096);
    let shrink_hash = hash_blob(&full_shrink);
    let other_live = numbered_blob(10, 10 * 1024);
    let other_hash = hash_blob(&other_live);

    // Seed seg 1 (closed, holding `shrink_hash` + `big_hash`) and seg 2 (active, holding
    // `small_hash` + `other_hash`) so all 4 hashes stay retained on reopen.
    let mut w_seed =
        WalWriter::open_or_create(&dir, [21; 16], 1, WalConfig { budget_bytes: 1 << 20, ..cfg }, reg.clone()).unwrap();
    w_seed.start_segment_with_keyframe(1, &sample_keyframe(Some(shrink_hash), Some(big_hash), None)).unwrap();
    w_seed.start_segment_with_keyframe(2, &sample_keyframe(Some(small_hash), Some(other_hash), None)).unwrap();
    drop(w_seed);

    fs::create_dir_all(dir.join("blobs")).unwrap();
    // Plant a 32-byte ZstdRgba sibling + 1-byte truncated Png stub for `small_hash`, 10 KiB for
    // `other_hash`, 1-byte stub for `big_hash`, and a 12 KiB corrupt oversized stub for `shrink_hash`.
    fs::write(dir.join("blobs").join(blob_filename(small_hash, ImageEncoding::ZstdRgba)), [0u8; 32]).unwrap();
    fs::write(dir.join("blobs").join(blob_filename(small_hash, ImageEncoding::Png)), b"x").unwrap();
    fs::write(dir.join("blobs").join(blob_filename(other_hash, ImageEncoding::Png)), &other_live).unwrap();
    fs::write(dir.join("blobs").join(blob_filename(big_hash, ImageEncoding::Png)), b"y").unwrap();
    fs::write(dir.join("blobs").join(blob_filename(shrink_hash, ImageEncoding::Png)), vec![0u8; 12 * 1024]).unwrap();

    // Budget 32 KiB (live_blob_cap = 16 KiB): seg 1 + seg 2 + 22.03 KiB blobs all fit without eviction.
    let mut w = WalWriter::open_or_create(&dir, [21; 16], 1, cfg, reg.clone()).unwrap();
    let expected_init = 32 + 1 + 10 * 1024 + 1 + 12 * 1024;
    assert_eq!(w.blob_bytes(), expected_init);
    // Refused because 20 KiB > 16 KiB live_blob_cap even though a 1-byte stub exists on disk.
    assert!(matches!(
        w.write_blob(ImageEncoding::Png, &full_too_big),
        Err(WalError::LimitExceeded(crate::writer::LIVE_BLOB_REFUSAL))
    ));
    assert_eq!(w.blob_bytes(), expected_init);
    // Shrinking the 12 KiB corrupt stub for `shrink_hash` down to 4 KiB while `other_hash` (10 KiB)
    // is already live MUST succeed: projected unevictable = 10 KiB + 33 + 4 KiB <= 16 KiB
    // (whereas clamping `len - old_len` to 0 would falsely compute 10 + 12 = 22 KiB > 16 KiB).
    assert_eq!(w.write_blob(ImageEncoding::Png, &full_shrink).unwrap(), shrink_hash);
    assert_eq!(w.blob_bytes(), 32 + 1 + 10 * 1024 + 1 + 4096);
    // Replacing the 1-byte Png stub for `small_hash` (with 32-byte ZstdRgba sibling already present)
    // updates ONLY the Png entry: drop `other_hash` from active first so `small_hash` (4 KiB) fits.
    w.start_segment_with_keyframe(3, &sample_keyframe(Some(small_hash), None, None)).unwrap();
    w.retain_live_blobs(&HashSet::new());
    let before_small = w.blob_bytes();
    assert_eq!(w.write_blob(ImageEncoding::Png, &full_small).unwrap(), small_hash);
    assert_eq!(w.blob_bytes(), before_small - 1 + 4096);
    // Identical rewrite leaves `blob_bytes` unchanged (and preserves sibling encoding's size).
    assert_eq!(w.write_blob(ImageEncoding::Png, &full_small).unwrap(), small_hash);
    assert_eq!(w.blob_bytes(), before_small - 1 + 4096);
    drop(w);

    // 2. `try_mutate_if_unpinned` drops the global registry mutex before running `mutate`, so an
    //    unrelated directory's `claim_writer` and `discover_and_pin` succeed concurrently while a
    //    segment mutation is blocked in disk I/O, while readers/mutators on the SAME segment are
    //    bounded by timeout / excluded cleanly.
    let dir_a = tmp.path().join("rec-a");
    let dir_b = tmp.path().join("rec-b");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    let seg1_path = dir_a.join("seg-000001.wal");
    fs::write(&seg1_path, b"stub").unwrap();
    let canon_a = fs::canonicalize(&dir_a).unwrap();
    let entered = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let release = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    let entered_bg = std::sync::Arc::clone(&entered);
    let release_bg = std::sync::Arc::clone(&release);
    let reg_bg = reg.clone();
    let canon_a_bg = canon_a.clone();
    let mutator = std::thread::spawn(move || {
        reg_bg
            .try_mutate_if_unpinned(&canon_a_bg, 1, || {
                *entered_bg.0.lock().unwrap() = true;
                entered_bg.1.notify_all();
                let mut g = release_bg.0.lock().unwrap();
                while !*g {
                    g = release_bg.1.wait(g).unwrap();
                }
                Ok(())
            })
            .unwrap()
    });
    {
        let mut g = entered.0.lock().unwrap();
        while !*g {
            g = entered.1.wait(g).unwrap();
        }
    }
    // Unrelated dir B is NOT blocked while dir A is mid-mutation.
    let claim_b = reg.claim_writer(&dir_b).expect("unrelated session must not block on dir A mutation");
    drop(claim_b);
    assert!(reg.discover_and_pin(&dir_b).is_ok(), "unrelated discovery must not block on dir A mutation");
    // Same-segment concurrent mutation is rejected immediately (`Ok(None)`), and both
    // `discover_and_pin_with_timeout` and `pin_if_present_with_timeout` bound waiting cleanly.
    assert_eq!(reg.try_mutate_if_unpinned(&canon_a, 1, || Ok(())).unwrap(), None);
    assert!(matches!(reg.discover_and_pin_with_timeout(&dir_a, Duration::from_millis(10)), Err(WalError::Timeout)));
    assert!(matches!(
        reg.pin_if_present_with_timeout(&canon_a, 1, &seg1_path, Duration::from_millis(10)),
        Err(WalError::Timeout)
    ));
    // Release `mutator` while `pin_if_present_with_timeout` is waiting on the condvar (exercises
    // the wake path and kills `+ -> -` deadline mutation).
    let releaser = {
        let release_t = std::sync::Arc::clone(&release);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(25));
            *release_t.0.lock().unwrap() = true;
            release_t.1.notify_all();
        })
    };
    let pinned_after_wait = reg
        .pin_if_present_with_timeout(&canon_a, 1, &seg1_path, Duration::from_secs(2))
        .expect("pin_if_present_with_timeout must wake and succeed when mutation finishes")
        .expect("segment file exists");
    drop(pinned_after_wait);
    releaser.join().unwrap();
    assert_eq!(mutator.join().unwrap(), Some(()));
    assert!(reg.discover_and_pin(&dir_a).is_ok());
    assert!(reg.pin_if_present(&canon_a, 1, &seg1_path).unwrap().is_some());

    // 3. `VisualKeyframe::validate_bounds` rejects `palette.len() > MAX_PALETTE_OVERRIDES`,
    //    standalone palette-only `degrade_to_limits` returns `true` and clamps, and alt-screen
    //    off-screen `primary_rows` trim before dropping `EngineCheckpoint`.
    let mut palette_only = sample_keyframe(None, None, None);
    palette_only.visual.palette.palette = (0..=apack_proto::MAX_PALETTE_OVERRIDES)
        .map(|i| ((i % 256) as u8, apack_proto::types::Rgb([1, 2, 3])))
        .collect();
    let mut reject_buf = Vec::new();
    let reject_err = encode_framed_record(1, &WalRecord::Keyframe(Box::new(palette_only.clone())), &mut reject_buf)
        .expect_err("un-degraded oversized palette must fail validate_bounds");
    assert!(matches!(reject_err, WalError::LimitExceeded("visual palette overrides")), "got: {reject_err:?}");
    assert!(palette_only.degrade_to_limits(1 << 24, 1 << 24), "palette-only pre-clamp must report degraded=true");
    assert_eq!(palette_only.visual.palette.palette.len(), apack_proto::MAX_PALETTE_OVERRIDES);
    let mut kf = sample_keyframe(None, None, None);
    kf.visual.active_alt_screen = true;
    kf.visual.palette.palette = (0..300u16).map(|i| ((i % 256) as u8, apack_proto::types::Rgb([1, 2, 3]))).collect();
    kf.visual.primary_rows = (0..200u64)
        .map(|i| {
            let text = format!("history-row-{i:04}-{}", "abcdefghij".repeat(6));
            let len = text.len() as u16;
            PackedRow {
                line: i,
                flags: 0,
                text,
                runs: vec![PackedRun {
                    col_start: 0,
                    col_len: len,
                    byte_offset: 0,
                    byte_len: u32::from(len),
                    style_idx: 0,
                    link_idx: 0,
                    flags: 0,
                }],
                styles: vec![PackedStyle::default()],
                links: vec![String::new()],
                pieces: Vec::new(),
            }
        })
        .collect();
    kf.engine =
        Some(EngineCheckpoint { engine_abi_hash: [0x11; 32], snapshot_bytes: vec![0x5Au8; 512], blobs: Vec::new() });
    // Budget comfortably fits the 24-row primary viewport + 512B EngineCheckpoint, but NOT 200 history rows.
    let degraded = kf.degrade_to_limits(32 * 1024, 2500);
    assert!(degraded);
    assert!(kf.visual.palette.palette.len() <= apack_proto::MAX_PALETTE_OVERRIDES);
    assert!(kf.engine.is_some(), "off-screen primary_rows must trim before discarding EngineCheckpoint on alt-screen");
    let mut framed = Vec::new();
    encode_framed_record(1, &WalRecord::Keyframe(Box::new(kf)), &mut framed).expect("degraded keyframe must encode");
    let scan = scan_segment(&framed);
    assert!(!scan.had_torn_tail && scan.records.len() == 1);
    let WalRecord::Keyframe(decoded) = &scan.records[0].record else {
        panic!("expected keyframe record");
    };
    assert_eq!(decoded.visual.palette.palette.len(), apack_proto::MAX_PALETTE_OVERRIDES);
}

#[test]
fn audit12_wal_visibility_first_degrade_styles_accounting_blob_self_heal_and_pre_segment_worker() {
    use crate::blobs::{blob_filename, hash_blob, read_blob, write_blob};

    // 1. Visibility-first `degrade_to_limits`: when `!active_alt_screen`, inactive `alt_rows`
    //    must be dropped BEFORE visible `primary_rows`.
    let make_dense_row = |line: u64, tag: &str| {
        let text = format!("{tag}-{line:04}-{}", "abcdefghij".repeat(4));
        let len = text.len() as u16;
        PackedRow {
            line,
            flags: 0,
            text,
            runs: vec![PackedRun {
                col_start: 0,
                col_len: len,
                byte_offset: 0,
                byte_len: u32::from(len),
                style_idx: 0,
                link_idx: 0,
                flags: 0,
            }],
            styles: vec![PackedStyle::default()],
            links: vec![String::new()],
            pieces: Vec::new(),
        }
    };
    let mut kf = sample_keyframe(None, None, None);
    kf.visual.active_alt_screen = false;
    kf.visual.primary_rows = (0..10u64).map(|i| make_dense_row(i, "pri")).collect();
    kf.visual.alt_rows = (0..20u64).map(|i| make_dense_row(i, "alt")).collect();
    // Estimate exact size of primary-only keyframe so budget fits primary_rows + overhead, not alt_rows.
    let mut pri_only = kf.clone();
    pri_only.visual.alt_rows.clear();
    let pri_raw = pri_only.encode_uncompressed().len();
    assert!(kf.degrade_to_limits(pri_raw + 64, pri_raw + 128));
    assert!(kf.visual.alt_rows.len() < 20, "inactive alt_rows must be trimmed first");
    assert_eq!(kf.visual.primary_rows.len(), 10, "visible primary_rows must remain intact");

    // 2. `estimated_memory_bytes` accounts for `row.styles` (16 B/entry).
    let base_mem = pri_only.estimated_memory_bytes();
    pri_only.visual.primary_rows[0].styles.resize(101, PackedStyle::default());
    let after_mem = pri_only.estimated_memory_bytes();
    assert_eq!(after_mem - base_mem, 100 * 16, "estimated_memory_bytes must account for row.styles");

    // 3. `write_blob` deduplicates an intact file in-place (preserving inode) AND self-heals a
    //    same-length corrupted blob file on disk instead of trusting `meta.len()`.
    let tmp = tempdir().unwrap();
    let data = b"authentic-png-blob-payload-1234";
    let hash = write_blob(tmp.path(), ImageEncoding::Png, data).expect("write initial blob");
    let blob_path = tmp.path().join("blobs").join(blob_filename(hash, ImageEncoding::Png));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let ino_before = std::fs::metadata(&blob_path).unwrap().ino();
        write_blob(tmp.path(), ImageEncoding::Png, data).expect("intact dedup must keep existing file");
        assert_eq!(std::fs::metadata(&blob_path).unwrap().ino(), ino_before, "intact blob rewrite must dedup in place");
    }
    std::fs::write(&blob_path, vec![0xFFu8; data.len()]).expect("corrupt blob with same length");
    assert!(matches!(read_blob(tmp.path(), hash, ImageEncoding::Png), Err(WalError::CorruptBlob)));
    write_blob(tmp.path(), ImageEncoding::Png, data).expect("rewrite must detect hash mismatch and heal");
    assert_eq!(read_blob(tmp.path(), hash, ImageEncoding::Png).unwrap(), data);

    // 3b. `clamp_to_structural_bounds` repairs invalid `PackedRow` flags/tables and strips aggregate links > MAX_TOTAL_PACKED_LINKS.
    let mut bad_row_kf = sample_keyframe(None, None, None);
    bad_row_kf.visual.primary_rows = vec![PackedRow {
        line: 0,
        flags: 0xFF,
        text: "ok".to_owned(),
        runs: vec![],
        styles: vec![],
        links: vec![],
        pieces: vec![],
    }];
    assert!(bad_row_kf.degrade_to_limits(1 << 24, 1 << 24), "invalid row must report degraded=true");
    assert_eq!(bad_row_kf.visual.primary_rows[0].flags, PackedRow::FLAG_WRAPPED | PackedRow::FLAG_PROMPT);
    let mut many_links_kf = sample_keyframe(None, None, None);
    let mut row_links = Vec::with_capacity(1_024);
    row_links.push(String::new());
    for _ in 1..1_024 {
        row_links.push("a".to_owned());
    }
    many_links_kf.visual.primary_rows = (0..65u64)
        .map(|i| PackedRow {
            line: i,
            flags: 0,
            text: String::new(),
            runs: vec![],
            styles: vec![],
            links: row_links.clone(),
            pieces: vec![],
        })
        .collect();
    assert!(many_links_kf.degrade_to_limits(1 << 24, 1 << 24));
    assert_eq!(
        many_links_kf.visual.primary_rows.len(),
        65,
        "clamp_to_structural_bounds must strip excess links without dropping rows"
    );
    let remaining_links_total: usize = many_links_kf.visual.primary_rows.iter().map(|r| r.links.len()).sum();
    assert!(remaining_links_total <= apack_proto::MAX_TOTAL_PACKED_LINKS);

    // 4. `WalWorker` pre-segment `Output`/`Resize`/`Marks` do not poison `sticky_error` (arms rollover instead),
    //    and `filter_segment_blobs` records dropped blobs into `refused_live_blobs`.
    let rec_dir = tmp.path().join("worker_rec");
    let reg = RecordingRegistry::new();
    let cfg = WalConfig { budget_bytes: 32, ..WalConfig::default() };
    let writer = WalWriter::open_or_create(&rec_dir, [9; 16], 1, cfg, reg).unwrap();
    let handle = WalWorker::spawn(writer).unwrap();
    let _ = handle.write_output(2, b"early-output".to_vec(), true);
    let _ = handle.write_resize(3, GridSize::new(80, 24).unwrap(), CellPx::default());
    let _ = handle.write_marks(4, None, 1);
    handle.flush_barrier().expect("pre-segment Output/Resize/Marks must not fail WalWorker");
    assert!(!handle.is_failed());
    assert!(handle.take_rollover_needed(), "pre-segment records must arm rollover_needed");

    let b1 = vec![1u8; 12];
    let b2 = vec![2u8; 12];
    let h2 = hash_blob(&b2);
    assert!(handle.start_segment_with_blobs(
        5,
        sample_keyframe(None, None, None),
        vec![(ImageEncoding::Png, b1), (ImageEncoding::Png, b2)],
    ));
    let refused = handle.take_refused_live_blobs();
    match refused {
        crate::RefusedLiveBlobs::Hashes(hashes) => {
            assert!(
                hashes.contains(&h2),
                "blob dropped by filter_segment_blobs must be reported in refused_live_blobs"
            );
        }
        other => panic!("expected Hashes, got {other:?}"),
    }
    handle.shutdown().unwrap();
}

#[test]
fn audit13_trailing_slash_dot_symlink_bypass_and_bad_meta_no_stray_lock() {
    let tmp = tempdir().unwrap();
    let reg = RecordingRegistry::new();

    // 1. `normalize_dir_path` rejects empty and `..` traversal paths.
    assert!(matches!(
        WalWriter::open_or_create("", [1; 16], 1, WalConfig::default(), reg.clone()),
        Err(WalError::InvalidFormat(_))
    ));
    assert!(matches!(
        WalWriter::open_or_create(tmp.path().join("a/../b"), [1; 16], 1, WalConfig::default(), reg.clone()),
        Err(WalError::InvalidFormat(_))
    ));
    assert!(matches!(WalReader::open(tmp.path().join("a/../b"), &reg), Err(WalError::InvalidFormat(_))));

    // 2. Trailing `/` or `/.` on a symlinked directory must STILL fail with SymlinkRefused.
    #[cfg(unix)]
    {
        let target = tmp.path().join("real_rec");
        let w = WalWriter::open_or_create(&target, [2; 16], 10, WalConfig::default(), reg.clone()).unwrap();
        drop(w);
        let sym = tmp.path().join("sym_rec");
        std::os::unix::fs::symlink(&target, &sym).unwrap();
        let sym_str = sym.to_str().unwrap();
        for variant in [format!("{sym_str}/"), format!("{sym_str}///"), format!("{sym_str}/."), format!("{sym_str}/./")]
        {
            assert!(
                matches!(
                    WalWriter::open_or_create(&variant, [2; 16], 10, WalConfig::default(), reg.clone()),
                    Err(WalError::SymlinkRefused)
                ),
                "WalWriter must refuse symlink with trailing slash/dot: {variant}"
            );
            assert!(
                matches!(WalReader::open(&variant, &reg), Err(WalError::SymlinkRefused)),
                "WalReader must refuse symlink with trailing slash/dot: {variant}"
            );
            assert!(
                matches!(read_meta(Path::new(&variant)), Err(WalError::SymlinkRefused)),
                "read_meta must refuse symlink with trailing slash/dot: {variant}"
            );
            assert!(
                sync_dir(Path::new(&variant)).is_err(),
                "sync_dir must refuse symlink with trailing slash/dot: {variant}"
            );
        }
    }

    // 3. Invalid/hostile `meta.apkm` (wrong bytes, directory, or symlink) must fail BEFORE
    //    creating `<dir>/.lock`.
    let bad_file_dir = tmp.path().join("bad_meta_file");
    crate::safe_fs::create_private_dir(&bad_file_dir).unwrap();
    fs::write(bad_file_dir.join(META_FILENAME), b"not a wal metadata file").unwrap();
    assert!(WalWriter::open_or_create(&bad_file_dir, [3; 16], 1, WalConfig::default(), reg.clone()).is_err());
    assert!(!bad_file_dir.join(".lock").exists(), "must not write .lock into rejected dir with invalid meta.apkm");

    let bad_dir_meta = tmp.path().join("bad_meta_subdir");
    crate::safe_fs::create_private_dir(&bad_dir_meta).unwrap();
    crate::safe_fs::create_private_dir(&bad_dir_meta.join(META_FILENAME)).unwrap();
    assert!(WalWriter::open_or_create(&bad_dir_meta, [4; 16], 1, WalConfig::default(), reg.clone()).is_err());
    assert!(!bad_dir_meta.join(".lock").exists(), "must not write .lock into rejected dir with meta.apkm subdirectory");

    #[cfg(unix)]
    {
        let bad_sym_meta = tmp.path().join("bad_meta_symlink");
        crate::safe_fs::create_private_dir(&bad_sym_meta).unwrap();
        let target_meta = tmp.path().join("outside_meta");
        fs::write(&target_meta, b"x").unwrap();
        std::os::unix::fs::symlink(&target_meta, bad_sym_meta.join(META_FILENAME)).unwrap();
        assert!(matches!(
            WalWriter::open_or_create(&bad_sym_meta, [5; 16], 1, WalConfig::default(), reg.clone()),
            Err(WalError::SymlinkRefused)
        ));
        assert!(!bad_sym_meta.join(".lock").exists(), "must not write .lock into rejected dir with symlink meta.apkm");
    }
}

#[test]
fn audit14_dir_lock_drop_unlocks_while_duplicated_fd_remains_open() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("lock_unlock");
    crate::safe_fs::create_private_dir(&dir).unwrap();

    let lock1 = crate::directory::lock_recording_dir(&dir).expect("initial dir lock");
    // Simulate a forked child mid-`exec` retaining a reference to the same open file description.
    let dup = lock1._file.try_clone().expect("duplicate lock fd");

    assert!(
        matches!(crate::directory::lock_recording_dir(&dir), Err(WalError::AlreadyClaimed)),
        "second lock must fail while DirLock is held"
    );

    // Dropping `DirLock` must explicitly unlock the open file description so a new open succeeds
    // even while `dup` is still alive.
    drop(lock1);
    let lock2 = crate::directory::lock_recording_dir(&dir)
        .expect("DirLock::drop must unlock even while a duplicated fd stays open");
    drop(dup);
    drop(lock2);
}

/// Freeze the worker at its first notification so the test controls exactly which commands
/// are still queued. Later wakes never block. The timeout only guards against a stuck test.
fn pause_at_first_rollover(
    writer: WalWriter,
) -> (WalHandle, std::sync::mpsc::Receiver<()>, std::sync::mpsc::Sender<()>) {
    let (wake, received) = std::sync::mpsc::channel();
    let (resume, paused) = std::sync::mpsc::channel();
    let first = std::sync::Once::new();
    let handle = WalWorker::spawn_with_wake(writer, move || {
        wake.send(()).unwrap();
        first.call_once(|| paused.recv_timeout(Duration::from_secs(10)).unwrap());
    })
    .unwrap();
    (handle, received, resume)
}

#[test]
fn worker_queued_non_ground_cap_keeps_the_same_bytes_as_drained_writes() {
    let run = |drain: bool| {
        let dir = tempdir().unwrap();
        let reg = RecordingRegistry::new();
        let cfg = WalConfig { max_non_ground_bytes: 9, ..WalConfig::default() };
        let writer = WalWriter::open_or_create(dir.path(), [6; 16], 100, cfg, reg.clone()).unwrap();
        let (h, wakes, resume) = pause_at_first_rollover(writer);
        // No segment yet. Park the worker before it can drain either same-time write.
        assert!(h.write_output(100, vec![0], true));
        wakes.recv_timeout(Duration::from_secs(10)).unwrap();
        assert!(h.start_segment(101, sample_keyframe(None, None, None)));
        assert!(!h.rollover_needed(), "admission clears the hint before the worker can drain");
        assert!(h.write_output_atomic(102, vec![(b"\x1b]0;".to_vec(), false)]));
        // Finishes one escape, prints "ok" and opens another. Exactly at the cap.
        assert!(h.write_output(103, b"\x07ok\x1b]".to_vec(), false));
        if drain {
            resume.send(()).unwrap();
            h.flush_barrier().unwrap();
        }
        assert!(h.write_output(103, b"abc".to_vec(), false));
        assert!(h.write_output(104, b"\x07done".to_vec(), true));
        if !drain {
            resume.send(()).unwrap();
        }
        assert!(h.seal());
        h.shutdown().unwrap();
        WalReader::open(dir.path(), &reg).unwrap().latest_segment_records().unwrap().unwrap().tail_records
    };
    let drained = run(true);
    assert_eq!(drained[1].record, WalRecord::Output(b"\x07ok\x1b]".to_vec()));
    assert_eq!(drained[2].record, WalRecord::Gap { dropped_bytes: 3, reason: GapReason::NonGroundCap });
    assert_eq!(run(false), drained);
}

/// A keyframe holding `len` checkpoint bytes that zlib cannot shrink.
fn incompressible_keyframe(len: usize) -> Keyframe {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let bytes = (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect();
    let mut keyframe = sample_keyframe(None, None, None);
    keyframe.engine = Some(EngineCheckpoint { engine_abi_hash: [7; 32], snapshot_bytes: bytes, blobs: Vec::new() });
    keyframe
}

#[test]
fn a_keyframe_over_the_target_waits_for_as_much_output_as_it_holds() {
    let dir = tempdir().unwrap();
    let reg = RecordingRegistry::new();
    let cfg = WalConfig { segment_target_bytes: MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
    assert_eq!(cfg.rollover_bytes(MIN_SEGMENT_TARGET_BYTES / 2), MIN_SEGMENT_TARGET_BYTES);
    assert_eq!(cfg.rollover_bytes(MIN_SEGMENT_TARGET_BYTES / 2 + 1), MIN_SEGMENT_TARGET_BYTES + 2);
    // Within the file cap for the largest keyframe there can be.
    let largest = (RECORD_HEADER_LEN + MAX_RECORD_PAYLOAD + RECORD_TRAILER_LEN) as u64;
    assert!(WalConfig::default().rollover_bytes(largest) < MAX_SEGMENT_FILE_BYTES);

    let mut writer = WalWriter::open_or_create(dir.path(), [6; 16], 100, cfg, reg.clone()).unwrap();
    writer.start_segment_with_keyframe(100, &incompressible_keyframe(20_000)).unwrap();
    let keyframe = writer.total_segment_bytes();
    assert!(keyframe > 20_000);
    let framing = (RECORD_HEADER_LEN + RECORD_TRAILER_LEN) as u64;

    let short = vec![b'o'; usize::try_from(keyframe - 2 * framing - 2).unwrap()];
    assert_eq!(writer.record_output(101, &short, true).unwrap(), RolloverHint::Continue);
    assert_eq!(writer.total_segment_bytes(), 2 * keyframe - framing - 2);
    drop(writer);

    // Picked up again, it is spaced by the keyframe it already holds.
    let mut writer = WalWriter::open_or_create(dir.path(), [6; 16], 100, cfg, reg).unwrap();
    assert_eq!(writer.record_output(102, b"o", true).unwrap(), RolloverHint::Continue);
    assert_eq!(writer.total_segment_bytes(), 2 * keyframe - 1);
    assert_eq!(writer.record_output(103, b"o", false).unwrap(), RolloverHint::Continue, "not off ground");
    assert_eq!(writer.record_output(104, b"o", true).unwrap(), RolloverHint::NeedKeyframe);
}

#[test]
fn a_keyframe_over_two_megabytes_does_not_evict_the_history_before_it() {
    let dir = tempdir().unwrap();
    let mut writer =
        WalWriter::open_or_create(dir.path(), [6; 16], 100, WalConfig::default(), RecordingRegistry::new()).unwrap();
    for at in 0..10 {
        writer.start_segment_with_keyframe(100 + at, &sample_keyframe(None, None, None)).unwrap();
        writer.record_output(100 + at, b"history", true).unwrap();
    }
    let big = incompressible_keyframe(3 << 20);
    writer.start_segment_with_keyframe(200, &big).unwrap();
    for at in 0..20 {
        if writer.record_output(201 + at, b"x", true).unwrap() == RolloverHint::NeedKeyframe {
            writer.start_segment_with_keyframe(201 + at, &big).unwrap();
        }
    }
    assert_eq!(writer.segment_count(), 11, "every byte of output asked for another keyframe");
    assert!(dir.path().join("seg-000001.apks").exists());
}

#[test]
fn worker_queued_keyframes_cover_only_the_backlog_before_them() {
    let dir = tempdir().unwrap();
    let reg = RecordingRegistry::new();
    let cfg = WalConfig { segment_target_bytes: MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
    let writer = WalWriter::open_or_create(dir.path(), [6; 16], 100, cfg, reg.clone()).unwrap();
    let (h, wakes, resume) = pause_at_first_rollover(writer);
    let kf = sample_keyframe(None, None, None);
    assert!(h.start_segment(100, kf.clone()));
    assert!(h.write_output(101, vec![0; 4096], true));
    wakes.recv_timeout(Duration::from_secs(10)).unwrap();
    // A shard sees the request while older writes are still ahead of its response.
    assert!(h.write_output(102, vec![0; 4096], true));
    assert!(h.take_rollover_needed());
    assert!(h.start_segment(103, kf.clone()));
    assert!(h.write_output(104, vec![0; 4096], true));
    assert!(h.start_segment_on_close(105, kf));
    resume.send(()).unwrap();
    h.flush_barrier().unwrap();
    assert!(!h.rollover_needed());
    assert!(wakes.try_recv().is_err(), "a queued keyframe already covers each earlier write");

    assert!(h.write_output(106, vec![0; 4096], true));
    h.flush_barrier().unwrap();
    assert!(h.take_rollover_needed());
    assert_eq!(wakes.try_iter().count(), 1);
    h.shutdown().unwrap();
}
