//! What a recording is on the disk, byte for byte, and what becomes of one laid out otherwise.

use apack_proto::types::UnknownReason;

use super::*;
use crate::format::{KEYFRAME_LAYOUT, TimedRecord};

/// [`full_keyframe`] as [`KEYFRAME_LAYOUT`] lays it out, in hexadecimal.
const KEYFRAME_GOLDEN: &str = include_str!("keyframe_layout.hex");

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    let digits: String = text.split_whitespace().collect();
    (0..digits.len()).step_by(2).map(|at| u8::from_str_radix(&digits[at..at + 2], 16).unwrap()).collect()
}

/// A keyframe with something in every field, and every kind of command outcome.
fn full_keyframe() -> Keyframe {
    let (on_primary, on_alt, elided) = (BlobHash([0xA1; 32]), BlobHash([0xA2; 32]), BlobHash([0xA3; 32]));
    let mut keyframe = sample_keyframe(Some(on_alt), Some(on_alt), Some([0xEE; 32]));
    let visual = &mut keyframe.visual;
    visual.active_alt_screen = true;
    visual.modes.alt_screen = true;
    visual.alt_rows = visual.primary_rows.clone();
    visual.alt_rows[0].line = 43;
    visual.palette.bg = Some(Rgb([1, 2, 3]));
    visual.primary_cursor =
        Some(CursorState { col: 7, row: 3, shape: CursorShape::Underline, blinking: false, hidden: true });
    visual.primary_images = visual.images.iter().map(|image| ImagePlacement { blob: on_primary, ..*image }).collect();
    let outcomes = [
        CommandOutcome::Running,
        CommandOutcome::Unknown(UnknownReason::Superseded),
        CommandOutcome::Claimed(Some(1)),
        CommandOutcome::Claimed(None),
    ];
    for outcome in outcomes {
        let last = visual.commands.last().unwrap();
        let next = CommandRecord { id: last.id + 1, outcome, ..last.clone() };
        visual.commands.push(next);
    }
    keyframe.engine.as_mut().unwrap().blobs = vec![elided];
    keyframe
}

fn framed(at_ms: u64, record: &WalRecord) -> Vec<u8> {
    let mut out = Vec::new();
    encode_framed_record(at_ms, record, &mut out).unwrap();
    out
}

#[test]
fn a_keyframe_keeps_its_layout() {
    let keyframe = full_keyframe();
    assert_eq!(
        hex(&keyframe.encode_uncompressed()),
        KEYFRAME_GOLDEN.split_whitespace().collect::<String>(),
        "keyframes are laid out differently now: recordings already on disk cannot be read any more. If that is \
         meant, put the bytes on the left in keyframe_layout.hex, and once a release has users, raise \
         KEYFRAME_LAYOUT too"
    );
    assert_eq!(unhex(KEYFRAME_GOLDEN)[..2], KEYFRAME_LAYOUT.to_le_bytes());
    let (read, _) = decode_one_record(&framed_payload(1, &unhex(KEYFRAME_GOLDEN))).unwrap();
    assert_eq!(read.record, WalRecord::Keyframe(Box::new(keyframe)));
}

#[test]
fn other_records_the_header_and_the_footer_keep_their_layout() {
    let size = GridSize::new(80, 24).unwrap();
    let records = [
        (WalRecord::Output(b"hi".to_vec()), "020000000100000000000000020000006869e792805c"),
        (
            WalRecord::Resize { size, cell_px: CellPx { width: 8, height: 16 } },
            "03000000010000000000000008000000500018000800100081851b01",
        ),
        (
            WalRecord::Marks { key: Some(sample_marks_key()), last_seq: 300 },
            "04000000010000000000000023000000013031323334353637383961626364656630313233343536373839616263646566ac0254989f79",
        ),
        (
            WalRecord::Gap { dropped_bytes: 300, reason: GapReason::NonGroundCap },
            "05000000010000000000000003000000ac0201f8d0d425",
        ),
        (
            WalRecord::Gap { dropped_bytes: 300, reason: GapReason::BacklogOverflow },
            "05000000010000000000000003000000ac02020c238436",
        ),
        (
            WalRecord::Gap { dropped_bytes: 300, reason: GapReason::DiskError },
            "05000000010000000000000003000000ac02030fa0efc4",
        ),
    ];
    for (record, golden) in records {
        assert_eq!(hex(&framed(1, &record)), golden, "{record:?}");
        let (read, _) = decode_one_record(&unhex(golden)).unwrap();
        assert_eq!(read, TimedRecord { at_ms: 1, record });
    }
    let meta = RecordingMeta::new(1, [7; 16]);
    assert_eq!(hex(&meta.encode()), "41504b5245430000010000000100000000000000070707070707070707070707070707074108fa7b");
    let footer =
        SegmentFooter { first_ms: 1, last_ms: 2, records_end_offset: 3, record_count: 4, records_sha256: [5; 32] };
    assert_eq!(
        hex(&footer.encode()),
        "41504b4654520000010000000000000002000000000000000300000000000000040000000505050505050505050505050505050505050505050505050505050505050505789f0a24"
    );
}

/// The record of `kind` holding `payload` as it is.
fn framed_payload(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 0, 0, 0];
    out.extend_from_slice(&100u64.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    let crc = crc32c(&out);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

#[test]
fn a_recording_of_another_layout_is_refused_and_left_as_it_is() {
    let keyframe = sample_keyframe(None, None, None).encode_uncompressed();
    let mut longer = keyframe.clone();
    longer.push(0);
    let mut newer = keyframe.clone();
    newer[..2].copy_from_slice(&(KEYFRAME_LAYOUT + 1).to_le_bytes());
    let whole = framed_payload(1, &keyframe);
    assert_eq!(scan_segment(&whole).records.len(), 1, "the frame itself is the one keyframes have");

    let unreadable = [
        ("a keyframe with a byte more", framed_payload(1, &longer)),
        ("a keyframe of another layout", framed_payload(1, &newer)),
        ("no keyframe first", framed_payload(2, b"output")),
        ("a kind of record not known here", [whole.clone(), framed_payload(9, b"new")].concat()),
    ];
    for (what, bytes) in unreadable {
        let scan = scan_segment(&bytes);
        assert!(scan.unsupported && scan.had_torn_tail, "{what}");
        let tmp = tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let open = || WalWriter::open_or_create(tmp.path(), [1; 16], 1, WalConfig::default(), registry.clone());
        drop(open().unwrap());
        let segment = tmp.path().join(segment_filename(1));
        fs::write(&segment, &bytes).unwrap();
        assert!(matches!(open().err(), Some(WalError::UnsupportedLayout)), "{what}");
        assert_eq!(fs::read(&segment).unwrap(), bytes, "{what}");
        let read = WalReader::open(tmp.path(), &registry).and_then(|reader| reader.latest_segment_records());
        if scan.records.is_empty() {
            assert!(matches!(read, Err(WalError::UnsupportedLayout)), "{what}");
        } else {
            assert!(read.unwrap().is_some(), "what comes before it can still be shown");
        }
    }
}

#[test]
fn a_sealed_segment_of_another_layout_says_so() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = WalWriter::open_or_create(tmp.path(), [1; 16], 1, WalConfig::default(), registry.clone()).unwrap();
    for at_ms in [200, 300] {
        writer.start_segment_with_keyframe(at_ms, &sample_keyframe(None, None, None)).unwrap();
    }
    writer.seal_active().unwrap();
    drop(writer);
    let mut records = framed_payload(1, &[&(KEYFRAME_LAYOUT + 1).to_le_bytes()[..], b"rest"].concat());
    let footer = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: records.len() as u64,
        record_count: 1,
        records_sha256: hash_segment_records(&records),
    };
    records.extend_from_slice(&footer.encode());
    fs::write(tmp.path().join(segment_filename(1)), &records).unwrap();

    let reader = WalReader::open(tmp.path(), &registry).unwrap();
    assert!(matches!(reader.records_for_moment(100), Err(WalError::UnsupportedLayout)));
    assert!(reader.records_for_moment(300).unwrap().is_some());
}

#[test]
fn a_record_cut_short_or_damaged_is_a_torn_tail_and_no_other_layout() {
    let whole = framed_payload(1, &sample_keyframe(None, None, None).encode_uncompressed());
    let mut damaged = framed_payload(9, b"new");
    damaged[RECORD_HEADER_LEN] ^= 1;
    let second_keyframe = [whole.clone(), whole.clone()].concat();
    for bytes in [whole[..whole.len() - 1].to_vec(), whole[..10].to_vec(), damaged, second_keyframe] {
        let scan = scan_segment(&bytes);
        assert!(scan.had_torn_tail && !scan.unsupported);
    }
}
