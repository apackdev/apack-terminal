//! What a recording does when the disk fails, a reader is in the way, or the clock is wrong.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::Instant;

use super::*;
use crate::directory::claim_recording_dir;
use crate::format::{MAX_SEGMENT_RECORDS, TimedRecord, hash_segment_records};
use crate::reader::index_segments;
use crate::writer::{
    DiskOp, MAX_RETRY_DELAY, MIN_RETRY_DELAY, RefusedLiveBlobs, Shared, Worker, WorkerCmd, next_retry_delay,
};

const LONG: Duration = Duration::from_secs(10);

fn writer_in(dir: &Path, config: WalConfig, registry: &RecordingRegistry) -> WalWriter {
    WalWriter::open_or_create(dir, [1; 16], 1, config, registry.clone()).unwrap()
}

fn keyframe() -> KeyframeV2 {
    sample_keyframe(None, None, None)
}

fn gap(dropped_bytes: u64, reason: GapReason) -> WalRecord {
    WalRecord::Gap { dropped_bytes, reason }
}

/// Every record of the recording in `dir`, keyframes left out, by segment.
fn tails(dir: &Path, registry: &RecordingRegistry) -> Vec<Vec<(u64, WalRecord)>> {
    let reader = WalReader::open(dir, registry).unwrap();
    let stamped = |tail: Vec<TimedRecord>| tail.into_iter().map(|timed| (timed.at_ms, timed.record)).collect();
    let segments = reader.segments().iter();
    segments.map(|s| stamped(reader.records_for_moment(s.last_ms).unwrap().unwrap().tail_records)).collect()
}

#[test]
fn a_recording_starts_again_once_the_disk_can_be_written() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let writer = writer_in(tmp.path(), WalConfig::default(), &registry);
    let faults = writer.faults.clone();
    let (wake, woken) = mpsc::channel();
    let handle = WalWorker::spawn_with_wake(writer, move || wake.send(()).unwrap()).unwrap();
    assert!(handle.start_segment(100, keyframe()));
    assert!(handle.write_output(110, b"kept".to_vec(), true));
    handle.flush_barrier().unwrap();
    assert!(!handle.is_failed() && !handle.waits_to_retry());

    faults.lock().unwrap().extend([DiskOp::Append, DiskOp::SyncKeyframe]);
    let failed_at = Instant::now();
    assert!(handle.write_output(120, b"lost".to_vec(), true));
    woken.recv_timeout(LONG).unwrap();
    assert!(handle.is_failed() && handle.waits_to_retry());
    assert_eq!(handle.take_refused_live_blobs(), RefusedLiveBlobs::Overflowed);
    assert!(handle.flush_barrier().is_err());
    // Output is counted as missing; what the next keyframe has anyway is let go.
    assert!(handle.write_output(130, b"lost too".to_vec(), true));
    assert!(handle.record_backlog_gap(135, 5));
    assert!(handle.write_resize(140, GridSize::new(90, 30).unwrap(), CellPx::default()));
    assert!(handle.write_blob(ImageEncoding::Png, b"image".to_vec()));
    assert!(!handle.can_accept_segment() && !handle.start_segment(140, keyframe()));

    // The worker asks for a keyframe when it is time to. This one cannot be written either.
    woken.recv_timeout(LONG).unwrap();
    assert!(failed_at.elapsed() >= MIN_RETRY_DELAY);
    assert!(handle.rollover_needed() && handle.is_failed() && !handle.waits_to_retry());
    assert_eq!(handle.take_refused_live_blobs(), RefusedLiveBlobs::Hashes(vec![hash_blob(b"image")]));
    assert!(handle.can_accept_segment() && handle.start_segment(150, keyframe()));
    assert!(handle.flush_barrier().is_err());
    assert!(handle.waits_to_retry());
    assert_eq!(handle.take_refused_live_blobs(), RefusedLiveBlobs::Overflowed);

    faults.lock().unwrap().clear();
    woken.recv_timeout(LONG).unwrap();
    assert!(failed_at.elapsed() >= MIN_RETRY_DELAY * 3, "the second wait is twice the first");
    assert!(handle.start_segment(160, keyframe()));
    woken.recv_timeout(LONG).unwrap();
    assert!(!handle.is_failed());
    assert!(handle.write_output(170, b"back".to_vec(), true));
    assert!(handle.seal());
    handle.shutdown().unwrap();

    // Half of the record that failed was in the file: it is cut off, and the gap comes in its place.
    let output = |bytes: &[u8]| WalRecord::Output(bytes.to_vec());
    let lost = [(150, gap(5, GapReason::BacklogOverflow)), (150, gap(12, GapReason::DiskError))];
    let before = [&[(110, output(b"kept"))][..], &lost].concat();
    assert_eq!(tails(tmp.path(), &registry), [before, vec![(170, output(b"back"))]]);
}

#[test]
fn waits_between_attempts_double_up_to_a_minute() {
    assert_eq!(next_retry_delay(None), MIN_RETRY_DELAY);
    assert_eq!(next_retry_delay(Some(MIN_RETRY_DELAY)), MIN_RETRY_DELAY * 2);
    assert_eq!(next_retry_delay(Some(Duration::from_secs(29))), Duration::from_secs(58));
    assert_eq!(next_retry_delay(Some(Duration::from_secs(31))), MAX_RETRY_DELAY);
    assert_eq!(next_retry_delay(Some(MAX_RETRY_DELAY)), MAX_RETRY_DELAY);
}

#[test]
fn what_is_missing_is_said_when_a_failed_recording_ends() {
    for seal in [false, true] {
        let tmp = tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let writer = writer_in(tmp.path(), WalConfig::default(), &registry);
        let faults = writer.faults.clone();
        let handle = WalWorker::spawn(writer).unwrap();
        assert!(handle.start_segment(100, keyframe()));
        handle.flush_barrier().unwrap();
        faults.lock().unwrap().push(DiskOp::Append);
        assert!(handle.write_output(120, b"lost".to_vec(), true));
        assert!(handle.flush_barrier().is_err());
        faults.lock().unwrap().clear();
        if seal {
            assert!(handle.seal());
        }
        drop(handle);
        assert_eq!(tails(tmp.path(), &registry), [vec![(120, gap(4, GapReason::DiskError))]]);
        assert_eq!(WalReader::open(tmp.path(), &registry).unwrap().segments()[0].sealed, seal);
    }
}

#[test]
fn a_failed_write_loses_only_what_it_did_not_write() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = writer_in(tmp.path(), WalConfig { max_non_ground_bytes: 2, ..WalConfig::default() }, &registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    let faults = writer.faults.clone();
    let failing = |writer: &mut WalWriter, write: &dyn Fn(&mut WalWriter) -> Result<RolloverHint, WalError>| {
        faults.lock().unwrap().push(DiskOp::Append);
        assert!(matches!(write(writer), Err(WalError::Io(_))));
        faults.lock().unwrap().clear();
    };
    failing(&mut writer, &|w| w.record_output(110, b"lost", true));
    failing(&mut writer, &|w| w.record_gap(120, 7, GapReason::BacklogOverflow));
    failing(&mut writer, &|w| w.record_output(130, b"and this", true));
    writer.record_output(140, b"kept", true).unwrap();
    // The gap of a run that got too long cannot be written when it ends.
    writer.record_output(150, b"abc", false).unwrap();
    failing(&mut writer, &|w| w.record_output(160, b"d", true));
    writer.seal_active().unwrap();
    drop(writer);

    assert_eq!(
        tails(tmp.path(), &registry),
        [vec![
            (130, gap(7, GapReason::BacklogOverflow)),
            (130, gap(12, GapReason::DiskError)),
            (140, WalRecord::Output(b"kept".to_vec())),
            (160, gap(3, GapReason::NonGroundCap)),
            (160, gap(1, GapReason::DiskError)),
        ]]
    );
}

/// A writer in `dir` whose disk failed after the first of two records of output, 5 bytes short.
fn writer_that_failed_halfway(dir: &Path, registry: &RecordingRegistry) -> WalWriter {
    let mut writer = writer_in(dir, WalConfig::default(), registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    writer.faults.lock().unwrap().push(DiskOp::AppendAfter(2));
    let output = vec![b'x'; MAX_RECORD_PAYLOAD + 5];
    assert!(matches!(writer.record_output(110, &output, true), Err(WalError::Io(_))));
    writer.faults.lock().unwrap().clear();
    writer
}

#[test]
fn what_was_written_of_output_that_fails_halfway_is_not_missing() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    writer_that_failed_halfway(tmp.path(), &registry).seal_active().unwrap();
    assert_eq!(tails(tmp.path(), &registry)[0][1..], [(110, gap(5, GapReason::DiskError))]);
}

#[test]
fn what_was_written_of_output_that_fails_halfway_is_kept_by_a_writer_that_goes() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    drop(writer_that_failed_halfway(tmp.path(), &registry));
    drop(writer_in(tmp.path(), WalConfig::default(), &registry));
    assert_eq!(tails(tmp.path(), &registry)[0].len(), 1, "the writer was dropped before it could say what is missing");
}

#[test]
fn a_keyframe_asked_for_before_the_disk_failed_is_not_wanted_any_more() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let writer = writer_in(
        tmp.path(),
        WalConfig { segment_target_bytes: MIN_SEGMENT_TARGET_BYTES, ..Default::default() },
        &registry,
    );
    let faults = writer.faults.clone();
    let handle = WalWorker::spawn(writer).unwrap();
    assert!(handle.start_segment(100, keyframe()));
    assert!(handle.write_blob(ImageEncoding::Png, b"image".to_vec()));
    assert!(handle.write_output(110, vec![b'x'; 2 * MIN_SEGMENT_TARGET_BYTES as usize], true));
    handle.flush_barrier().unwrap();
    assert!(handle.rollover_needed());
    faults.lock().unwrap().push(DiskOp::Append);
    assert!(handle.write_output(120, b"lost".to_vec(), true));
    assert!(handle.flush_barrier().is_err());
    assert!(handle.waits_to_retry());

    // An image no longer on screen is deleted all the same: that may be what makes room again.
    let image = tmp.path().join("blobs").join(blob_filename(hash_blob(b"image"), ImageEncoding::Png));
    assert!(image.exists());
    assert!(handle.set_live_blobs([]));
    assert!(handle.flush_barrier().is_err());
    assert!(!image.exists() && handle.take_live_blob_headroom_freed());
}

/// What waits for the worker gets its answer when that dies, not when its own time is up.
#[test]
fn a_barrier_behind_a_worker_that_panics_is_let_go() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let (panic, may_panic) = mpsc::channel::<()>();
    let panicked = AtomicBool::new(false);
    let handle = WalWorker::spawn_with_wake(writer_in(tmp.path(), WalConfig::default(), &registry), move || {
        let _ = may_panic.recv();
        assert!(panicked.swap(true, Ordering::Relaxed), "the first wake panics");
    })
    .unwrap();
    assert!(handle.write_output(100, b"x".to_vec(), true));
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| handle.flush_barrier());
        std::thread::sleep(Duration::from_millis(50));
        assert!(!waiting.is_finished());
        drop(panic);
        assert!(matches!(waiting.join().unwrap(), Err(WalError::WorkerClosed)));
    });
}

#[test]
fn a_worker_that_panics_leaves_the_recording_failed_and_its_directory_free() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let (wake, woken) = mpsc::channel();
    let panicked = AtomicBool::new(false);
    let handle = WalWorker::spawn_with_wake(writer_in(tmp.path(), WalConfig::default(), &registry), move || {
        assert!(panicked.swap(true, Ordering::Relaxed), "the first wake panics");
        wake.send(()).unwrap();
    })
    .unwrap();
    // There is no segment yet, so the worker asks for a keyframe.
    assert!(handle.write_output(100, b"x".to_vec(), true));
    woken.recv_timeout(LONG).unwrap();
    assert!(handle.is_failed() && handle.waits_to_retry());
    assert!(!registry.is_claimed(tmp.path()));
    assert!(!handle.can_accept_segment() && !handle.start_segment_on_close(110, keyframe()));
    assert!(!handle.write_output(110, b"y".to_vec(), true) && !handle.seal());
    assert!(matches!(handle.flush_barrier(), Err(WalError::WorkerClosed)));
}

#[test]
fn a_worker_that_ends_as_asked_has_not_failed() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut handle = WalWorker::spawn(writer_in(tmp.path(), WalConfig::default(), &registry)).unwrap();
    handle.stop_thread();
    assert!(!handle.is_failed());
    assert!(!handle.write_output(110, b"y".to_vec(), true));
}

#[test]
fn a_worker_that_cannot_be_started_is_an_error_and_lets_go_of_the_directory() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let writer = writer_in(tmp.path(), WalConfig::default(), &registry);
    writer.faults.lock().unwrap().push(DiskOp::StartThread);
    assert!(matches!(WalWorker::spawn(writer).err(), Some(WalError::Io(_))));
    assert!(!registry.is_claimed(tmp.path()));
    drop(writer_in(tmp.path(), WalConfig::default(), &registry));
}

/// A writer over a budget of nothing: a segment goes as soon as the next one is written.
fn frugal_writer(dir: &Path, registry: &RecordingRegistry) -> WalWriter {
    writer_in(dir, WalConfig { budget_bytes: 1, ..WalConfig::default() }, registry)
}

#[test]
fn a_keyframe_is_on_the_disk_before_the_one_it_replaces_goes() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = frugal_writer(tmp.path(), &registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    writer.faults.lock().unwrap().push(DiskOp::SyncKeyframe);
    assert!(writer.start_segment_with_keyframe(200, &keyframe()).is_err());
    // Not even an image written now takes the only keyframe left.
    writer.write_blob(ImageEncoding::Png, b"").unwrap_err();
    assert_eq!(writer.evict_to_budget().evicted_segments, 0);
    assert_eq!(discover_segments(tmp.path()).unwrap().len(), 1, "nothing is left of the one that failed");
    assert_eq!(tails(tmp.path(), &registry).len(), 1);

    // Not even when that could not be deleted.
    fs::write(tmp.path().join(segment_filename(2)), b"left behind").unwrap();
    writer.faults.lock().unwrap().clear();
    assert_eq!(writer.start_segment_with_keyframe(300, &keyframe()).unwrap().evicted_segments, 1);
    drop(writer);
    let reader = WalReader::open(tmp.path(), &registry).unwrap();
    assert_eq!(reader.segments().iter().map(|s| (s.id, s.first_ms)).collect::<Vec<_>>(), [(2, 300)]);
}

/// The pictures a start carries are written before its keyframe. The history that has to go for them goes
/// only once that is on the disk, and a start that fails leaves neither them nor a gap in the history.
#[test]
fn history_goes_for_the_pictures_of_a_start_only_once_it_is_on_the_disk() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let config = WalConfig { budget_bytes: 100_000, ..WalConfig::default() };
    let mut writer = writer_in(tmp.path(), config, &registry);
    for at_ms in [100, 200, 300] {
        writer.start_segment_with_keyframe(at_ms, &keyframe()).unwrap();
        writer.record_output(at_ms, &[b'x'; 20_000], true).unwrap();
    }
    let picture = WalBlob::new(ImageEncoding::Png, vec![7; 45_000]).unwrap();
    let showing_it = sample_keyframe(Some(hash_blob(picture.bytes())), None, None);
    let start = |writer: &mut WalWriter, at_ms| {
        writer.start_segment_with_keyframe_and_blobs_capped(
            at_ms,
            &showing_it,
            std::slice::from_ref(&picture),
            crate::MAX_SEGMENT_FILE_BYTES,
        )
    };
    writer.faults.lock().unwrap().push(DiskOp::SyncKeyframe);
    for at_ms in [400, 500] {
        assert!(start(&mut writer, at_ms).is_err());
        let ids: Vec<u64> = discover_segments(tmp.path()).unwrap().iter().map(|(id, _)| *id).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!((writer.blob_bytes(), fs::read_dir(tmp.path().join("blobs")).unwrap().count()), (0, 0));
    }
    writer.faults.lock().unwrap().clear();
    let (report, refused) = start(&mut writer, 600).unwrap();
    assert_eq!((report.evicted_segments, refused.len(), writer.blob_bytes()), (1, 0, 45_000));
    assert_eq!(discover_segments(tmp.path()).unwrap().len(), 3);
}

/// The owner takes the blobs that are done and not refused for written.
#[test]
fn blobs_that_could_not_be_written_are_refused_before_they_are_done() {
    let tmp = tempdir().unwrap();
    let writer = writer_in(tmp.path(), WalConfig::default(), &RecordingRegistry::new());
    let shared = Shared::default();
    let mut worker = Worker { writer, shared: &shared, wake: &|| {}, down: None };
    let blob = || WalBlob::new(ImageEncoding::Png, b"image".to_vec()).unwrap();
    let start = |seq| WorkerCmd::StartSegment { seq, at_ms: 100, keyframe: Box::new(keyframe()), blobs: vec![blob()] };
    let done = || {
        let refused = std::mem::take(&mut shared.refused_live_blobs.lock().unwrap().overflowed);
        (shared.completed_blob_seq.load(Ordering::Acquire), refused)
    };
    worker.apply(start(1)).unwrap();
    worker.apply(WorkerCmd::Blob { seq: 2, blob: blob() }).unwrap();
    assert_eq!(done(), (2, false));
    worker.writer.faults.lock().unwrap().push(DiskOp::SyncKeyframe);
    worker.apply(start(3)).unwrap_err();
    assert_eq!(done(), (3, true));
    fs::remove_dir_all(tmp.path().join("blobs")).unwrap();
    fs::write(tmp.path().join("blobs"), b"in the way").unwrap();
    worker.apply(WorkerCmd::Blob { seq: 4, blob: blob() }).unwrap_err();
    assert_eq!(done(), (4, true));
}

/// A writer that recorded nothing takes the directory it created along when it closes. One waiting for that
/// directory creates it again, whenever it goes.
#[test]
fn a_directory_that_goes_with_its_last_writer_is_created_again() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let dir = tmp.path().join("rec");
    let last = registry.clone();
    fs::create_dir(&dir).unwrap();
    let claim = last.claim_writer(&dir).unwrap();
    claim.mark_finishing();
    let (created, claimed) = std::thread::scope(|scope| {
        scope.spawn(|| {
            std::thread::sleep(Duration::from_millis(100));
            fs::remove_dir(&dir).unwrap();
            drop(claim);
        });
        claim_recording_dir(&dir, || registry.claim_writer(&dir)).unwrap()
    });
    assert!(created && dir.is_dir());
    drop(claimed);

    let mut gone = false;
    let (created, claimed) = claim_recording_dir(&dir, || {
        if !std::mem::replace(&mut gone, true) {
            fs::remove_dir(&dir).unwrap();
        }
        registry.claim_writer(&dir)
    })
    .unwrap();
    assert!(created && dir.is_dir());
    drop(claimed);

    // Only for a directory that is gone is it claimed a second time.
    let mut claims = 0;
    let refused = claim_recording_dir(&dir, || {
        claims += 1;
        Err(WalError::Io(std::io::ErrorKind::PermissionDenied.into()))
    });
    assert!(matches!(refused, Err(WalError::Io(err)) if err.kind() == std::io::ErrorKind::PermissionDenied));
    assert_eq!(claims, 1);

    let (created, _claimed) = claim_recording_dir(&dir, || registry.claim_writer(&dir)).unwrap();
    assert!(!created);
    assert!(matches!(claim_recording_dir(&dir, || registry.claim_writer(&dir)), Err(WalError::AlreadyClaimed)));
}

#[test]
fn a_segment_that_cannot_be_deleted_waits_for_the_next_eviction() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = frugal_writer(tmp.path(), &registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    writer.faults.lock().unwrap().push(DiskOp::Evict);
    let report = writer.start_segment_with_keyframe(200, &keyframe()).unwrap();
    assert_eq!((report.evicted_segments, report.skipped_failed, report.skipped_pinned), (0, 1, 0));
    writer.record_output(210, b"goes on", true).unwrap();
    assert_eq!(writer.segment_count(), 2);
    writer.faults.lock().unwrap().clear();
    writer.record_output(220, b"again", true).unwrap();
    assert_eq!(writer.segment_count(), 1);
    assert_eq!(discover_segments(tmp.path()).unwrap().len(), 1);
}

#[test]
fn a_recording_is_opened_once_a_reader_of_its_tail_is_done() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = writer_in(tmp.path(), WalConfig::default(), &registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    drop(writer);
    let pinned = WalReader::open(tmp.path(), &registry).unwrap().pin_latest().unwrap().unwrap();
    let reading = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(50));
        drop(pinned);
    });
    assert_eq!(writer_in(tmp.path(), WalConfig::default(), &registry).active_segment_id(), Some(1));
    reading.join().unwrap();
}

#[test]
fn a_segment_that_vanishes_while_it_is_indexed_is_left_out() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = writer_in(tmp.path(), WalConfig::default(), &registry);
    for at_ms in [100, 200, 300] {
        writer.start_segment_with_keyframe(at_ms, &keyframe()).unwrap();
    }
    writer.seal_active().unwrap();
    drop(writer);
    let listed = discover_segments(tmp.path()).unwrap();
    fs::remove_file(&listed[0].1).unwrap();
    for is_claimed in [false, true] {
        let segments = index_segments(listed.clone(), is_claimed).unwrap();
        assert_eq!(segments.iter().map(|segment| segment.id).collect::<Vec<_>>(), [2, 3]);
    }
    // Any other error still is one.
    fs::remove_file(&listed[1].1).unwrap();
    fs::create_dir(&listed[1].1).unwrap();
    assert!(index_segments(listed, true).is_err());
}

#[test]
fn a_clock_set_back_leaves_the_timeline_going() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer = writer_in(tmp.path(), WalConfig::default(), &registry);
    writer.start_segment_with_keyframe(1_000, &keyframe()).unwrap();
    // An hour ahead for a moment, then right again, and at last past where it had been.
    let clock = [3_601_000, 2_000, 2_500, 2_500, 2_400, 3_000, 3_602_100, 3_602_099, 3_602_100, 3_602_105];
    let timeline =
        [3_601_000, 3_601_000, 3_601_500, 3_601_500, 3_601_500, 3_602_100, 3_602_100, 3_602_100, 3_602_100, 3_602_105];
    for at_ms in clock {
        writer.record_output(at_ms, b"x", true).unwrap();
    }
    drop(writer);
    let [tail] = tails(tmp.path(), &registry).try_into().unwrap();
    assert_eq!(tail.iter().map(|(at_ms, _)| *at_ms).collect::<Vec<_>>(), timeline);
}

#[test]
fn a_segment_holds_only_so_many_records() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let mut writer =
        writer_in(tmp.path(), WalConfig { segment_target_bytes: u64::MAX, ..WalConfig::default() }, &registry);
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    // The keyframe is the first of them.
    let half = MAX_SEGMENT_RECORDS / 2;
    let counts = [2, half - 1, half, MAX_SEGMENT_RECORDS - 8];
    for count in counts {
        writer.count_records_as(count - 1);
        let hint = writer.record_output(100, b"x", true).unwrap();
        assert_eq!(hint == RolloverHint::NeedKeyframe, count >= half, "{count}");
    }
    // Output leaves room to say that some is missing.
    assert_eq!(writer.record_output(200, b"lost", false).unwrap(), RolloverHint::NeedKeyframe);
    let mut written = 0;
    while writer.record_marks(300, None, 1).unwrap() == RolloverHint::Continue {
        written += 1;
    }
    assert_eq!(written, 7);
    drop(writer);

    let mut bytes = fs::read(tmp.path().join(segment_filename(1))).unwrap();
    let scan = scan_segment(&bytes);
    let missing = 1 + counts.len();
    assert_eq!(scan.records.len(), missing + 1 + written);
    assert_eq!(scan.records[missing].record, gap(4, GapReason::BacklogOverflow));

    // A segment with as many as there can be is read with its footer, and one with more up to there.
    bytes.truncate(scan.keyframe_end);
    for _ in 1..MAX_SEGMENT_RECORDS {
        encode_framed_record(100, &WalRecord::Output(b"x".to_vec()), &mut bytes).unwrap();
    }
    let footer = SegmentFooter {
        first_ms: 100,
        last_ms: 100,
        records_end_offset: bytes.len() as u64,
        record_count: MAX_SEGMENT_RECORDS,
        records_sha256: hash_segment_records(&bytes),
    };
    let scan = scan_segment(&[&bytes[..], &footer.encode()].concat());
    assert_eq!((scan.records.len(), scan.footer), (MAX_SEGMENT_RECORDS as usize, Some(footer)));
    let full = bytes.len();
    encode_framed_record(100, &WalRecord::Output(b"x".to_vec()), &mut bytes).unwrap();
    let scan = scan_segment(&bytes);
    assert_eq!((scan.records.len(), scan.valid_records_end), (MAX_SEGMENT_RECORDS as usize, full));
    assert!(scan.had_torn_tail && !scan.unsupported);
}

#[test]
fn queued_output_costs_more_than_its_bytes() {
    // The worker behind this handle, which holds up to 1024 bytes, takes nothing from the queue.
    let entries = 1024 / (1 + QUEUED_COMMAND_BYTES);
    let refused_after = |write: &dyn Fn(&WalHandle, u64) -> bool| {
        let (release, blocked) = mpsc::channel();
        let handle = WalHandle::spawn_test_blocked(blocked);
        let accepted = (0..1024).take_while(|&at_ms| write(&handle, at_ms)).count();
        release.send(()).unwrap();
        accepted
    };
    assert_eq!(refused_after(&|h, at_ms| h.write_output(at_ms, vec![0], true)), entries);
    assert_eq!(refused_after(&|h, at_ms| h.write_output_atomic(at_ms, vec![(vec![0], true)])), entries);
    assert_eq!(refused_after(&|h, _| h.write_blob(ImageEncoding::Png, vec![0])), entries);
    // Output merged into the entry before it costs its bytes alone.
    assert_eq!(refused_after(&|h, _| h.write_output(1, vec![0], true)), 1024 - 2 * QUEUED_COMMAND_BYTES);
}

#[test]
fn a_directory_created_for_nothing_goes_with_its_writer() {
    let tmp = tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let dir = tmp.path().join("recording");
    let open = || writer_in(&dir, WalConfig::default(), &registry);
    drop(open());
    assert!(!dir.exists());

    // One that was there already stays, and so does one with anything else in it.
    fs::create_dir(&dir).unwrap();
    #[cfg(unix)]
    fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    drop(open());
    drop(open());
    assert!(dir.join(META_FILENAME).exists());
    fs::remove_dir_all(&dir).unwrap();
    let writer = open();
    fs::write(dir.join("a file of the user's"), b"").unwrap();
    drop(writer);
    assert!(dir.join(META_FILENAME).exists());
    fs::remove_dir_all(&dir).unwrap();
    let mut writer = open();
    writer.start_segment_with_keyframe(100, &keyframe()).unwrap();
    drop(writer);
    assert_eq!(WalReader::open(&dir, &registry).unwrap().segments().len(), 1);
}
