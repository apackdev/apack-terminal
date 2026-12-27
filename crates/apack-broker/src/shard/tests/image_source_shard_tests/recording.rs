//! What a session's recording holds, and what becomes of it when it cannot be written.

#[cfg(unix)]
use std::fs;
use std::path::Path;

use apack_proto::types::{
    CursorState, ImagePlacement, PackedRow, PaletteOverrides, RecordingState, SubFlags, ViewModes,
};
use apack_wal::{RecordingRegistry, WalError, WalReader};

use super::super::super::opening::refusal;
use super::super::super::replay::{build_keyframe_engine, flush_wal_rollover_and_blobs, read_latest};
use super::*;

/// A Kitty command sending a `side` by `side` picture of `shade`s as raw RGBA, in chunks as programs do.
fn picture(keys: &str, side: usize, shade: u8) -> Vec<u8> {
    let pixels: Vec<u8> =
        (0..side * side).flat_map(|n| [(n % side / 8) as u8, (n / side / 8) as u8, shade, 255]).collect();
    let payload = encoded(&pixels);
    let chunks = payload.chunks(1 << 16);
    let last = chunks.len() - 1;
    let mut out = Vec::new();
    for (n, chunk) in chunks.enumerate() {
        let keys = if n == 0 { format!("{keys},f=32,s={side},v={side},q=2,") } else { String::new() };
        out.extend_from_slice(format!("\x1b_G{keys}m={};", u8::from(n != last)).as_bytes());
        out.extend_from_slice(chunk);
        out.extend_from_slice(b"\x1b\\");
    }
    out
}

/// What a terminal shows, its lines counted from the top of the screen.
#[derive(Debug, PartialEq)]
struct Shown {
    rows: Vec<PackedRow>,
    images: Vec<ImagePlacement>,
    cursor: CursorState,
    modes: ViewModes,
    palette: PaletteOverrides,
}

fn shown(vt: &GhosttyEngine) -> Shown {
    let meta = vt.meta();
    let mut rows = Vec::new();
    vt.extract_viewport_rows(&(0..meta.size.rows.get()).collect::<Vec<_>>(), &mut rows);
    for row in &mut rows {
        row.line -= meta.first_active_line;
    }
    let mut images = vt.images();
    for image in &mut images {
        image.line -= meta.first_active_line;
    }
    images.sort_by_key(|image| (image.line, image.col, image.blob.0));
    Shown { rows, images, cursor: meta.cursor, modes: meta.modes, palette: vt.palette_overrides() }
}

/// A session's age is that of its recording, so that clients place the recording's moments in it.
#[test]
fn a_recorded_session_was_created_when_its_recording_was() {
    let (mut runner, _rx) = make_test_runner();
    let tmp = tempfile::tempdir().unwrap();
    let sid = SessionId::new(1).unwrap();
    let before = crate::now_unix_ms();
    let spec = recorded_spec(Some(tmp.path()), None);
    runner.handle_spawn(sid, ConnId::new(1).unwrap(), RequestId::from_raw(1), Box::new(spec), None);
    finish_openings(&mut runner);
    let recorded = WalReader::open(tmp.path(), &runner.shared.wal_registry).unwrap().meta().created_ms;
    assert!((before..=crate::now_unix_ms()).contains(&recorded));
    assert_eq!(runner.sessions[&sid].created_ms, recorded);
    runner.force_drop_session(sid);
}

/// Starts a new segment of `sid`'s recording and waits until it is on disk.
fn roll_over(runner: &mut ShardRunner, sid: SessionId) {
    let (abi, store) = (runner.shared.engine_abi_hash, Arc::clone(&runner.shared.image_store));
    let sess = runner.sessions.get_mut(&sid).unwrap();
    sess.pending_wal_rollover = true;
    flush_wal_rollover_and_blobs(sess, 2_000, true, &abi, &store);
    assert!(!sess.pending_wal_rollover);
    sess.wal.as_ref().unwrap().flush_barrier().unwrap();
}

/// The terminals a restore of the recording in `dir` starts with, its images read back from `blobs/`:
/// from the engine checkpoint, and as a build that cannot read that draws it.
fn restored(runner: &ShardRunner, dir: &Path) -> [GhosttyEngine; 2] {
    [runner.shared.engine_abi_hash, [0xEE; 32]].map(|abi| {
        let store = Arc::new(Mutex::new(ImageStore::default()));
        let slice = read_latest(dir, &runner.shared.wal_registry, &store).unwrap().unwrap();
        assert!(slice.tail_records.is_empty());
        assert!(slice.keyframe.engine.is_some());
        build_keyframe_engine(&slice, &abi, &store, 60_000).unwrap()
    })
}

/// A session with 60,000 lines of history, recorded in `dir`.
fn recorded_session(dir: &Path) -> (ShardRunner, SessionId) {
    let (mut runner, _rx) = make_test_runner();
    let sid = SessionId::new(1).unwrap();
    insert_session_with_scrollback(&mut runner, sid, false, 60_000);
    record_session(&mut runner, sid, dir, WalConfig::default());
    (runner, sid)
}

#[test]
fn pictures_too_big_for_a_keyframe_are_restored_with_everything_else_on_screen() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, sid) = recorded_session(tmp.path());
    let sess = runner.sessions.get_mut(&sid).unwrap();
    feed_recording(sess, b"\x1b[31mRED\x1b[0m\r\n");
    feed_recording(sess, &picture("a=T,i=1,c=20,r=8,C=1", 1200, 10));
    feed_recording(sess, b"\x1b[3;30H");
    feed_recording(sess, &picture("a=T,i=2,c=12,X=3,Y=2,z=-1,C=1", 1200, 200));
    let before = shown(sess.machine.vt());
    assert_eq!(before.images.len(), 2);
    assert_eq!(before.rows[0].style(before.rows[0].runs[0].style_idx).fg, 2, "palette colour 1");
    roll_over(&mut runner, sid);
    for engine in restored(&runner, tmp.path()) {
        assert_eq!(shown(&engine), before);
    }
}

#[test]
fn history_too_long_for_a_keyframe_costs_only_the_oldest_of_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, sid) = recorded_session(tmp.path());
    let sess = runner.sessions.get_mut(&sid).unwrap();
    let lines: String =
        (0..50_000).map(|n| format!("\x1b[38;5;{}mline {n} \x1b[1;44mof a build log\x1b[0m\r\n", n % 256)).collect();
    feed_recording(sess, lines.as_bytes());
    let before = shown(sess.machine.vt());
    roll_over(&mut runner, sid);
    let [checkpoint, drawn] = restored(&runner, tmp.path());
    for (engine, least) in [(&checkpoint, 5_000), (&drawn, 1_000)] {
        assert_eq!(shown(engine), before);
        let history = engine.meta().scrollback_lines;
        assert!((least..50_000).contains(&history), "{history}");
        let mut rows = Vec::new();
        engine.extract_history_rows(engine.meta().first_active_line - history, 2, usize::MAX, &mut rows);
        // 23 of the lines are on screen, above the empty one the cursor is on.
        let oldest = 50_000 - 23 - history;
        for (row, n) in rows.iter().zip(oldest..) {
            assert_eq!(row.text, format!("line {n} of a build log"));
            assert_eq!(row.style(row.runs[0].style_idx).fg, (n % 256) as u32 + 1);
        }
    }
}

#[test]
fn both_screens_are_restored_while_the_alternate_one_is_in_use() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, sid) = recorded_session(tmp.path());
    let sess = runner.sessions.get_mut(&sid).unwrap();
    for n in 0..100 {
        feed_recording(sess, format!("\x1b[32mhistory {n}\x1b[0m\r\n").as_bytes());
    }
    feed_recording(sess, &picture("a=T,i=1,c=10,C=1", 900, 10));
    feed_recording(sess, b"$ \x1b[1mvim\x1b[0m\x1b[5 q\x1b[4;7H");
    // Two more pictures than fit in a keyframe, on the other screen.
    feed_recording(sess, b"\x1b[?1049h\x1b[2J\x1b[H\x1b[7mstatus\x1b[0m\x1b[5;5H");
    feed_recording(sess, &picture("a=T,i=1,r=6,C=1", 1200, 100));
    feed_recording(sess, b"\x1b[5;40H");
    feed_recording(sess, &picture("a=T,i=2,r=6,C=1", 1200, 200));
    feed_recording(
        sess,
        b"\x1b[4 q\x1b[?25l\x1b[?2004h\x1b[?1000h\x1b[?5h\x1b]4;1;rgb:12/34/56\x07\x1b]11;#202020\x07",
    );
    let alternate = shown(sess.machine.vt());
    assert_eq!(alternate.images.len(), 2);
    assert!(alternate.modes.alt_screen && alternate.modes.mouse && alternate.cursor.hidden);
    roll_over(&mut runner, sid);
    let restored = restored(&runner, tmp.path());
    let sess = runner.sessions.get_mut(&sid).unwrap();
    feed_recording(sess, b"\x1b[?1049l");
    let primary = shown(sess.machine.vt());
    assert_eq!(primary.images.len(), 1);
    for mut engine in restored {
        assert_eq!(shown(&engine), alternate);
        engine.feed(b"\x1b[?1049l", &mut Vec::new());
        assert_eq!(shown(&engine), primary);
        let mut history = Vec::new();
        engine.extract_history_rows(engine.meta().first_active_line - 1, 1, usize::MAX, &mut history);
        assert!(history[0].text.starts_with("history "));
    }
}

/// A picture still being sent does not fit in a keyframe that is cut: the next one is taken once the
/// picture has arrived, not before.
#[test]
fn a_keyframe_without_a_picture_being_sent_is_followed_by_one_with_it() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, sid) = recorded_session(tmp.path());
    let whole = picture("a=T,i=1,c=20,C=1", 1500, 10);
    let last = whole.windows(6).rposition(|w| w == b"\x1b_Gm=0").unwrap();
    feed_recording(runner.sessions.get_mut(&sid).unwrap(), &whole[..last]);
    roll_over(&mut runner, sid);
    let segments =
        |runner: &ShardRunner| WalReader::open(tmp.path(), &runner.shared.wal_registry).unwrap().segments().len();
    let turn = |runner: &mut ShardRunner| {
        runner.run_tier2(TimestampMs::from_millis(1));
        runner.sessions[&sid].wal.as_ref().unwrap().flush_barrier().unwrap();
        segments(runner)
    };
    assert_eq!(turn(&mut runner), 2, "nothing more to record yet");
    feed_recording(runner.sessions.get_mut(&sid).unwrap(), &whole[last..]);
    runner.sessions.get_mut(&sid).unwrap().wal_stage.take();
    let before = shown(runner.sessions[&sid].machine.vt());
    assert_eq!(before.images.len(), 1);
    assert_eq!(turn(&mut runner), 3);
    for engine in restored(&runner, tmp.path()) {
        assert_eq!(shown(&engine), before);
    }
    assert_eq!(turn(&mut runner), 3, "and only the once");
}

/// The newest keyframe can refer to pictures the terminal shows nowhere. Those the recording has are
/// not to be sent to it with every keyframe after.
#[test]
fn blobs_the_newest_keyframe_refers_to_are_remembered_as_recorded() {
    use super::super::super::replay::sync_wal_image_blobs;
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, sid) = recorded_session(tmp.path());
    let store = Arc::clone(&runner.shared.image_store);
    let sess = runner.sessions.get_mut(&sid).unwrap();
    // Sent but shown nowhere, and too big for a keyframe with the one that is.
    feed_recording(sess, &picture("a=t,i=1", 1200, 10));
    feed_recording(sess, &picture("a=T,i=2,c=4,C=1", 1200, 20));
    roll_over(&mut runner, sid);
    let sess = runner.sessions.get_mut(&sid).unwrap();
    let recorded = sess.wal_written_blobs.clone();
    assert_eq!(recorded.len(), 2);
    feed_recording(sess, &picture("a=T,i=3,c=4,C=1", 30, 30));
    sync_wal_image_blobs(sess, &store);
    assert_eq!(sess.wal_written_blobs.len(), 3);
    assert!(recorded.iter().all(|(blob, seq)| sess.wal_written_blobs.get(blob) == Some(seq)));
    // Gone from the screen, and never in a keyframe.
    feed_recording(sess, b"\x1b_Ga=d,d=I,i=3\x1b\\");
    feed_recording(sess, &picture("a=T,i=4,c=4,C=1", 31, 31));
    sync_wal_image_blobs(sess, &store);
    assert_eq!(sess.wal_written_blobs.len(), 3);
    assert!(recorded.keys().all(|blob| sess.wal_written_blobs.contains_key(blob)));
    roll_over(&mut runner, sid);
    assert!(recorded.iter().all(|(blob, seq)| runner.sessions[&sid].wal_written_blobs.get(blob) == Some(seq)));
}

/// The states of a recording its subscribers were told of so far, in order.
fn told(rx: &mpsc::Receiver<ReactorEvent>) -> Vec<RecordingState> {
    rx.try_iter()
        .filter_map(|event| match event {
            ReactorEvent::PushEvent { msg: BrokerMsg::Recording { state }, .. } => Some(state),
            _ => None,
        })
        .collect()
}

/// Has the recording in `dir` fail, by taking the directory away under it: the last thing `sid` shows
/// is `last`.
#[cfg(unix)]
fn fail_recording(runner: &mut ShardRunner, sid: SessionId, dir: &Path, away: &Path, last: &str) {
    fs::rename(dir, away).unwrap();
    ingest_over_turns(runner, sid, format!("{last}\r\n").repeat(1_000).as_bytes());
    turns_until(runner, |runner| runner.sessions[&sid].wal.as_ref().unwrap().is_failed());
}

/// Runs turns, each when the shard is woken or its wait is over, until `done`.
#[cfg(unix)]
fn turns_until(runner: &mut ShardRunner, done: impl Fn(&ShardRunner) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(runner) {
        assert!(Instant::now() < deadline);
        let timeout = runner.compute_wait_timeout(now_monotonic_ms());
        runner.poller.poll(&mut Vec::new(), Some(timeout)).unwrap();
        runner.turn += 1;
        runner.run_tier2(now_monotonic_ms());
    }
}

#[test]
#[cfg(unix)]
fn subscribers_are_told_when_a_recording_fails_and_when_it_goes_on() {
    use super::super::super::protocol::PTY_INFLIGHT_SESSION_HIGH_WATER;
    let tmp = tempfile::tempdir().unwrap();
    let (dir, away) = (tmp.path().join("rec"), tmp.path().join("away"));
    let (mut runner, rx) = make_test_runner();
    let sid = SessionId::new(1).unwrap();
    insert_image_session(&mut runner, sid, false);
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Off);
    let cfg = WalConfig { segment_target_bytes: apack_wal::MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
    record_session(&mut runner, sid, &dir, cfg);
    runner.run_tier2(TimestampMs::from_millis(0));
    attach_raw(&mut runner, sid, ConnId::new(1).unwrap(), StreamAttachmentId::new(1).unwrap(), SubFlags::EVENTS);
    runner.run_tier2(TimestampMs::from_millis(1));
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Active);
    assert_eq!(told(&rx), [], "only changes are told");

    fail_recording(&mut runner, sid, &dir, &away, "MISSED");
    // However much output waits for the client, and with the session about to end, when output is shed.
    let sess = runner.sessions.get_mut(&sid).unwrap();
    sess.pty_inflight.fetch_add(PTY_INFLIGHT_SESSION_HIGH_WATER, Ordering::Relaxed);
    sess.ending = Some(Ending::new(End::HangUp, Instant::now()));
    runner.run_tier2(now_monotonic_ms());
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Failed);
    assert_eq!(told(&rx), [RecordingState::Failed]);

    let sess = runner.sessions.get_mut(&sid).unwrap();
    sess.pty_inflight.fetch_sub(PTY_INFLIGHT_SESSION_HIGH_WATER, Ordering::Relaxed);
    sess.ending = None;
    runner.run_tier2(now_monotonic_ms());
    ingest_over_turns(&mut runner, sid, b"MISSED TOO\r\n");
    fs::rename(&away, &dir).unwrap();
    // The shard sleeps until the worker asks for a keyframe to try again with, and not past it.
    runner.sessions.get_mut(&sid).unwrap().compressed_idle = true;
    assert_eq!(runner.compute_wait_timeout(now_monotonic_ms()), Duration::from_secs(5));
    while runner.sessions[&sid].wal.as_ref().unwrap().waits_to_retry() {
        assert!(runner.poller.poll(&mut Vec::new(), Some(Duration::from_secs(20))).unwrap(), "the worker must ask");
    }
    assert!(runner.compute_wait_timeout(now_monotonic_ms()) < Duration::from_secs(5));
    turns_until(&mut runner, |runner| !runner.sessions[&sid].wal.as_ref().unwrap().is_failed());
    runner.run_tier2(now_monotonic_ms());
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Active);
    assert_eq!(told(&rx), [RecordingState::Active]);

    ingest_over_turns(&mut runner, sid, b"RECORDED");
    let wal = runner.sessions.get_mut(&sid).unwrap().wal.take().unwrap();
    wal.shutdown().unwrap();
    assert_eq!(recorded_output(&runner, &dir), b"RECORDED");
    let slice = WalReader::open(&dir, &runner.shared.wal_registry).unwrap().latest_segment_records().unwrap().unwrap();
    assert!(slice.keyframe.visual.primary_rows.iter().any(|row| row.text == "MISSED TOO"));
}

/// Sessions can end long before a failed recording is due to be tried again.
#[test]
#[cfg(unix)]
fn a_failed_recording_is_tried_once_more_when_its_session_ends() {
    let tmp = tempfile::tempdir().unwrap();
    let (dir, away) = (tmp.path().join("rec"), tmp.path().join("away"));
    let (mut runner, _rx) = make_test_runner();
    let sid = SessionId::new(1).unwrap();
    insert_image_session(&mut runner, sid, false);
    let cfg = WalConfig { segment_target_bytes: apack_wal::MIN_SEGMENT_TARGET_BYTES, ..WalConfig::default() };
    record_session(&mut runner, sid, &dir, cfg);
    fail_recording(&mut runner, sid, &dir, &away, "THE LAST THING SHOWN");
    fs::rename(&away, &dir).unwrap();
    runner.finish_and_remove_session(sid, Some(0), None);
    assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(20)));
    let slice = WalReader::open(&dir, &runner.shared.wal_registry).unwrap().latest_segment_records().unwrap().unwrap();
    assert!(slice.keyframe.visual.primary_rows.iter().any(|row| row.text == "THE LAST THING SHOWN"));
}

fn spawn(runner: &mut ShardRunner, sid: SessionId, spec: apack_proto::messages::SpawnSpec) {
    let (conn, req_id) = (ConnId::new(1).unwrap(), RequestId::from_raw(1));
    runner.handle_cmd(ShardCmd::Spawn { session_id: sid, conn, req_id, spec: Box::new(spec) }, None);
    finish_openings(runner);
}

/// A session ended while it is still being restored has a screen it never showed. Its recording,
/// the same one here, is left as it was.
#[test]
fn a_session_ended_during_its_restore_leaves_its_recording_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("rec");
    let (mut runner, rx) = make_test_runner();
    drop(closing_recording(&runner, &dir));
    let sid = SessionId::new(1).unwrap();
    spawn(&mut runner, sid, recorded_spec(Some(&dir), Some(&dir)));
    attach_raw(&mut runner, sid, ConnId::new(1).unwrap(), StreamAttachmentId::new(1).unwrap(), SubFlags::EVENTS);
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Active);
    runner.run_tier2(TimestampMs::from_millis(1));
    assert_eq!(told(&rx), [], "it was recorded from the start");
    assert!(runner.sessions[&sid].replay.is_some());
    // Without it the session waits, however soon its shell has gone.
    let mut shell = runner.sessions.get_mut(&sid).unwrap().child.take().unwrap();
    runner.end_session(sid, End::Kill);
    assert_eq!(runner.sessions[&sid].summary().recording, RecordingState::Off);
    assert!(runner.sessions[&sid].replay.is_none());
    assert!(!runner.sessions[&sid].pending_wal_rollover);
    ingest_over_turns(&mut runner, sid, b"the shell's last words");
    runner.force_drop_session(sid);
    shell.wait().unwrap();
    assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(20)));
    let reader = WalReader::open(&dir, &runner.shared.wal_registry).unwrap();
    assert_eq!(reader.segments().len(), 1);
    assert_eq!(recorded_output(&runner, &dir), b"KEPT");
}

#[test]
fn a_shell_that_cannot_be_started_leaves_no_recording_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, rx) = make_test_runner();
    let (new, old) = (tmp.path().join("new"), tmp.path().join("old"));
    drop(closing_recording(&runner, &old));
    for dir in [&new, &old] {
        let mut spec = recorded_spec(Some(dir), None);
        spec.argv = vec![tmp.path().join("no such shell").to_string_lossy().into_owned()];
        spawn(&mut runner, SessionId::new(1).unwrap(), spec);
        let (answers, failed) = answered(&rx);
        assert!(matches!(answers[..], [(_, Err(_))]) && failed == 1);
        assert!(runner.sessions.is_empty());
        assert_eq!(runner.shared.wal_reaper.pending_count(), 0, "it is closed by the time the request is refused");
    }
    assert!(!new.exists());
    assert_eq!(recorded_output(&runner, &old), b"KEPT");
}

/// The shard hands the recording to the reaper: its disk can be slow, and other sessions wait for the shard.
#[test]
fn a_spawn_refused_while_its_recording_was_opened_leaves_none_behind() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, rx) = make_test_runner();
    let dir = tmp.path().join("new");
    let (conn, req_id, session_id) = (ConnId::new(1).unwrap(), RequestId::from_raw(1), SessionId::new(1).unwrap());
    let spec = Box::new(recorded_spec(Some(&dir), None));
    runner.handle_cmd(ShardCmd::Spawn { session_id, conn, req_id, spec }, None);
    runner.refuse_openings(ErrorCode::Busy, "the broker is shutting down");
    assert_eq!(answered(&rx), (vec![(req_id, Err(ErrorCode::Busy))], 1));
    let deadline = Instant::now() + Duration::from_secs(20);
    let opened = loop {
        assert!(Instant::now() < deadline, "what was opened must be handed back");
        if let Some((cmd, _)) = runner.mailbox.lock().unwrap().pop_priority() {
            break cmd;
        }
        std::thread::sleep(Duration::from_millis(1));
    };
    assert!(matches!(opened, ShardCmd::RecordingOpened { opened: Ok(_), .. }), "{opened:?}");
    assert!(dir.exists());
    runner.handle_cmd(opened, None);
    assert!(runner.sessions.is_empty());
    assert!(runner.shared.wal_reaper.drain_bounded(Duration::from_secs(20)));
    assert!(!dir.exists());
}

#[test]
fn a_recording_still_in_use_is_busy_and_no_other_trouble_with_one_is() {
    for (err, code, says) in [
        (WalError::Timeout, ErrorCode::Busy, "still being written out or read"),
        (WalError::AlreadyClaimed, ErrorCode::Busy, "already open for writing"),
        (WalError::UnsupportedLayout, ErrorCode::Unsupported, "layout"),
        (WalError::ForeignDirectory, ErrorCode::Pty, "foreign"),
    ] {
        let (refused, message) = refusal("restore", &err);
        assert_eq!(refused, code);
        assert!(message.starts_with("restore failed: ") && message.contains(says), "{message}");
    }
    let tmp = tempfile::tempdir().unwrap();
    let (mut runner, rx) = make_test_runner();
    let registry: RecordingRegistry = runner.shared.wal_registry.clone();
    let _writing =
        apack_wal::WalWriter::open_or_create(tmp.path(), [1; 16], 1, WalConfig::default(), registry).unwrap();
    spawn(&mut runner, SessionId::new(1).unwrap(), recorded_spec(Some(tmp.path()), None));
    assert_eq!(answered(&rx), (vec![(RequestId::from_raw(1), Err(ErrorCode::Busy))], 1));
}

/// On a slow disk, a broker that exits does not wait for ever, and does not keep quiet about it.
#[test]
fn a_broker_exiting_says_which_recordings_it_did_not_wait_for() {
    use crate::transport_loop::finish_recordings;
    let tmp = tempfile::tempdir().unwrap();
    let registry = RecordingRegistry::new();
    let reaper = WalReaper::new();
    finish_recordings(&reaper, Duration::ZERO).unwrap();
    let writer = apack_wal::WalWriter::open_or_create(tmp.path(), [1; 16], 1, WalConfig::default(), registry).unwrap();
    let (written, disk) = mpsc::channel::<()>();
    let wal = apack_wal::WalWorker::spawn_with_wake(writer, move || _ = disk.recv()).unwrap();
    // The worker asks for a keyframe to write this after, and gets stuck there.
    assert!(wal.write_output(1, vec![0], true));
    reaper.close_async(wal);
    let err = finish_recordings(&reaper, Duration::from_millis(20)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(err.to_string().contains("1 recording"), "{err}");
    drop(written);
    finish_recordings(&reaper, Duration::from_secs(20)).unwrap();
}
