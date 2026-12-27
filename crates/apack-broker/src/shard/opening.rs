//! Opening recordings, and starting programs, off the shard's thread.
//!
//! A recording is on a disk that may be slow, and one whose last session is still being written out is
//! waited for (up to [`apack_wal::WRITER_SETTLE_TIMEOUT`]). A program is started once its directory
//! has been looked at and its file loaded, which on a network mount that has gone away takes as long
//! as the mount does. On the shard's own thread every other session of the shard would wait with it,
//! so a `Spawn`, `Rewind` or `Seek` has a thread of its own do this, and is finished once
//! `ShardCmd::RecordingOpened` hands back what it did.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use apack_core::lease::ConnId;
use apack_os::pty::PtySpawnConfig;
use apack_proto::messages::SpawnSpec;
use apack_proto::types::{ErrorCode, RequestId, SessionId, StreamId};
use apack_vt_ghostty::ImageStore;
use apack_wal::{
    RecordingRegistry, SeekSlice, WalConfig, WalError, WalHandle, WalReader, WalReaper, WalWorker, WalWriter,
};

use super::commands::StartedPty;
use super::protocol::{Owed, ShardCmdPermit};
use super::replay::{read_latest, read_moment};
use super::{ShardCmd, ShardRunner, ShardWake};
use crate::{fill_random, now_unix_ms};

/// Most requests one shard has worked on off its thread at a time. The rest wait their turn, each on
/// its client's command permit, which is what bounds how many there can be.
pub(super) const MAX_OPENING: usize = 8;

/// Why a request is refused.
pub(crate) type Refusal = (ErrorCode, String);

type OpenJob = Box<dyn FnOnce() -> Result<OpenedRecording, Refusal> + Send>;

/// The requests a shard is having worked on off its thread, at most one for each session.
#[derive(Default)]
pub(super) struct Openings {
    /// The requests still to be answered. A request leaves when it is, so what is opened for one that
    /// is no longer here is only closed again.
    waiting: HashMap<SessionId, Opening>,
    /// The work not started yet ([`MAX_OPENING`]), oldest first.
    jobs: VecDeque<(SessionId, OpenJob)>,
    /// The threads at work, by the session each works for.
    running: HashMap<SessionId, JoinHandle<()>>,
}

impl Openings {
    /// How many requests are still to be answered.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// How many threads are working now.
    #[cfg(test)]
    pub(super) fn running(&self) -> usize {
        self.running.len()
    }

    /// Whether `session`, a rewound one, is about to show another moment.
    pub(super) fn seeking(&self, session: SessionId) -> bool {
        self.waiting.contains_key(&session)
    }
}

/// A request being worked on.
struct Opening {
    conn: ConnId,
    req_id: RequestId,
    permit: Option<Arc<ShardCmdPermit>>,
    asked: Asked,
}

enum Asked {
    Spawn(Box<SpawnSpec>),
    Rewind,
    Seek,
}

impl Opening {
    fn owed(&self, session_id: SessionId) -> Owed {
        let (conn, req_id) = (self.conn, self.req_id);
        match self.asked {
            Asked::Spawn(_) | Asked::Rewind => Owed::Start { session_id, conn, req_id },
            Asked::Seek => Owed::Control { conn, req_id },
        }
    }
}

/// What a new session takes from, and gives to, recordings. Empty for one that names none.
#[derive(Default)]
pub(super) struct SpawnRecordings {
    /// The end of the recording it is restored from, if that holds anything.
    pub(super) restored: Option<SeekSlice>,
    /// What it is recorded with.
    pub(super) wal: Option<StartedRecording>,
}

/// A recording being written that no session has taken over yet.
///
/// Dropped instead, because the session was refused meanwhile or its shard is gone, it is closed
/// without waiting for its disk.
pub(super) struct StartedRecording {
    wal: Option<WalHandle>,
    opened_ms: u64,
    reaper: WalReaper,
}

impl StartedRecording {
    /// Opens `dir` to be written, and starts the thread that writes it.
    fn start(
        dir: &str,
        registry: RecordingRegistry,
        config: WalConfig,
        wake: ShardWake,
        reaper: WalReaper,
    ) -> Result<Self, WalError> {
        let opened_ms = now_unix_ms();
        let mut uuid = [0u8; 16];
        fill_random(&mut uuid).map_err(std::io::Error::other)?;
        let writer = WalWriter::open_or_create(dir, uuid, opened_ms, config, registry)?;
        let wal = WalWorker::spawn_with_wake(writer, move || wake.wake())?;
        Ok(Self { wal: Some(wal), opened_ms, reaper })
    }

    /// When it was opened (Unix ms).
    pub(super) fn opened_ms(&self) -> u64 {
        self.opened_ms
    }

    pub(super) fn take_over(mut self) -> WalHandle {
        self.wal.take().expect("a started recording is taken over once")
    }

    /// Closes it, and waits until it is.
    fn close(mut self) {
        drop(self.wal.take());
    }
}

impl Drop for StartedRecording {
    fn drop(&mut self) {
        if let Some(wal) = self.wal.take() {
            self.reaper.close_async(wal);
        }
    }
}

/// A recording opened for a `Rewind`, and the moment of it to show.
pub(super) struct RewoundRecording {
    pub(super) reader: WalReader,
    pub(super) slice: SeekSlice,
    pub(super) first_ms: u64,
    pub(super) last_ms: u64,
    /// The moment `slice` ends at.
    pub(super) target_ms: u64,
}

/// The moment of a rewound recording a `Seek` asked for.
pub(super) struct SoughtMoment {
    pub(super) slice: SeekSlice,
    /// Where it is, from the start of the recording (ms).
    pub(super) offset_ms: u64,
}

enum Opened {
    Spawn(Box<SpawnRecordings>, StartedPty),
    Rewind(Box<RewoundRecording>),
    Seek(Box<SoughtMoment>),
}

/// What was opened for a request (`ShardCmd::RecordingOpened`). Dropping it closes it.
pub struct OpenedRecording(Opened);

impl fmt::Debug for OpenedRecording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Opened::Spawn(..) => "OpenedRecording::ForSpawn",
            Opened::Rewind(_) => "OpenedRecording::ForRewind",
            Opened::Seek(_) => "OpenedRecording::ForSeek",
        })
    }
}

impl ShardRunner {
    /// Starts opening the recordings `spec` names for the session it asks for, and then the program
    /// `program` describes.
    pub(super) fn open_for_spawn(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        spec: Box<SpawnSpec>,
        program: PtySpawnConfig,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let (restore_from, record_dir) = (spec.restore_from.clone(), spec.record_dir.clone());
        let registry = self.shared.wal_registry.clone();
        let image_store = Arc::clone(&self.shared.image_store);
        let config = self.shared.wal_config;
        let wake = self.self_wake.clone();
        let reaper = self.shared.wal_reaper.clone();
        let job = move || {
            let restored = match restore_from {
                Some(dir) => {
                    read_latest(Path::new(&dir), &registry, &image_store).map_err(|err| refusal("restore", &err))?
                }
                None => None,
            };
            // After the end of `restore_from` is read, which can be the same recording.
            let wal = match record_dir {
                Some(dir) => Some(
                    StartedRecording::start(&dir, registry, config, wake, reaper)
                        .map_err(|err| refusal("recording", &err))?,
                ),
                None => None,
            };
            match StartedPty::start(&program) {
                Ok(pty) => Ok(OpenedRecording(Opened::Spawn(Box::new(SpawnRecordings { restored, wal }), pty))),
                Err(refusal) => {
                    // This thread can wait, so the request is refused once nothing is left of it.
                    if let Some(wal) = wal {
                        wal.close();
                    }
                    Err(refusal)
                }
            }
        };
        self.open_off_shard(session_id, Opening { conn, req_id, permit, asked: Asked::Spawn(spec) }, Box::new(job));
    }

    /// Starts opening `record_dir` for a `Rewind` to `at_ms`.
    pub(super) fn open_for_rewind(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        record_dir: String,
        at_ms: Option<u64>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let registry = self.shared.wal_registry.clone();
        let image_store = Arc::clone(&self.shared.image_store);
        let job = move || {
            open_rewound_recording(&record_dir, at_ms, &registry, &image_store)
                .map(|opened| OpenedRecording(Opened::Rewind(Box::new(opened))))
        };
        self.open_off_shard(session_id, Opening { conn, req_id, permit, asked: Asked::Rewind }, Box::new(job));
    }

    /// Starts reading the moment `at_ms` of `reader`'s recording, for a `Seek`.
    pub(super) fn open_for_seek(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        reader: Arc<WalReader>,
        at_ms: u64,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let image_store = Arc::clone(&self.shared.image_store);
        let job = move || {
            read_sought_moment(&reader, at_ms, &image_store)
                .map(|moment| OpenedRecording(Opened::Seek(Box::new(moment))))
        };
        self.open_off_shard(session_id, Opening { conn, req_id, permit, asked: Asked::Seek }, Box::new(job));
    }

    /// Has `job` done for `opening`, which replaces what `session_id` was waiting for: a `Seek`, since
    /// no other request is made of a session before it is open.
    fn open_off_shard(&mut self, session_id: SessionId, opening: Opening, job: OpenJob) {
        // Answered from `openings` from here on.
        self.handling = None;
        if let Some(replaced) = self.openings.waiting.insert(session_id, opening) {
            self.refuse_opening(session_id, replaced, (ErrorCode::Busy, String::from("replaced by a later seek")));
        }
        match self.openings.jobs.iter_mut().find(|(session, _)| *session == session_id) {
            Some(queued) => queued.1 = job,
            None => self.openings.jobs.push_back((session_id, job)),
        }
        self.start_openings();
    }

    fn start_openings(&mut self) {
        while self.openings.running.len() < MAX_OPENING {
            // Work for a session a thread is already working for waits for that one to be over.
            let running = &self.openings.running;
            let next = self.openings.jobs.iter().position(|(session, _)| !running.contains_key(session));
            let Some((session_id, job)) = next.and_then(|idx| self.openings.jobs.remove(idx)) else {
                return;
            };
            let mailbox = Arc::clone(&self.mailbox);
            let wake = self.self_wake.clone();
            let started = thread::Builder::new().name(format!("apack-open-{}", session_id.get())).spawn(move || {
                let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
                    .unwrap_or_else(|_| Err((ErrorCode::Pty, String::from("opening the session panicked"))));
                {
                    let mut state = mailbox.lock().unwrap_or_else(|e| e.into_inner());
                    state.push_back(ShardCmd::RecordingOpened { session_id, opened }, None);
                    state.woken = true;
                }
                wake.wake();
            });
            match started {
                Ok(thread) => {
                    self.openings.running.insert(session_id, thread);
                }
                Err(err) => {
                    let refusal = (ErrorCode::Pty, format!("starting the thread that opens the session failed: {err}"));
                    self.refuse_opening_of(session_id, refusal);
                }
            }
        }
    }

    /// Finishes the request `opened` was opened for.
    pub(super) fn handle_recording_opened(&mut self, session_id: SessionId, opened: Result<OpenedRecording, Refusal>) {
        self.openings.running.remove(&session_id);
        // What was read for a seek is of no use once a later one is waiting to be read for.
        let replaced = self.openings.jobs.iter().any(|(session, _)| *session == session_id);
        self.start_openings();
        if replaced {
            return;
        }
        let opened = match opened {
            Ok(OpenedRecording(opened)) => opened,
            Err(refusal) => return self.refuse_opening_of(session_id, refusal),
        };
        let Some(opening) = self.openings.waiting.remove(&session_id) else {
            return;
        };
        self.handling = Some((opening.owed(session_id), opening.permit.clone()));
        let Opening { conn, req_id, permit, asked } = opening;
        match (opened, asked) {
            (Opened::Spawn(recordings, pty), Asked::Spawn(spec)) => {
                self.start_session(session_id, conn, req_id, *spec, *recordings, pty, permit);
            }
            (Opened::Rewind(recording), Asked::Rewind) => {
                self.start_rewound(session_id, conn, req_id, *recording, permit);
            }
            (Opened::Seek(moment), Asked::Seek) => {
                self.show_moment(session_id, conn, req_id, *moment, permit);
            }
            _ => unreachable!("a request is handed what was opened for it"),
        }
        self.handling = None;
    }

    /// Refuses every request still waiting, without waiting for what is being opened for it.
    pub(super) fn refuse_openings(&mut self, code: ErrorCode, message: &str) {
        self.openings.jobs.clear();
        for (session_id, opening) in std::mem::take(&mut self.openings.waiting) {
            self.refuse_opening(session_id, opening, (code, message.to_owned()));
        }
    }

    /// Waits, once the shard takes no more commands, for the threads still at work, and closes what they
    /// opened and ends the programs they started. A broker that is stopping waits for its shards only so
    /// long (`SHARD_JOIN_TIMEOUT`), so one of them stuck on a dead mount does not hold it up for good.
    pub(super) fn end_openings(&mut self) {
        for (_, thread) in self.openings.running.drain() {
            let _ = thread.join();
        }
        loop {
            let left = self.mailbox.lock().unwrap_or_else(|e| e.into_inner()).pop_front();
            if left.is_none() {
                return;
            }
        }
    }

    /// Refuses the request waiting for `session_id`, if there is one.
    pub(super) fn refuse_opening_of(&mut self, session_id: SessionId, refusal: Refusal) {
        self.openings.jobs.retain(|(session, _)| *session != session_id);
        if let Some(opening) = self.openings.waiting.remove(&session_id) {
            self.refuse_opening(session_id, opening, refusal);
        }
    }

    fn refuse_opening(&mut self, session_id: SessionId, opening: Opening, (code, message): Refusal) {
        let Opening { conn, req_id, permit, asked } = opening;
        match asked {
            Asked::Spawn(_) | Asked::Rewind => self.refuse_start(session_id, conn, req_id, code, &message, permit),
            Asked::Seek => self.send_error(conn, StreamId::CONTROL, req_id, code, &message, permit),
        }
    }
}

/// Why a request is refused when `doing` something with a recording failed. One still in use is worth
/// asking for again.
pub(super) fn refusal(doing: &str, err: &WalError) -> Refusal {
    let code = match err {
        WalError::Timeout | WalError::AlreadyClaimed => ErrorCode::Busy,
        WalError::UnsupportedLayout => ErrorCode::Unsupported,
        _ => ErrorCode::Pty,
    };
    (code, format!("{doing} failed: {err}"))
}

/// Reads the moment `at_ms` of `reader`'s recording, counted from its start.
fn read_sought_moment(
    reader: &WalReader,
    at_ms: u64,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<SoughtMoment, Refusal> {
    let (first_ms, last_ms) =
        reader.span().ok_or_else(|| (ErrorCode::Malformed, String::from("recording is empty")))?;
    let target_ms = first_ms.saturating_add(at_ms).min(last_ms);
    let (slice, target_ms) = read_moment(reader, target_ms, image_store)
        .map_err(|err| refusal("seek", &err))?
        .ok_or_else(|| (ErrorCode::Malformed, String::from("seek target missing")))?;
    Ok(SoughtMoment { slice, offset_ms: target_ms.saturating_sub(first_ms) })
}

fn open_rewound_recording(
    record_dir: &str,
    at_ms: Option<u64>,
    registry: &RecordingRegistry,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<RewoundRecording, Refusal> {
    let reader = WalReader::open(record_dir, registry).map_err(|err| refusal("rewind", &err))?;
    let (first_ms, last_ms) =
        reader.span().ok_or_else(|| (ErrorCode::Malformed, String::from("recording contains no segments")))?;
    let target_ms = at_ms.map_or(last_ms, |t| first_ms.saturating_add(t).min(last_ms));
    let (slice, target_ms) = read_moment(&reader, target_ms, image_store)
        .map_err(|err| refusal("rewind", &err))?
        .ok_or_else(|| (ErrorCode::Malformed, String::from("recording has no seek slice")))?;
    Ok(RewoundRecording { reader, slice, first_ms, last_ms, target_ms })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use super::*;

    const LONG: Duration = Duration::from_secs(10);

    /// One that no session takes over is closed without waiting for what its thread is at, which can be a
    /// disk that does not answer.
    #[test]
    fn a_recording_no_session_took_over_holds_nobody_up() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("rec");
        let writer =
            WalWriter::open_or_create(dir, [1; 16], 1, WalConfig::default(), RecordingRegistry::new()).unwrap();
        let (busy, is_busy) = channel();
        let (free, until_free) = channel::<()>();
        let wal = WalWorker::spawn_with_wake(writer, move || {
            let _ = busy.send(());
            let _ = until_free.recv();
        })
        .unwrap();
        // There is no segment to write this to, and the thread tells its owner so.
        assert!(wal.write_output(1, b"x".to_vec(), true));
        is_busy.recv_timeout(LONG).unwrap();

        let reaper = WalReaper::new();
        let started = StartedRecording { wal: Some(wal), opened_ms: 1, reaper: reaper.clone() };
        let (dropped, is_dropped) = channel();
        thread::spawn(move || {
            drop(started);
            let _ = dropped.send(());
        });
        is_dropped.recv_timeout(LONG).expect("dropping it waited for its thread");
        assert_eq!(reaper.pending_count(), 1);
        drop(free);
        assert!(reaper.drain_bounded(LONG));
    }
}
