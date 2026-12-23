//! Opening recordings off the shard's thread.
//!
//! A recording is on a disk that may be slow, and one whose last session is still being written out is
//! waited for (up to [`apack_wal::WRITER_SETTLE_TIMEOUT`]). On the shard's own thread every other
//! session of the shard would wait with it, so a `Spawn` or `Rewind` that names a recording has a
//! thread of its own open and read it, and is finished once `ShardCmd::RecordingOpened` hands it back.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;

use apack_core::lease::ConnId;
use apack_proto::messages::SpawnSpec;
use apack_proto::types::{ErrorCode, RequestId, SessionId, StreamId};
use apack_vt_ghostty::ImageStore;
use apack_wal::{RecordingRegistry, SeekSlice, WalConfig, WalReader, WalWriter};

use super::protocol::ShardCmdPermit;
use super::replay::{read_latest, read_moment};
use super::{ReactorEvent, ShardCmd, ShardRunner};
use crate::{fill_random, now_unix_ms};

/// Most recordings one shard opens at a time. The rest wait their turn, each on its client's command
/// permit, which is what bounds how many there can be.
pub(super) const MAX_OPENING: usize = 8;

/// Why a request that names a recording is refused.
pub(crate) type Refusal = (ErrorCode, String);

type OpenJob = Box<dyn FnOnce() -> Result<OpenedRecording, Refusal> + Send>;

/// The recordings a shard is having opened.
#[derive(Default)]
pub(super) struct Openings {
    /// The requests waiting for one. A request leaves when it is answered, so what is opened for one
    /// that is no longer here is only closed again.
    waiting: HashMap<SessionId, Opening>,
    /// Those not started yet ([`MAX_OPENING`]), oldest first.
    jobs: VecDeque<(SessionId, OpenJob)>,
    /// How many threads are opening one.
    running: usize,
}

impl Openings {
    /// How many requests are still to be answered.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// How many recordings are being opened now.
    #[cfg(test)]
    pub(super) fn running(&self) -> usize {
        self.running
    }
}

/// A `Spawn` or `Rewind` whose recordings are being opened.
struct Opening {
    conn: ConnId,
    req_id: RequestId,
    permit: Option<Arc<ShardCmdPermit>>,
    /// What to spawn; `None` for a `Rewind`.
    spec: Option<Box<SpawnSpec>>,
}

/// What a new session takes from, and gives to, recordings. Empty for one that names none.
#[derive(Default)]
pub(super) struct SpawnRecordings {
    /// The end of the recording it is restored from, if that holds anything.
    pub(super) restored: Option<SeekSlice>,
    /// What it is recorded with, and when that was opened (Unix ms).
    pub(super) writer: Option<(WalWriter, u64)>,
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

enum Opened {
    ForSpawn(Box<SpawnRecordings>),
    ForRewind(Box<RewoundRecording>),
}

/// What was opened for a request (`ShardCmd::RecordingOpened`). Dropping it closes it.
pub struct OpenedRecording(Opened);

impl fmt::Debug for OpenedRecording {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.0 {
            Opened::ForSpawn(_) => "OpenedRecording::ForSpawn",
            Opened::ForRewind(_) => "OpenedRecording::ForRewind",
        })
    }
}

impl ShardRunner {
    /// Starts opening the recordings `spec` names for the session it asks for.
    pub(super) fn open_for_spawn(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        spec: Box<SpawnSpec>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let (restore_from, record_dir) = (spec.restore_from.clone(), spec.record_dir.clone());
        let registry = self.shared.wal_registry.clone();
        let image_store = Arc::clone(&self.shared.image_store);
        let config = self.shared.wal_config;
        let job = move || {
            open_spawn_recordings(restore_from.as_deref(), record_dir.as_deref(), &registry, config, &image_store)
                .map(|opened| OpenedRecording(Opened::ForSpawn(Box::new(opened))))
        };
        self.open_off_shard(session_id, Opening { conn, req_id, permit, spec: Some(spec) }, Box::new(job));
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
                .map(|opened| OpenedRecording(Opened::ForRewind(Box::new(opened))))
        };
        self.open_off_shard(session_id, Opening { conn, req_id, permit, spec: None }, Box::new(job));
    }

    fn open_off_shard(&mut self, session_id: SessionId, opening: Opening, job: OpenJob) {
        self.openings.waiting.insert(session_id, opening);
        // Answered from `openings` from here on.
        self.in_flight_spawn = None;
        self.openings.jobs.push_back((session_id, job));
        self.start_openings();
    }

    fn start_openings(&mut self) {
        while self.openings.running < MAX_OPENING {
            let Some((session_id, job)) = self.openings.jobs.pop_front() else {
                return;
            };
            let mailbox = Arc::clone(&self.mailbox);
            let wake = self.self_wake.clone();
            let started = thread::Builder::new().name(format!("apack-open-{}", session_id.get())).spawn(move || {
                let opened = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job))
                    .unwrap_or_else(|_| Err((ErrorCode::Pty, String::from("opening the recording panicked"))));
                {
                    let mut state = mailbox.lock().unwrap_or_else(|e| e.into_inner());
                    state.push_back(ShardCmd::RecordingOpened { session_id, opened }, None);
                    state.woken = true;
                }
                wake.wake();
            });
            match started {
                Ok(_) => self.openings.running += 1,
                Err(err) => {
                    if let Some(opening) = self.openings.waiting.remove(&session_id) {
                        let refusal = (ErrorCode::Pty, format!("starting to open the recording failed: {err}"));
                        self.refuse_opening(opening, refusal);
                    }
                }
            }
        }
    }

    /// Finishes the request `opened` was opened for.
    pub(super) fn handle_recording_opened(&mut self, session_id: SessionId, opened: Result<OpenedRecording, Refusal>) {
        self.openings.running = self.openings.running.saturating_sub(1);
        self.start_openings();
        let Some(opening) = self.openings.waiting.remove(&session_id) else {
            return;
        };
        let opened = match opened {
            Ok(OpenedRecording(opened)) => opened,
            Err(refusal) => return self.refuse_opening(opening, refusal),
        };
        let Opening { conn, req_id, permit, spec } = opening;
        self.in_flight_spawn = Some((conn, req_id, permit.clone()));
        match (opened, spec) {
            (Opened::ForSpawn(recordings), Some(spec)) => {
                self.start_session(session_id, conn, req_id, *spec, *recordings, permit);
            }
            (Opened::ForRewind(recording), None) => {
                self.start_rewound(session_id, conn, req_id, *recording, permit);
            }
            _ => unreachable!("a request is handed what was opened for it"),
        }
        self.in_flight_spawn = None;
    }

    /// Refuses every request still waiting for a recording, without waiting for it to open.
    pub(super) fn refuse_openings(&mut self, code: ErrorCode, message: &str) {
        self.openings.jobs.clear();
        for (_, opening) in std::mem::take(&mut self.openings.waiting) {
            self.refuse_opening(opening, (code, message.to_owned()));
        }
    }

    fn refuse_opening(&mut self, opening: Opening, (code, message): Refusal) {
        let Opening { conn, req_id, permit, .. } = opening;
        self.emit(ReactorEvent::SpawnOrRewindFailed);
        self.send_error(conn, StreamId::CONTROL, req_id, code, &message, permit);
    }
}

/// Reads the end of the recording in `restore_from`, then opens `record_dir` to be written: in that
/// order, since they can be the same one.
fn open_spawn_recordings(
    restore_from: Option<&str>,
    record_dir: Option<&str>,
    registry: &RecordingRegistry,
    config: WalConfig,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<SpawnRecordings, Refusal> {
    let restored = match restore_from {
        Some(dir) => read_latest(Path::new(dir), registry, image_store)
            .map_err(|err| (ErrorCode::Pty, format!("restore failed: {err}")))?,
        None => None,
    };
    let writer = match record_dir {
        Some(dir) => {
            let created_ms = now_unix_ms();
            let mut uuid = [0u8; 16];
            fill_random(&mut uuid).map_err(|err| (ErrorCode::Pty, err))?;
            let writer = WalWriter::open_or_create(dir, uuid, created_ms, config, registry.clone())
                .map_err(|err| (ErrorCode::Pty, format!("recording failed: {err}")))?;
            Some((writer, created_ms))
        }
        None => None,
    };
    Ok(SpawnRecordings { restored, writer })
}

fn open_rewound_recording(
    record_dir: &str,
    at_ms: Option<u64>,
    registry: &RecordingRegistry,
    image_store: &Arc<Mutex<ImageStore>>,
) -> Result<RewoundRecording, Refusal> {
    let reader =
        WalReader::open(record_dir, registry).map_err(|err| (ErrorCode::Pty, format!("rewind failed: {err}")))?;
    let (first_ms, last_ms) =
        reader.span().ok_or_else(|| (ErrorCode::Malformed, String::from("recording contains no segments")))?;
    let target_ms = at_ms.map_or(last_ms, |t| first_ms.saturating_add(t).min(last_ms));
    let (slice, target_ms) = read_moment(&reader, target_ms, image_store)
        .map_err(|err| (ErrorCode::Pty, format!("rewind read failed: {err}")))?
        .ok_or_else(|| (ErrorCode::Malformed, String::from("recording has no seek slice")))?;
    Ok(RewoundRecording { reader, slice, first_ms, last_ms, target_ms })
}
