//! Append-only segmented [`WalWriter`] and bounded background [`WalWorker`].
//!
//! Responsibilities:
//! - Monotonic timestamps, which go on at the wall clock's pace after it is set back.
//! - Direct whole-record `File::write_all` (no `BufWriter` partial-record flushes across 8 KiB edges).
//! - Automatic segment rollover hint at `segment_target_bytes` when the VT parser is at ground, held off
//!   until a segment's records take as much room as a large keyframe does.
//! - Non-ground infinite-escape cap (`max_non_ground_bytes`) emitting explicit [`GapReason::NonGroundCap`].
//! - `sync_data()` + 72-byte [`SegmentFooter`] (committing `records_end_offset` + SHA-256) + parent dir sync on seal.
//! - $O(1)$ budget eviction accounting for both segments and `blobs/`, serialized against reader discovery.
//! - Image blobs accounted in memory: written blobs charged to the budget at write, kept only while
//!   live on screen ([`WalWriter::retain_live_blobs`]) or referenced by a retained keyframe, and the
//!   blobs a recording cannot evict held to half its budget ([`WalConfig::live_blob_cap`]).
//! - Fast crash recovery on resume: sealed closed segments read only record 0 + footer; only an
//!   unsealed active tail segment is scanned and truncated via `File::set_len(valid_records_end)`.
//! - Non-blocking async [`WalWorker`] emitting chronologically ordered [`GapReason::BacklogOverflow`]
//!   records and exposing `rollover_needed()` for shard keyframe capture. A disk that fails stops the
//!   recording only until it can be written again: the worker asks for a keyframe to start a new
//!   segment with, less and less often, and records what is missing as [`GapReason::DiskError`].

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use apack_proto::types::{BlobHash, CellPx, GridSize, ImageEncoding, MarksKey};
use sha2::{Digest, Sha256};

use crate::blobs::{BlobFiles, WalBlob, blob_filename, hash_blob, scan_blob_files, write_blob_hashed};
use crate::directory::{
    CreatedDir, DirLock, RecordingRegistry, WRITER_SETTLE_TIMEOUT, WriterClaim, WriterState, claim_recording_dir,
    discover_segments, inspect_recording_dir, lock_recording_dir, prepare_claimed_recording_dir, segment_filename,
    unless_missing, write_meta_atomic,
};
use crate::format::{
    GapReason, KeyframeV2, MAX_RECORD_PAYLOAD, MAX_SEGMENT_RECORDS, MAX_WAL_TIMESTAMP_MS, RecordingMeta, SegmentFooter,
    WalRecord, encode_framed_record, hash_segment_records, scan_segment,
};
use crate::reader::read_sealed_header_and_footer;
use crate::reaper::{WalReaper, global_reaper};
use crate::safe_fs::{
    check_file_size, create_private_append_file, normalize_dir_path, open_regular_append, read_regular_file_bounded,
    sync_dir,
};
use crate::{
    DEFAULT_BUDGET_BYTES, DEFAULT_MAX_BACKLOG_BYTES, DEFAULT_MAX_NON_GROUND_BYTES, DEFAULT_SEGMENT_TARGET_BYTES,
    MAX_BLOB_FILE_BYTES, MAX_SEGMENT_FILE_BYTES, MIN_SEGMENT_TARGET_BYTES, WalError,
};

/// Maximum queued control commands (resize/marks/segment/seal/barrier) permitted in [`WalWorker`].
pub const MAX_CONTROL_QUEUE_LEN: usize = 1_024;

/// What a queued command takes beside its bytes, twice over: the queue's own buffer may be up to
/// twice as large as what it holds. Charged to the backlog so that output a byte at a time is
/// bounded like any other.
pub(crate) const QUEUED_COMMAND_BYTES: usize = 2 * std::mem::size_of::<(usize, WorkerCmd)>();

/// How long after a disk failure the worker first asks for a keyframe to start again with. Doubled
/// by every start that fails too, up to [`MAX_RETRY_DELAY`].
pub(crate) const MIN_RETRY_DELAY: Duration = Duration::from_secs(1);

/// The longest the worker waits between two attempts to start again.
pub(crate) const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// Records a segment keeps free for gaps and controls once output may not take more of them.
const RESERVED_RECORDS: u32 = 8;

/// What [`WalWriter::write_blob`] refuses a blob with when it would take the blobs a recording
/// cannot evict past [`WalConfig::live_blob_cap`].
pub const LIVE_BLOB_REFUSAL: &str = "image blobs on screen past half the recording budget";

/// Tuning parameters governing segment size, total budget, non-ground cap, and async backlog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalConfig {
    /// Target byte size at which an active segment requests a rollover keyframe (clamped `>= 4 KiB`).
    /// One whose keyframe is over half of this runs to twice the keyframe's size instead.
    pub segment_target_bytes: u64,
    /// Maximum aggregate bytes retained across segments + blobs before $O(1)$ eviction.
    pub budget_bytes: u64,
    /// Maximum queued bytes accepted by [`WalWorker`] before shedding with `BacklogOverflow`.
    pub max_backlog_bytes: usize,
    /// Maximum continuous bytes written while the VT parser is not in ground state before pausing.
    pub max_non_ground_bytes: u64,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            segment_target_bytes: DEFAULT_SEGMENT_TARGET_BYTES,
            budget_bytes: DEFAULT_BUDGET_BYTES,
            max_backlog_bytes: DEFAULT_MAX_BACKLOG_BYTES,
            max_non_ground_bytes: DEFAULT_MAX_NON_GROUND_BYTES,
        }
    }
}

impl WalConfig {
    /// Effective segment rollover threshold (enforcing [`MIN_SEGMENT_TARGET_BYTES`]).
    pub fn effective_segment_target(&self) -> u64 {
        self.segment_target_bytes.max(MIN_SEGMENT_TARGET_BYTES)
    }

    /// Size at which a segment whose record 0 took `keyframe_bytes` requests a rollover:
    /// [`Self::effective_segment_target`], or twice the keyframe where that is more.
    ///
    /// Keyframes are never more of a recording than what follows them. A keyframe grows with the
    /// terminal (stored and part-sent images are in it), and one already over the target would
    /// otherwise be replaced at every output, each copy evicting history to repeat the screen. A
    /// record holds at most [`MAX_RECORD_PAYLOAD`], so twice one stays within
    /// [`MAX_SEGMENT_FILE_BYTES`].
    pub fn rollover_bytes(&self, keyframe_bytes: u64) -> u64 {
        self.effective_segment_target().max(keyframe_bytes.saturating_mul(2))
    }

    /// The most the image blobs a recording cannot evict may take: those written since the latest
    /// keyframe that are still on screen, and those the latest keyframe references. Half the budget,
    /// so images on screen can never evict more than half the history: a blob that would take them
    /// past it is not kept ([`WalWriter::write_blob`]), and the restore shows that image only if the
    /// engine checkpoint holds it.
    pub const fn live_blob_cap(&self) -> u64 {
        self.budget_bytes / 2
    }

    /// The largest image blob a recording keeps: [`Self::live_blob_cap`], at most
    /// [`MAX_BLOB_FILE_BYTES`].
    pub fn max_blob_bytes(&self) -> u64 {
        self.live_blob_cap().min(MAX_BLOB_FILE_BYTES)
    }
}

/// Hint returned by [`WalWriter::record_output`] telling the session shard whether to capture a
/// fresh [`KeyframeV2`] and roll over to a new segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RolloverHint {
    /// Active segment is below target size (or VT is not yet at ground).
    Continue,
    /// Active segment reached [`WalConfig::rollover_bytes`] at a ground boundary; capture a keyframe next.
    NeedKeyframe,
}

/// Accounting summary returned after budget eviction runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EvictionReport {
    /// Number of old closed segments unlinked.
    pub evicted_segments: usize,
    /// Number of unreferenced blob files swept from `blobs/`.
    pub swept_blobs: usize,
    /// Number of candidate segments spared because an open reader pinned them.
    pub skipped_pinned: usize,
    /// Number of candidate segments that could not be deleted, to be tried again by the next eviction.
    pub skipped_failed: usize,
}

#[derive(Debug)]
struct ClosedSegment {
    id: u64,
    path: PathBuf,
    size_bytes: u64,
    referenced_blobs: BTreeSet<BlobHash>,
}

struct ActiveSegment {
    id: u64,
    path: PathBuf,
    file: File,
    size_bytes: u64,
    /// How much of `size_bytes` record 0 is.
    keyframe_bytes: u64,
    first_ms: u64,
    last_ms: u64,
    record_count: u32,
    hasher: Sha256,
    referenced_blobs: BTreeSet<BlobHash>,
    /// The file may hold part of a record past `size_bytes`: a write failed.
    torn: bool,
}

impl ActiveSegment {
    /// Appends `bytes` after the whole records in the file, cutting off what a write that failed
    /// left of another.
    fn write(&mut self, bytes: &[u8]) -> Result<(), WalError> {
        self.cut_torn()?;
        self.torn = true;
        self.file.write_all(bytes)?;
        self.torn = false;
        Ok(())
    }

    fn cut_torn(&mut self) -> std::io::Result<()> {
        if self.torn {
            self.file.set_len(self.size_bytes)?;
            self.file.seek(SeekFrom::Start(self.size_bytes))?;
            self.torn = false;
        }
        Ok(())
    }
}

/// What a test can make fail ([`WalWriter::faults`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DiskOp {
    /// Leaves half of the record in the file.
    #[cfg(test)]
    Append,
    /// Likewise, but only of the record that comes after this many in its segment.
    #[cfg(test)]
    AppendAfter(u32),
    SyncKeyframe,
    Evict,
    StartThread,
}

/// Measured at two positions in the same FIFO stream. The writer decides whether to
/// record each chunk. The queue tail predicts that decision to preserve its boundary.
#[derive(Clone, Copy, Default)]
struct NonGroundRun {
    bytes: u64,
    limit: u64,
}

impl NonGroundRun {
    fn advance(&mut self, len: usize, at_ground: bool) {
        self.bytes = if at_ground { 0 } else { self.bytes.saturating_add(len as u64) };
    }

    fn shedding(&self) -> bool {
        self.bytes > self.limit
    }

    /// Takes the next chunk, returning whether it is left out: it crosses the limit, comes after it,
    /// or is the one that ends such a run. That one starts with the rest of a sequence whose
    /// beginning is missing, which would be printed as text.
    fn sheds(&mut self, len: usize, at_ground: bool) -> bool {
        let was_shedding = self.shedding();
        self.advance(len, at_ground);
        was_shedding || self.shedding()
    }
}

/// Synchronous append-only segmented WAL writer.
pub struct WalWriter {
    dir: PathBuf,
    meta: RecordingMeta,
    config: WalConfig,
    registry: RecordingRegistry,
    closed: VecDeque<ClosedSegment>,
    /// Total byte size of `closed` segments (maintained in $O(1)$ across open/seal/evict).
    closed_bytes: u64,
    active: Option<ActiveSegment>,
    /// Blobs written since the latest keyframe and still on screen as the broker last said
    /// ([`Self::retain_live_blobs`]), protected from GC until the next rollover keyframe.
    pending_blobs: BTreeSet<BlobHash>,
    /// For each blob a retained segment's keyframe references (closed or active), how many do.
    keyframe_refs: HashMap<BlobHash, usize>,
    /// The blob files in `blobs/` this writer accounts for: by hash, each file's encoding and size.
    blob_files: BlobFiles,
    /// Total size of `blob_files`.
    blob_bytes: u64,
    next_segment_id: u64,
    last_at_ms: u64,
    /// How far the recording's timeline is ahead of the wall clock, which has gone back
    /// ([`Self::monotonic_ms`]).
    clock_ahead_ms: u64,
    non_ground_run: NonGroundRun,
    non_ground_dropped: u64,
    overflow_dropped: u64,
    disk_dropped: u64,
    encode_buf: Vec<u8>,
    #[cfg(test)]
    pub(crate) faults: Arc<Mutex<Vec<DiskOp>>>,
    /// Declared after `active`, whose file it must find closed, and before the lock and the claim,
    /// under which it deletes.
    _created_dir: Option<CreatedDir>,
    /// The OS lock no other process may write the directory under; declared before `claim` so it is
    /// released before `WriterClaim::drop` wakes a writer in this process waiting to take it.
    _dir_lock: DirLock,
    /// Declared LAST so `active` closes its OS `File` handle strictly BEFORE `WriterClaim::drop`
    /// removes the registry entry and broadcasts `WriterStage::Done` to waiting readers/writers.
    claim: WriterClaim,
}

pub(crate) fn seal_unsealed_non_tail_file(
    file: &mut File,
    valid_records_end: usize,
    encoded_footer: &[u8],
    max_file_bytes: u64,
) -> Result<u64, WalError> {
    let sealed_len = (valid_records_end as u64).saturating_add(encoded_footer.len() as u64);
    if sealed_len > max_file_bytes {
        return Err(WalError::LimitExceeded("unsealed non-tail segment exceeds MAX_SEGMENT_FILE_BYTES"));
    }
    file.seek(SeekFrom::Start(valid_records_end as u64))?;
    if let Err(err) = file.write_all(encoded_footer).and_then(|()| file.sync_data()) {
        let _ = file.set_len(valid_records_end as u64);
        return Err(WalError::Io(err));
    }
    Ok(sealed_len)
}

impl WalWriter {
    /// Opens an existing recording directory (recovering any torn active segment) or creates a new one.
    ///
    /// Sealed closed non-tail segments read ONLY record 0 (keyframe) + their 72-byte footer; the
    /// tail segment and any unsealed segment are scanned sequentially with SHA-256 verification and
    /// truncated at the last valid CRC32C record.
    pub fn open_or_create(
        dir: impl AsRef<Path>,
        session_uuid: [u8; 16],
        created_ms: u64,
        config: WalConfig,
        registry: RecordingRegistry,
    ) -> Result<Self, WalError> {
        Self::open_or_create_capped(dir, session_uuid, created_ms, config, registry, MAX_SEGMENT_FILE_BYTES)
    }

    pub(crate) fn open_or_create_capped(
        dir: impl AsRef<Path>,
        session_uuid: [u8; 16],
        created_ms: u64,
        config: WalConfig,
        registry: RecordingRegistry,
        max_file_bytes: u64,
    ) -> Result<Self, WalError> {
        let settle = WRITER_SETTLE_TIMEOUT;
        Self::open_or_create_within(dir, session_uuid, created_ms, config, registry, max_file_bytes, settle)
    }

    /// Waits up to `settle` for readers to let go of a segment that has to be recovered.
    pub(crate) fn open_or_create_within(
        dir: impl AsRef<Path>,
        session_uuid: [u8; 16],
        created_ms: u64,
        config: WalConfig,
        registry: RecordingRegistry,
        max_file_bytes: u64,
        settle: Duration,
    ) -> Result<Self, WalError> {
        let dir = normalize_dir_path(dir.as_ref())?;
        let (created, claim) = claim_recording_dir(&dir, || registry.claim_writer(&dir))?;
        // A foreign directory is refused before the lock file is written into it; then no other
        // process may hold the directory before anything in it is recovered or written.
        inspect_recording_dir(&dir)?;
        let dir_lock = lock_recording_dir(&dir)?;
        let created_dir = created.then(|| CreatedDir(dir.clone()));
        let existing_meta = prepare_claimed_recording_dir(&dir, &claim)?;
        let meta = match existing_meta {
            Some(m) => m,
            None => {
                let m = RecordingMeta::new(created_ms.min(MAX_WAL_TIMESTAMP_MS), session_uuid);
                write_meta_atomic(&dir, &m)?;
                m
            }
        };

        let discovered = discover_segments(&dir)?;
        let (blob_files, blob_bytes) = scan_blob_files(&dir)?;
        let deadline = Instant::now() + settle;
        let mut closed = VecDeque::new();
        let mut active = None;
        let mut next_segment_id = 1u64;
        let mut last_at_ms = 0u64;

        let canonical = claim.canonical_dir().to_path_buf();
        let total = discovered.len();
        for (idx, (seg_id, path)) in discovered.into_iter().enumerate() {
            next_segment_id =
                next_segment_id.max(seg_id.checked_add(1).ok_or(WalError::LimitExceeded("segment id overflow"))?);
            let is_last = idx + 1 == total;

            // Fast path: closed non-tail sealed segments read ONLY record 0 + 72B footer.
            // Never trust the O(1) footer fast path on the tail segment (`is_last`).
            if !is_last
                && let Some((first, footer, file_len)) = read_sealed_header_and_footer(&path)?
                && let WalRecord::Keyframe(kf) = first.record
            {
                check_file_size(file_len, max_file_bytes, "WAL segment file")?;
                last_at_ms = last_at_ms.max(footer.last_ms);
                closed.push_back(ClosedSegment {
                    id: seg_id,
                    path,
                    size_bytes: file_len,
                    referenced_blobs: kf.referenced_blobs().into_iter().collect(),
                });
                continue;
            }

            // Tail segment or unsealed/corrupt earlier segment: bounded read + full SHA-256 scan.
            let bytes = read_regular_file_bounded(&path, max_file_bytes, "WAL segment file")?;
            let scan = scan_segment(&bytes);
            if scan.unsupported {
                // What another build wrote is left as it is: neither deleted nor cut short.
                return Err(WalError::UnsupportedLayout);
            }
            let Some((first, kf)) = scan.records.first().and_then(|rec| match &rec.record {
                WalRecord::Keyframe(kf) => Some((rec, kf)),
                _ => None,
            }) else {
                if !is_last {
                    // Never silently delete a corrupt non-tail segment and create a timeline hole.
                    return Err(WalError::CorruptSegment("corrupt non-tail segment lacks valid keyframe"));
                }
                // Tail segment record 0 was torn/empty mid-creation: unlink once no reader holds a pin.
                registry.mutate_once_unpinned(&canonical, seg_id, deadline, || remove_file_if_present(&path))?;
                continue;
            };

            if let Some(footer) = scan.footer {
                last_at_ms = last_at_ms.max(footer.last_ms);
                closed.push_back(ClosedSegment {
                    id: seg_id,
                    path,
                    size_bytes: bytes.len() as u64,
                    referenced_blobs: kf.referenced_blobs().into_iter().collect(),
                });
                continue;
            }
            if !is_last && scan.had_torn_tail {
                // Never silently truncate a corrupted non-tail segment; preserve it on disk and report.
                return Err(WalError::CorruptSegment("corrupt non-tail segment has invalid trailing bytes"));
            }

            let seg_last_ms = scan.records.last().map_or(first.at_ms, |r| r.at_ms);
            last_at_ms = last_at_ms.max(seg_last_ms);
            let record_count = u32::try_from(scan.records.len()).unwrap_or(u32::MAX);

            // Enforce the footer-inclusive segment cap BEFORE opening RW or truncating torn tails.
            if (scan.valid_records_end as u64).saturating_add(crate::SEGMENT_FOOTER_LEN as u64) > max_file_bytes {
                return Err(WalError::LimitExceeded("WAL segment file"));
            }

            // Truncate/seal only once no reader holds the segment, with it reserved, so no
            // concurrent `WalReader::open` (`discover_and_pin`) can observe a half-mutated segment.
            // One still pinned past the deadline is an error: promoting an unsealed/torn segment into
            // `closed` would allow a later rollover to turn an unsealed/spoofed segment into a
            // non-tail segment trusted by the O(1) footer fast path.
            let mutated = registry.mutate_once_unpinned(&canonical, seg_id, deadline, || {
                let (mut file, _) = open_regular_append(&path, "segment is not a regular file")?;
                if scan.had_torn_tail {
                    file.set_len(scan.valid_records_end as u64)?;
                    file.sync_data()?;
                }
                file.seek(SeekFrom::Start(scan.valid_records_end as u64))?;

                if !is_last {
                    // Earlier unsealed segment: seal it now so `closed` holds only properly sealed segments.
                    let footer = SegmentFooter {
                        first_ms: first.at_ms,
                        last_ms: seg_last_ms,
                        records_end_offset: scan.valid_records_end as u64,
                        record_count,
                        records_sha256: hash_segment_records(&bytes[..scan.valid_records_end]),
                    };
                    let encoded_footer = footer.encode();
                    let sealed_len = seal_unsealed_non_tail_file(
                        &mut file,
                        scan.valid_records_end,
                        &encoded_footer,
                        max_file_bytes,
                    )?;
                    Ok((None, Some(sealed_len)))
                } else {
                    Ok((Some(file), None))
                }
            })?;

            match mutated {
                (None, Some(sealed_len)) => {
                    closed.push_back(ClosedSegment {
                        id: seg_id,
                        path,
                        size_bytes: sealed_len,
                        referenced_blobs: kf.referenced_blobs().into_iter().collect(),
                    });
                }
                (Some(file), None) => {
                    let mut hasher = Sha256::new();
                    hasher.update(&bytes[..scan.valid_records_end]);
                    active = Some(ActiveSegment {
                        id: seg_id,
                        path,
                        file,
                        size_bytes: scan.valid_records_end as u64,
                        keyframe_bytes: scan.keyframe_end as u64,
                        first_ms: first.at_ms,
                        last_ms: seg_last_ms,
                        record_count,
                        hasher,
                        referenced_blobs: cap_keyframe_blobs_with(
                            &blob_files,
                            config.live_blob_cap(),
                            kf.referenced_blobs(),
                        ),
                        torn: false,
                    });
                }
                _ => unreachable!("either the sealed length or the active file"),
            }
        }

        let mut keyframe_refs = HashMap::new();
        for refs in closed.iter().map(|s| &s.referenced_blobs).chain(active.as_ref().map(|a| &a.referenced_blobs)) {
            for &hash in refs {
                *keyframe_refs.entry(hash).or_insert(0) += 1;
            }
        }
        let closed_bytes = closed.iter().fold(0u64, |acc, s| acc.saturating_add(s.size_bytes));

        let mut writer = Self {
            dir,
            meta,
            config,
            claim,
            registry,
            closed,
            closed_bytes,
            active,
            pending_blobs: BTreeSet::new(),
            keyframe_refs,
            blob_files,
            blob_bytes,
            next_segment_id,
            last_at_ms,
            clock_ahead_ms: 0,
            non_ground_run: NonGroundRun { bytes: 0, limit: config.max_non_ground_bytes },
            non_ground_dropped: 0,
            overflow_dropped: 0,
            disk_dropped: 0,
            encode_buf: Vec::new(),
            #[cfg(test)]
            faults: Arc::default(),
            _created_dir: created_dir,
            _dir_lock: dir_lock,
        };
        writer.evict_to_budget();
        Ok(writer)
    }

    /// Returns the recording directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Returns the recording metadata from `meta.apkm`.
    pub fn meta(&self) -> RecordingMeta {
        self.meta
    }

    /// Returns the active [`WalConfig`].
    pub fn config(&self) -> WalConfig {
        self.config
    }

    /// Returns the ID of the currently open active segment, if any.
    pub fn active_segment_id(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.id)
    }

    #[cfg(test)]
    pub(crate) fn active_segment_size(&self) -> Option<u64> {
        self.active.as_ref().map(|a| a.size_bytes)
    }

    /// Takes the active segment to hold `count` records, without writing any.
    #[cfg(test)]
    pub(crate) fn count_records_as(&mut self, count: u32) {
        self.active.as_mut().expect("an active segment").record_count = count;
    }

    /// Returns the number of retained segments (closed + active).
    pub fn segment_count(&self) -> usize {
        self.closed.len() + usize::from(self.active.is_some())
    }

    /// Returns aggregate byte size across all retained segments (closed + active).
    pub fn total_segment_bytes(&self) -> u64 {
        self.closed_bytes.saturating_add(self.active.as_ref().map_or(0, |a| a.size_bytes))
    }

    /// Persists an immutable image blob under `<dir>/blobs/` and pins its hash as live until
    /// captured by the next rollover keyframe or no longer on screen ([`Self::retain_live_blobs`]),
    /// then charges it to the budget, evicting history if it is over.
    ///
    /// Refused with [`WalError::LimitExceeded`] (writing nothing) when it would take the blobs the
    /// recording cannot evict past [`WalConfig::live_blob_cap`]: one image larger than half the
    /// budget, or images on screen together, can never evict all history.
    pub fn write_blob(&mut self, encoding: ImageEncoding, bytes: &[u8]) -> Result<BlobHash, WalError> {
        let hash = self.store_blob(encoding, bytes)?;
        self.evict_to_budget();
        Ok(hash)
    }

    /// [`Self::write_blob`] without the eviction.
    fn store_blob(&mut self, encoding: ImageEncoding, bytes: &[u8]) -> Result<BlobHash, WalError> {
        let hash = hash_blob(bytes);
        let len = bytes.len() as u64;
        let existing_len = self
            .blob_files
            .get(&hash)
            .and_then(|files| files.iter().find(|&&(e, _)| e == encoding).map(|&(_, size)| size));
        let old_len = existing_len.unwrap_or(0);
        let projected = if self.is_unevictable(hash) {
            self.unevictable_blob_bytes().saturating_sub(old_len).saturating_add(len)
        } else {
            self.unevictable_blob_bytes()
                .saturating_add(self.blob_hash_bytes(hash).saturating_sub(old_len))
                .saturating_add(len)
        };
        if projected > self.config.live_blob_cap() {
            return Err(WalError::LimitExceeded(LIVE_BLOB_REFUSAL));
        }
        write_blob_hashed(&self.dir, hash, encoding, bytes)?;
        match existing_len {
            None => {
                self.blob_files.entry(hash).or_default().push((encoding, len));
                self.blob_bytes = self.blob_bytes.saturating_add(len);
            }
            Some(old_len) => {
                if let Some(files) = self.blob_files.get_mut(&hash)
                    && let Some(entry) = files.iter_mut().find(|(e, _)| *e == encoding)
                {
                    entry.1 = len;
                }
                self.blob_bytes = self.blob_bytes.saturating_sub(old_len).saturating_add(len);
            }
        }
        self.pending_blobs.insert(hash);
        Ok(hash)
    }

    /// Keeps, of the blobs written since the latest keyframe, only those in `live` (the images the
    /// terminal holds now), deleting the files of the rest no retained keyframe references. Blobs
    /// are otherwise kept until the next keyframe, which output that never returns to ground never
    /// lets come. Returns how many files were deleted.
    pub fn retain_live_blobs(&mut self, live: &HashSet<BlobHash>) -> usize {
        let gone: Vec<BlobHash> = self.pending_blobs.iter().filter(|h| !live.contains(h)).copied().collect();
        let mut swept = 0;
        for hash in gone {
            self.pending_blobs.remove(&hash);
            if !self.keyframe_refs.contains_key(&hash) {
                swept += self.remove_blob_files(hash);
            }
        }
        swept
    }

    /// Total size of the blob files this writer accounts for in `blobs/`.
    pub fn blob_bytes(&self) -> u64 {
        self.blob_bytes
    }

    /// `true` when `hash` cannot be freed by evicting history: written since the latest keyframe
    /// and still on screen, or referenced by the latest keyframe.
    fn is_unevictable(&self, hash: BlobHash) -> bool {
        self.pending_blobs.contains(&hash) || self.active.as_ref().is_some_and(|a| a.referenced_blobs.contains(&hash))
    }

    /// Total accounted on-disk bytes across all encodings of `hash`.
    fn blob_hash_bytes(&self, hash: BlobHash) -> u64 {
        blob_hash_bytes_in(&self.blob_files, hash)
    }

    /// Caps the blob hashes pinned by a new active keyframe so their accounted on-disk size never
    /// exceeds [`WalConfig::live_blob_cap`].
    fn cap_keyframe_blobs(&self, raw_refs: Vec<BlobHash>) -> BTreeSet<BlobHash> {
        cap_keyframe_blobs_with(&self.blob_files, self.config.live_blob_cap(), raw_refs)
    }

    /// Bytes of the blob files evicting history cannot free ([`Self::is_unevictable`]).
    fn unevictable_blob_bytes(&self) -> u64 {
        let active = self.active.as_ref().map(|a| &a.referenced_blobs);
        let held =
            self.pending_blobs.iter().chain(active.into_iter().flatten().filter(|h| !self.pending_blobs.contains(h)));
        held.filter_map(|h| self.blob_files.get(h)).flatten().map(|&(_, len)| len).sum()
    }

    /// Deletes every file of `hash` this writer accounts for, returning how many it deleted. A file
    /// that cannot be deleted stays accounted, to be tried again by the next sweep.
    fn remove_blob_files(&mut self, hash: BlobHash) -> usize {
        let Some(files) = self.blob_files.remove(&hash) else {
            return 0;
        };
        let mut removed = 0;
        let mut kept = Vec::new();
        for (encoding, len) in files {
            match remove_file_if_present(&self.dir.join("blobs").join(blob_filename(hash, encoding))) {
                Ok(()) => {
                    self.blob_bytes = self.blob_bytes.saturating_sub(len);
                    removed += 1;
                }
                Err(_) => kept.push((encoding, len)),
            }
        }
        if !kept.is_empty() {
            self.blob_files.insert(hash, kept);
        }
        removed
    }

    /// Deletes the files of every accounted blob neither on screen since the latest keyframe nor
    /// referenced by a retained keyframe, returning how many it deleted.
    fn sweep_blobs(&mut self) -> usize {
        let dead: Vec<BlobHash> = self
            .blob_files
            .keys()
            .filter(|h| !self.keyframe_refs.contains_key(h) && !self.pending_blobs.contains(h))
            .copied()
            .collect();
        dead.into_iter().map(|hash| self.remove_blob_files(hash)).sum()
    }

    /// Releases an evicted segment's keyframe references, deleting the files of blobs nothing
    /// references any more, and returns how many it deleted.
    fn release_keyframe_refs(&mut self, refs: &BTreeSet<BlobHash>) -> usize {
        let mut swept = 0;
        for &hash in refs {
            let Some(count) = self.keyframe_refs.get_mut(&hash) else {
                continue;
            };
            *count -= 1;
            if *count == 0 {
                self.keyframe_refs.remove(&hash);
                if !self.pending_blobs.contains(&hash) {
                    swept += self.remove_blob_files(hash);
                }
            }
        }
        swept
    }

    /// Seals any currently active segment, opens a new segment starting with `keyframe` as record 0,
    /// evicts oldest unpinned closed segments to enforce `config.budget_bytes`, and sweeps
    /// unreferenced image blobs.
    pub fn start_segment_with_keyframe(
        &mut self,
        at_ms: u64,
        keyframe: &KeyframeV2,
    ) -> Result<EvictionReport, WalError> {
        self.start_segment_with_keyframe_capped(at_ms, keyframe, MAX_SEGMENT_FILE_BYTES)
    }

    pub(crate) fn start_segment_with_keyframe_capped(
        &mut self,
        at_ms: u64,
        keyframe: &KeyframeV2,
        max_file_bytes: u64,
    ) -> Result<EvictionReport, WalError> {
        self.start_segment_with_keyframe_and_blobs_capped(at_ms, keyframe, &[], max_file_bytes)
            .map(|(report, _)| report)
    }

    /// Seals the previous active segment (moving its `referenced_blobs` into evictable `closed`),
    /// writes any missing keyframe `blobs` under the freed headroom BEFORE creating the new
    /// segment file on disk, then creates the new segment and evicts to budget.
    pub(crate) fn start_segment_with_keyframe_and_blobs_capped(
        &mut self,
        at_ms: u64,
        keyframe: &KeyframeV2,
        blobs: &[WalBlob],
        max_file_bytes: u64,
    ) -> Result<(EvictionReport, Vec<BlobHash>), WalError> {
        // Validate & encode keyframe BEFORE sealing the active segment or creating any file on disk.
        let sealed_ms = self.last_at_ms;
        let at_ms = self.monotonic_ms(at_ms);
        let mut encoded_kf = Vec::new();
        encode_framed_record(at_ms, &WalRecord::Keyframe(Box::new(keyframe.clone())), &mut encoded_kf)?;

        let seg_id = self.next_segment_id;
        let next_id = seg_id.checked_add(1).ok_or(WalError::LimitExceeded("segment id overflow"))?;

        self.seal_active_at(sealed_ms, max_file_bytes)?;
        // Previous active segment is now closed (evictable). Of the blobs already on the disk, only those
        // the incoming `keyframe` requires stay pinned in `pending_blobs`, so that old-only ones no longer
        // count towards `live_blob_cap` (`L4`).
        let next_pending = self.cap_keyframe_blobs(keyframe.referenced_blobs());
        let prev_pending = std::mem::replace(&mut self.pending_blobs, next_pending);
        let path = self.dir.join(segment_filename(seg_id));
        let (file, refused) = match self.write_start(&path, blobs, &encoded_kf) {
            Ok(written) => written,
            Err(err) => {
                // Nothing stays of a start that failed, however often it is tried again.
                let _ = fs::remove_file(&path);
                self.pending_blobs = prev_pending;
                self.sweep_blobs();
                return Err(err);
            }
        };
        let _ = sync_dir(&self.dir);
        let size_bytes = encoded_kf.len() as u64;

        self.next_segment_id = next_id;
        let mut hasher = Sha256::new();
        hasher.update(&encoded_kf);
        let referenced_blobs = self.cap_keyframe_blobs(keyframe.referenced_blobs());
        for &hash in &referenced_blobs {
            *self.keyframe_refs.entry(hash).or_insert(0) += 1;
        }
        self.active = Some(ActiveSegment {
            id: seg_id,
            path,
            file,
            size_bytes,
            keyframe_bytes: size_bytes,
            first_ms: at_ms,
            last_ms: at_ms,
            record_count: 1,
            hasher,
            referenced_blobs,
            torn: false,
        });
        // The newly captured keyframe now reflects the authoritative live image set; clear staged pins.
        self.pending_blobs.clear();
        self.non_ground_run.bytes = 0;
        // Emit any unflushable gap byte counts carried over from a full previous segment right after record 0.
        let _ = self.flush_pending_gaps(at_ms, max_file_bytes)?;

        // `evict_to_budget` sweeps unreferenced blobs both before checking budget and after evicting
        // any image-bearing segment, so images cleared within a single segment are always reclaimed.
        Ok((self.evict_to_budget(), refused))
    }

    /// Writes `blobs`, then the segment at `path` with its keyframe, and says which blobs were refused for
    /// want of room. Nothing is evicted for them: a crash, or a disk that fails here, leaves all that the
    /// keyframe takes the place of.
    fn write_start(
        &mut self,
        path: &Path,
        blobs: &[WalBlob],
        encoded_kf: &[u8],
    ) -> Result<(File, Vec<BlobHash>), WalError> {
        let mut refused = Vec::new();
        for blob in blobs {
            match self.store_blob(blob.encoding(), blob.bytes()) {
                Ok(_) => {}
                Err(WalError::LimitExceeded(LIVE_BLOB_REFUSAL)) => refused.push(hash_blob(blob.bytes())),
                Err(err) => return Err(err),
            }
        }
        self.disk(DiskOp::SyncKeyframe)?;
        Ok((write_new_segment(path, encoded_kf)?, refused))
    }

    /// Bytes left out of the recording for `reason` that no gap says yet.
    fn dropped_mut(&mut self, reason: GapReason) -> &mut u64 {
        match reason {
            GapReason::NonGroundCap => &mut self.non_ground_dropped,
            GapReason::BacklogOverflow => &mut self.overflow_dropped,
            GapReason::DiskError => &mut self.disk_dropped,
        }
    }

    fn note_dropped(&mut self, bytes: u64, reason: GapReason) {
        let dropped = self.dropped_mut(reason);
        *dropped = dropped.saturating_add(bytes);
    }

    /// Notes output at `at_ms` that is not going to be recorded, for the gap to come.
    fn leave_out(&mut self, at_ms: u64, bytes: u64, reason: GapReason) {
        self.monotonic_ms(at_ms);
        self.note_dropped(bytes, reason);
    }

    fn flush_pending_gaps(&mut self, at_ms: u64, max_file_bytes: u64) -> Result<bool, WalError> {
        for reason in [GapReason::NonGroundCap, GapReason::BacklogOverflow, GapReason::DiskError] {
            let dropped_bytes = *self.dropped_mut(reason);
            if dropped_bytes == 0 {
                continue;
            }
            if !self.append_record_capped(at_ms, &WalRecord::Gap { dropped_bytes, reason }, max_file_bytes)? {
                return Ok(false);
            }
            *self.dropped_mut(reason) = 0;
        }
        Ok(true)
    }

    /// Publish the loss so far without ending a non-ground run. A barrier or empty ground
    /// notification may leave this gap as the last write, so charge it to the budget here.
    fn flush_active_gaps(&mut self, at_ms: u64, max_file_bytes: u64) -> Result<bool, WalError> {
        if self.non_ground_dropped == 0 && self.overflow_dropped == 0 && self.disk_dropped == 0 {
            return Ok(true);
        }
        if self.active.is_none() {
            return Ok(false);
        }
        let complete = self.flush_pending_gaps(at_ms, max_file_bytes)?;
        self.evict_to_budget();
        Ok(complete)
    }

    /// Appends raw PTY output bytes to the active segment, enforcing the non-ground escape run cap.
    ///
    /// Returns [`RolloverHint::NeedKeyframe`] when the active segment has reached
    /// [`WalConfig::rollover_bytes`] or half the records it may hold and `vt_at_ground` is `true`, when
    /// a hard segment cap is hit, or when a run over the non-ground cap has ended: the chunk that
    /// ended it was left out too, and may have held more than the end of the sequence.
    pub fn record_output(&mut self, at_ms: u64, bytes: &[u8], vt_at_ground: bool) -> Result<RolloverHint, WalError> {
        self.record_output_capped(at_ms, bytes, vt_at_ground, crate::MAX_SEGMENT_FILE_BYTES)
    }

    pub(crate) fn record_output_capped(
        &mut self,
        at_ms: u64,
        bytes: &[u8],
        vt_at_ground: bool,
        max_file_bytes: u64,
    ) -> Result<RolloverHint, WalError> {
        if self.active.is_none() {
            return Err(WalError::CorruptSegment("no active segment"));
        }
        let previous_ms = self.last_at_ms;
        let at_ms = self.monotonic_ms(at_ms);

        let shed = self.non_ground_run.sheds(bytes.len(), vt_at_ground);
        // Date a pending gap at the last omitted chunk, before the return to ground.
        let flushed = if vt_at_ground { self.flush_active_gaps(previous_ms, max_file_bytes) } else { Ok(true) };
        if shed || !matches!(flushed, Ok(true)) {
            let reason = match flushed {
                Err(_) => GapReason::DiskError,
                Ok(_) if shed => GapReason::NonGroundCap,
                Ok(_) => GapReason::BacklogOverflow,
            };
            self.note_dropped(bytes.len() as u64, reason);
            flushed?;
            if !vt_at_ground {
                return Ok(RolloverHint::Continue);
            }
            let _ = self.flush_active_gaps(at_ms, max_file_bytes)?;
            return Ok(RolloverHint::NeedKeyframe);
        }

        // Hard ceiling leaving room for a final Gap record and 72-byte SegmentFooter so an active
        // segment can NEVER exceed `max_file_bytes` and brick subsequent reopen/reads.
        let footer_reserve = crate::SEGMENT_FOOTER_LEN as u64;
        let hard_data_cap = max_file_bytes.saturating_sub(footer_reserve).saturating_sub(1024);
        if !bytes.is_empty() {
            let mut hit_hard_cap = false;
            let mut shed_bytes = 0u64;
            let mut written = 0;
            for chunk in bytes.chunks(MAX_RECORD_PAYLOAD) {
                let framed_len = (crate::RECORD_HEADER_LEN
                    .saturating_add(chunk.len())
                    .saturating_add(crate::RECORD_TRAILER_LEN)) as u64;
                let (cur_size, records) = self.active.as_ref().map_or((0, 0), |a| (a.size_bytes, a.record_count));
                if hit_hard_cap
                    || cur_size.saturating_add(framed_len) > hard_data_cap
                    || records >= MAX_SEGMENT_RECORDS - RESERVED_RECORDS
                {
                    hit_hard_cap = true;
                    shed_bytes = shed_bytes.saturating_add(chunk.len() as u64);
                    continue;
                }
                if let Err(err) = self.append_record_capped(at_ms, &WalRecord::Output(chunk.to_vec()), max_file_bytes) {
                    self.note_dropped((bytes.len() - written) as u64, GapReason::DiskError);
                    return Err(err);
                }
                written += chunk.len();
            }
            if hit_hard_cap {
                self.note_dropped(shed_bytes, GapReason::BacklogOverflow);
                let _ = self.flush_pending_gaps(at_ms, max_file_bytes)?;
                self.evict_to_budget();
                return Ok(RolloverHint::NeedKeyframe);
            }
            self.evict_to_budget();
        }

        let needs_rollover = vt_at_ground
            && self.active.as_ref().is_some_and(|a| {
                a.size_bytes >= self.config.rollover_bytes(a.keyframe_bytes)
                    || a.record_count >= MAX_SEGMENT_RECORDS / 2
            });
        Ok(if needs_rollover { RolloverHint::NeedKeyframe } else { RolloverHint::Continue })
    }

    /// Appends a `Resize` record to the active segment (returning [`RolloverHint::NeedKeyframe`] if
    /// the hard segment file cap prevents appending without a rollover).
    pub fn record_resize(&mut self, at_ms: u64, size: GridSize, cell_px: CellPx) -> Result<RolloverHint, WalError> {
        self.record_control_capped(at_ms, &WalRecord::Resize { size, cell_px }, crate::MAX_SEGMENT_FILE_BYTES)
    }

    /// Appends a `Marks` record to the active segment (returning [`RolloverHint::NeedKeyframe`] if
    /// the hard segment file cap prevents appending without a rollover).
    pub fn record_marks(&mut self, at_ms: u64, key: Option<MarksKey>, last_seq: u64) -> Result<RolloverHint, WalError> {
        self.record_control_capped(at_ms, &WalRecord::Marks { key, last_seq }, crate::MAX_SEGMENT_FILE_BYTES)
    }

    /// Appends an explicit `Gap` marker to the active segment (returning [`RolloverHint::NeedKeyframe`]
    /// if the hard segment file cap prevents appending without a rollover).
    pub fn record_gap(&mut self, at_ms: u64, dropped_bytes: u64, reason: GapReason) -> Result<RolloverHint, WalError> {
        self.record_gap_capped(at_ms, dropped_bytes, reason, crate::MAX_SEGMENT_FILE_BYTES)
    }

    pub(crate) fn record_gap_capped(
        &mut self,
        at_ms: u64,
        dropped_bytes: u64,
        reason: GapReason,
        max_file_bytes: u64,
    ) -> Result<RolloverHint, WalError> {
        let hint = self.record_control_capped(at_ms, &WalRecord::Gap { dropped_bytes, reason }, max_file_bytes);
        if self.active.is_some() && !matches!(hint, Ok(RolloverHint::Continue)) {
            self.note_dropped(dropped_bytes, reason);
        }
        hint
    }

    pub(crate) fn record_control_capped(
        &mut self,
        at_ms: u64,
        record: &WalRecord,
        max_file_bytes: u64,
    ) -> Result<RolloverHint, WalError> {
        if self.active.is_none() {
            return Err(WalError::CorruptSegment("no active segment"));
        }
        let previous_ms = self.last_at_ms;
        let at_ms = self.monotonic_ms(at_ms);
        // A resize, marks update or explicit backlog gap can arrive during a non-ground run.
        // Keep the loss before that control without resetting the run's byte count.
        if !self.flush_active_gaps(previous_ms, max_file_bytes)? {
            return Ok(RolloverHint::NeedKeyframe);
        }
        let written = self.append_record_capped(at_ms, record, max_file_bytes)?;
        if !written {
            return Ok(RolloverHint::NeedKeyframe);
        }
        self.evict_to_budget();
        Ok(RolloverHint::Continue)
    }

    /// Seals the currently active segment by flushing pending gaps, syncing data,
    /// appending its 72-byte [`SegmentFooter`], and syncing again. Keeps `self.active` intact on
    /// I/O error so no segment is orphaned.
    pub fn seal_active(&mut self) -> Result<(), WalError> {
        self.seal_active_capped(crate::MAX_SEGMENT_FILE_BYTES)
    }

    pub(crate) fn seal_active_capped(&mut self, max_file_bytes: u64) -> Result<(), WalError> {
        self.seal_active_at(self.last_at_ms, max_file_bytes)
    }

    fn seal_active_at(&mut self, at_ms: u64, max_file_bytes: u64) -> Result<(), WalError> {
        if self.active.is_some() {
            let _ = self.flush_pending_gaps(at_ms, max_file_bytes)?;
        }
        self.non_ground_run.bytes = 0;

        let Some(active) = self.active.as_mut() else {
            return Ok(());
        };
        if active.size_bytes.saturating_add(crate::SEGMENT_FOOTER_LEN as u64) > max_file_bytes {
            return Err(WalError::LimitExceeded("WAL segment file"));
        }
        active.cut_torn()?;
        active.file.sync_data()?;

        let footer = SegmentFooter {
            first_ms: active.first_ms,
            last_ms: active.last_ms,
            records_end_offset: active.size_bytes,
            record_count: active.record_count,
            records_sha256: active.hasher.clone().finalize().into(),
        };
        let encoded_footer = footer.encode();
        active.write(&encoded_footer)?;
        if let Err(err) = active.file.sync_data() {
            active.torn = true;
            return Err(WalError::Io(err));
        }
        let _ = sync_dir(&self.dir);

        let sealed = self.active.take().expect("checked Some above");
        let sealed_bytes = sealed.size_bytes.saturating_add(encoded_footer.len() as u64);
        self.closed_bytes = self.closed_bytes.saturating_add(sealed_bytes);
        self.closed.push_back(ClosedSegment {
            id: sealed.id,
            path: sealed.path,
            size_bytes: sealed_bytes,
            referenced_blobs: sealed.referenced_blobs,
        });
        Ok(())
    }

    /// Evicts oldest unpinned closed segments until aggregate segment + blob bytes fit within
    /// `config.budget_bytes`, sweeping unreferenced blobs before and during eviction so freeing a
    /// large image blob immediately credits the budget without cascading through unrelated segments.
    /// Stops at the first segment that is pinned or cannot be deleted, so it never leaves a hole in
    /// the timeline; the next eviction tries it again. While no segment is being written, the newest
    /// one stays whatever its size: its keyframe is the only way back to the session's screen.
    pub fn evict_to_budget(&mut self) -> EvictionReport {
        let mut report = EvictionReport { swept_blobs: self.sweep_blobs(), ..EvictionReport::default() };
        while self.total_segment_bytes().saturating_add(self.blob_bytes) > self.config.budget_bytes {
            let Some(seg) = self.closed.front() else {
                break;
            };
            if self.active.is_none() && self.closed.len() == 1 {
                break;
            }
            let unlinked = self.registry.try_unlink_if_unpinned(self.claim.canonical_dir(), seg.id, || {
                self.disk(DiskOp::Evict)?;
                remove_file_if_present(&seg.path)
            });
            match unlinked {
                Ok(true) => {}
                Ok(false) => {
                    report.skipped_pinned += 1;
                    break;
                }
                Err(_) => {
                    report.skipped_failed += 1;
                    break;
                }
            }
            let Some(seg) = self.closed.pop_front() else {
                break;
            };
            self.closed_bytes = self.closed_bytes.saturating_sub(seg.size_bytes);
            report.evicted_segments += 1;
            report.swept_blobs += self.release_keyframe_refs(&seg.referenced_blobs);
        }
        report
    }

    /// The place of the wall-clock time `at_ms` in the recording's timeline, which never goes back:
    /// when the wall clock does (it was ahead for a while, or whoever wrote the recording last had
    /// one that was), the timeline goes on from the last timestamp written at the clock's pace,
    /// instead of standing still, until the clock is past it again. At most
    /// [`MAX_WAL_TIMESTAMP_MS`], which a reader refuses past.
    fn monotonic_ms(&mut self, at_ms: u64) -> u64 {
        self.clock_ahead_ms =
            if at_ms < self.last_at_ms { self.clock_ahead_ms.max(self.last_at_ms - at_ms) } else { 0 };
        self.last_at_ms = at_ms.saturating_add(self.clock_ahead_ms).min(MAX_WAL_TIMESTAMP_MS);
        self.last_at_ms
    }

    /// Where a test makes the disk fail; elsewhere nothing.
    fn disk(&self, _op: DiskOp) -> Result<(), WalError> {
        #[cfg(test)]
        if self.faults.lock().unwrap_or_else(|e| e.into_inner()).contains(&_op) {
            return Err(WalError::Io(std::io::Error::other("disk fault made by a test")));
        }
        Ok(())
    }

    pub(crate) fn append_record_capped(
        &mut self,
        at_ms: u64,
        record: &WalRecord,
        max_file_bytes: u64,
    ) -> Result<bool, WalError> {
        #[cfg(test)]
        let fault = self
            .disk(DiskOp::Append)
            .and_then(|()| self.disk(DiskOp::AppendAfter(self.active.as_ref().map_or(0, |a| a.record_count))));
        let Some(active) = self.active.as_mut() else {
            return Err(WalError::CorruptSegment("no active segment"));
        };
        self.encode_buf.clear();
        encode_framed_record(at_ms, record, &mut self.encode_buf)?;
        let max_records_end = max_file_bytes.saturating_sub(crate::SEGMENT_FOOTER_LEN as u64);
        if active.size_bytes.saturating_add(self.encode_buf.len() as u64) > max_records_end
            || active.record_count >= MAX_SEGMENT_RECORDS
        {
            return Ok(false);
        }
        #[cfg(test)]
        if let Err(err) = fault {
            active.write(&self.encode_buf[..self.encode_buf.len().div_ceil(2)])?;
            active.torn = true;
            return Err(err);
        }
        active.write(&self.encode_buf)?;
        active.hasher.update(&self.encode_buf);
        active.size_bytes = active.size_bytes.saturating_add(self.encode_buf.len() as u64);
        active.last_ms = active.last_ms.max(at_ms);
        active.record_count = active.record_count.saturating_add(1);
        Ok(true)
    }
}

/// The commands a worker has yet to do, each with the output bytes it is charged for.
pub(crate) type CommandQueue = VecDeque<(usize, WorkerCmd)>;

pub(crate) enum WorkerCmd {
    StartSegment { seq: u64, at_ms: u64, keyframe: Box<KeyframeV2>, blobs: Vec<WalBlob> },
    Output { at_ms: u64, bytes: Vec<u8>, vt_at_ground: bool },
    Resize { at_ms: u64, size: GridSize, cell_px: CellPx },
    Marks { at_ms: u64, key: Option<MarksKey>, last_seq: u64 },
    BacklogGap { at_ms: u64, dropped_bytes: u64 },
    Blob { seq: u64, blob: WalBlob },
    LiveBlobs(HashSet<BlobHash>),
    Seal,
    FlushBarrier(mpsc::SyncSender<Result<(), String>>),
}

#[derive(Default)]
struct QueueState {
    /// Starts admitted but not yet popped. Each covers all the commands ahead of it.
    queued_starts: usize,
    tail_run: NonGroundRun,
    /// Whether the writer will leave out the output queued last.
    tail_shed: bool,
    queue: CommandQueue,
    queued_bytes: usize,
    control_queued: usize,
    next_blob_seq: u64,
    closed: bool,
}

/// What a [`WalHandle`] and its worker share.
#[derive(Default)]
pub(crate) struct Shared {
    queue: Mutex<QueueState>,
    /// Signalled when a command is queued or the queue is closed.
    queued: Condvar,
    failed: AtomicBool,
    done: AtomicBool,
    rollover_needed: AtomicBool,
    has_refused_live_blobs: AtomicBool,
    pub(crate) refused_live_blobs: Mutex<RefusedBlobState>,
    live_blob_headroom_freed: AtomicBool,
    submitted_blob_seq: AtomicU64,
    pub(crate) completed_blob_seq: AtomicU64,
}

impl Shared {
    fn lock_queue(&self) -> MutexGuard<'_, QueueState> {
        self.queue.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn refuse_live_blobs(&self, hashes: impl IntoIterator<Item = BlobHash>) {
        let mut refused = self.refused_live_blobs.lock().unwrap_or_else(|e| e.into_inner());
        for hash in hashes {
            record_refused_live_blob(&mut refused, hash, MAX_REFUSED_LIVE_BLOBS);
            self.has_refused_live_blobs.store(true, Ordering::Release);
        }
    }

    /// Says that the blobs of the command `seq` are dealt with, `res` being how that went. The owner takes
    /// those not refused by then for written, so after a failure all are refused first.
    fn blobs_done(&self, seq: u64, res: Result<(), WalError>) -> Result<(), WalError> {
        if res.is_err() {
            self.refuse_every_live_blob();
        }
        self.completed_blob_seq.store(seq, Ordering::Release);
        res
    }

    /// Has the owner forget which blobs are on the disk.
    fn refuse_every_live_blob(&self) {
        let mut refused = self.refused_live_blobs.lock().unwrap_or_else(|e| e.into_inner());
        *refused = RefusedBlobState { hashes: Vec::new(), overflowed: true };
        self.has_refused_live_blobs.store(true, Ordering::Release);
    }
}

/// Closes the queue when the worker ends, also by a panic, which leaves the recording failed for
/// good. Nothing is queued past it, and whoever waits for a barrier is let go.
struct WorkerExit<W: Fn()> {
    shared: Arc<Shared>,
    wake: W,
}

impl<W: Fn()> Drop for WorkerExit<W> {
    fn drop(&mut self) {
        let mut state = self.shared.lock_queue();
        state.closed = true;
        state.queue.clear();
        self.shared.done.store(true, Ordering::Release);
        drop(state);
        if thread::panicking() {
            self.shared.rollover_needed.store(false, Ordering::Release);
            self.shared.failed.store(true, Ordering::Release);
            (self.wake)();
        }
    }
}

/// Shared background WAL worker thread factory.
pub struct WalWorker;

impl WalWorker {
    /// Spawns a background thread owning `writer` with bounded backlog shedding.
    pub fn spawn(writer: WalWriter) -> Result<WalHandle, WalError> {
        Self::spawn_with_wake(writer, || {})
    }

    /// Also wakes the owner when a rollover first becomes pending, after publishing the hint, and
    /// when [`WalHandle::is_failed`] changes. The callback runs on the writer thread outside the
    /// queue lock. It must only signal the owner, never wait for the owner or the worker.
    ///
    /// [`WalError::Io`] when the thread cannot be started; `writer` is dropped then, which lets go
    /// of its directory.
    pub fn spawn_with_wake(writer: WalWriter, wake: impl Fn() + Send + 'static) -> Result<WalHandle, WalError> {
        writer.disk(DiskOp::StartThread)?;
        let max_backlog = writer.config().max_backlog_bytes;
        let max_blob = writer.config().max_blob_bytes();
        let writer_state = Some(writer.claim.state());
        let queue = QueueState { tail_run: writer.non_ground_run, ..QueueState::default() };
        let shared = Arc::new(Shared { queue: Mutex::new(queue), ..Shared::default() });
        let exit = WorkerExit { shared: Arc::clone(&shared), wake };
        let thread = thread::Builder::new().name(String::from("apack-wal")).spawn(move || {
            // The writer is dropped before `exit`: once the worker is done, its directory is free.
            Worker { writer, shared: &exit.shared, wake: &exit.wake, down: None }.run();
        })?;
        Ok(WalHandle { shared, max_backlog, max_blob, writer_state, thread: Some(thread) })
    }
}

pub(crate) const fn should_worker_wait(queue_empty: bool, closed: bool) -> bool {
    queue_empty && !closed
}

pub(crate) fn try_reserve_control_slot(closed: bool, control_queued: &mut usize) -> bool {
    if closed || *control_queued >= MAX_CONTROL_QUEUE_LEN {
        return false;
    }
    *control_queued += 1;
    true
}

/// Each record has a single timestamp and ends at one parser state. Merging across
/// either boundary would change seek results or non-ground accounting.
pub(crate) fn try_coalesce_output(
    prev_bytes: &mut Vec<u8>,
    prev_stamp: (u64, bool),
    next_bytes: &[u8],
    next_stamp: (u64, bool),
    max_payload: usize,
) -> bool {
    if prev_stamp != next_stamp || prev_bytes.len().saturating_add(next_bytes.len()) > max_payload {
        return false;
    }
    prev_bytes.extend_from_slice(next_bytes);
    true
}

const MAX_REFUSED_LIVE_BLOBS: usize = 256;

/// Outcome of draining asynchronously refused live-blob hashes from [`WalHandle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefusedLiveBlobs {
    /// Exact set of refused hashes (empty when none were refused).
    Hashes(Vec<BlobHash>),
    /// More than the bounded refusal buffer were refused; callers must clear their local
    /// persisted-blob cache and re-sync active blobs (idempotent O(1) for blobs already on disk).
    Overflowed,
}

#[derive(Default)]
pub(crate) struct RefusedBlobState {
    pub(crate) hashes: Vec<BlobHash>,
    pub(crate) overflowed: bool,
}

pub(crate) fn record_refused_live_blob(state: &mut RefusedBlobState, hash: BlobHash, cap: usize) {
    if state.overflowed || state.hashes.contains(&hash) {
        return;
    }
    if state.hashes.len() < cap {
        state.hashes.push(hash);
    } else {
        state.hashes.clear();
        state.overflowed = true;
    }
}

/// How long to wait before starting again after a failure, `last` being the wait before the attempt
/// that failed now, if it was one.
pub(crate) fn next_retry_delay(last: Option<Duration>) -> Duration {
    last.map_or(MIN_RETRY_DELAY, |delay| delay.saturating_mul(2).min(MAX_RETRY_DELAY))
}

/// Why nothing is being recorded.
pub(crate) struct Down {
    error: String,
    /// The wait before the next attempt to start again.
    delay: Duration,
    /// When to ask for the keyframe to start again with; `None` once it has been asked for.
    retry_at: Option<Instant>,
}

pub(crate) struct Worker<'a> {
    pub(crate) writer: WalWriter,
    pub(crate) shared: &'a Shared,
    pub(crate) wake: &'a dyn Fn(),
    /// Set by any write that fails, until a new segment has been started.
    pub(crate) down: Option<Down>,
}

impl Worker<'_> {
    fn run(mut self) {
        while let Some(cmd) = self.next_cmd() {
            match cmd {
                WorkerCmd::FlushBarrier(reply) => {
                    let _ = reply.send(self.flush());
                }
                cmd if self.down.is_some() => self.leave_out(cmd),
                cmd => {
                    if let Err(err) = self.apply(cmd) {
                        self.fail(&err);
                    }
                }
            }
        }
        let _ = self.writer.flush_active_gaps(self.writer.last_at_ms, MAX_SEGMENT_FILE_BYTES);
    }

    /// Waits for the next command, asking for a keyframe to start again with when it is time to.
    /// `None` once the queue is closed and empty.
    fn next_cmd(&mut self) -> Option<WorkerCmd> {
        let mut state = self.shared.lock_queue();
        loop {
            let retry_in = self
                .down
                .as_ref()
                .and_then(|down| down.retry_at)
                .map(|at| at.saturating_duration_since(Instant::now()));
            if retry_in.is_some_and(|left| left.is_zero()) {
                self.down.as_mut()?.retry_at = None;
                drop(state);
                self.request_rollover();
                state = self.shared.lock_queue();
                continue;
            }
            if !should_worker_wait(state.queue.is_empty(), state.closed) {
                break;
            }
            state = match retry_in {
                Some(left) => self.shared.queued.wait_timeout(state, left).unwrap_or_else(|e| e.into_inner()).0,
                None => self.shared.queued.wait(state).unwrap_or_else(|e| e.into_inner()),
            };
        }
        let (cost, cmd) = state.queue.pop_front()?;
        state.queued_bytes = state.queued_bytes.saturating_sub(cost);
        if matches!(cmd, WorkerCmd::StartSegment { .. }) {
            state.queued_starts -= 1;
        }
        if matches!(
            cmd,
            WorkerCmd::StartSegment { .. }
                | WorkerCmd::Resize { .. }
                | WorkerCmd::Marks { .. }
                | WorkerCmd::LiveBlobs(_)
        ) || matches!(&cmd, WorkerCmd::Output { bytes, .. } if bytes.is_empty())
        {
            state.control_queued = state.control_queued.saturating_sub(1);
        }
        Some(cmd)
    }

    /// The shard may already have chosen its idle timeout when a write completes, so it is woken.
    /// Publication is serialized with keyframe admission: older writes can finish after the shard
    /// has queued their keyframe. Never wakes while holding the lock.
    fn request_rollover(&self) {
        let state = self.shared.lock_queue();
        if state.queued_starts == 0 && !self.shared.rollover_needed.swap(true, Ordering::Release) {
            drop(state);
            (self.wake)();
        }
    }

    fn note_hint(&self, hint: RolloverHint) {
        if hint == RolloverHint::NeedKeyframe {
            self.request_rollover();
        }
    }

    fn flush(&mut self) -> Result<(), String> {
        if let Some(down) = &self.down {
            return Err(down.error.clone());
        }
        match self.writer.flush_active_gaps(self.writer.last_at_ms, MAX_SEGMENT_FILE_BYTES) {
            Ok(true) => Ok(()),
            Ok(false) => {
                self.request_rollover();
                Err("pending WAL gap requires a new segment".to_owned())
            }
            Err(err) => {
                self.fail(&err);
                Err(err.to_string())
            }
        }
    }

    /// Stops recording until a new segment can be started, and says when to try.
    fn fail(&mut self, err: &WalError) {
        let delay = next_retry_delay(self.down.as_ref().map(|down| down.delay));
        self.down = Some(Down { error: err.to_string(), delay, retry_at: Some(Instant::now() + delay) });
        self.shared.refuse_every_live_blob();
        self.shared.rollover_needed.store(false, Ordering::Release);
        if !self.shared.failed.swap(true, Ordering::AcqRel) {
            (self.wake)();
        }
    }

    /// What becomes of `cmd` while nothing is being recorded: a start is an attempt to record again,
    /// output is counted as missing, and the keyframe to come has the rest.
    fn leave_out(&mut self, cmd: WorkerCmd) {
        match cmd {
            WorkerCmd::StartSegment { .. } => match self.apply(cmd) {
                Ok(()) => {
                    self.down = None;
                    self.shared.failed.store(false, Ordering::Release);
                    (self.wake)();
                }
                Err(err) => self.fail(&err),
            },
            WorkerCmd::Output { at_ms, bytes, .. } => {
                self.writer.leave_out(at_ms, bytes.len() as u64, GapReason::DiskError);
            }
            WorkerCmd::BacklogGap { at_ms, dropped_bytes } => {
                self.writer.leave_out(at_ms, dropped_bytes, GapReason::BacklogOverflow);
            }
            WorkerCmd::Blob { seq, blob } => {
                self.shared.refuse_live_blobs([hash_blob(blob.bytes())]);
                self.shared.completed_blob_seq.store(seq, Ordering::Release);
            }
            // Deleting what left the screen may be what makes room again.
            WorkerCmd::LiveBlobs(live) => self.retain_live_blobs(&live),
            // The segment the failure left behind may be sealed all the same, saying what is missing.
            WorkerCmd::Seal => {
                let _ = self.writer.seal_active();
            }
            WorkerCmd::Resize { .. } | WorkerCmd::Marks { .. } | WorkerCmd::FlushBarrier(_) => {}
        }
    }

    pub(crate) fn apply(&mut self, cmd: WorkerCmd) -> Result<(), WalError> {
        let recording = self.writer.active_segment_id().is_some();
        match cmd {
            WorkerCmd::StartSegment { seq, at_ms, keyframe, blobs } => {
                let before = self.writer.unevictable_blob_bytes();
                let res = self.writer.start_segment_with_keyframe_and_blobs_capped(
                    at_ms,
                    &keyframe,
                    &blobs,
                    MAX_SEGMENT_FILE_BYTES,
                );
                let res = res.map(|(_, refused)| self.shared.refuse_live_blobs(refused));
                self.note_headroom(before);
                self.shared.blobs_done(seq, res)
            }
            WorkerCmd::Output { .. } | WorkerCmd::Resize { .. } | WorkerCmd::Marks { .. } if !recording => {
                self.request_rollover();
                Ok(())
            }
            WorkerCmd::Output { at_ms, bytes, vt_at_ground } => {
                self.writer.record_output(at_ms, &bytes, vt_at_ground).map(|hint| self.note_hint(hint))
            }
            WorkerCmd::Resize { at_ms, size, cell_px } => {
                self.writer.record_resize(at_ms, size, cell_px).map(|hint| self.note_hint(hint))
            }
            WorkerCmd::Marks { at_ms, key, last_seq } => {
                self.writer.record_marks(at_ms, key, last_seq).map(|hint| self.note_hint(hint))
            }
            WorkerCmd::BacklogGap { at_ms, dropped_bytes } if recording => self
                .writer
                .record_gap(at_ms, dropped_bytes, GapReason::BacklogOverflow)
                .map(|hint| self.note_hint(hint)),
            WorkerCmd::BacklogGap { .. } => Ok(()),
            // A blob refused for taking the images on screen past their share of the budget
            // is not kept; record its exact hash so the caller invalidates ONLY that hash
            // from its local persisted-blob cache and retries once headroom frees up (`L4`).
            WorkerCmd::Blob { seq, blob } => {
                let res = match self.writer.write_blob(blob.encoding(), blob.bytes()) {
                    Ok(_) => Ok(()),
                    Err(WalError::LimitExceeded(LIVE_BLOB_REFUSAL)) => {
                        self.shared.refuse_live_blobs([hash_blob(blob.bytes())]);
                        Ok(())
                    }
                    Err(err) => Err(err),
                };
                self.shared.blobs_done(seq, res)
            }
            WorkerCmd::LiveBlobs(live) => {
                self.retain_live_blobs(&live);
                Ok(())
            }
            WorkerCmd::Seal => self.writer.seal_active(),
            WorkerCmd::FlushBarrier(_) => Ok(()),
        }
    }

    fn retain_live_blobs(&mut self, live: &HashSet<BlobHash>) {
        let before = self.writer.unevictable_blob_bytes();
        let _ = self.writer.retain_live_blobs(live);
        self.note_headroom(before);
    }

    fn note_headroom(&self, before: u64) {
        if self.writer.unevictable_blob_bytes() < before {
            self.shared.live_blob_headroom_freed.store(true, Ordering::Release);
        }
    }
}

/// Non-blocking handle to a background [`WalWorker`] thread.
pub struct WalHandle {
    shared: Arc<Shared>,
    max_backlog: usize,
    max_blob: u64,
    writer_state: Option<Arc<WriterState>>,
    thread: Option<JoinHandle<()>>,
}

pub(crate) fn try_reserve_backlog(queued: &mut usize, cost: usize, max_backlog: usize) -> bool {
    let next = queued.saturating_add(cost);
    if next > max_backlog {
        return false;
    }
    *queued = next;
    true
}

pub(crate) fn try_reserve_blob_backlog(queued: &mut usize, cost: usize, max_backlog: usize) -> bool {
    // Allow at most ONE oversized blob/keyframe (`cost > max_backlog`) while the queue is still
    // within normal budget (`*queued <= max_backlog`), so a tiny trailing `\x1b\\` or prompt chunk
    // never starves a valid >16 MiB image blob while capping total backlog at `max_backlog + cost`.
    if cost > max_backlog && *queued <= max_backlog {
        *queued = queued.saturating_add(cost);
        return true;
    }
    try_reserve_backlog(queued, cost, max_backlog)
}

fn push_backlog_gap_locked(state: &mut QueueState, at_ms: u64, dropped_bytes: u64) {
    if let Some((_, WorkerCmd::BacklogGap { at_ms: gap_ms, dropped_bytes: prev })) = state.queue.back_mut() {
        *prev = prev.saturating_add(dropped_bytes);
        *gap_ms = (*gap_ms).max(at_ms);
    } else {
        state.queue.push_back((0, WorkerCmd::BacklogGap { at_ms, dropped_bytes }));
    }
}

pub(crate) const fn can_admit_segment_locked(
    closed: bool,
    control_queued: usize,
    queued_bytes: usize,
    max_backlog: usize,
) -> bool {
    !closed && control_queued < MAX_CONTROL_QUEUE_LEN && queued_bytes <= max_backlog
}

impl WalHandle {
    /// Returns the configured maximum async backlog byte cap for this handle.
    pub fn max_backlog_bytes(&self) -> usize {
        self.max_backlog
    }

    /// The largest image blob the recording keeps ([`WalConfig::max_blob_bytes`]): a larger one is
    /// refused by [`Self::write_blob`], and is never worth retrying.
    pub fn max_blob_bytes(&self) -> u64 {
        self.max_blob
    }

    /// Whether output is missing from the recording: a write failed, and no segment could be started
    /// since; or the worker died, and none ever will.
    pub fn is_failed(&self) -> bool {
        self.shared.failed.load(Ordering::Acquire)
    }

    /// Whether a keyframe is of no use now: the recording has failed, and the worker has not asked
    /// for one to start again with yet ([`Self::rollover_needed`]).
    pub fn waits_to_retry(&self) -> bool {
        self.is_failed() && !self.rollover_needed()
    }

    /// Returns `true` if the background writer currently has an unconsumed
    /// [`RolloverHint::NeedKeyframe`] without clearing the flag.
    pub fn rollover_needed(&self) -> bool {
        self.shared.rollover_needed.load(Ordering::Acquire)
    }

    /// Returns `true` once when the background writer reports [`RolloverHint::NeedKeyframe`],
    /// atomically clearing the flag so the caller can capture and submit a fresh keyframe.
    pub fn take_rollover_needed(&self) -> bool {
        self.shared.rollover_needed.swap(false, Ordering::AcqRel)
    }

    /// Drains and returns the exact hashes (or [`RefusedLiveBlobs::Overflowed`]) of any blobs
    /// asynchronously refused by the background writer under `LIVE_BLOB_REFUSAL`, so the caller
    /// invalidates only those hashes without re-enqueuing already-persisted blobs (`L4`).
    pub fn take_refused_live_blobs(&self) -> RefusedLiveBlobs {
        if !self.shared.has_refused_live_blobs.swap(false, Ordering::AcqRel) {
            return RefusedLiveBlobs::Hashes(Vec::new());
        }
        let mut state = self.shared.refused_live_blobs.lock().unwrap_or_else(|e| e.into_inner());
        let taken = std::mem::take(&mut *state);
        if taken.overflowed { RefusedLiveBlobs::Overflowed } else { RefusedLiveBlobs::Hashes(taken.hashes) }
    }

    /// Returns `true` if the background writer has an unconsumed headroom-freed notification.
    pub fn has_live_blob_headroom_freed(&self) -> bool {
        self.shared.live_blob_headroom_freed.load(Ordering::Acquire)
    }

    /// Returns `true` once after the background writer's `retain_live_blobs` or `StartSegment`
    /// reduced unevictable blob bytes, signaling that previously refused live blobs may now fit (`L4`).
    pub fn take_live_blob_headroom_freed(&self) -> bool {
        self.shared.live_blob_headroom_freed.swap(false, Ordering::AcqRel)
    }

    /// Returns the monotonic sequence number of the latest enqueued blob or segment-blob write.
    pub fn blob_write_seq(&self) -> u64 {
        self.shared.submitted_blob_seq.load(Ordering::Acquire)
    }

    /// Returns the monotonic sequence number of the latest blob or segment-blob write finished by
    /// the background worker (synchronized `Release` after updating `refused_live_blobs`).
    pub fn completed_blob_seq(&self) -> u64 {
        self.shared.completed_blob_seq.load(Ordering::Acquire)
    }

    /// Lightweight O(1) preflight matching [`Self::start_segment`] admission rules 1:1 so callers
    /// never waste `capture_keyframe()` work under partial backlog or before a failed recording may
    /// be tried again.
    pub fn can_accept_segment(&self) -> bool {
        if self.waits_to_retry() {
            return false;
        }
        let state = self.shared.lock_queue();
        can_admit_segment_locked(state.closed, state.control_queued, state.queued_bytes, self.max_backlog)
    }

    /// Enqueues a new segment starting with `keyframe` using strictly monotonic admission
    /// (`!closed && control_queued < MAX_CONTROL_QUEUE_LEN && queued_bytes <= max_backlog`),
    /// matching [`Self::can_accept_segment`] 1:1 and charging `queued_bytes` so total peak memory
    /// stays bounded by `max_backlog + max_keyframe_bytes`.
    pub fn start_segment(&self, at_ms: u64, keyframe: KeyframeV2) -> bool {
        self.start_segment_with_blobs(at_ms, keyframe, Vec::new())
    }

    /// Like [`Self::start_segment`], also carrying any missing keyframe blobs so the worker writes
    /// them AFTER sealing the previous active segment (freeing its pinned blobs) and BEFORE
    /// publishing the new segment file on disk (`L4`).
    pub fn start_segment_with_blobs(
        &self,
        at_ms: u64,
        keyframe: KeyframeV2,
        blobs: Vec<(ImageEncoding, Vec<u8>)>,
    ) -> bool {
        !self.waits_to_retry() && self.enqueue_segment(at_ms, keyframe, blobs, self.max_backlog)
    }

    /// Enqueues a single terminal segment keyframe right before async close (bounded by
    /// [`MAX_CONTROL_QUEUE_LEN`]), allowing a short-lived session that just persisted a large
    /// `> max_backlog_bytes` image blob to commit its final keyframe before sealing without
    /// blocking the shard thread. A failed recording is tried once more with it, whenever the next
    /// attempt was due.
    pub fn start_segment_on_close(&self, at_ms: u64, keyframe: KeyframeV2) -> bool {
        self.start_segment_on_close_with_blobs(at_ms, keyframe, Vec::new())
    }

    /// Like [`Self::start_segment_on_close`], also carrying missing keyframe blobs to write after
    /// sealing the previous active segment and before creating the terminal segment file (`L4`).
    pub fn start_segment_on_close_with_blobs(
        &self,
        at_ms: u64,
        keyframe: KeyframeV2,
        blobs: Vec<(ImageEncoding, Vec<u8>)>,
    ) -> bool {
        self.enqueue_segment(at_ms, keyframe, blobs, usize::MAX)
    }

    fn enqueue_segment(
        &self,
        at_ms: u64,
        keyframe: KeyframeV2,
        blobs: Vec<(ImageEncoding, Vec<u8>)>,
        backlog_limit: usize,
    ) -> bool {
        let (wal_blobs, dropped_hashes) = self.filter_segment_blobs(blobs);
        let blob_bytes: usize = wal_blobs.iter().map(|b| b.bytes().len()).fold(0usize, usize::saturating_add);
        let cost = keyframe.estimated_memory_bytes().max(1).saturating_add(blob_bytes);
        let mut state = self.shared.lock_queue();
        if !can_admit_segment_locked(state.closed, state.control_queued, state.queued_bytes, backlog_limit) {
            return false;
        }
        state.queued_bytes = state.queued_bytes.saturating_add(cost);
        state.control_queued += 1;
        state.next_blob_seq = state.next_blob_seq.saturating_add(1);
        let seq = state.next_blob_seq;
        // Record refused dropped blobs BEFORE making `StartSegment { seq }` visible to the worker
        // so `completed_blob_seq.store(seq, Release)` strictly happens-after `refused_live_blobs`.
        self.shared.refuse_live_blobs(dropped_hashes);
        self.shared.submitted_blob_seq.store(seq, Ordering::Release);
        state
            .queue
            .push_back((cost, WorkerCmd::StartSegment { seq, at_ms, keyframe: Box::new(keyframe), blobs: wal_blobs }));
        state.queued_starts += 1;
        state.tail_run.bytes = 0;
        self.shared.rollover_needed.store(false, Ordering::Release);
        self.shared.queued.notify_one();
        true
    }

    fn filter_segment_blobs(&self, blobs: Vec<(ImageEncoding, Vec<u8>)>) -> (Vec<WalBlob>, Vec<BlobHash>) {
        let mut total = 0u64;
        let mut out = Vec::new();
        let mut dropped = Vec::new();
        for (enc, bytes) in blobs {
            let len = bytes.len() as u64;
            if len > self.max_blob {
                continue;
            }
            if total.saturating_add(len) > self.max_blob {
                dropped.push(hash_blob(&bytes));
                continue;
            }
            if let Ok(wb) = WalBlob::new(enc, bytes) {
                total = total.saturating_add(len);
                out.push(wb);
            }
        }
        (out, dropped)
    }

    /// Enqueues raw PTY output bytes without blocking; sheds with an in-order
    /// [`GapReason::BacklogOverflow`] record coalesced at the tail of the queue if overloaded.
    #[must_use = "a `false` return means output was shed to a BacklogGap and the caller should arm a rollover keyframe"]
    pub fn write_output(&self, at_ms: u64, bytes: Vec<u8>, vt_at_ground: bool) -> bool {
        let mut state = self.shared.lock_queue();
        if state.closed {
            return false;
        }
        if bytes.is_empty() {
            // Coalesce repeated empty ground notifications so zero-byte writes cannot grow the queue unboundedly.
            if matches!(
                state.queue.back(),
                Some((_, WorkerCmd::Output { bytes: prev, vt_at_ground: prev_g, .. }))
                    if prev.is_empty() && *prev_g == vt_at_ground
            ) {
                return true;
            }
            if !try_reserve_control_slot(state.closed, &mut state.control_queued) {
                return false;
            }
            state.tail_shed = state.tail_run.sheds(0, vt_at_ground);
            state.queue.push_back((0, WorkerCmd::Output { at_ms, bytes, vt_at_ground }));
            self.shared.queued.notify_one();
            return true;
        }
        let len = bytes.len();
        let cost = len.saturating_add(QUEUED_COMMAND_BYTES);
        if !try_reserve_backlog(&mut state.queued_bytes, cost, self.max_backlog) {
            push_backlog_gap_locked(&mut state, at_ms, len as u64);
            self.shared.queued.notify_one();
            return false;
        }
        // The writer leaves out whole chunks. Keep the last one of a kind separate from the first of
        // the other, even at the same time and parser state.
        let shed = state.tail_run.sheds(len, vt_at_ground);
        let same_fate = shed == std::mem::replace(&mut state.tail_shed, shed);
        if same_fate
            && let Some((prev_cost, WorkerCmd::Output { at_ms: prev_ms, bytes: prev_bytes, vt_at_ground: prev_g })) =
                state.queue.back_mut()
            && !prev_bytes.is_empty()
            && try_coalesce_output(prev_bytes, (*prev_ms, *prev_g), &bytes, (at_ms, vt_at_ground), MAX_RECORD_PAYLOAD)
        {
            *prev_cost = prev_cost.saturating_add(len);
            state.queued_bytes -= QUEUED_COMMAND_BYTES;
            return true;
        }
        state.queue.push_back((cost, WorkerCmd::Output { at_ms, bytes, vt_at_ground }));
        self.shared.queued.notify_one();
        true
    }

    /// Atomically enqueues a sequence of `(bytes, vt_at_ground)` output chunks under one backlog
    /// reservation (all-or-nothing), preventing multi-chunk Kitty `t=f`/`t=s` inline APC streams
    /// from shedding trailing `m=0;` terminators and leaving an unclosed `m=1` APC in the WAL.
    ///
    /// If they do not fit in `max_backlog_bytes`, writes ZERO
    /// chunks, records a single coalesced [`GapReason::BacklogOverflow`] gap, and returns `false`.
    pub fn write_output_atomic(&self, at_ms: u64, chunks: Vec<(Vec<u8>, bool)>) -> bool {
        let mut total_len = 0usize;
        let mut total_cost = 0usize;
        for (bytes, _) in chunks.iter().filter(|(bytes, _)| !bytes.is_empty()) {
            total_len = total_len.saturating_add(bytes.len());
            total_cost = total_cost.saturating_add(bytes.len()).saturating_add(QUEUED_COMMAND_BYTES);
        }
        if total_cost == 0 {
            return true;
        }
        let mut state = self.shared.lock_queue();
        if state.closed {
            return false;
        }
        if !try_reserve_backlog(&mut state.queued_bytes, total_cost, self.max_backlog) {
            push_backlog_gap_locked(&mut state, at_ms, total_len as u64);
            self.shared.queued.notify_one();
            return false;
        }
        for (bytes, vt_at_ground) in chunks {
            if bytes.is_empty() {
                continue;
            }
            let cost = bytes.len().saturating_add(QUEUED_COMMAND_BYTES);
            state.tail_shed = state.tail_run.sheds(bytes.len(), vt_at_ground);
            state.queue.push_back((cost, WorkerCmd::Output { at_ms, bytes, vt_at_ground }));
        }
        self.shared.queued.notify_one();
        true
    }

    /// Enqueues (or coalesces) an explicit [`GapReason::BacklogOverflow`] marker when an entire
    /// stream (e.g. a `> 16 MiB` resolved Kitty `t=f`/`t=s` image) exceeds `max_backlog_bytes`.
    pub fn record_backlog_gap(&self, at_ms: u64, dropped_bytes: u64) -> bool {
        if dropped_bytes == 0 {
            return false;
        }
        let mut state = self.shared.lock_queue();
        if state.closed {
            return false;
        }
        push_backlog_gap_locked(&mut state, at_ms, dropped_bytes);
        self.shared.queued.notify_one();
        true
    }

    /// Enqueues a `Resize` record. Returns `false` if the control queue is saturated or closed
    /// (caller must arm rollover so the next ground keyframe restores exact geometry).
    #[must_use]
    pub fn write_resize(&self, at_ms: u64, size: GridSize, cell_px: CellPx) -> bool {
        self.push_control(WorkerCmd::Resize { at_ms, size, cell_px })
    }

    /// Enqueues a `Marks` record. Returns `false` if the control queue is saturated or closed
    /// (caller must arm rollover so the next ground keyframe restores mark sequence state).
    #[must_use]
    pub fn write_marks(&self, at_ms: u64, key: Option<MarksKey>, last_seq: u64) -> bool {
        self.push_control(WorkerCmd::Marks { at_ms, key, last_seq })
    }

    /// Enqueues an immutable non-empty blob write (`blobs/<sha256>.<ext>`), respecting
    /// `max_backlog_bytes` while still admitting a single valid blob up to [`MAX_BLOB_FILE_BYTES`]
    /// when the queue is empty. Rejects empty/oversized blobs or writes after worker close without
    /// poisoning the background worker.
    pub fn write_blob(&self, encoding: ImageEncoding, bytes: Vec<u8>) -> bool {
        if bytes.len() as u64 > self.max_blob {
            return false;
        }
        let Ok(blob) = WalBlob::new(encoding, bytes) else {
            return false;
        };
        let cost = blob.bytes().len().saturating_add(QUEUED_COMMAND_BYTES);
        let mut state = self.shared.lock_queue();
        if state.closed || !try_reserve_blob_backlog(&mut state.queued_bytes, cost, self.max_backlog) {
            return false;
        }
        state.next_blob_seq = state.next_blob_seq.saturating_add(1);
        let seq = state.next_blob_seq;
        self.shared.submitted_blob_seq.store(seq, Ordering::Release);
        state.queue.push_back((cost, WorkerCmd::Blob { seq, blob }));
        self.shared.queued.notify_one();
        true
    }

    /// Tells the writer which image blobs the terminal holds now ([`WalWriter::retain_live_blobs`]),
    /// so blobs written since the latest keyframe that have left the screen are deleted without
    /// waiting for the next keyframe. Replaces a set still queued last; otherwise takes a control
    /// slot ([`MAX_CONTROL_QUEUE_LEN`]), returning `false` if none is free.
    pub fn set_live_blobs(&self, live: impl IntoIterator<Item = BlobHash>) -> bool {
        let live: HashSet<BlobHash> = live.into_iter().collect();
        let mut state = self.shared.lock_queue();
        if state.closed {
            return false;
        }
        if let Some((_, WorkerCmd::LiveBlobs(queued))) = state.queue.back_mut() {
            *queued = live;
            return true;
        }
        if !try_reserve_control_slot(state.closed, &mut state.control_queued) {
            return false;
        }
        state.queue.push_back((0, WorkerCmd::LiveBlobs(live)));
        self.shared.queued.notify_one();
        true
    }

    /// Enqueues an explicit active-segment seal (never starved by output queue length).
    pub fn seal(&self) -> bool {
        let mut state = self.shared.lock_queue();
        if state.closed {
            return false;
        }
        state.tail_run.bytes = 0;
        state.queue.push_back((0, WorkerCmd::Seal));
        self.shared.queued.notify_one();
        true
    }

    /// Blocks until every previously enqueued command has been applied and flushed to OS buffers.
    /// If a pending gap needs a new segment, returns an error and sets [`Self::rollover_needed`]
    /// so the caller can submit a keyframe and retry the barrier.
    pub fn flush_barrier(&self) -> Result<(), WalError> {
        self.flush_barrier_timeout(Duration::from_secs(30))
    }

    /// Blocks up to `timeout` until every previously enqueued command has been applied and flushed.
    pub fn flush_barrier_timeout(&self, timeout: Duration) -> Result<(), WalError> {
        if timeout.is_zero() {
            return Err(WalError::Timeout);
        }
        let (tx, rx) = mpsc::sync_channel(1);
        {
            let mut state = self.shared.lock_queue();
            if self.shared.done.load(Ordering::Acquire) {
                return Err(WalError::WorkerClosed);
            }
            state.queue.push_back((0, WorkerCmd::FlushBarrier(tx)));
            self.shared.queued.notify_one();
        }
        match rx.recv_timeout(timeout) {
            Ok(flushed) => flushed.map_err(|msg| WalError::Io(std::io::Error::other(msg))),
            // A worker that ends lets go of what is still queued.
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(WalError::WorkerClosed),
            Err(mpsc::RecvTimeoutError::Timeout) => Err(WalError::Timeout),
        }
    }

    /// Flushes pending work, shuts down the background worker thread, and joins it cleanly.
    ///
    /// If the flush barrier times out (e.g. hung disk), hands the worker thread off to the
    /// detached [`WalReaper`] via [`Self::close_async`] instead of blocking indefinitely in `join`.
    pub fn shutdown(self) -> Result<(), WalError> {
        self.shutdown_timeout(Duration::from_secs(30))
    }

    /// Bounded variant of [`Self::shutdown`] waiting up to `timeout` for the flush barrier before
    /// handing off to [`Self::close_async`].
    pub fn shutdown_timeout(mut self, timeout: Duration) -> Result<(), WalError> {
        let flush_res = self.flush_barrier_timeout(timeout);
        if matches!(flush_res, Err(WalError::Timeout)) {
            self.close_async();
            return Err(WalError::Timeout);
        }
        self.stop_thread();
        flush_res
    }

    /// Closes the worker queue without blocking and hands the worker thread to the process-global
    /// bounded [`WalReaper`], ensuring callers on hot threads never stall on slow or hung disks.
    pub fn close_async(self) {
        self.close_async_into(global_reaper());
    }

    /// Closes the worker queue without blocking and hands the worker thread to `reaper`.
    ///
    /// Transitions the writer's [`RecordingRegistry`] claim to `Finishing` before waking the worker
    /// so immediate post-exit `Spawn` / `Rewind` callers wait boundedly for sealing instead of
    /// failing spuriously with [`WalError::AlreadyClaimed`].
    pub fn close_async_into(mut self, reaper: &WalReaper) {
        if let Some(ws) = &self.writer_state {
            ws.mark_finishing();
        }
        {
            let mut state = self.shared.lock_queue();
            state.closed = true;
            self.shared.queued.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            reaper.reap(handle);
        }
    }

    #[cfg(test)]
    pub(crate) fn mark_closed_for_test(&self) {
        self.shared.lock_queue().closed = true;
    }

    /// A handle to a thread that runs `work` in place of the worker.
    #[cfg(test)]
    fn spawn_test(work: impl FnOnce() + Send + 'static) -> Self {
        let shared = Arc::new(Shared::default());
        let exit = WorkerExit { shared: Arc::clone(&shared), wake: || {} };
        let thread = thread::spawn(move || {
            let _exit = exit;
            work();
        });
        Self { shared, max_backlog: 1024, max_blob: MAX_BLOB_FILE_BYTES, writer_state: None, thread: Some(thread) }
    }

    #[cfg(test)]
    pub(crate) fn spawn_test_blocked(release: mpsc::Receiver<()>) -> Self {
        Self::spawn_test(move || {
            let _ = release.recv_timeout(Duration::from_secs(2));
        })
    }

    #[cfg(test)]
    pub(crate) fn spawn_test_panicking() -> Self {
        Self::spawn_test(|| panic!("simulated wal worker panic"))
    }

    fn push_control(&self, cmd: WorkerCmd) -> bool {
        let mut state = self.shared.lock_queue();
        if !try_reserve_control_slot(state.closed, &mut state.control_queued) {
            return false;
        }
        state.queue.push_back((0, cmd));
        self.shared.queued.notify_one();
        true
    }

    pub(crate) fn stop_thread(&mut self) {
        if let Some(ws) = &self.writer_state {
            ws.mark_finishing();
        }
        {
            let mut state = self.shared.lock_queue();
            state.closed = true;
            self.shared.queued.notify_all();
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WalHandle {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

/// Creates the segment file at `path` holding `keyframe`, on the disk once this returns. A file
/// already there is one a start that failed could not take away: no other has its ID.
fn write_new_segment(path: &Path, keyframe: &[u8]) -> Result<File, WalError> {
    remove_file_if_present(path)?;
    let mut file = create_private_append_file(path)?;
    file.write_all(keyframe)?;
    file.sync_data()?;
    Ok(file)
}

pub(crate) fn remove_file_if_present(path: &Path) -> Result<(), WalError> {
    unless_missing(fs::remove_file(path))?;
    Ok(())
}

fn blob_hash_bytes_in(blob_files: &BlobFiles, hash: BlobHash) -> u64 {
    blob_files.get(&hash).map_or(0, |files| files.iter().fold(0u64, |acc, &(_, len)| acc.saturating_add(len)))
}

/// Of `raw_refs`, in order, those whose files fit in `cap` together.
fn cap_keyframe_blobs_with(blob_files: &BlobFiles, cap: u64, raw_refs: Vec<BlobHash>) -> BTreeSet<BlobHash> {
    let mut total = 0u64;
    let mut kept = BTreeSet::new();
    for hash in raw_refs {
        let next = total.saturating_add(blob_hash_bytes_in(blob_files, hash));
        if next <= cap {
            total = next;
            kept.insert(hash);
        }
    }
    kept
}
