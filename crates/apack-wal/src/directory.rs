//! Safe recording directory setup, segment discovery, single-writer claims, and segment pinning.
//!
//! Safety invariants:
//! - Never clobbers a pre-existing non-empty directory that lacks a valid `meta.apkm` (while
//!   recovering cleanly from a crash mid-creation that left only `.meta.tmp-*` staging files).
//! - Refuses symbolic links and non-regular files at the recording root, `meta.apkm`, or segments.
//! - Enforces single-writer exclusivity per canonical recording directory within the process, and
//!   across processes with an exclusive OS lock on `<dir>/.lock` ([`lock_recording_dir`]).
//! - Coordinates segment discovery + pinning with budget eviction through one registry so
//!   $O(1)$ eviction never unlinks an open segment or races Windows delete-pending handles. The
//!   registry's lock, which every recording shares, is never held over disk I/O: a directory being
//!   listed and a segment being changed are reserved instead.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, TryLockError};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::WalError;
use crate::format::{META_LEN, RecordingMeta};
use crate::safe_fs::{
    create_private_dir, create_private_file, normalize_dir_path, open_regular_rw, read_regular_file_bounded, sync_dir,
    verify_private_dir_meta, verify_real_dir,
};

/// Maximum duration [`RecordingRegistry::claim_writer`] and [`WalReader::open`] wait for a
/// `Finishing` async-closing writer to flush, seal, and release its claim before timing out.
pub const WRITER_SETTLE_TIMEOUT: Duration = Duration::from_secs(5);

/// Canonical filename for recording metadata inside the recording directory.
pub const META_FILENAME: &str = "meta.apkm";

/// File in the recording directory a writer holds an exclusive OS lock on ([`lock_recording_dir`]).
pub const LOCK_FILENAME: &str = ".lock";

static META_TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Formats the canonical segment filename (`seg-000001.apks`) for `seg_id >= 1`.
pub fn segment_filename(seg_id: u64) -> String {
    format!("seg-{seg_id:06}.apks")
}

/// Parses a canonical segment filename (`seg-NNNNNN.apks`) into its strictly positive segment ID.
///
/// Rejects non-canonical leading zeros (e.g. `seg-0000001.apks`) and `u64::MAX` so segment IDs
/// map 1:1 with canonical filenames and `next_segment_id` can never saturate.
pub fn parse_segment_id(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("seg-")?.strip_suffix(".apks")?;
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let id = rest.parse::<u64>().ok()?;
    if id == 0 || id == u64::MAX || segment_filename(id) != name {
        return None;
    }
    Some(id)
}

/// Validates that `dir` exists as a private, non-symlink directory (or creates it privately with
/// `0o700` on Unix) WITHOUT touching or deleting any contents inside `dir`. Returns whether it was
/// created.
///
/// Callers opening a writer must acquire a [`WriterClaim`] BEFORE calling
/// [`prepare_claimed_recording_dir`] so a concurrent writer cannot delete an in-flight `.meta.tmp-*`
/// staging file before failing with [`WalError::AlreadyClaimed`].
pub(crate) fn ensure_recording_dir(dir: &Path) -> Result<bool, WalError> {
    let dir = normalize_dir_path(dir)?;
    match fs::symlink_metadata(&dir) {
        Ok(meta) => verify_private_dir_meta(&meta, WalError::ForeignDirectory).map(|()| false),
        Err(_) => {
            create_private_dir(&dir)?;
            Ok(true)
        }
    }
}

/// Claims `dir` to be written with `claim`, creating it if need be, and says whether it was created. The
/// writer that had it, which is waited for, can take it along: see [`CreatedDir`].
pub(crate) fn claim_recording_dir(
    dir: &Path,
    mut claim: impl FnMut() -> Result<WriterClaim, WalError>,
) -> Result<(bool, WriterClaim), WalError> {
    let mut created = ensure_recording_dir(dir)?;
    let claimed = match claim() {
        // Gone before it could be claimed.
        Err(WalError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            created |= ensure_recording_dir(dir)?;
            claim()?
        }
        claimed => claimed?,
    };
    created |= ensure_recording_dir(dir)?;
    Ok((created, claimed))
}

/// A directory a writer created for its recording, deleted when this drops if nothing was recorded
/// in it: a session that could not be started leaves no empty recording behind.
#[derive(Debug)]
pub(crate) struct CreatedDir(pub(crate) PathBuf);

impl Drop for CreatedDir {
    fn drop(&mut self) {
        let own = [META_FILENAME, LOCK_FILENAME];
        let is_own =
            |entry: io::Result<fs::DirEntry>| entry.is_ok_and(|e| own.iter().any(|name| e.file_name() == *name));
        if fs::read_dir(&self.0).is_ok_and(|mut entries| entries.all(is_own)) {
            for name in own {
                let _ = fs::remove_file(self.0.join(name));
            }
            let _ = fs::remove_dir(&self.0);
        }
    }
}

/// What a directory about to hold a recording holds, read without changing it.
pub(crate) enum DirContents {
    /// `meta.apkm` exists and validated as a real WAL metadata file.
    Recording,
    /// No `meta.apkm`; nothing but these `.meta.tmp-*` files left by a crash mid-creation, and
    /// perhaps the `.lock` file.
    Fresh(Vec<PathBuf>),
}

/// Reads what `dir` holds without changing it, refusing a directory with files of its own
/// ([`WalError::ForeignDirectory`]) or an invalid/symlink `meta.apkm` before anything is written
/// into it.
pub(crate) fn inspect_recording_dir(dir: &Path) -> Result<DirContents, WalError> {
    let dir = normalize_dir_path(dir)?;
    let meta_path = dir.join(META_FILENAME);
    if fs::symlink_metadata(&meta_path).is_ok() {
        read_meta(&dir)?;
        return Ok(DirContents::Recording);
    }
    let mut stale_temps = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let is_regular = fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        if name.to_str().is_some_and(|s| s.starts_with(".meta.tmp-")) && is_regular {
            stale_temps.push(path);
        } else if !(name == LOCK_FILENAME && is_regular) {
            return Err(WalError::ForeignDirectory);
        }
    }
    Ok(DirContents::Fresh(stale_temps))
}

fn inspect_or_clean_recording_dir(dir: &Path) -> Result<Option<RecordingMeta>, WalError> {
    match inspect_recording_dir(dir)? {
        DirContents::Recording => Ok(Some(read_meta(dir)?)),
        DirContents::Fresh(stale_temps) => {
            for tmp in stale_temps {
                let _ = fs::remove_file(tmp);
            }
            Ok(None)
        }
    }
}

/// An exclusive OS lock on a recording directory's [`LOCK_FILENAME`], held for as long as a writer
/// owns the directory: `flock` on Unix, `LockFileEx` on Windows (`File::try_lock`), explicitly
/// unlocked on drop so forked child processes mid-`exec` cannot keep `<dir>/.lock` pinned past
/// [`WriterClaim`] release.
#[derive(Debug)]
pub(crate) struct DirLock {
    pub(crate) _file: File,
}

impl Drop for DirLock {
    fn drop(&mut self) {
        let _ = self._file.unlock();
    }
}

/// Takes the exclusive OS lock on `<dir>/.lock` without waiting, creating the file (`0o600`) if it
/// is not there. Another process (or another open of the lock in this one) holding it is
/// [`WalError::AlreadyClaimed`]: the [`RecordingRegistry`] only sees writers in this process.
pub(crate) fn lock_recording_dir(dir: &Path) -> Result<DirLock, WalError> {
    let path = dir.join(LOCK_FILENAME);
    let file = match create_private_file(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            open_regular_rw(&path, "recording lock is not a regular file")?.0
        }
        Err(err) => return Err(WalError::Io(err)),
    };
    match file.try_lock() {
        Ok(()) => Ok(DirLock { _file: file }),
        Err(TryLockError::WouldBlock) => Err(WalError::AlreadyClaimed),
        Err(TryLockError::Error(err)) => Err(WalError::Io(err)),
    }
}

/// Inspects an already-claimed recording directory, returning `Ok(Some(meta))` if `meta.apkm` is
/// present or cleaning leftover `.meta.tmp-*` staging files strictly under `claim`.
pub(crate) fn prepare_claimed_recording_dir(
    dir: &Path,
    _claim: &WriterClaim,
) -> Result<Option<RecordingMeta>, WalError> {
    inspect_or_clean_recording_dir(dir)
}

/// Validates or creates `dir` for a WAL recording.
///
/// Returns `Ok(Some(meta))` if `dir` already contains a valid `meta.apkm`, `Ok(None)` if `dir`
/// was newly created or existed empty (or contained only leftover `.meta.tmp-*` crash staging
/// files, which are cleaned up), or an error if `dir` is a symlink, not a directory, foreign/world-writable,
/// or a non-empty directory containing foreign files.
pub fn prepare_recording_dir(dir: &Path) -> Result<Option<RecordingMeta>, WalError> {
    ensure_recording_dir(dir)?;
    inspect_or_clean_recording_dir(dir)
}

/// Reads and CRC32C-verifies `<dir>/meta.apkm`, refusing symlinks, non-regular files, and wrong sizes.
pub fn read_meta(dir: &Path) -> Result<RecordingMeta, WalError> {
    verify_real_dir(dir)?;
    let path = dir.join(META_FILENAME);
    let bytes = read_regular_file_bounded(&path, META_LEN as u64, "meta.apkm length")?;
    RecordingMeta::decode(&bytes)
}

/// Atomically writes `<dir>/meta.apkm` via a unique private temp file + `sync_data()` + rename + dir sync.
pub fn write_meta_atomic(dir: &Path, meta: &RecordingMeta) -> Result<(), WalError> {
    verify_real_dir(dir)?;
    let encoded = meta.encode();
    let tmp_name = format!(".meta.tmp-{}-{}", std::process::id(), META_TMP_COUNTER.fetch_add(1, Ordering::Relaxed));
    let tmp_path = dir.join(tmp_name);
    let final_path = dir.join(META_FILENAME);
    let write_res = (|| -> io::Result<()> {
        let mut file = create_private_file(&tmp_path)?;
        file.write_all(&encoded)?;
        file.sync_data()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::Io(err));
    }
    if let Err(err) = fs::rename(&tmp_path, &final_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WalError::Io(err));
    }
    let _ = sync_dir(dir);
    Ok(())
}

/// What was found of a file, or `None` if there is no such file.
pub(crate) fn unless_missing<T>(found: io::Result<T>) -> io::Result<Option<T>> {
    match found {
        Ok(found) => Ok(Some(found)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Discovers all canonical `seg-NNNNNN.apks` regular files in `dir`, sorted ascending by segment ID.
pub fn discover_segments(dir: &Path) -> Result<Vec<(u64, PathBuf)>, WalError> {
    verify_real_dir(dir)?;
    let mut found = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if let Some(seg_id) = parse_segment_id(name_str) {
            let path = entry.path();
            // Evicted by a writer in another process since the directory was read, if it is not there.
            let Some(stat) = unless_missing(fs::symlink_metadata(&path))? else {
                continue;
            };
            if stat.file_type().is_symlink() {
                return Err(WalError::SymlinkRefused);
            }
            if !stat.is_file() {
                return Err(WalError::InvalidFormat("segment is not a regular file"));
            }
            found.push((seg_id, path));
        }
    }
    found.sort_by_key(|(id, _)| *id);
    Ok(found)
}

/// Lifecycle stage of an in-process WAL writer holding a [`WriterClaim`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriterStage {
    /// Active session still recording to the WAL directory.
    Recording,
    /// Session exited and handed its worker thread to async shutdown/reaper to flush and seal.
    Finishing,
    /// Worker finished and released its [`WriterClaim`].
    Done,
}

/// Per-writer synchronization state enabling bounded settle waits during `Finishing -> Done`.
pub(crate) struct WriterState {
    stage: Mutex<WriterStage>,
    moved: Condvar,
}

impl std::fmt::Debug for WriterState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriterState").field("stage", &self.stage()).finish()
    }
}

impl WriterState {
    fn new() -> Arc<Self> {
        Arc::new(Self { stage: Mutex::new(WriterStage::Recording), moved: Condvar::new() })
    }

    pub(crate) fn mark_finishing(&self) {
        let mut held = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        if *held == WriterStage::Recording {
            *held = WriterStage::Finishing;
        }
        self.moved.notify_all();
    }

    fn mark_done(&self) {
        let mut held = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        *held = WriterStage::Done;
        self.moved.notify_all();
    }

    fn stage(&self) -> WriterStage {
        *self.stage.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait_until_done(&self, deadline: Instant) -> bool {
        let mut held = self.stage.lock().unwrap_or_else(|e| e.into_inner());
        while *held != WriterStage::Done {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            let (woken, _) = self.moved.wait_timeout(held, left).unwrap_or_else(|e| e.into_inner());
            held = woken;
        }
        true
    }
}

#[derive(Default)]
struct RegistryInner {
    active_writers: HashMap<PathBuf, Arc<WriterState>>,
    pinned_segments: HashMap<(PathBuf, u64), usize>,
    mutating_segments: HashSet<(PathBuf, u64)>,
    /// Directories whose segments are being listed to be pinned, and by how many readers: no
    /// segment in them may change until they are.
    listed_dirs: HashMap<PathBuf, usize>,
}

impl RegistryInner {
    /// Whether a reader holds the segment, or something is changing it already.
    fn is_held(&self, key: &(PathBuf, u64)) -> bool {
        self.pinned_segments.contains_key(key)
            || self.mutating_segments.contains(key)
            || self.listed_dirs.contains_key(&key.0)
    }
}

/// Takes one from `counts[key]`, removing it at none.
fn release_one<K: std::hash::Hash + Eq>(counts: &mut HashMap<K, usize>, key: &K) {
    if let Some(count) = counts.get_mut(key) {
        *count -= 1;
        if *count == 0 {
            counts.remove(key);
        }
    }
}

/// Shared in-process registry coordinating single-writer claims and reader segment pins.
#[derive(Clone, Default)]
pub struct RecordingRegistry {
    inner: Arc<(Mutex<RegistryInner>, Condvar)>,
}

struct MutateGuard {
    key: (PathBuf, u64),
    registry: RecordingRegistry,
}

impl Drop for MutateGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.mutating_segments.remove(&self.key);
        self.registry.inner.1.notify_all();
    }
}

/// Keeps every segment in a directory as it is while it is listed.
struct ListGuard {
    canonical: PathBuf,
    registry: RecordingRegistry,
}

impl Drop for ListGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        release_one(&mut inner.listed_dirs, &self.canonical);
        self.registry.inner.1.notify_all();
    }
}

impl std::fmt::Debug for RecordingRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingRegistry").finish_non_exhaustive()
    }
}

/// Result of atomically discovering and pinning all segments in a recording directory.
pub(crate) struct PinnedDiscovery {
    pub segments: Vec<(u64, PathBuf)>,
    pub is_claimed: bool,
    pub pin: PinGuard,
}

impl RecordingRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Claims exclusive in-process write ownership over `dir`.
    ///
    /// Rejects live `Recording` claims immediately with [`WalError::AlreadyClaimed`]; if a prior
    /// writer has transitioned to `Finishing` (async-closing/sealing in the background), waits up
    /// to [`WRITER_SETTLE_TIMEOUT`] for it to release its claim before returning [`WalError::Timeout`].
    pub fn claim_writer(&self, dir: &Path) -> Result<WriterClaim, WalError> {
        self.claim_writer_with_timeout(dir, WRITER_SETTLE_TIMEOUT)
    }

    pub(crate) fn claim_writer_with_timeout(&self, dir: &Path, timeout: Duration) -> Result<WriterClaim, WalError> {
        let canonical = fs::canonicalize(dir)?;
        let deadline = Instant::now() + timeout;
        for _ in 0..16 {
            let finishing = {
                let mut inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
                match inner.active_writers.get(&canonical) {
                    Some(held) if held.stage() == WriterStage::Recording => {
                        return Err(WalError::AlreadyClaimed);
                    }
                    Some(held) => Arc::clone(held),
                    None => {
                        let state = WriterState::new();
                        inner.active_writers.insert(canonical.clone(), Arc::clone(&state));
                        return Ok(WriterClaim { canonical, state, registry: self.clone() });
                    }
                }
            };
            if !finishing.wait_until_done(deadline) {
                return Err(WalError::Timeout);
            }
        }
        Err(WalError::Timeout)
    }

    /// Atomically discovers all segments in `dir`, notes whether an active writer currently holds
    /// `dir`, and pins them before any concurrent eviction can unlink them (eliminating both POSIX
    /// vanish races and Windows delete-pending sharing errors).
    ///
    /// If a prior writer on `dir` is currently `Finishing` (async-closing/sealing), waits up to
    /// [`WRITER_SETTLE_TIMEOUT`] for it to finish sealing so immediate post-exit `Rewind` sees the
    /// complete sealed recording instead of an unsealed tail.
    pub(crate) fn discover_and_pin(&self, dir: &Path) -> Result<PinnedDiscovery, WalError> {
        self.discover_and_pin_with_timeout(dir, WRITER_SETTLE_TIMEOUT)
    }

    fn wait_while<'a>(
        &'a self,
        mut inner: std::sync::MutexGuard<'a, RegistryInner>,
        deadline: Instant,
        mut blocked: impl FnMut(&RegistryInner) -> bool,
    ) -> Result<std::sync::MutexGuard<'a, RegistryInner>, WalError> {
        while blocked(&inner) {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(WalError::Timeout);
            }
            let (woken, _) = self.inner.1.wait_timeout(inner, left).unwrap_or_else(|e| e.into_inner());
            inner = woken;
        }
        Ok(inner)
    }

    fn begin_listing(&self, inner: &mut RegistryInner, canonical: &Path) -> ListGuard {
        *inner.listed_dirs.entry(canonical.to_path_buf()).or_insert(0) += 1;
        ListGuard { canonical: canonical.to_path_buf(), registry: self.clone() }
    }

    pub(crate) fn discover_and_pin_with_timeout(
        &self,
        dir: &Path,
        timeout: Duration,
    ) -> Result<PinnedDiscovery, WalError> {
        let canonical = fs::canonicalize(dir)?;
        let deadline = Instant::now() + timeout;
        for _ in 0..16 {
            let finishing = {
                let inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
                let mut inner =
                    self.wait_while(inner, deadline, |i| i.mutating_segments.iter().any(|(d, _)| d == &canonical))?;
                if let Some(held) = inner.active_writers.get(&canonical)
                    && held.stage() != WriterStage::Recording
                {
                    Arc::clone(held)
                } else {
                    let _listing = self.begin_listing(&mut inner, &canonical);
                    drop(inner);
                    let segments = discover_segments(dir)?;
                    let seg_ids: Vec<u64> = segments.iter().map(|(id, _)| *id).collect();
                    let mut inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
                    for &seg_id in &seg_ids {
                        *inner.pinned_segments.entry((canonical.clone(), seg_id)).or_insert(0) += 1;
                    }
                    let is_claimed = inner.active_writers.contains_key(&canonical);
                    drop(inner);
                    return Ok(PinnedDiscovery {
                        segments,
                        is_claimed,
                        pin: PinGuard { canonical, seg_ids, registry: self.clone() },
                    });
                }
            };
            if !finishing.wait_until_done(deadline) {
                return Err(WalError::Timeout);
            }
        }
        Err(WalError::Timeout)
    }

    /// Pins `(canonical_dir, seg_id)` if its file at `path` is still there, checked once it is
    /// pinned, so a segment pinned here cannot vanish until the guard drops.
    /// `Ok(None)` when it has already been evicted; `Err(WalError::Timeout)` if a background
    /// mutation on `(canonical_dir, seg_id)` does not finish within [`WRITER_SETTLE_TIMEOUT`].
    pub(crate) fn pin_if_present(
        &self,
        canonical_dir: &Path,
        seg_id: u64,
        path: &Path,
    ) -> Result<Option<PinGuard>, WalError> {
        self.pin_if_present_with_timeout(canonical_dir, seg_id, path, WRITER_SETTLE_TIMEOUT)
    }

    pub(crate) fn pin_if_present_with_timeout(
        &self,
        canonical_dir: &Path,
        seg_id: u64,
        path: &Path,
        timeout: Duration,
    ) -> Result<Option<PinGuard>, WalError> {
        let key = (canonical_dir.to_path_buf(), seg_id);
        let deadline = Instant::now() + timeout;
        let inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.wait_while(inner, deadline, |i| i.mutating_segments.contains(&key))?;
        *inner.pinned_segments.entry(key).or_insert(0) += 1;
        drop(inner);
        let pin = PinGuard { canonical: canonical_dir.to_path_buf(), seg_ids: vec![seg_id], registry: self.clone() };
        Ok(unless_missing(fs::symlink_metadata(path))?.map(|_| pin))
    }

    fn try_begin_mutate(&self, canonical_dir: &Path, seg_id: u64) -> Option<MutateGuard> {
        let key = (canonical_dir.to_path_buf(), seg_id);
        let mut inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        if inner.is_held(&key) {
            return None;
        }
        inner.mutating_segments.insert(key.clone());
        Some(MutateGuard { key, registry: self.clone() })
    }

    /// Atomically checks whether `(canonical_dir, seg_id)` is unpinned and reserves it for
    /// exclusive mutation, then drops the global registry lock BEFORE executing `mutate` so
    /// blocking disk I/O (`set_len`/`write_all`/`sync_data`) never stalls unrelated sessions.
    /// Readers targeting the same directory wait on the per-segment reservation until `mutate`
    /// completes. Returns `Ok(None)` when pinned (or already mutating).
    pub(crate) fn try_mutate_if_unpinned<T>(
        &self,
        canonical_dir: &Path,
        seg_id: u64,
        mutate: impl FnOnce() -> Result<T, WalError>,
    ) -> Result<Option<T>, WalError> {
        let Some(_guard) = self.try_begin_mutate(canonical_dir, seg_id) else {
            return Ok(None);
        };
        mutate().map(Some)
    }

    /// [`Self::try_mutate_if_unpinned`], waiting until `deadline` for readers to let go of the
    /// segment instead of giving up at once ([`WalError::Timeout`] past it).
    pub(crate) fn mutate_once_unpinned<T>(
        &self,
        canonical_dir: &Path,
        seg_id: u64,
        deadline: Instant,
        mutate: impl FnOnce() -> Result<T, WalError>,
    ) -> Result<T, WalError> {
        let key = (canonical_dir.to_path_buf(), seg_id);
        let inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut inner = self.wait_while(inner, deadline, |i| i.is_held(&key))?;
        inner.mutating_segments.insert(key.clone());
        drop(inner);
        let _guard = MutateGuard { key, registry: self.clone() };
        mutate()
    }

    /// Atomically checks whether `(canonical_dir, seg_id)` is unpinned and, if so, runs `unlink`
    /// under a per-segment mutation guard so no `discover_and_pin` / `pin_if_present` observes a
    /// half-deleted segment and unrelated sessions are never blocked.
    pub(crate) fn try_unlink_if_unpinned(
        &self,
        canonical_dir: &Path,
        seg_id: u64,
        unlink: impl FnOnce() -> Result<(), WalError>,
    ) -> Result<bool, WalError> {
        Ok(self.try_mutate_if_unpinned(canonical_dir, seg_id, unlink)?.is_some())
    }

    /// Returns `true` if any active reader currently pins `(canonical_dir, seg_id)`.
    pub fn is_pinned(&self, canonical_dir: &Path, seg_id: u64) -> bool {
        let inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.pinned_segments.contains_key(&(canonical_dir.to_path_buf(), seg_id))
    }

    /// Returns `true` if any active writer currently holds `dir`.
    pub fn is_claimed(&self, dir: &Path) -> bool {
        let Ok(canonical) = fs::canonicalize(dir) else {
            return false;
        };
        let inner = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        inner.active_writers.contains_key(&canonical)
    }
}

/// RAII token representing exclusive in-process write ownership of a recording directory.
#[derive(Debug)]
pub struct WriterClaim {
    canonical: PathBuf,
    state: Arc<WriterState>,
    registry: RecordingRegistry,
}

impl WriterClaim {
    /// Returns the canonical directory path covered by this claim.
    pub fn canonical_dir(&self) -> &Path {
        &self.canonical
    }

    /// Transitions this claim from `Recording` to `Finishing` so concurrent callers opening this
    /// directory wait boundedly for background flush/seal instead of failing with `AlreadyClaimed`.
    pub fn mark_finishing(&self) {
        self.state.mark_finishing();
    }

    pub(crate) fn state(&self) -> Arc<WriterState> {
        Arc::clone(&self.state)
    }
}

impl Drop for WriterClaim {
    fn drop(&mut self) {
        {
            let mut inner = self.registry.inner.0.lock().unwrap_or_else(|e| e.into_inner());
            if inner.active_writers.get(&self.canonical).is_some_and(|held| Arc::ptr_eq(held, &self.state)) {
                inner.active_writers.remove(&self.canonical);
            }
        }
        self.state.mark_done();
    }
}

/// RAII guard pinning a set of segment IDs against $O(1)$ budget eviction while it is held.
#[derive(Debug)]
pub struct PinGuard {
    canonical: PathBuf,
    seg_ids: Vec<u64>,
    registry: RecordingRegistry,
}

impl PinGuard {
    /// The canonical recording directory the pinned segments are in.
    pub(crate) fn canonical_dir(&self) -> &Path {
        &self.canonical
    }
}

impl Drop for PinGuard {
    fn drop(&mut self) {
        let mut inner = self.registry.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        for &seg_id in &self.seg_ids {
            release_one(&mut inner.pinned_segments, &(self.canonical.clone(), seg_id));
        }
        self.registry.inner.1.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_missing_file_is_nothing_found() {
        let failed = |kind: io::ErrorKind| unless_missing::<u8>(Err(kind.into())).map_err(|err| err.kind());
        assert_eq!(failed(io::ErrorKind::NotFound), Ok(None));
        assert_eq!(failed(io::ErrorKind::PermissionDenied), Err(io::ErrorKind::PermissionDenied));
        assert_eq!(unless_missing(Ok(7)).unwrap(), Some(7));
    }

    #[test]
    fn a_directory_being_listed_keeps_its_own_segments_and_no_others() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let (listed, other) = (tmp.path().join("listed"), tmp.path().join("other"));
        let begin = || {
            let mut inner = registry.inner.0.lock().unwrap();
            registry.begin_listing(&mut inner, &listed)
        };
        let (first, second) = (begin(), begin());

        // The lock every recording shares is free meanwhile.
        assert!(registry.try_unlink_if_unpinned(&other, 1, || Ok(())).unwrap());
        assert!(!registry.try_unlink_if_unpinned(&listed, 1, || Ok(())).unwrap());
        drop(first);
        assert!(!registry.try_unlink_if_unpinned(&listed, 1, || Ok(())).unwrap(), "one reader is still listing");
        drop(second);
        assert!(registry.try_unlink_if_unpinned(&listed, 1, || Ok(())).unwrap());
    }

    #[test]
    fn a_segment_changes_only_once_its_readers_let_go() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let dir = tmp.path().to_path_buf();
        let path = dir.join(segment_filename(1));
        fs::write(&path, b"x").unwrap();
        let pin = registry.pin_if_present(&dir, 1, &path).unwrap().unwrap();

        let soon = Instant::now() + Duration::from_millis(20);
        assert!(matches!(registry.mutate_once_unpinned(&dir, 1, soon, || Ok(())), Err(WalError::Timeout)));

        let (waiting, started) = std::sync::mpsc::channel();
        let changer = {
            let (registry, dir) = (registry.clone(), dir.clone());
            std::thread::spawn(move || {
                waiting.send(()).unwrap();
                let begun = Instant::now();
                registry.mutate_once_unpinned(&dir, 1, begun + Duration::from_secs(10), || Ok(())).unwrap();
                begun.elapsed()
            })
        };
        started.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(!changer.is_finished());
        drop(pin);
        assert!(changer.join().unwrap() < Duration::from_secs(5), "letting go wakes whoever waits for it");
        assert!(registry.try_unlink_if_unpinned(&dir, 1, || Ok(())).unwrap(), "the reservation ends with the change");
    }

    #[test]
    fn a_segment_that_is_gone_is_not_left_pinned() {
        let tmp = tempfile::tempdir().unwrap();
        let registry = RecordingRegistry::new();
        let path = tmp.path().join(segment_filename(1));
        assert!(registry.pin_if_present(tmp.path(), 1, &path).unwrap().is_none());
        assert!(!registry.is_pinned(tmp.path(), 1));
    }
}
