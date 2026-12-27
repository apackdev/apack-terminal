//! Fast footer-indexed [`WalReader`] for `Rewind`, `Seek(at_ms)`, and `Spawn { restore }`.
//!
//! Opening a recording validates the directory against symlinks, atomically discovers and pins all
//! segments in [`RecordingRegistry`] while it reads 72-byte sealed footers for closed historical
//! segments (always SHA-256-verifying the tail segment and any actively claimed recording), and
//! verifies monotonic segment bounds for binary-search seeking. It then releases them: an open
//! reader pins nothing, so it never stops a live writer's budget eviction. A read pins only the
//! segment it reads, for as long as its [`PinnedSlice`] is held, and a segment evicted since the
//! reader opened is history the recording no longer has: a read of it lands on the oldest
//! segment still there.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::ops::Deref;
use std::path::{Path, PathBuf};

use apack_proto::types::{BlobHash, ImageEncoding};

use crate::blobs::read_blob;
use crate::directory::{PinGuard, RecordingRegistry, read_meta, unless_missing};
use crate::format::{
    KeyframeV2, MAX_RECORD_PAYLOAD, MIN_RECORD_LEN, RECORD_HEADER_LEN, RECORD_TRAILER_LEN, RecordingMeta,
    SEGMENT_FOOTER_LEN, SegmentFooter, TimedRecord, WalRecord, check_payload_limit, decode_one_record, scan_segment,
};
use crate::safe_fs::{check_file_size, open_regular_ro, read_regular_file_bounded};
use crate::{MAX_SEGMENT_FILE_BYTES, WalError};

/// Indexed metadata for one segment discovered by [`WalReader::open`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentSummary {
    /// Monotonic segment ID (`>= 1`).
    pub id: u64,
    /// Path to `seg-NNNNNN.apks`.
    pub path: PathBuf,
    /// Timestamp of record 0 in this segment.
    pub first_ms: u64,
    /// Timestamp of the last valid record in this segment.
    pub last_ms: u64,
    /// Number of valid records in this segment.
    pub record_count: u32,
    /// `true` if sealed with a verified 72-byte [`SegmentFooter`].
    pub sealed: bool,
}

/// Replay slice returned by [`WalReader::records_for_moment`] for `Seek(at_ms)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeekSlice {
    /// Segment ID that satisfied `at_ms`.
    pub segment_id: u64,
    /// Dual-layer keyframe from record 0 of the segment.
    pub keyframe: KeyframeV2,
    /// Timestamp of the segment's keyframe.
    pub keyframe_at_ms: u64,
    /// Subsequent records in that segment with `record.at_ms <= at_ms`.
    pub tail_records: Vec<TimedRecord>,
}

/// A [`SeekSlice`] whose segment is pinned against eviction for as long as this is held, so the
/// blobs its keyframe references stay readable ([`WalReader::read_blob`]). Drop it, or take the
/// slice ([`Self::into_slice`]), once they are read: nothing else a reader holds stops eviction.
#[derive(Debug)]
pub struct PinnedSlice {
    slice: SeekSlice,
    _pin: PinGuard,
}

impl PinnedSlice {
    /// Releases the pin, keeping the slice.
    pub fn into_slice(self) -> SeekSlice {
        self.slice
    }
}

impl Deref for PinnedSlice {
    type Target = SeekSlice;

    fn deref(&self) -> &SeekSlice {
        &self.slice
    }
}

/// Read-only handle over a segmented WAL directory: an index of its segments, pinning none of them
/// except while a read's [`PinnedSlice`] is held.
pub struct WalReader {
    dir: PathBuf,
    canonical: PathBuf,
    meta: RecordingMeta,
    segments: Vec<SegmentSummary>,
    registry: RecordingRegistry,
}

impl WalReader {
    /// Opens a recording directory, atomically discovers and pins all segments against concurrent
    /// eviction while it indexes their `[first_ms, last_ms]` spans (using 72-byte sealed footers for
    /// closed historical segments while always SHA-256-verifying the tail segment and any actively
    /// claimed recording), then releases them.
    pub fn open(dir: impl AsRef<Path>, registry: &RecordingRegistry) -> Result<Self, WalError> {
        let dir = crate::safe_fs::normalize_dir_path(dir.as_ref())?;
        let meta = read_meta(&dir)?;
        let discovery = registry.discover_and_pin(&dir)?;
        let is_claimed = discovery.is_claimed;
        let pin = discovery.pin;
        let canonical = pin.canonical_dir().to_path_buf();
        let segments = index_segments(discovery.segments, is_claimed)?;

        // Indexed: the reader pins nothing more until a read.
        drop(pin);
        Ok(Self { dir, canonical, meta, segments, registry: registry.clone() })
    }

    /// Returns the recording metadata from `meta.apkm`.
    pub fn meta(&self) -> RecordingMeta {
        self.meta
    }

    /// Returns indexed segment summaries in ascending segment-ID order.
    pub fn segments(&self) -> &[SegmentSummary] {
        &self.segments
    }

    /// Returns the aggregate `(first_ms, last_ms)` time span covered by this recording, if non-empty.
    pub fn span(&self) -> Option<(u64, u64)> {
        let first = self.segments.first()?;
        let last = self.segments.last()?;
        Some((first.first_ms, last.last_ms))
    }

    /// Reads and verifies a content-addressed image blob from `<dir>/blobs/`.
    pub fn read_blob(&self, hash: BlobHash, encoding: ImageEncoding) -> Result<Vec<u8>, WalError> {
        read_blob(&self.dir, hash, encoding)
    }

    /// Reads ONLY the newest segment (for `Spawn { restore }`), returning its keyframe and all
    /// valid subsequent records ([`Self::pin_latest`] without the pin).
    pub fn latest_segment_records(&self) -> Result<Option<SeekSlice>, WalError> {
        Ok(self.pin_latest()?.map(PinnedSlice::into_slice))
    }

    /// The exact replay slice for `Seek(at_ms)` ([`Self::pin_moment`] without the pin).
    pub fn records_for_moment(&self, at_ms: u64) -> Result<Option<SeekSlice>, WalError> {
        Ok(self.pin_moment(at_ms)?.map(PinnedSlice::into_slice))
    }

    /// Reads ONLY the newest indexed segment, pinned while the result is held. `None` if the
    /// recording has none, or it has been evicted since the reader opened (and so has all before it).
    pub fn pin_latest(&self) -> Result<Option<PinnedSlice>, WalError> {
        match self.segments.len().checked_sub(1) {
            Some(last) => self.pin_from(last, u64::MAX),
            None => Ok(None),
        }
    }

    /// Binary-searches indexed segment bounds and reads **at most 1 segment** to construct the
    /// exact replay slice for `Seek(at_ms)`, pinned while the result is held. If that segment has
    /// been evicted since the reader opened, so has the history before it: the slice is then the
    /// oldest indexed segment still there, from its keyframe. `None` once none is.
    pub fn pin_moment(&self, at_ms: u64) -> Result<Option<PinnedSlice>, WalError> {
        // `partition_point` returns the first index where `seg.first_ms > at_ms`.
        // Monotonic `first_ms` across `self.segments` was verified in `WalReader::open`.
        let idx = self.segments.partition_point(|seg| seg.first_ms <= at_ms).saturating_sub(1);
        self.pin_from(idx, at_ms)
    }

    /// Pins and reads the first segment from `idx` on that is still there.
    fn pin_from(&self, idx: usize, up_to_ms: u64) -> Result<Option<PinnedSlice>, WalError> {
        for summary in self.segments.iter().skip(idx) {
            let Some(pin) = self.registry.pin_if_present(&self.canonical, summary.id, &summary.path)? else {
                continue;
            };
            let Some(slice) = unless_gone(load_segment_slice(summary, up_to_ms))? else {
                continue;
            };
            return Ok(Some(PinnedSlice { slice, _pin: pin }));
        }
        Ok(None)
    }
}

/// `None` for a segment that is not there any more: pins hold off eviction in this process only, and
/// the recording's writer may be in another.
fn unless_gone<T>(read: Result<T, WalError>) -> Result<Option<T>, WalError> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(WalError::Io(err)) => Ok(unless_missing(Err(err))?),
        Err(err) => Err(err),
    }
}

pub(crate) fn index_segments(
    discovered: Vec<(u64, PathBuf)>,
    is_claimed: bool,
) -> Result<Vec<SegmentSummary>, WalError> {
    let total = discovered.len();
    let mut segments: Vec<SegmentSummary> = Vec::with_capacity(total);
    for (idx, (seg_id, path)) in discovered.into_iter().enumerate() {
        let allow_fast_footer = !is_claimed && idx + 1 < total;
        if let Some(summary) = unless_gone(index_segment(seg_id, path, allow_fast_footer))?.flatten() {
            if segments.last().is_some_and(|prev| summary.first_ms < prev.last_ms) {
                return Err(WalError::CorruptSegment("non-monotonic segment timestamps"));
            }
            segments.push(summary);
        }
    }
    Ok(segments)
}

fn index_segment(seg_id: u64, path: PathBuf, allow_fast_footer: bool) -> Result<Option<SegmentSummary>, WalError> {
    if allow_fast_footer && let Some(footer) = try_read_footer(&path)? {
        return Ok(Some(SegmentSummary {
            id: seg_id,
            path,
            first_ms: footer.first_ms,
            last_ms: footer.last_ms,
            record_count: footer.record_count,
            sealed: true,
        }));
    }

    // Active/tail/claimed segment (or unsealed segment): bounded regular-file read + full SHA-256 scan.
    let bytes = read_regular_file_bounded(&path, MAX_SEGMENT_FILE_BYTES, "WAL segment file")?;
    let scan = scan_segment(&bytes);
    if let Some(footer) = scan.footer {
        return Ok(Some(SegmentSummary {
            id: seg_id,
            path,
            first_ms: footer.first_ms,
            last_ms: footer.last_ms,
            record_count: footer.record_count,
            sealed: true,
        }));
    }
    let Some(first) = scan.records.first() else {
        return if scan.unsupported { Err(WalError::UnsupportedLayout) } else { Ok(None) };
    };
    let last_ms = scan.records.last().map_or(first.at_ms, |r| r.at_ms);
    Ok(Some(SegmentSummary {
        id: seg_id,
        path,
        first_ms: first.at_ms,
        last_ms,
        record_count: u32::try_from(scan.records.len()).unwrap_or(u32::MAX),
        sealed: false,
    }))
}

fn try_read_footer_from_file(file: &mut File, len: u64) -> Result<Option<SegmentFooter>, WalError> {
    check_file_size(len, MAX_SEGMENT_FILE_BYTES, "WAL segment file")?;
    let min_sealed_len = (MIN_RECORD_LEN + SEGMENT_FOOTER_LEN) as u64;
    if len < min_sealed_len {
        return Ok(None);
    }
    file.seek(SeekFrom::End(-(SEGMENT_FOOTER_LEN as i64)))?;
    let mut buf = [0u8; SEGMENT_FOOTER_LEN];
    file.read_exact(&mut buf)?;
    let Ok(footer) = SegmentFooter::decode(&buf) else {
        return Ok(None);
    };
    if footer.records_end_offset != len - SEGMENT_FOOTER_LEN as u64 {
        return Ok(None);
    }
    Ok(Some(footer))
}

/// Reads and verifies a sealed segment's 72-byte footer in $O(1)$, verifying that `file_len`
/// matches `footer.records_end_offset + SEGMENT_FOOTER_LEN` and contains at least one record.
pub(crate) fn try_read_footer(path: &Path) -> Result<Option<SegmentFooter>, WalError> {
    let (mut file, meta) = open_regular_ro(path, "segment is not a regular file")?;
    try_read_footer_from_file(&mut file, meta.len())
}

/// Reads ONLY record 0 (the `KeyframeV2`) and the 72-byte footer of a sealed segment without
/// loading the entire segment body into RAM, reusing one validated file descriptor.
pub(crate) fn read_sealed_header_and_footer(
    path: &Path,
) -> Result<Option<(TimedRecord, SegmentFooter, u64)>, WalError> {
    let (mut file, meta) = open_regular_ro(path, "segment is not a regular file")?;
    let file_len = meta.len();
    let Some(footer) = try_read_footer_from_file(&mut file, file_len)? else {
        return Ok(None);
    };
    file.seek(SeekFrom::Start(0))?;
    let mut head = [0u8; RECORD_HEADER_LEN];
    file.read_exact(&mut head)?;
    let payload_len = u32::from_le_bytes(head[12..16].try_into().expect("4 bytes")) as usize;
    if check_payload_limit(payload_len, MAX_RECORD_PAYLOAD, "WAL record payload").is_err() {
        return Ok(None);
    }
    let rec_len = RECORD_HEADER_LEN + payload_len + RECORD_TRAILER_LEN;
    if check_file_size(rec_len as u64, footer.records_end_offset, "WAL record 0").is_err() {
        return Ok(None);
    }
    let mut raw = vec![0u8; rec_len];
    raw[0..RECORD_HEADER_LEN].copy_from_slice(&head);
    file.read_exact(&mut raw[RECORD_HEADER_LEN..])?;
    let Ok((first, _)) = decode_one_record(&raw) else {
        return Ok(None);
    };
    if !matches!(first.record, WalRecord::Keyframe(_)) || first.at_ms != footer.first_ms {
        return Ok(None);
    }
    Ok(Some((first, footer, file_len)))
}

fn load_segment_slice(summary: &SegmentSummary, up_to_ms: u64) -> Result<SeekSlice, WalError> {
    let bytes = read_regular_file_bounded(&summary.path, MAX_SEGMENT_FILE_BYTES, "WAL segment file")?;
    let scan = scan_segment(&bytes);
    if summary.sealed && scan.footer.is_none() {
        return Err(if scan.unsupported {
            WalError::UnsupportedLayout
        } else {
            WalError::CorruptSegment("sealed segment failed integrity check")
        });
    }
    let mut iter = scan.records.into_iter();
    let Some(first) = iter.next() else {
        return Err(WalError::CorruptSegment("segment has no records"));
    };
    let WalRecord::Keyframe(keyframe) = first.record else {
        return Err(WalError::CorruptSegment("segment record 0 is not KeyframeV2"));
    };
    let tail_records = iter.take_while(|rec| rec.at_ms <= up_to_ms).collect();
    Ok(SeekSlice { segment_id: summary.id, keyframe: *keyframe, keyframe_at_ms: first.at_ms, tail_records })
}
