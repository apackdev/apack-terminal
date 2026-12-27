//! Fitting a `libghostty-vt` snapshot into the size a keyframe may hold.
//!
//! A snapshot is a file header and a sequence of records, each `tag u16, length u32, CRC32C u32`
//! (little-endian; the CRC covers the tag, the length and the payload) followed by its payload:
//!
//! - up to `READY`, each screen: its grid, and its Kitty images and placements without their pixels
//!   (and, last in that record, the chunks so far of an image still being sent);
//! - each screen's history: the number of pages, then the pages, newest first, each followed by the
//!   placements pinned to it;
//! - the pixels of one image or animation frame at a time, anywhere after `READY`, those of the
//!   screen in use first;
//! - `FINISH`.
//!
//! The library decodes a snapshot without some of its history pages (their number put right) and
//! without some of its pixels, so one that is too large is cut at record boundaries: what is on the
//! screens always stays, then the newest [`MIN_HISTORY_ROWS`] of history, then pixels, then as much
//! older history as fits. Pixels that do not fit are named instead by the image blob holding them
//! ([`ElidedPixels`], in a table after the library's snapshot), and [`SnapshotSource`] puts them
//! back in the stream the library decodes.
//!
//! The library documents the records only as far as they can be seen through its decoder. What is
//! relied on here is checked against the linked library by this crate's tests, and a snapshot with
//! another file header or record is not cut (`None`).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use apack_proto::types::BlobHash;

use crate::SESSION_IMAGE_STORAGE_BYTES;
use crate::image_store::{ImageStore, decode_png_into};

/// History rows a cut snapshot keeps before any image pixels.
pub(crate) const MIN_HISTORY_ROWS: u64 = 1_000;

/// `GHOSTSNP` and the version of the snapshot format (`u16`).
const FILE_HEADER: [u8; 10] = *b"GHOSTSNP\x01\0";

const RECORD_HEAD: usize = 10;

pub(crate) const TAG_PAGE: u16 = 3;
pub(crate) const TAG_HISTORY: u16 = 4;
pub(crate) const TAG_READY: u16 = 5;
pub(crate) const TAG_FINISH: u16 = 6;
pub(crate) const TAG_IMAGES: u16 = 8;
pub(crate) const TAG_PIXELS: u16 = 9;
pub(crate) const TAG_PINNED: u16 = 10;

/// A `PIXELS` payload before its pixels: screen `u16`, image ID `u32`, frame `u32`, length `u64`.
const PIXELS_HEAD: usize = 18;

/// CRC32C of `parts` in a row, a bit at a time: only small records are framed here.
fn record_crc(parts: [&[u8]; 2]) -> u32 {
    let mut crc = !0u32;
    for &byte in parts.into_iter().flatten() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 0 { crc >> 1 } else { (crc >> 1) ^ 0x82F6_3B78 };
        }
    }
    !crc
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// One whole record as it stands in a snapshot, head and payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Record(Vec<u8>);

impl Record {
    pub(crate) fn new(tag: u16, payload: &[u8]) -> Option<Self> {
        let mut bytes = Vec::with_capacity(RECORD_HEAD + payload.len());
        bytes.extend_from_slice(&tag.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(payload.len()).ok()?.to_le_bytes());
        let crc = record_crc([&bytes, payload]);
        bytes.extend_from_slice(&crc.to_le_bytes());
        bytes.extend_from_slice(payload);
        Some(Self(bytes))
    }

    /// The length of the first record in `bytes`, once all of it is there.
    fn whole_len(bytes: &[u8]) -> Option<usize> {
        let len = RECORD_HEAD.checked_add(u32_at(bytes, 2)? as usize)?;
        (len <= bytes.len()).then_some(len)
    }

    pub(crate) fn tag(&self) -> u16 {
        u16::from_le_bytes([self.0[0], self.0[1]])
    }

    pub(crate) fn payload(&self) -> &[u8] {
        &self.0[RECORD_HEAD..]
    }

    #[cfg(test)]
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Splits a whole snapshot without a trailer into its records.
#[cfg(test)]
pub(crate) fn records_of(library: &[u8]) -> Vec<Record> {
    let mut rest = library.strip_prefix(&FILE_HEADER).expect("snapshot file header");
    let mut records = Vec::new();
    while let Some(len) = Record::whole_len(rest) {
        records.push(Record(rest[..len].to_vec()));
        rest = &rest[len..];
    }
    assert!(rest.is_empty(), "{} bytes after the last record", rest.len());
    records
}

/// What an `IMAGES` record says of a screen's images: the natural size of each, by ID, and where
/// the image still being sent starts, if there is one.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ScreenImages {
    pub(crate) screen: u16,
    pub(crate) sizes: Vec<(u32, (u32, u32))>,
    pub(crate) transfer_at: Option<usize>,
}

impl ScreenImages {
    /// Screen `u16`, next automatic image and placement IDs, image and placement counts (`u32`
    /// each), and whether an image is being sent (`u8`).
    const HEAD: usize = 19;
    /// ID, number, width and height (`u32` each), two format bytes, pixel bytes (`u64`), and
    /// whether the image is animated (`u8`).
    const IMAGE: usize = 27;
    /// Of an animated image: its state (`u8`) and four `u32`s, then the number of frames (`u32`).
    const ANIMATION: usize = 21;
    /// Of one frame: its gap (`u32`) and pixel bytes (`u64`).
    const FRAME: usize = 12;
    const PLACEMENT: usize = 52;

    pub(crate) fn parse(payload: &[u8]) -> Option<Self> {
        let images = u32_at(payload, 10)?;
        let placements = u32_at(payload, 14)? as usize;
        let sending = *payload.get(18)?;
        let mut at = Self::HEAD;
        let mut sizes = Vec::new();
        for _ in 0..images {
            sizes.push((u32_at(payload, at)?, (u32_at(payload, at + 8)?, u32_at(payload, at + 12)?)));
            let animated = *payload.get(at + Self::IMAGE - 1)?;
            at += Self::IMAGE;
            if animated == 1 {
                let frames = u32_at(payload, at + Self::ANIMATION - 4)? as usize;
                at = at.checked_add(Self::ANIMATION)?.checked_add(frames.checked_mul(Self::FRAME)?)?;
            } else if animated != 0 {
                return None;
            }
        }
        at = at.checked_add(placements.checked_mul(Self::PLACEMENT)?)?;
        let transfer_at = match sending {
            0 if at == payload.len() => None,
            1 if at < payload.len() => Some(at),
            _ => return None,
        };
        Some(Self { screen: u16_at(payload, 0)?, sizes, transfer_at })
    }
}

/// The frame of a `PIXELS` record that is the image itself; an animation's others count on from it.
const IMAGE_ITSELF: u32 = 1;

/// Whose pixels the record starting with `head` holds: screen, image ID and frame.
fn pixels_of(head: &[u8; ElidedPixels::HEAD]) -> (u16, u32, u32) {
    let [_, _, _, _, _, _, _, _, _, _, s0, s1, i0, i1, i2, i3, f0, f1, f2, f3, ..] = *head;
    (u16::from_le_bytes([s0, s1]), u32::from_le_bytes([i0, i1, i2, i3]), u32::from_le_bytes([f0, f1, f2, f3]))
}

/// The pixels of one image or frame left out of a cut snapshot: the head of its record (whose CRC
/// covers the pixels too) and the image blob that holds them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ElidedPixels {
    head: [u8; Self::HEAD],
    pub(crate) blob: BlobHash,
}

impl ElidedPixels {
    pub(crate) const HEAD: usize = RECORD_HEAD + PIXELS_HEAD;
    const LEN: usize = Self::HEAD + BlobHash::LEN;
    /// Ends the table: how many entries it has (`u32`), then this.
    const MAGIC: [u8; 8] = *b"APKBLOB1";
    const FOOTER: usize = 4 + Self::MAGIC.len();

    /// Splits a snapshot (without the engine's own trailer) into the library's part and what was
    /// left out of it. A snapshot with no table, or a malformed one, is all the library's; so is one
    /// whose table names the same pixels twice, each time costing a decoded blob.
    pub(crate) fn split(snapshot: &[u8]) -> (&[u8], Vec<Self>) {
        Self::try_split(snapshot).unwrap_or((snapshot, Vec::new()))
    }

    fn try_split(snapshot: &[u8]) -> Option<(&[u8], Vec<Self>)> {
        let rest = snapshot.strip_suffix(&Self::MAGIC)?;
        let (rest, count) = rest.split_at_checked(rest.len().checked_sub(4)?)?;
        let len = (u32_at(count, 0)? as usize).checked_mul(Self::LEN)?;
        let (library, table) = rest.split_at_checked(rest.len().checked_sub(len)?)?;
        let entries = table.as_chunks::<{ Self::LEN }>().0.iter().map(|entry| {
            let (head, blob) = entry.split_at(Self::HEAD);
            Self { head: head.try_into().expect("HEAD bytes"), blob: BlobHash(blob.try_into().expect("32 bytes")) }
        });
        let entries: Vec<Self> = entries.collect();
        let mut named = HashSet::new();
        entries.iter().all(|entry| named.insert(pixels_of(&entry.head))).then_some((library, entries))
    }

    fn append_table(entries: &[Self], out: &mut Vec<u8>) {
        if entries.is_empty() {
            return;
        }
        for entry in entries {
            out.extend_from_slice(&entry.head);
            out.extend_from_slice(&entry.blob.0);
        }
        out.extend_from_slice(&u32::try_from(entries.len()).expect("the table fits a keyframe").to_le_bytes());
        out.extend_from_slice(&Self::MAGIC);
    }

    /// How many bytes of pixels the record holds; `None` if that is not what its length says.
    fn pixels_len(&self) -> Option<usize> {
        let len = usize::try_from(u64_at(&self.head, Self::HEAD - 8)?).ok()?;
        (RECORD_HEAD + u32_at(&self.head, 2)? as usize == Self::HEAD.checked_add(len)?).then_some(len)
    }

    /// The record with its pixels back in it, from the PNG its blob is. An image of another size is
    /// not decoded.
    fn with_pixels(&self, len: usize, png: &[u8]) -> Option<Vec<u8>> {
        let mut rgba = Vec::new();
        decode_png_into(png, |bytes| {
            if bytes != len && bytes / 4 * 3 != len {
                return None;
            }
            rgba.resize(bytes, 0);
            Some(rgba.as_mut_slice())
        })?;
        let mut record = self.head.to_vec();
        if rgba.len() == len {
            record.append(&mut rgba);
        } else {
            record.extend(rgba.as_chunks::<4>().0.iter().flat_map(|&[r, g, b, _]| [r, g, b]));
        }
        Some(record)
    }
}

/// The records of a snapshot as the library writes it, held only as far as they can be kept.
pub(crate) struct SnapshotCut {
    /// The most the cut snapshot may take.
    max: usize,
    pending: Vec<u8>,
    header_seen: bool,
    failed: bool,
    finished: bool,
    ready: bool,
    screens: Vec<Record>,
    sizes: HashMap<(u16, u32), (u32, u32)>,
    transfers: Vec<Transfer>,
    history: Vec<History>,
    history_bytes: usize,
    pixels: Vec<Pixels>,
    pixel_bytes: usize,
}

/// The `IMAGES` record of a screen an image is still being sent to. The one at `index` in `screens`
/// is without that image.
struct Transfer {
    index: usize,
    screen: u16,
    whole: Record,
}

struct History {
    screen: u16,
    /// Newest first; none older is taken once one was not.
    pages: Vec<Page>,
    full: bool,
}

/// A history page's record and those of the placements pinned to it.
struct Page {
    rows: u64,
    bytes: Vec<u8>,
}

enum Pixels {
    Whole(Record),
    Elided(ElidedPixels),
}

/// A snapshot cut to size.
pub(crate) struct CutSnapshot {
    /// The library's snapshot, then the [`ElidedPixels`] table if it is not empty.
    pub(crate) bytes: Vec<u8>,
    /// The blobs restoring it needs, in the order the library wrote their images.
    pub(crate) blobs: Vec<BlobHash>,
    /// Screens (`[primary, alternate]`) whose image still being sent was left out.
    pub(crate) transfer_dropped: [bool; 2],
}

/// A snapshot of both screens and the newest history of the primary one, without any pixels.
pub(crate) struct ScreensOnly {
    pub(crate) bytes: Vec<u8>,
    /// The primary screen's images: ID, blob and size.
    pub(crate) images: Vec<(u32, BlobHash, (u32, u32))>,
}

/// Stores the pixels of the image or frame whose record starts with the head given, `(width, height)`
/// in size, as a blob, returning its hash.
pub(crate) type StorePixels<'a> = &'a mut dyn FnMut(&[u8; ElidedPixels::HEAD], (u32, u32), &[u8]) -> Option<BlobHash>;

impl History {
    /// Takes pages from `from` on while they fit in `room`, until they hold `rows`. Returns the
    /// first page not taken.
    fn take(&self, from: usize, mut rows: u64, room: &mut usize) -> usize {
        let mut next = from;
        while rows != 0
            && let Some(page) = self.pages.get(next)
            && page.bytes.len() <= *room
        {
            *room -= page.bytes.len();
            rows = rows.saturating_sub(page.rows);
            next += 1;
        }
        next
    }

    fn append(&self, taken: usize, out: &mut Vec<u8>) -> Option<()> {
        let mut head = self.screen.to_le_bytes().to_vec();
        head.extend_from_slice(&u32::try_from(taken).ok()?.to_le_bytes());
        out.extend_from_slice(&Record::new(TAG_HISTORY, &head)?.0);
        for page in &self.pages[..taken] {
            out.extend_from_slice(&page.bytes);
        }
        Some(())
    }
}

impl SnapshotCut {
    /// Cuts a snapshot to at most `max` bytes.
    pub(crate) fn new(max: usize) -> Self {
        Self {
            max,
            pending: Vec::new(),
            header_seen: false,
            failed: false,
            finished: false,
            ready: false,
            screens: Vec::new(),
            sizes: HashMap::new(),
            transfers: Vec::new(),
            history: Vec::new(),
            history_bytes: 0,
            pixels: Vec::new(),
            pixel_bytes: 0,
        }
    }

    /// Takes the next bytes the library writes. Returns `false` if the snapshot is not one that can
    /// be cut.
    pub(crate) fn write(&mut self, data: &[u8], store: StorePixels<'_>) -> bool {
        self.pending.extend_from_slice(data);
        let mut at = 0;
        if !self.header_seen {
            if self.pending.len() < FILE_HEADER.len() {
                return true;
            }
            self.header_seen = true;
            self.failed = !self.pending.starts_with(&FILE_HEADER);
            at = FILE_HEADER.len();
        }
        while !self.failed
            && let Some(len) = Record::whole_len(&self.pending[at..])
        {
            let record = Record(self.pending[at..at + len].to_vec());
            at += len;
            self.failed = self.take(record, store).is_none();
        }
        self.pending.drain(..at);
        !self.failed
    }

    fn take(&mut self, record: Record, store: StorePixels<'_>) -> Option<()> {
        if self.finished {
            return None;
        }
        match record.tag() {
            TAG_READY if !self.ready => {
                self.ready = true;
                self.screens.push(record);
            }
            TAG_IMAGES if !self.ready => self.take_images(record)?,
            _ if !self.ready => self.screens.push(record),
            TAG_HISTORY => {
                let screen = u16_at(record.payload(), 0)?;
                self.history.push(History { screen, pages: Vec::new(), full: false });
            }
            TAG_PAGE => {
                let rows = u64::from(u16_at(record.payload(), 2)?);
                let history = self.history.last_mut()?;
                history.full |= self.history_bytes.saturating_add(record.0.len()) > self.max;
                if !history.full {
                    self.history_bytes += record.0.len();
                    history.pages.push(Page { rows, bytes: record.0 });
                }
            }
            TAG_PINNED => {
                let history = self.history.last_mut()?;
                if !history.full {
                    self.history_bytes += record.0.len();
                    history.pages.last_mut()?.bytes.extend_from_slice(&record.0);
                }
            }
            TAG_PIXELS if self.pixel_bytes.saturating_add(record.0.len()) <= self.max => {
                self.pixel_bytes += record.0.len();
                self.pixels.push(Pixels::Whole(record));
            }
            TAG_PIXELS => self.pixels.extend(self.elide(&record, store).map(Pixels::Elided)),
            TAG_FINISH => self.finished = true,
            _ => return None,
        }
        Some(())
    }

    fn take_images(&mut self, record: Record) -> Option<()> {
        let images = ScreenImages::parse(record.payload())?;
        self.sizes.extend(images.sizes.iter().map(|&(id, size)| ((images.screen, id), size)));
        let Some(transfer_at) = images.transfer_at else {
            self.screens.push(record);
            return Some(());
        };
        let mut without = record.payload()[..transfer_at].to_vec();
        without[ScreenImages::HEAD - 1] = 0;
        self.transfers.push(Transfer { index: self.screens.len(), screen: images.screen, whole: record });
        self.screens.push(Record::new(TAG_IMAGES, &without)?);
        Some(())
    }

    /// `record`'s pixels as a blob instead. `None` if they cannot be stored as one: the image is
    /// then restored without them, and is not drawn.
    fn elide(&self, record: &Record, store: StorePixels<'_>) -> Option<ElidedPixels> {
        let (head, pixels) = record.0.split_first_chunk::<{ ElidedPixels::HEAD }>()?;
        let (screen, image, _) = pixels_of(head);
        let blob = store(head, *self.sizes.get(&(screen, image))?, pixels)?;
        Some(ElidedPixels { head: *head, blob })
    }

    fn head(&self) -> Vec<u8> {
        let mut bytes = FILE_HEADER.to_vec();
        for record in &self.screens {
            bytes.extend_from_slice(&record.0);
        }
        bytes
    }

    /// Both screens and [`MIN_HISTORY_ROWS`] of the primary one's history. `None` if the library's
    /// snapshot was not whole or not understood.
    pub(crate) fn screens_only(&self, store: StorePixels<'_>) -> Option<ScreensOnly> {
        if self.failed || !self.finished {
            return None;
        }
        let mut bytes = self.head();
        let mut room = usize::MAX;
        for history in &self.history {
            let rows = if history.screen == 0 { MIN_HISTORY_ROWS } else { 0 };
            history.append(history.take(0, rows, &mut room), &mut bytes)?;
        }
        bytes.extend_from_slice(&Record::new(TAG_FINISH, &[])?.0);
        let mut images = Vec::new();
        for pixels in &self.pixels {
            let head = match pixels {
                Pixels::Whole(record) => record.0.first_chunk()?,
                Pixels::Elided(entry) => &entry.head,
            };
            let (0, image, IMAGE_ITSELF) = pixels_of(head) else {
                continue;
            };
            let blob = match pixels {
                Pixels::Whole(record) => self.elide(record, store).map(|entry| entry.blob),
                Pixels::Elided(entry) => Some(entry.blob),
            };
            images.extend(blob.zip(self.sizes.get(&(0, image))).map(|(blob, &size)| (image, blob, size)));
        }
        Some(ScreensOnly { bytes, images })
    }

    /// The snapshot cut to size, `reserved` bytes of which the caller adds itself. `None` if the
    /// library's snapshot was not whole or not understood, or the screens alone are over the size.
    pub(crate) fn finish(mut self, reserved: usize, store: StorePixels<'_>) -> Option<CutSnapshot> {
        if self.failed || !self.finished {
            return None;
        }
        let finish = Record::new(TAG_FINISH, &[])?;
        let screens: usize = self.screens.iter().map(|r| r.0.len()).sum();
        let history_heads = self.history.len() * (RECORD_HEAD + 6);
        let fixed = FILE_HEADER.len() + screens + history_heads + finish.0.len() + ElidedPixels::FOOTER + reserved;
        let mut room = self.max.checked_sub(fixed)?;

        let taken: Vec<usize> = self.history.iter().map(|h| h.take(0, MIN_HISTORY_ROWS, &mut room)).collect();
        let mut transfer_dropped = [false; 2];
        for transfer in std::mem::take(&mut self.transfers) {
            let without = &mut self.screens[transfer.index];
            let more = transfer.whole.0.len() - without.0.len();
            if more <= room {
                room -= more;
                *without = transfer.whole;
            } else {
                transfer_dropped[usize::from(transfer.screen != 0)] = true;
            }
        }
        let mut whole = Vec::new();
        let mut elided = Vec::new();
        for pixels in std::mem::take(&mut self.pixels) {
            let entry = match pixels {
                Pixels::Whole(record) if record.0.len() <= room => {
                    room -= record.0.len();
                    whole.push(record);
                    continue;
                }
                _ if ElidedPixels::LEN > room => continue,
                Pixels::Whole(record) => self.elide(&record, store),
                Pixels::Elided(entry) => Some(entry),
            };
            if let Some(entry) = entry {
                room -= ElidedPixels::LEN;
                elided.push(entry);
            }
        }

        let mut bytes = self.head();
        for record in &whole {
            bytes.extend_from_slice(&record.0);
        }
        for (history, taken) in self.history.iter().zip(taken) {
            history.append(history.take(taken, u64::MAX, &mut room), &mut bytes)?;
        }
        bytes.extend_from_slice(&finish.0);
        ElidedPixels::append_table(&elided, &mut bytes);
        Some(CutSnapshot { bytes, blobs: elided.iter().map(|e| e.blob).collect(), transfer_dropped })
    }
}

/// The byte stream the library decodes a snapshot from: the snapshot, with the pixels left out of
/// it put back before its `FINISH` one image at a time.
pub(crate) struct SnapshotSource<'a> {
    before: &'a [u8],
    elided: std::vec::IntoIter<ElidedPixels>,
    /// What may still be spent on putting pixels back ([`MAX_PUT_BACK_BYTES`]).
    pub(crate) allowance: usize,
    /// The record being read out, and how much of it has been.
    record: Vec<u8>,
    record_at: usize,
    after: &'a [u8],
    store: Arc<Mutex<ImageStore>>,
}

/// Most bytes one snapshot has decoded and put back: the pixels both screens can hold, and as much again for
/// the images they come from. A damaged snapshot can name one image again and again.
pub(crate) const MAX_PUT_BACK_BYTES: usize = 4 * SESSION_IMAGE_STORAGE_BYTES as usize;

impl<'a> SnapshotSource<'a> {
    pub(crate) fn new(library: &'a [u8], elided: Vec<ElidedPixels>, store: Arc<Mutex<ImageStore>>) -> Self {
        let finish_at = if elided.is_empty() { library.len() } else { library.len().saturating_sub(RECORD_HEAD) };
        let (before, after) = library.split_at(finish_at);
        let (elided, allowance) = (elided.into_iter(), MAX_PUT_BACK_BYTES);
        Self { before, elided, allowance, record: Vec::new(), record_at: 0, after, store }
    }

    /// The record `entry` stands for. An image whose blob is gone, or is not what was stored, is restored
    /// without pixels.
    fn put_back(&mut self, entry: &ElidedPixels) -> Option<Vec<u8>> {
        let len = entry.pixels_len()?;
        let (_, png) = self.store.lock().unwrap_or_else(PoisonError::into_inner).get_blob(entry.blob)?;
        self.allowance = self.allowance.checked_sub(len.checked_add(png.len())?)?;
        entry.with_pixels(len, &png)
    }

    /// Reads the next bytes into `buf`, returning how many: `0` only at the end.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> usize {
        fn copy(from: &[u8], buf: &mut [u8]) -> usize {
            let n = from.len().min(buf.len());
            buf[..n].copy_from_slice(&from[..n]);
            n
        }
        if !self.before.is_empty() {
            let n = copy(self.before, buf);
            self.before = &self.before[n..];
            return n;
        }
        while self.record_at == self.record.len()
            && let Some(entry) = self.elided.next()
        {
            self.record = self.put_back(&entry).unwrap_or_default();
            self.record_at = 0;
        }
        if self.record_at < self.record.len() {
            let n = copy(&self.record[self.record_at..], buf);
            self.record_at += n;
            return n;
        }
        let n = copy(self.after, buf);
        self.after = &self.after[n..];
        n
    }
}
