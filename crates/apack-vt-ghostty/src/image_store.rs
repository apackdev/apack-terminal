//! Global content-addressed image blob store (`256 MiB` hard cap) & sandboxed PNG codec.
//!
//! All Kitty graphics decoded by `libghostty-vt` are normalized into single-frame validated PNG
//! blobs keyed by SHA-256 [`BlobHash`] so identical images across sessions share one allocation
//! and browser views decode them off-main-thread with `createImageBitmap`.

use std::collections::{HashMap, VecDeque};
use std::io::Cursor;
use std::sync::Once;

use apack_proto::BULK_CHUNK_BYTES;
use apack_proto::types::{BlobHash, ImageEncoding};
use ghostty_vt_rs_sys as sys;
use sha2::{Digest, Sha256};

use crate::{GLOBAL_IMAGE_STORE_BYTES, SESSION_IMAGE_STORAGE_BYTES};

/// Per-entry metadata overhead charged against `ImageStore::cap_bytes` (covering `BlobHash` key,
/// `StoredBlob`, hash table buckets, lazy-LRU queue entries, and allocator rounding) so millions of
/// tiny 1×1 PNGs cannot push real broker RSS far above [`GLOBAL_IMAGE_STORE_BYTES`].
pub const IMAGE_STORE_ENTRY_OVERHEAD: usize = 320;

/// Maximum pixel width or height accepted by [`decode_png_rgba`] / `ghostty_decode_png`, preventing
/// ultra-wide 16-bit RGBA PNGs from inflating a multi-hundred-MiB `UnfilteringBuffer` scanline on
/// Rust's global heap outside [`crate::engine::alloc::CappedAllocator`].
pub const MAX_PNG_DIMENSION: u32 = 10_000;

fn entry_cost(bytes_len: usize) -> usize {
    bytes_len.saturating_add(IMAGE_STORE_ENTRY_OVERHEAD)
}

/// One served chunk of a content-addressed image blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobChunk {
    /// Content hash of the blob.
    pub blob: BlobHash,
    /// Wire encoding of the blob (`ImageEncoding::Png`).
    pub encoding: ImageEncoding,
    /// Total byte length of the full blob.
    pub total_bytes: u32,
    /// Byte offset of this chunk within the blob.
    pub offset: u32,
    /// Chunk payload bytes (`<= BULK_CHUNK_BYTES`).
    pub data: Vec<u8>,
}

#[derive(Debug)]
struct StoredBlob {
    encoding: ImageEncoding,
    bytes: Vec<u8>,
    last_used: u64,
}

/// Broker-wide deduplicated, $O(1)$-amortized LRU-evicting image store bounded to a hard byte cap.
#[derive(Debug)]
pub struct ImageStore {
    cap_bytes: usize,
    used_bytes: usize,
    clock: u64,
    blobs: HashMap<BlobHash, StoredBlob>,
    /// Lazy recency queue: `(hash, stamp)` entries are valid iff `blobs.get(&hash).last_used == stamp`.
    lru: VecDeque<(BlobHash, u64)>,
}

impl Default for ImageStore {
    fn default() -> Self {
        Self::new(GLOBAL_IMAGE_STORE_BYTES)
    }
}

impl ImageStore {
    /// Creates an empty `ImageStore` capped at `cap_bytes`.
    pub fn new(cap_bytes: usize) -> Self {
        Self { cap_bytes, used_bytes: 0, clock: 0, blobs: HashMap::new(), lru: VecDeque::new() }
    }

    /// Current byte footprint stored across all deduplicated blobs.
    pub fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Number of distinct blobs currently stored.
    pub fn len(&self) -> usize {
        self.blobs.len()
    }

    /// Returns `true` when no blobs are stored.
    pub fn is_empty(&self) -> bool {
        self.blobs.is_empty()
    }

    /// Checks whether `blob` is still resident and refreshes its LRU recency in $O(1)$.
    pub fn touch(&mut self, blob: BlobHash) -> bool {
        self.clock += 1;
        let tick = self.clock;
        if let Some(existing) = self.blobs.get_mut(&blob) {
            existing.last_used = tick;
            self.push_lru(blob, tick);
            true
        } else {
            false
        }
    }

    /// Inserts an already-encoded blob, deduplicating by SHA-256 hash and evicting LRU entries
    /// in $O(1)$ amortized time to stay within `cap_bytes`. Returns `None` if `bytes` alone exceeds
    /// `cap_bytes` or `u32::MAX`.
    pub fn insert_encoded(&mut self, encoding: ImageEncoding, mut bytes: Vec<u8>) -> Option<BlobHash> {
        let cost = entry_cost(bytes.len());
        if bytes.is_empty() || cost > self.cap_bytes || u32::try_from(bytes.len()).is_err() {
            return None;
        }
        let hash = hash_bytes(&bytes);
        self.clock += 1;
        let tick = self.clock;
        if let Some(existing) = self.blobs.get_mut(&hash) {
            if existing.encoding != encoding {
                return None;
            }
            existing.last_used = tick;
            self.push_lru(hash, tick);
            return Some(hash);
        }
        bytes.shrink_to_fit();
        while self.used_bytes.saturating_add(cost) > self.cap_bytes {
            let Some((victim, stamp)) = self.lru.pop_front() else {
                break;
            };
            if self.blobs.get(&victim).is_some_and(|b| b.last_used == stamp)
                && let Some(removed) = self.blobs.remove(&victim)
            {
                self.used_bytes = self.used_bytes.saturating_sub(entry_cost(removed.bytes.len()));
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(cost);
        self.blobs.insert(hash, StoredBlob { encoding, bytes, last_used: tick });
        self.push_lru(hash, tick);
        Some(hash)
    }

    /// Encodes raw pixel bytes (`3` RGB or `4` RGBA channels) as a fast PNG and stores them deduplicated.
    pub fn insert_pixels(&mut self, width: u32, height: u32, channels: u8, pixels: &[u8]) -> Option<BlobHash> {
        let png_bytes = encode_png_pixels(width, height, channels, pixels)?;
        self.insert_encoded(ImageEncoding::Png, png_bytes)
    }

    /// How many bytes of pixels the resident picture `blob` is once decoded, by its header alone. `None` for
    /// one that is not resident, or is no PNG of a size that would be decoded.
    pub fn decoded_len(&self, blob: BlobHash) -> Option<u64> {
        let mut decoder = png::Decoder::new(Cursor::new(&self.blobs.get(&blob)?.bytes));
        let header = decoder.read_header_info().ok()?;
        let pixels = png_rgba_pixel_count(header.width, header.height, SESSION_IMAGE_STORAGE_BYTES)?;
        Some(pixels as u64 * 4)
    }

    /// Returns the full encoded bytes and format of a resident blob, refreshing its LRU recency.
    pub fn get_blob(&mut self, blob: BlobHash) -> Option<(ImageEncoding, Vec<u8>)> {
        self.clock += 1;
        let tick = self.clock;
        let entry = self.blobs.get_mut(&blob)?;
        entry.last_used = tick;
        let result = (entry.encoding, entry.bytes.clone());
        self.push_lru(blob, tick);
        Some(result)
    }

    /// Reads up to `max_bytes` (clamped to `BULK_CHUNK_BYTES`) starting at `offset` for `blob`.
    pub fn get_chunk(&mut self, blob: BlobHash, offset: u32, max_bytes: u32) -> Option<BlobChunk> {
        self.clock += 1;
        let tick = self.clock;
        let entry = self.blobs.get_mut(&blob)?;
        entry.last_used = tick;
        let total_bytes = u32::try_from(entry.bytes.len()).ok()?;
        let start = (offset as usize).min(entry.bytes.len());
        let len = (max_bytes as usize).clamp(1, BULK_CHUNK_BYTES);
        let end = start.saturating_add(len).min(entry.bytes.len());
        let chunk = BlobChunk {
            blob,
            encoding: entry.encoding,
            total_bytes,
            offset: start as u32,
            data: entry.bytes[start..end].to_vec(),
        };
        self.push_lru(blob, tick);
        Some(chunk)
    }

    #[cfg(test)]
    pub(crate) fn lru_len(&self) -> usize {
        self.lru.len()
    }

    #[cfg(test)]
    pub(crate) fn lru_capacity(&self) -> usize {
        self.lru.capacity()
    }

    fn push_lru(&mut self, hash: BlobHash, tick: u64) {
        self.lru.push_back((hash, tick));
        let limit = self.blobs.len().saturating_mul(4).saturating_add(64);
        if self.lru.len() > limit {
            self.lru.retain(|(h, stamp)| self.blobs.get(h).is_some_and(|b| b.last_used == *stamp));
            self.lru.shrink_to(limit);
        }
    }
}

/// Computes the 32-byte SHA-256 content hash for an image blob.
pub fn hash_bytes(bytes: &[u8]) -> BlobHash {
    let digest = Sha256::digest(bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    BlobHash(out)
}

/// Encodes tightly packed `RGBA8` pixels into a compact single-frame PNG.
pub fn encode_png_rgba(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    encode_png_pixels(width, height, 4, rgba)
}

/// Encodes tightly packed 3/4-channel 8-bit pixels into a fast PNG.
pub(crate) fn encode_png_pixels(width: u32, height: u32, channels: u8, pixels: &[u8]) -> Option<Vec<u8>> {
    if width.min(height) == 0 {
        return None;
    }
    let color_type = match channels {
        3 => png::ColorType::Rgb,
        4 => png::ColorType::Rgba,
        _ => return None,
    };
    let expected =
        usize::try_from(u64::from(width).checked_mul(u64::from(height))?.checked_mul(u64::from(channels))?).ok()?;
    if pixels.len() != expected {
        return None;
    }
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(color_type);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(pixels).ok()?;
    }
    out.shrink_to_fit();
    Some(out)
}

/// Decodes a validated single-frame PNG into tightly packed `RGBA8` pixels, rejecting images
/// whose unpacked RGBA footprint exceeds [`SESSION_IMAGE_STORAGE_BYTES`] BEFORE allocating.
pub fn decode_png_rgba(encoded: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut rgba = Vec::new();
    let (width, height) = decode_png_into(encoded, |len| {
        rgba.resize(len, 0);
        Some(rgba.as_mut_slice())
    })?;
    Some((width, height, rgba))
}

pub(crate) fn png_rgba_pixel_count(width: u32, height: u32, max_bytes: u64) -> Option<usize> {
    if width > MAX_PNG_DIMENSION || height > MAX_PNG_DIMENSION {
        return None;
    }
    let pixels = u64::from(width).checked_mul(u64::from(height))?;
    if pixels == 0 || pixels.checked_mul(4)? > max_bytes {
        return None;
    }
    usize::try_from(pixels).ok()
}

/// Maximum metadata/ancillary bytes `png` may allocate while parsing pre-`IDAT` chunks.
///
/// `png 0.18`'s `Limits::bytes` is shared by both power-of-2 chunk buffer doubling (a standard
/// 64 KiB `eXIf` chunk doubles `raw_bytes` to 128 KiB, reserving ~128 KiB) and the output scanline
/// reservation (`MAX_PNG_DIMENSION * 4 = 40_000 B`), totaling ~168 KiB. Capping at 256 KiB accepts
/// legitimate full-width EXIF-bearing PNGs while cutting peak global-heap amplification 500x below
/// `png 0.18`'s 128 MiB default.
const MAX_PNG_METADATA_BYTES: usize = 262_144;

pub(crate) fn decode_png_into<'a>(
    encoded: &[u8],
    allocate: impl FnOnce(usize) -> Option<&'a mut [u8]>,
) -> Option<(u32, u32)> {
    let mut decoder = png::Decoder::new(Cursor::new(encoded));
    decoder.set_limits(png::Limits { bytes: MAX_PNG_METADATA_BYTES });
    // Skip text & ICC chunks so malicious zTXt/iTXt/iCCP bombs cannot inflate pre-IDAT metadata.
    decoder.set_ignore_text_chunk(true);
    decoder.set_ignore_iccp_chunk(true);
    decoder.set_transformations(
        png::Transformations::EXPAND.union(png::Transformations::STRIP_16).union(png::Transformations::ALPHA),
    );
    // Validate IHDR dimensions BEFORE parsing remaining pre-IDAT metadata chunks.
    let header = decoder.read_header_info().ok()?;
    let (width, height) = (header.width, header.height);
    let pixels = png_rgba_pixel_count(width, height, SESSION_IMAGE_STORAGE_BYTES)?;
    let mut reader = decoder.read_info().ok()?;
    let decoded = reader.output_buffer_size()?;
    if decoded > pixels * 4 {
        return None;
    }
    let rgba = allocate(pixels * 4).filter(|buf| buf.len() == pixels * 4)?;
    let frame = reader.next_frame(&mut rgba[..decoded]).ok()?;
    match frame.color_type {
        png::ColorType::Rgba if frame.buffer_size() == pixels * 4 => {}
        png::ColorType::GrayscaleAlpha if frame.buffer_size() == pixels * 2 => {
            for pixel in (0..pixels).rev() {
                let (grey, alpha) = (rgba[pixel * 2], rgba[pixel * 2 + 1]);
                rgba[pixel * 4..pixel * 4 + 4].copy_from_slice(&[grey, grey, grey, alpha]);
            }
        }
        _ => return None,
    }
    Some((width, height))
}

/// Process-wide PNG decoder callback installed into `libghostty-vt` once before the first terminal.
// SAFETY: `libghostty-vt` calls this with `data` readable for `data_len` bytes, and valid
// `allocator` and `out` pointers for the duration of the call; all pointers are null-checked.
unsafe extern "C" fn ghostty_decode_png(
    _userdata: *mut std::ffi::c_void,
    allocator: *const sys::Allocator,
    data: *const u8,
    data_len: usize,
    out: *mut sys::SysImage,
) -> bool {
    if data.is_null() || out.is_null() {
        return false;
    }
    // SAFETY: `data` is non-null and readable for `data_len` bytes per the callback contract.
    let encoded = unsafe { std::slice::from_raw_parts(data, data_len) };
    let mut owned: (*mut u8, usize) = (std::ptr::null_mut(), 0);
    // Catch any panic before crossing back into C FFI on adversarial PNG bytes.
    let decoded = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        decode_png_into(encoded, |length| {
            // SAFETY: `allocator` is the core's allocator (or null for default); freed on error below.
            let ptr = unsafe { sys::ghostty_alloc(allocator, length) };
            if ptr.is_null() {
                return None;
            }
            owned = (ptr, length);
            // SAFETY: `ptr` was just allocated for `length` bytes; zero-initialize before forming `&mut [u8]`.
            unsafe {
                std::ptr::write_bytes(ptr, 0, length);
                Some(std::slice::from_raw_parts_mut(ptr, length))
            }
        })
    }));
    let Ok(Some((width, height))) = decoded else {
        // SAFETY: freeing the buffer allocated above (or null, which `ghostty_free` accepts).
        unsafe { sys::ghostty_free(allocator, owned.0, owned.1) };
        return false;
    };
    // SAFETY: `out` is non-null and valid for write per callback contract; ownership of `ptr` transfers to core.
    unsafe {
        (*out).width = width;
        (*out).height = height;
        (*out).data = owned.0;
        (*out).data_len = owned.1;
    }
    true
}

/// Installs the sandboxed PNG decoder into `libghostty-vt` once per process.
pub(crate) fn install_png_decoder() {
    static INSTALLED: Once = Once::new();
    INSTALLED.call_once(|| {
        let _: sys::SysDecodePngFn = Some(ghostty_decode_png);
        // SAFETY: `GHOSTTY_SYS_OPT_DECODE_PNG` expects the function pointer itself as its value.
        unsafe {
            sys::ghostty_sys_set(
                sys::SysOption::GHOSTTY_SYS_OPT_DECODE_PNG,
                ghostty_decode_png as *const std::ffi::c_void,
            );
        }
    });
}
