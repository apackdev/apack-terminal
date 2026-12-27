//! `libghostty-vt` backing engine for `apack-terminal` v2.
//!
//! Wraps unmodified `ghostty-vt-rs-sys` (`0.3.0`) behind [`apack_core::vt::VtEngine`], emitting
//! style-run [`apack_proto::types::PackedRow`]s in a single pass, deduplicating Kitty graphics
//! into a global content-addressed [`ImageStore`] (`256 MiB` cap), enforcing zero file/SHM reads
//! inside the VT core, and exposing bounded binary snapshots for v2 keyframes.

pub mod engine;
pub mod error;
pub mod image_store;
pub mod input;
pub mod placeholders;
pub mod rows;

#[cfg(test)]
mod command_tests;
#[cfg(test)]
mod tests;

pub use engine::{
    GhosttyConfig, GhosttyEngine, KeyframeExport, NAMED_PROBE_ABANDON, NamedImageProbe, VtFeatures, features,
};
pub use error::GhosttyError;
pub use image_store::{BlobChunk, ImageStore, decode_png_rgba, encode_png_rgba};

/// Most Kitty image placements a session's screen keeps (aligned with `MAX_IMAGES_REPLY`, the most
/// one `Images` reply can carry). Past it, the placements of the image with the most are deleted
/// until the screen is back under it, so the library's own work per placement stays bounded.
pub const MAX_IMAGE_PLACEMENTS: usize = apack_proto::MAX_IMAGES_REPLY;

/// Largest slice of input the engine writes to `libghostty-vt` at once (`4 KiB`): the Kitty
/// placement cap is checked between slices, and a paced feed reads its clock between them.
pub const MAX_FEED_SLICE_BYTES: usize = 4096;

/// Most `ESC` (`0x1b`) bytes one VT feed slice may contain.
///
/// Sizing a slice by its byte length alone cannot bound a single slice's work once cheap output grows
/// it back to [`MAX_FEED_SLICE_BYTES`] — a single 4 KiB slice of `DECCOLM` sequences would trigger
/// hundreds of scrollback reflows before the shard can check its clock. Capping slices at `2` `ESC`
/// bytes limits a slice to at most one `DECCOLM` enable + resize pair (`\x1b[?40h\x1b[?3h`), cutting
/// worst-case single-slice overrun in half while keeping normal ANSI output fast. Where a slice is
/// cut never changes the terminal: `libghostty-vt` parses it all the same.
pub const MAX_FEED_SLICE_ESCAPES: usize = 2;

/// Length of one VT feed slice from `window`:
/// - When `!at_ground` (an escape/control sequence is already in flight), ends before the first
///   `ESC` at index `> 0` so the in-flight sequence finishes and reconciles before any new escape.
/// - When `at_ground`, holds at most [`MAX_FEED_SLICE_ESCAPES`] `ESC` bytes, stopping before the
///   second `ESC` if the first escape sequence contains `?` (a DEC private CSI such as
///   `\x1b[?40;3h`), so no slice can both enable and reset mode 40 around `DECCOLM`.
#[must_use]
pub(crate) fn feed_slice_len(window: &[u8], at_ground: bool) -> usize {
    if !window.contains(&0x1b) {
        return window.len();
    }
    if !at_ground {
        return window[1..].iter().position(|&b| b == 0x1b).map_or(window.len(), |i| i + 1);
    }
    let mut seen = 0usize;
    let mut saw_private = false;
    for (at, &byte) in window.iter().enumerate() {
        if byte == 0x1b {
            if seen == MAX_FEED_SLICE_ESCAPES || (seen == 1 && saw_private) {
                return at;
            }
            seen += 1;
        } else if seen == 1 && byte == b'?' {
            saw_private = true;
        }
    }
    window.len()
}

/// Default broker-wide deduplicated image store cap (`256 MiB`).
pub const GLOBAL_IMAGE_STORE_BYTES: usize = 256 << 20;

/// Per-session `libghostty-vt` Kitty graphics storage limit (`64 MiB`).
pub const SESSION_IMAGE_STORAGE_BYTES: u64 = 64 << 20;

/// Most bytes of Kitty graphics APCs a screen may write during one transfer (about `90.7 MiB`):
/// the base64 size of [`SESSION_IMAGE_STORAGE_BYTES`] plus a sixteenth for the chunks' own keys and
/// terminators. A transfer past it could never be stored once decoded, so it is ended there.
pub const KITTY_TRANSFER_MAX_BYTES: u64 = {
    let base64 = SESSION_IMAGE_STORAGE_BYTES.div_ceil(3) * 4;
    base64 + base64 / 16
};

/// Per-session `libghostty-vt` scrollback memory cap (`256 MiB`, matching v1 `HISTORY_BYTES`).
pub const SCROLLBACK_MAX_BYTES: usize = 256 << 20;

/// Global scrollback memory pressure threshold (`512 MiB`) triggering eager compression across sessions.
pub const GLOBAL_SCROLLBACK_PRESSURE_BYTES: u64 = 512 << 20;

/// Maximum bytes of one unknown OSC sequence retained by `libghostty-vt` (matches v1 `PAYLOAD_CAP`).
pub const UNKNOWN_OSC_MAX_BYTES: usize = 4 * 1024;
