//! [`GhosttyEngine`] implementing [`apack_core::vt::VtEngine`] on unmodified `ghostty-vt-rs-sys`.

mod alloc;
mod anchors;
mod callbacks;
mod ffi_queries;
mod render;
pub use render::NAMED_PROBE_ABANDON;
mod snapshot;
pub use snapshot::KeyframeExport;
mod snapshot_cut;
#[cfg(test)]
mod snapshot_cut_tests;
mod vt_impl;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeSet, HashMap};
use std::ptr::NonNull;
use std::sync::{Arc, Mutex};

use apack_core::vt::{VtEvent, VtGenerations};
use apack_proto::types::{BlobHash, CellPx, CursorShape, CursorState, GridSize, PaletteOverrides, ViewModes};
use ghostty_vt_rs_sys as sys;

use crate::error::GhosttyError;
use crate::image_store::{ImageStore, install_png_decoder};
use crate::input::InputEncoders;

#[cfg(test)]
pub(crate) use alloc::{LIVE_TERMINAL_MAX_BYTES, SNAPSHOT_DECODE_MAX_BYTES, live_allocators};
#[cfg(test)]
pub(crate) use callbacks::copy_ghostty_string_capped;
#[cfg(test)]
pub(crate) use callbacks::{escape_osc633_field, ffi_guard, sanitize_osc633_body};
#[cfg(test)]
pub(crate) use ffi_queries::{
    checked_image_placement, clamp_row_cols, cols_aware_batch_rows, commit_resize_state, decode_cwd,
    resolve_drawn_pixel_size,
};
pub(crate) use ffi_queries::{read_grapheme_codepoints, resolve_reconciled_size, safe_row_col_limit};
#[cfg(test)]
pub(crate) use snapshot::KittyTrailer;
#[cfg(test)]
pub(crate) use snapshot::{
    DecoderU32Key, KITTY_TRAILER_LEN, MAX_TRAILER_STORED_IDS, check_decode_loop_outcome,
    derive_continuation_kitty_state, last_snapshot_record_end, read_decoder_u32,
};
#[cfg(test)]
pub(crate) use vt_impl::coalesce_feed_events;

use ffi_queries::{handle_at_ground, query_alt_screen, query_scrollback_rows, read_u16, track_active_top};

pub(super) const CURSOR_BLINK_MODE: u16 = 12;
const SYNC_OUTPUT_MODE: u16 = 2026;
/// DEC private mode 40 (`DECCOLM` 80/132-column switching enable).
const ALLOW_80_132_MODE: u16 = 40;

/// Linked `libghostty-vt` compile-time feature flags queried via `ghostty_build_info`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtFeatures {
    /// Render-state dirty tracking.
    pub render_state: bool,
    /// Selection & plain-text formatter.
    pub formatter: bool,
    /// Word & line selection helpers.
    pub selection: bool,
    /// Incremental search engine.
    pub search: bool,
    /// Keyboard & mouse input encoders.
    pub input_encode: bool,
    /// Direct grid/cell introspection.
    pub grid_introspection: bool,
    /// Binary terminal snapshot encode/decode.
    pub snapshot: bool,
    /// Kitty graphics protocol support.
    pub kitty_graphics: bool,
}

/// Queries which optional features were compiled into the linked `libghostty-vt` static library.
pub fn features() -> VtFeatures {
    let has = |key: sys::BuildInfo::Type| {
        let mut present = false;
        // SAFETY: every `FEATURE_*` / `KITTY_GRAPHICS` key writes a `bool` to the out-pointer.
        if unsafe { sys::ghostty_build_info(key, (&raw mut present).cast::<std::ffi::c_void>()) }
            == sys::Result::SUCCESS
        {
            present
        } else {
            false
        }
    };
    VtFeatures {
        render_state: has(sys::BuildInfo::FEATURE_RENDER_STATE),
        formatter: has(sys::BuildInfo::FEATURE_FORMATTER),
        selection: has(sys::BuildInfo::FEATURE_SELECTION),
        search: has(sys::BuildInfo::FEATURE_SEARCH),
        input_encode: has(sys::BuildInfo::FEATURE_INPUT_ENCODE),
        grid_introspection: has(sys::BuildInfo::FEATURE_GRID_INTROSPECTION),
        snapshot: has(sys::BuildInfo::FEATURE_SNAPSHOT),
        kitty_graphics: has(sys::BuildInfo::KITTY_GRAPHICS),
    }
}

/// Configuration for creating a [`GhosttyEngine`].
#[derive(Debug, Clone)]
pub struct GhosttyConfig {
    /// Initial grid dimensions.
    pub size: GridSize,
    /// Initial cell pixel size (`0x0` for headless).
    pub cell_px: CellPx,
    /// About how many lines of history to keep: the library drops them by whole pages, so it can hold more or
    /// fewer, and keeps some even for `0`.
    pub scrollback_lines: usize,
    /// Whether Kitty graphics are accepted (`false` sets image storage limit to 0).
    pub allow_images: bool,
    /// Optional terminfo `TERM` name reported to queries.
    pub terminfo_name: String,
    /// Optional shared broker-wide deduplicated [`ImageStore`].
    pub image_store: Option<Arc<Mutex<ImageStore>>>,
    /// This machine's name, which shells put in the directories they report, with or without its domain: one
    /// reported with any other is on another machine. Empty if not known.
    pub host_name: String,
}

impl GhosttyConfig {
    /// Creates a standard configuration for `size` with 10,000 lines of scrollback and images enabled.
    pub fn new(size: GridSize) -> Self {
        Self {
            size,
            cell_px: CellPx::default(),
            scrollback_lines: 10_000,
            allow_images: true,
            terminfo_name: String::from("xterm-256color"),
            image_store: None,
            host_name: String::new(),
        }
    }
}

/// Heap-allocated callback target pinned behind a raw [`NonNull`] pointer (never `Box<T>` with
/// `noalias`) so C FFI `USERDATA` pointers remain valid under Stacked/Tree Borrows across `&mut self`.
struct CallbackState {
    events: Vec<VtEvent>,
    /// Set by a full reset (RIS); taken after each write.
    full_reset: bool,
    cols: u16,
    rows: u16,
    cell_px: CellPx,
    first_active_line: u64,
    /// [`GhosttyConfig::host_name`].
    host_name: String,
}

struct CallbackBox(NonNull<CallbackState>);

// SAFETY: `CallbackBox` exclusively owns its heap allocation and is never shared across threads.
unsafe impl Send for CallbackBox {}

impl CallbackBox {
    fn new(state: CallbackState) -> Self {
        Self(NonNull::from(Box::leak(Box::new(state))))
    }

    fn as_ptr(&self) -> *mut CallbackState {
        self.0.as_ptr()
    }

    /// Borrows `CallbackState` mutably for a short scope strictly outside any C FFI call.
    fn with_mut<R>(&mut self, f: impl FnOnce(&mut CallbackState) -> R) -> R {
        // SAFETY: `&mut self` guarantees exclusive Rust access and no C callback is executing.
        f(unsafe { self.0.as_mut() })
    }
}

impl Drop for CallbackBox {
    fn drop(&mut self) {
        // SAFETY: `GhosttyEngine::drop` frees `self.handle` BEFORE dropping fields, so no C handle
        // references `self.0` when `CallbackBox::drop` reclaims the allocation.
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
    }
}

/// Validated single-command NUL-payload Kitty graphics probe (`G<keys>;AA==\x1b\\\x1b_`).
///
/// Guarantees by construction that feeding this probe while `KITTY_IMAGE_MEDIUM_{FILE,SHARED_MEM}`
/// are temporarily enabled can never open a host path or inject a secondary APC/escape sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedImageProbe(Vec<u8>);

impl NamedImageProbe {
    /// Maximum byte length of a validated named-image probe command.
    pub const MAX_BYTES: usize = 4096;
    const SUFFIX_ST: &'static [u8] = b"\x1b\\\x1b_";
    const SUFFIX: &'static [u8] = b";AA==\x1b\\\x1b_";

    /// Validates `bytes` as a single NUL-payload Kitty probe command with strictly ASCII key bytes.
    pub fn parse(bytes: Vec<u8>) -> Option<Self> {
        if bytes.len() > Self::MAX_BYTES {
            return None;
        }
        let inner = bytes.strip_prefix(b"G")?.strip_suffix(Self::SUFFIX)?;
        if !inner.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b',' | b'=' | b'-' | b'+')) {
            return None;
        }
        Some(Self(bytes))
    }

    /// Returns the validated probe wire bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Returns `true` when this probe is a Kitty query (`a=q` or numeric `a=113`), which must
    /// not abort an unrelated in-flight `m=1` direct transfer. Feeds the exact pre-ST wire bytes
    /// (`inner` + `";AA=="`) through `KittyCmd` so `PIECE_BYTES = 11` sticky-ignore transitions
    /// (including `KeyIgnored -> ValIgnored` on `AA==`) match `libghostty-vt` identically.
    pub fn is_query(&self) -> bool {
        let Some(pre_st) = self.0.strip_prefix(b"G").and_then(|s| s.strip_suffix(Self::SUFFIX_ST)) else {
            return false;
        };
        let mut cmd = KittyCmd::default();
        cmd.feed(pre_st);
        cmd.is_query()
    }
}

#[derive(Default)]
struct ImageSyncCache {
    images_gen: u64,
    /// Maps active `(kitty_image_id, kitty_image_gen)` -> `(BlobHash, width, height)`.
    blobs: HashMap<(u32, u64), (BlobHash, u32, u32)>,
    /// Virtual placement grids keyed by `(image_id, placement_id)`.
    virtual_named: HashMap<(u32, u32), (u32, u32)>,
    /// Lowest-numbered virtual placement grid per `image_id`.
    virtual_lowest: HashMap<u32, (u32, (u32, u32))>,
}

/// Where the parser is relative to APC strings, as the write stops at their start and end show.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum ApcState {
    #[default]
    Outside,
    /// An APC string has started; its first byte is not yet written.
    Opened,
    /// Inside an APC whose first byte is `G` (a Kitty graphics command).
    Kitty,
    /// Inside another APC (or SOS/PM) string.
    Other,
}

/// Bytes silently discarded inside `libghostty-vt`'s `apc_string` state (matching
/// `crates/apack-os/src/image_sources/scan.rs`).
#[inline]
pub(super) const fn is_apc_passed_over(byte: u8) -> bool {
    byte == 0x98 || byte >= 0x9e
}

/// Maximum distinct stored Kitty images (plus auto-assigned/animation-frame commits) retained per
/// screen before deterministic pruning (`H1`): `8192` 1×1 images consume at most ~8 MiB of metadata
/// per screen, preventing unplaced `a=t` floods from exhausting `LIVE_TERMINAL_MAX_BYTES` while
/// remaining 100% deterministic across WAL replay and independent of scrollback/other-screen memory.
pub(crate) const MAX_STORED_IMAGES_PER_SCREEN: usize = 8192;

/// Maximum token length retained by `libghostty-vt`'s Kitty graphics header parser (`PIECE_BYTES`).
const KITTY_PIECE_MAX: u8 = 11;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum KittyHdr {
    #[default]
    Key0,
    KeyA,
    KeyM,
    KeyI,
    KeyT,
    KeyOther,
    KeyIgnored,
    ValA,
    ValM,
    ValI,
    ValT,
    ValOther,
    ValIgnored,
    Payload,
    KeyOtherSigned,
    ValOtherSigned,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum KittyValState {
    #[default]
    Empty,
    Char,
    Num,
    NumUnderscore,
    Bad,
    Neg,
    NegUnderscore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KittyCmdOutcome {
    FinalTransmit { id: u32, is_frame: bool, non_direct: bool },
    MoreTransmit { id: u32, is_frame: bool },
    Delete,
    Refused,
    Other,
}

/// Zero-allocation streaming parser for the current Kitty APC's `a=` (action), `m=` (more),
/// `i=` (image ID), and `t=` (medium) control keys, mirroring `libghostty-vt`'s `apc_string`
/// passed-over bytes (`0x98 | 0x9e..=0xff`), `PIECE_BYTES = 11` token limit, sticky
/// `KeyIgnored`/`ValIgnored` transitions, checked `u32` numeric/character values, and fail-closed
/// handling on malformed headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KittyCmd {
    hdr: KittyHdr,
    piece_len: u8,
    val_state: KittyValState,
    val_acc: u32,
    image_id: u32,
    transmit: bool,
    more: bool,
    refused: bool,
    is_frame: bool,
    is_delete: bool,
    non_direct: bool,
    invalid_medium: bool,
    is_query: bool,
}

impl Default for KittyCmd {
    fn default() -> Self {
        Self {
            hdr: KittyHdr::Key0,
            piece_len: 0,
            val_state: KittyValState::Empty,
            val_acc: 0,
            image_id: 0,
            transmit: true,
            more: false,
            refused: false,
            is_frame: false,
            is_delete: false,
            non_direct: false,
            invalid_medium: false,
            is_query: false,
        }
    }
}

impl KittyCmd {
    pub(crate) const ENCODED_LEN: usize = 11;

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.hdr == KittyHdr::Payload {
                break;
            }
            if is_apc_passed_over(b) {
                continue;
            }
            if matches!(b, 0x18 | 0x1a | 0x1b) || b >= 0x80 {
                self.finish_current_val();
                self.hdr = KittyHdr::Payload;
                break;
            }
            match self.hdr {
                KittyHdr::Key0 => match b {
                    b';' => self.hdr = KittyHdr::Payload,
                    b'=' => self.hdr = KittyHdr::ValIgnored,
                    b'a' => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyA;
                    }
                    b'm' => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyM;
                    }
                    b'i' => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyI;
                    }
                    b't' => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyT;
                    }
                    b'H' | b'V' | b'z' => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyOtherSigned;
                    }
                    // Mirror `libghostty-vt` `Parser.feed`: any other byte in key position
                    // (including `,`) stays in key state and advances `piece_len` so `,,;` / `,k,;`
                    // still transitions cleanly to `Payload` on `;`.
                    _ => {
                        self.piece_len = 1;
                        self.hdr = KittyHdr::KeyOther;
                    }
                },
                KittyHdr::KeyA
                | KittyHdr::KeyM
                | KittyHdr::KeyI
                | KittyHdr::KeyT
                | KittyHdr::KeyOther
                | KittyHdr::KeyOtherSigned => match b {
                    b'=' => {
                        let key_len = self.piece_len;
                        self.piece_len = 0;
                        self.val_state = KittyValState::Empty;
                        self.val_acc = 0;
                        self.hdr = match self.hdr {
                            KittyHdr::KeyA => KittyHdr::ValA,
                            KittyHdr::KeyM => KittyHdr::ValM,
                            KittyHdr::KeyI => KittyHdr::ValI,
                            KittyHdr::KeyT => KittyHdr::ValT,
                            KittyHdr::KeyOtherSigned => KittyHdr::ValOtherSigned,
                            _ if key_len > 1 => KittyHdr::ValIgnored,
                            _ => KittyHdr::ValOther,
                        };
                    }
                    b';' => {
                        self.piece_len = 0;
                        self.hdr = KittyHdr::Payload;
                    }
                    _ if self.piece_len < KITTY_PIECE_MAX => {
                        self.piece_len += 1;
                        self.hdr = KittyHdr::KeyOther;
                    }
                    _ => {
                        self.piece_len = 0;
                        self.hdr = KittyHdr::KeyIgnored;
                    }
                },
                KittyHdr::KeyIgnored => {
                    if b == b'=' {
                        self.hdr = KittyHdr::ValIgnored;
                    }
                }
                KittyHdr::ValA
                | KittyHdr::ValM
                | KittyHdr::ValI
                | KittyHdr::ValT
                | KittyHdr::ValOther
                | KittyHdr::ValOtherSigned => match b {
                    b',' => {
                        self.finish_current_val();
                        self.piece_len = 0;
                        self.hdr = KittyHdr::Key0;
                    }
                    b';' => {
                        self.finish_current_val();
                        self.piece_len = 0;
                        self.hdr = KittyHdr::Payload;
                    }
                    _ if self.piece_len < KITTY_PIECE_MAX => {
                        self.piece_len += 1;
                        self.push_val_byte(b);
                    }
                    _ => {
                        self.piece_len = 0;
                        self.hdr = KittyHdr::ValIgnored;
                    }
                },
                KittyHdr::ValIgnored => match b {
                    b',' => self.hdr = KittyHdr::KeyIgnored,
                    b';' => self.hdr = KittyHdr::Payload,
                    _ => {}
                },
                KittyHdr::Payload => {}
            }
        }
    }

    fn push_val_byte(&mut self, b: u8) {
        match self.val_state {
            KittyValState::Empty => {
                if b.is_ascii_digit() {
                    self.val_state = KittyValState::Num;
                    self.val_acc = u32::from(b - b'0');
                } else {
                    self.val_state = KittyValState::Char;
                    self.val_acc = u32::from(b);
                }
            }
            KittyValState::Char if self.val_acc == u32::from(b'+') && b.is_ascii_digit() => {
                self.val_state = KittyValState::Num;
                self.val_acc = u32::from(b - b'0');
            }
            KittyValState::Char if self.val_acc == u32::from(b'-') && b.is_ascii_digit() => {
                self.val_state = KittyValState::Neg;
                self.val_acc = u32::from(b - b'0');
            }
            KittyValState::Num | KittyValState::NumUnderscore if b.is_ascii_digit() => {
                match self.val_acc.checked_mul(10).and_then(|v| v.checked_add(u32::from(b - b'0'))) {
                    Some(next) => {
                        self.val_acc = next;
                        self.val_state = KittyValState::Num;
                    }
                    None => self.val_state = KittyValState::Bad,
                }
            }
            KittyValState::Neg | KittyValState::NegUnderscore if b.is_ascii_digit() => {
                match self.val_acc.checked_mul(10).and_then(|v| v.checked_add(u32::from(b - b'0'))) {
                    Some(next) => {
                        self.val_acc = next;
                        self.val_state = KittyValState::Neg;
                    }
                    None => self.val_state = KittyValState::Bad,
                }
            }
            KittyValState::Num | KittyValState::NumUnderscore if b == b'_' => {
                self.val_state = KittyValState::NumUnderscore;
            }
            KittyValState::Neg | KittyValState::NegUnderscore if b == b'_' => {
                self.val_state = KittyValState::NegUnderscore;
            }
            KittyValState::Char
            | KittyValState::Num
            | KittyValState::NumUnderscore
            | KittyValState::Neg
            | KittyValState::NegUnderscore
            | KittyValState::Bad => {
                self.val_state = KittyValState::Bad;
            }
        }
    }

    fn finish_current_val(&mut self) {
        let valid_unsigned = matches!(self.val_state, KittyValState::Char | KittyValState::Num)
            || (self.val_state == KittyValState::Neg && self.val_acc == 0);
        match self.hdr {
            KittyHdr::ValA => {
                if valid_unsigned {
                    // 'T' (84), 'd' (100), 'f' (102), 'q' (113), 't' (116)
                    self.transmit = matches!(self.val_acc, 84 | 102 | 116);
                    self.is_frame = self.val_acc == 102;
                    self.is_delete = self.val_acc == 100;
                    self.is_query = self.val_acc == 113;
                } else {
                    self.refused = true;
                }
            }
            KittyHdr::ValM => {
                // Mirror `libghostty-vt` `Transmission.parse`: any non-zero parsed `m=` opens chunking;
                // Zig's `std.fmt.parseInt(u32, "-0", 10)` parses `-0` as `0`.
                if valid_unsigned {
                    self.more = self.val_acc != 0;
                } else {
                    self.refused = true;
                }
            }
            KittyHdr::ValI => {
                // Mirror `libghostty-vt` `Parser.finishValue`: 1-byte ASCII chars (e.g. `i=a` -> 97)
                // and decimal integers (including `-0` -> `0`) are accepted for `i=`.
                if valid_unsigned {
                    self.image_id = self.val_acc;
                } else {
                    self.refused = true;
                }
            }
            KittyHdr::ValT => {
                // Mirror `libghostty-vt` `Transmission.parse`: only `'d'`, `'f'`, `'s'`, `'t'` are
                // valid transmission mediums; unknown `t=` fails `Transmission.parse` for transmit
                // and query commands (leaving `storage.loading` intact) while still allowing
                // last-key-wins (`t=x,t=d`) and non-transmission commands (`a=d,d=a,t=x`).
                if valid_unsigned {
                    match self.val_acc {
                        100 => {
                            self.non_direct = false;
                            self.invalid_medium = false;
                        }
                        102 | 115 | 116 => {
                            self.non_direct = true;
                            self.invalid_medium = false;
                        }
                        _ => {
                            self.non_direct = false;
                            self.invalid_medium = true;
                        }
                    }
                } else {
                    self.refused = true;
                }
            }
            KittyHdr::ValOther => {
                if !valid_unsigned {
                    self.refused = true;
                }
            }
            KittyHdr::ValOtherSigned => {
                let valid_signed = match self.val_state {
                    KittyValState::Char => true,
                    KittyValState::Num => self.val_acc <= i32::MAX as u32,
                    KittyValState::Neg => self.val_acc <= i32::MIN.unsigned_abs(),
                    KittyValState::Empty
                    | KittyValState::NumUnderscore
                    | KittyValState::NegUnderscore
                    | KittyValState::Bad => false,
                };
                if !valid_signed {
                    self.refused = true;
                }
            }
            KittyHdr::Key0
            | KittyHdr::KeyA
            | KittyHdr::KeyM
            | KittyHdr::KeyI
            | KittyHdr::KeyT
            | KittyHdr::KeyOther
            | KittyHdr::KeyOtherSigned
            | KittyHdr::KeyIgnored => {
                self.refused = true;
            }
            KittyHdr::ValIgnored | KittyHdr::Payload => {}
        }
    }

    pub(crate) fn outcome(mut self) -> KittyCmdOutcome {
        self.finish_current_val();
        if self.refused {
            return KittyCmdOutcome::Refused;
        }
        if self.is_delete {
            return KittyCmdOutcome::Delete;
        }
        if !self.transmit {
            return KittyCmdOutcome::Other;
        }
        if self.invalid_medium {
            return KittyCmdOutcome::Refused;
        }
        if self.more && !self.non_direct {
            KittyCmdOutcome::MoreTransmit { id: self.image_id, is_frame: self.is_frame }
        } else {
            KittyCmdOutcome::FinalTransmit { id: self.image_id, is_frame: self.is_frame, non_direct: self.non_direct }
        }
    }

    pub(crate) fn is_query(mut self) -> bool {
        self.finish_current_val();
        !self.refused && self.is_query && !self.invalid_medium
    }

    #[cfg(test)]
    pub(crate) fn is_final_transmit(self) -> bool {
        matches!(self.outcome(), KittyCmdOutcome::FinalTransmit { .. })
    }

    pub(crate) fn encode(self) -> [u8; Self::ENCODED_LEN] {
        let hdr: u8 = match self.hdr {
            KittyHdr::Key0 => 0,
            KittyHdr::KeyA => 1,
            KittyHdr::KeyM => 2,
            KittyHdr::KeyI => 3,
            KittyHdr::KeyT => 4,
            KittyHdr::KeyOther => 5,
            KittyHdr::KeyIgnored => 6,
            KittyHdr::ValA => 7,
            KittyHdr::ValM => 8,
            KittyHdr::ValI => 9,
            KittyHdr::ValT => 10,
            KittyHdr::ValOther => 11,
            KittyHdr::ValIgnored => 12,
            KittyHdr::Payload => 13,
            KittyHdr::KeyOtherSigned => 14,
            KittyHdr::ValOtherSigned => 15,
        };
        let vs: u8 = match self.val_state {
            KittyValState::Empty => 0,
            KittyValState::Char => 1,
            KittyValState::Num => 2,
            KittyValState::NumUnderscore => 3,
            KittyValState::Bad => 4,
            KittyValState::Neg => 5,
            KittyValState::NegUnderscore => 6,
        };
        let state_byte = hdr + self.piece_len * 16;
        let flags = u8::from(self.transmit)
            + u8::from(self.more) * 2
            + u8::from(self.refused) * 4
            + u8::from(self.is_frame) * 8
            + u8::from(self.is_delete) * 16
            + u8::from(self.non_direct) * 32
            + u8::from(self.invalid_medium) * 64;
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = state_byte;
        out[1] = vs;
        out[2] = flags;
        out[3..7].copy_from_slice(&self.val_acc.to_le_bytes());
        out[7..11].copy_from_slice(&self.image_id.to_le_bytes());
        out
    }

    pub(crate) fn decode(raw: [u8; Self::ENCODED_LEN]) -> Option<Self> {
        let hdr = match raw[0] & 15 {
            0 => KittyHdr::Key0,
            1 => KittyHdr::KeyA,
            2 => KittyHdr::KeyM,
            3 => KittyHdr::KeyI,
            4 => KittyHdr::KeyT,
            5 => KittyHdr::KeyOther,
            6 => KittyHdr::KeyIgnored,
            7 => KittyHdr::ValA,
            8 => KittyHdr::ValM,
            9 => KittyHdr::ValI,
            10 => KittyHdr::ValT,
            11 => KittyHdr::ValOther,
            12 => KittyHdr::ValIgnored,
            13 => KittyHdr::Payload,
            14 => KittyHdr::KeyOtherSigned,
            15 => KittyHdr::ValOtherSigned,
            _ => unreachable!("4-bit mask covers 0..=15"),
        };
        let piece_len = raw[0] >> 4;
        if piece_len > KITTY_PIECE_MAX {
            return None;
        }
        let val_state = match raw[1] {
            0 => KittyValState::Empty,
            1 => KittyValState::Char,
            2 => KittyValState::Num,
            3 => KittyValState::NumUnderscore,
            4 => KittyValState::Bad,
            5 => KittyValState::Neg,
            6 => KittyValState::NegUnderscore,
            _ => return None,
        };
        if raw[2] > 127 {
            return None;
        }
        let val_acc = u32::from_le_bytes([raw[3], raw[4], raw[5], raw[6]]);
        let image_id = u32::from_le_bytes([raw[7], raw[8], raw[9], raw[10]]);
        Some(Self {
            hdr,
            piece_len,
            val_state,
            val_acc,
            image_id,
            transmit: (raw[2] & 1) != 0,
            more: (raw[2] & 2) != 0,
            refused: (raw[2] & 4) != 0,
            is_frame: (raw[2] & 8) != 0,
            is_delete: (raw[2] & 16) != 0,
            non_direct: (raw[2] & 32) != 0,
            invalid_medium: (raw[2] & 64) != 0,
            is_query: false,
        })
    }
}

/// Bytes of Kitty graphics APCs written to each screen since that screen's transfer was last known
/// to have ended: a final transmit (`a=t`/`a=T`, `m=0`) committed to storage (advancing the Kitty
/// storage generation), the terminal was fully reset, or the engine ended the transfer itself.
///
/// `libghostty-vt` buffers a chunked transfer (`m=1`) without counting it against the Kitty storage
/// limit and exposes neither its size nor a limit for it (about 400 MB per screen). A transfer
/// that cannot fit the storage limit once decoded can never be stored, so past
/// [`crate::KITTY_TRANSFER_MAX_BYTES`] the engine ends it with an empty final chunk (`m=0`, no
/// payload), which makes the library release the buffer.
#[derive(Debug, Default)]
pub(super) struct KittyTransfers {
    apc: ApcState,
    cmd: KittyCmd,
    /// Bytes per screen (`[primary, alternate]`).
    bytes: [u64; 2],
    /// Kitty storage generation after the last write, per screen (`[primary, alternate]`).
    generation: [u64; 2],
    /// Per-screen flag (`[primary, alternate]`) indicating a transfer must be ended at the next
    /// ground or APC start on that screen.
    abort_pending: [bool; 2],
    /// Per-screen flag indicating an `m=1` chunked transfer is in flight (so continuation chunks
    /// ignore `i=`/`a=` and only the opening chunk's `active_transmit_id` applies).
    in_chunked_transmit: [bool; 2],
    /// Sticky per-screen latch set when a chunked animation-frame (`a=f,m=1`) starts and cleared
    /// only when a `FinalTransmit` commits (`generation != prev_gen`), on RIS, on transfer abort,
    /// or on internal `d=R` prune. Prevents parser-differential commands (`o=x`, `d=x`, `f=99`)
    /// from clearing frame-tracking while `libghostty-vt`'s `storage.loading` stays open (`H1`).
    chunked_saw_frame: [bool; 2],
    /// Explicit non-frame `i=` carried from an opening `m=1` chunk to its final `m=0` chunk, per screen.
    active_transmit_id: [u32; 2],
    /// Transfers ended for going past the limit, since the engine was created or last restored.
    aborted: u64,
}

/// Where the active screen's images stood when [`GhosttyEngine::images_moved`] last read their cells, and
/// what tells it that they may have moved since.
#[derive(Default)]
struct ImagesSeen {
    /// Hash of every image's line and column.
    cells: u64,
    /// Whether any image starts on the screen: one that starts in the history stays on its line.
    on_screen: bool,
    epoch: u64,
    first_active_line: u64,
    /// The render state's generation of the placements in view.
    placements_gen: u64,
    #[cfg(test)]
    reads: u64,
}

/// `libghostty-vt` terminal emulator implementing [`VtEngine`].
///
/// Field safety: `Drop` explicitly frees `anchors`, `active_top`, `render_rows`, `render_state`, and
/// `handle` strictly BEFORE Rust drops the `callbacks` [`CallbackBox`] and `alloc` fields.
pub struct GhosttyEngine {
    handle: sys::Terminal,
    render_state: sys::RenderState,
    render_rows: sys::RenderStateRowIterator,
    active_top: sys::TrackedGridRef,
    anchors: anchors::Anchors,
    encoders: InputEncoders,
    image_store: Arc<Mutex<ImageStore>>,
    /// Synced from the screen's Kitty storage when read (`ensure_images_synced`), not per feed.
    image_cache: RefCell<ImageSyncCache>,
    size: GridSize,
    cell_px: CellPx,
    scrollback_lines_limit: usize,
    allow_images: bool,
    terminfo_name: String,
    epoch: u64,
    first_active_line: u64,
    scrollback_lines: u64,
    alt_screen: bool,
    cursor: CursorState,
    modes: ViewModes,
    palette: PaletteOverrides,
    gens: VtGenerations,
    /// Last raw `libghostty-vt` Kitty graphics generation observed on `self.handle` (used to drive
    /// monotonic `self.gens.images` even across `restore_snapshot` handle swaps).
    raw_images_gen: u64,
    images_seen: ImagesSeen,
    dirty_rows: BTreeSet<u16>,
    scroll_delta: i32,
    full_dirty: bool,
    viewport_hashes: Vec<u64>,
    cursor_defaults: Option<(CursorShape, bool)>,
    sync_output_held: bool,
    /// The allocator `handle` allocates through (freed after `handle`).
    alloc: alloc::CappedAllocator,
    /// Image cache syncs run so far.
    image_syncs: Cell<u64>,
    /// Reads viewport rows' hyperlink URIs when their hashes are refreshed.
    link_reader: crate::rows::LinkReader,
    /// URIs read anew while extracting rows ([`crate::rows::LinkReader::new_reads`]).
    extract_uri_reads: Cell<u64>,
    /// Per-screen (`[primary, alternate]`) Kitty storage generation last checked against
    /// [`crate::MAX_IMAGE_PLACEMENTS`].
    placement_cap_gen: [u64; 2],
    /// Per-screen flag (`[primary, alternate]`) set when that screen holds more placements or
    /// stored images than the cap and the parser was not at ground to delete them: the next write
    /// stops at ground or APC start so they can be deleted.
    placement_cap_pending: [bool; 2],
    /// Remaining Kitty generation bumps before re-scanning `placement_total` (`M1`).
    placement_check_budget: [u16; 2],
    /// Consecutive near-cap (`> MAX_IMAGE_PLACEMENTS - 256`) scans without eviction (`M1`).
    placement_near_cap_scans: [u8; 2],
    /// Distinct explicit `i=<id>` images committed on each screen since last full prune, mapped
    /// to their last observed `KittyGraphicsImageData::GENERATION` for ground-truth dedup (`H1`).
    stored_image_gens: [HashMap<u32, Option<u64>>; 2],
    /// Auto-assigned (`i=0`/omitted) and animation-frame (`a=f`) commits per screen since last prune (`H1`).
    stored_images_auto: [u32; 2],
    /// Pending decoder-reported Kitty image floor for a screen restored by `restore_snapshot_with`
    /// that was not yet active at restore time, hydrated lazily on first switch to that screen so
    /// explicit trailer IDs on the inactive screen are never double-counted (`Audit-10 #1`).
    restored_kitty_floor: [u32; 2],
    /// Maximum stored images allowed per screen before deterministic `a=d,d=R,...` pruning (`H1`).
    max_stored_images: usize,
    /// Placement scan counter for testing amortized scan bounds (`M1`).
    #[cfg(test)]
    placement_total_scans: Cell<u64>,
    /// Kitty transfers in flight, per screen ([`KittyTransfers`]).
    kitty: KittyTransfers,
    /// Blobs of the image pixels the last keyframe left out of its snapshot, by the head of their
    /// record there: the next one need not encode them again.
    elided_blobs: RefCell<HashMap<[u8; snapshot_cut::ElidedPixels::HEAD], BlobHash>>,
    callbacks: CallbackBox,
}

// SAFETY: `GhosttyEngine` exclusively owns every underlying C handle and its `CallbackBox`;
// none of them are shared across threads, so moving ownership between threads is sound.
unsafe impl Send for GhosttyEngine {}

impl GhosttyEngine {
    /// Creates a new `GhosttyEngine` with hardened defaults (zero file/temp-file/SHM image reads).
    pub fn new(config: GhosttyConfig) -> Result<Self, GhosttyError> {
        install_png_decoder();

        let mut handle: sys::Terminal = std::ptr::null_mut();
        let terminal_alloc = alloc::CappedAllocator::for_live();
        // SAFETY: `handle` is a valid out-pointer; `terminal_alloc` outlives `handle` (kept in
        // `Self::alloc`, freed after `handle`, or dropped below only after `handle` is freed).
        let res = unsafe {
            sys::ghostty_terminal_new(
                terminal_alloc.as_ptr(),
                &raw mut handle,
                config.size.cols.get(),
                config.size.rows.get(),
            )
        };
        GhosttyError::check("ghostty_terminal_new", res)?;
        if handle.is_null() {
            return Err(GhosttyError { call: "ghostty_terminal_new", code: sys::Result::OUT_OF_MEMORY });
        }

        let mut render_state: sys::RenderState = std::ptr::null_mut();
        // SAFETY: `render_state` is a valid out-pointer.
        let rs_res = unsafe { sys::ghostty_render_state_new(std::ptr::null(), &raw mut render_state) };
        if let Err(e) = GhosttyError::check("ghostty_render_state_new", rs_res) {
            // SAFETY: freeing freshly created terminal handle on partial init failure.
            unsafe { sys::ghostty_terminal_free(handle) };
            return Err(e);
        }

        let mut render_rows: sys::RenderStateRowIterator = std::ptr::null_mut();
        // SAFETY: `render_rows` is a valid out-pointer.
        let rr_res = unsafe { sys::ghostty_render_state_row_iterator_new(std::ptr::null(), &raw mut render_rows) };
        if let Err(e) = GhosttyError::check("ghostty_render_state_row_iterator_new", rr_res) {
            // SAFETY: freeing partially initialized handles in reverse order.
            unsafe {
                sys::ghostty_render_state_free(render_state);
                sys::ghostty_terminal_free(handle);
            }
            return Err(e);
        }

        let encoders = match InputEncoders::new() {
            Ok(enc) => enc,
            Err(e) => {
                // SAFETY: freeing partially initialized handles on encoder init failure.
                unsafe {
                    sys::ghostty_render_state_row_iterator_free(render_rows);
                    sys::ghostty_render_state_free(render_state);
                    sys::ghostty_terminal_free(handle);
                }
                return Err(e);
            }
        };

        let active_top = match track_active_top(handle) {
            Ok(mark) => mark,
            Err(e) => {
                // SAFETY: freeing partially initialized handles on mark init failure.
                unsafe {
                    sys::ghostty_render_state_row_iterator_free(render_rows);
                    sys::ghostty_render_state_free(render_state);
                    sys::ghostty_terminal_free(handle);
                }
                return Err(e);
            }
        };

        let callbacks = CallbackBox::new(CallbackState {
            events: Vec::new(),
            full_reset: false,
            cols: config.size.cols.get(),
            rows: config.size.rows.get(),
            cell_px: config.cell_px,
            first_active_line: 0,
            host_name: config.host_name,
        });
        let image_store = config.image_store.unwrap_or_else(|| Arc::new(Mutex::new(ImageStore::default())));

        let mut engine = Self {
            handle,
            render_state,
            render_rows,
            active_top,
            anchors: anchors::Anchors::default(),
            encoders,
            image_store,
            image_cache: RefCell::new(ImageSyncCache::default()),
            size: config.size,
            cell_px: config.cell_px,
            scrollback_lines_limit: config.scrollback_lines,
            allow_images: config.allow_images,
            terminfo_name: config.terminfo_name,
            epoch: 1,
            first_active_line: 0,
            scrollback_lines: 0,
            alt_screen: false,
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes::default(),
            palette: PaletteOverrides::default(),
            gens: VtGenerations::default(),
            raw_images_gen: 0,
            images_seen: ImagesSeen::default(),
            dirty_rows: BTreeSet::new(),
            scroll_delta: 0,
            full_dirty: true,
            viewport_hashes: vec![0u64; usize::from(config.size.rows.get())],
            cursor_defaults: None,
            sync_output_held: false,
            alloc: terminal_alloc,
            image_syncs: Cell::new(0),
            link_reader: crate::rows::LinkReader::default(),
            extract_uri_reads: Cell::new(0),
            placement_cap_gen: [0; 2],
            placement_cap_pending: [false; 2],
            placement_check_budget: [0; 2],
            placement_near_cap_scans: [0; 2],
            stored_image_gens: [HashMap::new(), HashMap::new()],
            stored_images_auto: [0; 2],
            restored_kitty_floor: [0; 2],
            max_stored_images: MAX_STORED_IMAGES_PER_SCREEN,
            #[cfg(test)]
            placement_total_scans: Cell::new(0),
            kitty: KittyTransfers::default(),
            elided_blobs: RefCell::new(HashMap::new()),
            callbacks,
        };
        engine.configure_handle(engine.handle, false)?;
        if config.cell_px.width > 0 && config.cell_px.height > 0 {
            // SAFETY: handle is live; notifies core of initial pixel geometry.
            let _ = unsafe {
                sys::ghostty_terminal_resize(
                    engine.handle,
                    config.size.cols.get(),
                    config.size.rows.get(),
                    u32::from(config.cell_px.width),
                    u32::from(config.cell_px.height),
                )
            };
        }
        engine.refresh_render_state(true, 0);
        Ok(engine)
    }

    /// Returns a handle to the shared deduplicated [`ImageStore`].
    pub fn image_store(&self) -> &Arc<Mutex<ImageStore>> {
        &self.image_store
    }

    /// The name of the machine that reported directories are on, [`GhosttyConfig::host_name`] at first.
    pub fn host_name(&self) -> &str {
        // SAFETY: the callbacks that borrow this state mutably only run while `&mut self` is held, to feed or
        // resize the terminal, and none changes the name.
        unsafe { &(*self.callbacks.as_ptr()).host_name }
    }

    /// Changes [`Self::host_name`] for the directories reported from here on.
    pub fn set_host_name(&mut self, host_name: String) {
        self.callbacks.with_mut(|cb| cb.host_name = host_name);
    }

    /// Returns `true` when the VT parser and UTF-8 decoder are cleanly at ground state (no pending continuation).
    pub fn at_ground(&self) -> bool {
        handle_at_ground(self.handle)
    }

    /// Reconciles PTY-driven grid resizes (e.g. `DECCOLM` `\x1b[?40h\x1b[?3l`) before any row
    /// hashing or extraction so `self.size` can never outstrip `libghostty-vt`'s page width.
    ///
    /// Drops spurious mode-2048 `DeviceResponse` replies triggered by the internal restore resize
    /// while forwarding state-releasing events (such as `SyncOutput(false)`) into `post_events`
    /// so they arrive chronologically after callbacks from the triggering VT slice.
    pub(super) fn reconcile_pty_size_divergence(
        &mut self,
        events: &mut Vec<VtEvent>,
        post_events: &mut Vec<VtEvent>,
    ) -> bool {
        let live_cols = read_u16(self.handle, sys::TerminalData::COLS);
        let live_rows = read_u16(self.handle, sys::TerminalData::ROWS);
        let Some((lc, lr)) = live_cols.zip(live_rows) else {
            return false;
        };
        let size_diverged = lc != self.size.cols.get() || lr != self.size.rows.get();
        let allow_132 = crate::input::query_mode(self.handle, ALLOW_80_132_MODE);
        if !size_diverged && !allow_132 {
            return false;
        }
        // Always disarm DEC mode 40 (`allow 80/132`) even on same-width round-trips
        // (`\x1b[?40;3h\x1b[?3l` on an 80-col terminal) so subsequent `\x1b[?3h`/`\x1b[?3l`
        // sequences cannot keep reflowing scrollback across slices.
        if allow_132 {
            crate::input::set_mode(self.handle, ALLOW_80_132_MODE, false);
        }
        let committed = if size_diverged {
            // SAFETY: `self.handle` is live for `&mut self`; restore broker-authoritative geometry.
            let res = unsafe {
                sys::ghostty_terminal_resize(
                    self.handle,
                    self.size.cols.get(),
                    self.size.rows.get(),
                    u32::from(self.cell_px.width),
                    u32::from(self.cell_px.height),
                )
            };
            let restore_events = self.callbacks.with_mut(|cb| std::mem::take(&mut cb.events));
            for ev in restore_events {
                if !matches!(ev, VtEvent::DeviceResponse(_)) {
                    post_events.push(ev);
                }
            }
            let actual_cols = read_u16(self.handle, sys::TerminalData::COLS).unwrap_or(lc);
            let actual_rows = read_u16(self.handle, sys::TerminalData::ROWS).unwrap_or(lr);
            resolve_reconciled_size(res, self.size, actual_cols, actual_rows)
        } else {
            self.size
        };
        self.size = committed;
        self.alt_screen = query_alt_screen(self.handle);
        self.scrollback_lines = query_scrollback_rows(self.handle);
        self.first_active_line = if self.alt_screen { 0 } else { self.scrollback_lines };
        let first = self.first_active_line;
        self.callbacks.with_mut(|cb| {
            cb.cols = committed.cols.get();
            cb.rows = committed.rows.get();
            cb.first_active_line = first;
        });
        self.epoch += 1;
        self.full_dirty = true;
        self.dirty_rows.clear();
        self.scroll_delta = 0;
        self.reset_active_top_mark();
        events.push(VtEvent::EpochChanged);
        true
    }

    #[cfg(test)]
    pub(crate) fn live_cols_rows(&self) -> (u16, u16) {
        (
            read_u16(self.handle, sys::TerminalData::COLS).unwrap_or(0),
            read_u16(self.handle, sys::TerminalData::ROWS).unwrap_or(0),
        )
    }

    /// Bytes of Kitty APCs written to the active screen during its in-flight transfer.
    #[cfg(test)]
    pub(crate) fn kitty_transfer_bytes(&self) -> u64 {
        self.kitty.bytes[usize::from(self.alt_screen)]
    }

    /// Allocator `(peak_bytes, refused_allocs)` for this live terminal.
    #[cfg(test)]
    pub(crate) fn alloc_usage(&self) -> (usize, u64) {
        self.alloc.usage()
    }

    #[cfg(test)]
    pub(crate) fn alloc_live_bytes(&self) -> usize {
        self.alloc.live_bytes()
    }

    #[cfg(test)]
    pub(crate) fn simulate_refused_kitty_commit(&mut self) {
        let screen = usize::from(self.alt_screen);
        // Simulate `libghostty-vt` advancing `images_generation` on a `KittyCmdOutcome::Refused`
        // command to verify the fail-closed `stored_images_auto` increment directly.
        self.kitty.generation[screen] = self.kitty.generation[screen].wrapping_sub(1);
        self.track_kitty_transfers(Some((screen, KittyCmdOutcome::Refused)));
    }

    pub(super) fn stored_images_total(&self, screen: usize) -> usize {
        self.stored_image_gens[screen].len().saturating_add(self.stored_images_auto[screen] as usize)
    }

    #[cfg(test)]
    pub(crate) fn set_max_stored_images(&mut self, max: usize) {
        self.max_stored_images = max;
    }

    #[cfg(test)]
    pub(crate) fn stored_images_tracked(&self) -> usize {
        self.stored_images_total(usize::from(self.alt_screen))
    }

    #[cfg(test)]
    pub(crate) fn chunked_transmit_state(&self) -> (bool, u32) {
        let s = usize::from(self.alt_screen);
        (self.kitty.in_chunked_transmit[s], self.kitty.active_transmit_id[s])
    }

    #[cfg(test)]
    pub(crate) fn continuation_buf_for_test(&self, max_bytes: usize) -> Option<Vec<u8>> {
        ffi_queries::read_continuation_buf(self.handle, max_bytes)
    }

    #[cfg(test)]
    pub(crate) fn image_cell_reads(&self) -> u64 {
        self.images_seen.reads
    }

    #[cfg(test)]
    pub(crate) fn placement_total_scans(&self) -> u64 {
        self.placement_total_scans.get()
    }

    /// Kitty transfers ended for going past [`crate::KITTY_TRANSFER_MAX_BYTES`].
    #[cfg(test)]
    pub(crate) fn kitty_transfers_aborted(&self) -> u64 {
        self.kitty.aborted
    }

    /// Image cache syncs run so far.
    #[cfg(test)]
    pub(crate) fn image_syncs(&self) -> u64 {
        self.image_syncs.get()
    }

    /// The hash a viewport refresh gives active row `row`.
    #[cfg(test)]
    pub(crate) fn viewport_row_hash(&mut self, row: u32) -> u64 {
        ffi_queries::hash_viewport_row(self.handle, row, self.size.cols.get(), &mut self.link_reader)
    }

    /// Hyperlink URIs read anew (hashed or decoded) by refreshes and extraction so far.
    #[cfg(test)]
    pub(crate) fn uri_reads(&self) -> u64 {
        self.link_reader.new_reads + self.extract_uri_reads.get()
    }

    /// Kitty placements the active screen holds, per image ID.
    #[cfg(test)]
    pub(crate) fn placement_counts(&self) -> HashMap<u32, usize> {
        ffi_queries::placement_counts(self.handle).unwrap_or_default()
    }

    #[cfg(test)]
    pub(crate) fn safe_active_row_cols(&self, row: u32, requested: u16) -> u16 {
        safe_row_col_limit(self.handle, sys::PointTag::ACTIVE, row, requested)
    }
}

impl Drop for GhosttyEngine {
    fn drop(&mut self) {
        self.anchors.clear();
        // SAFETY: free every dependent C handle strictly BEFORE freeing `self.handle`, which in
        // turn runs BEFORE Rust drops `self.callbacks` (`CallbackBox`).
        unsafe {
            sys::ghostty_tracked_grid_ref_free(self.active_top);
            sys::ghostty_render_state_row_iterator_free(self.render_rows);
            sys::ghostty_render_state_free(self.render_state);
            sys::ghostty_terminal_free(self.handle);
        }
    }
}
