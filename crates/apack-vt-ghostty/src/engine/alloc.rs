//! The allocator every engine terminal allocates through: byte-capped during snapshot decode
//! (`SNAPSHOT_DECODE_MAX_BYTES`) and bounded on live terminals (`LIVE_TERMINAL_MAX_BYTES` total,
//! `LIVE_ALLOC_MAX_BYTES` per allocation).
//!
//! Each terminal gets its own [`CappedAllocator`] backed by Rust's global allocator, with no
//! `resize` or `remap` (the library grows a block by allocating, copying and freeing), so the
//! memory a terminal frees is reused: with the library's default allocator, or with `remap` done by
//! `realloc`, the buffers of ended Kitty transfers (up to about 90 MB each) kept adding to the
//! process's resident memory, where this way it stays flat (`audit_h1_rss_of_an_endless_chunked_transfer`).
//!
//! A snapshot declares the sizes the decoder allocates for (records, pages, images) before their
//! bytes are read, so a few hostile bytes could ask for gigabytes. The decoder and the terminal it
//! returns allocate through an allocator that refuses any allocation that would take what is live
//! past its cap while the snapshot is decoded: the decode then fails with `OUT_OF_MEMORY` and the
//! restore falls back like any other bad snapshot. Once decoded, [`CappedAllocator::set_live_caps`]
//! switches to the live terminal limits (`512 MiB` total, `112 MiB` per allocation), blocking
//! `libghostty-vt`'s `128–400 MiB` `o=z` zlib-bomb allocations before decompression runs.

use std::alloc::Layout;
use std::cell::Cell;
use std::ffi::c_void;
use std::ptr::NonNull;

use ghostty_vt_rs_sys as sys;

/// Most bytes a snapshot's decoder and the terminal it builds may hold while the snapshot is
/// decoded (`448 MiB`): the most a live session's terminal may hold, its scrollback
/// (`SCROLLBACK_MAX_BYTES`) and both screens' images (`SESSION_IMAGE_STORAGE_BYTES` each), plus
/// `64 MiB` for its screens and the decoder's own buffers.
pub(crate) const SNAPSHOT_DECODE_MAX_BYTES: usize =
    crate::SCROLLBACK_MAX_BYTES + 2 * (crate::SESSION_IMAGE_STORAGE_BYTES as usize) + (64 << 20);

/// Most bytes a live terminal may hold at once (`512 MiB`): scrollback (`256 MiB`), both screens'
/// image storage (`2 × 64 MiB`), plus `128 MiB` for screens and transient decoding buffers.
pub(crate) const LIVE_TERMINAL_MAX_BYTES: usize =
    crate::SCROLLBACK_MAX_BYTES + 2 * (crate::SESSION_IMAGE_STORAGE_BYTES as usize) + (128 << 20);

/// Largest single allocation a live terminal may request (`112 MiB`): fits a full `64 MiB` Kitty
/// image plus `1.5×` `ArrayList` growth during chunked transfers, while refusing `libghostty-vt`'s
/// `128–400 MiB` `o=z` zlib-bomb allocations before decompression runs.
pub(crate) const LIVE_ALLOC_MAX_BYTES: usize = 112 << 20;

/// Minimum byte charge per allocation to account for allocator slab granularity (prevents millions
/// of tiny 3–4 B 1×1 pixel slices from under-reporting real RSS by 4–8×).
const MIN_ALLOC_CHARGE_BYTES: usize = 32;
#[cfg(test)]
thread_local! {
    static THREAD_LIVE_ALLOCATORS: Cell<isize> = const { Cell::new(0) };
}

/// Allocators created and not yet dropped on the current thread.
#[cfg(test)]
pub(crate) fn live_allocators() -> isize {
    THREAD_LIVE_ALLOCATORS.with(Cell::get)
}

struct CappedState {
    vtable: sys::AllocatorVtable,
    allocator: sys::Allocator,
    live: Cell<usize>,
    peak: Cell<usize>,
    cap: Cell<usize>,
    max_alloc: Cell<usize>,
    refused: Cell<u64>,
}

/// Owns a [`sys::Allocator`] whose state the library holds a pointer to: pinned behind a raw
/// [`NonNull`] (never `Box<T>` with `noalias`), freed only after every terminal using it is freed.
pub(crate) struct CappedAllocator(NonNull<CappedState>);

// SAFETY: the state is used by the one thread that owns the engine (and its terminal) at a time.
unsafe impl Send for CappedAllocator {}

impl CappedAllocator {
    /// An allocator refusing to hold more than `cap` bytes at once (with `max_alloc == cap`).
    pub(crate) fn new(cap: usize) -> Self {
        Self::with_limits(cap, cap)
    }

    /// An allocator for a live terminal bounded by [`LIVE_TERMINAL_MAX_BYTES`] total and
    /// [`LIVE_ALLOC_MAX_BYTES`] per single allocation.
    pub(crate) fn for_live() -> Self {
        Self::with_limits(LIVE_TERMINAL_MAX_BYTES, LIVE_ALLOC_MAX_BYTES)
    }

    fn with_limits(cap: usize, max_alloc: usize) -> Self {
        let state = NonNull::from(Box::leak(Box::new(CappedState {
            vtable: sys::AllocatorVtable {
                alloc: Some(capped_alloc),
                resize: None,
                remap: None,
                free: Some(capped_free),
                reserved: [std::ptr::null_mut(); 4],
            },
            allocator: sys::Allocator { ctx: std::ptr::null_mut(), vtable: std::ptr::null() },
            live: Cell::new(0),
            peak: Cell::new(0),
            cap: Cell::new(cap),
            max_alloc: Cell::new(max_alloc),
            refused: Cell::new(0),
        })));
        #[cfg(test)]
        THREAD_LIVE_ALLOCATORS.with(|n| n.set(n.get() + 1));
        // SAFETY: `state` was just leaked and nothing else refers to it yet.
        unsafe {
            let raw = state.as_ptr();
            (*raw).allocator.ctx = raw.cast();
            (*raw).allocator.vtable = &raw const (*raw).vtable;
        }
        Self(state)
    }

    /// The allocator to pass to the library.
    pub(crate) fn as_ptr(&self) -> *const sys::Allocator {
        // SAFETY: `self.0` is live until `drop`; only the field's address is taken.
        unsafe { &raw const (*self.0.as_ptr()).allocator }
    }

    fn state(&self) -> &CappedState {
        // SAFETY: `self.0` is live until `drop`, and the state is only reached through `Cell`s.
        unsafe { self.0.as_ref() }
    }

    /// Switches from the snapshot decode cap to the live terminal caps once decode finishes.
    pub(crate) fn set_live_caps(&self) {
        self.state().cap.set(LIVE_TERMINAL_MAX_BYTES);
        self.state().max_alloc.set(LIVE_ALLOC_MAX_BYTES);
    }

    /// Current live bytes held through this allocator.
    #[cfg(test)]
    pub(crate) fn live_bytes(&self) -> usize {
        self.state().live.get()
    }

    /// The most bytes held through this allocator at once, and the allocations refused for the cap.
    pub(crate) fn usage(&self) -> (usize, u64) {
        (self.state().peak.get(), self.state().refused.get())
    }
}

impl Drop for CappedAllocator {
    fn drop(&mut self) {
        // SAFETY: every terminal and decoder allocating through `self` is freed before `self` is
        // dropped (see `GhosttyEngine::drop` and `restore_snapshot`).
        drop(unsafe { Box::from_raw(self.0.as_ptr()) });
        #[cfg(test)]
        THREAD_LIVE_ALLOCATORS.with(|n| n.set(n.get() - 1));
    }
}

// SAFETY: called by the library with the `ctx` of the `sys::Allocator` this vtable belongs to.
unsafe extern "C" fn capped_alloc(ctx: *mut c_void, len: usize, alignment: u8, _ret_addr: usize) -> *mut c_void {
    super::callbacks::ffi_guard(std::ptr::null_mut(), || {
        // SAFETY: `ctx` is the `CappedState` this vtable was installed with, live while in use.
        let state = unsafe { &*ctx.cast::<CappedState>() };
        let Some(layout) =
            1usize.checked_shl(u32::from(alignment)).and_then(|align| Layout::from_size_align(len.max(1), align).ok())
        else {
            return std::ptr::null_mut();
        };
        let alloc_bytes = layout.size().max(MIN_ALLOC_CHARGE_BYTES);
        if alloc_bytes > state.max_alloc.get() {
            state.refused.set(state.refused.get().saturating_add(1));
            return std::ptr::null_mut();
        }
        let Some(live) = state.live.get().checked_add(alloc_bytes).filter(|&live| live <= state.cap.get()) else {
            state.refused.set(state.refused.get().saturating_add(1));
            return std::ptr::null_mut();
        };
        // SAFETY: `layout` has a non-zero size.
        let ptr = unsafe { std::alloc::alloc(layout) };
        if !ptr.is_null() {
            state.live.set(live);
            state.peak.set(state.peak.get().max(live));
        }
        ptr.cast()
    })
}

// SAFETY: called by the library with the `ctx` of the `sys::Allocator` this vtable belongs to,
// for a block `capped_alloc` returned.
unsafe extern "C" fn capped_free(ctx: *mut c_void, memory: *mut c_void, len: usize, alignment: u8, _ret_addr: usize) {
    super::callbacks::ffi_guard((), || {
        if memory.is_null() {
            return;
        }
        // SAFETY: `ctx` is the `CappedState` this vtable was installed with, live while in use.
        let state = unsafe { &*ctx.cast::<CappedState>() };
        let Some(layout) =
            1usize.checked_shl(u32::from(alignment)).and_then(|align| Layout::from_size_align(len.max(1), align).ok())
        else {
            return;
        };
        // SAFETY: the library frees a block it got from `capped_alloc` with the same length and
        // alignment, so `layout` is the one it was allocated with.
        unsafe { std::alloc::dealloc(memory.cast(), layout) };
        state.live.set(state.live.get().saturating_sub(layout.size().max(MIN_ALLOC_CHARGE_BYTES)));
    })
}
