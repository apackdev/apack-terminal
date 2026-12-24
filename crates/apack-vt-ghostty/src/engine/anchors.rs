//! Places in the text that `libghostty-vt` keeps hold of as the text moves, for the marks a shell makes.

use std::collections::BTreeMap;

use apack_core::vt::{AnchorId, AnchorPos, MAX_ANCHORS};
use ghostty_vt_rs_sys as sys;

use super::GhosttyEngine;
use super::ffi_queries::{read_u16, track_active_cell, tracked_screen_row_col};

/// A tracked grid reference, freed when dropped.
struct TrackedCell(sys::TrackedGridRef);

impl Drop for TrackedCell {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from `track_active_cell` and is freed only here. The library
        // allows this after the terminal it was tracked in has been freed.
        unsafe { sys::ghostty_tracked_grid_ref_free(self.0) };
    }
}

/// A place the cursor was.
struct Anchor {
    /// The cell the place is beside.
    cell: TrackedCell,
    /// Whether the place is just after `cell` rather than at it.
    ///
    /// The place is after the last cell written whenever there is one on the row: a reflow moves that cell
    /// with its text, while the blank one the cursor stood on can be left out of the wrapped line.
    after: bool,
    /// Whether the place is on the alternate screen.
    alternate: bool,
}

/// The anchors an engine holds, by id.
#[derive(Default)]
pub(super) struct Anchors {
    held: BTreeMap<AnchorId, Anchor>,
    /// The id the next anchor gets.
    next: u64,
    /// The first id given since [`Anchors::retain`] last chose what to keep.
    unasked: u64,
}

impl Anchors {
    fn push(&mut self, anchor: Anchor) -> AnchorId {
        // A program can print marks faster than the session says which it keeps. The oldest it has not
        // been asked about yet goes first, so nothing it chose to keep is lost to them.
        if self.held.len() >= 2 * MAX_ANCHORS {
            let oldest = self.held.range(AnchorId(self.unasked)..).next().map(|(&id, _)| id);
            if let Some(id) = oldest {
                self.held.remove(&id);
            }
        }
        let id = AnchorId(self.next);
        self.next += 1;
        self.held.insert(id, anchor);
        id
    }

    fn retain(&mut self, keep: &[AnchorId]) {
        let keep: std::collections::BTreeSet<AnchorId> = keep.iter().take(MAX_ANCHORS).copied().collect();
        self.held.retain(|id, _| keep.contains(id));
        self.unasked = self.next;
    }

    /// Lets go of every anchor. Ids go on from where they were.
    pub(super) fn clear(&mut self) {
        self.held.clear();
    }

    /// Lets go of the alternate screen's anchors as it goes: what runs there next draws a screen of its
    /// own. There are none to let go of as it comes.
    pub(super) fn switch_screen(&mut self) {
        self.held.retain(|_, anchor| !anchor.alternate);
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.held.len()
    }
}

impl GhosttyEngine {
    /// Keeps hold of the place the cursor is at, or answers `None` if the library cannot.
    pub(super) fn anchor_cursor(&mut self) -> Option<AnchorId> {
        let col = read_u16(self.handle, sys::TerminalData::CURSOR_X)?;
        let row = read_u16(self.handle, sys::TerminalData::CURSOR_Y)?;
        let mut wrap_pending = false;
        // SAFETY: `CURSOR_PENDING_WRAP` writes a `bool` and `self.handle` is live.
        let res = unsafe {
            sys::ghostty_terminal_get(
                self.handle,
                sys::TerminalData::CURSOR_PENDING_WRAP,
                (&raw mut wrap_pending).cast(),
            )
        };
        let wrap_pending = res == sys::Result::SUCCESS && wrap_pending;
        let (beside, after) = match col {
            // The row is full and the cursor waits on its last cell, which has been written.
            _ if wrap_pending => (col, true),
            0 => (0, false),
            _ => (col - 1, true),
        };
        let cell = track_active_cell(self.handle, beside, row).ok().map(TrackedCell)?;
        Some(self.anchors.push(Anchor { cell, after, alternate: self.alt_screen }))
    }

    pub(super) fn find_anchor(&self, anchor: AnchorId) -> Option<AnchorPos> {
        let anchor = self.anchors.held.get(&anchor)?;
        if anchor.alternate != self.alt_screen {
            return None;
        }
        let (row, col) = tracked_screen_row_col(anchor.cell.0)?;
        Some(AnchorPos { line: self.screen_row_to_epoch(row), col: col + u16::from(anchor.after) })
    }

    pub(super) fn keep_anchors(&mut self, keep: &[AnchorId]) {
        self.anchors.retain(keep);
    }

    #[cfg(test)]
    pub(crate) fn anchors_held(&self) -> usize {
        self.anchors.len()
    }
}
