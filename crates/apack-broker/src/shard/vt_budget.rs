//! Per-session VT time budget: what one session's PTY output may cost its shard's thread per turn.
//!
//! Some VT sequences cost far more than their bytes: `DECCOLM` reflows the whole scrollback from 16
//! bytes, and other sequences will too. Rather than recognise them before the engine (a second
//! parser), the shard feeds each session's output in slices and reads the clock between them: once a
//! session has spent [`VT_TURN_BUDGET`] in a turn, what it read and has not fed waits in its backlog
//! and its PTY is not read again until the next turn, so every other session on the shard gets its
//! turn whatever one session's output costs. A slice that alone costs more than [`VT_SLICE_TARGET`]
//! shrinks that session's next slices to fit the target at the rate it showed; cheap slices double
//! them back up to [`VT_SLICE_MAX_BYTES`]. So a turn overruns the budget by at most one slice, and
//! a slice is bounded however cheap the output before it was: it holds at most
//! [`apack_vt_ghostty::MAX_FEED_SLICE_ESCAPES`] escape sequences, each bounded by its own cap (a
//! `DECCOLM` is one reflow of a scrollback capped at 10,000 lines). Sizing alone would not do: a
//! session can grow its slices back with cheap output and then fill a 4 KiB slice with hundreds of
//! `DECCOLM`s.

use std::time::Duration;

/// VT time one session may spend per shard turn before its PTY reads pause until the next turn (`4 ms`).
pub(crate) const VT_TURN_BUDGET: Duration = Duration::from_millis(4);

/// Largest slice of PTY output fed to a session's VT engine between two clock reads (`4 KiB`, the
/// engine's own largest slice).
pub(crate) const VT_SLICE_MAX_BYTES: usize = apack_vt_ghostty::MAX_FEED_SLICE_BYTES;

/// A slice costing more than this shrinks the session's next slices to fit it (`500 µs`).
pub(crate) const VT_SLICE_TARGET: Duration = Duration::from_micros(500);

/// One session's VT time budget for the current shard turn, and the size of its next slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VtBudget {
    /// The turn `spent` and `slices` count for.
    turn: u64,
    spent: Duration,
    slice: usize,
    /// Slices fed in `turn`.
    slices: u32,
    /// Turns in which the session spent its whole budget, its reads pausing until the next turn.
    paused_turns: u64,
}

impl Default for VtBudget {
    fn default() -> Self {
        Self { turn: 0, spent: Duration::ZERO, slice: VT_SLICE_MAX_BYTES, slices: 0, paused_turns: 0 }
    }
}

impl VtBudget {
    /// Moves to `turn`: a turn other than the one counted so far starts with the whole budget.
    pub(crate) fn enter(&mut self, turn: u64) {
        if self.turn != turn {
            self.turn = turn;
            self.spent = Duration::ZERO;
            self.slices = 0;
        }
    }

    /// `true` once the session has spent its budget in `turn`.
    pub(crate) fn exhausted(&self, turn: u64) -> bool {
        self.turn == turn && self.spent >= VT_TURN_BUDGET
    }

    /// Bytes the next slice may take in `turn` (`0` once the budget is spent).
    pub(crate) fn allowance(&self, turn: u64) -> usize {
        if self.exhausted(turn) { 0 } else { self.slice }
    }

    /// Charges a slice of `bytes` that took `cost`, and sizes the next slice from its rate.
    pub(crate) fn charge_slice(&mut self, bytes: usize, cost: Duration) {
        self.slices = self.slices.saturating_add(1);
        self.slice = next_slice(self.slice, bytes, cost);
        self.charge(cost);
    }

    /// Charges VT time spent outside any slice (the work a feed does once its slices are fed).
    pub(crate) fn charge(&mut self, cost: Duration) {
        let had_budget = self.spent < VT_TURN_BUDGET;
        self.spent = self.spent.saturating_add(cost);
        if had_budget && self.spent >= VT_TURN_BUDGET {
            self.paused_turns = self.paused_turns.saturating_add(1);
        }
    }

    /// Slices fed in the turn last entered.
    #[cfg(test)]
    pub(crate) fn slices(&self) -> u32 {
        self.slices
    }

    /// Turns in which the session spent its whole budget.
    #[cfg(test)]
    pub(crate) fn paused_turns(&self) -> u64 {
        self.paused_turns
    }

    /// Size of the next slice.
    #[cfg(test)]
    pub(crate) fn slice(&self) -> usize {
        self.slice
    }
}

/// Sizes the slice after one of `bytes` that took `cost`, the slice size having been `slice`: one
/// over [`VT_SLICE_TARGET`] shrinks to the bytes that fit the target at its rate (at least one), one
/// under half the target doubles (at most [`VT_SLICE_MAX_BYTES`]), and anything between keeps it.
pub(crate) fn next_slice(slice: usize, bytes: usize, cost: Duration) -> usize {
    if cost > VT_SLICE_TARGET {
        let fit = (bytes as u128).saturating_mul(VT_SLICE_TARGET.as_nanos()) / cost.as_nanos();
        usize::try_from(fit).unwrap_or(usize::MAX).clamp(1, slice.max(1))
    } else if cost < VT_SLICE_TARGET / 2 {
        slice.saturating_mul(2).clamp(1, VT_SLICE_MAX_BYTES)
    } else {
        slice
    }
}
