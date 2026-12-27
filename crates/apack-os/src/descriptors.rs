//! The broker's file descriptors: how many it may open, and that a shell inherits none of them.

use std::io;
use std::ops::Range;
use std::os::fd::RawFd;
use std::sync::OnceLock;

/// Descriptors the broker asks to be allowed: a recorded session takes about three of them. This is
/// macOS's `OPEN_MAX`, the most its `setrlimit` promises to accept; it starts programs with 256.
pub(crate) const WANTED_DESCRIPTORS: libc::rlim_t = 10_240;

/// Descriptors [`mark_close_on_exec`] stops at. The lowest free one is given out first, so none the broker
/// has is near this, and a limit of a billion (some containers set one) does not become as many calls.
const MAX_MARKED: libc::rlim_t = 65_536;

/// The limit this process was started with, if [`raise_descriptor_limit`] raised it.
static STARTED_WITH: OnceLock<libc::rlimit> = OnceLock::new();

/// Raises how many descriptors this process may open, as far as its hard limit lets it. The shells it
/// starts are given the limit it was started with: some programs go through every descriptor they could
/// have, and `select` has no room for one past 1023.
///
/// To be called before the first shell is started. A limit that cannot be raised is left as it is.
pub fn raise_descriptor_limit() {
    let Ok(started_with) = descriptor_limit() else {
        return;
    };
    let Some(limit) = raised(started_with) else {
        return;
    };
    // SAFETY: `limit` is an initialized `rlimit`, which `setrlimit` only reads.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const limit) } == 0 {
        let _ = STARTED_WITH.set(started_with);
    }
}

pub(crate) fn descriptor_limit() -> io::Result<libc::rlimit> {
    let mut limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: `limit` is writable storage for the `rlimit` that `getrlimit` fills in.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &raw mut limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(limit)
}

/// `limit` with its soft limit at [`WANTED_DESCRIPTORS`], or at the hard limit if that is lower. `None` if
/// it is there or past it already.
fn raised(limit: libc::rlimit) -> Option<libc::rlimit> {
    let soft = limit.rlim_max.min(WANTED_DESCRIPTORS);
    (soft > limit.rlim_cur).then_some(libc::rlimit { rlim_cur: soft, ..limit })
}

/// What the child between `fork` and `exec` does about descriptors, made ready before the `fork`.
#[derive(Clone, Copy)]
pub(crate) struct ChildDescriptors {
    /// The first descriptor past those the broker can have
    end: RawFd,
    /// The limit to give back
    limit: Option<libc::rlimit>,
}

impl ChildDescriptors {
    pub(crate) fn prepare() -> io::Result<Self> {
        let end = descriptor_limit()?.rlim_cur.min(MAX_MARKED) as RawFd;
        Ok(Self { end, limit: STARTED_WITH.get().copied() })
    }

    /// Leaves the program about to be run its terminal (descriptors 0 to 2) and nothing else of the
    /// broker's: neither what the broker was itself started with, nor what another thread has opened and
    /// not yet marked, as macOS has no call that does both at once. Descriptors are marked and not closed,
    /// because the standard library reports a failed `exec` through one of them.
    ///
    /// Runs in a forked child of a threaded process: system calls only, no allocation and no lock.
    pub(crate) fn apply(&self) -> io::Result<()> {
        mark_close_on_exec(left_to_mark(mark_range_close_on_exec(), self.end));
        if let Some(limit) = &self.limit {
            // SAFETY: `limit` is an initialized `rlimit`, which `setrlimit` only reads.
            if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, limit) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
}

/// Marks every descriptor from 3 up close-on-exec in one call, if the kernel has it (Linux 5.11).
#[cfg(target_os = "linux")]
fn mark_range_close_on_exec() -> bool {
    // SAFETY: `close_range` with `CLOSE_RANGE_CLOEXEC` takes three integers, and closes nothing now.
    unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) == 0 }
}

#[cfg(all(unix, not(target_os = "linux")))]
fn mark_range_close_on_exec() -> bool {
    false
}

/// The descriptors to mark one by one: none if one call has `marked_all`, and those from 3 up to `end` if not.
fn left_to_mark(marked_all: bool, end: RawFd) -> Range<RawFd> {
    if marked_all { end..end } else { 3..end }
}

/// Marks each of `fds` close-on-exec. Those not open are skipped by the kernel (`EBADF`).
fn mark_close_on_exec(fds: Range<RawFd>) {
    for fd in fds {
        // SAFETY: `F_SETFD` sets a flag of the descriptor and touches no memory.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    #[test]
    fn the_limit_is_raised_to_what_the_broker_wants_or_the_hard_limit_allows() {
        let soft_after = |cur, max| {
            raised(libc::rlimit { rlim_cur: cur, rlim_max: max }).map(|limit| {
                assert_eq!(limit.rlim_max, max, "the hard limit is never lowered");
                limit.rlim_cur
            })
        };
        assert_eq!(soft_after(256, libc::RLIM_INFINITY), Some(10_240));
        assert_eq!(soft_after(256, 1024), Some(1024), "a hard limit below what is wanted");
        assert_eq!(soft_after(10_239, 20_000), Some(10_240));
        assert_eq!(soft_after(10_240, 20_000), None);
        assert_eq!(soft_after(12_000, 20_000), None, "a higher limit is not lowered");
        assert_eq!(soft_after(1024, 1024), None);
    }

    #[test]
    fn what_one_call_has_not_marked_is_left_from_the_first_after_the_terminal() {
        assert_eq!(left_to_mark(false, 256), 3..256);
        assert!(left_to_mark(true, 256).is_empty());
    }

    #[test]
    fn descriptors_in_the_range_are_marked_and_the_others_are_not() {
        /// A copy of `/dev/null` without the close-on-exec flag, at the lowest free number from `min`
        fn inheritable(null: &std::fs::File, min: RawFd) -> OwnedFd {
            // SAFETY: `F_DUPFD` on a live descriptor returns a new one, or -1, checked below.
            let fd = unsafe { libc::fcntl(null.as_raw_fd(), libc::F_DUPFD, min) };
            assert!(fd >= min, "{}", io::Error::last_os_error());
            // SAFETY: `fd` was just created and nothing else owns it.
            unsafe { OwnedFd::from_raw_fd(fd) }
        }
        let marked = |fd: &OwnedFd| {
            // SAFETY: `F_GETFD` on a live descriptor only reads its flags.
            let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
            assert_ne!(flags, -1);
            flags & libc::FD_CLOEXEC != 0
        };
        let null = std::fs::File::open("/dev/null").expect("open /dev/null");
        let fds: Vec<OwnedFd> = (0..4).map(|_| inheritable(&null, 100)).collect();
        assert!(fds.iter().all(|fd| !marked(fd)), "duplicated without the flag");
        let end = fds[3].as_raw_fd();
        mark_close_on_exec(fds[1].as_raw_fd()..end);
        assert_eq!(fds.iter().map(marked).collect::<Vec<_>>(), [false, true, true, false]);

        #[cfg(target_os = "linux")]
        {
            // SAFETY: as in `mark_range_close_on_exec`, for a range that no descriptor is in.
            let known = unsafe { libc::syscall(libc::SYS_close_range, u32::MAX, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) };
            assert_eq!(mark_range_close_on_exec(), known == 0);
            assert_eq!(fds.iter().all(marked), known == 0);
        }
    }
}
