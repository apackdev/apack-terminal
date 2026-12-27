//! Safe POSIX process signaling, sealed [`KillTarget`], ancestry checks, and signal names.
//!
//! Safety invariant: `kill(0, sig)` (broker's own process group) and `kill(-1, sig)` (every
//! process the user owns) are unrepresentable in [`KillTarget`]. Its inner field is private and it
//! implements no `Default`, so neither caller input nor mutation testing can construct a broadcast
//! target.

#[cfg(unix)]
use std::collections::HashMap;

use apack_proto::types::{SignalKind, SignalScope};

use crate::OsError;

/// Maximum parent-chain hops walked by [`inside_tree`] to prevent infinite loops on reparenting.
pub const MAX_TREE_DEPTH: usize = 64;

/// A validated `kill(2)` target: either a single positive PID (`>= 2`) or a negative process group
/// (`<= -2`), never `0` (broker's own group), `-1` (every user process), or `i32::MIN`.
///
/// Private field and no `Default` are load-bearing: mutation testing cannot synthesize a valid
/// `KillTarget` via `Default::default()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KillTarget(i32);

impl KillTarget {
    /// Constructs a [`KillTarget`], refusing broadcast targets (`0`, `-1`), init (`1`), and `i32::MIN`.
    pub fn at(target: i32) -> Result<Self, OsError> {
        if target == 0 {
            return Err(OsError::InvalidTarget("pid 0 targets every process in this broker's own group".to_owned()));
        }
        if target == -1 {
            return Err(OsError::InvalidTarget("pid -1 targets every process the user owns".to_owned()));
        }
        if target == 1 {
            return Err(OsError::InvalidTarget("pid 1 is init and is not a signalable session process".to_owned()));
        }
        if target == i32::MIN {
            return Err(OsError::InvalidTarget("i32::MIN is not a valid signal target".to_owned()));
        }
        Ok(Self(target))
    }

    /// Returns the raw validated `kill(2)` target number.
    ///
    /// Note: [`deliver_signal`] reads `target.0` directly rather than going through this accessor
    /// so mutating `number()` cannot redirect a live syscall.
    pub fn number(self) -> i32 {
        self.0
    }
}

/// Computes the validated [`KillTarget`] for `(leader, scope)`.
///
/// Refuses PIDs below `2` (`0` = unknown/self-group, `1` = init/broadcast-group `-1`) and PIDs
/// that do not fit in `i32`.
pub fn kill_target(leader: u32, scope: SignalScope) -> Result<KillTarget, OsError> {
    let real = |pid: u32| -> Result<i32, OsError> {
        if pid < 2 {
            return Err(OsError::InvalidTarget(format!(
                "pid {pid} is not a signalable session process (unknown or init)"
            )));
        }
        i32::try_from(pid)
            .map_err(|_| OsError::InvalidTarget(format!("pid {pid} exceeds i32::MAX and cannot be signaled")))
    };
    match scope {
        SignalScope::Leader => KillTarget::at(real(leader)?),
        SignalScope::Group => KillTarget::at(-real(leader)?),
        SignalScope::Pid(target) => {
            let _ = real(leader)?;
            KillTarget::at(real(target.pid() as u32)?)
        }
    }
}

/// Converts a protocol [`SignalKind`] into its POSIX `libc` signal number.
#[cfg(unix)]
pub fn signal_number(kind: SignalKind) -> libc::c_int {
    match kind {
        SignalKind::Hup => libc::SIGHUP,
        SignalKind::Int => libc::SIGINT,
        SignalKind::Quit => libc::SIGQUIT,
        SignalKind::Term => libc::SIGTERM,
        SignalKind::Kill => libc::SIGKILL,
        SignalKind::Usr1 => libc::SIGUSR1,
        SignalKind::Usr2 => libc::SIGUSR2,
        SignalKind::Stop => libc::SIGSTOP,
        SignalKind::Cont => libc::SIGCONT,
    }
}

/// The signals that end a process unless it handles them, by name.
#[cfg(unix)]
const FATAL_SIGNALS: &[(&str, libc::c_int)] = &[
    ("SIGHUP", libc::SIGHUP),
    ("SIGINT", libc::SIGINT),
    ("SIGQUIT", libc::SIGQUIT),
    ("SIGILL", libc::SIGILL),
    ("SIGTRAP", libc::SIGTRAP),
    ("SIGABRT", libc::SIGABRT),
    ("SIGFPE", libc::SIGFPE),
    ("SIGKILL", libc::SIGKILL),
    ("SIGBUS", libc::SIGBUS),
    ("SIGSEGV", libc::SIGSEGV),
    ("SIGSYS", libc::SIGSYS),
    ("SIGPIPE", libc::SIGPIPE),
    ("SIGALRM", libc::SIGALRM),
    ("SIGTERM", libc::SIGTERM),
    ("SIGUSR1", libc::SIGUSR1),
    ("SIGUSR2", libc::SIGUSR2),
    ("SIGXCPU", libc::SIGXCPU),
    ("SIGXFSZ", libc::SIGXFSZ),
    ("SIGVTALRM", libc::SIGVTALRM),
    ("SIGPROF", libc::SIGPROF),
    #[cfg(target_vendor = "apple")]
    ("SIGEMT", libc::SIGEMT),
    #[cfg(target_os = "linux")]
    ("SIGIO", libc::SIGIO),
    #[cfg(target_os = "linux")]
    ("SIGPWR", libc::SIGPWR),
];

/// The name of the signal that ended a process (`"SIGTERM"`), or its number (`"signal 34"`) if it has none
/// here, as Linux's real-time signals do not.
#[cfg(unix)]
pub(crate) fn signal_name(number: libc::c_int) -> String {
    match FATAL_SIGNALS.iter().find(|(_, known)| *known == number) {
        Some((name, _)) => (*name).to_owned(),
        None => format!("signal {number}"),
    }
}

/// Checks whether `pid` is `leader` or a descendant/session-member of `leader` via a bounded
/// `MAX_TREE_DEPTH` walk through its parents.
#[cfg(unix)]
pub fn inside_tree(leader: u32, pid: u32) -> bool {
    if leader < 2 {
        return false;
    }
    if pid == leader {
        return true;
    }
    let mut at = pid;
    for _ in 0..MAX_TREE_DEPTH {
        let Some(process) = identity(at) else {
            return false;
        };
        if process.sid == Some(leader) || process.ppid == leader {
            return true;
        }
        at = process.ppid;
    }
    false
}

/// On Linux, opens a `pidfd` pinning `pid` to defeat PID-reuse TOCTOU races between ancestry
/// verification and signal delivery.
#[cfg(target_os = "linux")]
pub(crate) fn try_open_pidfd(pid: i32) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;

    // SAFETY: `SYS_pidfd_open` takes `(pid_t, unsigned int flags)` and returns either a newly
    // created file descriptor (`>= 0`) with `O_CLOEXEC` set by the kernel, or `-1` on error.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if fd == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd != -1` is a fresh file descriptor owned exclusively by this call.
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd as std::os::fd::RawFd) })
}

/// What a failed `pidfd_open` means for delivering a signal.
#[cfg(any(target_os = "linux", all(test, unix)))]
#[derive(Debug)]
enum PidfdOpenFailure {
    /// `pidfd_open` is unavailable here; signal by PID after the ancestry check, as before pidfds.
    FallbackLegacyKill,
    /// The process is gone or the error is real; return it.
    Return(OsError),
}

/// Classifies a `pidfd_open` error. `ENOSYS` (an old kernel) and `EPERM` (a seccomp sandbox that
/// refuses the syscall, as some container runtimes do) both mean pidfds are unavailable, not that
/// the process may not be signalled, so both fall back to the PID-based path rather than leaving
/// teardown unable to signal anything.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn classify_pidfd_open_error(err: std::io::Error, leader: u32, pid: u32) -> PidfdOpenFailure {
    match err.raw_os_error() {
        Some(libc::ENOSYS | libc::EPERM) => PidfdOpenFailure::FallbackLegacyKill,
        Some(libc::ESRCH) => PidfdOpenFailure::Return(OsError::OutsideSession { leader, pid }),
        _ => PidfdOpenFailure::Return(OsError::io("opening pidfd for session process", err)),
    }
}

/// On Linux, sends `sig` to the process pinned by `pidfd`.
#[cfg(target_os = "linux")]
pub(crate) fn pidfd_send_signal_raw(pidfd: &std::os::fd::OwnedFd, sig: libc::c_int) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;

    // SAFETY: `pidfd` is an open valid pidfd, `info` is null (kernel fills default siginfo),
    // and `flags` is 0.
    let rc = unsafe {
        libc::syscall(libc::SYS_pidfd_send_signal, pidfd.as_raw_fd(), sig, std::ptr::null::<libc::siginfo_t>(), 0u32)
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

/// Delivers `kind` to `scope` within the session led by `leader`.
///
/// - On Windows: returns `Err(OsError::Unsupported)` honestly (process trees are terminated via
///   [`crate::tree::TreeGuard`]).
/// - On Unix: validates [`kill_target`]; for [`SignalScope::Pid`], verifies [`inside_tree`]
///   (pinning via `pidfd_open` on Linux to defeat PID reuse, falling back to `libc::kill` only
///   when `pidfd_open` is unavailable: `ENOSYS`, or `EPERM` from a sandbox) before signaling.
pub fn deliver_signal(leader: u32, kind: SignalKind, scope: SignalScope) -> Result<(), OsError> {
    #[cfg(not(unix))]
    {
        let _ = (leader, kind, scope);
        Err(OsError::Unsupported("this platform has no POSIX signals; terminate the session with kill".to_owned()))
    }
    #[cfg(unix)]
    {
        let target = kill_target(leader, scope)?;
        let sig = signal_number(kind);

        if let SignalScope::Pid(pid_target) = scope {
            let pid = pid_target.pid() as u32;
            #[cfg(target_os = "linux")]
            let pinned_pidfd = match try_open_pidfd(target.0) {
                Ok(fd) => Some(fd),
                Err(err) => match classify_pidfd_open_error(err, leader, pid) {
                    PidfdOpenFailure::FallbackLegacyKill => None,
                    PidfdOpenFailure::Return(os_err) => return Err(os_err),
                },
            };

            if !inside_tree(leader, pid) {
                return Err(OsError::OutsideSession { leader, pid });
            }

            #[cfg(target_os = "linux")]
            if let Some(pidfd) = pinned_pidfd {
                return pidfd_send_signal_raw(&pidfd, sig).map_err(|err| OsError::io("signaling session process", err));
            }
        }

        // SAFETY: `target.0` was validated by `KillTarget::at` (never `0`, `-1`, or `i32::MIN`),
        // and we read `target.0` directly rather than via an accessor.
        if unsafe { libc::kill(target.0, sig) } == 0 {
            return Ok(());
        }
        Err(OsError::io("signaling session", std::io::Error::last_os_error()))
    }
}

/// Non-reaping probe result for a Unix child leader via `waitid(P_PID, ..., WEXITED | WNOHANG | WNOWAIT)`.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExitProbe {
    /// Child process is still running.
    StillRunning,
    /// Child process has exited and remains a zombie pinning its PID until reaped.
    ExitedZombie,
    /// `pid` is not a direct unreaped child of this process (e.g. `ECHILD` or invalid PID).
    NotChild,
}

/// Probes whether Unix child `pid` has exited WITHOUT reaping it (`WNOWAIT`), keeping any zombie
/// pinned so its PID cannot be recycled while callers signal remaining session/tree descendants.
#[cfg(unix)]
pub fn probe_child_exit_unreaped(pid: u32) -> ChildExitProbe {
    child_exit_unreaped(pid, libc::WNOHANG)
}

/// Waits until Unix child `pid` has exited, leaving it unreaped as [`probe_child_exit_unreaped`] does.
/// Returns at once, with [`ChildExitProbe::NotChild`], if `pid` is not a child of this process, or no
/// longer one because it has been reaped.
#[cfg(unix)]
pub(crate) fn wait_child_exit_unreaped(pid: u32) -> ChildExitProbe {
    child_exit_unreaped(pid, 0)
}

/// Restores the default action for `SIGCHLD`, so that this process can wait for its children.
///
/// A parent can start it with the signal ignored, which `exec` keeps, and Linux then reaps every child
/// itself: a `wait` for one fails, and its exit status is lost. Call it at startup, before any child.
pub fn restore_child_waits() {
    #[cfg(unix)]
    // SAFETY: `signal` with `SIG_DFL` installs no handler, and is given a valid signal number.
    unsafe {
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
    }
}

#[cfg(unix)]
fn child_exit_unreaped(pid: u32, options: libc::c_int) -> ChildExitProbe {
    let raw_pid = pid as libc::id_t;
    loop {
        // SAFETY: zero-initialized `libc::siginfo_t` is valid for `waitid(2)`.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is valid writable storage; `P_PID` targets only direct child `raw_pid`
        // (never broadcasting on 0/-1), and `WNOWAIT` leaves any exited child unreaped.
        let rc = unsafe { libc::waitid(libc::P_PID, raw_pid, &raw mut info, libc::WEXITED | libc::WNOWAIT | options) };
        if rc == 0 {
            #[cfg(target_os = "linux")]
            // SAFETY: `waitid` succeeded and populated `info`; `si_pid() == 0` means still running.
            let exited_pid = unsafe { info.si_pid() };
            #[cfg(not(target_os = "linux"))]
            let exited_pid = info.si_pid;
            return if exited_pid != 0 { ChildExitProbe::ExitedZombie } else { ChildExitProbe::StillRunning };
        }
        if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return ChildExitProbe::NotChild;
    }
}

/// Which of a session's processes a sweep reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// The processes in the session the leader leads (`sid == leader`): what a terminal's hang-up
    /// reaches. A process that left the session with `setsid()` is not in it.
    Session,
    /// The session's processes plus every descendant still reachable through the parent chain,
    /// including those that left it with `setsid()`.
    Tree,
}

/// A process found in a session's tree, remembered by its PID together with its start time, so it is
/// never mistaken later for an unrelated process that reused the PID, and with the session it was in
/// when found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Member {
    pid: u32,
    started: u64,
    sid: Option<u32>,
    depth: usize,
}

impl Member {
    /// The member's PID.
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Whether the member was in the leader's own session (`sid == leader`) when it was found,
    /// rather than reached only through the parent chain after leaving it with `setsid()`.
    pub fn in_session_of(&self, leader: u32) -> bool {
        self.sid == Some(leader)
    }
}

/// Lists the processes in the tree `leader` leads ([`ProcessTable::tree_members`]), reading every
/// process on the machine to do it.
pub fn tree_members(leader: u32, reach: Reach) -> Vec<Member> {
    #[cfg(not(unix))]
    {
        let _ = (leader, reach);
        Vec::new()
    }
    #[cfg(unix)]
    ProcessTable::read().tree_members(leader, reach)
}

/// The processes on the machine when it was read, each with its session and its parent. Sessions ended
/// together find their trees in one.
#[cfg(unix)]
pub struct ProcessTable(HashMap<u32, (Option<u32>, Option<u32>)>);

#[cfg(unix)]
impl ProcessTable {
    /// Reads every process on the machine.
    pub fn read() -> Self {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};

        let Ok(mut system) = System::new() else {
            return Self(HashMap::new());
        };
        // Without its threads, which Linux gives IDs of their own and `sysinfo` lists as processes: they
        // are in the session too, and one program would be signalled, and reported, once for each.
        let kind = ProcessRefreshKind::nothing().without_tasks();
        system.refresh_processes_specifics(ProcessesToUpdate::All, true, kind);
        let entry = |(pid, proc): (&sysinfo::Pid, &sysinfo::Process)| {
            (pid.as_u32(), (proc.session_id().map(|s| s.as_u32()), parent_of(proc)))
        };
        Self(system.processes().iter().map(entry).collect())
    }

    /// Lists the processes in the tree `leader` leads, not counting the leader, deepest first. Each is
    /// one process, however many threads it has, and is checked to be there still.
    ///
    /// For [`Reach::Tree`] the table must have been read while the leader was alive: a `setsid()`
    /// descendant is found through its parent chain, which ends at PID 1 once the process that linked it
    /// to the leader has gone. (A grandchild whose intermediate parent exited before then is outside
    /// what POSIX parent-chain tracking can see.) [`Reach::Session`] finds members by session ID, which
    /// outlives the leader.
    pub fn tree_members(&self, leader: u32, reach: Reach) -> Vec<Member> {
        // The same validation a signal to the leader's group gets: no tree for PID 0 or 1.
        if kill_target(leader, SignalScope::Group).is_err() {
            return Vec::new();
        }
        let lookup = |p: u32| self.0.get(&p).copied();
        let mut members: Vec<Member> = self
            .0
            .iter()
            .filter_map(|(&pid, &(_, parent))| {
                let (_, depth) = find_descendant_leader(lookup, &[leader], pid, reach)?;
                let match_mode = MemberMatch::from_snapshot(reach, depth, parent);
                let (started, sid) = verify_live_member(identity(pid)?, match_mode, leader)?;
                Some(Member { pid, started, sid, depth })
            })
            .collect();
        // Deepest first, so signalling an intermediate `setsid()` parent cannot reparent its children
        // to PID 1 before they are signalled.
        members.sort_unstable_by_key(|m| std::cmp::Reverse(m.depth));
        members
    }
}

/// Adds each of `found` into `members`, keeping `members`' order. When an entry with the same PID
/// already exists with a different start time (PID reuse after an earlier member exited), replaces
/// the stale entry so the live process is never dropped before `retain_running` sweeps dead ones.
pub fn merge_members(members: &mut Vec<Member>, found: Vec<Member>) {
    for member in found {
        if let Some(existing) = members.iter_mut().find(|m| m.pid == member.pid) {
            if existing.started != member.started {
                *existing = member;
            }
        } else {
            members.push(member);
        }
    }
}

/// Keeps only the members still running as the same process (same PID and start time, and not a
/// zombie). A member that has since moved to another session with `setsid()` is still the same process.
pub fn retain_running(members: &mut Vec<Member>) {
    #[cfg(not(unix))]
    {
        members.clear();
    }
    #[cfg(unix)]
    members.retain(|member| still_running(member, found_as(member.pid)).is_some());
}

/// What the kernel says a process is now
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Identity {
    /// It has exited, and waits to be reaped
    zombie: bool,
    ppid: u32,
    sid: Option<u32>,
    /// When it started, in units finer than a second (never 0), to tell it from one that takes its PID
    started: u64,
}

/// The kernel's `struct kinfo_proc` as 64-bit programs get it, down to the fields read here
#[cfg(target_os = "macos")]
#[repr(C)]
struct KinfoProc {
    start_sec: i64,
    start_usec: i32,
    _before_stat: [u8; 24],
    stat: u8,
    _before_ppid: [u8; 523],
    ppid: i32,
    _rest: [u8; 84],
}

#[cfg(target_os = "macos")]
const _: () = assert!(
    std::mem::offset_of!(KinfoProc, stat) == 36
        && std::mem::offset_of!(KinfoProc, ppid) == 560
        && size_of::<KinfoProc>() == 648
);

/// Reads the [`Identity`] of the process at `pid`. `None` if there is none.
///
/// On Linux and macOS, whichever user it runs as.
#[cfg(unix)]
fn identity(pid: u32) -> Option<Identity> {
    #[cfg(target_os = "linux")]
    {
        parse_linux_proc_stat_identity(&std::fs::read(format!("/proc/{pid}/stat")).ok()?)
    }
    // `proc_pidinfo` would refuse a process of another user, and one of this user's that is running as
    // another: `top`, `sudo`, and whatever `sudo` runs.
    #[cfg(target_os = "macos")]
    {
        let raw_pid = i32::try_from(pid).ok()?;
        let mut name = [libc::CTL_KERN, libc::KERN_PROC, libc::KERN_PROC_PID, raw_pid];
        // SAFETY: `KinfoProc` is integers and arrays of them, for which all zero is valid.
        let mut info: KinfoProc = unsafe { std::mem::zeroed() };
        let mut len = size_of::<KinfoProc>();
        // SAFETY: `name` holds the four integers its length says, and `info` is `len` writable bytes.
        unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                (&raw mut info).cast::<libc::c_void>(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        };
        // A failure leaves `info` as it was, and so does a PID nothing has, which is not one: a start time of 0.
        let started = start_micros(info.start_sec, info.start_usec)?;
        // SAFETY: `getsid` is a read-only syscall for any positive PID.
        let sid = u32::try_from(unsafe { libc::getsid(raw_pid) }).ok();
        Some(Identity { zombie: is_macos_zombie(info.stat), ppid: u32::try_from(info.ppid).ok()?, sid, started })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        use sysinfo::{Pid, ProcessRefreshKind, ProcessStatus, ProcessesToUpdate, System};

        let mut system = System::new().ok()?;
        let of = Pid::from_u32(pid);
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[of]), true, ProcessRefreshKind::nothing());
        let proc = system.process(of)?;
        Some(Identity {
            zombie: matches!(proc.status(), ProcessStatus::Zombie),
            ppid: proc.parent().map_or(0, Pid::as_u32),
            sid: proc.session_id().map(Pid::as_u32),
            started: std::num::NonZeroU64::new(proc.start_time())?.get(),
        })
    }
}

/// The parent of a process `sysinfo` listed. On macOS it knows none for a process [`identity`] says
/// `proc_pidinfo` refuses.
#[cfg(unix)]
fn parent_of(proc: &sysinfo::Process) -> Option<u32> {
    let parent = proc.parent().map(sysinfo::Pid::as_u32);
    #[cfg(target_os = "macos")]
    let parent = parent.or_else(|| Some(identity(proc.pid().as_u32())?.ppid));
    parent
}

/// How a candidate process matched `leader` in the `sysinfo` snapshot at T0, constraining what
/// live T1 identity proves the process has not been PID-reused.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemberMatch {
    /// Matched directly by `sid == leader` (`depth == 0`, including all `Reach::Session` matches).
    /// Must still have `live_sid == Some(leader)` at T1 (never matches via a reparenting
    /// subreaper such as `systemd --user`).
    SameSession,
    /// Matched via `Reach::Tree` parent chain (`depth > 0`) under non-init parent `snap_ppid > 1`.
    ParentChain { snap_ppid: u32 },
}

#[cfg(unix)]
impl MemberMatch {
    fn from_snapshot(reach: Reach, depth: usize, snap_ppid: Option<u32>) -> Self {
        match (reach, depth, snap_ppid) {
            (Reach::Tree, d, Some(ppid)) if d > 0 && ppid > 1 => Self::ParentChain { snap_ppid: ppid },
            _ => Self::SameSession,
        }
    }

    fn matches_live(self, live_ppid: u32, live_sid: Option<u32>, leader: u32) -> bool {
        match self {
            Self::SameSession => live_sid == Some(leader),
            Self::ParentChain { snap_ppid } => live_sid == Some(leader) || live_ppid == snap_ppid,
        }
    }
}

/// Whether the process now at a PID is still the one that matched in the snapshot: its start time and
/// session if so, `None` if it has exited or another has taken the PID.
#[cfg(unix)]
fn verify_live_member(now: Identity, match_mode: MemberMatch, leader: u32) -> Option<(u64, Option<u32>)> {
    (!now.zombie && match_mode.matches_live(now.ppid, now.sid, leader)).then_some((now.started, now.sid))
}

/// Parses a Linux `/proc/<pid>/stat`, locating the last `b')'` so process names containing spaces,
/// parentheses, or arbitrary non-UTF-8 bytes (set via `prctl(PR_SET_NAME)`) cannot break parsing or shift
/// fields. The start time is in clock ticks since boot.
///
/// The state is that of the process's first thread. Once that thread has ended it is `Z` for as long as
/// others run, so it says the process has exited only when none do.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn parse_linux_proc_stat_identity(stat: &[u8]) -> Option<Identity> {
    let close = stat.iter().rposition(|&b| b == b')')?;
    let after_comm = std::str::from_utf8(&stat[close + 1..]).ok()?;
    let mut fields = after_comm.split_ascii_whitespace();
    let state = fields.next()?;
    let ppid = fields.next()?.parse::<u32>().ok()?;
    let _pgrp = fields.next()?;
    let sid = fields.next()?.parse::<u32>().ok()?;
    // Fields 20 and 22 of proc_pid_stat(5).
    let threads = fields.nth(13)?.parse::<u32>().ok()?;
    let started = fields.nth(1)?.parse::<u64>().ok()?;
    (started != 0).then_some(Identity { zombie: state == "Z" && threads <= 1, ppid, sid: Some(sid), started })
}

/// Returns `true` when an XNU `extern_proc::p_stat` indicates a zombie (`SZOMB == 5`).
#[cfg(any(target_os = "macos", all(test, unix)))]
const fn is_macos_zombie(status: u8) -> bool {
    status == 5
}

/// A macOS start time as one number of microseconds, or `None` for zero, which no process has.
#[cfg(any(target_os = "macos", all(test, unix)))]
fn start_micros(sec: i64, usec: i32) -> Option<u64> {
    let micros = u64::try_from(sec).ok()? * 1_000_000 + u64::try_from(usec).ok()?;
    (micros != 0).then_some(micros)
}

/// What [`still_running`] is told of the process at a member's PID: whether it is a zombie, and
/// when it started (sub-second, non-zero).
#[cfg(unix)]
fn found_as(pid: u32) -> Option<(bool, u64)> {
    identity(pid).map(|now| (now.zombie, now.started))
}

/// `Some(())` when the process `found` at `member`'s PID (see [`found_as`]) is still `member` and
/// running: what stands between a reused PID and a signal.
///
/// An `Option` rather than a `bool` so a caller refuses with `let ... else`, which leaves no `!` or
/// guard at the call for a mutant to turn into "signal it anyway". Its own mutants, like
/// [`find_descendant_leader`]'s, run only against [`selection_tests`]: one that answers `Some` for
/// any process would have the teardown tests signal whatever took a member's PID.
#[cfg(unix)]
fn still_running(member: &Member, found: Option<(bool, u64)>) -> Option<()> {
    let (zombie, started) = found?;
    (!zombie && member.started != 0 && started == member.started).then_some(())
}

/// Sends `kind` to `member` if it is still the same process, returning whether it was sent
/// (`Ok(false)`: the PID is gone or is another process now).
///
/// The PID is validated by [`KillTarget`] (never `0`, `-1` or `1`), and the process is checked to
/// be the one that was found (same start time) before the signal goes; on Linux the check
/// and the signal go through one `pidfd`, so the PID cannot be reused between them.
pub fn signal_member(member: &Member, kind: SignalKind) -> Result<bool, OsError> {
    #[cfg(not(unix))]
    {
        let _ = (member, kind);
        Err(OsError::Unsupported("this platform has no POSIX signals; terminate the session with kill".to_owned()))
    }
    #[cfg(unix)]
    {
        let target = kill_target(member.pid, SignalScope::Leader)?;
        let sig = signal_number(kind);
        #[cfg(target_os = "linux")]
        let pinned_pidfd = match try_open_pidfd(target.0) {
            Ok(fd) => Some(fd),
            Err(err) => match classify_pidfd_open_error(err, member.pid, member.pid) {
                PidfdOpenFailure::FallbackLegacyKill => None,
                PidfdOpenFailure::Return(OsError::OutsideSession { .. }) => return Ok(false),
                PidfdOpenFailure::Return(os_err) => return Err(os_err),
            },
        };
        let Some(()) = still_running(member, found_as(member.pid)) else {
            return Ok(false);
        };
        #[cfg(target_os = "linux")]
        if let Some(pidfd) = pinned_pidfd {
            return pidfd_send_signal_raw(&pidfd, sig)
                .map(|()| true)
                .map_err(|err| OsError::io("signaling session process", err));
        }
        // SAFETY: `target.0` was validated by `KillTarget::at` (never `0`, `-1`, or `i32::MIN`),
        // and we read `target.0` directly rather than via an accessor.
        // (A process that exits between the check and the signal makes this `ESRCH`, an error.)
        if unsafe { libc::kill(target.0, sig) } == 0 {
            return Ok(true);
        }
        Err(OsError::io("signaling session process", std::io::Error::last_os_error()))
    }
}

/// The leader in `leaders` whose session or tree `pid_u32` is in, and how deep, by walking `lookup`
/// (a process's session and parent) up from it.
///
/// Its mutants are run only against [`selection_tests`], which never send a signal: one that
/// answers `Some` for any process makes every process on the machine a member, and the teardown
/// tests would then signal them all.
#[cfg(unix)]
fn find_descendant_leader(
    lookup: impl Fn(u32) -> Option<(Option<u32>, Option<u32>)>,
    leaders: &[u32],
    pid_u32: u32,
    reach: Reach,
) -> Option<(u32, usize)> {
    if leaders.contains(&pid_u32) {
        return None;
    }
    let mut at = pid_u32;
    for depth in 0..MAX_TREE_DEPTH {
        let (session, parent) = lookup(at)?;
        if let Some(sid) = session
            && leaders.contains(&sid)
        {
            return Some((sid, depth));
        }
        if reach == Reach::Session {
            return None;
        }
        let parent = parent?;
        if leaders.contains(&parent) {
            return Some((parent, depth + 1));
        }
        if parent == at {
            return None;
        }
        at = parent;
    }
    None
}

/// What decides which processes a teardown signals, checked without sending any signal.
///
/// The mutation gate runs the mutants of [`find_descendant_leader`], [`still_running`],
/// [`kill_target`] and [`KillTarget::at`] against these tests alone (`cargo xtask mutants-selection`): against the tests that signal real
/// processes, a mutant that widens the selection would signal processes outside the session.
#[cfg(test)]
mod selection_tests {
    use super::*;
    use apack_proto::types::SignalTarget;

    #[test]
    fn kill_target_rejects_broadcast_and_min() {
        assert!(KillTarget::at(0).is_err());
        assert!(KillTarget::at(1).is_err());
        assert!(KillTarget::at(-1).is_err());
        assert!(KillTarget::at(i32::MIN).is_err());
        assert_eq!(KillTarget::at(2).expect("pid 2").number(), 2);
        assert_eq!(KillTarget::at(-2).expect("pgid -2").number(), -2);
        assert_eq!(KillTarget::at(i32::MAX).expect("max").number(), i32::MAX);
    }

    #[test]
    fn kill_target_validates_scopes_and_rejects_pid_below_two() {
        // Leader < 2 rejected for all scopes
        assert!(kill_target(0, SignalScope::Leader).is_err());
        assert!(kill_target(1, SignalScope::Leader).is_err());
        assert!(kill_target(0, SignalScope::Group).is_err());
        assert!(kill_target(1, SignalScope::Group).is_err());
        let p42 = SignalTarget::new(42).expect("valid");
        assert!(kill_target(0, SignalScope::Pid(p42)).is_err());
        assert!(kill_target(1, SignalScope::Pid(p42)).is_err());

        // Pid 1 (init) rejected even with valid leader
        let p1 = SignalTarget::new(1).expect("SignalTarget allows 1");
        assert!(kill_target(500, SignalScope::Pid(p1)).is_err());

        // Overflowing u32 > i32::MAX rejected
        assert!(kill_target(u32::MAX, SignalScope::Leader).is_err());
        assert!(kill_target(u32::MAX, SignalScope::Group).is_err());

        // Valid targets including boundary pid 2
        assert_eq!(kill_target(2, SignalScope::Leader).expect("leader 2").number(), 2);
        assert_eq!(kill_target(500, SignalScope::Leader).expect("leader").number(), 500);
        assert_eq!(kill_target(500, SignalScope::Group).expect("group").number(), -500);
        assert_eq!(kill_target(500, SignalScope::Pid(p42)).expect("pid").number(), 42);
    }

    #[cfg(unix)]
    #[test]
    fn find_descendant_leader_reaches_the_session_and_its_setsid_descendants_and_nothing_else() {
        // Pure unit coverage for `find_descendant_leader`: leader itself excluded, session match,
        // `setsid()` grandchild via parent-chain walk, self-loop protection, and unrelated PID.
        let mut snap: std::collections::HashMap<u32, (Option<u32>, Option<u32>)> = std::collections::HashMap::new();
        snap.insert(100, (Some(100), Some(1))); // leader
        snap.insert(101, (Some(100), Some(1))); // reparented to init, same session 100
        snap.insert(102, (Some(102), Some(100))); // direct child that called setsid()
        snap.insert(103, (Some(103), Some(102))); // grandchild that called setsid()
        snap.insert(200, (Some(200), Some(200))); // self-loop outside tree
        snap.insert(201, (Some(201), Some(1))); // unrelated process
        let lookup = |p: u32| snap.get(&p).copied();
        let tree = Reach::Tree;
        assert_eq!(find_descendant_leader(lookup, &[100], 100, tree), None);
        assert_eq!(find_descendant_leader(lookup, &[100], 101, tree), Some((100, 0)));
        assert_eq!(find_descendant_leader(lookup, &[100], 102, tree), Some((100, 1)));
        assert_eq!(find_descendant_leader(lookup, &[100], 103, tree), Some((100, 2)));
        assert_eq!(find_descendant_leader(lookup, &[100], 200, tree), None);
        assert_eq!(find_descendant_leader(lookup, &[100], 201, tree), None);
        assert_eq!(find_descendant_leader(lookup, &[100], 999, tree), None);
        // `Reach::Session` stops at the session: a process that called setsid() is not in it.
        let session = Reach::Session;
        assert_eq!(find_descendant_leader(lookup, &[100], 100, session), None);
        assert_eq!(find_descendant_leader(lookup, &[100], 101, session), Some((100, 0)));
        assert_eq!(find_descendant_leader(lookup, &[100], 102, session), None);
        assert_eq!(find_descendant_leader(lookup, &[100], 103, session), None);
    }

    #[cfg(unix)]
    #[test]
    fn still_running_is_the_member_alive_and_not_a_process_that_took_its_pid() {
        let member = Member { pid: 4242, started: 1_000, sid: Some(4242), depth: 0 };
        assert_eq!(still_running(&member, Some((false, 1_000))), Some(()));
        assert_eq!(still_running(&member, None), None, "nothing at the PID");
        assert_eq!(still_running(&member, Some((true, 1_000))), None, "a zombie is not signalled");
        assert_eq!(still_running(&member, Some((false, 1_001))), None, "a process that took the PID later");
        assert_eq!(still_running(&member, Some((false, 999))), None);
        assert_eq!(still_running(&member, Some((true, 1_001))), None);
        assert_eq!(still_running(&member, Some((false, 0))), None, "unknown start time never matches");
        let unknown = Member { pid: 4242, started: 0, sid: Some(4242), depth: 0 };
        assert_eq!(still_running(&unknown, Some((false, 0))), None, "zero start times must never match each other");
        assert_eq!(still_running(&unknown, Some((false, 1_000))), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use apack_proto::types::SignalTarget;
    #[cfg(unix)]
    use std::time::Duration;

    #[cfg(unix)]
    #[test]
    fn signal_numbers_and_names() {
        assert_eq!(signal_number(SignalKind::Hup), libc::SIGHUP);
        assert_eq!(signal_number(SignalKind::Int), libc::SIGINT);
        assert_eq!(signal_number(SignalKind::Quit), libc::SIGQUIT);
        assert_eq!(signal_number(SignalKind::Term), libc::SIGTERM);
        assert_eq!(signal_number(SignalKind::Kill), libc::SIGKILL);
        assert_eq!(signal_number(SignalKind::Usr1), libc::SIGUSR1);
        assert_eq!(signal_number(SignalKind::Usr2), libc::SIGUSR2);
        assert_eq!(signal_number(SignalKind::Stop), libc::SIGSTOP);
        assert_eq!(signal_number(SignalKind::Cont), libc::SIGCONT);

        assert_eq!(signal_name(libc::SIGTERM), "SIGTERM");
        assert_eq!(signal_name(libc::SIGKILL), "SIGKILL");
        // A crash on Apple Silicon is usually this one.
        assert_eq!(signal_name(libc::SIGTRAP), "SIGTRAP");
        assert_eq!(signal_name(libc::SIGSYS), "SIGSYS");
        assert_eq!(signal_name(libc::SIGXCPU), "SIGXCPU");
        assert_eq!(signal_name(libc::SIGXFSZ), "SIGXFSZ");
        assert_eq!(signal_name(200), "signal 200");
    }

    #[cfg(unix)]
    #[test]
    fn inside_tree_and_deliver_signal_real_child() {
        let me = std::process::id();
        assert!(inside_tree(me, me));
        assert!(inside_tree(2, 2));
        assert!(!inside_tree(me, 0));
        assert!(!inside_tree(me, 1));
        assert!(!inside_tree(0, me));
        assert!(!inside_tree(1, me));
        assert!(!inside_tree(me, u32::MAX - 1));

        // Spawn a real child and verify inside_tree + signal delivery.
        struct ChildReapGuard(std::process::Child);
        impl Drop for ChildReapGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = ChildReapGuard(
            std::process::Command::new("/bin/sh").args(["-c", "sleep 10"]).spawn().expect("spawn sleep child"),
        );
        let child_pid = child.0.id();
        assert!(inside_tree(me, child_pid));
        assert!(!inside_tree(child_pid, me));

        // Signaling a PID outside the child's tree (ourselves!) is refused with OutsideSession.
        let me_target = SignalTarget::new(me as i32).expect("self pid");
        let err = deliver_signal(child_pid, SignalKind::Term, SignalScope::Pid(me_target))
            .expect_err("refuse signaling parent outside child tree");
        assert!(matches!(err, OsError::OutsideSession { leader, pid } if leader == child_pid && pid == me));

        // Signaling the child via Pid scope within our tree succeeds.
        let child_target = SignalTarget::new(child_pid as i32).expect("child pid");
        deliver_signal(me, SignalKind::Term, SignalScope::Pid(child_target)).expect("SIGTERM child in our tree");
        let status = child.0.wait().expect("reap child");
        assert!(!status.success());

        // Signaling an already-reaped leader returns an OS error (ESRCH).
        let err = deliver_signal(child_pid, SignalKind::Term, SignalScope::Leader).expect_err("reaped leader fails");
        assert!(matches!(err, OsError::Io { .. }));
    }

    #[cfg(unix)]
    fn signal_tree(leader: u32, reach: Reach, kind: SignalKind) {
        for member in tree_members(leader, reach) {
            let _ = signal_member(&member, kind);
        }
    }

    #[cfg(unix)]
    #[test]
    fn tree_members_and_signal_member_reach_session_jobs_and_setsid_descendants() {
        use crate::pty::{NonBlockingRead, PtySpawnConfig, spawn_pty};
        use apack_proto::types::{CellPx, GridSize};
        use std::time::Instant;

        struct SpawnedPtyCleanup(Option<crate::pty::SpawnedPty>);
        impl Drop for SpawnedPtyCleanup {
            fn drop(&mut self) {
                if let Some(mut s) = self.0.take() {
                    if s.pid >= 2 {
                        signal_tree(s.pid, Reach::Tree, SignalKind::Kill);
                        let _ = deliver_signal(s.pid, SignalKind::Kill, SignalScope::Group);
                    }
                    let _ = s.killer.kill();
                    drop(s.master);
                    let _ = s.child.wait();
                }
            }
        }

        // Spawn a PTY session leader that starts a background `sleep 10`, prints `BG:<pid>`, and
        // actively `wait`s on it so `sh` reaps it immediately (avoiding Linux zombie `kill(0)==0`)
        // and reports `EXITED:<status>`.
        let config = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx::default(),
            shell: Some("/bin/sh".to_owned()),
            args: vec!["-c".to_owned(), "sleep 10 & bg=$!; echo BG:$bg; wait $bg; echo EXITED:$?".to_owned()],
            env: vec![],
            unset: vec![],
            cwd: None,
        };
        let mut guard = SpawnedPtyCleanup(Some(spawn_pty(&config).expect("spawn pty")));
        let spawned = guard.0.as_mut().expect("spawned");
        let mut output = Vec::new();
        let mut buf = [0u8; 256];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline, "timed out waiting for BG pid");
            match spawned.master.read_nonblocking(&mut buf).expect("read") {
                NonBlockingRead::Bytes(n) => {
                    output.extend_from_slice(&buf[..n]);
                    let s = String::from_utf8_lossy(&output);
                    if s.contains("BG:") && s.lines().any(|l| l.trim().starts_with("BG:")) {
                        break;
                    }
                }
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => panic!("unexpected EOF before BG"),
            }
        }

        // Send SIGHUP to non-leader descendants while leader is alive; `sleep 10` dies and `sh`
        // reaps it and prints `EXITED:<non-zero>` then exits cleanly.
        signal_tree(spawned.pid, Reach::Session, SignalKind::Hup);

        let wait_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(
                Instant::now() < wait_deadline,
                "timed out waiting for the hang-up to terminate background job: {:?}",
                String::from_utf8_lossy(&output)
            );
            match spawned.master.read_nonblocking(&mut buf).expect("read exit") {
                NonBlockingRead::Bytes(n) => output.extend_from_slice(&buf[..n]),
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => break,
            }
        }
        let text = String::from_utf8_lossy(&output);
        let status = spawned.child.wait().expect("reap leader");
        assert!(status.success(), "leader shell should finish cleanly after wait: {text:?}");
        assert!(text.contains("EXITED:") && !text.contains("EXITED:0"), "expected signal exit: {text:?}");
        drop(guard);

        // Also SIGKILL a SIGHUP-ignoring background job in its own group!
        let cfg_k = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("80x24"),
            cell_px: CellPx::default(),
            shell: Some(String::from("/bin/sh")),
            args: vec![
                String::from("-c"),
                String::from("set -m; (trap '' HUP; sleep 10) & bg=$!; echo BG:$bg; wait $bg; echo EXITED:$?"),
            ],
            env: vec![],
            unset: vec![],
            cwd: None,
        };
        let mut guard_k = SpawnedPtyCleanup(Some(spawn_pty(&cfg_k).expect("spawn sh for the SIGKILL sweep")));
        let spawned_k = guard_k.0.as_mut().expect("spawned_k");
        let mut out_k = Vec::new();
        let deadline_k = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < deadline_k, "timed out waiting for BG pid");
            match spawned_k.master.read_nonblocking(&mut buf).expect("read bg") {
                NonBlockingRead::Bytes(n) => {
                    out_k.extend_from_slice(&buf[..n]);
                    let s = String::from_utf8_lossy(&out_k);
                    if s.contains("BG:") && s.lines().any(|l| l.trim().starts_with("BG:")) {
                        break;
                    }
                }
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => panic!("unexpected EOF before BG"),
            }
        }
        signal_tree(spawned_k.pid, Reach::Session, SignalKind::Kill);
        let wait_dl_k = Instant::now() + Duration::from_secs(5);
        loop {
            assert!(Instant::now() < wait_dl_k, "timed out waiting for the SIGKILL sweep");
            match spawned_k.master.read_nonblocking(&mut buf).expect("read exit") {
                NonBlockingRead::Bytes(n) => out_k.extend_from_slice(&buf[..n]),
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => break,
            }
        }
        let text_k = String::from_utf8_lossy(&out_k);
        assert!(spawned_k.child.wait().expect("reap leader").success());
        assert!(text_k.contains("EXITED:") && !text_k.contains("EXITED:0"), "expected SIGKILL exit: {text_k:?}");
        drop(guard_k);

        // 3. `probe_child_exit_unreaped` (`M6`) keeps exited zombie pinned until `wait()` reaps it,
        //    and a `Reach::Tree` sweep also kills `setsid()` descendants via the parent-chain walk!
        assert_eq!(probe_child_exit_unreaped(0), ChildExitProbe::NotChild);
        assert_eq!(probe_child_exit_unreaped(1), ChildExitProbe::NotChild);
        assert_eq!(probe_child_exit_unreaped(std::process::id()), ChildExitProbe::NotChild);
        assert_eq!(wait_child_exit_unreaped(std::process::id()), ChildExitProbe::NotChild);

        let mut fast = std::process::Command::new("/bin/sh").args(["-c", "sleep 0.15"]).spawn().expect("spawn fast");
        let fast_pid = fast.id();
        assert_eq!(probe_child_exit_unreaped(fast_pid), ChildExitProbe::StillRunning);
        assert_eq!(wait_child_exit_unreaped(fast_pid), ChildExitProbe::ExitedZombie);
        assert_eq!(probe_child_exit_unreaped(fast_pid), ChildExitProbe::ExitedZombie, "zombie must stay unreaped");
        // Still unreaped on second probe (proving WNOWAIT did not reap it!):
        assert_eq!(probe_child_exit_unreaped(fast_pid), ChildExitProbe::ExitedZombie);
        assert!(fast.wait().expect("reap fast").success());
        assert_eq!(probe_child_exit_unreaped(fast_pid), ChildExitProbe::NotChild);

        struct ReapGuard(std::process::Child);
        impl Drop for ReapGuard {
            fn drop(&mut self) {
                if self.0.try_wait().ok().flatten().is_none() {
                    let _ = self.0.kill();
                    let _ = self.0.wait();
                }
            }
        }
        // Spawn a parent-chain descendant in its OWN `setsid()` session (via perl `POSIX::setsid()`;
        // the trailing `true` keeps `sh` from exec'ing perl, so perl stays `sh`'s child).
        let mut parent_sh = ReapGuard(
            std::process::Command::new("/bin/sh")
                .args(["-c", "perl -e 'use POSIX; POSIX::setsid(); $| = 1; print \"SID_READY\\n\"; sleep 30'; true"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn setsid descendant test"),
        );
        let parent_pid = parent_sh.0.id();
        let mut line = String::new();
        let mut reader = std::io::BufReader::new(parent_sh.0.stdout.take().unwrap());
        let _ = std::io::BufRead::read_line(&mut reader, &mut line);
        assert!(line.contains("SID_READY"), "expected SID_READY, got {line:?}");
        let session_only = tree_members(parent_pid, Reach::Session);
        let tree = tree_members(parent_pid, Reach::Tree);
        assert!(
            tree.iter().any(|m| !m.in_session_of(parent_pid)),
            "Reach::Tree must find the setsid() descendant: {tree:?}"
        );
        assert!(
            session_only.iter().all(|m| m.in_session_of(parent_pid)),
            "Reach::Session must not reach a process that left with setsid(): {session_only:?}"
        );
        signal_tree(parent_pid, Reach::Tree, SignalKind::Kill);
        // Wait briefly for the setsid() grandchild to die so `parent_sh` finishes promptly!
        let kill_dl = Instant::now() + Duration::from_secs(3);
        let mut reaped = false;
        while Instant::now() < kill_dl {
            if parent_sh.0.try_wait().expect("try_wait setsid parent").is_some() {
                reaped = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
        assert!(reaped, "setsid() descendant survived the Reach::Tree SIGKILL sweep");
    }

    /// Audit (Linux, run here as a pure function): a sandbox refusing `pidfd_open` with `EPERM` must
    /// not disable teardown signalling; it falls back to the PID path like `ENOSYS`. Any other error
    /// is returned.
    #[cfg(unix)]
    #[test]
    fn audit_pidfd_open_eperm_falls_back_like_enosys() {
        for errno in [libc::ENOSYS, libc::EPERM] {
            assert!(matches!(
                classify_pidfd_open_error(std::io::Error::from_raw_os_error(errno), 10, 20),
                PidfdOpenFailure::FallbackLegacyKill
            ));
        }
        assert!(matches!(
            classify_pidfd_open_error(std::io::Error::from_raw_os_error(libc::ESRCH), 10, 20),
            PidfdOpenFailure::Return(OsError::OutsideSession { leader: 10, pid: 20 })
        ));
        assert!(matches!(
            classify_pidfd_open_error(std::io::Error::from_raw_os_error(libc::EMFILE), 10, 20),
            PidfdOpenFailure::Return(OsError::Io { .. })
        ));
    }

    /// A process can be started with `SIGCHLD` ignored, and then cannot wait for its children on Linux.
    #[cfg(unix)]
    #[test]
    fn a_process_started_with_sigchld_ignored_can_wait_for_its_children_again() {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        const IGNORING: &str = "APACK_TEST_SIGCHLD_IGNORED";
        /// The action for `SIGCHLD` there was, leaving the default one.
        fn action() -> libc::sighandler_t {
            // SAFETY: `signal` with `SIG_DFL` installs no handler, and is given a valid signal number.
            unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) }
        }
        if std::env::var_os(IGNORING).is_some() {
            // That process, whose signal actions no other test shares.
            restore_child_waits();
            assert_eq!(action(), libc::SIG_DFL);
            return;
        }
        let (_, module) = module_path!().split_once("::").expect("a module of this crate");
        let mut ignoring = Command::new(std::env::current_exe().expect("this test's program"));
        ignoring
            .args([
                "--exact",
                &format!("{module}::a_process_started_with_sigchld_ignored_can_wait_for_its_children_again"),
            ])
            .env(IGNORING, "1")
            .stdin(Stdio::null());
        // SAFETY: `signal` is async-signal-safe, and nothing else runs between `fork` and `exec`.
        unsafe {
            ignoring.pre_exec(|| {
                libc::signal(libc::SIGCHLD, libc::SIG_IGN);
                Ok(())
            });
        }
        let ran = ignoring.output().expect("run");
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(ran.status.success() && said.contains("1 passed"), "{said}");
    }

    /// A process is one member however many threads it has. On Linux each thread has an ID of its own,
    /// in the same session, which `kill` takes for the whole process.
    #[cfg(unix)]
    #[test]
    fn a_process_with_many_threads_is_one_member() {
        use std::io::BufRead;
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};
        const THREADED: &str = "APACK_TEST_MANY_THREADS";
        if std::env::var_os(THREADED).is_some() {
            // That process, run by the rest of this test, until it lets go of this one's stdin.
            for _ in 0..4 {
                std::thread::spawn(|| std::thread::sleep(Duration::from_secs(60)));
            }
            println!("THREADS_STARTED");
            let _ = std::io::stdin().read_line(&mut String::new());
            return;
        }
        let (_, module) = module_path!().split_once("::").expect("a module of this crate");
        let mut shell = Command::new("/bin/sh");
        shell
            // The `:` keeps the shell from becoming the program it runs.
            .args(["-c", "\"$0\" \"$@\"; :"])
            .arg(std::env::current_exe().expect("this test's program"))
            .args(["--exact", &format!("{module}::a_process_with_many_threads_is_one_member"), "--nocapture"])
            .env(THREADED, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        // SAFETY: `setsid` is async-signal-safe, and nothing else runs between `fork` and `exec`.
        unsafe {
            shell.pre_exec(|| if libc::setsid() == -1 { Err(std::io::Error::last_os_error()) } else { Ok(()) });
        }
        let mut shell = shell.spawn().expect("spawn");
        let lines = std::io::BufReader::new(shell.stdout.take().expect("stdout")).lines();
        let started = lines.map_while(Result::ok).any(|line| line.contains("THREADS_STARTED"));
        assert!(started, "the program with the threads did not start");
        let session = tree_members(shell.id(), Reach::Session);
        let tree = tree_members(shell.id(), Reach::Tree);
        drop(shell.stdin.take());
        shell.wait().expect("wait");
        assert_eq!((session.len(), tree.len()), (1, 1), "{session:?} {tree:?}");
        assert!(session[0].in_session_of(shell.id()));
    }

    /// `tree_members` tells session members from `setsid()` descendants, remembers each by PID and
    /// start time, and `signal_member` / `retain_running` act only on the process that was found.
    #[cfg(unix)]
    #[test]
    fn members_are_classified_identified_and_signalled_only_while_they_are_the_same_process() {
        use crate::pty::{NonBlockingRead, PtySpawnConfig, spawn_pty};
        use apack_proto::types::{CellPx, GridSize};
        use std::time::Instant;

        assert!(tree_members(0, Reach::Tree).is_empty());
        assert!(tree_members(1, Reach::Tree).is_empty(), "init is never a session leader to sweep");
        assert!(tree_members(1, Reach::Session).is_empty());

        let mut spawned = spawn_pty(&PtySpawnConfig {
            size: GridSize::new(80, 24).unwrap(),
            cell_px: CellPx::default(),
            shell: Some(String::from("/bin/sh")),
            args: vec![
                String::from("-c"),
                String::from(
                    "sleep 30 & echo J:$!:; perl -e 'use POSIX; POSIX::setsid(); $| = 1; print \"S:$$:\\n\"; sleep 30' & wait",
                ),
            ],
            env: vec![],
            unset: vec![],
            cwd: None,
        })
        .unwrap();
        let leader = spawned.pid;
        let mut out = String::new();
        let mut buf = [0u8; 512];
        let deadline = Instant::now() + Duration::from_secs(5);
        while !(out.contains("J:") && out.contains("S:")) {
            assert!(Instant::now() < deadline, "timed out waiting for job pids: {out:?}");
            match spawned.master.read_nonblocking(&mut buf).unwrap() {
                NonBlockingRead::Bytes(n) => out.push_str(&String::from_utf8_lossy(&buf[..n])),
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => panic!("unexpected EOF: {out:?}"),
            }
        }
        let pid_after =
            |tag: &str| -> u32 { out.split(tag).nth(1).unwrap().split(':').next().unwrap().trim().parse().unwrap() };
        let (job, setsid_child) = (pid_after("J:"), pid_after("S:"));

        let session = tree_members(leader, Reach::Session);
        let job_member = *session.iter().find(|m| m.pid() == job).expect("the background job is in the session");
        assert!(job_member.in_session_of(leader));
        assert!(session.iter().all(|m| m.pid() != setsid_child), "Reach::Session must not reach the setsid child");
        let tree = tree_members(leader, Reach::Tree);
        let child_member =
            *tree.iter().find(|m| m.pid() == setsid_child).expect("Reach::Tree reaches the setsid child");
        assert!(!child_member.in_session_of(leader));
        assert!(tree.iter().any(|m| m.pid() == job));

        // Merging keeps what is there and adds only PIDs not yet listed.
        let mut merged = vec![job_member];
        merge_members(&mut merged, vec![job_member, child_member]);
        assert_eq!(merged, vec![job_member, child_member]);

        // A member whose start time does not match is a different process: never signalled, not running.
        let impostor = Member { started: job_member.started + 1, ..job_member };
        assert!(matches!(signal_member(&impostor, SignalKind::Kill), Ok(false)));
        let mut members = vec![impostor];
        retain_running(&mut members);
        assert!(members.is_empty());
        let mut members = vec![job_member];
        retain_running(&mut members);
        assert_eq!(members, vec![job_member], "the job is still the same running process");

        // The real member is signalled, and stops counting as running once it has gone.
        assert!(matches!(signal_member(&child_member, SignalKind::Kill), Ok(true)));
        let mut members = vec![child_member];
        let deadline = Instant::now() + Duration::from_secs(5);
        while !members.is_empty() {
            assert!(Instant::now() < deadline, "a killed member must stop counting as running");
            std::thread::sleep(Duration::from_millis(10));
            retain_running(&mut members);
        }

        for member in tree_members(leader, Reach::Tree) {
            let _ = signal_member(&member, SignalKind::Kill);
        }
        let _ = deliver_signal(leader, SignalKind::Kill, SignalScope::Group);
        let _ = spawned.killer.kill();
        drop(spawned.master);
        let _ = spawned.child.wait();
    }

    /// Linux gives a process the state of its first thread: `Z` once that has ended, though others run on.
    #[cfg(unix)]
    #[test]
    fn a_linux_process_is_a_zombie_when_no_thread_of_it_runs() {
        let zombie = |state: &str, threads: u32| {
            let stat = format!("7 (job) {state} 1 7 7 0 -1 4194304 0 0 0 0 1 2 0 0 20 0 {threads} 0 555 0 0");
            parse_linux_proc_stat_identity(stat.as_bytes()).expect("a complete stat").zombie
        };
        assert!(zombie("Z", 1));
        assert!(zombie("Z", 0), "its threads are gone, and with them the count");
        assert!(!zombie("Z", 2), "the first thread has ended and another runs");
        assert!(!zombie("S", 1));
        assert!(!zombie("S", 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_process_whose_first_thread_has_ended_is_still_found_and_signalled() {
        extern "C" fn sleeps(_: *mut libc::c_void) -> *mut libc::c_void {
            // SAFETY: `sleep` takes a number of seconds.
            unsafe { libc::sleep(30) };
            std::ptr::null_mut()
        }
        // SAFETY: the child calls only the C library, whose `fork` leaves it usable there, and ends by `_exit`,
        // or by its second thread being killed.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork: {}", std::io::Error::last_os_error());
        if child == 0 {
            // SAFETY: `thread` is storage for the new thread's ID, `sleeps` needs no argument, and `SYS_exit` ends
            // the calling thread alone.
            unsafe {
                let mut thread: libc::pthread_t = std::mem::zeroed();
                if libc::pthread_create(&mut thread, std::ptr::null(), sleeps, std::ptr::null_mut()) == 0 {
                    libc::syscall(libc::SYS_exit, 0);
                }
                libc::_exit(1);
            }
        }
        let pid = child as u32;
        let stat = || std::fs::read_to_string(format!("/proc/{pid}/stat")).expect("the child's stat");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !stat().contains(") Z ") {
            assert!(std::time::Instant::now() < deadline, "its first thread did not end: {}", stat());
            std::thread::sleep(Duration::from_millis(5));
        }
        let members = tree_members(std::process::id(), Reach::Tree);
        let member = *members.iter().find(|m| m.pid() == pid).expect("the process still runs");
        assert!(matches!(signal_member(&member, SignalKind::Kill), Ok(true)));
        assert_eq!(wait_child_exit_unreaped(pid), ChildExitProbe::ExitedZombie);
        assert_eq!(found_as(pid).map(|(zombie, _)| zombie), Some(true), "and is dead once no thread does");
        let mut members = vec![member];
        retain_running(&mut members);
        assert!(members.is_empty());
        // SAFETY: `waitpid` on this process's own child, with no status asked for.
        assert_eq!(unsafe { libc::waitpid(child, std::ptr::null_mut(), 0) }, child);
    }

    /// `/usr/bin/top` is set-user-ID root and keeps this user's real ID, so this user may signal it.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_program_running_as_root_is_found_in_its_session_and_signalled() {
        use crate::pty::{PtySpawnConfig, spawn_pty};
        use apack_proto::types::{CellPx, GridSize};
        use std::time::Instant;
        use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

        /// The programs of the test, ended however it ends
        struct Started(crate::pty::SpawnedPty);
        impl Drop for Started {
            fn drop(&mut self) {
                // Once the leader is reaped, its PID may be another process's.
                if matches!(self.0.child.try_wait(), Ok(None)) {
                    let _ = deliver_signal(self.0.pid, SignalKind::Kill, SignalScope::Group);
                    let _ = self.0.child.wait();
                }
            }
        }
        // The shell has no job control, so `top` is in its process group, and it waits for `top` to end. It says
        // nothing of that on the terminal, where a leader's exit would wait for it to be read.
        let mut shell = Started(
            spawn_pty(&PtySpawnConfig {
                size: GridSize::new(80, 24).expect("80x24"),
                cell_px: CellPx::default(),
                shell: Some(String::from("/bin/sh")),
                args: vec![String::from("-c"), String::from("exec >/dev/null 2>&1; /usr/bin/top -l 0 -s 100; exit 7")],
                env: vec![],
                unset: vec![],
                cwd: None,
            })
            .expect("spawn"),
        );
        let leader = shell.0.pid;
        let refused = |pid: u32| {
            let mut system = System::new().expect("sysinfo");
            let of = Pid::from_u32(pid);
            system.refresh_processes_specifics(ProcessesToUpdate::Some(&[of]), true, ProcessRefreshKind::nothing());
            system.process(of).is_some_and(|proc| proc.parent().is_none() && parent_of(proc) == Some(leader))
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let top = loop {
            assert!(Instant::now() < deadline, "`top` is not running as root: {:?}", tree_members(leader, Reach::Tree));
            // The shell's child is its own copy, running as this user, until it has become `top`.
            match tree_members(leader, Reach::Session).as_slice() {
                [member] if refused(member.pid()) => break *member,
                _ => std::thread::sleep(Duration::from_millis(5)),
            }
        };
        assert_eq!(tree_members(leader, Reach::Tree), [top]);
        assert!(inside_tree(leader, top.pid()));
        let mut members = vec![top];
        retain_running(&mut members);
        assert_eq!(members, [top]);
        assert!(matches!(signal_member(&top, SignalKind::Kill), Ok(true)));
        assert_eq!(shell.0.child.wait().expect("wait").exit_code(), 7, "the shell went on when `top` ended");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pidfd_open_and_zero_signal_on_self() {
        assert!(try_open_pidfd(0).is_err());
        assert!(try_open_pidfd(-1).is_err());
        assert!(matches!(
            classify_pidfd_open_error(std::io::Error::from_raw_os_error(libc::ENOSYS), 10, 20),
            PidfdOpenFailure::FallbackLegacyKill
        ));
        assert!(matches!(
            classify_pidfd_open_error(std::io::Error::from_raw_os_error(libc::ESRCH), 10, 20),
            PidfdOpenFailure::Return(OsError::OutsideSession { leader: 10, pid: 20 })
        ));
        let fd = try_open_pidfd(std::process::id() as i32).expect("pidfd_open on self");
        pidfd_send_signal_raw(&fd, 0).expect("pidfd_send_signal(0) liveness probe");
        assert!(pidfd_send_signal_raw(&fd, -1).is_err(), "invalid signal must return Err");
    }

    /// Audit-8 M10: sub-second start-time parsing & querying distinguish rapid same-second PID reuse
    /// and refuse unknown (`0`) start times.
    #[cfg(unix)]
    #[test]
    fn audit8_m10_subsecond_start_times_and_stat_parser() {
        // Linux /proc/<pid>/stat field 22 (`starttime`) parser, including comm with spaces, ')',
        // and non-UTF-8 bytes (e.g. `prctl(PR_SET_NAME, b"\xff\xfe\0")`).
        let normal = b"1234 (bash) S 1 1234 1234 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654321 10000 50";
        let starttime = |stat: &[u8]| parse_linux_proc_stat_identity(stat).map(|found| found.started);
        assert_eq!(starttime(normal), Some(987_654_321));
        let tricky = b"42 (my ) weird (proc)) R 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 5551234 99";
        assert_eq!(starttime(tricky), Some(5_551_234));
        let non_utf8 = b"42 (\xff\xfe ) bad\x80) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 777888 99";
        assert_eq!(starttime(non_utf8), Some(777_888));
        let zero = b"42 (proc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 0 99";
        assert_eq!(starttime(zero), None);
        assert_eq!(starttime(b"no parens here"), None);
        assert_eq!(starttime(b"42 (short) S 1 2 3"), None);
        assert_eq!(starttime(b"42 (bad) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 nan"), None);

        // macOS microsecond start times.
        assert_eq!(start_micros(0, 0), None);
        assert_eq!(start_micros(0, 7), Some(7));
        assert_eq!(start_micros(2, 345), Some(2_000_345));
        assert_eq!(start_micros(-1, 0), None);
        assert_eq!(start_micros(1, -1), None);

        // Live OS query: current process returns non-zero start time, nonexistent PID returns None.
        let me = std::process::id();
        let started = identity(me).expect("this process").started;
        assert!(started > 0);
        #[cfg(target_os = "macos")]
        assert!(started > 1_000_000_000_000_000, "macOS start time must be in microseconds: {started}");
        assert_eq!(identity(i32::MAX as u32), None);
        assert_eq!(identity(u32::MAX), None);
        assert_eq!(found_as(me), Some((false, started)));

        // `merge_members` replaces a stale member when a live child reuses its PID (`started` differs).
        let mut members = vec![Member { pid: 4242, started: 100, sid: Some(10), depth: 1 }];
        merge_members(&mut members, vec![Member { pid: 4242, started: 100, sid: Some(10), depth: 2 }]);
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].depth, 1, "same (pid, started) keeps existing entry");
        merge_members(&mut members, vec![Member { pid: 4242, started: 200, sid: Some(11), depth: 3 }]);
        assert_eq!(members.len(), 1);
        assert_eq!(members[0].started, 200, "reused PID with newer started must replace stale entry");
        assert_eq!(members[0].depth, 3);

        // Audit-12: single-read `(state, ppid, sid, starttime)` identity verification + typed
        // `MemberMatch` closes split-read TOCTOU, subreaper reparenting reuse, and `Reach::Session` drift.
        let id = parse_linux_proc_stat_identity(normal).expect("parse normal identity");
        assert_eq!(id, Identity { zombie: false, ppid: 1, sid: Some(1234), started: 987_654_321 });
        assert!(is_macos_zombie(5));
        assert!(!is_macos_zombie(2));

        assert_eq!(MemberMatch::from_snapshot(Reach::Session, 0, Some(1500)), MemberMatch::SameSession);
        assert_eq!(MemberMatch::from_snapshot(Reach::Session, 2, Some(1500)), MemberMatch::SameSession);
        assert_eq!(MemberMatch::from_snapshot(Reach::Tree, 0, Some(1500)), MemberMatch::SameSession);
        assert_eq!(MemberMatch::from_snapshot(Reach::Tree, 1, Some(1)), MemberMatch::SameSession);
        assert_eq!(MemberMatch::from_snapshot(Reach::Tree, 1, None), MemberMatch::SameSession);
        assert_eq!(MemberMatch::from_snapshot(Reach::Tree, 1, Some(500)), MemberMatch::ParentChain { snap_ppid: 500 });

        let same_sess = MemberMatch::SameSession;
        let parent_500 = MemberMatch::ParentChain { snap_ppid: 500 };
        let verify = |zombie, ppid, sid, match_mode| {
            verify_live_member(Identity { zombie, ppid, sid, started: 99 }, match_mode, 1234)
        };
        assert_eq!(verify(false, 1, Some(1234), same_sess), Some((99, Some(1234))));
        assert_eq!(verify(true, 1, Some(1234), same_sess), None);
        assert_eq!(
            verify(false, 1500, Some(9999), same_sess),
            None,
            "subreaper-reparented PID reused outside leader session must fail SameSession"
        );
        assert_eq!(
            verify(false, 500, Some(500), parent_500),
            Some((99, Some(500))),
            "setsid Tree child with same non-init ppid must pass ParentChain"
        );
        assert_eq!(
            verify(false, 777, Some(1234), parent_500),
            Some((99, Some(1234))),
            "Tree child still in leader session must pass ParentChain even if reparented"
        );
        assert_eq!(
            verify(false, 777, Some(777), parent_500),
            None,
            "PID reused under unrelated ppid/sid must fail ParentChain"
        );
    }

    #[cfg(not(unix))]
    #[test]
    fn windows_deliver_signal_returns_unsupported() {
        let err = deliver_signal(1000, SignalKind::Term, SignalScope::Leader).expect_err("unsupported on Windows");
        assert!(matches!(err, OsError::Unsupported(_)));
    }
}
