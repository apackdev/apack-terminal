//! User-private local socket / Windows named-pipe transport, exclusive broker locking, peer
//! verification, non-blocking configuration, and scatter-gather `writev` framing helpers.

use std::ffi::{OsStr, OsString};
use std::io::{self, IoSlice, Write};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

use interprocess::local_socket::traits::{Listener as _, Stream as _};
use interprocess::local_socket::{self, GenericFilePath, ListenerNonblockingMode, ListenerOptions, Stream, ToFsName};

use crate::OsError;

/// Exit code used when another broker already holds the target socket/pipe.
pub const HELD_EXIT: i32 = 3;

/// Default grace period a freshly started broker waits for its first connection before exiting.
pub const START_GRACE: Duration = Duration::from_secs(10);

/// Optional environment variable overriding [`START_GRACE`] in milliseconds (for tests).
pub const START_GRACE_ENV: &str = "APACK_TERMINAL_START_GRACE_MS";

/// Parses an optional millisecond grace override, falling back to [`START_GRACE`].
pub fn start_grace(asked: Option<&str>) -> Duration {
    asked.and_then(|s| s.parse::<u64>().ok()).map_or(START_GRACE, Duration::from_millis)
}

/// Computes the default per-user broker endpoint:
/// - Unix: `$XDG_RUNTIME_DIR/apack-terminal/broker.sock`, else `$HOME/.apack-terminal/broker.sock`.
/// - Windows: `\\.\pipe\apack-terminal-<USER_SID>`.
pub fn default_socket_path() -> Option<String> {
    #[cfg(windows)]
    {
        crate::transport_windows::default_pipe_name()
    }
    #[cfg(unix)]
    {
        let non_empty = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
        let dir = match non_empty("XDG_RUNTIME_DIR") {
            Some(runtime) => Path::new(&runtime).join("apack-terminal"),
            None => Path::new(&non_empty("HOME")?).join(".apack-terminal"),
        };
        Some(dir.join("broker.sock").to_string_lossy().into_owned())
    }
}

/// Exclusive lock holding ownership of a broker socket for the lifetime of the process.
///
/// On Unix this holds a `flock(LOCK_EX | LOCK_NB)` on `{socket}.lock` and explicitly calls
/// `LOCK_UN` on [`Drop`] so forked children mid-`exec` cannot keep the lock alive after broker
/// exit. On Windows named-pipe first-instance creation enforces uniqueness natively.
pub struct SocketHold {
    #[cfg(unix)]
    lock: std::fs::File,
}

#[cfg(unix)]
impl Drop for SocketHold {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        // SAFETY: `self.lock` is an open file descriptor owned exclusively by `SocketHold`.
        unsafe { libc::flock(self.lock.as_raw_fd(), libc::LOCK_UN) };
    }
}

/// Acquires the exclusive broker hold on `socket`, returning [`OsError::AlreadyHeld`] if another
/// broker already owns it.
pub fn acquire_socket_hold(socket: &str) -> Result<SocketHold, OsError> {
    #[cfg(not(unix))]
    {
        let _ = socket;
        Ok(SocketHold {})
    }
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::OpenOptionsExt;

        let lock_path = std::path::PathBuf::from(format!("{socket}.lock"));
        let lock = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&lock_path)
            .map_err(|err| OsError::io("opening socket lock file", err))?;
        if !lock.metadata().map_err(|err| OsError::io("inspecting socket lock file", err))?.is_file() {
            return Err(OsError::io(
                "inspecting socket lock file",
                io::Error::new(io::ErrorKind::InvalidInput, "socket lock path is not a regular file"),
            ));
        }

        // SAFETY: `lock` is an open file descriptor owned by this function.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            let hold = SocketHold { lock };
            return match is_at_path(&hold.lock, &lock_path) {
                Ok(true) => Ok(hold),
                Ok(false) => Err(OsError::io(
                    "locking socket lock file",
                    io::Error::other("it was replaced meanwhile, and another broker may hold the new one"),
                )),
                Err(err) => Err(OsError::io("inspecting socket lock file", err)),
            };
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            Err(OsError::AlreadyHeld)
        } else {
            Err(OsError::io("locking socket lock file", err))
        }
    }
}

/// Which file something is, however often its name is given to another
#[cfg(unix)]
type FileId = (u64, u64);

#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> FileId {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

/// The file at `path` now, if there is one (a symbolic link is itself the file)
#[cfg(unix)]
fn file_id_at(path: &Path) -> io::Result<Option<FileId>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(file_id(&meta))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Whether `file` is what `path` names. A lock on a file that has been removed from its path keeps nobody out.
#[cfg(unix)]
fn is_at_path(file: &std::fs::File, path: &Path) -> io::Result<bool> {
    Ok(file_id_at(path)? == Some(file_id(&file.metadata()?)))
}

/// A local listener bound by [`bind_local_listener`]. On Unix, dropping it removes its socket and then closes
/// it.
#[derive(Debug)]
pub struct Listener {
    /// Declared first, so that the name goes before the listener behind it closes.
    #[cfg(unix)]
    _name: SocketName,
    listener: local_socket::Listener,
}

impl std::ops::Deref for Listener {
    type Target = local_socket::Listener;

    fn deref(&self) -> &Self::Target {
        &self.listener
    }
}

/// A socket's path, removed on drop if the socket there is still the one that was bound. If the directory was
/// deleted meanwhile, another broker may have bound its own at the same path.
#[cfg(unix)]
#[derive(Debug)]
struct SocketName {
    path: PathBuf,
    bound: FileId,
}

#[cfg(unix)]
impl Drop for SocketName {
    fn drop(&mut self) {
        if matches!(file_id_at(&self.path), Ok(Some(there)) if there == self.bound) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[cfg(unix)]
fn socket_parent_dir(socket: &str) -> Result<&Path, OsError> {
    use std::path::Component;

    if Path::new(socket).components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(OsError::UnsafePath(format!("{socket} contains parent traversal (`..`)")));
    }
    let (parent, file) = match socket.rsplit_once('/') {
        Some(("", file)) => ("/", file),
        Some((parent, file)) => (parent, file),
        None => (".", socket),
    };
    if file.is_empty() || file == "." {
        return Err(OsError::UnsafePath(format!("{socket} does not name a socket file")));
    }
    Ok(Path::new(parent))
}

#[cfg(unix)]
fn create_private_dir_allow_race(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(err) => Err(err),
    }
}

#[cfg(unix)]
fn ancestor_is_safe(uid: libc::uid_t, mode: u32, euid: libc::uid_t) -> bool {
    (uid == 0 || uid == euid) && ((mode & 0o022) == 0 || (mode & 0o1000) != 0)
}

#[cfg(unix)]
fn is_safe_ancestor_dir(is_dir: bool, uid: libc::uid_t, mode: u32, euid: libc::uid_t) -> bool {
    is_dir && ancestor_is_safe(uid, mode, euid)
}

#[cfg(unix)]
fn dir_is_private(is_symlink: bool, is_dir: bool, uid: libc::uid_t, mode: u32, euid: libc::uid_t) -> bool {
    !is_symlink && is_dir && uid == euid && (mode & 0o077) == 0
}

#[cfg(unix)]
fn ancestor_symlink_is_safe(uid: libc::uid_t, euid: libc::uid_t) -> bool {
    uid == 0 || uid == euid
}

#[cfg(unix)]
const MAX_ANCESTOR_SYMLINK_HOPS: usize = 40;

#[cfg(unix)]
enum WalkSegment {
    Normal(std::ffi::OsString),
    Parent,
}

#[cfg(unix)]
fn push_path_segments_front(queue: &mut std::collections::VecDeque<WalkSegment>, path: &Path) {
    use std::path::Component;
    let mut segs = Vec::new();
    for comp in path.components() {
        match comp {
            Component::Normal(name) => segs.push(WalkSegment::Normal(name.to_os_string())),
            Component::ParentDir => segs.push(WalkSegment::Parent),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    for seg in segs.into_iter().rev() {
        queue.push_front(seg);
    }
}

/// Ensures the parent directory of `socket` exists with mode `0o700` (if missing) and verifies it
/// is a real directory (not a symlink) owned by the current effective UID with strict owner-only
/// permissions (`mode & 0o077 == 0`) by walking left-to-right across every directory and symlink
/// hop (verifying every traversed symlink owner and every traversed real directory).
pub fn ensure_private_directory(socket: &str) -> Result<(), OsError> {
    #[cfg(not(unix))]
    {
        let _ = socket;
        Ok(())
    }
    #[cfg(unix)]
    {
        use std::collections::VecDeque;
        use std::os::unix::fs::MetadataExt;
        use std::path::PathBuf;

        let dir = socket_parent_dir(socket)?;
        let abs = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            std::env::current_dir().map_err(|err| OsError::io("resolving socket directory", err))?.join(dir)
        };
        let euid = crate::current_euid();

        let mut cur = PathBuf::from("/");
        let root_meta = std::fs::symlink_metadata(&cur).map_err(|err| OsError::io("inspecting root directory", err))?;
        if !is_safe_ancestor_dir(root_meta.is_dir(), root_meta.uid(), root_meta.mode(), euid) {
            return Err(OsError::UnsafePath("/ is not a safe root directory".to_owned()));
        }

        let mut pending: VecDeque<WalkSegment> = VecDeque::new();
        push_path_segments_front(&mut pending, &abs);
        if pending.is_empty() {
            return Err(OsError::UnsafePath("/ cannot host a private broker socket".to_owned()));
        }
        let mut remaining_hops = MAX_ANCESTOR_SYMLINK_HOPS;

        while let Some(segment) = pending.pop_front() {
            let name = match segment {
                WalkSegment::Parent => {
                    cur.pop();
                    continue;
                }
                WalkSegment::Normal(name) => name,
            };
            let is_leaf = pending.is_empty();
            let next = cur.join(&name);

            match std::fs::symlink_metadata(&next) {
                Ok(lmeta) => {
                    if lmeta.file_type().is_symlink() {
                        if is_leaf {
                            return Err(OsError::UnsafePath(format!(
                                "{} is a symbolic link and cannot host a private broker socket",
                                next.display()
                            )));
                        }
                        if !ancestor_symlink_is_safe(lmeta.uid(), euid) {
                            return Err(OsError::UnsafePath(format!(
                                "{} is a symlink owned by another user",
                                next.display()
                            )));
                        }
                        remaining_hops = remaining_hops.checked_sub(1).ok_or_else(|| {
                            OsError::UnsafePath(format!("{} exceeds symlink hop limit", dir.display()))
                        })?;
                        let target =
                            std::fs::read_link(&next).map_err(|err| OsError::io("reading ancestor symlink", err))?;
                        if target.is_absolute() {
                            cur = PathBuf::from("/");
                        }
                        push_path_segments_front(&mut pending, &target);
                        continue;
                    }
                    if !lmeta.is_dir() {
                        return Err(OsError::UnsafePath(format!("{} is not a directory", next.display())));
                    }
                    if is_leaf {
                        if !dir_is_private(false, true, lmeta.uid(), lmeta.mode(), euid) {
                            return Err(OsError::UnsafePath(format!(
                                "{} must be owned by current user with mode 0o700",
                                next.display()
                            )));
                        }
                        return Ok(());
                    }
                    if !ancestor_is_safe(lmeta.uid(), lmeta.mode(), euid) {
                        return Err(OsError::UnsafePath(format!(
                            "{} is an unsafe ancestor directory (wrong owner or non-sticky group/world writable)",
                            next.display()
                        )));
                    }
                    cur = next;
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    if pending.iter().any(|s| matches!(s, WalkSegment::Parent)) {
                        return Err(OsError::UnsafePath(format!(
                            "{} traverses `..` across a missing path component",
                            dir.display()
                        )));
                    }
                    // `cur` is already a verified real safe directory; create strictly one component at a time.
                    // Tolerate `AlreadyExists` from a concurrent broker startup and verify the entry below.
                    create_private_dir_allow_race(&next)
                        .map_err(|e| OsError::io("creating private socket directory", e))?;
                    let created = std::fs::symlink_metadata(&next)
                        .map_err(|e| OsError::io("inspecting created socket directory", e))?;
                    if !dir_is_private(
                        created.file_type().is_symlink(),
                        created.is_dir(),
                        created.uid(),
                        created.mode(),
                        euid,
                    ) {
                        return Err(OsError::UnsafePath(format!(
                            "{} failed post-create private directory verification",
                            next.display()
                        )));
                    }
                    if is_leaf {
                        return Ok(());
                    }
                    cur = next;
                }
                Err(err) => return Err(OsError::io("inspecting socket directory", err)),
            }
        }
        Err(OsError::UnsafePath(format!("{} resolved to an empty path", dir.display())))
    }
}

#[cfg(unix)]
static UMASK_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(unix)]
struct UmaskGuard {
    prev: libc::mode_t,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(unix)]
impl UmaskGuard {
    fn acquire(mask: libc::mode_t) -> Self {
        let lock = UMASK_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        // SAFETY: `umask` takes a mode mask and returns the previous mask; serialized by `UMASK_LOCK`.
        let prev = unsafe { libc::umask(mask) };
        Self { prev, _lock: lock }
    }
}

#[cfg(unix)]
impl Drop for UmaskGuard {
    fn drop(&mut self) {
        // SAFETY: restores the exact previous umask captured under `UMASK_LOCK` before `_lock` drops.
        unsafe { libc::umask(self.prev) };
    }
}

/// Binds a user-private local listener at `socket`.
///
/// - On Unix: refuses to overwrite any pre-existing non-socket file, narrows process umask to
///   `0o077` around bind (serialized via `UMASK_LOCK` and restored via RAII `Drop`) so the socket
///   is owner-only from creation without stripping owner `+x` from concurrently created directories,
///   then tightens the socket permissions to `0o600`, overwriting stale socket files once
///   [`acquire_socket_hold`] has established exclusivity. Drop the listener before that hold.
/// - On Windows: attaches [`crate::security::owner_only_security_descriptor`] so `Everyone` never
///   receives pipe access. A name that is already taken is [`OsError::AlreadyHeld`] only when the
///   pipe holding it is this user's; one held by another account is [`OsError::HeldByAnotherUser`].
pub fn bind_local_listener(socket: &str) -> Result<Listener, OsError> {
    #[cfg(windows)]
    crate::transport_windows::validate_local_pipe_path(socket)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        if let Ok(meta) = std::fs::symlink_metadata(socket)
            && !meta.file_type().is_socket()
        {
            return Err(OsError::UnsafePath(format!("{socket} already exists and is not a socket")));
        }
    }

    let name = socket.to_fs_name::<GenericFilePath>().map_err(|err| OsError::io("parsing local socket path", err))?;
    // `Listener` removes the socket: `interprocess` would remove whatever is at the path by then.
    let options = ListenerOptions::new().name(name).try_overwrite(true).reclaim_name(false);

    #[cfg(windows)]
    let options = {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        let sd = crate::security::owner_only_security_descriptor()
            .map_err(|err| OsError::io("building pipe security descriptor", err))?;
        options.security_descriptor(sd)
    };

    #[cfg(unix)]
    let _umask = UmaskGuard::acquire(0o077);
    let bound = options.create_sync();

    match bound {
        Ok(listener) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{FileTypeExt, PermissionsExt};
                let meta =
                    std::fs::symlink_metadata(socket).map_err(|err| OsError::io("inspecting bound socket", err))?;
                if !meta.file_type().is_socket() {
                    return Err(OsError::io(
                        "verifying bound socket type",
                        io::Error::new(io::ErrorKind::InvalidInput, "bound path is not a Unix socket"),
                    ));
                }
                let name = SocketName { path: PathBuf::from(socket), bound: file_id(&meta) };
                std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o600))
                    .map_err(|err| OsError::io("tightening socket permissions", err))?;
                Ok(Listener { _name: name, listener })
            }
            #[cfg(windows)]
            Ok(Listener { listener })
        }
        #[cfg(windows)]
        Err(err) => Err(crate::transport_windows::map_bind_error(socket, err)),
        #[cfg(not(windows))]
        Err(err) => Err(OsError::io("binding local listener", err)),
    }
}

/// Connects to an existing local broker socket or named pipe.
///
/// On Windows the wait for a busy pipe is bounded by `transport_windows::PIPE_CONNECT_TIMEOUT` (2 s)
/// rather than forever; a Unix `connect(2)` to a local socket does not wait for the server at all.
pub fn connect_local_stream(socket: &str) -> io::Result<Stream> {
    #[cfg(windows)]
    {
        crate::transport_windows::connect_pipe(socket, crate::transport_windows::PIPE_CONNECT_TIMEOUT)
    }
    #[cfg(unix)]
    {
        let name = socket.to_fs_name::<GenericFilePath>()?;
        Stream::connect(name)
    }
}

/// Whether a peer the kernel reports as `peer` (a uid, or a SID) is the user `own`. An identity the
/// kernel could not report is never the user.
///
/// This is the decision every owner check makes, kept apart from the kernel queries so it is tested
/// (and mutation-tested) on its own: CI has one OS user, so a query wrapper can only ever be shown a
/// peer that is the same user.
pub fn is_same_user<T: PartialEq + ?Sized>(peer: Option<&T>, own: &T) -> bool {
    peer.is_some_and(|p| p == own)
}

/// Verifies (client-side) via kernel credentials (`SO_PEERCRED`/`getpeereid` on Unix,
/// `GetSecurityInfo` pipe owner SID on Windows) that the broker endpoint belongs to the current user.
pub fn verify_peer_is_current_user(stream: &Stream) -> io::Result<bool> {
    #[cfg(windows)]
    {
        let Stream::NamedPipe(pipe) = stream;
        crate::transport_windows::owned_by_this_user(pipe)
    }
    #[cfg(unix)]
    {
        use interprocess::local_socket::traits::StreamCommon as _;
        let user = crate::current_euid();
        Ok(is_same_user(stream.peer_creds()?.euid().as_ref(), &user))
    }
}

#[cfg(windows)]
pub use crate::transport_windows::{ShutdownSignalGuard, deliver_console_ctrl_event, install_shutdown_signals};

#[cfg(unix)]
mod unix_signals {
    use std::io;
    use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering};

    pub(crate) const INVALID_FD: RawFd = -1;
    static SIGNAL_PIPE_WR: AtomicI32 = AtomicI32::new(INVALID_FD);
    static SIGNAL_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(crate) enum SignalReadAction {
        Wake,
        Retry,
        Stop,
    }

    pub(crate) fn classify_signal_read(n: isize, err_kind: io::ErrorKind) -> SignalReadAction {
        if n > 0 {
            SignalReadAction::Wake
        } else if n < 0 && err_kind == io::ErrorKind::Interrupted {
            SignalReadAction::Retry
        } else {
            SignalReadAction::Stop
        }
    }

    const SIGNAL_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    /// Waits up to `timeout` until every in-flight `handle_shutdown_signal` invocation has exited so
    /// closing the write end of the self-pipe can never race a signal handler `write(2)` onto a reused fd.
    pub(crate) fn wait_for_signal_handlers(in_flight: &AtomicUsize, timeout: std::time::Duration) -> bool {
        let start = std::time::Instant::now();
        while in_flight.load(Ordering::SeqCst) != 0 {
            if start.elapsed() >= timeout {
                return false;
            }
            std::hint::spin_loop();
        }
        true
    }

    #[inline]
    // SAFETY: returns the calling thread's libc `errno` pointer; valid for the lifetime of the thread.
    unsafe fn errno_ptr() -> *mut libc::c_int {
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        {
            // SAFETY: platform libc thread-local errno accessor is async-signal-safe.
            unsafe { libc::__error() }
        }
        #[cfg(any(target_os = "openbsd", target_os = "netbsd"))]
        {
            // SAFETY: platform libc thread-local errno accessor is async-signal-safe.
            unsafe { libc::__errno() }
        }
        #[cfg(target_os = "linux")]
        {
            // SAFETY: glibc/musl thread-local errno accessor is async-signal-safe.
            unsafe { libc::__errno_location() }
        }
    }

    extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
        // SAFETY: preserving thread-local `errno` across `write(2)` is POSIX async-signal-safe.
        let err_ptr = unsafe { errno_ptr() };
        // SAFETY: `err_ptr` points to the current thread's `errno` storage.
        let saved_errno = unsafe { *err_ptr };
        SIGNAL_IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        let fd = SIGNAL_PIPE_WR.load(Ordering::SeqCst);
        if fd >= 0 {
            let byte: u8 = 1;
            // SAFETY: `write(2)` of 1 byte to a non-blocking pipe fd is POSIX async-signal-safe,
            // and `SIGNAL_IN_FLIGHT` pins `fd` open until `fetch_sub` completes below.
            let _ = unsafe { libc::write(fd, (&raw const byte).cast(), 1) };
        }
        SIGNAL_IN_FLIGHT.fetch_sub(1, Ordering::Release);
        // SAFETY: restoring saved `errno` before returning from signal handler.
        unsafe {
            *err_ptr = saved_errno;
        }
    }

    /// The signals [`handle_shutdown_signal`] handles, each with the action it had, which it is given back when
    /// this is dropped.
    struct HandledSignals(Vec<(libc::c_int, libc::sigaction)>);

    impl HandledSignals {
        /// Takes over the signals that ask a program to end. `SIGHUP`, which says that the terminal it was
        /// started in has gone, is left alone if it is ignored: that broker is to outlive the terminal.
        fn install() -> io::Result<Self> {
            // SAFETY: zero-initialized `libc::sigaction` is valid before setting `sa_sigaction`/`sa_mask`/`sa_flags`.
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = handle_shutdown_signal as *const () as usize;
            action.sa_flags = libc::SA_RESTART;
            // SAFETY: `sigemptyset` initializes `action.sa_mask`.
            unsafe { libc::sigemptyset(&raw mut action.sa_mask) };

            let mut handled = Self(Vec::new());
            for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                // SAFETY: zero-initialized `libc::sigaction` is storage for `sigaction` to fill in.
                let mut before: libc::sigaction = unsafe { std::mem::zeroed() };
                // SAFETY: without a new action, `sigaction` only writes the current one to `before`.
                if unsafe { libc::sigaction(signal, std::ptr::null(), &mut before) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                if signal == libc::SIGHUP && before.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                // SAFETY: `action` is initialized and names an async-signal-safe handler.
                if unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                handled.0.push((signal, before));
            }
            Ok(handled)
        }
    }

    impl Drop for HandledSignals {
        fn drop(&mut self) {
            for (signal, before) in &self.0 {
                // SAFETY: `before` is the action `sigaction` reported for `signal`.
                unsafe { libc::sigaction(*signal, before, std::ptr::null_mut()) };
            }
        }
    }

    /// Guard keeping Unix `SIGINT`/`SIGTERM`/`SIGHUP` graceful shutdown handling active until dropped.
    pub struct ShutdownSignalGuard {
        handled: Option<HandledSignals>,
        wr_fd: Option<OwnedFd>,
        worker: Option<std::thread::JoinHandle<()>>,
    }

    impl ShutdownSignalGuard {
        #[cfg(test)]
        pub(crate) fn write_fd(&self) -> RawFd {
            self.wr_fd.as_ref().expect("live signal guard write fd").as_raw_fd()
        }
    }

    impl Drop for ShutdownSignalGuard {
        fn drop(&mut self) {
            drop(self.handled.take());
            // Clear the global fd and drain any in-flight handler BEFORE closing `wr_fd` so a
            // concurrent handler on another thread can never `write(2)` into a reused fd number.
            SIGNAL_PIPE_WR.store(INVALID_FD, Ordering::SeqCst);
            if wait_for_signal_handlers(&SIGNAL_IN_FLIGHT, SIGNAL_DRAIN_TIMEOUT) {
                drop(self.wr_fd.take());
                if let Some(handle) = self.worker.take() {
                    let _ = handle.join();
                }
            } else if let Some(fd) = self.wr_fd.take() {
                // Fail-safe: never close `wr_fd` while a handler is still executing `write(fd)`.
                std::mem::forget(fd);
            }
        }
    }

    /// Installs async-signal-safe `SIGINT`, `SIGTERM` and (unless it is ignored) `SIGHUP` handlers that set
    /// `flag` and invoke `wake`.
    pub fn install_shutdown_signals(
        flag: Arc<AtomicBool>,
        wake: impl Fn() + Send + Sync + 'static,
    ) -> io::Result<ShutdownSignalGuard> {
        let (rd_fd, wr_fd) = crate::pty_poller::create_nonblocking_pipe()?;
        // Reader thread blocks cleanly in `read(2)` until a signal byte arrives or `wr_fd` closes.
        crate::pty::set_fd_nonblocking(rd_fd.as_fd(), false)?;
        let wr_raw = wr_fd.as_raw_fd();

        if SIGNAL_PIPE_WR.compare_exchange(INVALID_FD, wr_raw, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "shutdown signal handler already installed"));
        }

        // Spawn the reader thread BEFORE installing signal handlers so a spawn failure rolls back
        // cleanly without ever modifying process signal dispositions.
        let worker = match std::thread::Builder::new().name("apack-signals".to_owned()).spawn(move || {
            let mut buf = [0u8; 16];
            loop {
                // SAFETY: `rd_fd` is owned exclusively by this thread and `buf` is valid for 16 bytes.
                let n = unsafe { libc::read(rd_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
                let kind = io::Error::last_os_error().kind();
                match classify_signal_read(n, kind) {
                    SignalReadAction::Wake => {
                        flag.store(true, Ordering::Release);
                        wake();
                    }
                    SignalReadAction::Retry => continue,
                    SignalReadAction::Stop => break,
                }
            }
        }) {
            Ok(w) => w,
            Err(err) => {
                SIGNAL_PIPE_WR.store(INVALID_FD, Ordering::SeqCst);
                return Err(err);
            }
        };

        let handled = match HandledSignals::install() {
            Ok(handled) => handled,
            Err(err) => {
                SIGNAL_PIPE_WR.store(INVALID_FD, Ordering::SeqCst);
                if wait_for_signal_handlers(&SIGNAL_IN_FLIGHT, SIGNAL_DRAIN_TIMEOUT) {
                    drop(wr_fd);
                    let _ = worker.join();
                } else {
                    std::mem::forget(wr_fd);
                }
                return Err(err);
            }
        };

        Ok(ShutdownSignalGuard { handled: Some(handled), wr_fd: Some(wr_fd), worker: Some(worker) })
    }
}

#[cfg(unix)]
pub use unix_signals::{ShutdownSignalGuard, install_shutdown_signals};

/// Configures a spawned background broker [`std::process::Command`] to detach from the caller's
/// controlling session/console (`setsid(2)` on Unix, `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`
/// on Windows) so closing the proxy/SSH PTY cannot `SIGHUP` the broker.
pub fn configure_detached_command(cmd: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `setsid(2)` is async-signal-safe per POSIX and runs in the child between
        // `fork` and `exec` without touching any parent heap state.
        unsafe {
            cmd.pre_exec(|| {
                let _ = libc::setsid();
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        crate::transport_windows::configure_detached_command(cmd);
    }
}

#[cfg(windows)]
pub use crate::transport_windows::DetachedChild;

/// A detached background child process spawned by [`spawn_detached`] (or wrapped from
/// [`std::process::Child`]).
#[cfg(unix)]
pub struct DetachedChild(std::process::Child);

#[cfg(unix)]
impl From<std::process::Child> for DetachedChild {
    fn from(child: std::process::Child) -> Self {
        Self(child)
    }
}

#[cfg(unix)]
impl DetachedChild {
    /// Takes the child's captured startup `stderr` reader, if any.
    pub fn take_stderr(&mut self) -> Option<Box<dyn io::Read + Send>> {
        self.0.stderr.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>)
    }

    /// Non-blocking poll for child exit.
    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        self.0.try_wait()
    }

    /// Blocks until the child exits and returns its exit status.
    pub fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        self.0.wait()
    }

    /// Terminates the child process.
    pub fn kill(&mut self) -> io::Result<()> {
        self.0.kill()
    }

    /// Detaches the child process so it keeps running independently, reaping it in a background
    /// thread on Unix so it never lingers as a zombie while this process stays alive.
    pub fn detach_and_reap(mut self) {
        let _ = std::thread::Builder::new().name(String::from("apack-proxy-reaper")).spawn(move || {
            let _ = self.wait();
        });
    }
}

/// Explicit, cross-platform specification for spawning a detached background daemon via
/// [`spawn_detached`].
///
/// Unlike [`std::process::Command`] (whose `env_clear`, stdio, and platform flags are opaque on
/// Windows), every field here is honored identically on Unix and Windows:
/// - `program` must be an **absolute** path (preventing Windows `CreateProcessW(NULL, ...)` CWD
///   search hijacking).
/// - `stdin` and `stdout` are always bound to the null device (`/dev/null` or `NUL`).
/// - `capture_stderr` defaults to `false` (binding `stderr` to the null device so callers that do
///   not drain [`DetachedChild::take_stderr`] can never deadlock on an undrained pipe buffer).
/// - `env_clear` clears the inherited environment on both Unix and Windows.
#[derive(Debug, Clone)]
pub struct DetachedCommand {
    pub(crate) program: PathBuf,
    pub(crate) args: Vec<OsString>,
    pub(crate) cwd: Option<PathBuf>,
    pub(crate) env_clear: bool,
    pub(crate) envs: Vec<(OsString, Option<OsString>)>,
    pub(crate) capture_stderr: bool,
}

impl DetachedCommand {
    /// Creates a detached command specification for `program` (must be an absolute path).
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            cwd: None,
            env_clear: false,
            envs: Vec::new(),
            capture_stderr: false,
        }
    }

    /// Appends a single argument.
    pub fn arg(&mut self, arg: impl AsRef<OsStr>) -> &mut Self {
        self.args.push(arg.as_ref().to_os_string());
        self
    }

    /// Appends multiple arguments.
    pub fn args<I, S>(&mut self, args: I) -> &mut Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        for arg in args {
            self.args.push(arg.as_ref().to_os_string());
        }
        self
    }

    /// Sets the child's working directory.
    pub fn current_dir(&mut self, dir: impl Into<PathBuf>) -> &mut Self {
        self.cwd = Some(dir.into());
        self
    }

    /// Sets or overrides an environment variable for the child.
    pub fn env(&mut self, key: impl AsRef<OsStr>, val: impl AsRef<OsStr>) -> &mut Self {
        self.envs.push((key.as_ref().to_os_string(), Some(val.as_ref().to_os_string())));
        self
    }

    /// Removes an environment variable from the child's environment.
    pub fn env_remove(&mut self, key: impl AsRef<OsStr>) -> &mut Self {
        self.envs.push((key.as_ref().to_os_string(), None));
        self
    }

    /// Clears the entire inherited environment (subsequent [`Self::env`] calls add back entries).
    pub fn env_clear(&mut self) -> &mut Self {
        self.env_clear = true;
        self.envs.clear();
        self
    }

    /// Configures whether the child's `stderr` is captured via a pipe (readable with
    /// [`DetachedChild::take_stderr`]) or redirected to the null device (`false`, the default).
    pub fn capture_stderr(&mut self, capture: bool) -> &mut Self {
        self.capture_stderr = capture;
        self
    }
}

/// Spawns a background daemon from an explicit [`DetachedCommand`] specification: detached from
/// the caller's controlling session/console, and on Windows also out of the caller's job where
/// that job allows breakaway (falling back to staying in it), with
/// `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` ensuring only `[NUL stdin, NUL stdout]` (plus the optional
/// startup stderr pipe when `capture_stderr(true)`) are inherited.
pub fn spawn_detached(spec: &DetachedCommand) -> io::Result<DetachedChild> {
    if !spec.program.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("spawn_detached requires an absolute program path, got {:?}", spec.program),
        ));
    }
    #[cfg(windows)]
    {
        crate::transport_windows::spawn_detached(spec)
    }
    #[cfg(unix)]
    {
        let mut cmd = std::process::Command::new(&spec.program);
        cmd.args(&spec.args);
        if let Some(dir) = &spec.cwd {
            cmd.current_dir(dir);
        }
        if spec.env_clear {
            cmd.env_clear();
        }
        for (k, v) in &spec.envs {
            match v {
                Some(val) => {
                    cmd.env(k, val);
                }
                None => {
                    cmd.env_remove(k);
                }
            }
        }
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(if spec.capture_stderr { std::process::Stdio::piped() } else { std::process::Stdio::null() });
        configure_detached_command(&mut cmd);
        cmd.spawn().map(DetachedChild)
    }
}

/// Prepares an already-bound background broker daemon (`serve`):
/// - On Unix (when stdin is not a TTY): ignores `SIGHUP` so closing the caller's PTY cannot kill
///   the daemon, and when `redirect_stderr` is `true` (explicit `serve --detached` from `proxy`
///   autostart), redirects non-TTY `stderr` to `/dev/null` so the proxy's stderr collector hits
///   EOF cleanly and post-bind `eprintln!` calls cannot panic with `EPIPE`.
/// - On Windows (when `redirect_stderr` is `true` and detached with no console): redirects
///   `STD_ERROR_HANDLE` to `NUL` and closes the inherited startup stderr pipe write handle.
pub fn prepare_detached_daemon(redirect_stderr: bool) {
    #[cfg(unix)]
    {
        // SAFETY: `isatty(STDIN_FILENO)` queries whether fd 0 is a terminal; safe with any fd.
        if unsafe { libc::isatty(libc::STDIN_FILENO) } == 0 {
            // SAFETY: zeroed `sigaction` with `SIG_IGN` is valid and async-signal-safe.
            unsafe {
                let mut sa: libc::sigaction = std::mem::zeroed();
                sa.sa_sigaction = libc::SIG_IGN;
                libc::sigemptyset(&raw mut sa.sa_mask);
                libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
            }
            // `open("/dev/null")` + `dup2` atomically replaces fd 2 and closes any inherited startup
            // stderr pipe write end.
            if redirect_stderr
                // SAFETY: `isatty(STDERR_FILENO)` only reads the descriptor's type, and is safe on any fd.
                && unsafe { libc::isatty(libc::STDERR_FILENO) } == 0
                && let Ok(devnull) = std::fs::OpenOptions::new().write(true).open("/dev/null")
            {
                use std::os::fd::IntoRawFd;
                let raw = devnull.into_raw_fd();
                if raw != libc::STDERR_FILENO {
                    // SAFETY: `raw` is an open owned fd distinct from fd 2; `dup2` redirects fd 2
                    // to `/dev/null` and closes any inherited stderr pipe, then `close(raw)` frees
                    // the temporary descriptor. When `raw == 2` (fd 2 was initially closed), fd 2
                    // already points to `/dev/null` and stays open.
                    unsafe {
                        libc::dup2(raw, libc::STDERR_FILENO);
                        libc::close(raw);
                    }
                }
            }
        }
    }
    #[cfg(windows)]
    {
        crate::transport_windows::prepare_detached_daemon(redirect_stderr);
    }
}

/// Reads and removes a secret environment variable from the process `environ` so spawned child
/// shells cannot inherit the broker authentication secret.
///
/// On Unix its value is overwritten first. Removing a variable only takes it off the list: the strings the
/// process was started with stay in its memory, where the kernel shows them to the user's other programs
/// (`ps eww`, `/proc/<pid>/environ`).
///
/// Returns `Option<std::ffi::OsString>` (via `std::env::var_os`) so even non-UTF-8 values are
/// always stripped from `environ` and can be rejected fail-closed by the caller (`L3`).
///
/// # Safety
/// Caller MUST invoke this strictly during single-threaded process startup before spawning any
/// worker, signal, or transport threads (mutating process environment concurrently with other
/// threads is undefined behavior on Unix).
pub unsafe fn take_secret_env_at_startup(name: &str) -> Option<std::ffi::OsString> {
    let val = std::env::var_os(name);
    if val.is_some() {
        #[cfg(unix)]
        // SAFETY: upheld by caller contract (single-threaded startup before spawning threads).
        unsafe {
            overwrite_env_value(name);
        }
        // SAFETY: upheld by caller contract (single-threaded startup before spawning threads).
        unsafe { std::env::remove_var(name) };
    }
    val
}

/// Overwrites the value of the environment variable `name` with NUL bytes, where it is.
///
/// # Safety
/// No other thread may be reading or changing the environment, and nothing may still hold a pointer into it.
#[cfg(unix)]
unsafe fn overwrite_env_value(name: &str) {
    let Ok(name) = std::ffi::CString::new(name) else {
        return;
    };
    // SAFETY: `name` is a NUL-terminated string, and by this function's contract nothing changes the
    // environment meanwhile.
    let value = unsafe { libc::getenv(name.as_ptr()) };
    if value.is_null() {
        return;
    }
    // SAFETY: `getenv` returned a NUL-terminated string.
    let len = unsafe { libc::strlen(value) };
    for at in 0..len {
        // SAFETY: `at` is inside the string, which is this process's own writable memory: the environment
        // `exec` copied to its stack, or what `setenv` allocated. Nothing else is using it, by this function's
        // contract.
        unsafe { value.add(at).write_volatile(0) };
    }
}

/// Abruptly shuts down a stream in both directions, unblocking parked reads/writes.
///
/// On macOS a socket whose peer already half-closed its write side returns `ENOTCONN` for
/// `Shutdown::Both`, so we fall back to `Shutdown::Write`.
pub fn hang_up(stream: &Stream) -> bool {
    match stream {
        #[cfg(unix)]
        Stream::UdSocket(socket) => {
            let inner = socket.inner();
            inner.shutdown(std::net::Shutdown::Both).is_ok() || inner.shutdown(std::net::Shutdown::Write).is_ok()
        }
        #[cfg(windows)]
        Stream::NamedPipe(pipe) => crate::transport_windows::hang_up(pipe),
    }
}

/// Gracefully releases a stream whose peer has been written everything it is owed without
/// discarding unread buffered output (critical on Windows named pipes, where `DisconnectNamedPipe`
/// discards unread bytes and `assume_flushed` prevents `interprocess`'s drop-flush thread from
/// wedging on a silent peer).
pub fn let_go(stream: &Stream, writers_ended: impl FnOnce()) -> bool {
    match stream {
        #[cfg(unix)]
        Stream::UdSocket(_) => {
            let cancelled = hang_up(stream);
            writers_ended();
            cancelled
        }
        #[cfg(windows)]
        Stream::NamedPipe(pipe) => crate::transport_windows::let_go(pipe, writers_ended),
    }
}

/// Configures non-blocking mode on a local [`Stream`].
pub fn set_stream_nonblocking(stream: &Stream, nonblocking: bool) -> io::Result<()> {
    stream.set_nonblocking(nonblocking)
}

/// Configures non-blocking accept mode on a local [`Listener`].
pub fn set_listener_nonblocking(listener: &Listener, nonblocking: bool) -> io::Result<()> {
    let mode = if nonblocking { ListenerNonblockingMode::Accept } else { ListenerNonblockingMode::Neither };
    listener.set_nonblocking(mode)
}

/// Returns the borrowed Unix file descriptor of a local [`Stream`].
#[cfg(unix)]
pub fn stream_fd(stream: &Stream) -> std::os::fd::BorrowedFd<'_> {
    use std::os::fd::AsFd;
    let Stream::UdSocket(socket) = stream;
    socket.inner().as_fd()
}

/// Returns the borrowed Unix file descriptor of a local [`Listener`].
#[cfg(unix)]
pub fn listener_fd(listener: &Listener) -> std::os::fd::BorrowedFd<'_> {
    use std::os::fd::AsFd;
    let local_socket::Listener::UdSocket(socket) = &listener.listener;
    socket.as_fd()
}

/// Returns `true` iff `err` represents OS file-descriptor exhaustion (`EMFILE` or `ENFILE`),
/// which requires backing off from a level-triggered `accept()` loop instead of spinning at 100% CPU.
#[cfg(unix)]
pub fn is_fd_exhaustion_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EMFILE | libc::ENFILE))
}

/// Performs a single vectored write (`writev`) of `slices`, retrying on `EINTR`.
///
/// Returns `Ok(0)` immediately when `slices` is empty.
pub fn write_vectored_some(writer: &mut impl Write, slices: &[IoSlice<'_>]) -> io::Result<usize> {
    if slices.is_empty() {
        return Ok(0);
    }
    loop {
        match writer.write_vectored(slices) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(test)]
mod same_user_tests {
    use super::is_same_user;

    /// A peer that is another user, or whose identity the kernel could not report, is refused.
    #[test]
    fn only_the_same_reported_identity_is_the_user() {
        let own = 501u32;
        assert!(is_same_user(Some(&own), &own));
        assert!(!is_same_user(Some(&0), &own), "root is not the user");
        assert!(!is_same_user(Some(&502), &own));
        assert!(!is_same_user(None, &own));
        let sid = "S-1-5-21-1-2-3-1001";
        assert!(is_same_user(Some("S-1-5-21-1-2-3-1001"), sid));
        assert!(!is_same_user(Some("S-1-5-21-1-2-3-1002"), sid));
        assert!(!is_same_user(None, sid));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_grace_parses_valid_and_falls_back() {
        assert_eq!(start_grace(None), START_GRACE);
        assert_eq!(start_grace(Some("")), START_GRACE);
        assert_eq!(start_grace(Some("not-a-number")), START_GRACE);
        assert_eq!(start_grace(Some("0")), Duration::from_millis(0));
        assert_eq!(start_grace(Some("250")), Duration::from_millis(250));
    }

    #[test]
    fn default_socket_path_is_non_empty() {
        let path = default_socket_path().expect("default socket path available");
        assert!(!path.is_empty());
        assert!(path.contains("apack-terminal"));
    }

    #[test]
    fn write_vectored_some_handles_empty_interrupted_and_multi_slice() {
        struct FlakyWriter {
            fail_once: bool,
            out: Vec<u8>,
        }
        impl Write for FlakyWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.fail_once {
                    self.fail_once = false;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                self.out.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                if self.fail_once {
                    self.fail_once = false;
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "eintr"));
                }
                let mut total = 0;
                for s in bufs {
                    self.out.extend_from_slice(s);
                    total += s.len();
                }
                Ok(total)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut w = FlakyWriter { fail_once: true, out: Vec::new() };
        assert_eq!(write_vectored_some(&mut w, &[]).expect("empty"), 0);
        let slices = [IoSlice::new(b"hello "), IoSlice::new(b"world")];
        let written = write_vectored_some(&mut w, &slices).expect("vectored write");
        assert_eq!(written, 11);
        assert_eq!(w.out, b"hello world");

        struct BrokenWriter(usize);
        impl Write for BrokenWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                self.0 += 1;
                assert!(self.0 <= 2, "write_vectored_some retried non-EINTR error indefinitely");
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
            }
            fn write_vectored(&mut self, _bufs: &[IoSlice<'_>]) -> io::Result<usize> {
                self.0 += 1;
                assert!(self.0 <= 2, "write_vectored_some retried non-EINTR error indefinitely");
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert_eq!(
            write_vectored_some(&mut BrokenWriter(0), &slices).expect_err("broken pipe").kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[cfg(unix)]
    #[test]
    fn unix_private_dir_hold_bind_peer_and_nonblocking_roundtrip() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(socket_parent_dir("bare.sock").expect("bare"), Path::new("."));
        assert_eq!(socket_parent_dir("/broker.sock").expect("root parent"), Path::new("/"));
        assert_eq!(socket_parent_dir("/tmp/sub/broker.sock").expect("nested"), Path::new("/tmp/sub"));
        assert!(matches!(socket_parent_dir(""), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir("/"), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir("."), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir(".."), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir("/safe/unsafe_dir/"), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir("/safe/unsafe_dir/."), Err(OsError::UnsafePath(_))));
        assert!(matches!(socket_parent_dir("/safe/priv/.."), Err(OsError::UnsafePath(_))));

        let base = tempfile::tempdir().expect("tempdir");
        let nested = base.path().join("private/broker.sock");
        let sock_str = nested.to_string_lossy().into_owned();

        // Creates missing private directory with 0o700.
        ensure_private_directory(&sock_str).expect("create private dir");
        let dir_meta = std::fs::symlink_metadata(nested.parent().expect("parent")).expect("meta");
        assert_eq!(dir_meta.permissions().mode() & 0o777, 0o700);

        // Rejects group/other readable or writable directory (strict 0o700).
        let wide_dir = base.path().join("wide");
        std::fs::create_dir(&wide_dir).expect("mkdir");
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o750)).expect("chmod 0750");
        let wide_sock = wide_dir.join("broker.sock");
        assert!(matches!(ensure_private_directory(&wide_sock.to_string_lossy()), Err(OsError::UnsafePath(_))));
        std::fs::set_permissions(&wide_dir, std::fs::Permissions::from_mode(0o755)).expect("chmod 0755");
        assert!(matches!(ensure_private_directory(&wide_sock.to_string_lossy()), Err(OsError::UnsafePath(_))));

        // Trailing `/` or `/.` on a wide directory must NOT bypass leaf verification via `Path::parent()`.
        assert!(matches!(ensure_private_directory(&format!("{}/", wide_dir.display())), Err(OsError::UnsafePath(_))));
        assert!(matches!(ensure_private_directory(&format!("{}/.", wide_dir.display())), Err(OsError::UnsafePath(_))));
        // Concurrent startup race helper creates 0o700 dir, tolerates AlreadyExists, and propagates other errors.
        let race_dir = base.path().join("race-dir");
        create_private_dir_allow_race(&race_dir).expect("create race dir");
        assert_eq!(std::fs::symlink_metadata(&race_dir).unwrap().permissions().mode() & 0o777, 0o700);
        create_private_dir_allow_race(&race_dir).expect("AlreadyExists tolerated for concurrent startup");
        assert_eq!(
            create_private_dir_allow_race(&base.path().join("no-such-parent/child"))
                .expect_err("missing parent error")
                .kind(),
            io::ErrorKind::NotFound
        );

        // Ancestor safety rules: root or euid, non-writable or sticky; ancestor symlinks owned by root or euid.
        assert!(ancestor_is_safe(0, 0o755, 1000));
        assert!(ancestor_is_safe(0, 0o1777, 1000));
        assert!(!ancestor_is_safe(0, 0o777, 1000));
        assert!(!ancestor_is_safe(0, 0o775, 1000));
        assert!(ancestor_is_safe(1000, 0o700, 1000));
        assert!(ancestor_is_safe(1000, 0o1770, 1000));
        assert!(!ancestor_is_safe(1000, 0o770, 1000));
        assert!(!ancestor_is_safe(1001, 0o700, 1000));
        assert!(!ancestor_is_safe(1001, 0o1777, 1000));
        assert!(ancestor_symlink_is_safe(0, 1000));
        assert!(ancestor_symlink_is_safe(1000, 1000));
        assert!(!ancestor_symlink_is_safe(1001, 1000));
        assert!(is_safe_ancestor_dir(true, 0, 0o755, 1000));
        assert!(!is_safe_ancestor_dir(false, 0, 0o755, 1000));
        assert!(!is_safe_ancestor_dir(true, 0, 0o777, 1000));
        assert!(dir_is_private(false, true, 1000, 0o700, 1000));
        assert!(!dir_is_private(true, true, 1000, 0o700, 1000));
        assert!(!dir_is_private(false, false, 1000, 0o700, 1000));
        assert!(!dir_is_private(false, true, 1001, 0o700, 1000));
        assert!(!dir_is_private(false, true, 1000, 0o750, 1000));

        // Ancestor symlink owned by euid pointing to a safe parent is allowed, while target dir symlink is refused.
        let anc_sym = base.path().join("anc-sym");
        std::os::unix::fs::symlink(base.path(), &anc_sym).expect("anc symlink");
        ensure_private_directory(&anc_sym.join("private/broker.sock").to_string_lossy()).expect("owned anc symlink ok");

        // Rejects a 0o700 socket directory hosted under a non-sticky group/world-writable ancestor,
        // refuses to create a missing directory under an unsafe ancestor, and catches canonical
        // unsafe ancestors hidden behind an euid-owned symlink.
        let unsafe_parent = base.path().join("unsafe-parent");
        let safe_child = unsafe_parent.join("priv");
        std::fs::create_dir_all(&safe_child).expect("mkdir unsafe tree");
        std::fs::set_permissions(&safe_child, std::fs::Permissions::from_mode(0o700)).expect("chmod child");
        std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o777)).expect("chmod parent");
        assert!(matches!(
            ensure_private_directory(&safe_child.join("broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        let uncreated_child = unsafe_parent.join("must-not-create");
        assert!(matches!(
            ensure_private_directory(&uncreated_child.join("broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        assert!(!uncreated_child.exists(), "must not create directory beneath an unsafe ancestor");
        let sym_to_unsafe_target = base.path().join("sym-to-unsafe");
        std::os::unix::fs::symlink(&safe_child, &sym_to_unsafe_target).expect("symlink to safe_child");
        let deep_priv = safe_child.join("deep");
        std::fs::create_dir(&deep_priv).expect("mkdir deep");
        std::fs::set_permissions(&deep_priv, std::fs::Permissions::from_mode(0o700)).expect("chmod deep");
        assert!(matches!(
            ensure_private_directory(&sym_to_unsafe_target.join("deep/broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        // Multi-hop symlink bounce through an unsafe directory and back to a safe directory MUST be refused!
        let bounce_safe = base.path().join("bounce-safe");
        let bounce_priv = bounce_safe.join("priv");
        std::fs::create_dir_all(&bounce_priv).expect("mkdir bounce");
        std::fs::set_permissions(&bounce_safe, std::fs::Permissions::from_mode(0o700)).expect("chmod bounce safe");
        std::fs::set_permissions(&bounce_priv, std::fs::Permissions::from_mode(0o700)).expect("chmod bounce priv");
        let link_b = safe_child.join("link-b");
        std::os::unix::fs::symlink(&bounce_safe, &link_b).expect("link_b");
        assert!(matches!(
            ensure_private_directory(&sym_to_unsafe_target.join("link-b/priv/broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        // `..` in socket path is refused BEFORE creating any missing component.
        let nonexist_escape = base.path().join("nonexist/../unsafe-parent/priv-escape/broker.sock");
        assert!(matches!(ensure_private_directory(&nonexist_escape.to_string_lossy()), Err(OsError::UnsafePath(_))));
        assert!(!base.path().join("nonexist").exists());
        assert!(!unsafe_parent.join("priv-escape").exists());
        // Dangling ancestor symlink containing `missing/..` must fail closed WITHOUT creating `missing`.
        let dangling_parent = base.path().join("dangling-parent-sym");
        std::os::unix::fs::symlink("missing_hop/../private", &dangling_parent).expect("dangling parent symlink");
        assert!(matches!(
            ensure_private_directory(&dangling_parent.join("sub/broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        assert!(!base.path().join("missing_hop").exists(), "must not create missing hop before `..`");
        // Relative ancestor symlink with `..` across an EXISTING safe directory still works cleanly.
        let rel_holder = base.path().join("rel-holder");
        std::fs::create_dir(&rel_holder).expect("mkdir rel-holder");
        std::fs::set_permissions(&rel_holder, std::fs::Permissions::from_mode(0o700)).expect("chmod rel-holder");
        let rel_sym = rel_holder.join("up-to-priv");
        std::os::unix::fs::symlink("../private", &rel_sym).expect("rel symlink");
        ensure_private_directory(&rel_sym.join("child/broker.sock").to_string_lossy()).expect("valid rel symlink ok");
        assert_eq!(
            std::fs::symlink_metadata(base.path().join("private/child")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Symlink loop in ancestor chain fails closed cleanly.
        let loop1 = base.path().join("loop1");
        let loop2 = base.path().join("loop2");
        std::os::unix::fs::symlink(&loop2, &loop1).expect("loop1");
        std::os::unix::fs::symlink(&loop1, &loop2).expect("loop2");
        assert!(matches!(
            ensure_private_directory(&loop1.join("priv/broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));
        // Multi-level missing directory creation under a safe ancestor creates every level with 0o700.
        let deep_new = base.path().join("nested_a/nested_b/broker.sock");
        ensure_private_directory(&deep_new.to_string_lossy()).expect("create nested 0o700 dirs");
        assert_eq!(
            std::fs::symlink_metadata(base.path().join("nested_a")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(base.path().join("nested_a/nested_b")).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Root `/` cannot host a private socket directly.
        assert!(matches!(ensure_private_directory("/broker.sock"), Err(OsError::UnsafePath(_))));
        // Non-NotFound metadata errors (e.g. ENAMETOOLONG) fail at inspection rather than attempting mkdir.
        let overlong = base.path().join("a".repeat(300)).join("broker.sock");
        assert!(matches!(
            ensure_private_directory(&overlong.to_string_lossy()),
            Err(OsError::Io { context: "inspecting socket directory", .. })
        ));
        std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o1777)).expect("chmod sticky");
        ensure_private_directory(&safe_child.join("broker.sock").to_string_lossy()).expect("sticky ancestor ok");
        std::fs::set_permissions(&unsafe_parent, std::fs::Permissions::from_mode(0o700)).expect("restore parent");

        // Rejects symlink directory.
        let link_dir = base.path().join("link_dir");
        std::os::unix::fs::symlink(nested.parent().expect("parent"), &link_dir).expect("symlink");
        assert!(matches!(
            ensure_private_directory(&link_dir.join("broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));

        // Rejects regular file as directory.
        let file_as_dir = base.path().join("not_a_dir");
        std::fs::write(&file_as_dir, b"x").expect("write");
        assert!(matches!(
            ensure_private_directory(&file_as_dir.join("broker.sock").to_string_lossy()),
            Err(OsError::UnsafePath(_))
        ));

        // Rejects binding over an existing regular file.
        let reg_sock = nested.parent().expect("parent").join("regular.sock");
        std::fs::write(&reg_sock, b"not a socket").expect("write");
        assert!(matches!(bind_local_listener(&reg_sock.to_string_lossy()), Err(OsError::UnsafePath(_))));

        // Exclusive lock prevents double-hold, AND `Drop` explicitly calls `LOCK_UN` so even when
        // a duplicated fd (simulating a forked child mid-exec) stays open, the lock is released!
        let hold = acquire_socket_hold(&sock_str).expect("first hold");
        assert!(matches!(acquire_socket_hold(&sock_str), Err(OsError::AlreadyHeld)));
        let dup_lock_fd = hold.lock.try_clone().expect("dup lock fd");

        // A readerless FIFO at `{socket}.lock` must fail promptly (O_NONBLOCK + is_file()) without hanging!
        let fifo_sock = nested.parent().expect("parent").join("fifo-hold.sock");
        let fifo_lock = nested.parent().expect("parent").join("fifo-hold.sock.lock");
        assert!(std::process::Command::new("mkfifo").arg(&fifo_lock).status().expect("mkfifo").success());
        assert!(acquire_socket_hold(&fifo_sock.to_string_lossy()).is_err());

        let listener = bind_local_listener(&sock_str).expect("bind listener");
        // Verify `UmaskGuard::drop` restored the process umask (not left stuck at 0o077).
        {
            let _lock = UMASK_LOCK.lock().expect("umask lock");
            // SAFETY: probe current umask and restore immediately under `UMASK_LOCK`.
            let current_umask = unsafe {
                let cur = libc::umask(0o022);
                libc::umask(cur);
                cur
            };
            assert_ne!(current_umask, 0o077, "UmaskGuard::drop must restore previous umask");
        }
        let sock_meta = std::fs::symlink_metadata(&nested).expect("socket meta");
        assert_eq!(sock_meta.permissions().mode() & 0o777, 0o600, "socket must be 0o600 owner-only");
        let lfd = listener_fd(&listener).as_raw_fd();
        assert!(lfd > 2, "listener fd must be > 2");

        // Verify `O_NONBLOCK` flag directly via fcntl BEFORE calling accept() so a broken
        // `set_listener_nonblocking` fails immediately instead of hanging.
        set_listener_nonblocking(&listener, true).expect("nonblocking accept");
        // SAFETY: `F_GETFL` on open listener fd.
        assert_ne!(unsafe { libc::fcntl(lfd, libc::F_GETFL) } & libc::O_NONBLOCK, 0);
        assert_eq!(listener.accept().expect_err("would block").kind(), io::ErrorKind::WouldBlock);
        set_listener_nonblocking(&listener, false).expect("blocking accept");
        // SAFETY: `F_GETFL` on open listener fd.
        assert_eq!(unsafe { libc::fcntl(lfd, libc::F_GETFL) } & libc::O_NONBLOCK, 0);

        let connect_path = sock_str.clone();
        let client_handle = std::thread::spawn(move || connect_local_stream(&connect_path).expect("connect"));
        let mut server = listener.accept().expect("accept");
        let mut client = client_handle.join().expect("join");

        assert!(verify_peer_is_current_user(&server).expect("peer check server"));
        assert!(verify_peer_is_current_user(&client).expect("peer check client"));
        let sfd = stream_fd(&server).as_raw_fd();
        assert!(sfd > 2, "stream fd must be > 2");
        let cfd = stream_fd(&client).as_raw_fd();
        assert!(cfd > 2 && cfd != sfd);

        // Vectored write + read roundtrip.
        let bufs = [IoSlice::new(b"apack-"), IoSlice::new(b"v2")];
        assert_eq!(write_vectored_some(&mut server, &bufs).expect("writev"), 8);
        let mut got = [0u8; 8];
        client.read_exact(&mut got).expect("read");
        assert_eq!(&got, b"apack-v2");

        // Verify `O_NONBLOCK` flag directly via fcntl BEFORE calling read().
        set_stream_nonblocking(&client, true).expect("nonblocking stream");
        // SAFETY: `F_GETFL` on open client fd.
        assert_ne!(unsafe { libc::fcntl(cfd, libc::F_GETFL) } & libc::O_NONBLOCK, 0);
        let mut extra = [0u8; 4];
        assert_eq!(client.read(&mut extra).expect_err("would block").kind(), io::ErrorKind::WouldBlock);

        // `let_go` shuts down `server` so `client` immediately observes EOF even while `server` is alive.
        let mut called = false;
        assert!(let_go(&server, || called = true));
        assert!(called);
        assert_eq!(client.read(&mut extra).expect("eof after hang_up"), 0);

        // Dropping `hold` while `dup_lock_fd` is still open must release the flock via `LOCK_UN`.
        drop(hold);
        let _reacquired = acquire_socket_hold(&sock_str).expect("reacquire after explicit LOCK_UN");
        let _ = dup_lock_fd.as_raw_fd();
    }

    #[cfg(unix)]
    #[test]
    fn unix_shutdown_signals_guard_catches_sigterm_sigint_and_reinstalls_after_drop() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        // Pure read-outcome classifier covers Wake / Retry (EINTR) / Stop (EOF & fatal) without stalling.
        const { assert!(unix_signals::INVALID_FD < 0) };
        assert_eq!(unix_signals::classify_signal_read(1, io::ErrorKind::Other), unix_signals::SignalReadAction::Wake);
        assert_eq!(
            unix_signals::classify_signal_read(0, io::ErrorKind::Interrupted),
            unix_signals::SignalReadAction::Stop
        );
        assert_eq!(
            unix_signals::classify_signal_read(-1, io::ErrorKind::Interrupted),
            unix_signals::SignalReadAction::Retry
        );
        assert_eq!(unix_signals::classify_signal_read(-1, io::ErrorKind::Other), unix_signals::SignalReadAction::Stop);

        let flag = Arc::new(AtomicBool::new(false));
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_cb = Arc::clone(&wakes);
        let guard = install_shutdown_signals(Arc::clone(&flag), move || {
            wakes_cb.fetch_add(1, Ordering::AcqRel);
        })
        .expect("install shutdown signals");

        // Verify pipe write fd carries both FD_CLOEXEC and O_NONBLOCK.
        let wr = guard.write_fd();
        // SAFETY: querying flags on open owned pipe descriptor.
        assert_ne!(unsafe { libc::fcntl(wr, libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        // SAFETY: querying status flags on open owned pipe descriptor.
        assert_ne!(unsafe { libc::fcntl(wr, libc::F_GETFL) } & libc::O_NONBLOCK, 0);

        // Duplicate install while guard is active fails with AlreadyExists.
        let dup = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {});
        assert_eq!(dup.err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));

        // Raising SIGTERM flips flag and fires wake.
        // SAFETY: sending SIGTERM to self while our async-signal-safe handler is installed.
        assert_eq!(unsafe { libc::raise(libc::SIGTERM) }, 0);
        let start = std::time::Instant::now();
        while (!flag.load(Ordering::Acquire) || wakes.load(Ordering::Acquire) < 1)
            && start.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(flag.load(Ordering::Acquire), "SIGTERM must set shutdown flag");
        let after_term = wakes.load(Ordering::Acquire);
        assert!(after_term >= 1);

        // Raising SIGINT also wakes cleanly.
        flag.store(false, Ordering::Release);
        // SAFETY: sending SIGINT to self while our async-signal-safe handler is installed.
        assert_eq!(unsafe { libc::raise(libc::SIGINT) }, 0);
        let start2 = std::time::Instant::now();
        while (!flag.load(Ordering::Acquire) || wakes.load(Ordering::Acquire) <= after_term)
            && start2.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(flag.load(Ordering::Acquire), "SIGINT must set shutdown flag");
        assert!(wakes.load(Ordering::Acquire) > after_term);

        // Verify `wait_for_signal_handlers` waits until an in-flight handler decrements the counter to 0,
        // and returns `false` cleanly on timeout rather than spinning forever.
        let stuck = AtomicUsize::new(1);
        assert!(!unix_signals::wait_for_signal_handlers(&stuck, Duration::from_millis(5)));
        let idle = AtomicUsize::new(0);
        assert!(unix_signals::wait_for_signal_handlers(&idle, Duration::from_millis(50)));
        let in_flight = Arc::new(AtomicUsize::new(1));
        let releaser = Arc::clone(&in_flight);
        let t_rel = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(10));
            releaser.fetch_sub(1, Ordering::Release);
        });
        assert!(unix_signals::wait_for_signal_handlers(&in_flight, Duration::from_secs(1)));
        assert_eq!(in_flight.load(Ordering::Acquire), 0);
        t_rel.join().expect("join releaser");

        // Dropping guard restores handlers and releases the global slot so reinstall succeeds.
        drop(guard);
        let guard2 = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {})
            .expect("reinstall after drop must succeed");
        drop(guard2);
    }

    /// The terminal a broker runs in going away is a shutdown, except for a broker that ignores it (one
    /// started detached, or by `nohup`).
    #[cfg(unix)]
    #[test]
    fn a_hang_up_is_a_shutdown_signal_unless_it_is_ignored() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        /// What this process does on `signal`
        fn action(signal: libc::c_int) -> libc::sighandler_t {
            // SAFETY: zero-initialized `libc::sigaction` is storage for `sigaction` to fill in.
            let mut now: libc::sigaction = unsafe { std::mem::zeroed() };
            // SAFETY: without a new action, `sigaction` only writes the current one to `now`.
            assert_eq!(unsafe { libc::sigaction(signal, std::ptr::null(), &mut now) }, 0);
            now.sa_sigaction
        }
        let set_hang_up = |action| {
            // SAFETY: `SIG_DFL` and `SIG_IGN` install no handler, and `SIGHUP` is a valid signal number.
            assert_ne!(unsafe { libc::signal(libc::SIGHUP, action) }, libc::SIG_ERR);
        };
        let before = action(libc::SIGHUP);

        set_hang_up(libc::SIG_DFL);
        let (int, term) = (action(libc::SIGINT), action(libc::SIGTERM));
        let flag = Arc::new(AtomicBool::new(false));
        let guard = install_shutdown_signals(Arc::clone(&flag), || {}).expect("install");
        // SAFETY: the handler `install_shutdown_signals` installed is async-signal-safe.
        assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !flag.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < deadline, "SIGHUP must set the shutdown flag");
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(guard);
        assert_eq!([action(libc::SIGHUP), action(libc::SIGINT), action(libc::SIGTERM)], [libc::SIG_DFL, int, term]);

        set_hang_up(libc::SIG_IGN);
        let guard = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {}).expect("install");
        assert_eq!(action(libc::SIGHUP), libc::SIG_IGN);
        assert_ne!(action(libc::SIGTERM), term, "the others are handled all the same");
        drop(guard);
        assert_eq!(action(libc::SIGHUP), libc::SIG_IGN);
        set_hang_up(before);
    }

    /// The socket's directory can be deleted under a running broker and made again by the next one.
    #[cfg(unix)]
    #[test]
    fn a_broker_removes_only_its_own_socket_and_notices_a_replaced_lock_file() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().join("p");
        let socket = dir.join("broker.sock");
        let name = socket.to_string_lossy().into_owned();

        ensure_private_directory(&name).expect("private directory");
        let own = bind_local_listener(&name).expect("bind");
        assert!(socket.exists());
        drop(own);
        assert!(!socket.exists(), "a listener's socket goes with it");

        let older = bind_local_listener(&name).expect("bind");
        std::fs::remove_dir_all(&dir).expect("delete the directory");
        ensure_private_directory(&name).expect("private directory");
        let newer = bind_local_listener(&name).expect("bind");
        drop(older);
        connect_local_stream(&name).expect("the newer broker is still there to be reached");
        drop(newer);
        assert!(!socket.exists());

        let lock_path = dir.join("broker.sock.lock");
        let lock = std::fs::File::create(&lock_path).expect("create");
        assert!(is_at_path(&lock, &lock_path).expect("inspect"));
        std::fs::remove_file(&lock_path).expect("remove");
        assert!(!is_at_path(&lock, &lock_path).expect("inspect"), "removed");
        let _new = std::fs::File::create(&lock_path).expect("create again");
        assert!(!is_at_path(&lock, &lock_path).expect("inspect"), "and made again, as another file");
        // Only a path that is not there is no file: one that cannot be looked at is an error.
        assert!(is_at_path(&lock, &lock_path.join("below a file")).is_err());
    }

    #[test]
    fn detached_command_and_take_secret_env_helpers() {
        const SECRET_VAR: &str = "APACK_TEST_PR6_SECRET_HELPER";
        const BAD_UTF8_SECRET_VAR: &str = "APACK_TEST_L3_NON_UTF8_SECRET";
        const ISOLATED_CHILD_ENV: &str = "APACK_TEST_PR6_DETACHED_CHILD";
        if std::env::var_os(ISOLATED_CHILD_ENV).is_some() {
            // SAFETY: child runs with `--test-threads=1` on the main thread (single-threaded).
            let taken = unsafe { take_secret_env_at_startup(SECRET_VAR) };
            assert_eq!(taken.as_deref(), Some(std::ffi::OsStr::new("top-secret-42")));
            assert!(std::env::var_os(SECRET_VAR).is_none());
            // SAFETY: still single-threaded inside `--test-threads=1` child.
            assert_eq!(unsafe { take_secret_env_at_startup(SECRET_VAR) }, None);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                // What the kernel shows this user's other programs of the environment it was started with.
                #[cfg(target_os = "linux")]
                let shown = std::fs::read("/proc/self/environ").expect("read environ");
                #[cfg(target_os = "macos")]
                let shown = std::process::Command::new("/bin/ps")
                    .args(["eww", "-o", "command=", "-p", &std::process::id().to_string()])
                    .output()
                    .expect("run ps")
                    .stdout;
                let shown = String::from_utf8_lossy(&shown);
                assert!(shown.contains(ISOLATED_CHILD_ENV), "the environment is there to be read: {shown}");
                assert!(!shown.contains("top-secret-42"), "the secret is still there: {shown}");
            }
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStrExt;
                // L3: non-UTF-8 secret MUST still be returned as `Some(OsString)` and stripped from `environ`.
                // SAFETY: still single-threaded inside `--test-threads=1` child.
                let bad = unsafe { take_secret_env_at_startup(BAD_UTF8_SECRET_VAR) };
                assert_eq!(bad.as_deref(), Some(std::ffi::OsStr::from_bytes(b"\xff\xfe")));
                assert!(std::env::var_os(BAD_UTF8_SECRET_VAR).is_none());
            }
            #[cfg(windows)]
            {
                use std::os::windows::ffi::OsStringExt;
                // L3: ill-formed UTF-16 secret MUST still be returned as `Some(OsString)` and stripped.
                // SAFETY: still single-threaded inside `--test-threads=1` child.
                let bad = unsafe { take_secret_env_at_startup(BAD_UTF8_SECRET_VAR) };
                assert_eq!(bad, Some(std::ffi::OsString::from_wide(&[0xD800])));
                assert!(std::env::var_os(BAD_UTF8_SECRET_VAR).is_none());
            }
            #[cfg(unix)]
            {
                use std::io::Write as _;
                // Supervised mode (`redirect_stderr = false`) must ignore SIGHUP while keeping stderr wired.
                prepare_detached_daemon(false);
                let _ = std::io::stderr().write_all(b"SUPERVISED_STDERR_KEPT\n");
                // SAFETY: raising SIGHUP to self verifies `prepare_detached_daemon` installed SIG_IGN.
                assert_eq!(unsafe { libc::raise(libc::SIGHUP) }, 0);
                // Detached proxy-autostart mode (`redirect_stderr = true`) redirects stderr to /dev/null.
                prepare_detached_daemon(true);
                let _ = std::io::stderr().write_all(b"POST_DETACH_MUST_GO_TO_DEVNULL\n");
                // Closing fd 2 and re-running `prepare_detached_daemon(true)` must leave fd 2 open at
                // `/dev/null` instead of closing it again via a dropped `File`.
                // SAFETY: isolated single-threaded child process testing fd 2 reopen behavior.
                unsafe { libc::close(libc::STDERR_FILENO) };
                prepare_detached_daemon(true);
                // SAFETY: `fcntl(F_GETFD)` queries whether fd 2 is open without mutating state.
                assert!(unsafe { libc::fcntl(libc::STDERR_FILENO, libc::F_GETFD) } >= 0);
            }
            return;
        }

        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "transport::tests::detached_command_and_take_secret_env_helpers",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(ISOLATED_CHILD_ENV, "1")
        .env(SECRET_VAR, "top-secret-42");
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            cmd.env(BAD_UTF8_SECRET_VAR, std::ffi::OsStr::from_bytes(b"\xff\xfe"));
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStringExt;
            cmd.env(BAD_UTF8_SECRET_VAR, std::ffi::OsString::from_wide(&[0xD800]));
        }
        let child_out = cmd
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .output()
            .expect("spawn isolated helper child");
        assert!(
            child_out.status.success(),
            "isolated child failed: status={:?} stderr={}",
            child_out.status,
            String::from_utf8_lossy(&child_out.stderr)
        );
        #[cfg(unix)]
        {
            assert_eq!(
                String::from_utf8_lossy(&child_out.stderr),
                "SUPERVISED_STDERR_KEPT\n",
                "prepare_detached_daemon(false) must keep stderr and prepare_detached_daemon(true) must redirect it"
            );
            assert!(is_fd_exhaustion_error(&io::Error::from_raw_os_error(libc::EMFILE)));
            assert!(is_fd_exhaustion_error(&io::Error::from_raw_os_error(libc::ENFILE)));
            assert!(!is_fd_exhaustion_error(&io::Error::from_raw_os_error(libc::EAGAIN)));
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.args(["-c", "ps -o pgid= -p $$"]).stdout(std::process::Stdio::piped());
            configure_detached_command(&mut cmd);
            let child = cmd.spawn().expect("spawn detached sh");
            let pid = child.id().to_string();
            let out = child.wait_with_output().expect("wait detached sh");
            assert!(out.status.success());
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                pid,
                "configure_detached_command must create a new POSIX session via setsid()"
            );

            // Exercise `DetachedCommand` & `DetachedChild` (`arg`, `args`, `current_dir`, `env`,
            // `env_remove`, `env_clear`, `capture_stderr`, `take_stderr`, `try_wait`, `wait`, `kill`).
            let rel_err = spawn_detached(&DetachedCommand::new("sh")).err().expect("relative program must fail");
            assert_eq!(rel_err.kind(), io::ErrorKind::InvalidInput);

            let mut msg_cmd = DetachedCommand::new("/bin/sh");
            msg_cmd
                .arg("-c")
                .args([r#"printf '%s|%s|%s\n' "$APACK_DET_KEEP" "${APACK_DET_DROP:-gone}" "$(pwd -P)" >&2; exit 7"#])
                .current_dir(std::env::temp_dir())
                .env("APACK_DET_KEEP", "ok")
                .env("APACK_DET_DROP", "temp")
                .env_remove("APACK_DET_DROP")
                .capture_stderr(true);
            let mut dc = spawn_detached(&msg_cmd).expect("spawn detached stderr child");
            let mut err_reader = dc.take_stderr().expect("detached stderr pipe");
            let mut err_text = String::new();
            std::io::Read::read_to_string(&mut err_reader, &mut err_text).expect("read stderr");
            let expected_cwd = std::fs::canonicalize(std::env::temp_dir()).expect("canon temp");
            assert_eq!(err_text.trim(), format!("ok|gone|{}", expected_cwd.display()));
            let st = dc.wait().expect("wait detached");
            assert_eq!(st.code(), Some(7));
            assert_eq!(dc.try_wait().expect("try_wait after exit").and_then(|s| s.code()), Some(7));

            // `env_clear()` must wipe inherited environment variables on Unix (matching Windows).
            assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some(), "cargo test sets CARGO_MANIFEST_DIR");
            let mut cleared = DetachedCommand::new("/bin/sh");
            cleared
                .env("APACK_CLEARED_BEFORE", "stale")
                .env_clear()
                .env("APACK_CLEARED_AFTER", "fresh")
                .args([
                    "-c",
                    r#"printf '%s|%s|%s\n' "${CARGO_MANIFEST_DIR:-no_parent}" "${APACK_CLEARED_BEFORE:-gone}" "$APACK_CLEARED_AFTER" >&2"#,
                ])
                .capture_stderr(true);
            let mut dc_clear = spawn_detached(&cleared).expect("spawn env_clear child");
            let mut clear_err = String::new();
            std::io::Read::read_to_string(&mut dc_clear.take_stderr().expect("stderr"), &mut clear_err).unwrap();
            assert_eq!(clear_err.trim(), "no_parent|gone|fresh");
            assert!(dc_clear.wait().expect("wait env_clear").success());

            let mut sleep_cmd = DetachedCommand::new("/bin/sh");
            sleep_cmd.args(["-c", "sleep 30"]).capture_stderr(false);
            let mut sleeper = spawn_detached(&sleep_cmd).expect("spawn detached sleeper");
            assert!(sleeper.take_stderr().is_none(), "capture_stderr(false) must not open a stderr pipe");
            assert!(sleeper.try_wait().expect("try_wait running").is_none());
            sleeper.kill().expect("kill detached sleeper");
            let killed_status = sleeper.wait().expect("wait killed sleeper");
            assert!(!killed_status.success());

            // Exercise `DetachedChild::detach_and_reap` directly inside `apack-os` so it reaps the
            // child process without leaving a zombie (`NotChild` once reaped).
            let reap_child = std::process::Command::new("/bin/sh")
                .args(["-c", "exit 0"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .expect("spawn child to reap");
            let reap_pid = reap_child.id();
            DetachedChild::from(reap_child).detach_and_reap();
            let reap_deadline = std::time::Instant::now() + Duration::from_secs(2);
            loop {
                if crate::signal::probe_child_exit_unreaped(reap_pid) == crate::signal::ChildExitProbe::NotChild {
                    break;
                }
                assert!(
                    std::time::Instant::now() < reap_deadline,
                    "DetachedChild::detach_and_reap must reap exited child {reap_pid}"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }
}
