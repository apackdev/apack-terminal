//! Async-signal-safe Unix PTY open and child spawn.
//!
//! Replaces `portable-pty`'s Unix `openpty` + `spawn_command` path, whose `pre_exec` called
//! `close_random_fds()` (`std::fs::read_dir("/dev/fd")` + `Vec`/`OsString`/`String` heap
//! allocations post-`fork` in a multi-threaded broker, followed by closing `std::process::Command`'s
//! internal `O_CLOEXEC` exec-error pipe) and whose `openpty()` set `FD_CLOEXEC` non-atomically.
//!
//! Here:
//! 1. Both master (`/dev/ptmx`) and slave PTY descriptors are opened atomically with `O_CLOEXEC`.
//! 2. Default shell and working-directory resolution preserve `portable-pty` / `conpty_windows`
//!    parity (effective `SHELL` -> `passwd` -> `/bin/sh`; `cwd` -> effective `HOME` -> `passwd` -> `/`),
//!    except that a command runs in the `cwd` it was asked for in, or not at all.
//! 3. `CommandExt::pre_exec` executes only system calls that are safe in the forked child of a threaded
//!    process (`signal`, `sigemptyset`, `sigprocmask`, `setsid`, `ioctl(TIOCSCTTY)`, and those of
//!    [`ChildDescriptors::apply`]) with zero heap allocations. The broker's descriptors are marked
//!    close-on-exec there rather than closed, `std`'s exec-error pipe among them, so `execve` failures
//!    propagate faithfully as `Err(OsError::Io { .. })`.

use std::cell::LazyCell;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use portable_pty::{Child, ChildKiller, ExitStatus, MasterPty, PtySize};

use crate::OsError;
use crate::descriptors::ChildDescriptors;
use crate::pty::{DEFAULT_TERM, MARKS_KEY_ENV, PtyMaster, PtySpawnConfig, SpawnedPty, set_fd_nonblocking, to_pty_size};
use crate::signal::signal_name;
use crate::tree::TreeGuard;

/// Flags for opening Unix PTY master (`/dev/ptmx`) and slave descriptors atomically with `O_CLOEXEC`.
const PTY_OPEN_FLAGS: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;

/// Serializes calls to non-reentrant POSIX `ptsname(3)` while copying the slave path into owned memory.
static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

/// Held while a shell is started. macOS has no call that opens a pipe and marks it close-on-exec at once, so
/// a child another shard forked between the two would have this spawn's exec-error pipe open, and `std` reads
/// that pipe until every copy of it is closed.
#[cfg(target_vendor = "apple")]
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Largest buffer a passwd entry is read into.
const PASSWD_BUF_MAX: usize = 1024 * 1024;

#[inline]
fn check_non_negative_fd(raw: RawFd) -> io::Result<RawFd> {
    if raw < 0 { Err(io::Error::last_os_error()) } else { Ok(raw) }
}

#[inline]
fn check_syscall_non_negative(rc: libc::c_int) -> io::Result<()> {
    if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

#[inline]
fn positive_pid(pid: libc::pid_t) -> Option<libc::pid_t> {
    (pid > 0).then_some(pid)
}

fn classify_eio_read(res: io::Result<usize>) -> io::Result<usize> {
    match res {
        Err(ref err) if err.raw_os_error() == Some(libc::EIO) => Ok(0),
        other => other,
    }
}

/// Opens a Unix PTY master/slave pair atomically with `O_CLOEXEC`, for UTF-8 input, and applies
/// `initial_size`.
fn open_pty_pair(initial_size: PtySize) -> Result<(OwnedFd, OwnedFd, PathBuf), OsError> {
    // SAFETY: `c"/dev/ptmx"` is a static NUL-terminated path; `O_CLOEXEC` avoids any fd-leak window.
    let master_raw = check_non_negative_fd(unsafe { libc::open(c"/dev/ptmx".as_ptr(), PTY_OPEN_FLAGS) })
        .map_err(|err| OsError::io("opening /dev/ptmx", err))?;
    // SAFETY: `master_raw >= 0` is a freshly opened owned file descriptor.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    // SAFETY: `master` is a live PTY master descriptor.
    check_syscall_non_negative(unsafe { libc::grantpt(master.as_raw_fd()) })
        .map_err(|err| OsError::io("grantpt", err))?;
    // SAFETY: `master` is a live PTY master descriptor.
    check_syscall_non_negative(unsafe { libc::unlockpt(master.as_raw_fd()) })
        .map_err(|err| OsError::io("unlockpt", err))?;

    let slave_cstr = pts_slave_name(master.as_raw_fd())?;
    let tty_name = PathBuf::from(OsStr::from_bytes(slave_cstr.as_bytes()));

    // SAFETY: `slave_cstr` is a valid NUL-terminated path returned by `ptsname(3)`.
    let slave_raw = check_non_negative_fd(unsafe { libc::open(slave_cstr.as_ptr(), PTY_OPEN_FLAGS) })
        .map_err(|err| OsError::io("opening pty slave", err))?;
    // SAFETY: `slave_raw >= 0` is a freshly opened owned file descriptor.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    set_utf8_input(slave.as_raw_fd()).map_err(|err| OsError::io("setting pty line editing to UTF-8", err))?;
    apply_winsize(master.as_raw_fd(), initial_size).map_err(|err| OsError::io("setting initial pty size", err))?;

    Ok((master, slave, tty_name))
}

fn pts_slave_name(master_fd: RawFd) -> Result<CString, OsError> {
    let _guard = PTSNAME_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: `PTSNAME_LOCK` serializes calls to non-reentrant `ptsname(3)` while we copy the result.
    let ptr = unsafe { libc::ptsname(master_fd) };
    if ptr.is_null() {
        return Err(OsError::io("ptsname", io::Error::last_os_error()));
    }
    // SAFETY: Non-null `ptsname(3)` returns a NUL-terminated static buffer valid until the next call
    // (which cannot occur while `_guard` is held).
    let cstr = unsafe { CStr::from_ptr(ptr) };
    Ok(cstr.to_owned())
}

/// Has the kernel's line editing, which a program reading whole lines relies on, erase a whole UTF-8
/// character at a Backspace rather than its last byte.
fn set_utf8_input(slave_fd: RawFd) -> io::Result<()> {
    // SAFETY: `libc::termios` is a plain C struct, for `tcgetattr` to fill in.
    let mut attrs: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `slave_fd` is a live terminal descriptor and `attrs` is writable `termios` storage.
    check_syscall_non_negative(unsafe { libc::tcgetattr(slave_fd, &mut attrs) })?;
    attrs.c_iflag |= libc::IUTF8;
    // SAFETY: `slave_fd` is a live terminal descriptor and `attrs` is an initialized `termios`.
    check_syscall_non_negative(unsafe { libc::tcsetattr(slave_fd, libc::TCSANOW, &attrs) })
}

fn apply_winsize(fd: RawFd, size: PtySize) -> io::Result<()> {
    let ws = libc::winsize {
        ws_row: size.rows,
        ws_col: size.cols,
        ws_xpixel: size.pixel_width,
        ws_ypixel: size.pixel_height,
    };
    // SAFETY: `fd` is a live PTY descriptor and `&ws` points to an initialized `libc::winsize`.
    check_syscall_non_negative(unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) })
}

fn query_winsize(fd: RawFd) -> io::Result<PtySize> {
    let mut ws = libc::winsize { ws_row: 0, ws_col: 0, ws_xpixel: 0, ws_ypixel: 0 };
    // SAFETY: `fd` is a live PTY descriptor and `&mut ws` points to writable `libc::winsize` storage.
    check_syscall_non_negative(unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) })?;
    Ok(PtySize { rows: ws.ws_row, cols: ws.ws_col, pixel_width: ws.ws_xpixel, pixel_height: ws.ws_ypixel })
}

/// Computes the effective value of `name` after applying `config.env` and `config.unset` over `ambient`.
fn effective_env_var(name: &str, ambient: Option<&str>, config: &PtySpawnConfig) -> Option<String> {
    let mut val = ambient.map(str::to_owned);
    for (k, v) in &config.env {
        if k == name {
            val = Some(v.clone());
        }
    }
    if config.unset.iter().any(|u| u == name) {
        val = None;
    }
    val
}

fn is_executable_file(path: &str) -> bool {
    if path.is_empty() || Path::new(path).is_dir() {
        return false;
    }
    let Ok(cstr) = CString::new(path) else {
        return false;
    };
    // SAFETY: `cstr` is a valid NUL-terminated path passed to read-only `access(X_OK)`.
    unsafe { libc::access(cstr.as_ptr(), libc::X_OK) == 0 }
}

/// Returns `(pw_dir, pw_shell)` for the current effective UID via reentrant `getpwuid_r`.
fn passwd_home_and_shell() -> Option<(String, String)> {
    // SAFETY: `geteuid` takes no arguments and cannot fail.
    passwd_home_and_shell_for(unsafe { libc::geteuid() })
}

fn passwd_home_and_shell_for(uid: libc::uid_t) -> Option<(String, String)> {
    // SAFETY: `libc::passwd` is a plain C struct safe to zero-initialize before `getpwuid_r`.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // `pwd`'s strings are in `_buf`, which has to outlive the reads below.
    let _buf = with_growing_buffer(|buf| {
        // SAFETY: `pwd`, `buf`, and `result` are live writable buffers for `getpwuid_r`.
        unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast::<libc::c_char>(), buf.len(), &mut result) }
    })?;
    if result.is_null() {
        return None;
    }
    let dir = if pwd.pw_dir.is_null() {
        String::new()
    } else {
        // SAFETY: Non-null `pwd.pw_dir` points to a NUL-terminated string inside `_buf`.
        unsafe { CStr::from_ptr(pwd.pw_dir) }.to_string_lossy().into_owned()
    };
    let shell = if pwd.pw_shell.is_null() {
        String::new()
    } else {
        // SAFETY: Non-null `pwd.pw_shell` points to a NUL-terminated string inside `_buf`.
        unsafe { CStr::from_ptr(pwd.pw_shell) }.to_string_lossy().into_owned()
    };
    Some((dir, shell))
}

/// Calls `lookup`, one of the C library's `get*_r` functions, with a buffer that doubles for as long as it
/// answers that the entry does not fit (`ERANGE`), up to [`PASSWD_BUF_MAX`]. Returns the buffer it filled,
/// or `None` if it failed.
fn with_growing_buffer(mut lookup: impl FnMut(&mut [u8]) -> libc::c_int) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 4096];
    loop {
        match lookup(&mut buf) {
            0 => return Some(buf),
            libc::EINTR => {}
            libc::ERANGE if buf.len() < PASSWD_BUF_MAX => buf = vec![0u8; buf.len() * 2],
            _ => return None,
        }
    }
}

/// `pw_shell` is asked only when `effective_shell` does not settle it: a directory service can be slow.
fn choose_default_shell(
    effective_shell: Option<&str>,
    pw_shell: impl FnOnce() -> Option<String>,
    is_exec: impl Fn(&str) -> bool,
) -> String {
    let usable = |shell: &String| !shell.is_empty() && is_exec(shell);
    effective_shell
        .map(str::to_owned)
        .filter(usable)
        .or_else(|| pw_shell().filter(usable))
        .unwrap_or_else(|| String::from("/bin/sh"))
}

/// `pw_dir` is asked only when neither `cwd` nor `effective_home` settles it, as in [`choose_default_shell`].
fn choose_working_dir(
    cwd: Option<&str>,
    effective_home: Option<&str>,
    pw_dir: impl FnOnce() -> Option<String>,
    is_dir: impl Fn(&str) -> bool,
) -> PathBuf {
    let usable = |dir: &String| !dir.is_empty() && is_dir(dir);
    cwd.map(str::to_owned)
        .filter(usable)
        .or_else(|| effective_home.map(str::to_owned).filter(usable))
        .or_else(|| pw_dir().filter(usable))
        .map_or_else(|| PathBuf::from("/"), PathBuf::from)
}

/// Builds a `std::process::Command` matching `portable-pty` / `conpty_windows` shell, env, and CWD rules.
fn build_unix_command(config: &PtySpawnConfig) -> Result<Command, OsError> {
    let ambient_shell = std::env::var("SHELL").ok();
    let ambient_home = std::env::var("HOME").ok();
    let effective_shell = effective_env_var("SHELL", ambient_shell.as_deref(), config);
    let effective_home = effective_env_var("HOME", ambient_home.as_deref(), config);
    let passwd = LazyCell::new(passwd_home_and_shell);
    let pw_dir = || passwd.as_ref().map(|(dir, _)| dir.clone());
    let pw_shell = || passwd.as_ref().map(|(_, shell)| shell.clone());
    let default_shell =
        LazyCell::new(|| choose_default_shell(effective_shell.as_deref(), pw_shell, is_executable_file));

    let mut cmd = match &config.shell {
        Some(program) => {
            let mut cmd = Command::new(program);
            cmd.args(&config.args);
            cmd
        }
        None if config.args.is_empty() => {
            let shell = default_shell.as_str();
            let mut cmd = Command::new(shell);
            let basename = shell.rsplit('/').next().unwrap_or(shell);
            cmd.arg0(format!("-{basename}"));
            cmd
        }
        None => {
            return Err(OsError::InvalidTarget(String::from("PTY spawn args require an explicit shell/program path")));
        }
    };

    cmd.env("TERM", DEFAULT_TERM);
    // Preserve `portable-pty` parity: ensure child has `SHELL` set unless explicitly overridden or unset.
    if effective_shell.as_deref().is_none_or(str::is_empty) {
        cmd.env("SHELL", default_shell.as_str());
    }
    // Strip any inherited marks key before applying explicit caller env so unkeyed sessions never
    // accidentally inherit the broker's or a parent shell's key.
    cmd.env_remove(MARKS_KEY_ENV);
    for (name, value) in &config.env {
        cmd.env(name, value);
    }
    for name in &config.unset {
        cmd.env_remove(name);
    }

    cmd.current_dir(match (&config.shell, &config.cwd) {
        // `spawn_pty` has seen that it is there. Should it have gone since, the child cannot enter it, and
        // the spawn fails.
        (Some(_), Some(dir)) => PathBuf::from(dir),
        _ => {
            choose_working_dir(config.cwd.as_deref(), effective_home.as_deref(), pw_dir, |dir| Path::new(dir).is_dir())
        }
    });
    Ok(cmd)
}

/// The file `cmd` runs: its program as a path, from the directory it is started in, or else the first
/// executable of that name in its `PATH`.
#[cfg(any(target_vendor = "apple", test))]
fn program_file(cmd: &Command) -> Option<PathBuf> {
    let program = Path::new(cmd.get_program());
    let start = cmd.get_current_dir().unwrap_or(Path::new("/"));
    if program.as_os_str().as_bytes().contains(&b'/') {
        return Some(start.join(program));
    }
    let own_path = cmd.get_envs().find(|(name, _)| *name == "PATH");
    let path = own_path.map_or_else(|| std::env::var_os("PATH"), |(_, value)| value.map(ToOwned::to_owned))?;
    std::env::split_paths(&path)
        .map(|dir| start.join(dir).join(program))
        .find(|file| file.to_str().is_some_and(is_executable_file))
}

/// Opens the file `cmd` runs, if it can be. If it is on a network mount that has gone away this waits for the
/// mount, as starting the program would do holding [`SPAWN_LOCK`], with every other shell waiting for that.
#[cfg(any(target_vendor = "apple", test))]
fn open_program_file(cmd: &Command) -> Option<File> {
    File::open(program_file(cmd).filter(|file| file.is_file())?).ok()
}

/// Spawns a Unix PTY child with atomic `O_CLOEXEC` PTY descriptors and a strictly POSIX
/// async-signal-safe `pre_exec` closure.
pub(crate) fn spawn(config: &PtySpawnConfig) -> Result<SpawnedPty, OsError> {
    let mut cmd = build_unix_command(config)?;
    let (master_fd, slave_fd, tty_name) = open_pty_pair(to_pty_size(config.size, config.cell_px))?;

    let stdin_fd = slave_fd.try_clone().map_err(|err| OsError::io("cloning pty slave stdin", err))?;
    let stdout_fd = slave_fd.try_clone().map_err(|err| OsError::io("cloning pty slave stdout", err))?;
    cmd.stdin(Stdio::from(stdin_fd)).stdout(Stdio::from(stdout_fd)).stderr(Stdio::from(slave_fd));

    let descriptors = ChildDescriptors::prepare().map_err(|err| OsError::io("reading the descriptor limit", err))?;
    // SAFETY: Every call inside `pre_exec` (`signal`, `sigemptyset`, `sigprocmask`, `setsid`,
    // `ioctl(TIOCSCTTY)`, and `close_range`, `fcntl` and `setrlimit` in `ChildDescriptors::apply`) is a bare
    // system call that performs zero heap allocations or lock acquisitions. `std`'s internal exec-error pipe
    // is left open until `execve` closes it.
    unsafe {
        cmd.pre_exec(move || {
            for signo in
                [libc::SIGCHLD, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT, libc::SIGTERM, libc::SIGALRM, libc::SIGPIPE]
            {
                libc::signal(signo, libc::SIG_DFL);
            }
            let mut empty_set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut empty_set);
            libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut());

            check_syscall_non_negative(libc::setsid())?;
            #[allow(clippy::cast_lossless)]
            check_syscall_non_negative(libc::ioctl(0, libc::TIOCSCTTY as _, 0))?;
            descriptors.apply()
        });
    }

    #[cfg(target_vendor = "apple")]
    drop(open_program_file(&cmd));
    let spawned = {
        #[cfg(target_vendor = "apple")]
        let _alone = SPAWN_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        cmd.spawn()
    };
    let mut child = spawned.map_err(|err| OsError::io("spawning shell", err))?;
    child.stdin.take();
    child.stdout.take();
    child.stderr.take();

    let pid = child.id();
    let tree = TreeGuard::attach(pid);
    let killer = child.clone_killer();
    let raw_fd = master_fd.as_raw_fd();

    if let Err(err) = set_fd_nonblocking(master_fd.as_fd(), true) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(OsError::io("setting pty master O_NONBLOCK", err));
    }

    let master_impl = UnixMasterPty { fd: master_fd, took_writer: Mutex::new(false), tty_name: Some(tty_name) };
    let master = PtyMaster { master: Box::new(master_impl), raw_fd };

    Ok(SpawnedPty { pid, tree, master, child: Box::new(UnixChild(child)), killer })
}

/// The session leader. `portable-pty`'s own `Child` for `std`'s reports a signal as `strsignal`'s prose, which
/// is worded differently on each system.
#[derive(Debug)]
struct UnixChild(std::process::Child);

fn exit_status(status: std::process::ExitStatus) -> ExitStatus {
    match status.signal() {
        Some(number) => ExitStatus::with_signal(&signal_name(number)),
        None => status.into(),
    }
}

impl Child for UnixChild {
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Ok(self.0.try_wait()?.map(exit_status))
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        self.0.wait().map(exit_status)
    }

    fn process_id(&self) -> Option<u32> {
        Some(self.0.id())
    }
}

impl ChildKiller for UnixChild {
    fn kill(&mut self) -> io::Result<()> {
        ChildKiller::kill(&mut self.0)
    }

    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        self.0.clone_killer()
    }
}

struct UnixMasterPty {
    fd: OwnedFd,
    took_writer: Mutex<bool>,
    tty_name: Option<PathBuf>,
}

struct EioAsEofFile(File);

impl Read for EioAsEofFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        classify_eio_read(self.0.read(buf))
    }
}

impl MasterPty for UnixMasterPty {
    fn resize(&self, size: PtySize) -> anyhow::Result<()> {
        apply_winsize(self.fd.as_raw_fd(), size).map_err(anyhow::Error::from)
    }

    fn get_size(&self) -> anyhow::Result<PtySize> {
        query_winsize(self.fd.as_raw_fd()).map_err(anyhow::Error::from)
    }

    fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
        let cloned = self.fd.try_clone()?;
        Ok(Box::new(EioAsEofFile(File::from(cloned))))
    }

    fn take_writer(&self) -> anyhow::Result<Box<dyn io::Write + Send>> {
        let mut took = self.took_writer.lock().unwrap_or_else(|e| e.into_inner());
        if *took {
            anyhow::bail!("cannot take writer more than once");
        }
        *took = true;
        let cloned = self.fd.try_clone()?;
        Ok(Box::new(File::from(cloned)))
    }

    fn process_group_leader(&self) -> Option<libc::pid_t> {
        // SAFETY: `self.fd` is a live PTY master descriptor.
        positive_pid(unsafe { libc::tcgetpgrp(self.fd.as_raw_fd()) })
    }

    fn as_raw_fd(&self) -> Option<RawFd> {
        Some(self.fd.as_raw_fd())
    }

    fn tty_name(&self) -> Option<PathBuf> {
        self.tty_name.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::{NonBlockingRead, spawn_pty};
    use apack_proto::types::{CellPx, GridSize};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    /// What is opened before the spawn lock is taken is the file the child will run.
    #[test]
    fn the_program_file_is_the_one_the_child_runs() {
        let tmp = tempfile::tempdir().unwrap();
        let program = |file: &str, mode| {
            let path = tmp.path().join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "#!/bin/sh\nprintf '%s' \"$0\"\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        };
        program("first/tool", 0o644);
        let (second, here) = (program("second/tool", 0o755), program("tool", 0o755));
        let path = |dirs: &[&str]| std::env::join_paths(dirs.iter().map(|dir| tmp.path().join(dir))).unwrap();
        let command = |name: &str, path: Option<&OsStr>| {
            let mut cmd = Command::new(name);
            cmd.current_dir(tmp.path());
            match path {
                Some(path) => cmd.env("PATH", path),
                None => cmd.env_remove("PATH"),
            };
            cmd
        };
        for (name, dirs, file) in [
            (second.to_str().unwrap(), Some(path(&[])), Some(&second)),
            ("second/tool", Some(path(&[])), Some(&second)),
            ("tool", Some(path(&["none", "first", "second"])), Some(&second)),
            ("tool", Some("relative:second".into()), Some(&second)),
            ("tool", Some("".into()), Some(&here)),
            ("tool", Some(path(&["none"])), None),
            ("tool", None, None),
        ] {
            let mut cmd = command(name, dirs.as_deref());
            assert_eq!(program_file(&cmd).as_ref(), file, "{name} {dirs:?}");
            assert_eq!(open_program_file(&cmd).is_some(), file.is_some(), "{name} {dirs:?}");
            let ran = cmd.output().ok().map(|out| tmp.path().join(String::from_utf8(out.stdout).unwrap()));
            assert_eq!(ran.map(|ran| ran.canonicalize().unwrap()), file.map(|file| file.canonicalize().unwrap()));
        }
        let mut unset = Command::new("sh");
        unset.current_dir("/");
        assert!(program_file(&unset).is_some_and(|file| file.ends_with("sh")), "the broker's own PATH, if not its own");
    }

    #[test]
    fn audit14_unix_pty_helpers_and_parity() {
        // 1. Low-level syscall & EIO/PID helpers.
        assert!(check_non_negative_fd(-1).is_err());
        assert_eq!(check_non_negative_fd(0).unwrap(), 0);
        assert_eq!(check_non_negative_fd(3).unwrap(), 3);

        assert!(check_syscall_non_negative(-1).is_err());
        assert!(check_syscall_non_negative(0).is_ok());
        assert!(check_syscall_non_negative(1).is_ok());

        assert_eq!(positive_pid(-1), None);
        assert_eq!(positive_pid(0), None);
        assert_eq!(positive_pid(42), Some(42));

        assert_eq!(classify_eio_read(Ok(5)).unwrap(), 5);
        assert_eq!(classify_eio_read(Err(io::Error::from_raw_os_error(libc::EIO))).unwrap(), 0);
        assert_eq!(
            classify_eio_read(Err(io::Error::from_raw_os_error(libc::EACCES))).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );

        // 2. Shell, env, and working-directory resolution parity.
        let base_cfg = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx { width: 8, height: 16 },
            shell: None,
            args: Vec::new(),
            env: vec![("SHELL".into(), "/bin/sh".into())],
            unset: Vec::new(),
            cwd: None,
        };
        assert_eq!(effective_env_var("SHELL", Some("/bin/zsh"), &base_cfg).as_deref(), Some("/bin/sh"));
        let unset_cfg = PtySpawnConfig { unset: vec!["SHELL".into()], ..base_cfg.clone() };
        assert_eq!(effective_env_var("SHELL", Some("/bin/zsh"), &unset_cfg), None);

        let pw = |entry: &'static str| move || Some(String::from(entry));
        let unasked = || -> Option<String> { panic!("passwd is asked only when the environment does not settle it") };
        assert_eq!(choose_default_shell(Some("/bad"), pw("/ok"), |p| p == "/ok"), "/ok");
        assert_eq!(choose_default_shell(Some(""), pw("/ok"), |p| p == "/ok"), "/ok");
        assert_eq!(choose_default_shell(Some("/bad"), pw("/bad2"), |_| false), "/bin/sh");
        assert_eq!(choose_default_shell(Some("/ok"), unasked, |_| true), "/ok");
        assert_eq!(choose_default_shell(Some(""), || Some(String::new()), |_| true), "/bin/sh");

        assert_eq!(choose_working_dir(Some("/work"), Some("/home"), unasked, |p| p == "/work"), Path::new("/work"));
        assert_eq!(choose_working_dir(Some("/missing"), Some("/home"), unasked, |p| p == "/home"), Path::new("/home"));
        assert_eq!(choose_working_dir(None, Some(""), pw("/pw"), |p| p == "/pw"), Path::new("/pw"));
        assert_eq!(choose_working_dir(None, None, || None, |_| false), Path::new("/"));
        assert_eq!(choose_working_dir(Some(""), Some(""), || Some(String::new()), |_| true), Path::new("/"));

        assert!(is_executable_file("/bin/sh"));
        assert!(!is_executable_file(""));
        assert!(!is_executable_file("/"));
        assert!(!is_executable_file("/nonexistent/apack-no-such-bin"));
        assert!(!is_executable_file("/bin/\0sh"));

        let (pw_dir, pw_shell) = passwd_home_and_shell().expect("current uid must exist in passwd");
        assert!(
            pw_dir.starts_with('/') && pw_shell.starts_with('/'),
            "expected absolute passwd paths: {pw_dir:?} {pw_shell:?}"
        );
        // Non-existent UID returns `rc == 0` with `result == NULL` per POSIX `getpwuid_r`
        // (avoid `-2` / `u32::MAX - 1`, which is `nobody` on macOS!).
        assert!(passwd_home_and_shell_for(999_999_999).is_none());

        // An entry that does not fit is asked for again with twice the room, up to the cap.
        let mut sizes = Vec::new();
        let found = with_growing_buffer(|buf| {
            sizes.push(buf.len());
            match sizes.len() {
                1 | 3 => libc::ERANGE,
                2 => libc::EINTR,
                _ => 0,
            }
        });
        assert_eq!(sizes, [4096, 8192, 8192, 16_384]);
        assert_eq!(found.map(|buf| buf.len()), Some(16_384));
        let mut largest = 0;
        let never_fits = with_growing_buffer(|buf| {
            largest = buf.len();
            libc::ERANGE
        });
        assert_eq!((never_fits, largest), (None, PASSWD_BUF_MAX));
        assert_eq!(with_growing_buffer(|_| libc::EIO), None);

        // 3. `build_unix_command` default-shell branch (`shell: None, args: []`) uses caller `SHELL`
        //    override and falls back cleanly when `SHELL` is invalid.
        let cmd_default = build_unix_command(&base_cfg).expect("default shell command");
        assert_eq!(cmd_default.get_program(), "/bin/sh");
        let cmd_bad_shell = build_unix_command(&PtySpawnConfig {
            env: vec![("SHELL".into(), "/nonexistent/apack-shell".into())],
            ..base_cfg.clone()
        })
        .expect("fallback shell command");
        assert_ne!(cmd_bad_shell.get_program(), "/nonexistent/apack-shell");
        assert!(build_unix_command(&PtySpawnConfig { args: vec!["-c".into()], ..base_cfg }).is_err());
    }

    #[test]
    fn audit14_unix_pty_cloexec_master_methods_and_execve_error() {
        // 1. Master and slave PTY descriptors have `FD_CLOEXEC` set atomically at open time, and
        //    `UnixMasterPty` trait methods (`as_raw_fd`, `tty_name`, `try_clone_reader`, `take_writer`).
        let (master_fd, slave_fd, tty_name) =
            open_pty_pair(PtySize { rows: 24, cols: 80, pixel_width: 640, pixel_height: 384 }).expect("open pty pair");
        assert!(tty_name.as_os_str().as_bytes().starts_with(b"/dev/"));
        let raw_master = master_fd.as_raw_fd();
        // SAFETY: `F_GETFD` on live owned descriptors.
        let m_flags = unsafe { libc::fcntl(raw_master, libc::F_GETFD) };
        // SAFETY: `F_GETFD` on live owned descriptors.
        let s_flags = unsafe { libc::fcntl(slave_fd.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(m_flags & libc::FD_CLOEXEC, 0, "master PTY fd must have FD_CLOEXEC");
        assert_ne!(s_flags & libc::FD_CLOEXEC, 0, "slave PTY fd must have FD_CLOEXEC");
        assert_eq!(query_winsize(raw_master).expect("winsize").cols, 80);

        let master = UnixMasterPty { fd: master_fd, took_writer: Mutex::new(false), tty_name: Some(tty_name.clone()) };
        assert_eq!(master.as_raw_fd(), Some(raw_master));
        assert_eq!(master.tty_name(), Some(tty_name));
        let mut reader = master.try_clone_reader().expect("clone reader");
        let mut writer = master.take_writer().expect("first take_writer");
        assert!(master.take_writer().is_err(), "take_writer must only succeed once");
        let mut slave_file = File::from(slave_fd);
        slave_file.write_all(b"cd").expect("write to slave");
        let mut master_buf = [0u8; 2];
        reader.read_exact(&mut master_buf).expect("read via EioAsEofFile");
        assert_eq!(&master_buf, b"cd");
        // Fresh PTYs start in canonical mode (`ICANON`), so include `\n` to flush the input line.
        writer.write_all(b"a\n").expect("write to master");
        let mut slave_buf = [0u8; 2];
        slave_file.read_exact(&mut slave_buf).expect("read from slave");
        assert_eq!(&slave_buf, b"a\n");
        drop((reader, writer, slave_file, master));

        // 2. An executable script whose `#!` interpreter does not exist passes `X_OK` lookup but
        //    fails `execve()` with `ENOENT`. Because `pre_exec` no longer closes `std`'s exec-error
        //    pipe, `spawn()` MUST return `Err(OsError::Io { .. })` instead of silently returning `Ok`.
        let tmp = tempfile::tempdir().expect("tempdir");
        let broken = tmp.path().join("broken_shebang.sh");
        std::fs::write(&broken, "#!/nonexistent/apack-missing-interpreter\necho hi\n").expect("write script");
        std::fs::set_permissions(&broken, std::fs::Permissions::from_mode(0o755)).expect("chmod");

        let cfg = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx { width: 8, height: 16 },
            shell: Some(broken.to_string_lossy().into_owned()),
            args: Vec::new(),
            env: Vec::new(),
            unset: Vec::new(),
            cwd: None,
        };
        let err = match spawn(&cfg) {
            Ok(mut spawned) => {
                let _ = spawned.child.kill();
                let _ = spawned.child.wait();
                panic!("broken-shebang execve failure must propagate as Err, not be masked by close_random_fds");
            }
            Err(err) => err,
        };
        assert!(matches!(err, OsError::Io { context: "spawning shell", .. }), "unexpected error: {err:?}");
    }

    fn command(script: &str) -> PtySpawnConfig {
        PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx { width: 8, height: 16 },
            shell: Some(String::from("/bin/sh")),
            args: vec![String::from("-c"), String::from(script)],
            env: Vec::new(),
            unset: Vec::new(),
            cwd: None,
        }
    }

    /// Everything `spawned` writes from here until `enough` says so of it, or it closes its terminal
    fn read_until(spawned: &mut SpawnedPty, enough: impl Fn(&str) -> bool) -> String {
        let mut output = Vec::new();
        let mut buf = [0u8; 1024];
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let read = String::from_utf8_lossy(&output).into_owned();
            if enough(&read) {
                return read;
            }
            assert!(Instant::now() < deadline, "still running: {read:?}");
            match spawned.master.read_nonblocking(&mut buf).expect("read") {
                NonBlockingRead::Bytes(n) => output.extend_from_slice(&buf[..n]),
                NonBlockingRead::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                NonBlockingRead::Eof => return read,
            }
        }
    }

    /// Everything `spawned` writes from here until it closes its terminal
    fn output_of(spawned: &mut SpawnedPty) -> String {
        read_until(spawned, |_| false)
    }

    #[test]
    fn a_command_runs_in_the_directory_it_was_asked_for_in_or_not_at_all() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = tmp.path().canonicalize().expect("canonical");
        let at = |cwd: &Path| Some(cwd.to_string_lossy().into_owned());

        let mut spawned = spawn_pty(&PtySpawnConfig { cwd: at(&dir), ..command("pwd -P") }).expect("spawn");
        assert_eq!(output_of(&mut spawned).trim(), dir.to_string_lossy());
        assert!(spawned.child.wait().expect("wait").success());

        let gone = dir.join("gone");
        let err = spawn_pty(&PtySpawnConfig { cwd: at(&gone), ..command("pwd") }).err().expect("it is not there");
        assert!(err.to_string().contains(&*gone.to_string_lossy()), "{err}");
        assert!(matches!(&err, OsError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound), "{err:?}");
        let file = dir.join("file");
        std::fs::write(&file, "").expect("write");
        let err = spawn_pty(&PtySpawnConfig { cwd: at(&file), ..command("pwd") }).err().expect("it is a file");
        assert!(matches!(&err, OsError::Io { source, .. } if source.kind() == io::ErrorKind::NotADirectory), "{err:?}");
        // Gone after `spawn_pty` looked: the child cannot enter it.
        assert!(matches!(
            spawn(&PtySpawnConfig { cwd: at(&gone), ..command("pwd") }),
            Err(OsError::Io { context: "spawning shell", .. })
        ));

        // The user's shell opens in the home directory instead.
        let login = PtySpawnConfig {
            shell: None,
            args: Vec::new(),
            env: vec![("SHELL".into(), "/bin/sh".into()), ("HOME".into(), at(&dir).expect("a path"))],
            cwd: at(&gone),
            ..command("")
        };
        assert_eq!(build_unix_command(&login).expect("a login shell").get_current_dir(), Some(dir.as_path()));
        let mut spawned = spawn_pty(&login).expect("spawn a login shell");
        let _ = spawned.child.kill();
        drop(spawned.master);
        let _ = spawned.child.wait();
    }

    #[test]
    fn backspace_erases_a_whole_character_of_a_line_being_typed() {
        let (_master, slave, _) =
            open_pty_pair(PtySize { rows: 24, cols: 80, pixel_width: 0, pixel_height: 0 }).expect("open pty pair");
        // Asking again keeps it.
        set_utf8_input(slave.as_raw_fd()).expect("set");
        // SAFETY: `libc::termios` is a plain C struct, for `tcgetattr` to fill in.
        let mut attrs: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `slave` is a live terminal descriptor and `attrs` is writable `termios` storage.
        assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut attrs) }, 0);
        assert_ne!(attrs.c_iflag & libc::IUTF8, 0);
        assert_ne!(attrs.c_iflag & libc::ICRNL, 0, "the rest of the terminal's settings are kept");

        let mut spawned =
            spawn_pty(&command("IFS= read -r line; printf '[%s]' \"$line\" | od -An -tx1")).expect("spawn");
        assert_eq!(spawned.master.write_nonblocking("a\u{e9}\x7f\n".as_bytes()).expect("write"), 5);
        let output = output_of(&mut spawned);
        spawned.child.wait().expect("wait");
        // The first line is the terminal showing what was typed.
        let (_, read) = output.split_once('\n').expect("two lines");
        let bytes: Vec<&str> = read.split_whitespace().collect();
        assert_eq!(bytes, ["5b", "61", "5d"], "{output:?}");
    }

    /// A pipe end the broker holds without close-on-exec, as one it was started with, or one another thread has
    /// just opened on a system that cannot do both at once.
    #[test]
    fn a_shell_inherits_none_of_the_brokers_descriptors() {
        let mut ends = [0; 2];
        // SAFETY: `ends` is storage for the two descriptors `pipe` returns.
        assert_eq!(unsafe { libc::pipe(ends.as_mut_ptr()) }, 0);
        // SAFETY: `pipe` succeeded, so both are open, and nothing else owns them.
        let (read, write) = unsafe { (File::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
        set_fd_nonblocking(read.as_fd(), true).expect("O_NONBLOCK");
        let mut spawned = spawn_pty(&command("echo UP; exec sleep 30")).expect("spawn");
        drop(write);
        // The spawn is over when `exec` closes the first of the child's descriptors, and the shell runs once it
        // has closed them all.
        read_until(&mut spawned, |output| output.contains("UP"));
        let ended = (&read).read(&mut [0u8; 1]);
        let _ = spawned.child.kill();
        drop(spawned.master);
        let _ = spawned.child.wait();
        assert!(matches!(ended, Ok(0)), "the shell holds the other end open: {ended:?}");
    }

    /// The broker raises its own limit, and a program that goes through all its descriptors is not to pay for it.
    #[test]
    fn a_shell_gets_the_descriptor_limit_the_broker_was_started_with() {
        use crate::descriptors::{WANTED_DESCRIPTORS, descriptor_limit, raise_descriptor_limit};
        let before = descriptor_limit().expect("a limit");
        let started_with = before.rlim_cur.min(WANTED_DESCRIPTORS) - 1;
        let lowered = libc::rlimit { rlim_cur: started_with, ..before };
        // SAFETY: `lowered` is an initialized `rlimit`, which `setrlimit` only reads.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &raw const lowered) }, 0);
        raise_descriptor_limit();
        assert_eq!(descriptor_limit().expect("a limit").rlim_cur, before.rlim_max.min(WANTED_DESCRIPTORS));

        let mut spawned = spawn_pty(&command("ulimit -Sn")).expect("spawn");
        assert_eq!(output_of(&mut spawned).trim(), started_with.to_string());
        spawned.child.wait().expect("wait");
    }

    #[test]
    fn a_shell_ended_by_a_signal_reports_its_name_and_its_own_exit_code_otherwise() {
        let status_of = |script| spawn_pty(&command(script)).expect("spawn").child.wait().expect("wait");
        assert_eq!(status_of("kill -TRAP $$").signal(), Some("SIGTRAP"));
        let exited = status_of("exit 7");
        assert_eq!((exited.signal(), exited.exit_code()), (None, 7));

        let mut spawned = spawn_pty(&command("exec sleep 30")).expect("spawn");
        assert_eq!(spawned.child.process_id(), Some(spawned.pid));
        assert!(spawned.child.try_wait().expect("try_wait").is_none());
        spawned.child.clone_killer().kill().expect("hang it up");
        let hung_up = spawned.child.wait().expect("wait");
        assert_eq!(hung_up.signal(), Some("SIGHUP"));

        let mut spawned = spawn_pty(&command("exec sleep 30")).expect("spawn");
        spawned.child.kill().expect("kill");
        let deadline = Instant::now() + Duration::from_secs(5);
        let killed = loop {
            match spawned.child.try_wait().expect("try_wait") {
                Some(status) => break status,
                None => std::thread::sleep(Duration::from_millis(5)),
            }
            assert!(Instant::now() < deadline, "a killed shell still runs");
        };
        assert!(killed.signal().is_some());
    }
}
