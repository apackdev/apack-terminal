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
//!    parity (effective `SHELL` -> `passwd` -> `/bin/sh`; `cwd` -> effective `HOME` -> `passwd` -> `/`).
//! 3. `CommandExt::pre_exec` executes only strictly POSIX async-signal-safe syscalls
//!    (`signal`, `sigemptyset`, `sigprocmask`, `setsid`, `ioctl(TIOCSCTTY)`) with zero heap
//!    allocations and without closing `std`'s exec-error pipe, so `execve` failures propagate
//!    faithfully as `Err(OsError::Io { .. })`.

use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;

use portable_pty::{Child, ChildKiller, MasterPty, PtySize};

use crate::OsError;
use crate::pty::{DEFAULT_TERM, MARKS_KEY_ENV, PtyMaster, PtySpawnConfig, SpawnedPty, set_fd_nonblocking, to_pty_size};
use crate::tree::TreeGuard;

/// Flags for opening Unix PTY master (`/dev/ptmx`) and slave descriptors atomically with `O_CLOEXEC`.
const PTY_OPEN_FLAGS: libc::c_int = libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC;

/// Serializes calls to non-reentrant POSIX `ptsname(3)` while copying the slave path into owned memory.
static PTSNAME_LOCK: Mutex<()> = Mutex::new(());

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

/// Opens a Unix PTY master/slave pair atomically with `O_CLOEXEC` and applies `initial_size`.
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
    let mut buf = vec![0u8; 4096];
    // SAFETY: `libc::passwd` is a plain C struct safe to zero-initialize before `getpwuid_r`.
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: `pwd`, `buf`, and `result` are live writable buffers for `getpwuid_r`.
    let rc =
        unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr().cast::<libc::c_char>(), buf.len(), &mut result) };
    if rc != 0 || result.is_null() {
        return None;
    }
    let dir = if pwd.pw_dir.is_null() {
        String::new()
    } else {
        // SAFETY: Non-null `pwd.pw_dir` points to a NUL-terminated string inside `buf`.
        unsafe { CStr::from_ptr(pwd.pw_dir) }.to_string_lossy().into_owned()
    };
    let shell = if pwd.pw_shell.is_null() {
        String::new()
    } else {
        // SAFETY: Non-null `pwd.pw_shell` points to a NUL-terminated string inside `buf`.
        unsafe { CStr::from_ptr(pwd.pw_shell) }.to_string_lossy().into_owned()
    };
    Some((dir, shell))
}

fn choose_default_shell(
    effective_shell: Option<&str>,
    pw_shell: Option<&str>,
    is_exec: impl Fn(&str) -> bool,
) -> String {
    for candidate in [effective_shell, pw_shell].into_iter().flatten() {
        if !candidate.is_empty() && is_exec(candidate) {
            return candidate.to_owned();
        }
    }
    String::from("/bin/sh")
}

fn choose_working_dir(
    cwd: Option<&str>,
    effective_home: Option<&str>,
    pw_dir: Option<&str>,
    is_dir: impl Fn(&str) -> bool,
) -> PathBuf {
    for candidate in [cwd, effective_home, pw_dir].into_iter().flatten() {
        if !candidate.is_empty() && is_dir(candidate) {
            return PathBuf::from(candidate);
        }
    }
    PathBuf::from("/")
}

/// Builds a `std::process::Command` matching `portable-pty` / `conpty_windows` shell, env, and CWD rules.
fn build_unix_command(config: &PtySpawnConfig) -> Result<Command, OsError> {
    let ambient_shell = std::env::var("SHELL").ok();
    let ambient_home = std::env::var("HOME").ok();
    let effective_shell = effective_env_var("SHELL", ambient_shell.as_deref(), config);
    let effective_home = effective_env_var("HOME", ambient_home.as_deref(), config);
    let pw = passwd_home_and_shell();
    let pw_dir = pw.as_ref().map(|(d, _)| d.as_str());
    let pw_shell = pw.as_ref().map(|(_, s)| s.as_str());
    let default_shell = choose_default_shell(effective_shell.as_deref(), pw_shell, is_executable_file);

    let mut cmd = match &config.shell {
        Some(program) => {
            let mut cmd = Command::new(program);
            cmd.args(&config.args);
            cmd
        }
        None if config.args.is_empty() => {
            let mut cmd = Command::new(&default_shell);
            let basename = default_shell.rsplit('/').next().unwrap_or(&default_shell);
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
        cmd.env("SHELL", &default_shell);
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

    let dir = choose_working_dir(config.cwd.as_deref(), effective_home.as_deref(), pw_dir, |p| Path::new(p).is_dir());
    cmd.current_dir(dir);
    Ok(cmd)
}

/// Spawns a Unix PTY child with atomic `O_CLOEXEC` PTY descriptors and a strictly POSIX
/// async-signal-safe `pre_exec` closure.
pub(crate) fn spawn(config: &PtySpawnConfig) -> Result<SpawnedPty, OsError> {
    let mut cmd = build_unix_command(config)?;
    let (master_fd, slave_fd, tty_name) = open_pty_pair(to_pty_size(config.size, config.cell_px))?;

    let stdin_fd = slave_fd.try_clone().map_err(|err| OsError::io("cloning pty slave stdin", err))?;
    let stdout_fd = slave_fd.try_clone().map_err(|err| OsError::io("cloning pty slave stdout", err))?;
    cmd.stdin(Stdio::from(stdin_fd)).stdout(Stdio::from(stdout_fd)).stderr(Stdio::from(slave_fd));

    // SAFETY: Every call inside `pre_exec` (`signal`, `sigemptyset`, `sigprocmask`, `setsid`,
    // `ioctl(TIOCSCTTY)`) is strictly POSIX async-signal-safe and performs zero heap allocations
    // or lock acquisitions. `std`'s internal `O_CLOEXEC` exec-error pipe is left intact.
    unsafe {
        cmd.pre_exec(|| {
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
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|err| OsError::io("spawning shell", err))?;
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

    Ok(SpawnedPty { pid, tree, master, child: Box::new(child) as Box<dyn Child + Send + Sync>, killer })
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
    use apack_proto::types::{CellPx, GridSize};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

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

        assert_eq!(choose_default_shell(Some("/bad"), Some("/ok"), |p| p == "/ok"), "/ok");
        assert_eq!(choose_default_shell(Some(""), Some("/ok"), |p| p == "/ok"), "/ok");
        assert_eq!(choose_default_shell(Some("/bad"), Some("/bad2"), |_| false), "/bin/sh");
        assert_eq!(choose_default_shell(Some("/ok"), Some("/ok2"), |_| true), "/ok");

        assert_eq!(choose_working_dir(Some("/work"), Some("/home"), Some("/pw"), |p| p == "/work"), Path::new("/work"));
        assert_eq!(
            choose_working_dir(Some("/missing"), Some("/home"), Some("/pw"), |p| p == "/home"),
            Path::new("/home")
        );
        assert_eq!(choose_working_dir(None, Some(""), Some("/pw"), |p| p == "/pw"), Path::new("/pw"));
        assert_eq!(choose_working_dir(None, None, None, |_| false), Path::new("/"));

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
}
