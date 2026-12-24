//! Windows named-pipe transport helpers: per-SID default name, bounded client connect,
//! bind-failure attribution, `GetSecurityInfo` owner check, `CancelIoEx` + `DisconnectNamedPipe`
//! hang-up, and `assume_flushed` non-discarding let-go.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and Windows CI mutates it.

#![cfg(windows)]

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::os::windows::process::ExitStatusExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use interprocess::local_socket::Stream;
use widestring::U16CString;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_PIPE_BUSY, ERROR_SEM_TIMEOUT, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    HLOCAL, INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_OVERLAPPED, FILE_FLAGS_AND_ATTRIBUTES, FILE_TYPE_PIPE, GetFileType, OPEN_EXISTING,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows_sys::Win32::System::Console::{
    CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT, GetConsoleCP, STD_ERROR_HANDLE, SetConsoleCtrlHandler,
    SetStdHandle,
};
use windows_sys::Win32::System::IO::CancelIoEx;
use windows_sys::Win32::System::Pipes::{CreatePipe, DisconnectNamedPipe, WaitNamedPipeW};
use windows_sys::Win32::System::Threading::{
    CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, INFINITE, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOEXW, TerminateProcess, WaitForSingleObject,
};

/// How long a client waits for a pipe instance of the broker's name to become free before giving up.
///
/// A broker of ours always keeps one instance listening (`interprocess` creates the next instance
/// inside `accept`), so a wait only ever covers the moment between two accepts. A pipe whose every
/// instance stays busy this long is not behaving as ours does, and waiting on it with
/// `WaitNamedPipeW(NMPWAIT_WAIT_FOREVER)` (what `interprocess`'s default `ConnectWaitMode::Unbounded`
/// reaches) would hang the client for as long as whoever holds the name likes.
pub const PIPE_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Flags the client end is opened with.
///
/// - `FILE_FLAG_OVERLAPPED`: `interprocess` drives a wrapped pipe handle with overlapped I/O (its
///   `TryFrom<OwnedHandle>` assumes it).
/// - `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`: whoever serves the pipe may learn who we
///   are but may not act as us. Without `SECURITY_SQOS_PRESENT` a pipe client is opened at
///   `SecurityImpersonation`, so a server that read one message from us could open files and
///   processes under our token
///   (<https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew>,
///   "Security Quality of Service"). The broker never impersonates, and a pipe that is not the
///   broker's is exactly the server this denies.
const CLIENT_PIPE_FLAGS: FILE_FLAGS_AND_ATTRIBUTES =
    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

/// The client end reads and writes.
const CLIENT_PIPE_ACCESS: u32 = GENERIC_READ | GENERIC_WRITE;

const WINDOWS_DETACHED_FLAGS: u32 = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;

/// [`WINDOWS_DETACHED_FLAGS`], and out of the caller's job.
const WINDOWS_BREAKAWAY_FLAGS: u32 = WINDOWS_DETACHED_FLAGS | CREATE_BREAKAWAY_FROM_JOB;

/// Configures a spawned broker [`std::process::Command`] to run detached from the caller's console.
pub fn configure_detached_command(cmd: &mut std::process::Command) {
    use std::os::windows::process::CommandExt;
    cmd.creation_flags(WINDOWS_DETACHED_FLAGS);
}

/// A detached background child process spawned by [`spawn_detached`] (or wrapped from
/// [`std::process::Child`]).
///
/// Children created by [`spawn_detached`] are launched with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`
/// whitelisting strictly `[NUL stdin, NUL stdout, startup stderr pipe write]`, so parent pipes
/// (such as OpenSSH `sshd` stdout/stderr) can never leak into the detached broker daemon.
pub struct DetachedChild(DetachedInner);

enum DetachedInner {
    Direct { process: OwnedHandle, stderr: Option<std::fs::File>, status: Option<std::process::ExitStatus> },
    Std(std::process::Child),
}

impl From<std::process::Child> for DetachedChild {
    fn from(child: std::process::Child) -> Self {
        Self(DetachedInner::Std(child))
    }
}

impl DetachedChild {
    /// Takes the child's captured startup `stderr` reader, if any.
    pub fn take_stderr(&mut self) -> Option<Box<dyn io::Read + Send>> {
        match &mut self.0 {
            DetachedInner::Direct { stderr, .. } => stderr.take().map(|f| Box::new(f) as Box<dyn io::Read + Send>),
            DetachedInner::Std(child) => child.stderr.take().map(|s| Box::new(s) as Box<dyn io::Read + Send>),
        }
    }

    /// Non-blocking poll for child exit.
    pub fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        match &mut self.0 {
            DetachedInner::Std(child) => child.try_wait(),
            DetachedInner::Direct { process, status, .. } => {
                if let Some(s) = *status {
                    return Ok(Some(s));
                }
                // SAFETY: `process` is a live process handle owned by `self`.
                let wait = unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, 0) };
                if wait == WAIT_TIMEOUT {
                    return Ok(None);
                }
                if wait != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                let mut code: u32 = 0;
                // SAFETY: `process` is valid and `code` is a writable out-pointer.
                if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let exit = std::process::ExitStatus::from_raw(code);
                *status = Some(exit);
                Ok(Some(exit))
            }
        }
    }

    /// Blocks until the child exits and returns its exit status.
    pub fn wait(&mut self) -> io::Result<std::process::ExitStatus> {
        match &mut self.0 {
            DetachedInner::Std(child) => child.wait(),
            DetachedInner::Direct { process, status, .. } => {
                if let Some(s) = *status {
                    return Ok(s);
                }
                // SAFETY: `process` is a live process handle owned by `self`.
                let wait = unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, INFINITE) };
                if wait != WAIT_OBJECT_0 {
                    return Err(io::Error::last_os_error());
                }
                let mut code: u32 = 0;
                // SAFETY: `process` is valid and `code` is a writable out-pointer.
                if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
                    return Err(io::Error::last_os_error());
                }
                let exit = std::process::ExitStatus::from_raw(code);
                *status = Some(exit);
                Ok(exit)
            }
        }
    }

    /// Terminates the child process.
    pub fn kill(&mut self) -> io::Result<()> {
        match &mut self.0 {
            DetachedInner::Std(child) => child.kill(),
            DetachedInner::Direct { process, status, .. } => {
                if status.is_some() {
                    return Ok(());
                }
                // SAFETY: `process` is a live process handle owned by `self`.
                if unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) } == 0 {
                    let err = io::Error::last_os_error();
                    // Check liveness with `WaitForSingleObject(..., 0)` rather than `STILL_ACTIVE`
                    // (259) so a child legitimately exiting with code 259 is still treated as exited.
                    // SAFETY: `process` is a live process handle owned by `self`.
                    if unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, 0) } == WAIT_OBJECT_0 {
                        return Ok(());
                    }
                    return Err(err);
                }
                Ok(())
            }
        }
    }

    /// Detaches the child process so it keeps running independently.
    ///
    /// Windows has no POSIX zombies: closing the owned process handle detaches cleanly without
    /// spawning a background reaper thread or pinning the kernel process object.
    pub fn detach_and_reap(self) {}

    #[cfg(test)]
    pub(crate) fn as_raw_handle(&self) -> RawHandle {
        match &self.0 {
            DetachedInner::Direct { process, .. } => process.as_raw_handle(),
            DetachedInner::Std(child) => child.as_raw_handle(),
        }
    }
}

fn open_inheritable_nul(write: bool) -> io::Result<OwnedHandle> {
    let file = std::fs::OpenOptions::new().read(!write).write(write).open("NUL")?;
    let handle = OwnedHandle::from(file);
    // SAFETY: `handle` is a freshly opened valid file handle to `NUL`.
    if unsafe { SetHandleInformation(handle.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

fn create_stderr_pipe_for_child() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: std::ptr::null_mut(),
        bInheritHandle: 0,
    };
    let mut read_raw: HANDLE = std::ptr::null_mut();
    let mut write_raw: HANDLE = std::ptr::null_mut();
    // SAFETY: `read_raw` and `write_raw` are valid out-pointers and `sa` is initialized.
    if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both handles are freshly created by `CreatePipe` and owned exclusively here.
    let read_end = unsafe { OwnedHandle::from_raw_handle(read_raw as RawHandle) };
    // SAFETY: see above.
    let write_end = unsafe { OwnedHandle::from_raw_handle(write_raw as RawHandle) };
    // Mark only the child's write end inheritable so `read_end` is never transiently inheritable.
    // SAFETY: `write_end` is a valid owned pipe handle.
    if unsafe { SetHandleInformation(write_end.as_raw_handle() as HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) }
        == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((read_end, write_end))
}

fn wide_os_no_nul(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut out: Vec<u16> = s.encode_wide().collect();
    if out.contains(&0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "command argument contains interior NUL"));
    }
    out.push(0);
    Ok(out)
}

fn uppercase_utf16_key(s: &OsStr) -> Vec<u16> {
    let mut out = Vec::new();
    let mut buf = [0u16; 2];
    for decoded in char::decode_utf16(s.encode_wide()) {
        match decoded {
            Ok(ch) => {
                for up in ch.to_uppercase() {
                    out.extend_from_slice(up.encode_utf16(&mut buf));
                }
            }
            Err(unpaired) => out.push(unpaired.unpaired_surrogate()),
        }
    }
    out
}

fn build_detached_env_block(spec: &crate::transport::DetachedCommand) -> io::Result<Option<Vec<u16>>> {
    if !spec.env_clear && spec.envs.is_empty() {
        return Ok(None);
    }
    let mut merged: BTreeMap<Vec<u16>, (OsString, OsString)> = BTreeMap::new();
    if !spec.env_clear {
        for (k, v) in std::env::vars_os() {
            merged.insert(uppercase_utf16_key(&k), (k, v));
        }
    }
    for (k, v) in &spec.envs {
        let sort_key = uppercase_utf16_key(k);
        match v {
            Some(val) => {
                merged.insert(sort_key, (k.clone(), val.clone()));
            }
            None => {
                merged.remove(&sort_key);
            }
        }
    }
    let eq = u16::from(b'=');
    let mut block = Vec::new();
    for (_, (k, v)) in merged {
        let ku: Vec<u16> = k.encode_wide().collect();
        let vu: Vec<u16> = v.encode_wide().collect();
        if ku.is_empty() || ku == [eq] || ku[1..].contains(&eq) || ku.contains(&0) || vu.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "environment entry contains invalid name, '=', or interior NUL",
            ));
        }
        block.extend_from_slice(&ku);
        block.push(eq);
        block.extend_from_slice(&vu);
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    Ok(Some(block))
}

/// Spawns `spec` detached from the caller's console and, where the caller's job allows it, out of
/// that job too — using `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so ONLY `[NUL stdin, NUL stdout]`
/// (plus the optional startup stderr pipe when `spec.capture_stderr` is `true`) are inherited
/// (never parent `sshd` or test-harness pipes).
///
/// `spec.program` is guaranteed absolute by [`crate::transport::spawn_detached`], so `CreateProcessW`
/// always receives a non-null `lpApplicationName` (never searching the parent CWD).
///
/// A proxy started by a terminal or IDE is often in a job that ends with it (Windows Terminal and VS
/// Code use `KILL_ON_JOB_CLOSE`), and a broker left in that job dies with the proxy that started it,
/// sessions and all. `CREATE_BREAKAWAY_FROM_JOB` takes it out, but "if the calling process is
/// associated with a job, the job must set the `JOB_OBJECT_LIMIT_BREAKAWAY_OK` limit"
/// (<https://learn.microsoft.com/en-us/windows/win32/procthread/process-creation-flags>), and
/// `CreateProcess` refuses with `ERROR_ACCESS_DENIED` when it does not. Then the broker is started as
/// before, inside the job.
/// Rejects `.bat` / `.cmd` scripts (including Windows trailing-dot/space variants and ill-formed
/// UTF-16 filenames containing unpaired surrogates) before `CreateProcessW` can implicitly route
/// them through `cmd.exe` (CVE-2024-24576 / BatBadBut).
fn is_batch_script_path(path: &std::path::Path) -> bool {
    let Some(name) = path.file_name() else {
        return false;
    };
    let lossy = name.to_string_lossy();
    let trimmed = lossy.trim_end_matches(['.', ' ']);
    trimmed.rsplit_once('.').is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("bat") || ext.eq_ignore_ascii_case("cmd"))
}

pub fn spawn_detached(spec: &crate::transport::DetachedCommand) -> io::Result<DetachedChild> {
    if is_batch_script_path(&spec.program) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to spawn Windows batch script (.bat/.cmd) via CreateProcessW",
        ));
    }
    let program = spec.program.as_os_str();
    let application = wide_os_no_nul(program)?;
    let mut base_cmd_line = Vec::<u16>::new();
    crate::conpty_windows::append_quoted(program, &mut base_cmd_line);
    for arg in &spec.args {
        if arg.encode_wide().any(|u| u == 0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "command argument contains interior NUL"));
        }
        base_cmd_line.push(u16::from(b' '));
        crate::conpty_windows::append_quoted(arg, &mut base_cmd_line);
    }
    base_cmd_line.push(0);

    let cwd_wide = match &spec.cwd {
        Some(dir) => Some(wide_os_no_nul(dir.as_os_str())?),
        None => None,
    };
    let env_block = build_detached_env_block(spec)?;

    let nul_in = open_inheritable_nul(false)?;
    let nul_out = open_inheritable_nul(true)?;
    let (stderr_read, stderr_write) = if spec.capture_stderr {
        let (r, w) = create_stderr_pipe_for_child()?;
        (Some(r), Some(w))
    } else {
        (None, None)
    };
    let (inherited_buf, inherited_len, std_err) = match &stderr_write {
        Some(w) => {
            let h_err = w.as_raw_handle() as HANDLE;
            ([nul_in.as_raw_handle() as HANDLE, nul_out.as_raw_handle() as HANDLE, h_err], 3usize, h_err)
        }
        None => {
            let h_out = nul_out.as_raw_handle() as HANDLE;
            ([nul_in.as_raw_handle() as HANDLE, h_out, std::ptr::null_mut()], 2usize, h_out)
        }
    };
    let attrs = crate::conpty_windows::AttributeList::for_handle_list(&inherited_buf[..inherited_len])?;

    let try_create = |base_flags: u32| -> io::Result<OwnedHandle> {
        let mut cmd_line = base_cmd_line.clone();
        // SAFETY: all-zero `STARTUPINFOEXW` is valid; every referenced handle and `attrs` outlive the call.
        let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inherited_buf[0];
        startup.StartupInfo.hStdOutput = inherited_buf[1];
        startup.StartupInfo.hStdError = std_err;
        startup.lpAttributeList = attrs.as_ptr();
        // SAFETY: all-zero `PROCESS_INFORMATION` is a valid out-value.
        let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        let cwd_ptr = cwd_wide.as_ref().map_or(std::ptr::null(), |w| w.as_ptr());
        let (env_ptr, env_flag) = match &env_block {
            Some(block) => (block.as_ptr().cast(), CREATE_UNICODE_ENVIRONMENT),
            None => (std::ptr::null(), 0),
        };
        let flags = base_flags | EXTENDED_STARTUPINFO_PRESENT | env_flag;
        // SAFETY: all non-null wide buffers are NUL-terminated (env double-NUL) and outlive the call;
        // `cmd_line` is mutable as required by `CreateProcessW`; `(&raw const startup).cast()`
        // preserves full `STARTUPINFOEXW` provenance including `lpAttributeList`; `attrs` lists only
        // the live inheritable std handles (`[nul_in, nul_out]` and optional `stderr_write`).
        let ok = unsafe {
            CreateProcessW(
                application.as_ptr(),
                cmd_line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                flags,
                env_ptr,
                cwd_ptr,
                (&raw const startup).cast(),
                &mut info,
            )
        };
        if ok == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `CreateProcessW` succeeded; both handles are fresh and uniquely owned here.
        let process = unsafe {
            drop(OwnedHandle::from_raw_handle(info.hThread as RawHandle));
            OwnedHandle::from_raw_handle(info.hProcess as RawHandle)
        };
        Ok(process)
    };

    let process = match try_create(WINDOWS_BREAKAWAY_FLAGS) {
        Err(err) if err.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => try_create(WINDOWS_DETACHED_FLAGS)?,
        spawned => spawned?,
    };
    drop(attrs);
    drop((nul_in, nul_out, stderr_write));
    Ok(DetachedChild(DetachedInner::Direct { process, stderr: stderr_read.map(std::fs::File::from), status: None }))
}

// SAFETY: `_open_osfhandle`, `_dup2`, and `_close` are standard Microsoft UCRT C runtime symbols
// linked into every Windows target binary.
unsafe extern "C" {
    fn _open_osfhandle(osfhandle: isize, flags: i32) -> i32;
    fn _dup2(fd1: i32, fd2: i32) -> i32;
    fn _close(fd: i32) -> i32;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StderrRedirectPlan {
    Failed,
    AlreadyFd2,
    DupAndClose(i32),
}

fn plan_stderr_redirect(nul_fd: i32) -> StderrRedirectPlan {
    match u32::try_from(nul_fd) {
        Err(_) => StderrRedirectPlan::Failed,
        Ok(2) => StderrRedirectPlan::AlreadyFd2,
        Ok(fd) => StderrRedirectPlan::DupAndClose(fd as i32),
    }
}

/// Redirects CRT `fd 2` and Win32 `STD_ERROR_HANDLE` atomically to `NUL` via UCRT `_dup2` once a
/// detached background broker (`--detached`) has finished binding, closing the inherited startup
/// stderr pipe write handle cleanly through UCRT (never behind `_pioinfo`'s back) so the proxy's
/// stderr collector sees EOF and post-bind `eprintln!` calls cannot panic with `ERROR_BROKEN_PIPE`.
pub fn prepare_detached_daemon(redirect_stderr: bool) {
    if !redirect_stderr {
        return;
    }
    // SAFETY: `GetConsoleCP` queries the attached console code page (0 when detached).
    if unsafe { GetConsoleCP() } != 0 {
        return;
    }
    if let Ok(nul) = std::fs::OpenOptions::new().write(true).open("NUL") {
        use std::os::windows::io::IntoRawHandle;
        let raw = nul.as_raw_handle() as isize;
        // SAFETY: `raw` is a freshly opened writable `NUL` handle; when `_open_osfhandle` succeeds,
        // UCRT takes sole ownership of `raw` (`into_raw_handle()` prevents double-close). If UCRT
        // directly allocated `fd 2` (`AlreadyFd2`), we sync `STD_ERROR_HANDLE` without closing `2`;
        // otherwise `_dup2(nul_fd, 2)` atomically replaces CRT `fd 2` and `STD_ERROR_HANDLE` and
        // `_close(nul_fd)` releases the temporary descriptor.
        unsafe {
            match plan_stderr_redirect(_open_osfhandle(raw, 0)) {
                StderrRedirectPlan::Failed => {}
                StderrRedirectPlan::AlreadyFd2 => {
                    let _ = nul.into_raw_handle();
                    let _ = SetStdHandle(STD_ERROR_HANDLE, raw as HANDLE);
                }
                StderrRedirectPlan::DupAndClose(nul_fd) => {
                    let _ = nul.into_raw_handle();
                    let _ = _dup2(nul_fd, 2);
                    let _ = _close(nul_fd);
                }
            }
        }
    }
}

/// Who answered at a pipe name that could not be created.
#[derive(Debug)]
enum Holder {
    /// A pipe owned by this user: a broker of ours already runs there.
    ThisUser,
    /// A pipe owned by another account, or one that refuses this process outright. Our own pipe's
    /// DACL grants this user `GA` (`crate::security::windows_pipe_sddl`), so a refusal cannot be ours.
    AnotherUser,
    /// The name vanished between the failed create and the probe: whoever held it has exited.
    Gone,
    /// Nothing answered in time, or the owner could not be read.
    Unknown(io::Error),
}

/// Asks whoever holds `socket` who they are, over a bounded connect, without sending a byte.
fn probe_holder(socket: &str) -> Holder {
    match connect_pipe(socket, PIPE_CONNECT_TIMEOUT) {
        Ok(Stream::NamedPipe(pipe)) => match owned_by_this_user(&pipe) {
            Ok(true) => Holder::ThisUser,
            Ok(false) => Holder::AnotherUser,
            Err(err) => Holder::Unknown(err),
        },
        Err(err) if err.kind() == io::ErrorKind::PermissionDenied => Holder::AnotherUser,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Holder::Gone,
        Err(err) => Holder::Unknown(err),
    }
}

/// Returns `true` for a `CreateNamedPipeW` failure that means a pipe of that name already exists.
///
/// `FILE_FLAG_FIRST_PIPE_INSTANCE` (which `interprocess` sets on a listener's first instance) makes
/// the create fail with `ERROR_ACCESS_DENIED` when any pipe of that name exists, whoever made it, and
/// a pipe at its instance limit fails with `ERROR_PIPE_BUSY`
/// (<https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createnamedpipew>).
/// So neither says the holder is a broker of ours: [`map_bind_error`] has to ask.
fn is_name_taken(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(code) if code == ERROR_ACCESS_DENIED as i32 || code == ERROR_PIPE_BUSY as i32)
        || err.kind() == io::ErrorKind::AddrInUse
}

/// Classifies a failed bind given how the holder answered (`probe` runs only when the name is taken).
fn classify_bind_error(err: io::Error, probe: impl FnOnce() -> Holder) -> crate::OsError {
    if !is_name_taken(&err) {
        return crate::OsError::io("binding local listener", err);
    }
    match probe() {
        Holder::ThisUser | Holder::Gone => crate::OsError::AlreadyHeld,
        Holder::AnotherUser => crate::OsError::HeldByAnotherUser,
        Holder::Unknown(source) => crate::OsError::io("asking who holds the pipe name", source),
    }
}

/// Maps a failed named-pipe bind at `socket` to [`crate::OsError::AlreadyHeld`] only when the pipe
/// that holds the name is this user's; a name held by another account is
/// [`crate::OsError::HeldByAnotherUser`], and a holder that does not answer within
/// [`PIPE_CONNECT_TIMEOUT`] is an I/O error. None of them is reported as a broker already running.
pub fn map_bind_error(socket: &str, err: io::Error) -> crate::OsError {
    classify_bind_error(err, || probe_holder(socket))
}

/// Returns `true` iff `path` is a strictly local Windows named pipe (`\\.\pipe\<name>`) with a
/// non-empty single-segment name (no remote UNC host, no `..`/`.`/trailing dots or spaces stripped
/// by Win32 `\\.\` normalization, no alternate slashes, and no NUL).
/// Rejects any Windows pipe path that does not target a local pipe under `\\.\pipe\`.
pub(crate) fn validate_local_pipe_path(path: &str) -> Result<(), crate::OsError> {
    if !is_local_pipe_path(path) {
        return Err(crate::OsError::UnsafePath(format!("refusing non-local Windows pipe path {path:?}")));
    }
    Ok(())
}

pub(crate) fn is_local_pipe_path(path: &str) -> bool {
    const PREFIX: &str = r"\\.\pipe\";
    if path.len() <= PREFIX.len() || !path.as_bytes()[..PREFIX.len()].eq_ignore_ascii_case(PREFIX.as_bytes()) {
        return false;
    }
    let name = &path[PREFIX.len()..];
    !name.ends_with(['.', ' ']) && !name.contains(['\\', '/', '\0'])
}

/// Opens the client end of the named pipe `path`, waiting at most `timeout` for a free instance.
///
/// Refuses any path that is not a strictly local `\\.\pipe\<name>` before calling `CreateFileW`
/// (preventing remote UNC / SMB NTLM credential leaks), and verifies `GetFileType == FILE_TYPE_PIPE`
/// on the opened handle.
///
/// `ERROR_PIPE_BUSY` is waited out with `WaitNamedPipeW` bounded by what is left of `timeout`
/// (<https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-waitnamedpipew>),
/// and a pipe that refuses this process (`ERROR_ACCESS_DENIED`) is reported as `PermissionDenied`
/// naming why: the broker's own pipe always admits its user.
pub fn connect_pipe(path: &str, timeout: Duration) -> io::Result<Stream> {
    if !is_local_pipe_path(path) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing non-local Windows pipe path {path:?} (must start with \\\\.\\pipe\\)"),
        ));
    }
    let wide = U16CString::from_str(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "pipe name contains a NUL"))?;
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call, the security
        // attributes and template handle are documented as optional (null), and the returned handle
        // is checked against `INVALID_HANDLE_VALUE` before use.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                CLIENT_PIPE_ACCESS,
                // No sharing, as Microsoft's own pipe client opens it: each open of a pipe name is a
                // connection of its own
                // (<https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-client>).
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                CLIENT_PIPE_FLAGS,
                std::ptr::null_mut(),
            )
        };
        if raw != INVALID_HANDLE_VALUE {
            // SAFETY: `raw` is a valid handle `CreateFileW` just returned, owned by nothing else.
            let owned = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
            // SAFETY: `owned` is a live kernel handle; verify it is actually a named pipe.
            if unsafe { GetFileType(owned.as_raw_handle() as HANDLE) } != FILE_TYPE_PIPE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{path} did not open a Windows named pipe"),
                ));
            }
            return wrap_client_handle(owned);
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(code) if code == ERROR_PIPE_BUSY as i32 => {}
            Some(code) if code == ERROR_ACCESS_DENIED as i32 => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "{path} exists but refuses this process: it is held by another account's process \
                         (a broker's own pipe always admits its user)"
                    ),
                ));
            }
            _ => return Err(err),
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(busy_timeout(path, timeout));
        }
        let wait_ms = wait_millis(remaining);
        // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call.
        if unsafe { WaitNamedPipeW(wide.as_ptr(), wait_ms) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_SEM_TIMEOUT as i32) {
                return Err(busy_timeout(path, timeout));
            }
            return Err(err);
        }
    }
}

/// Converts what is left of a connect timeout into a `WaitNamedPipeW` argument: never `0`
/// (`NMPWAIT_USE_DEFAULT_WAIT`, the server's default) and never `u32::MAX` (`NMPWAIT_WAIT_FOREVER`).
fn wait_millis(remaining: Duration) -> u32 {
    u32::try_from(remaining.as_millis()).unwrap_or(u32::MAX).clamp(1, u32::MAX - 1)
}

fn busy_timeout(path: &str, timeout: Duration) -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "every instance of {path} stayed busy for {} ms; a broker's own pipe keeps one free",
            timeout.as_millis()
        ),
    )
}

/// Hands an opened client pipe handle to `interprocess`, calling `assume_flushed()` to clear
/// `TryFrom<OwnedHandle>`'s initial `NeedsFlushVal::Once` (matching `PipeStream::connect()`) so
/// dropping an unwritten client pipe does not leak into `interprocess`'s background linger pool.
fn wrap_client_handle(handle: OwnedHandle) -> io::Result<Stream> {
    let pipe = interprocess::os::windows::named_pipe::local_socket::Stream::try_from(handle)
        .map_err(|err| io::Error::other(format!("wrapping client pipe handle: {err}")))?;
    pipe.inner().assume_flushed();
    Ok(Stream::NamedPipe(pipe))
}

/// Cancels pending I/O on a named pipe and disconnects it abruptly.
pub fn hang_up(pipe: &impl AsHandle) -> bool {
    let handle = pipe.as_handle().as_raw_handle() as HANDLE;
    // SAFETY: `handle` is borrowed from a live pipe; a null overlapped pointer cancels all pending
    // I/O on `handle`, followed by disconnecting the pipe instance.
    unsafe {
        let cancelled = CancelIoEx(handle, std::ptr::null()) != 0;
        let disconnected = DisconnectNamedPipe(handle) != 0;
        cancelled || disconnected
    }
}

/// Cancels pending I/O without disconnecting so unread written bytes stay available to the peer,
/// switches to non-blocking before cancelling, waits for writers via `writers_ended`, and marks
/// the pipe `assume_flushed` so drop closes the handle immediately without hanging on a silent peer.
pub fn let_go(
    pipe: &interprocess::os::windows::named_pipe::local_socket::Stream,
    writers_ended: impl FnOnce(),
) -> bool {
    let handle = pipe.as_handle().as_raw_handle() as HANDLE;
    let _ = pipe.inner().set_nonblocking(true);
    // SAFETY: `handle` is borrowed from a live pipe; null overlapped cancels all pending I/O.
    let cancelled = unsafe { CancelIoEx(handle, std::ptr::null()) != 0 };
    writers_ended();
    pipe.inner().assume_flushed();
    cancelled
}

/// Returns the default user-scoped Windows named pipe path (`\\.\pipe\apack-terminal-<SID>`).
pub fn default_pipe_name() -> Option<String> {
    let sid = crate::security::current_user_sid().ok()?;
    Some(format!(r"\\.\pipe\apack-terminal-{}", sid.to_string_lossy()))
}

/// Verifies (client-side) that `pipe` is owned by the current user's SID.
pub fn owned_by_this_user(pipe: &impl AsHandle) -> io::Result<bool> {
    owned_by(pipe, &crate::security::current_user_sid()?)
}

/// How long the handler holds back a terminating console event (close, logoff, shutdown) waiting for
/// the broker to finish shutting down.
///
/// Windows terminates the process when the handler returns `TRUE` for these events, or when its
/// time-out elapses: `SPI_GETHUNGAPPTIMEOUT` for `CTRL_CLOSE_EVENT` and `SPI_GETWAITTOKILLTIMEOUT`
/// for logoff and shutdown, both 5000 ms by default
/// (<https://learn.microsoft.com/en-us/windows/console/handlerroutine>, "Timeouts"). Returning
/// before then is what keeps the exit ours rather than the system's.
pub const TERMINATING_EVENT_BUDGET: Duration = Duration::from_millis(4_500);

/// Returns `true` for the console events after which Windows ends the process once the handler
/// returns (<https://learn.microsoft.com/en-us/windows/console/handlerroutine>): the handler is the
/// only place left to wait for the broker's shutdown (WAL seal, pipe removal) to finish.
fn is_terminating_event(ctrl_type: u32) -> bool {
    matches!(ctrl_type, CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT)
}

/// A one-way latch set when the broker has finished shutting down.
#[derive(Default)]
struct Completion {
    done: Mutex<bool>,
    changed: Condvar,
}

impl Completion {
    fn complete(&self) {
        *self.done.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.changed.notify_all();
    }

    /// Waits until [`Completion::complete`] or `budget` elapses; returns whether it completed.
    fn wait(&self, budget: Duration) -> bool {
        let deadline = Instant::now() + budget;
        let mut done = self.done.lock().unwrap_or_else(|e| e.into_inner());
        while !*done {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            done = self.changed.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner()).0;
        }
        true
    }
}

struct CtrlHook {
    flag: Arc<AtomicBool>,
    wake: Arc<dyn Fn() + Send + Sync>,
    completion: Arc<Completion>,
}

// Lock order, acyclic: `CTRL_REG_LOCK -> OS ConsoleHandlerLock -> {CTRL_HOOK, Completion}`.
// - `console_ctrl_handler` runs under the OS ConsoleHandlerLock. It takes `CTRL_HOOK` only to clone
//   the hook, drops it, calls `wake()` holding nothing of ours, and then waits on the hook's
//   `Completion`, a leaf lock never held while another is taken.
// - `install_shutdown_signals` and `ShutdownSignalGuard::drop` hold `CTRL_REG_LOCK` and release
//   `CTRL_HOOK` before calling `SetConsoleCtrlHandler`, which takes the OS lock.
// - Waiting is not locking: a handler blocked in `Completion::wait` holds the OS lock until the
//   broker completes. So `ShutdownSignalGuard::drop` completes the latch FIRST, before it takes
//   `CTRL_REG_LOCK` or calls `SetConsoleCtrlHandler` (which would wait on that same OS lock), and the
//   broker's shutdown path never touches the console handler list. A late `complete` is bounded by
//   `TERMINATING_EVENT_BUDGET`, after which the handler returns and Windows ends the process.
static CTRL_REG_LOCK: Mutex<bool> = Mutex::new(false);
static CTRL_HOOK: Mutex<Option<CtrlHook>> = Mutex::new(None);

// SAFETY: Windows calls this handler on a thread it creates for the event (not an async POSIX
// signal context); locking a short non-reentrant mutex to clone the hook and dropping the lock
// BEFORE invoking `wake()` or waiting avoids holding a global mutex across caller callbacks.
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> i32 {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cloned = {
            let guard = CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            guard.as_ref().map(|hook| (Arc::clone(&hook.flag), Arc::clone(&hook.wake), Arc::clone(&hook.completion)))
        };
        if let Some((flag, wake, completion)) = cloned {
            flag.store(true, Ordering::Release);
            wake();
            if is_terminating_event(ctrl_type) {
                completion.wait(TERMINATING_EVENT_BUDGET);
            }
            return 1;
        }
        0
    }))
    .unwrap_or(0)
}

/// Delivers `ctrl_type` to the registered console control handler as Windows would, returning
/// whether a handler took it. For tests that cannot raise `CTRL_CLOSE_EVENT` (which
/// `GenerateConsoleCtrlEvent` cannot send).
#[doc(hidden)]
pub fn deliver_console_ctrl_event(ctrl_type: u32) -> bool {
    // SAFETY: calls our own handler directly; it touches only Rust-owned statics and is fenced by
    // `catch_unwind`, exactly as on an OS control thread.
    unsafe { console_ctrl_handler(ctrl_type) != 0 }
}

/// Guard keeping a Windows `SetConsoleCtrlHandler` registration active until dropped.
///
/// Dropping it tells a handler holding back a close, logoff or shutdown event that the broker has
/// finished shutting down, so it is dropped once `run_control_reactor` has returned.
pub struct ShutdownSignalGuard {
    completion: Arc<Completion>,
}

impl Drop for ShutdownSignalGuard {
    fn drop(&mut self) {
        // First, holding no lock: release any handler waiting on a terminating event (see the lock
        // order above).
        self.completion.complete();
        let old = {
            let mut active = CTRL_REG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let old = {
                let mut guard = CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner());
                guard.take()
            };
            // SAFETY: removes the exact handler registered in `install_shutdown_signals` while
            // `CTRL_REG_LOCK` serializes registration and `CTRL_HOOK` is NOT held (DAG order).
            unsafe {
                SetConsoleCtrlHandler(Some(console_ctrl_handler), 0);
            }
            *active = false;
            old
        };
        drop(old);
    }
}

/// Installs a Windows console control handler (`Ctrl+C`, `Ctrl+Break`, close, logoff, shutdown) that
/// sets `flag` and calls `wake` so the broker shuts down cleanly. For close, logoff and shutdown, after
/// which Windows ends the process as soon as the handler returns, the handler then waits (at most
/// [`TERMINATING_EVENT_BUDGET`]) until the returned guard is dropped.
pub fn install_shutdown_signals(
    flag: Arc<AtomicBool>,
    wake: impl Fn() + Send + Sync + 'static,
) -> io::Result<ShutdownSignalGuard> {
    let mut active = CTRL_REG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if *active {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, "shutdown signal handler already installed"));
    }
    let completion = Arc::new(Completion::default());
    {
        let mut guard = CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(CtrlHook { flag, wake: Arc::new(wake), completion: Arc::clone(&completion) });
    }
    // SAFETY: registers a valid `extern "system"` console control callback while `CTRL_REG_LOCK`
    // serializes registration and `CTRL_HOOK` is NOT held (strict DAG: `CTRL_REG_LOCK -> OS -> CTRL_HOOK`).
    let ok = unsafe { SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) } != 0;
    if !ok {
        // Capture Win32 `GetLastError()` BEFORE locking `CTRL_HOOK` or dropping caller `wake`.
        let err = io::Error::last_os_error();
        let old = {
            let mut guard = CTRL_HOOK.lock().unwrap_or_else(|e| e.into_inner());
            guard.take()
        };
        drop(active);
        drop(old);
        return Err(err);
    }
    *active = true;
    Ok(ShutdownSignalGuard { completion })
}

fn owned_by(pipe: &impl AsHandle, sid: &widestring::U16CStr) -> io::Result<bool> {
    let handle = pipe.as_handle().as_raw_handle() as HANDLE;
    // SAFETY: `handle` is borrowed from a live pipe. `GetSecurityInfo` allocates `descriptor`
    // and `ConvertSidToStringSidW` allocates `text`; both are wrapped in `LocalMem` RAII guards
    // immediately on success so every return or unwind path releases them via `LocalFree`.
    unsafe {
        let mut owner: PSID = std::ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let _descriptor_guard = crate::security_windows::LocalMem(descriptor as HLOCAL);
        let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(owner, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let Some(text_nn) = std::ptr::NonNull::new(text) else {
            return Err(io::Error::other("ConvertSidToStringSidW returned null"));
        };
        let _text_guard = crate::security_windows::LocalMem(text_nn.as_ptr().cast::<core::ffi::c_void>() as HLOCAL);
        Ok(crate::transport::is_same_user(Some(widestring::U16CStr::from_ptr_str(text_nn.as_ptr())), sid))
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::sync::Arc;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    use interprocess::local_socket::prelude::*;
    use interprocess::local_socket::{GenericFilePath, ListenerOptions, Stream, ToFsName};
    use interprocess::os::windows::local_socket::ListenerOptionsExt;

    use super::*;

    #[test]
    fn bind_error_is_held_only_when_the_holder_is_this_user() {
        let denied = || io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32);
        let busy = || io::Error::from_raw_os_error(ERROR_PIPE_BUSY as i32);
        assert!(matches!(classify_bind_error(denied(), || Holder::ThisUser), crate::OsError::AlreadyHeld));
        assert!(matches!(classify_bind_error(busy(), || Holder::ThisUser), crate::OsError::AlreadyHeld));
        assert!(matches!(classify_bind_error(denied(), || Holder::Gone), crate::OsError::AlreadyHeld));
        assert!(matches!(
            classify_bind_error(io::Error::new(io::ErrorKind::AddrInUse, "in use"), || Holder::ThisUser),
            crate::OsError::AlreadyHeld
        ));
        assert!(matches!(classify_bind_error(denied(), || Holder::AnotherUser), crate::OsError::HeldByAnotherUser));
        assert!(matches!(classify_bind_error(busy(), || Holder::AnotherUser), crate::OsError::HeldByAnotherUser));
        let unknown = classify_bind_error(denied(), || Holder::Unknown(io::Error::from(io::ErrorKind::TimedOut)));
        assert!(
            matches!(&unknown, crate::OsError::Io { source, .. } if source.kind() == io::ErrorKind::TimedOut),
            "an unanswering holder is an I/O error, not a running broker: {unknown:?}"
        );
        // An error that does not mean "the name is taken" is passed through without asking anyone.
        let other = classify_bind_error(io::Error::new(io::ErrorKind::NotFound, "missing"), || {
            panic!("probe must not run for an error that does not mean the name is taken")
        });
        assert!(matches!(other, crate::OsError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound));

        assert_eq!(wait_millis(Duration::ZERO), 1, "0 would mean NMPWAIT_USE_DEFAULT_WAIT");
        assert_eq!(wait_millis(Duration::from_micros(400)), 1);
        assert_eq!(wait_millis(Duration::from_millis(1500)), 1500);
        assert_eq!(
            wait_millis(Duration::from_secs(u64::MAX)),
            u32::MAX - 1,
            "u32::MAX would mean NMPWAIT_WAIT_FOREVER"
        );
    }

    /// A name that was taken when the bind failed but is gone by the time it is asked about belonged
    /// to a broker that has just exited: still "held", so the proxy polls and respawns.
    #[test]
    fn bind_error_for_a_name_already_gone_is_held() {
        let name = format!(r"\\.\pipe\apack-v2-os-gone-{}", std::process::id());
        let mapped = map_bind_error(&name, io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        assert!(matches!(mapped, crate::OsError::AlreadyHeld), "a vanished holder reads as held: {mapped:?}");
    }

    /// A pipe name already taken by this user's own listener is a broker already running.
    #[test]
    fn second_bind_of_own_pipe_is_already_held() {
        let name = format!(r"\\.\pipe\apack-v2-os-own-held-{}", std::process::id());
        let _first = crate::transport::bind_local_listener(&name).expect("first bind");
        let second = crate::transport::bind_local_listener(&name);
        assert!(matches!(second, Err(crate::OsError::AlreadyHeld)), "own pipe must read as held: {second:?}");
    }

    /// Creates a pipe at `name` owned by `BUILTIN\Administrators` rather than this user, with `dacl`.
    ///
    /// An owner other than the creating user needs a token that may assign it: an elevated
    /// administrator's (as GitHub's `windows-latest` runner has), where `BA` carries
    /// `SE_GROUP_OWNER`. That is the closest a single-account CI can come to another user's pipe.
    fn squat_as_administrators(name: &str, dacl: &str) -> interprocess::local_socket::Listener {
        let sddl = widestring::U16CString::from_str(format!("O:BA{dacl}")).expect("sddl");
        let sd = interprocess::os::windows::security_descriptor::SecurityDescriptor::deserialize(&sddl)
            .expect("parse squatter descriptor");
        ListenerOptions::new()
            .name(name.to_owned().to_fs_name::<GenericFilePath>().expect("pipe name"))
            .security_descriptor(sd)
            .create_sync()
            .unwrap_or_else(|err| {
                panic!(
                    "creating a pipe owned by BUILTIN\\Administrators needs an elevated token \
                     (GitHub's windows-latest runner has one): {err}"
                )
            })
    }

    /// Medium 19: a name held by another account is not "already running", whether that pipe
    /// admits this user (the owner check answers) or refuses it (the DACL answers).
    #[test]
    fn bind_over_another_owners_pipe_is_held_by_another_user() {
        let open_name = format!(r"\\.\pipe\apack-v2-os-squat-open-{}", std::process::id());
        let _open_squat = squat_as_administrators(&open_name, "D:P(A;;GA;;;WD)");
        let open = crate::transport::bind_local_listener(&open_name);
        assert!(
            matches!(open, Err(crate::OsError::HeldByAnotherUser)),
            "a pipe that admits us but is owned by another account must not read as our broker: {open:?}"
        );

        let shut_name = format!(r"\\.\pipe\apack-v2-os-squat-shut-{}", std::process::id());
        let _shut_squat = squat_as_administrators(&shut_name, "D:P(A;;GA;;;SY)");
        let refused = crate::transport::connect_local_stream(&shut_name).map(|_| ()).expect_err("DACL refuses us");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(refused.to_string().contains("another account"), "unhelpful refusal: {refused}");
        let shut = crate::transport::bind_local_listener(&shut_name);
        assert!(
            matches!(shut, Err(crate::OsError::HeldByAnotherUser)),
            "a pipe that refuses us cannot be ours (our DACL grants us GA): {shut:?}"
        );
    }

    /// Medium 19: a pipe whose every instance stays busy bounds both the client's connect and the
    /// bind's probe; neither waits forever and the bind does not say "already running".
    #[test]
    fn busy_pipe_bounds_connect_and_bind() {
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};

        let name = format!(r"\\.\pipe\apack-v2-os-busy-{}", std::process::id());
        let wide = widestring::U16CString::from_str(&name).expect("name");
        // SAFETY: `wide` is NUL-terminated and outlives the call; one instance at most, default
        // security; the handle is checked and owned immediately.
        let server = unsafe {
            let raw =
                CreateNamedPipeW(wide.as_ptr(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 4096, 4096, 0, std::ptr::null());
            assert_ne!(raw, INVALID_HANDLE_VALUE, "create single-instance pipe: {}", io::Error::last_os_error());
            OwnedHandle::from_raw_handle(raw as RawHandle)
        };
        // Occupy the only instance.
        let _occupant = connect_pipe(&name, PIPE_CONNECT_TIMEOUT).expect("first client takes the only instance");

        let (tx, rx) = channel();
        let connect_name = name.clone();
        std::thread::spawn(move || {
            let started = std::time::Instant::now();
            let outcome = crate::transport::connect_local_stream(&connect_name).map(|_| ());
            let _ = tx.send((outcome, started.elapsed()));
        });
        let (outcome, waited) = rx
            .recv_timeout(Duration::from_secs(15))
            .expect("connect to a pipe with no free instance must give up within its timeout, not wait forever");
        let err = outcome.expect_err("no instance is free");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("stayed busy"), "the timeout must say why: {err}");
        // A lower bound only: a loaded machine can only make the wait longer. Below it, the client gave
        // up without waiting for an instance to come free.
        assert!(
            waited + Duration::from_millis(250) >= PIPE_CONNECT_TIMEOUT,
            "connect gave up after {waited:?}, before waiting out {PIPE_CONNECT_TIMEOUT:?}"
        );

        let bind_name = name.clone();
        let (btx, brx) = channel();
        std::thread::spawn(move || {
            let _ = btx.send(crate::transport::bind_local_listener(&bind_name).map(|_| ()));
        });
        let bound = brx.recv_timeout(Duration::from_secs(15)).expect("bind's probe must be bounded too");
        assert!(
            matches!(&bound, Err(crate::OsError::Io { source, .. }) if source.kind() == io::ErrorKind::TimedOut),
            "an unanswering holder must not read as our broker already running: {bound:?}"
        );
        drop(server);
    }

    /// Medium 19: a client that finds every instance busy waits (`WaitNamedPipeW`) and connects to the
    /// instance that comes free, within its timeout.
    #[test]
    fn busy_pipe_connect_takes_the_instance_that_comes_free() {
        use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
        use windows_sys::Win32::System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE};

        let name = format!(r"\\.\pipe\apack-v2-os-busy-free-{}", std::process::id());
        let wide = widestring::U16CString::from_str(&name).expect("name");
        let instance = || {
            // SAFETY: `wide` is NUL-terminated and outlives the call; two instances at most, default
            // security; the handle is checked and owned immediately.
            unsafe {
                let raw = CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    PIPE_TYPE_BYTE,
                    2,
                    4096,
                    4096,
                    0,
                    std::ptr::null(),
                );
                assert_ne!(raw, INVALID_HANDLE_VALUE, "create pipe instance: {}", io::Error::last_os_error());
                OwnedHandle::from_raw_handle(raw as RawHandle)
            }
        };
        // Both instances taken; the first keeps the name alive throughout.
        let first = instance();
        let _first_client = connect_pipe(&name, PIPE_CONNECT_TIMEOUT).expect("the first instance");
        let second = instance();
        let second_client = connect_pipe(&name, PIPE_CONNECT_TIMEOUT).expect("the second instance");

        let (tx, rx) = channel();
        let connect_name = name.clone();
        std::thread::spawn(move || {
            let _ = tx.send(connect_pipe(&connect_name, Duration::from_secs(30)).map(|_| ()));
        });
        // Time for the client to find both instances busy and wait for one.
        std::thread::sleep(Duration::from_secs(1));
        assert!(rx.try_recv().is_err(), "the client waits while every instance is busy");
        drop(second_client);
        drop(second);
        let _third = instance();
        let outcome = rx.recv_timeout(Duration::from_secs(30)).expect("connect returns once an instance is free");
        outcome.expect("the client connects to the instance that came free");
        drop(first);
    }

    /// Impersonates the client of `pipe` on this thread just long enough to read the impersonation
    /// level its token carries, and reverts. `Err` holds the Win32 error of the step that failed.
    fn client_impersonation_level(pipe: &impl AsHandle) -> Result<i32, u32> {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError};
        use windows_sys::Win32::Security::{GetTokenInformation, RevertToSelf, TOKEN_QUERY, TokenImpersonationLevel};
        use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
        use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        let handle = pipe.as_handle().as_raw_handle() as HANDLE;
        // SAFETY: `handle` is a live server-side pipe. Once impersonation succeeds this thread runs
        // as the client until `RevertToSelf`, which is called on every path before returning; a
        // revert that fails aborts rather than let the test thread go on as someone else. The token
        // handle is closed on every path, and `level` is an `i32` out-buffer of the size passed.
        unsafe {
            if ImpersonateNamedPipeClient(handle) == 0 {
                return Err(GetLastError());
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let mut level: i32 = -1;
            let mut len: u32 = 0;
            // `OpenAsSelf = TRUE`: an identification-level token cannot itself open its token.
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) != 0;
            let read = opened
                && GetTokenInformation(
                    token,
                    TokenImpersonationLevel,
                    std::ptr::from_mut(&mut level).cast(),
                    size_of::<i32>() as u32,
                    &mut len,
                ) != 0;
            let result = if read { Ok(level) } else { Err(GetLastError()) };
            if !token.is_null() {
                CloseHandle(token);
            }
            if RevertToSelf() == 0 {
                std::process::abort();
            }
            result
        }
    }

    /// LOW (was H5): the client end is opened at identification level, so a server can learn who
    /// connected but cannot act as them, from the moment it connects. The audit's downgrade rested
    /// on Windows refusing `ImpersonateNamedPipeClient` until the server has read from the pipe;
    /// Windows CI granted it before any read, so this level is the protection, not that.
    #[test]
    fn client_end_admits_identification_only_before_and_after_a_read() {
        use windows_sys::Win32::Security::SecurityIdentification;

        let name = format!(r"\\.\pipe\apack-v2-os-sqos-{}", std::process::id());
        let listener = crate::transport::bind_local_listener(&name).expect("bind");
        let connect_name = name.clone();
        let client_th = std::thread::spawn(move || crate::transport::connect_local_stream(&connect_name));
        let server = listener.accept().expect("accept");
        let client = client_th.join().expect("join").expect("connect");
        let Stream::NamedPipe(server_pipe) = &server;

        assert_eq!(
            client_impersonation_level(server_pipe),
            Ok(SecurityIdentification),
            "before any read, a server learns who connected and no more"
        );

        (&client).write_all(b"x").expect("client writes");
        let mut byte = [0u8; 1];
        (&server).read_exact(&mut byte).expect("server reads");
        assert_eq!(
            client_impersonation_level(server_pipe),
            Ok(SecurityIdentification),
            "the client end must be opened with SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION"
        );
    }

    /// The broker relies on its pipe's DACL alone to decide who may connect (no per-connection
    /// check after accept), so read that DACL back off a live listener: protected, and exactly two
    /// allow ACEs, full access for this user and for `SYSTEM`.
    #[test]
    fn listener_dacl_admits_only_this_user_and_system() {
        use windows_sys::Win32::Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, DACL_SECURITY_INFORMATION, GetAce,
            GetAclInformation, GetSecurityDescriptorControl, SE_DACL_PROTECTED,
        };
        use windows_sys::Win32::Storage::FileSystem::FILE_ALL_ACCESS;
        /// `ACCESS_ALLOWED_ACE_TYPE` (`winnt.h`).
        const ACCESS_ALLOWED: u8 = 0;

        let name = format!(r"\\.\pipe\apack-v2-os-dacl-{}", std::process::id());
        let _listener = crate::transport::bind_local_listener(&name).expect("bind");
        let Stream::NamedPipe(client) = crate::transport::connect_local_stream(&name).expect("connect");
        let handle = client.as_handle().as_raw_handle() as HANDLE;

        let mut trustees = Vec::new();
        // SAFETY: `handle` is a live client pipe opened with READ_CONTROL (in GENERIC_READ).
        // `GetSecurityInfo` allocates `descriptor`, freed by `LocalMem`; `dacl` points into it.
        // Every ACE pointer comes from `GetAce` for an index below the ACL's own count, and each is an
        // `ACCESS_ALLOWED_ACE` once its header type says so; its SID starts at `SidStart`.
        unsafe {
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let rc = GetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(rc, 0, "GetSecurityInfo(DACL): {}", io::Error::from_raw_os_error(rc as i32));
            let _guard = crate::security_windows::LocalMem(descriptor as HLOCAL);
            assert!(!dacl.is_null(), "a null DACL grants everyone everything");

            let mut control: u16 = 0;
            let mut revision: u32 = 0;
            assert_ne!(GetSecurityDescriptorControl(descriptor, &mut control, &mut revision), 0);
            assert_ne!(control & SE_DACL_PROTECTED, 0, "DACL must be protected from inheritance");

            let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
            assert_ne!(
                GetAclInformation(
                    dacl,
                    std::ptr::from_mut(&mut info).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation
                ),
                0
            );
            for index in 0..info.AceCount {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                assert_ne!(GetAce(dacl, index, &mut ace), 0);
                let allowed = &*ace.cast::<ACCESS_ALLOWED_ACE>();
                assert_eq!(allowed.Header.AceType, ACCESS_ALLOWED, "only allow ACEs are expected");
                assert_eq!(allowed.Mask, FILE_ALL_ACCESS, "GA resolves to FA on a pipe");
                let sid = std::ptr::from_ref(&allowed.SidStart).cast_mut().cast::<core::ffi::c_void>();
                let mut text: windows_sys::core::PWSTR = std::ptr::null_mut();
                assert_ne!(ConvertSidToStringSidW(sid, &mut text), 0);
                let _text_guard = crate::security_windows::LocalMem(text.cast::<core::ffi::c_void>() as HLOCAL);
                trustees.push(widestring::U16CStr::from_ptr_str(text).to_string_lossy());
            }
        }
        trustees.sort();
        let mut expected =
            vec![crate::security::current_user_sid().expect("sid").to_string_lossy(), "S-1-5-18".to_owned()];
        expected.sort();
        assert_eq!(trustees, expected, "the pipe must admit this user and SYSTEM and nobody else");
    }

    #[test]
    fn pipe_owner_check_let_go_and_hang_up() {
        let name = format!(r"\\.\pipe\apack-v2-os-test-{}", std::process::id());
        let listener = ListenerOptions::new()
            .name(name.clone().to_fs_name::<GenericFilePath>().expect("pipe name"))
            .security_descriptor(crate::security::owner_only_security_descriptor().expect("owner descriptor"))
            .create_sync()
            .expect("create pipe");

        let connect_name = name.clone();
        let client_th = std::thread::spawn(move || {
            Stream::connect(connect_name.to_fs_name::<GenericFilePath>().expect("name")).expect("connect")
        });
        let server = Arc::new(listener.accept().expect("accept"));
        let Stream::NamedPipe(client) = client_th.join().expect("join");

        assert!(owned_by_this_user(&client).expect("owner check"));
        let system = widestring::U16CString::from_str("S-1-5-18").expect("system sid");
        assert!(!owned_by(&client, &system).expect("not SYSTEM"));

        (&*server).write_all(b"preserved\n").expect("write");

        let (tx, rx) = channel();
        std::thread::spawn({
            let server = Arc::clone(&server);
            move || {
                let mut buf = [0u8; 16];
                let mut reader: &Stream = &server;
                let _ = tx.send(reader.read(&mut buf).map_err(|e| e.raw_os_error()));
            }
        });

        let mut cancelled = false;
        let start = std::time::Instant::now();
        let outcome = loop {
            assert!(start.elapsed() < Duration::from_secs(10));
            let Stream::NamedPipe(pipe) = &*server;
            cancelled |= let_go(pipe, || {});
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(res) => break res,
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(e) => panic!("reader exited unexpectedly: {e}"),
            }
        };
        assert!(cancelled);
        assert_eq!(outcome, Err(Some(995)));
        drop(server);

        let mut got = String::new();
        let _ = (&client).read_to_string(&mut got);
        assert_eq!(got, "preserved\n");

        // Second pipe: let_go on an idle pipe with no pending I/O cancels nothing (returns false),
        // and hang_up disconnects a connected idle pipe (returns true) then false on repeat.
        let idle_name = format!(r"\\.\pipe\apack-v2-os-hangup-{}", std::process::id());
        let idle_listener = ListenerOptions::new()
            .name(idle_name.clone().to_fs_name::<GenericFilePath>().expect("name"))
            .create_sync()
            .expect("idle pipe");
        let idle_th = std::thread::spawn(move || {
            Stream::connect(idle_name.to_fs_name::<GenericFilePath>().expect("name")).expect("connect idle")
        });
        let Stream::NamedPipe(idle_server) = idle_listener.accept().expect("accept idle");
        let _idle_client = idle_th.join().expect("join idle");
        assert!(!let_go(&idle_server, || {}));
        assert!(hang_up(&idle_server));
        assert!(!hang_up(&idle_server));

        // Audit-8 L6: `wrap_client_handle` calls `assume_flushed()` to clear `TryFrom<OwnedHandle>`'s
        // initial `NeedsFlushVal::Once`. Verify by writing a byte directly to the raw client handle
        // before wrapping, keeping the server silent for 500 ms, and confirming `pipe.inner().flush()`
        // returns immediately instead of blocking in `FlushFileBuffers`.
        let flush_name = format!(r"\\.\pipe\apack-v2-os-client-flush-{}", std::process::id());
        let flush_listener = ListenerOptions::new()
            .name(flush_name.clone().to_fs_name::<GenericFilePath>().expect("flush pipe name"))
            .security_descriptor(crate::security::owner_only_security_descriptor().expect("owner descriptor"))
            .create_sync()
            .expect("create flush pipe");
        let open_flush = flush_name.clone();
        let raw_client_th = std::thread::spawn(move || {
            std::fs::OpenOptions::new().read(true).write(true).open(&open_flush).expect("open raw client pipe")
        });
        let silent_server = flush_listener.accept().expect("accept silent server");
        let mut raw_file = raw_client_th.join().expect("join raw client");
        raw_file.write_all(b"x").expect("write raw byte before wrap");
        let Stream::NamedPipe(wrapped) = wrap_client_handle(OwnedHandle::from(raw_file)).expect("wrap client");
        let releaser = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            drop(silent_server);
        });
        let flush_start = std::time::Instant::now();
        wrapped.inner().flush().expect("assume_flushed skips FlushFileBuffers");
        let elapsed = flush_start.elapsed();
        drop(wrapped);
        releaser.join().expect("join releaser");
        assert!(elapsed < Duration::from_millis(250), "flush blocked for {elapsed:?}; assume_flushed missing?");
    }

    #[test]
    fn shutdown_signal_guard_registers_invokes_and_unregisters() {
        let flag = Arc::new(AtomicBool::new(false));
        let woke = Arc::new(AtomicBool::new(false));
        let woke_cb = Arc::clone(&woke);
        let guard = install_shutdown_signals(Arc::clone(&flag), move || {
            woke_cb.store(true, Ordering::Release);
        })
        .expect("install console ctrl handler");
        let dup = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {});
        assert_eq!(dup.err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
        // SAFETY: invoking the registered callback directly simulates an OS console control event.
        assert_eq!(unsafe { console_ctrl_handler(0) }, 1);
        assert!(flag.load(Ordering::Acquire));
        assert!(woke.load(Ordering::Acquire));
        drop(guard);
        // SAFETY: after dropping the guard, CTRL_HOOK is cleared and the callback returns 0.
        assert_eq!(unsafe { console_ctrl_handler(0) }, 0);
        // Panicking wake callback must be fenced inside `catch_unwind` and return 0 without aborting.
        let panic_guard = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {
            panic!("synthetic ctrl handler panic");
        })
        .expect("install panicking ctrl handler");
        // SAFETY: invokes the registered callback directly; `catch_unwind` prevents unwinding across FFI.
        assert_eq!(unsafe { console_ctrl_handler(0) }, 0);
        drop(panic_guard);
    }

    /// Medium 20: Windows ends the process as soon as the handler returns for close, logoff and
    /// shutdown, so for those the handler must hold the event until the broker has shut down (the
    /// guard is dropped), and for Ctrl+C / Ctrl+Break, after which the process lives on, it must not.
    #[test]
    fn terminating_console_events_wait_for_shutdown_and_others_do_not() {
        use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};

        assert!(TERMINATING_EVENT_BUDGET < Duration::from_secs(5), "must return before Windows' 5 s time-out");

        for event in [CTRL_C_EVENT, CTRL_BREAK_EVENT] {
            let flag = Arc::new(AtomicBool::new(false));
            let guard = install_shutdown_signals(Arc::clone(&flag), || {}).expect("install");
            // Returns with the guard still alive: nothing waits for the broker here.
            assert!(deliver_console_ctrl_event(event));
            assert!(flag.load(Ordering::Acquire));
            drop(guard);
        }

        for event in [CTRL_CLOSE_EVENT, CTRL_LOGOFF_EVENT, CTRL_SHUTDOWN_EVENT] {
            let flag = Arc::new(AtomicBool::new(false));
            let (woke_tx, woke_rx) = channel();
            let guard = install_shutdown_signals(Arc::clone(&flag), move || {
                let _ = woke_tx.send(());
            })
            .expect("install");
            let (ret_tx, ret_rx) = channel();
            std::thread::spawn(move || {
                let _ = ret_tx.send(deliver_console_ctrl_event(event));
            });
            woke_rx.recv_timeout(Duration::from_secs(10)).expect("handler must wake the broker first");
            assert!(flag.load(Ordering::Acquire));
            assert!(
                ret_rx.recv_timeout(Duration::from_millis(500)).is_err(),
                "event {event}: the handler returned while the broker was still shutting down, and Windows \
                 ends the process when it returns"
            );
            drop(guard);
            assert_eq!(
                ret_rx.recv_timeout(Duration::from_secs(2)),
                Ok(true),
                "event {event}: dropping the guard must release the handler at once, not at the end of its \
                 {} ms budget",
                TERMINATING_EVENT_BUDGET.as_millis()
            );
        }

        // The wait is bounded even if the broker never finishes.
        let stuck = Completion::default();
        assert!(!stuck.wait(Duration::from_millis(20)));
        stuck.complete();
        assert!(stuck.wait(Duration::ZERO), "a completed latch does not wait");
        assert!(!is_terminating_event(0) && !is_terminating_event(1) && !is_terminating_event(3));
    }

    /// LOW: a detached broker leaves the proxy's job when that job allows breakaway, and is still
    /// started (inside the job) when it does not.
    #[test]
    fn spawn_detached_breaks_away_from_a_job_that_allows_it_and_falls_back_otherwise() {
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_BREAKAWAY_OK,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, QueryInformationJobObject,
            SetInformationJobObject,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;

        struct ReapGuard(DetachedChild);
        impl Drop for ReapGuard {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        /// A job with `limits`, owned; the test process is put in it, which nothing undoes (each
        /// test runs in a process of its own under nextest).
        fn job_with(limits: u32) -> OwnedHandle {
            // SAFETY: creates an unnamed job and sets its extended limits from a zeroed, correctly
            // sized structure; the handle is checked and owned immediately.
            unsafe {
                let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                assert!(!job.is_null(), "CreateJobObjectW: {}", io::Error::last_os_error());
                let job = OwnedHandle::from_raw_handle(job as RawHandle);
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = limits;
                assert_ne!(
                    SetInformationJobObject(
                        job.as_raw_handle() as HANDLE,
                        JobObjectExtendedLimitInformation,
                        std::ptr::from_ref(&info).cast(),
                        size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    ),
                    0
                );
                assert_ne!(AssignProcessToJobObject(job.as_raw_handle() as HANDLE, GetCurrentProcess()), 0);
                job
            }
        }

        fn in_job(child: &DetachedChild, job: &OwnedHandle) -> bool {
            let mut result = 0;
            // SAFETY: both handles are live; `result` is a valid out-pointer.
            let ok =
                unsafe { IsProcessInJob(child.as_raw_handle() as HANDLE, job.as_raw_handle() as HANDLE, &mut result) };
            assert_ne!(ok, 0);
            result != 0
        }

        fn sleeper() -> crate::transport::DetachedCommand {
            let sys = std::env::var_os("SystemRoot")
                .map_or_else(|| std::path::PathBuf::from(r"C:\Windows"), std::path::PathBuf::from);
            let mut cmd = crate::transport::DetachedCommand::new(sys.join("System32").join("cmd.exe"));
            cmd.args(["/C", "ping -n 30 127.0.0.1 >nul"]);
            cmd
        }

        // A job this test process was already in (a CI runner's) decides breakaway too; read it first.
        // SAFETY: `GetCurrentProcess` is a pseudo-handle; a null job asks about any job; `outer` and
        // `info` are valid out-pointers, and a null job handle queries the caller's own job.
        let outer_forbids_breakaway = unsafe {
            let mut outer = 0;
            assert_ne!(IsProcessInJob(GetCurrentProcess(), std::ptr::null_mut(), &mut outer), 0);
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            outer != 0
                && QueryInformationJobObject(
                    std::ptr::null_mut(),
                    JobObjectExtendedLimitInformation,
                    std::ptr::from_mut(&mut info).cast(),
                    size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                    std::ptr::null_mut(),
                ) != 0
                && info.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_BREAKAWAY_OK == 0
        };

        let permissive = job_with(JOB_OBJECT_LIMIT_BREAKAWAY_OK);
        let broke_away =
            ReapGuard(crate::transport::spawn_detached(&sleeper()).expect("spawn in a job that allows breakaway"));
        if outer_forbids_breakaway {
            eprintln!(
                "note: this test process was already in a job that forbids breakaway; only the fallback is checked"
            );
            assert!(in_job(&broke_away.0, &permissive), "fallback must still start the broker");
        } else {
            assert!(!in_job(&broke_away.0, &permissive), "a job that allows breakaway must not keep the broker");
        }

        let strict = job_with(0);
        let kept = ReapGuard(
            crate::transport::spawn_detached(&sleeper()).expect("a job that forbids breakaway must not stop the spawn"),
        );
        assert!(in_job(&kept.0, &strict), "without breakaway the broker starts inside the job, as before");
        drop((broke_away, kept));
    }

    #[test]
    fn configure_detached_command_detaches_child_from_console() {
        const CHILD_ENV: &str = "APACK_TEST_CHECK_DETACHED_CONSOLE";
        if std::env::var_os(CHILD_ENV).is_some() {
            // SAFETY: `GetConsoleCP` queries the attached console code page (0 when detached).
            let cp = unsafe { GetConsoleCP() };
            println!("CONSOLE_CP={cp}");
            prepare_detached_daemon(false);
            let _ = std::io::stderr().write_all(b"SUPERVISED_STDERR_KEPT\n");
            let _ = std::io::stderr().flush();
            prepare_detached_daemon(true);
            let _ = std::io::stderr().write_all(b"POST_DETACH_MUST_GO_TO_NUL\n");
            let mut sink = Vec::new();
            let _ = std::io::stdin().read_to_end(&mut sink);
            return;
        }
        for bad in ["foo.bat", "foo.CMD", "C:\\tmp\\evil.bat.", "C:\\tmp\\evil.cmd. ", "a\\b.BaT "] {
            assert!(is_batch_script_path(std::path::Path::new(bad)), "must reject batch script {bad:?}");
        }
        for ok in ["C:\\Windows\\System32\\cmd.exe", "C:\\tmp\\apack.exe", "C:\\tmp\\noext", "C:\\tmp\\a.bat.exe"] {
            assert!(!is_batch_script_path(std::path::Path::new(ok)), "must allow non-batch {ok:?}");
        }
        assert!(matches!(
            crate::transport::bind_local_listener(r"\\evil\pipe\apack"),
            Err(crate::OsError::UnsafePath(_))
        ));

        let exe = std::env::current_exe().expect("current_exe");
        let mut cmd = std::process::Command::new(exe);
        cmd.args([
            "--exact",
            "transport_windows::tests::configure_detached_command_detaches_child_from_console",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
        struct ReapGuard(Option<std::process::Child>);
        impl Drop for ReapGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }
        configure_detached_command(&mut cmd);
        let mut child = ReapGuard(Some(cmd.spawn().expect("spawn detached test helper")));
        let mut child_stderr = child.0.as_mut().unwrap().stderr.take().expect("piped stderr");
        let (tx, rx) = std::sync::mpsc::channel();
        let stderr_reader = std::thread::spawn(move || {
            let mut buf = String::new();
            let _ = child_stderr.read_to_string(&mut buf);
            let _ = tx.send(buf);
        });
        let stderr_buf = match rx.recv_timeout(Duration::from_secs(3)) {
            Ok(buf) => buf,
            Err(_) => {
                drop(child);
                let _ = stderr_reader.join();
                panic!("prepare_detached_daemon did not close inherited stderr pipe handle before child exit");
            }
        };
        let _ = stderr_reader.join();
        assert_eq!(
            stderr_buf, "SUPERVISED_STDERR_KEPT\n",
            "prepare_detached_daemon(false) must keep stderr and prepare_detached_daemon(true) must redirect to NUL, got: {stderr_buf:?}"
        );
        drop(child.0.as_mut().unwrap().stdin.take());
        let out = child.0.take().unwrap().wait_with_output().expect("wait detached test helper");
        assert!(out.status.success(), "helper failed: {:?}", out.status);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(stdout.contains("CONSOLE_CP=0"), "expected detached child with no console, got: {stdout:?}");
    }

    #[test]
    fn spawn_detached_does_not_inherit_unrelated_parent_pipes_and_connect_pipe_rejects_remote_unc() {
        use crate::transport::{DetachedCommand, spawn_detached as spawn_checked};

        fn sys32(exe: &str) -> std::path::PathBuf {
            std::env::var_os("SystemRoot")
                .map_or_else(|| std::path::PathBuf::from(r"C:\Windows"), std::path::PathBuf::from)
                .join("System32")
                .join(exe)
        }

        // 1. `connect_pipe` refuses remote UNC / non-local / Win32-normalized trailing dot/space paths.
        for bad in [
            r"\\attacker\pipe\apack",
            r"\\?\UNC\attacker\pipe\apack",
            r"\\.\pipe\",
            r"\\.\pipe\.",
            r"\\.\pipe\..",
            r"\\.\pipe\.. ",
            r"\\.\pipe\. ",
            r"\\.\pipe\foo.",
            r"\\.\pipe\foo ",
            r"\\.\pipe\a\b",
            r"\\.\pipe\a/b",
            "\\\\.\\pipe\\a\0b",
            r"C:\Windows\System32\cmd.exe",
            "relative",
        ] {
            assert!(!is_local_pipe_path(bad), "must reject {bad:?}");
            let err = connect_pipe(bad, Duration::from_millis(50)).expect_err("must reject non-local pipe");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        assert!(is_local_pipe_path(r"\\.\pipe\apack-local-test"));
        assert!(is_local_pipe_path(r"\\.\PIPE\apack.local-test"));

        // Relative program path must be rejected before touching `CreateProcessW`.
        assert_eq!(
            spawn_checked(&DetachedCommand::new("cmd.exe")).err().expect("relative program must fail").kind(),
            io::ErrorKind::InvalidInput
        );

        // 2. An inheritable parent pipe (modeling sshd's stdout/stderr) must NOT be inherited by a
        //    `spawn_detached` child, so closing the parent's write end reaches EOF immediately while
        //    the child is still running.
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: std::ptr::null_mut(),
            bInheritHandle: 1,
        };
        let mut r_raw: HANDLE = std::ptr::null_mut();
        let mut w_raw: HANDLE = std::ptr::null_mut();
        // SAFETY: valid out-pointers and initialized `SECURITY_ATTRIBUTES`.
        assert_ne!(unsafe { CreatePipe(&mut r_raw, &mut w_raw, &sa, 0) }, 0);
        // SAFETY: fresh exclusive handles from `CreatePipe`.
        let parent_read = unsafe { OwnedHandle::from_raw_handle(r_raw as RawHandle) };
        // SAFETY: see above.
        let parent_write = unsafe { OwnedHandle::from_raw_handle(w_raw as RawHandle) };

        let mut cmd = DetachedCommand::new(sys32("ping.exe"));
        cmd.args(["-n", "10", "127.0.0.1"]).capture_stderr(true);
        let mut child = spawn_checked(&cmd).expect("spawn detached sleeper");
        drop(parent_write);

        let mut reader = std::fs::File::from(parent_read);
        let (tx, rx) = std::sync::mpsc::channel();
        let reader_thread = std::thread::spawn(move || {
            let mut buf = [0u8; 16];
            let res = reader.read(&mut buf);
            let _ = tx.send(res);
        });
        let eof = rx.recv_timeout(Duration::from_secs(2));
        let _ = child.kill();
        let _ = child.wait();
        let _ = reader_thread.join();
        assert_eq!(
            eof.expect("parent pipe read must hit immediate EOF while detached child is alive").expect("read"),
            0,
            "detached child inherited an unrelated parent pipe handle"
        );

        // 3. Direct coverage of `DetachedCommand`, `DetachedChild`, `wide_os_no_nul`,
        //    `uppercase_utf16_key`, and `build_detached_env_block` (killing all Windows mutants).
        assert_eq!(wide_os_no_nul(OsStr::new("ab")).unwrap(), vec![u16::from(b'a'), u16::from(b'b'), 0]);
        assert!(wide_os_no_nul(OsStr::new("a\0b")).is_err());

        {
            use std::os::windows::ffi::OsStringExt;
            let k_a = uppercase_utf16_key(OsStr::new("a_z"));
            let k_u = uppercase_utf16_key(OsStr::new("A_Z"));
            assert_eq!(k_a, k_u);
            assert!(uppercase_utf16_key(OsStr::new("z")) < uppercase_utf16_key(OsStr::new("_")));
            let s1 = OsString::from_wide(&[u16::from(b'a'), 0xD800]);
            let s2 = OsString::from_wide(&[u16::from(b'a'), 0xD801]);
            assert_eq!(uppercase_utf16_key(&s1), vec![u16::from(b'A'), 0xD800]);
            assert_ne!(uppercase_utf16_key(&s1), uppercase_utf16_key(&s2));

            // BatBadBut guard: `.bat`/`.cmd` (including trailing dots/spaces and unpaired UTF-16
            // surrogates in the stem) must be rejected before `CreateProcessW`.
            assert!(is_batch_script_path(std::path::Path::new(r"C:\tmp\run.bat")));
            assert!(is_batch_script_path(std::path::Path::new(r"C:\tmp\run.CMD.. ")));
            assert!(!is_batch_script_path(std::path::Path::new(r"C:\tmp\apack-terminal.exe")));
            let ill_bat = std::path::PathBuf::from(OsString::from_wide(&[
                u16::from(b'C'),
                u16::from(b':'),
                u16::from(b'\\'),
                0xD800,
                u16::from(b'.'),
                u16::from(b'b'),
                u16::from(b'a'),
                u16::from(b't'),
            ]));
            assert!(is_batch_script_path(&ill_bat));
            let err = spawn_detached(&DetachedCommand::new(&ill_bat)).err().expect("batch script must be rejected");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(plan_stderr_redirect(-1), StderrRedirectPlan::Failed);
            assert_eq!(plan_stderr_redirect(0), StderrRedirectPlan::DupAndClose(0));
            assert_eq!(plan_stderr_redirect(2), StderrRedirectPlan::AlreadyFd2);
            assert_eq!(plan_stderr_redirect(3), StderrRedirectPlan::DupAndClose(3));
        }

        let plain_cmd = DetachedCommand::new(sys32("cmd.exe"));
        assert!(build_detached_env_block(&plain_cmd).unwrap().is_none());

        let mut cleared_empty = DetachedCommand::new(sys32("cmd.exe"));
        cleared_empty.env_clear();
        assert_eq!(
            build_detached_env_block(&cleared_empty).unwrap(),
            Some(vec![0, 0]),
            "env_clear() with no overrides must produce an explicit empty double-NUL env block"
        );

        let mut cleared_one = DetachedCommand::new(sys32("cmd.exe"));
        cleared_one.env("STALE_KEY", "old").env_clear().env("ONLY_KEY", "new");
        let cleared_block = build_detached_env_block(&cleared_one).unwrap().expect("cleared block");
        let cleared_str = String::from_utf16_lossy(&cleared_block);
        assert_eq!(cleared_str, "ONLY_KEY=new\0\0", "env_clear() must not inherit parent environment");

        let mut env_cmd = DetachedCommand::new(sys32("cmd.exe"));
        env_cmd.env("APACK_ENV_TEST_A", "val1").env("=C:", r"C:\").env_remove("APACK_ENV_TEST_REMOVED");
        let block = build_detached_env_block(&env_cmd).unwrap().expect("non-empty env block");
        let block_str = String::from_utf16_lossy(&block);
        assert!(block_str.contains("APACK_ENV_TEST_A=val1\0"));
        assert!(block_str.contains("=C:=C:\\\0"));
        assert!(block.ends_with(&[0, 0]));
        for (bad_k, bad_v) in [("", "1"), ("=", "1"), ("FOO=BAR", "1"), ("A\0B", "1"), ("OK", "V\0W")] {
            let mut bad_cmd = DetachedCommand::new(sys32("cmd.exe"));
            bad_cmd.env(bad_k, bad_v);
            assert!(build_detached_env_block(&bad_cmd).is_err(), "must reject env ({bad_k:?}, {bad_v:?})");
        }

        // Spawn with env + cwd + `capture_stderr(true)` -> capture stderr + exit code via `take_stderr` & `wait`.
        let mut err_cmd = DetachedCommand::new(sys32("cmd.exe"));
        err_cmd
            .args(["/C", "echo WIN_ERR:%APACK_WIN_TAG% 1>&2 & exit /B 7"])
            .env("APACK_WIN_TAG", "42")
            .current_dir(std::env::temp_dir())
            .capture_stderr(true);
        let mut dc = spawn_checked(&err_cmd).expect("spawn detached with stderr & env");
        let mut stderr = dc.take_stderr().expect("detached stderr");
        let mut captured = String::new();
        stderr.read_to_string(&mut captured).expect("read stderr");
        assert_eq!(captured.trim(), "WIN_ERR:42");
        let st = dc.wait().expect("wait detached");
        assert_eq!(st.code(), Some(7));
        assert_eq!(dc.try_wait().expect("try_wait cached").and_then(|s| s.code()), Some(7));

        // Poll `try_wait` on running child (`Ok(None)`) with `capture_stderr(false)`, then `kill` + `wait`.
        let mut live_cmd = DetachedCommand::new(sys32("ping.exe"));
        live_cmd.args(["-n", "10", "127.0.0.1"]).capture_stderr(false);
        let mut live = spawn_checked(&live_cmd).expect("spawn live ping");
        assert!(live.take_stderr().is_none(), "capture_stderr(false) must bind stderr to NUL");
        assert!(live.try_wait().expect("try_wait running").is_none());
        live.kill().expect("kill live ping");
        let killed = live.wait().expect("wait killed ping");
        assert_eq!(killed.code(), Some(1));

        // `try_wait` observes natural exit code 9, and `kill` on an already-exited unpolled child
        // (even one exiting with `259 == STILL_ACTIVE`) returns `Ok(())`.
        let mut exit9 = DetachedCommand::new(sys32("cmd.exe"));
        exit9.args(["/C", "exit /B 9"]);
        let mut c9 = spawn_checked(&exit9).expect("spawn exit 9");
        let deadline = Instant::now() + Duration::from_secs(5);
        let polled = loop {
            if let Some(st) = c9.try_wait().expect("try_wait exit 9") {
                break st;
            }
            assert!(Instant::now() < deadline, "timed out polling exit 9");
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(polled.code(), Some(9));
        assert_eq!(c9.wait().expect("wait cached exit 9").code(), Some(9));

        let mut fast = DetachedCommand::new(sys32("cmd.exe"));
        fast.args(["/C", "exit /B 259"]);
        let mut c_fast = spawn_checked(&fast).expect("spawn exit 259");
        // Wait directly on the OS handle without updating `c_fast.status`, then verify `kill()` succeeds.
        // SAFETY: `c_fast.as_raw_handle()` is a live process handle owned by `c_fast`.
        assert_eq!(unsafe { WaitForSingleObject(c_fast.as_raw_handle() as HANDLE, 5_000) }, WAIT_OBJECT_0);
        c_fast.kill().expect("kill on already-exited child (even exit code 259) must succeed");
        assert_eq!(c_fast.wait().expect("wait exit 259").code(), Some(259));

        // Deterministic `TerminateProcess` failure on a live handle lacking `PROCESS_TERMINATE`:
        // `WaitForSingleObject` fails (no `SYNCHRONIZE`), so `kill()` MUST return `Err(...)`.
        {
            use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
            // SAFETY: querying the current PID with `PROCESS_QUERY_LIMITED_INFORMATION` returns a valid handle.
            let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, std::process::id()) };
            assert!(!raw.is_null(), "OpenProcess(self, QUERY_LIMITED) failed");
            // SAFETY: `raw` is a freshly opened non-null process handle owned exclusively here.
            let handle = unsafe { OwnedHandle::from_raw_handle(raw as RawHandle) };
            let mut ro_child = DetachedChild(DetachedInner::Direct { process: handle, stderr: None, status: None });
            assert!(ro_child.kill().is_err(), "kill() on a live handle without PROCESS_TERMINATE must fail");
        }
    }
}
