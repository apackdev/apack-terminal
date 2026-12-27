//! Windows ConPTY session spawning, owned end to end.
//!
//! `portable-pty` started the child with a plain `CreateProcessW` and left the caller to put it in a
//! Job Object afterwards, so the child ran, and could start processes, before it was in the job; a
//! grandchild started in that window escaped teardown, and a child that exited first left its session
//! with no tree at all. Here the child is created inside its session's `KILL_ON_JOB_CLOSE` job
//! (`PROC_THREAD_ATTRIBUTE_JOB_LIST`): no instruction of it runs outside the job, and a job that cannot
//! be assigned fails the spawn.
//!
//! What `portable-pty` did otherwise is kept: the same pseudoconsole flags, `bInheritHandles = FALSE`,
//! `STARTF_USESTDHANDLES` with invalid standard handles, its command-line quoting and program search,
//! its environment (process environment merged with the registry's, through its `CommandBuilder`), and
//! `ClosePseudoConsole` before the master's own pipe ends are closed. The pseudoconsole itself comes from
//! the bundled `conpty.dll` beside the executable, loaded by its full path, never by bare name.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and Windows CI mutates it.

#![cfg(windows)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use portable_pty::{Child, ChildKiller, CommandBuilder, ExitStatus, MasterPty, PtySize};
use windows_sys::Win32::Foundation::{FreeLibrary, HANDLE, HMODULE, INVALID_HANDLE_VALUE, S_OK, WAIT_OBJECT_0};
use windows_sys::Win32::System::Console::{COORD, HPCON, SetConsoleCtrlHandler};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, SetDefaultDllDirectories,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, GetProcessId, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

use crate::OsError;
use crate::pty::{PtyMaster, PtySpawnConfig, SpawnedPty, command_for, to_pty_size};
use crate::tree::TreeGuard;
use crate::tree_windows::JobGuard;

/// Pseudoconsole creation flags (`0`).
///
/// The broker is a headless daemon whose fresh VT always starts at cursor `(1, 1)`, so passing
/// `PSEUDOCONSOLE_INHERIT_CURSOR` (`0x1`) would only make `OpenConsole.exe` emit a spurious
/// `\x1b[6n` DSR query and stall startup output for up to 3 seconds when no reply arrives.
/// Legacy `portable-pty` bits `0x2`/`0x4` are not recognized by the bundled Microsoft `conpty.dll`
/// (v1.25) and are omitted so unallocated bits never collide with future ConPTY flags.
const PSEUDOCONSOLE_FLAGS: u32 = 0;

/// The ConPTY DLL shipped beside every executable that links this crate (`crates/apack-os/build.rs`).
const BUNDLED_CONPTY: &str = "conpty.dll";

/// The console host the bundled `conpty.dll` starts, shipped beside it. Without it the DLL starts Windows' own
/// `conhost.exe`, which strips Kitty graphics and OSC 52.
const BUNDLED_CONSOLE_HOST: &str = "OpenConsole.exe";

// SAFETY: (types only) the documented `WINAPI` signatures of the three exports; calls through them
// are `unsafe` and each states its own contract.
type CreatePseudoConsoleFn = unsafe extern "system" fn(COORD, HANDLE, HANDLE, u32, *mut HPCON) -> i32;
// SAFETY: (type only) see above.
type ResizePseudoConsoleFn = unsafe extern "system" fn(HPCON, COORD) -> i32;
// SAFETY: (type only) see above.
type ClosePseudoConsoleFn = unsafe extern "system" fn(HPCON);
// SAFETY: (type only) what `GetProcAddress` returns inside its `FARPROC` option.
type ExportFn = unsafe extern "system" fn() -> isize;

/// The three pseudoconsole entry points of the bundled `conpty.dll`, which stays loaded for the life
/// of the process.
struct ConPtyApi {
    create: CreatePseudoConsoleFn,
    resize: ResizePseudoConsoleFn,
    close: ClosePseudoConsoleFn,
}

static CONPTY: OnceLock<Result<ConPtyApi, String>> = OnceLock::new();

/// Returns `<directory of the running executable>\conpty.dll`.
fn bundled_conpty_path() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().ok_or_else(|| io::Error::other("the running executable has no parent directory"))?;
    Ok(dir.join(BUNDLED_CONPTY))
}

fn to_wide_nul(text: &OsStr) -> Vec<u16> {
    text.encode_wide().chain(std::iter::once(0)).collect()
}

/// Loads `conpty.dll` from `path` and resolves its pseudoconsole entry points. Refuses one without its
/// [`BUNDLED_CONSOLE_HOST`] beside it.
///
/// By full path with `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32`: the DLL itself is
/// never searched for, and its own imports resolve only beside it or from System32
/// (<https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw>).
/// `portable-pty` loaded it by bare name, which the standard search order looks for in the current
/// directory and on `PATH` too, and fell back to the inbox ConPTY, which strips Kitty graphics and OSC 52.
fn load_conpty_from(path: &Path) -> Result<ConPtyApi, String> {
    for file in [path, &path.with_file_name(BUNDLED_CONSOLE_HOST)] {
        if !file.is_file() {
            return Err(format!(
                "{} is missing: the broker ships its own ConPTY beside its executable and will not run without it",
                file.display()
            ));
        }
    }
    let wide = to_wide_nul(path.as_os_str());
    // SAFETY: `wide` is a NUL-terminated UTF-16 path that outlives the call; `hFile` must be null.
    let module: HMODULE = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(format!("loading {}: {}", path.display(), io::Error::last_os_error()));
    }
    struct ModuleGuard(HMODULE);
    impl Drop for ModuleGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` was returned by `LoadLibraryExW` above and is freed once on error.
            unsafe { FreeLibrary(self.0) };
        }
    }
    let guard = ModuleGuard(module);
    let resolve = |name: &'static [u8]| {
        // SAFETY: `module` is a live loaded module guarded until return, and `name` is a NUL-terminated
        // ASCII export name.
        unsafe { GetProcAddress(module, name.as_ptr()) }.ok_or_else(|| {
            format!("{} does not export {}", path.display(), String::from_utf8_lossy(&name[..name.len() - 1]))
        })
    };
    let create = resolve(b"CreatePseudoConsole\0")?;
    let resize = resolve(b"ResizePseudoConsole\0")?;
    let close = resolve(b"ClosePseudoConsole\0")?;
    // All three symbols resolved; keep the DLL loaded for the lifetime of the process.
    std::mem::forget(guard);
    // SAFETY: each pointer is the export of that name, whose signature is documented
    // (<https://learn.microsoft.com/en-us/windows/console/createpseudoconsole>, `resizepseudoconsole`,
    // `closepseudoconsole`): `HRESULT(COORD, HANDLE, HANDLE, DWORD, HPCON*)`, `HRESULT(HPCON, COORD)`
    // and `void(HPCON)`, all `WINAPI` (`extern "system"`). The module is never unloaded.
    unsafe {
        Ok(ConPtyApi {
            create: std::mem::transmute::<ExportFn, CreatePseudoConsoleFn>(create),
            resize: std::mem::transmute::<ExportFn, ResizePseudoConsoleFn>(resize),
            close: std::mem::transmute::<ExportFn, ClosePseudoConsoleFn>(close),
        })
    }
}

fn conpty() -> io::Result<&'static ConPtyApi> {
    CONPTY
        .get_or_init(|| bundled_conpty_path().map_err(|err| err.to_string()).and_then(|path| load_conpty_from(&path)))
        .as_ref()
        .map_err(|msg| io::Error::new(io::ErrorKind::NotFound, msg.clone()))
}

/// Prepares this process to host ConPTY sessions; the broker calls it before it binds.
///
/// - `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32)`: from
///   here on a DLL loaded by name is looked for beside the executable and in System32 only, never in the
///   current directory (a broker started from inside a cloned repository) or on `PATH`
///   (<https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-setdefaultdlldirectories>).
/// - `SetConsoleCtrlHandler(NULL, FALSE)`: a process started in a new process group, as the broker is by
///   `spawn_detached`, ignores Ctrl+C, and so does every process it starts from then on
///   (<https://learn.microsoft.com/en-us/windows/console/setconsolectrlhandler>). Cleared here, Ctrl+C
///   interrupts what runs in a session.
/// - Loads the bundled `conpty.dll` now, so a missing one fails the broker at start, by name, rather
///   than every session later.
pub fn prepare_conpty_host() -> io::Result<()> {
    // SAFETY: takes a flags value only; documented to affect only this process's later loads.
    if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: without a handler routine this only sets whether this process ignores Ctrl+C.
    if unsafe { SetConsoleCtrlHandler(None, 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    conpty().map(|_| ())
}

/// An open pseudoconsole, closed with `ClosePseudoConsole` on drop.
struct PseudoConsole {
    api: &'static ConPtyApi,
    handle: HPCON,
}

impl PseudoConsole {
    fn new(api: &'static ConPtyApi, size: COORD, input: &OwnedHandle, output: &OwnedHandle) -> io::Result<Self> {
        let mut handle: HPCON = 0;
        // SAFETY: `input` and `output` are open synchronous pipe ends that outlive the call (ConPTY
        // duplicates what it keeps), and `handle` is a valid out-pointer.
        let hr = unsafe {
            (api.create)(
                size,
                input.as_raw_handle() as HANDLE,
                output.as_raw_handle() as HANDLE,
                PSEUDOCONSOLE_FLAGS,
                &mut handle,
            )
        };
        if hr != S_OK {
            return Err(io::Error::other(format!("CreatePseudoConsole failed: HRESULT {hr:#010x}")));
        }
        Ok(Self { api, handle })
    }

    fn resize(&self, size: COORD) -> io::Result<()> {
        // SAFETY: `self.handle` is a live pseudoconsole until `drop`.
        let hr = unsafe { (self.api.resize)(self.handle, size) };
        if hr != S_OK {
            return Err(io::Error::other(format!("ResizePseudoConsole failed: HRESULT {hr:#010x}")));
        }
        Ok(())
    }
}

impl Drop for PseudoConsole {
    fn drop(&mut self) {
        // SAFETY: `self.handle` came from `CreatePseudoConsole` and is closed exactly once, here.
        unsafe { (self.api.close)(self.handle) };
    }
}

fn coord(size: &PtySize) -> io::Result<COORD> {
    let x = i16::try_from(size.cols).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many columns"))?;
    let y = i16::try_from(size.rows).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many rows"))?;
    Ok(COORD { X: x, Y: y })
}

/// Creates an anonymous pipe, returning `(read, write)`; neither end is inheritable.
fn pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = std::ptr::null_mut();
    let mut write: HANDLE = std::ptr::null_mut();
    // SAFETY: both out-pointers are valid; null security attributes make both ends non-inheritable.
    if unsafe { CreatePipe(&mut read, &mut write, std::ptr::null(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `CreatePipe` succeeded, so both are fresh handles owned by nothing else.
    unsafe { Ok((OwnedHandle::from_raw_handle(read as RawHandle), OwnedHandle::from_raw_handle(write as RawHandle))) }
}

/// A process/thread attribute list carrying the pseudoconsole and the job the child is created in.
///
/// `UpdateProcThreadAttribute` keeps pointers to the values it is given, which "must persist until the
/// attribute list is destroyed using `DeleteProcThreadAttributeList`"
/// (<https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute>).
/// Both `storage` and `jobs` are held as raw heap pointers rather than `Vec`/`Box` fields so moving
/// `Self` out of `new` or calling `as_ptr(&self)` never asserts unique `noalias` access over memory
/// still referenced by the attribute list, and `Drop` deletes the list strictly before freeing them.
pub(crate) struct AttributeList {
    /// `usize`-aligned heap storage for the opaque list (a `Vec<u8>` would not be pointer-aligned).
    storage: *mut [usize],
    handles: *mut [HANDLE],
    initialized: bool,
}

impl AttributeList {
    fn alloc(attributes: u32, handles: Box<[HANDLE]>) -> io::Result<Self> {
        let mut bytes: usize = 0;
        // SAFETY: the sizing call takes a null list and writes the required size to `bytes`.
        unsafe { InitializeProcThreadAttributeList(std::ptr::null_mut(), attributes, 0, &mut bytes) };
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let storage = Box::into_raw(vec![0usize; bytes.div_ceil(size_of::<usize>())].into_boxed_slice());
        let handles = Box::into_raw(handles);
        let mut list = Self { storage, handles, initialized: false };
        // SAFETY: `storage` holds at least `bytes` bytes, pointer-aligned, and is heap-allocated
        // via `Box::into_raw` so moving `list` never moves or invalidates the buffer.
        if unsafe { InitializeProcThreadAttributeList(list.as_ptr(), attributes, 0, &mut bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        list.initialized = true;
        Ok(list)
    }

    fn new(console: HPCON, job: HANDLE) -> io::Result<Self> {
        let list = Self::alloc(2, Box::new([job]))?;
        // SAFETY: `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` takes the `HPCON` value itself as `lpValue`
        // with `cbSize = sizeof(HPCON)` (<https://learn.microsoft.com/en-us/windows/console/creating-a-pseudoconsole-session>);
        // the pseudoconsole outlives the list.
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize,
                console as *const core::ffi::c_void,
                size_of::<HPCON>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `PROC_THREAD_ATTRIBUTE_JOB_LIST` takes a pointer to an array of job handles and its
        // size in bytes; `handles` is heap-allocated via `Box::into_raw` and stays valid until `Drop`
        // deletes the list and then reclaims `handles`.
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                list.handles.cast::<HANDLE>().cast_const().cast(),
                size_of::<HANDLE>(),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    /// Builds a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` attribute list restricting child handle
    /// inheritance strictly to `handles` (the caller must ensure each handle is valid, inheritable,
    /// and outlives `CreateProcessW`).
    pub(crate) fn for_handle_list(handles: &[HANDLE]) -> io::Result<Self> {
        let list = Self::alloc(1, handles.to_vec().into_boxed_slice())?;
        // SAFETY: `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` takes a pointer to a contiguous array of
        // `HANDLE`s and its byte length; `list.handles` is heap-allocated via `Box::into_raw` and
        // stays valid until `Drop` deletes the list strictly before freeing `handles`.
        if unsafe {
            UpdateProcThreadAttribute(
                list.as_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                list.handles.cast::<HANDLE>().cast_const().cast(),
                std::mem::size_of_val(handles),
                std::ptr::null_mut(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(list)
    }

    pub(crate) fn as_ptr(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.storage.cast()
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: the list was initialized by `InitializeProcThreadAttributeList` and is deleted
            // once, strictly before `handles` and `storage` are freed below.
            unsafe { DeleteProcThreadAttributeList(self.as_ptr()) };
        }
        // SAFETY: `self.handles` came from `Box::into_raw` in `AttributeList::alloc`, is uniquely owned
        // here, and `DeleteProcThreadAttributeList` has already released the list's pointer to it.
        unsafe { drop(Box::from_raw(self.handles)) };
        // SAFETY: `self.storage` came from `Box::into_raw` in `AttributeList::alloc`, is uniquely owned
        // here, and `DeleteProcThreadAttributeList` has already finished using the buffer.
        unsafe { drop(Box::from_raw(self.storage)) };
    }
}

/// What `CreateProcessW` is given, each buffer NUL-terminated as it requires.
/// `application` is always resolved to an existing regular file so `CreateProcessW` never runs
/// its implicit `lpApplicationName == NULL` search of the broker's current working directory.
struct Launch {
    application: Vec<u16>,
    command_line: Vec<u16>,
    environment: Vec<u16>,
    current_directory: Option<Vec<u16>>,
}

impl Launch {
    fn from_command(cmd: &CommandBuilder) -> io::Result<Self> {
        let (application, command_line) = command_line(cmd)?;
        Ok(Self {
            application,
            command_line,
            environment: environment_block(cmd, std::env::vars_os().map(|(name, _)| name))?,
            current_directory: current_directory(cmd),
        })
    }
}

/// Creates the child attached to `console` and already inside `job`, returning its process handle and
/// PID. Fails, creating nothing, when the job cannot be assigned.
fn create_in_job(launch: &mut Launch, console: &PseudoConsole, job: HANDLE) -> io::Result<(OwnedHandle, u32)> {
    let attributes = AttributeList::new(console.handle, job)?;
    // SAFETY: an all-zero `STARTUPINFOEXW` is a valid empty value; the fields set below are the only
    // ones read.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    // Invalid standard handles, as `portable-pty` set them: without `STARTF_USESTDHANDLES` the child
    // could pick up the broker's own redirected standard handles instead of the pseudoconsole.
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdOutput = INVALID_HANDLE_VALUE;
    startup.StartupInfo.hStdError = INVALID_HANDLE_VALUE;
    startup.lpAttributeList = attributes.as_ptr();
    // SAFETY: an all-zero `PROCESS_INFORMATION` is a valid out-value.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let application = launch.application.as_ptr();
    let current_directory = launch.current_directory.as_ref().map_or(std::ptr::null(), |dir| dir.as_ptr());
    // SAFETY: every non-null buffer is NUL-terminated (the environment double-NUL-terminated, as
    // `CREATE_UNICODE_ENVIRONMENT` requires) and outlives the call; `command_line` is mutable as
    // `CreateProcessW` requires; `startup` carries an initialized attribute list that outlives the call;
    // `bInheritHandles` is FALSE, so no handle of the broker reaches the child.
    let created = unsafe {
        CreateProcessW(
            application,
            launch.command_line.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
            launch.environment.as_ptr().cast(),
            current_directory,
            (&raw const startup).cast(),
            &mut info,
        )
    };
    if created == 0 {
        return Err(io::Error::last_os_error());
    }
    drop(attributes);
    // SAFETY: `CreateProcessW` succeeded, so both handles are fresh and owned by nothing else; the
    // thread handle is closed at once, as nothing here uses it.
    let process = unsafe {
        drop(OwnedHandle::from_raw_handle(info.hThread as RawHandle));
        OwnedHandle::from_raw_handle(info.hProcess as RawHandle)
    };
    Ok((process, info.dwProcessId))
}

/// Spawns `config` in a fresh pseudoconsole, inside a fresh `KILL_ON_JOB_CLOSE` job from its first
/// instruction.
pub(crate) fn spawn(config: &PtySpawnConfig) -> Result<SpawnedPty, OsError> {
    let size = to_pty_size(config.size, config.cell_px);
    let cmd = command_for(config)?;
    let mut launch = Launch::from_command(&cmd).map_err(|err| OsError::io("building the shell command line", err))?;
    let api = conpty().map_err(|err| OsError::io("loading the bundled ConPTY", err))?;
    let (input_read, input_write) = pipe().map_err(|err| OsError::io("creating the ConPTY input pipe", err))?;
    let (output_read, output_write) = pipe().map_err(|err| OsError::io("creating the ConPTY output pipe", err))?;
    let console = PseudoConsole::new(
        api,
        coord(&size).map_err(|err| OsError::io("sizing the pseudoconsole", err))?,
        &input_read,
        &output_write,
    )
    .map_err(|err| OsError::io("opening pty", err))?;
    // ConPTY duplicated its pipe ends inside `CreatePseudoConsole`; drop our copies and wrap
    // `(output_read, input_write, console)` in `MasterInner` BEFORE `JobGuard::create()` /
    // `create_in_job()` so any early `?` error closes `readable`/`writable` strictly BEFORE
    // `ClosePseudoConsole` (preventing `OpenConsole.exe` from stalling on an undrained pipe).
    drop(input_read);
    drop(output_write);
    let master = ConPtyMaster {
        inner: Mutex::new(MasterInner { readable: output_read, writable: Some(input_write), console, size }),
    };
    let job = JobGuard::create().map_err(|err| OsError::io("creating the session job", err))?;
    let (process, pid) = {
        let guard = master.lock();
        create_in_job(&mut launch, &guard.console, job.raw())
    }
    .map_err(|err| {
        let display_cmd = launch.command_line.strip_suffix(&[0]).unwrap_or(&launch.command_line);
        OsError::io(
            "spawning shell",
            io::Error::new(err.kind(), format!("CreateProcessW `{}`: {err}", String::from_utf16_lossy(display_cmd))),
        )
    })?;
    let killer_handle = match process.try_clone() {
        Ok(h) => h,
        Err(err) => {
            // Drop `job` (which ends the child), wait for the child, and ONLY then drop `master`
            // (`readable` before `ClosePseudoConsole`) so `ClosePseudoConsole` never blocks on a
            // live child.
            drop(job);
            let _ = has_exited(&process, INFINITE);
            drop(master);
            return Err(OsError::io("duplicating the child process handle", err));
        }
    };
    Ok(SpawnedPty {
        pid,
        tree: Some(TreeGuard { inner: job }),
        master: PtyMaster { master: Box::new(master) },
        child: Box::new(ConPtyChild { process }),
        killer: Box::new(ConPtyKiller { process: Some(killer_handle) }),
    })
}

/// The master side of a ConPTY session.
struct ConPtyMaster {
    inner: Mutex<MasterInner>,
}

/// Fields drop in declaration order: the master's pipe ends (`readable`, `writable`) close BEFORE
/// `console` (`ClosePseudoConsole`) so `OpenConsole.exe` sees `ERROR_BROKEN_PIPE` rather than
/// blocking in `WriteFile` when no reader thread is draining the output pipe.
struct MasterInner {
    readable: OwnedHandle,
    writable: Option<OwnedHandle>,
    console: PseudoConsole,
    size: PtySize,
}

impl ConPtyMaster {
    fn lock(&self) -> std::sync::MutexGuard<'_, MasterInner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl MasterPty for ConPtyMaster {
    fn resize(&self, size: PtySize) -> anyhow::Result<()> {
        let mut inner = self.lock();
        inner.console.resize(coord(&size)?)?;
        inner.size = size;
        Ok(())
    }

    fn get_size(&self) -> anyhow::Result<PtySize> {
        Ok(self.lock().size)
    }

    fn try_clone_reader(&self) -> anyhow::Result<Box<dyn io::Read + Send>> {
        Ok(Box::new(std::fs::File::from(self.lock().readable.try_clone()?)))
    }

    fn take_writer(&self) -> anyhow::Result<Box<dyn io::Write + Send>> {
        let writer = self.lock().writable.take().ok_or_else(|| anyhow::anyhow!("writer already taken"))?;
        Ok(Box::new(std::fs::File::from(writer)))
    }
}

/// Reads the exit code of a process that has exited.
fn exit_status(process: &OwnedHandle) -> io::Result<ExitStatus> {
    let mut code: u32 = 0;
    // SAFETY: `process` is a live process handle with query access and `code` a valid out-pointer.
    if unsafe { GetExitCodeProcess(process.as_raw_handle() as HANDLE, &mut code) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ExitStatus::with_exit_code(code))
}

/// Waits up to `millis` for `process` to exit; returns whether it has.
fn has_exited(process: &OwnedHandle, millis: u32) -> io::Result<bool> {
    // SAFETY: `process` is a live process handle with `SYNCHRONIZE` access.
    match unsafe { WaitForSingleObject(process.as_raw_handle() as HANDLE, millis) } {
        WAIT_OBJECT_0 => Ok(true),
        windows_sys::Win32::Foundation::WAIT_TIMEOUT => Ok(false),
        _ => Err(io::Error::last_os_error()),
    }
}

/// What waits for `child` to exit, on a handle of its own so `child` can be reaped or dropped meanwhile.
pub(crate) fn leader_exit(child: &dyn Child) -> Result<impl FnOnce() + Send + 'static, OsError> {
    let context = "duplicating the shell's process handle";
    let handle = child
        .as_raw_handle()
        .ok_or_else(|| OsError::io(context, io::Error::other("the child has no process handle")))?;
    // SAFETY: `handle` is `child`'s own process handle, which stays open for the length of this borrow of it.
    let process =
        unsafe { BorrowedHandle::borrow_raw(handle) }.try_clone_to_owned().map_err(|err| OsError::io(context, err))?;
    Ok(move || {
        let _ = has_exited(&process, INFINITE);
    })
}

fn terminate(process: &OwnedHandle) -> io::Result<()> {
    // SAFETY: `process` is a live process handle with `PROCESS_TERMINATE` access.
    if unsafe { TerminateProcess(process.as_raw_handle() as HANDLE, 1) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The session's leader process.
#[derive(Debug)]
struct ConPtyChild {
    process: OwnedHandle,
}

impl ChildKiller for ConPtyChild {
    fn kill(&mut self) -> io::Result<()> {
        terminate(&self.process)
    }

    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(ConPtyKiller { process: self.process.try_clone().ok() })
    }
}

impl Child for ConPtyChild {
    /// Asks whether the process has exited by waiting on it for no time, rather than by comparing
    /// its exit code with `STILL_ACTIVE`, which a process can exit with.
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if has_exited(&self.process, 0)? { exit_status(&self.process).map(Some) } else { Ok(None) }
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        has_exited(&self.process, INFINITE)?;
        exit_status(&self.process)
    }

    fn process_id(&self) -> Option<u32> {
        // SAFETY: `self.process` is a live process handle.
        let pid = unsafe { GetProcessId(self.process.as_raw_handle() as HANDLE) };
        (pid != 0).then_some(pid)
    }

    fn as_raw_handle(&self) -> Option<RawHandle> {
        Some(self.process.as_raw_handle())
    }
}

/// An independent kill handle; `None` when the process handle could not be duplicated.
#[derive(Debug)]
struct ConPtyKiller {
    process: Option<OwnedHandle>,
}

impl ChildKiller for ConPtyKiller {
    fn kill(&mut self) -> io::Result<()> {
        match &self.process {
            Some(process) => terminate(process),
            None => Err(io::Error::other("the child process handle could not be duplicated")),
        }
    }

    fn clone_killer(&self) -> Box<dyn ChildKiller + Send + Sync> {
        Box::new(Self { process: self.process.as_ref().and_then(|process| process.try_clone().ok()) })
    }
}

/// Returns `<System32>\cmd.exe` via Win32 `GetSystemDirectoryW` so default-shell resolution never
/// falls back to a bare `"cmd.exe"` that `CreateProcessW(NULL, ...)` would resolve from CWD.
fn system_cmd_exe() -> io::Result<OsString> {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = vec![0u16; 32_768];
    // SAFETY: `buf` is a writable heap buffer of `buf.len()` `u16` units (exceeding Win32 max path).
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate(len);
    Ok(PathBuf::from(OsString::from_wide(&buf)).join("cmd.exe").into_os_string())
}

/// Resolves the default shell when `CommandBuilder` has no explicit program: non-empty `%ComSpec%`,
/// else non-empty `%SystemRoot%\System32\cmd.exe`, else `<GetSystemDirectoryW>\cmd.exe`.
fn default_shell(cmd: &CommandBuilder) -> io::Result<OsString> {
    if let Some(comspec) = cmd.get_env("ComSpec").filter(|v| !v.is_empty()) {
        return Ok(comspec.to_owned());
    }
    if let Some(root) = cmd.get_env("SystemRoot").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(root).join("System32").join("cmd.exe").into_os_string());
    }
    system_cmd_exe()
}

/// Returns `true` when `exe` carries path syntax (`\`, `/`, or `:`), meaning it must be checked
/// directly on disk rather than searched across `PATH`.
fn has_path_structure(exe: &OsStr) -> bool {
    exe.encode_wide().any(|u| u == u16::from(b'\\') || u == u16::from(b'/') || u == u16::from(b':'))
}

/// Returns `true` when `exe` resolves to a Windows batch script (`.bat` / `.cmd`), which
/// `CreateProcessW` cannot run directly and would otherwise forward through `cmd.exe /c` under
/// MSVC quoting (CVE-2024-24576 / BatBadBut).
///
/// Uses a raw 4-UTF-16-unit suffix match (after stripping any Win32-ignored trailing dots/spaces)
/// instead of `Path::extension()`, so stemless dotfiles like `C:\dir\.bat` and `.cmd` (where
/// `Path::extension()` returns `None` yet `CreateProcessInternalW` still launches `cmd.exe`) are
/// caught identically to Rust stdlib's `has_bat_extension`.
pub(crate) fn is_batch_file(exe: &OsStr) -> bool {
    let units: Vec<u16> = exe.encode_wide().collect();
    let mut end = units.len();
    while end > 0 && (units[end - 1] == u16::from(b'.') || units[end - 1] == u16::from(b' ')) {
        end -= 1;
    }
    let Some(start) = end.checked_sub(4) else {
        return false;
    };
    let tail = &units[start..end];
    let eq_ascii_ci = |target: &[u8; 4]| {
        tail.iter().zip(target).all(|(&u, &b)| u8::try_from(u).is_ok_and(|c| c.eq_ignore_ascii_case(&b)))
    };
    eq_ascii_ci(b".bat") || eq_ascii_ci(b".cmd")
}

/// Appends one argument for `cmd.exe /d /v:off /c "..."` wrapped in double quotes, rejecting
/// characters (`\0`, `\r`, `\n`, `"`, `%`) that can split commands, break `cmd.exe` quote parity,
/// or expand environment variables (CVE-2024-24576 / BatBadBut). Backslashes before the closing quote are
/// doubled: the program a script hands its arguments to (`code.cmd`, `npm.cmd`) reads `\"` as a quote within
/// the argument, and the arguments after it as part of it.
fn append_bat_arg(arg: &OsStr, line: &mut Vec<u16>) -> io::Result<()> {
    if arg.encode_wide().any(|u| matches!(u, 0 | 0x0a | 0x0d | 0x22 | 0x25)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("batch argument {arg:?} contains unsafe cmd.exe character"),
        ));
    }
    line.push(u16::from(b'"'));
    line.extend(arg.encode_wide());
    let trailing_backslashes = arg.as_encoded_bytes().iter().rev().take_while(|&&b| b == b'\\').count();
    line.extend(std::iter::repeat_n(u16::from(b'\\'), trailing_backslashes));
    line.push(u16::from(b'"'));
    Ok(())
}

/// The resolved program (guaranteed to be an existing regular file, never `NULL`) and the full
/// command line: the default program is non-empty `%ComSpec%` (else `%SystemRoot%\System32\cmd.exe`,
/// else `<System32>\cmd.exe`); a named bare program is looked for on the child's `PATH` with its
/// `PATHEXT` extensions (files only, never directories or CWD); native executables quote arguments
/// with [`append_quoted`], while `.bat`/`.cmd` scripts run explicitly through `<System32>\cmd.exe
/// /d /v:off /c "..."` via [`append_bat_arg`] to block BatBadBut argument injection.
fn command_line(cmd: &CommandBuilder) -> io::Result<(Vec<u16>, Vec<u16>)> {
    let argv = cmd.get_argv();
    let raw_prog = match argv.first() {
        None => default_shell(cmd)?,
        Some(program) => program.to_owned(),
    };
    if raw_prog.encode_wide().any(|unit| unit == 0) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("program {raw_prog:?} contains a NUL")));
    }
    let exe = search_path(cmd, &raw_prog)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("program {raw_prog:?} not found")))?;
    if is_batch_file(&exe) {
        let cmd_exe = system_cmd_exe()?;
        let mut line = Vec::new();
        append_quoted(&cmd_exe, &mut line);
        line.extend(" /d /v:off /c \"".encode_utf16());
        append_bat_arg(&exe, &mut line)?;
        for arg in argv.iter().skip(1) {
            line.push(u16::from(b' '));
            append_bat_arg(arg, &mut line)?;
        }
        line.push(u16::from(b'"'));
        line.push(0);
        return Ok((to_wide_nul(&cmd_exe), line));
    }
    let mut line = Vec::new();
    append_quoted(&exe, &mut line);
    for arg in argv.iter().skip(1) {
        if arg.encode_wide().any(|unit| unit == 0) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("argument {arg:?} contains a NUL")));
        }
        line.push(u16::from(b' '));
        append_quoted(arg, &mut line);
    }
    line.push(0);
    Ok((to_wide_nul(&exe), line))
}

/// Returns `true` when `path_os` has a non-empty final raw path segment that does not end with a
/// Win32-stripped trailing dot or space (rejecting `""`, `"."`, `".."`, `"..."`, `"C:\\dir\\.. "`,
/// `"C:\\dir\\tool."`, and trailing separators).
fn has_normal_final_segment(path_os: &OsStr) -> bool {
    let units: Vec<u16> = path_os.encode_wide().collect();
    let sep = |u: u16| u == u16::from(b'\\') || u == u16::from(b'/') || u == u16::from(b':');
    let start = units.iter().rposition(|&u| sep(u)).map_or(0, |idx| idx + 1);
    let tail = &units[start..];
    matches!(tail.last(), Some(&u) if u != u16::from(b'.') && u != u16::from(b' '))
}

/// Returns `true` when `ext` is a safe single-segment `PATHEXT` suffix (`".EXE"`, `".CMD"`, ...)
/// with no path separators, drive colons, spaces, or extra dots.
fn is_valid_pathext(ext: &str) -> bool {
    let Some(rest) = ext.strip_prefix('.') else {
        return false;
    };
    !rest.is_empty() && !rest.bytes().any(|b| matches!(b, b'\\' | b'/' | b':' | b' ' | b'.'))
}

/// Extracts the lowercase ASCII drive letter from a UTF-16 Windows path starting with `<letter>:`.
fn drive_letter(units: &[u16]) -> Option<u8> {
    if units.len() >= 2 && units[1] == u16::from(b':') {
        u8::try_from(units[0]).ok().filter(u8::is_ascii_alphabetic).map(|b| b.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_sep(u: u16) -> bool {
    u == u16::from(b'\\') || u == u16::from(b'/')
}

/// Strips a leading verbatim `\\?\` prefix so canonicalized CWDs (`\\?\C:\proj`) still expose `<letter>:`.
fn strip_verbatim_prefix(units: &[u16]) -> &[u16] {
    if units.len() >= 4
        && units[0] == u16::from(b'\\')
        && units[1] == u16::from(b'\\')
        && units[2] == u16::from(b'?')
        && units[3] == u16::from(b'\\')
    {
        &units[4..]
    } else {
        units
    }
}

/// Anchors relative, drive-relative (`C:tool`), and drive-rooted (`\tool`) paths to `child_cwd`
/// so `search_path` and `CreateProcessW` resolve executables in the child's working directory
/// rather than the broker's CWD or broker's current drive. Rejects malformed double-separator
/// non-absolute UNC prefixes (`\\foo`, `//foo`, `\/foo`, `/\foo`).
fn anchor_to_cwd(path: &Path, child_cwd: Option<&Path>) -> Option<PathBuf> {
    if path.is_absolute() {
        return Some(path.to_path_buf());
    }
    let cwd = child_cwd?;
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let cwd_units: Vec<u16> = cwd.as_os_str().encode_wide().collect();
    let cwd_drive_slice = strip_verbatim_prefix(&cwd_units);
    // Drive-relative (`C:tool`): only resolve when `child_cwd` is on the same drive and the
    // remainder carries no nested drive colon (`C:D:tool.exe`) that would override `cwd` in `Path::join`.
    if let Some(path_drive) = drive_letter(&units) {
        let rest = &units[2..];
        if rest.contains(&u16::from(b':')) {
            return None;
        }
        return (drive_letter(cwd_drive_slice) == Some(path_drive)).then(|| cwd.join(OsString::from_wide(rest)));
    }
    // Single leading separator (`\tool` or `/tool`): anchor to `child_cwd`'s drive (`C:\tool`).
    // Double leading separators (`\\foo`, `//foo`, `\/foo`, `/\foo`) are malformed UNC paths and
    // must fail closed rather than rewriting into `C:\foo`.
    if units.first().is_some_and(|&u| is_sep(u)) {
        if units.get(1).is_some_and(|&u| is_sep(u)) {
            return None;
        }
        if drive_letter(cwd_drive_slice).is_some() {
            let mut rooted = cwd_drive_slice[..2].to_vec();
            rooted.extend_from_slice(&units);
            return Some(PathBuf::from(OsString::from_wide(&rooted)));
        }
        return None;
    }
    Some(cwd.join(path))
}

/// Finds the regular file `base` names: with a validated `.ext` entry of `extensions` appended (preserving
/// any dots already in `base`, e.g. `python3.12` -> `python3.12.EXE`), or `base` itself, which comes first
/// only when it already ends in one of them. A file without one is not a program to Windows: npm installs
/// `npm`, a script for Unix shells that `CreateProcessW` refuses, beside the `npm.cmd` that `npm` means here.
fn probe_with_pathext(base: &Path, extensions: &OsStr) -> Option<OsString> {
    let exact = base.as_os_str();
    let lowercase = exact.to_ascii_lowercase();
    let extensions: Vec<OsString> = std::env::split_paths(extensions)
        .filter(|ext| ext.to_str().is_some_and(is_valid_pathext))
        .map(PathBuf::into_os_string)
        .collect();
    let has_extension = extensions
        .iter()
        .any(|ext| lowercase.as_encoded_bytes().ends_with(ext.to_ascii_lowercase().as_encoded_bytes()));
    let mut names: Vec<OsString> =
        extensions.iter().map(|ext| [exact, ext.as_os_str()].into_iter().collect()).collect();
    names.insert(if has_extension { 0 } else { names.len() }, exact.to_owned());
    names.into_iter().find(|name| Path::new(name).is_file())
}

/// Program search across `PATH` + `PATHEXT`: paths with separators/prefixes are anchored to the
/// child's resolved working directory (never the broker's CWD) and checked directly as files (with
/// `PATHEXT` fallback), while bare names search non-empty `PATH` entries (also anchored to the
/// child's `cwd` when relative) with validated `PATHEXT` extensions (regular files only).
fn search_path(cmd: &CommandBuilder, exe: &OsStr) -> Option<OsString> {
    if !has_normal_final_segment(exe) {
        return None;
    }
    let extensions = cmd.get_env("PATHEXT").unwrap_or(OsStr::new(".EXE"));
    let child_cwd = resolved_child_cwd(cmd);
    if has_path_structure(exe) {
        let anchored = anchor_to_cwd(Path::new(exe), child_cwd.as_deref())?;
        return probe_with_pathext(&anchored, extensions);
    }
    let path = cmd.get_env("PATH")?;
    for dir in std::env::split_paths(path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        let Some(anchored_dir) = anchor_to_cwd(&dir, child_cwd.as_deref()) else {
            continue;
        };
        if let Some(found) = probe_with_pathext(&anchored_dir.join(exe), extensions) {
            return Some(found);
        }
    }
    None
}

/// Appends `arg` quoted for `CommandLineToArgvW` / the MSVC runtime, exactly as `portable-pty` did
/// (after `ArgvQuote`): bare when it has no space, tab, newline, vertical tab or quote and is not
/// empty; otherwise in quotes, with each run of backslashes before a quote or the closing quote doubled.
pub(crate) fn append_quoted(arg: &OsStr, line: &mut Vec<u16>) {
    let needs_quotes = arg.is_empty() || arg.encode_wide().any(|c| b" \t\n\x0b\"".iter().any(|&b| c == u16::from(b)));
    if !needs_quotes {
        line.extend(arg.encode_wide());
        return;
    }
    let backslash = u16::from(b'\\');
    let quote = u16::from(b'"');
    line.push(quote);
    let units: Vec<u16> = arg.encode_wide().collect();
    let mut i = 0;
    // Each pass ends at the end of `arg` or consumes one unit, so it terminates.
    loop {
        let mut backslashes = 0;
        while i < units.len() && units[i] == backslash {
            i += 1;
            backslashes += 1;
        }
        if i == units.len() {
            line.extend(std::iter::repeat_n(backslash, backslashes * 2));
            break;
        }
        if units[i] == quote {
            line.extend(std::iter::repeat_n(backslash, backslashes * 2 + 1));
        } else {
            line.extend(std::iter::repeat_n(backslash, backslashes));
        }
        line.push(units[i]);
        i += 1;
    }
    line.push(quote);
}

/// The child's environment block: `CommandBuilder`'s full environment (the process's, merged with the
/// registry's as `portable-pty` does), sorted in Win32 case-insensitive uppercase UTF-16 order
/// (`A`-`Z` before `_`, as `CreateProcessW`'s `CREATE_UNICODE_ENVIRONMENT` requires), each
/// `KEY=VALUE` NUL-terminated, and the block terminated by one more NUL. Rejects empty keys,
/// interior NULs in keys or values, and `'='` after the first unit of a key (preserving Windows per-drive
/// `=C:` hidden variables).
///
/// `CommandBuilder` lists only the variables whose name and value are valid Unicode, which Windows does not
/// require (a path can hold half a surrogate pair). The others are asked for by name: `inherited` is the names
/// of this process's variables.
fn environment_block(cmd: &CommandBuilder, inherited: impl Iterator<Item = OsString>) -> io::Result<Vec<u16>> {
    let not_unicode: Vec<(OsString, &OsStr)> = inherited
        .filter_map(|key| cmd.get_env(&key).map(|value| (key, value)))
        .filter(|(key, value)| key.to_str().is_none() || value.to_str().is_none())
        .collect();
    let mut entries: Vec<(&OsStr, &OsStr)> =
        cmd.iter_full_env_as_str().map(|(key, value)| (OsStr::new(key), OsStr::new(value))).collect();
    entries.extend(not_unicode.iter().map(|(key, value)| (key.as_os_str(), *value)));
    entries.sort_by_cached_key(|(key, _)| key.to_string_lossy().to_uppercase().encode_utf16().collect::<Vec<u16>>());
    let equals = u16::from(b'=');
    let mut block = Vec::new();
    for (key, value) in entries {
        let name: Vec<u16> = key.encode_wide().collect();
        let after_first = name.get(1..).unwrap_or_default();
        if name.is_empty() || name == [equals] || name.contains(&0) || after_first.contains(&equals) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("environment variable name {key:?} is invalid"),
            ));
        }
        if value.encode_wide().any(|unit| unit == 0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("environment variable {key:?} value contains a NUL"),
            ));
        }
        block.extend(name);
        block.push(equals);
        block.extend(value.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        // An empty block is still two NULs.
        block.push(0);
    }
    block.push(0);
    Ok(block)
}

/// The child's resolved working directory as `portable-pty` chose it: the configured one if it is
/// a directory, else `%USERPROFILE%` if that is, made strictly absolute via Win32 `GetFullPathNameW`
/// (`std::path::absolute`) so drive-relative values like `C:` or `C:subdir` are never left relative.
///
/// `\\?\C:\proj`, which is how `fs::canonicalize` writes `C:\proj`, becomes `C:\proj`: `cmd.exe` takes a
/// directory that starts with `\\` for a network path, which it cannot start in, and starts in
/// `C:\Windows` instead. It stays as it is when the plain form would name something else
/// (`\\?\C:\ends.in.dot.`).
fn resolved_child_cwd(cmd: &CommandBuilder) -> Option<PathBuf> {
    let is_dir = |dir: &&OsStr| Path::new(dir).is_dir();
    let home = cmd.get_env("USERPROFILE").filter(is_dir);
    let configured = cmd.get_cwd().map(OsString::as_os_str).filter(is_dir);
    let dir = configured.or(home)?;
    let units: Vec<u16> = dir.encode_wide().collect();
    let plain = PathBuf::from(OsString::from_wide(strip_verbatim_prefix(&units)));
    if std::path::absolute(&plain).is_ok_and(|abs| abs.as_os_str() == plain.as_os_str()) {
        return Some(plain);
    }
    let abs = std::path::absolute(dir).ok()?;
    abs.is_absolute().then_some(abs)
}

/// The child's working directory encoded as a NUL-terminated UTF-16 buffer for `CreateProcessW`.
fn current_directory(cmd: &CommandBuilder) -> Option<Vec<u16>> {
    resolved_child_cwd(cmd).map(|absolute| to_wide_nul(absolute.as_os_str()))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    use apack_proto::types::{CellPx, GridSize};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{CreateEventW, OpenProcess, PROCESS_SYNCHRONIZE};

    use std::sync::MutexGuard;

    use super::*;

    /// Serializes CWD-mutating tests under `cargo test` and restores the original CWD before any
    /// `TempDir` drops (on Windows an open CWD handle prevents `RemoveDirectoryW`).
    static CWD_LOCK: Mutex<()> = Mutex::new(());

    struct CwdGuard {
        prev: PathBuf,
        _lock: MutexGuard<'static, ()>,
    }

    impl CwdGuard {
        fn enter(dir: &Path) -> Self {
            let lock = CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let prev = std::env::current_dir().expect("current_dir");
            std::env::set_current_dir(dir).expect("chdir");
            Self { prev, _lock: lock }
        }
    }

    impl Drop for CwdGuard {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.prev);
        }
    }

    fn quoted(arg: &str) -> String {
        let mut line = Vec::new();
        append_quoted(OsStr::new(arg), &mut line);
        String::from_utf16(&line).expect("utf-16")
    }

    #[test]
    fn arguments_are_quoted_as_portable_pty_quoted_them() {
        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted(r"C:\no\spaces\"), r"C:\no\spaces\");
        assert_eq!(quoted(""), r#""""#);
        assert_eq!(quoted("two words"), r#""two words""#);
        assert_eq!(quoted("tab\there"), "\"tab\there\"");
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r"trailing slash\ x\"), r#""trailing slash\ x\\""#);
        assert_eq!(quoted(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quoted(r"dir\\ two"), r#""dir\\ two""#);
    }

    #[test]
    fn command_line_environment_and_directory_follow_the_command() {
        let mut cmd = CommandBuilder::new("cmd.exe");
        cmd.arg("/C");
        cmd.arg("echo two words");
        let (exe, line) = command_line(&cmd).expect("command line");
        let exe = String::from_utf16(&exe[..exe.len() - 1]).expect("exe");
        assert!(exe.to_ascii_lowercase().ends_with("cmd.exe"), "unexpected program: {exe}");
        let line = String::from_utf16(&line).expect("line");
        assert!(line.ends_with(" /C \"echo two words\"\0"), "unexpected command line: {line:?}");

        let missing_prog = CommandBuilder::new("apack-no-such-program");
        assert_eq!(
            command_line(&missing_prog).expect_err("unresolved bare program must fail closed").kind(),
            io::ErrorKind::NotFound
        );

        // Default shell: non-empty ComSpec -> non-empty SystemRoot\System32\cmd.exe -> GetSystemDirectoryW\cmd.exe.
        let system_root = std::env::var_os("SystemRoot").expect("SystemRoot");
        let sys_cmd = PathBuf::from(&system_root).join("System32").join("cmd.exe");
        let mut def_comspec = CommandBuilder::new_default_prog();
        def_comspec.env_clear();
        def_comspec.env("ComSpec", &sys_cmd);
        let (app, _) = command_line(&def_comspec).expect("ComSpec");
        assert_eq!(String::from_utf16(&app[..app.len() - 1]).unwrap(), sys_cmd.to_string_lossy());

        let mut def_empty_comspec = CommandBuilder::new_default_prog();
        def_empty_comspec.env_clear();
        def_empty_comspec.env("ComSpec", "");
        def_empty_comspec.env("SystemRoot", &system_root);
        let (app, _) = command_line(&def_empty_comspec).expect("empty ComSpec falls back to SystemRoot");
        assert_eq!(String::from_utf16(&app[..app.len() - 1]).unwrap(), sys_cmd.to_string_lossy());

        let mut def_empty_sysroot = CommandBuilder::new_default_prog();
        def_empty_sysroot.env_clear();
        def_empty_sysroot.env("SystemRoot", "");
        let (app, _) = command_line(&def_empty_sysroot).expect("empty SystemRoot falls back to System32");
        assert_eq!(
            String::from_utf16(&app[..app.len() - 1]).unwrap().to_ascii_lowercase(),
            sys_cmd.to_string_lossy().to_ascii_lowercase()
        );

        // With ComSpec & SystemRoot unset and a malicious ./cmd.exe planted in CWD, default_shell
        // resolves to System32\cmd.exe (never ./cmd.exe and never lpApplicationName = NULL).
        let mut def_bare = CommandBuilder::new_default_prog();
        def_bare.env_clear();
        let cwd_decoy = tempfile::tempdir().expect("tempdir");
        std::fs::write(cwd_decoy.path().join("cmd.exe"), b"decoy").expect("plant cwd cmd.exe");
        {
            let _cwd = CwdGuard::enter(cwd_decoy.path());
            let (app, bare_line) = command_line(&def_bare).expect("system default shell");
            let app_str = String::from_utf16(&app[..app.len() - 1]).expect("app");
            assert_eq!(app_str.to_ascii_lowercase(), sys_cmd.to_string_lossy().to_ascii_lowercase());
            assert_ne!(PathBuf::from(&app_str), cwd_decoy.path().join("cmd.exe"));
            assert_eq!(
                String::from_utf16(&bare_line).expect("bare").to_ascii_lowercase(),
                format!("{}\0", sys_cmd.to_string_lossy().to_ascii_lowercase())
            );
        }

        let mut bad = CommandBuilder::new("cmd.exe");
        bad.arg("nul\0inside");
        assert_eq!(command_line(&bad).map(|_| ()).expect_err("NUL arg").kind(), io::ErrorKind::InvalidInput);
        let bad_exe = CommandBuilder::new("cmd\0.exe");
        assert_eq!(command_line(&bad_exe).map(|_| ()).expect_err("NUL exe").kind(), io::ErrorKind::InvalidInput);
        let bad_ext_exe = CommandBuilder::new("cmd.\0evil");
        assert_eq!(
            command_line(&bad_ext_exe).map(|_| ()).expect_err("NUL stripped by with_extension").kind(),
            io::ErrorKind::InvalidInput
        );
        let mut bad_comspec = CommandBuilder::new_default_prog();
        bad_comspec.env_clear();
        bad_comspec.env("ComSpec", "cmd\0.exe");
        assert_eq!(
            command_line(&bad_comspec).map(|_| ()).expect_err("NUL ComSpec").kind(),
            io::ErrorKind::InvalidInput
        );

        let mut env_cmd = CommandBuilder::new("cmd.exe");
        env_cmd.env_clear();
        let no_names = || std::iter::empty::<OsString>();
        assert_eq!(environment_block(&env_cmd, no_names()).expect("empty"), vec![0, 0], "an empty block is two NULs");
        env_cmd.env("_VAR", "3");
        env_cmd.env("B_VAR", "2");
        env_cmd.env("a_var", "1");
        env_cmd.env("A_VAR", "one");
        env_cmd.env("=C:", r"C:\");
        let block = String::from_utf16(&environment_block(&env_cmd, no_names()).expect("block")).expect("utf-16");
        assert_eq!(
            block, "=C:=C:\\\0A_VAR=one\0B_VAR=2\0_VAR=3\0\0",
            "case-insensitive keys, drive vars kept, last write wins, uppercase UTF-16 sorted (A-Z before _), double NUL"
        );

        for (k, v) in [("", "v"), ("=", "v"), ("A\0B", "v"), ("A=B", "v"), ("OK", "v\0x")] {
            let mut bad_env = CommandBuilder::new("cmd.exe");
            bad_env.env_clear();
            bad_env.env(k, v);
            assert_eq!(
                environment_block(&bad_env, no_names()).expect_err("invalid env").kind(),
                io::ErrorKind::InvalidInput,
                "must reject ({k:?}, {v:?})"
            );
        }

        // Half a surrogate pair is no Unicode, but a variable (or a path in one) may hold it.
        let half_pair = [u16::from(b'x'), 0xD800];
        let half_pair_text = OsString::from_wide(&half_pair);
        let mut not_unicode = CommandBuilder::new("cmd.exe");
        not_unicode.env_clear();
        not_unicode.env("B", &half_pair_text);
        not_unicode.env(&half_pair_text, "named");
        not_unicode.env("A", "plain");
        let names = ["A", "B", "REMOVED"].map(OsString::from).into_iter().chain([half_pair_text]);
        let mut expected: Vec<u16> = "A=plain\0B=".encode_utf16().collect();
        expected.extend(half_pair);
        expected.push(0);
        expected.extend(half_pair);
        expected.extend("=named\0\0".encode_utf16());
        assert_eq!(environment_block(&not_unicode, names).expect("block"), expected);

        let dir = std::env::temp_dir();
        let mut cwd_cmd = CommandBuilder::new("cmd.exe");
        cwd_cmd.cwd(&dir);
        let got = current_directory(&cwd_cmd).expect("cwd");
        assert_eq!(String::from_utf16(&got[..got.len() - 1]).expect("cwd"), dir.to_string_lossy());
        let mut missing = CommandBuilder::new("cmd.exe");
        missing.env_clear();
        missing.cwd(r"C:\apack\definitely\not\here");
        assert_eq!(current_directory(&missing), None, "no usable directory leaves the broker's own");
    }

    #[test]
    fn missing_bundled_conpty_fails_by_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join(BUNDLED_CONPTY);
        let err = load_conpty_from(&missing).err().expect("must refuse a missing conpty.dll");
        assert!(err.contains("conpty.dll") && err.contains("missing"), "unhelpful error: {err}");
        std::fs::copy(bundled_conpty_path().expect("path"), &missing).expect("copy the DLL without its console host");
        let err = load_conpty_from(&missing).err().expect("must refuse conpty.dll without OpenConsole.exe");
        assert!(err.contains("OpenConsole.exe") && err.contains("missing"), "unhelpful error: {err}");
        assert!(bundled_conpty_path().expect("path").ends_with(BUNDLED_CONPTY));
        prepare_conpty_host().expect("the bundled conpty.dll sits beside this test executable");
    }

    #[test]
    fn program_search_tries_pathext_skips_directories_and_returns_none_when_missing() {
        let system =
            std::env::var_os("SystemRoot").map(|root| PathBuf::from(root).join("System32")).expect("SystemRoot");
        let mut cmd = CommandBuilder::new("cmd");
        cmd.env_clear();
        cmd.env("PATH", &system);
        cmd.env("PATHEXT", ".COM;.EXE");
        let found = search_path(&cmd, OsStr::new("cmd")).expect("cmd resolves through PATHEXT");
        // The extension is appended as `PATHEXT` spells it (the file system ignores its case).
        assert_eq!(PathBuf::from(&found), system.join("cmd.EXE"), "`cmd` must resolve through PATHEXT");
        assert_eq!(search_path(&cmd, OsStr::new("apack-no-such-program")), None);

        // Absolute paths resolve only when they point to a regular file, even without PATH.
        let mut no_path = CommandBuilder::new("cmd");
        no_path.env_clear();
        assert_eq!(search_path(&no_path, OsStr::new("cmd")), None, "no PATH, no search");
        let abs_cmd = system.join("cmd.exe");
        assert_eq!(search_path(&no_path, abs_cmd.as_os_str()), Some(abs_cmd.into_os_string()));
        assert_eq!(search_path(&no_path, system.as_os_str()), None, "directory is not a runnable file");
        assert_eq!(search_path(&no_path, OsStr::new(r"C:\apack-definitely-missing.exe")), None);

        // Directories matching exact or PATHEXT names on PATH must be skipped in favor of real files,
        // and empty PATH segments must not resolve from CWD.
        let root = tempfile::tempdir().expect("tempdir");
        let dir_fake = root.path().join("fake");
        let dir_real = root.path().join("real");
        let dir_cwd = root.path().join("cwd");
        std::fs::create_dir_all(dir_fake.join("tool")).expect("mkdir tool");
        std::fs::create_dir_all(dir_fake.join("tool.EXE")).expect("mkdir tool.EXE");
        std::fs::create_dir_all(&dir_real).expect("mkdir real");
        std::fs::create_dir_all(&dir_cwd).expect("mkdir cwd");
        let real_tool = dir_real.join("tool.EXE");
        std::fs::write(&real_tool, b"stub").expect("write real tool");
        std::fs::write(dir_cwd.join("cwdtool.EXE"), b"stub").expect("write cwd tool");
        {
            let _cwd = CwdGuard::enter(&dir_cwd);
            let mut skip_cmd = CommandBuilder::new("tool");
            skip_cmd.env_clear();
            skip_cmd.env("PATH", format!(";{};{}", dir_fake.display(), dir_real.display()));
            skip_cmd.env("PATHEXT", ".EXE");
            assert_eq!(search_path(&skip_cmd, OsStr::new("tool")), Some(real_tool.into_os_string()));
            assert_eq!(search_path(&skip_cmd, OsStr::new("cwdtool")), None, "empty PATH segment must not search CWD");
            // Paths carrying `\`, `/`, or `:` must never be joined onto PATH entries.
            assert_eq!(search_path(&skip_cmd, OsStr::new(r".\tool.EXE")), None);
            assert_eq!(search_path(&skip_cmd, OsStr::new("./tool.EXE")), None);
            assert_eq!(search_path(&skip_cmd, OsStr::new("Z:tool.EXE")), None);
            // Relative path without a child `cwd` must NOT probe the broker's CWD; with `cwd`
            // set, it anchors directly to the child's working directory without `PATH`.
            assert_eq!(search_path(&no_path, OsStr::new(r".\cwdtool.EXE")), None);
            let mut with_cwd = CommandBuilder::new("tool");
            with_cwd.env_clear();
            with_cwd.cwd(&dir_cwd);
            assert_eq!(
                search_path(&with_cwd, OsStr::new(r".\cwdtool.EXE")),
                Some(dir_cwd.join(r".\cwdtool.EXE").into_os_string())
            );
        }
    }

    /// A relative working directory is made absolute against the broker's own, as before.
    #[test]
    fn relative_working_directory_is_made_absolute() {
        let base = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir(base.path().join("rel")).expect("mkdir");
        let _cwd = CwdGuard::enter(base.path());
        let mut cmd = CommandBuilder::new("cmd.exe");
        cmd.env_clear();
        cmd.cwd("rel");
        let got = current_directory(&cmd).expect("cwd");
        let got = PathBuf::from(String::from_utf16(&got[..got.len() - 1]).expect("utf-16"));
        assert!(got.is_absolute(), "{got:?}");
        assert_eq!(
            std::fs::canonicalize(&got).expect("canon"),
            std::fs::canonicalize(base.path().join("rel")).expect("canon")
        );
    }

    /// `fs::canonicalize`'s form of a drive path is given to the child in its plain form, unless that names
    /// something else.
    #[test]
    fn a_verbatim_working_directory_is_given_in_its_plain_form() {
        let base = tempfile::tempdir().expect("tempdir");
        let verbatim = std::fs::canonicalize(base.path()).expect("canon");
        let plain = verbatim.to_str().expect("utf-8").strip_prefix(r"\\?\").expect("verbatim").to_owned();
        let resolved = |dir: &Path| {
            let mut cmd = CommandBuilder::new("cmd.exe");
            cmd.env_clear();
            cmd.cwd(dir);
            resolved_child_cwd(&cmd)
        };
        assert_eq!(resolved(&verbatim), Some(PathBuf::from(&plain)));
        assert_eq!(resolved(Path::new(&plain)), Some(PathBuf::from(&plain)), "a plain path stays as it is");
        // Only in its verbatim form does a path keep a trailing dot.
        let dotted = verbatim.join("ends.in.dot.");
        std::fs::create_dir(&dotted).expect("mkdir");
        assert_eq!(resolved(&dotted), Some(dotted.clone()));
        std::fs::remove_dir(&dotted).expect("rmdir");
    }

    /// A broker started in a new process group (`spawn_detached`) ignores Ctrl+C, which is stood in for here by
    /// asking for the same. Its sessions do not.
    #[test]
    fn ctrl_c_interrupts_a_program_of_a_broker_that_was_started_ignoring_it() {
        // SAFETY: without a handler routine this only sets whether this process ignores Ctrl+C.
        assert_ne!(unsafe { SetConsoleCtrlHandler(None, 1) }, 0);
        prepare_conpty_host().expect("prepare");
        let mut ping = config(&["-n", "60", "127.0.0.1"]);
        ping.shell = Some("ping.exe".to_owned());
        let mut spawned = spawn(&ping).expect("spawn");
        let mut writer = spawned.master.master.take_writer().expect("writer");
        let mut reader = spawned.master.master.try_clone_reader().expect("reader");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = reader.read(&mut buf) {
                let _ = tx.send(buf[..n].to_vec());
            }
        });
        // Its first line names the address, and it is ready to be interrupted by then.
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !String::from_utf8_lossy(&seen).contains("127.0.0.1") {
            let left = deadline.saturating_duration_since(Instant::now());
            seen.extend(rx.recv_timeout(left).expect("ping's first line"));
        }
        writer.write_all(b"\x03").expect("Ctrl+C");
        writer.flush().expect("flush");
        let deadline = Instant::now() + Duration::from_secs(15);
        while spawned.child.try_wait().expect("try_wait").is_none() {
            assert!(Instant::now() < deadline, "Ctrl+C did not end ping");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// LOW: after `prepare_conpty_host`, a DLL loaded by bare name is no longer looked for in the
    /// current directory (where a cloned repository could plant one).
    #[test]
    fn prepared_host_does_not_load_dlls_from_the_current_directory() {
        use windows_sys::Win32::Foundation::FreeLibrary;
        use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;

        let planted = tempfile::tempdir().expect("tempdir");
        std::fs::copy(bundled_conpty_path().expect("conpty path"), planted.path().join("apack-planted.dll"))
            .expect("plant a DLL");
        let _cwd = CwdGuard::enter(planted.path());
        prepare_conpty_host().expect("prepare");
        let name = to_wide_nul(OsStr::new("apack-planted.dll"));
        // SAFETY: `name` is a NUL-terminated UTF-16 module name; a module that loads is freed below.
        let module = unsafe { LoadLibraryW(name.as_ptr()) };
        if !module.is_null() {
            // SAFETY: `module` was loaded just above and is freed once.
            unsafe { FreeLibrary(module) };
        }
        assert!(module.is_null(), "a DLL in the current directory was loaded by bare name");
    }

    /// Every way the broker ends a session's leader ends it.
    #[test]
    fn child_and_killers_terminate_a_live_child() {
        fn ended(child: &mut Box<dyn Child + Send + Sync>) -> Option<ExitStatus> {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().expect("try_wait") {
                    return Some(status);
                }
                if Instant::now() >= deadline {
                    return None;
                }
                std::thread::yield_now();
            }
        }
        let long = ["/C", "ping -n 30 127.0.0.1 >nul"];

        let mut by_child = spawn(&config(&long)).expect("spawn");
        drain(&by_child.master);
        assert!(by_child.child.try_wait().expect("try_wait").is_none(), "a live child has not exited");
        by_child.child.kill().expect("kill via child");
        assert_eq!(ended(&mut by_child.child).expect("killed via child").exit_code(), 1);

        let mut by_killer = spawn(&config(&long)).expect("spawn");
        drain(&by_killer.master);
        by_killer.killer.kill().expect("kill via killer");
        assert_eq!(ended(&mut by_killer.child).expect("killed via killer").exit_code(), 1);

        let mut by_clone = spawn(&config(&long)).expect("spawn");
        drain(&by_clone.master);
        by_clone.child.clone_killer().kill().expect("kill via the child's cloned killer");
        assert_eq!(ended(&mut by_clone.child).expect("killed via child's clone").exit_code(), 1);

        let mut by_clone_of_killer = spawn(&config(&long)).expect("spawn");
        drain(&by_clone_of_killer.master);
        by_clone_of_killer.killer.clone_killer().kill().expect("kill via the killer's clone");
        assert_eq!(ended(&mut by_clone_of_killer.child).expect("killed via killer's clone").exit_code(), 1);
    }

    fn config(args: &[&str]) -> PtySpawnConfig {
        PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx { width: 8, height: 16 },
            shell: Some("cmd.exe".to_owned()),
            args: args.iter().map(|a| (*a).to_owned()).collect(),
            env: vec![],
            unset: vec![],
            cwd: None,
        }
    }

    /// Drains a session's output on a thread so ConPTY never blocks writing (its cursor query
    /// included); the thread ends when the output pipe breaks.
    fn drain(master: &PtyMaster) {
        let mut reader = master.master.try_clone_reader().expect("reader");
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while matches!(reader.read(&mut buf), Ok(n) if n > 0) {}
        });
    }

    /// Medium 21: the child is in its session's job from creation, so a process it starts at once
    /// is in the job too, and closing the tree ends both.
    #[test]
    fn child_and_its_first_grandchild_are_in_the_job_and_die_with_it() {
        let mut spawned = spawn(&config(&["/C", "ping -n 30 127.0.0.1 >nul"])).expect("spawn");
        drain(&spawned.master);
        let tree = spawned.tree.take().expect("a Windows session always has a tree");
        assert!(tree.owns(spawned.pid).expect("query job"), "the child must be in its job as it is created");

        // Wait for `cmd.exe` to start `ping.exe`, which it does as its first act.
        let deadline = Instant::now() + Duration::from_secs(15);
        let grandchild = loop {
            let pids = tree.inner.pids().expect("job pids");
            if let Some(&pid) = pids.iter().find(|&&pid| pid != spawned.pid) {
                break pid;
            }
            assert!(Instant::now() < deadline, "cmd.exe never started ping.exe inside the job: {pids:?}");
            std::thread::yield_now();
        };
        // SAFETY: opens the grandchild for waiting only; the handle is closed below.
        let grandchild_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, grandchild) };
        assert!(!grandchild_handle.is_null(), "open grandchild: {}", io::Error::last_os_error());
        // SAFETY: `grandchild_handle` was just opened and is owned here.
        let grandchild_handle = unsafe { OwnedHandle::from_raw_handle(grandchild_handle as RawHandle) };

        drop(tree);
        assert!(has_exited(&grandchild_handle, 10_000).expect("wait grandchild"), "grandchild outlived its tree");
        // The job ended the leader too (ping's 30 s would outlast the test's deadline otherwise), and not as
        // if it had succeeded.
        assert_eq!(spawned.child.wait().expect("wait child").exit_code(), 1);
    }

    /// Medium 21: a child that exits at once still had its tree: it was in the job from its first
    /// instruction, so the job's accounting has counted it, and the spawn returned a tree.
    #[test]
    fn a_child_that_exits_at_once_was_still_in_its_job() {
        for _ in 0..10 {
            let mut spawned = spawn(&config(&["/C", "exit 7"])).expect("spawn");
            drain(&spawned.master);
            let status = spawned.child.wait().expect("wait");
            assert_eq!(status.exit_code(), 7);
            let tree = spawned.tree.as_ref().expect("tree for a child that exited at once");
            assert!(tree.inner.total_processes().expect("accounting") >= 1, "the child was never in its job");
        }
    }

    /// Medium 21: a job that cannot be assigned fails the spawn instead of running the child outside
    /// any tree. A handle that is not a job (an event) stands in for one Windows refuses.
    #[test]
    fn a_job_that_cannot_be_assigned_fails_the_spawn() {
        let api = conpty().expect("bundled conpty");
        let (input_read, _input_write) = pipe().expect("pipe");
        let (_output_read, output_write) = pipe().expect("pipe");
        let console = PseudoConsole::new(api, COORD { X: 80, Y: 24 }, &input_read, &output_write).expect("console");
        let mut launch = Launch::from_command(&command_for(&config(&["/C", "exit 0"])).expect("cmd")).expect("launch");
        // SAFETY: creates an unnamed manual-reset event; the handle is closed below.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        assert!(!event.is_null());
        let created = create_in_job(&mut launch, &console, event);
        // SAFETY: `event` was created above and is closed once.
        unsafe { CloseHandle(event) };
        if let Ok((process, _)) = &created {
            let _ = terminate(process);
        }
        assert!(created.is_err(), "CreateProcessW must refuse a job list holding a handle that is not a job");
    }

    /// A pseudoconsole resizes and refuses a negative size, and closing it ends the client attached to
    /// it (<https://learn.microsoft.com/en-us/windows/console/closepseudoconsole>) while both of its
    /// pipes are still open: nothing else here ends `cmd /K`, which waits for input.
    #[test]
    fn a_pseudoconsole_resizes_and_closing_it_ends_its_client() {
        let api = conpty().expect("bundled conpty");
        let (input_read, _input_write) = pipe().expect("pipe");
        let (output_read, output_write) = pipe().expect("pipe");
        let console = PseudoConsole::new(api, COORD { X: 80, Y: 24 }, &input_read, &output_write).expect("console");
        // Its `KILL_ON_JOB_CLOSE` ends the child with the test, whatever happens below.
        let job = JobGuard::create().expect("job");
        let mut launch =
            Launch::from_command(&command_for(&config(&["/K", "echo CONPTY_READY"])).expect("cmd")).expect("launch");
        let (process, _) = create_in_job(&mut launch, &console, job.raw()).expect("child");
        drop(input_read);
        drop(output_write);
        let mut output = std::fs::File::from(output_read);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Read on after the test stops listening, so ConPTY never blocks writing.
            while let Ok(n @ 1..) = output.read(&mut buf) {
                let _ = tx.send(buf[..n].to_vec());
            }
        });
        // Wait until `cmd /K` has run and is sitting at its prompt, so `ClosePseudoConsole` never
        // races with process startup on a loaded runner.
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !seen.windows(b"CONPTY_READY".len()).any(|w| w == b"CONPTY_READY") {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(chunk) => seen.extend(chunk),
                Err(_) => break,
            }
        }
        assert!(
            seen.windows(b"CONPTY_READY".len()).any(|w| w == b"CONPTY_READY"),
            "`cmd /K` must reach its prompt before closing the console: {:?}",
            String::from_utf8_lossy(&seen)
        );

        console.resize(COORD { X: 100, Y: 30 }).expect("resize");
        assert!(console.resize(COORD { X: -1, Y: -1 }).is_err(), "a negative size is refused");
        assert!(!has_exited(&process, 500).expect("wait"), "`cmd /K` waits for input while its console is open");
        drop(console);
        assert!(has_exited(&process, 20_000).expect("wait"), "closing the pseudoconsole must end its client");
        drop(job);
    }

    /// Headless broker pseudoconsoles are opened with `PSEUDOCONSOLE_FLAGS == 0` (no
    /// `PSEUDOCONSOLE_INHERIT_CURSOR`): they deliver child output immediately without emitting a
    /// blocking `\x1b[6n` DSR cursor-position query.
    #[test]
    fn a_session_starts_without_blocking_on_cursor_position_query() {
        let has = |seen: &[u8], seq: &[u8]| seen.windows(seq.len()).any(|w| w == seq);
        let mut spawned = spawn(&config(&["/C", "echo CONPTY_NO_DSR"])).expect("spawn");
        let mut reader = spawned.master.master.try_clone_reader().expect("reader");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = reader.read(&mut buf) {
                let _ = tx.send(buf[..n].to_vec());
            }
        });
        let mut seen = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(15);
        while !has(&seen, b"CONPTY_NO_DSR") {
            match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(chunk) => seen.extend(chunk),
                Err(_) => break,
            }
        }
        let _ = spawned.child.wait();
        let text = String::from_utf8_lossy(&seen);
        assert!(has(&seen, b"CONPTY_NO_DSR"), "child output must arrive without DSR reply: {text:?}");
        assert!(!has(&seen, b"\x1b[6n"), "headless ConPTY must not emit DSR \\x1b[6n: {text:?}");
    }

    #[test]
    fn master_resizes_reports_size_and_hands_out_one_writer() {
        let mut spawned = spawn(&config(&["/C", "exit 0"])).expect("spawn");
        drain(&spawned.master);
        let master = &spawned.master.master;
        assert_eq!(master.get_size().expect("size").cols, 80);
        master.resize(PtySize { rows: 30, cols: 100, pixel_width: 0, pixel_height: 0 }).expect("resize");
        let size = master.get_size().expect("size");
        assert_eq!((size.cols, size.rows), (100, 30));
        assert!(master.resize(PtySize { rows: 30, cols: u16::MAX, pixel_width: 0, pixel_height: 0 }).is_err());
        // Held until the child has exited: closing the console's input while `cmd` still runs ends it
        // with a close event rather than its own exit code.
        let writer = master.take_writer().expect("the writer");
        assert!(master.take_writer().is_err(), "the writer is handed out once");
        assert_eq!(spawned.child.process_id(), Some(spawned.pid));
        let handle = spawned.child.as_raw_handle().expect("the child's process handle");
        // SAFETY: `handle` is the child's process handle, open while `spawned.child` lives; only read.
        assert_eq!(unsafe { GetProcessId(handle as HANDLE) }, spawned.pid, "the handle is the child's own");
        let status = spawned.child.wait().expect("wait");
        assert!(status.success(), "{status:?}");
        drop(writer);
        assert!(spawned.child.try_wait().expect("try_wait").is_some());
        assert!(ConPtyKiller { process: None }.kill().is_err());
    }

    #[test]
    fn audit9_m7_search_path_dotted_names_explicit_pathext_and_dot_rejection() {
        // Direct coverage of `has_normal_final_segment` across `\`, `/`, `:`, trailing dots, and trailing spaces.
        for rejected in [
            "",
            ".",
            "..",
            "...",
            "\\",
            "/",
            ":",
            "a\\",
            "a\\.",
            "a\\..",
            "a/",
            "a/.",
            "a/..",
            "C:",
            "C:.",
            "C:..",
            "C:\\dir\\.. ",
            "C:\\dir\\tool.",
            "C:\\dir\\tool ",
        ] {
            assert!(!has_normal_final_segment(OsStr::new(rejected)), "must reject {rejected:?}");
        }
        for accepted in ["foo", "python3.12", "a\\b", "a/b", "C:b", "C:\\dir\\tool"] {
            assert!(has_normal_final_segment(OsStr::new(accepted)), "must accept {accepted:?}");
        }

        // Direct coverage of `is_valid_pathext` (kills every separator/dot/space mutant).
        for bad_ext in ["", "EXE", ".", "..", ".\\evil.exe", "./evil.exe", ".:evil", ".EXE ", ".EXE."] {
            assert!(!is_valid_pathext(bad_ext), "must reject PATHEXT {bad_ext:?}");
        }
        for ok_ext in [".EXE", ".CMD", ".BAT"] {
            assert!(is_valid_pathext(ok_ext), "must accept PATHEXT {ok_ext:?}");
        }

        // Direct coverage of `anchor_to_cwd` (kills every absolute/relative/drive-relative mutant).
        assert_eq!(anchor_to_cwd(Path::new("C:\\abs\\tool"), None), Some(PathBuf::from("C:\\abs\\tool")));
        assert_eq!(anchor_to_cwd(Path::new(".\\tool"), None), None);
        assert_eq!(
            anchor_to_cwd(Path::new(".\\tool"), Some(Path::new("C:\\proj"))),
            Some(PathBuf::from("C:\\proj\\.\\tool"))
        );
        assert_eq!(anchor_to_cwd(Path::new("x"), Some(Path::new("C:\\proj"))), Some(PathBuf::from("C:\\proj\\x")));
        assert_eq!(
            anchor_to_cwd(Path::new("C:tool"), Some(Path::new("C:\\proj"))),
            Some(PathBuf::from("C:\\proj\\tool"))
        );
        assert_eq!(
            anchor_to_cwd(Path::new("c:tool"), Some(Path::new("C:\\proj"))),
            Some(PathBuf::from("C:\\proj\\tool"))
        );
        assert_eq!(
            anchor_to_cwd(Path::new("C:tool"), Some(Path::new("c:\\proj"))),
            Some(PathBuf::from("c:\\proj\\tool"))
        );
        assert_eq!(anchor_to_cwd(Path::new("C:"), Some(Path::new("C:\\proj"))), Some(PathBuf::from("C:\\proj\\")));
        assert_eq!(anchor_to_cwd(Path::new("C:tool"), Some(Path::new("C:"))), Some(PathBuf::from("C:tool")));
        assert_eq!(anchor_to_cwd(Path::new("D:tool"), Some(Path::new("C:\\proj"))), None);
        assert_eq!(anchor_to_cwd(Path::new("C:tool"), Some(Path::new("\\\\server\\share"))), None);
        // Non-ASCII leading char before `:` is not a Windows drive letter.
        assert_eq!(drive_letter(&[0x00E9, u16::from(b':')]), None);
        assert_eq!(drive_letter(&[u16::from(b'1'), u16::from(b':')]), None);
        // Drive-rooted `\tool` / `/tool` anchors to `child_cwd`'s drive (never the broker's drive).
        assert_eq!(
            anchor_to_cwd(Path::new("\\tool.exe"), Some(Path::new("D:\\proj"))),
            Some(PathBuf::from("D:\\tool.exe"))
        );
        assert_eq!(
            anchor_to_cwd(Path::new("/tool.exe"), Some(Path::new("D:\\proj"))),
            Some(PathBuf::from("D:/tool.exe"))
        );
        assert_eq!(anchor_to_cwd(Path::new("\\tool.exe"), Some(Path::new("\\\\server\\share"))), None);
        // Round-2 #14: malformed double-separator UNC paths must fail closed, never map to `C:\`.
        for bad_unc in ["\\\\tool", "//tool", "\\/tool", "/\\tool"] {
            assert_eq!(
                anchor_to_cwd(Path::new(bad_unc), Some(Path::new("C:\\proj"))),
                None,
                "malformed UNC {bad_unc:?} must return None"
            );
        }
        // Round-2 #15: verbatim `\\?\C:\proj` CWD exposes drive letter for `C:tool` and `\tool.exe`.
        assert_eq!(
            anchor_to_cwd(Path::new("C:tool"), Some(Path::new("\\\\?\\C:\\proj"))),
            Some(PathBuf::from("\\\\?\\C:\\proj\\tool"))
        );
        assert_eq!(
            anchor_to_cwd(Path::new("\\tool.exe"), Some(Path::new("\\\\?\\C:\\proj"))),
            Some(PathBuf::from("C:\\tool.exe"))
        );
        for non_verbatim in ["\\\\?\\", "\\\\.\\C:\\proj", "\\?\\C:\\proj", "/\\?\\C:\\proj", "\\\\?aC:\\proj", "\\\\?"]
        {
            let units: Vec<u16> = OsStr::new(non_verbatim).encode_wide().collect();
            if non_verbatim == "\\\\?\\" {
                assert!(strip_verbatim_prefix(&units).is_empty());
            } else {
                assert_eq!(strip_verbatim_prefix(&units), units.as_slice(), "non-verbatim {non_verbatim:?}");
            }
        }
        // Round-2 #15: `resolved_child_cwd` resolves drive-relative `C:` into a true absolute path.
        let cur_dir = std::env::current_dir().expect("current_dir");
        let cur_units: Vec<u16> = cur_dir.as_os_str().encode_wide().collect();
        if let Some(d) = drive_letter(strip_verbatim_prefix(&cur_units)) {
            let drive_rel = format!("{}:", (d as char).to_ascii_uppercase());
            let mut drv_cmd = CommandBuilder::new("cmd.exe");
            drv_cmd.cwd(&drive_rel);
            let resolved = resolved_child_cwd(&drv_cmd).expect("drive-relative cwd resolves");
            assert!(resolved.is_absolute(), "resolved_child_cwd must return an absolute path, got {resolved:?}");
        }

        // Round-3 #14: nested drive prefixes (`C:D:tool.exe`, `C:D:\tool.exe`) must fail closed
        // instead of letting `Path::join` discard `child_cwd` and probe the broker's drive `D:`.
        for nested in ["C:D:tool.exe", "C:D:\\tool.exe", "C:sub\\D:tool.exe"] {
            assert_eq!(
                anchor_to_cwd(Path::new(nested), Some(Path::new("C:\\proj"))),
                None,
                "nested drive prefix {nested:?} must return None"
            );
        }

        // Round-2 #5 & Round-3 #2: BatBadBut (CVE-2024-24576) batch detection (including stemless
        // `.bat`/`.cmd` dotfiles and trailing dots/spaces), escaping, and rejection.
        for bat in [
            "C:\\a\\run.bat",
            "C:\\a\\run.BAT",
            "C:\\a\\run.cmd",
            "C:\\a\\run.CMD",
            "C:\\a\\.bat",
            "C:\\a\\.CMD",
            ".bat",
            ".cmd",
            "C:\\a\\run.bat.",
            "C:\\a\\run.cmd ",
            "C:\\a\\run.cmd. ",
        ] {
            assert!(is_batch_file(OsStr::new(bat)), "must detect batch {bat:?}");
        }
        for non_bat in ["C:\\a\\run.exe", "C:\\a\\run", "C:\\a\\run.cmd.exe", "bat", "...", ""] {
            assert!(!is_batch_file(OsStr::new(non_bat)), "must not treat {non_bat:?} as batch");
        }
        for bad_bat_arg in ["a\0b", "a\nb", "a\rb", "a\"&whoami", "%COMSPEC%"] {
            let mut out = Vec::new();
            let err = append_bat_arg(OsStr::new(bad_bat_arg), &mut out).expect_err("must reject unsafe bat arg");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
        let mut quoted_bat = Vec::new();
        append_bat_arg(OsStr::new("build&calc.exe"), &mut quoted_bat).expect("safe bat arg");
        assert_eq!(String::from_utf16_lossy(&quoted_bat), "\"build&calc.exe\"");
        for (arg, expected) in
            [(r"C:\my dir\", r#""C:\my dir\\""#), (r"\\", r#""\\\\""#), (r"a\b", r#""a\b""#), ("", "\"\"")]
        {
            let mut line = Vec::new();
            append_bat_arg(OsStr::new(arg), &mut line).expect("safe bat arg");
            assert_eq!(String::from_utf16_lossy(&line), expected);
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let dotted = tmp.path().join("python3.12.EXE");
        let wrong = tmp.path().join("python3.EXE");
        let explicit = tmp.path().join("mytool.CMD");
        let non_dot_trap = tmp.path().join("mytoolNODOT");
        let dir_trap = tmp.path().join("subdir");
        std::fs::create_dir_all(&dir_trap).expect("create subdir");
        std::fs::write(dir_trap.join("evil.exe"), b"trap").expect("write subdir/evil.exe");
        std::fs::write(&dotted, b"ok").expect("write dotted");
        std::fs::write(&wrong, b"wrong").expect("write wrong");
        std::fs::write(&explicit, b"ok").expect("write explicit");
        std::fs::write(&non_dot_trap, b"trap").expect("write non-dot trap");

        let mut cmd = CommandBuilder::new("python3.12");
        cmd.cwd(tmp.path());
        cmd.env("PATH", tmp.path().as_os_str());
        // Include malformed non-dotted and separator-bearing `PATHEXT` entries to verify rejection.
        cmd.env("PATHEXT", "NODOT;.\\evil.exe;.EXE;.CMD");

        // Dotted bare name must append `.EXE` -> `python3.12.EXE`, NEVER `python3.EXE`!
        let found = search_path(&cmd, OsStr::new("python3.12")).expect("python3.12.EXE");
        assert_eq!(Path::new(&found), dotted.as_path());

        // Directory name must NOT resolve into `subdir\evil.exe` via separator-bearing PATHEXT.
        assert!(search_path(&cmd, OsStr::new("subdir")).is_none());

        // Relative path `.\mytool` must anchor to child `cwd`, NOT the broker's CWD!
        let found_rel = search_path(&cmd, OsStr::new(".\\mytool")).expect("relative .\\mytool -> mytool.CMD");
        assert_eq!(Path::new(&found_rel), tmp.path().join(".\\mytool.CMD").as_path());

        // Relative PATH entry `.` must also anchor to child `cwd`.
        let mut rel_path_cmd = CommandBuilder::new("mytool");
        rel_path_cmd.cwd(tmp.path());
        rel_path_cmd.env("PATH", ".");
        rel_path_cmd.env("PATHEXT", ".CMD");
        let found_rel_path = search_path(&rel_path_cmd, OsStr::new("mytool")).expect("PATH=. anchored to cwd");
        assert_eq!(Path::new(&found_rel_path), tmp.path().join(".").join("mytool.CMD").as_path());

        // Explicit path without extension must skip `NODOT` and append `.CMD` directly.
        let explicit_no_ext = tmp.path().join("mytool");
        let found_explicit = search_path(&cmd, explicit_no_ext.as_os_str()).expect("mytool.CMD");
        assert_eq!(Path::new(&found_explicit), explicit.as_path());

        // As npm installs itself: a script for Unix shells beside the batch file. The name without an
        // extension means the batch file; a name that has one, in whatever case, means itself.
        std::fs::write(tmp.path().join("npm"), b"#!/bin/sh").expect("write npm");
        std::fs::write(tmp.path().join("npm.CMD"), b"@echo off").expect("write npm.CMD");
        std::fs::write(tmp.path().join("npm.cmd.EXE"), b"trap").expect("write npm.cmd.EXE");
        for (name, expected) in [("npm", "npm.CMD"), ("npm.cmd", "npm.cmd"), ("npm.CMD", "npm.CMD")] {
            let found = search_path(&cmd, OsStr::new(name)).expect("npm");
            assert_eq!(Path::new(&found), tmp.path().join(expected).as_path());
        }
        // One that only exists without an extension is still found, for `CreateProcessW` to judge.
        std::fs::write(tmp.path().join("bare"), b"stub").expect("write bare");
        assert_eq!(search_path(&cmd, OsStr::new("bare")), Some(tmp.path().join("bare").into_os_string()));

        // Explicit path that already names an existing regular file resolves directly.
        let found_exact = search_path(&cmd, explicit.as_os_str()).expect("exact mytool.CMD");
        assert_eq!(Path::new(&found_exact), explicit.as_path());

        // Empty, `.`, `..`, trailing separators (`\` and `/`), and `\.` directory paths must be rejected.
        assert!(search_path(&cmd, OsStr::new("")).is_none());
        assert!(search_path(&cmd, OsStr::new(".")).is_none());
        assert!(search_path(&cmd, OsStr::new("..")).is_none());
        let dir_backslash = format!("{}\\", tmp.path().display());
        let dir_slash = format!("{}/", tmp.path().display());
        let dir_dot = format!("{}\\.", tmp.path().display());
        std::fs::write(tmp.path().join(".EXE"), b"trap").expect("write .EXE");
        std::fs::write(tmp.path().join("..EXE"), b"trap").expect("write ..EXE");
        assert!(search_path(&cmd, OsStr::new(&dir_backslash)).is_none());
        assert!(search_path(&cmd, OsStr::new(&dir_slash)).is_none());
        assert!(search_path(&cmd, OsStr::new(&dir_dot)).is_none());

        // Round-2 #5 end-to-end: `.CMD` command_line routes through `<System32>\cmd.exe /d /v:off /c "..."`
        // and blocks metacharacter argument injection (`&echo ... > canary.txt`) when actually spawned!
        let bat_script = tmp.path().join("echo_args.cmd");
        let canary = tmp.path().join("canary.txt");
        let payload = format!("x&echo BATBADBUT_INJECTED>{}", canary.display());
        std::fs::write(&bat_script, b"@echo off\r\necho ARG1=%1\r\necho ARG2=%2\r\n").expect("write echo_args.cmd");
        let mut bat_cmd = CommandBuilder::new(&bat_script);
        bat_cmd.arg("safe");
        bat_cmd.arg(&payload);
        let (app_w, line_w) = command_line(&bat_cmd).expect("batch command_line");
        let app_s = String::from_utf16_lossy(&app_w[..app_w.len() - 1]);
        let line_s = String::from_utf16_lossy(&line_w[..line_w.len() - 1]);
        assert!(app_s.to_ascii_lowercase().ends_with("\\cmd.exe"), "batch must launch cmd.exe, got {app_s}");
        assert!(line_s.contains(" /d /v:off /c \""), "batch line must use /d /v:off /c: {line_s}");
        assert!(line_s.contains(&format!(" \"safe\" \"{payload}\"")), "batch args must be quoted: {line_s}");
        assert!(line_s.ends_with('"') && line_w.last() == Some(&0), "batch line must close quote and NUL: {line_s}");
        let mut bad_bat_cmd = CommandBuilder::new(&bat_script);
        bad_bat_cmd.arg("a\"&whoami");
        assert_eq!(command_line(&bad_bat_cmd).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        // Spawn the batch file under ConPTY (draining stdout on a background thread BEFORE waiting
        // and dropping `master` so `ClosePseudoConsole` never blocks on an undrained pipe) and
        // verify neither the canary file nor a standalone injected command was executed.
        let mut spawned = spawn(&crate::pty::PtySpawnConfig {
            shell: Some(bat_script.to_string_lossy().into_owned()),
            args: vec![String::from("safe"), payload.clone()],
            cwd: Some(tmp.path().to_string_lossy().into_owned()),
            env: Vec::new(),
            unset: Vec::new(),
            size: GridSize::new(120, 24).unwrap(),
            cell_px: CellPx { width: 8, height: 16 },
        })
        .expect("spawn batch via conpty");
        let mut reader = spawned.master.master.try_clone_reader().expect("clone reader");
        let reader_thread = std::thread::spawn(move || {
            let mut out = Vec::new();
            let _ = reader.read_to_end(&mut out);
            out
        });
        let wait_deadline = Instant::now() + Duration::from_secs(15);
        while spawned.child.try_wait().expect("try_wait").is_none() && Instant::now() < wait_deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        drop(spawned.master);
        let out = reader_thread.join().expect("join reader thread");
        let text = String::from_utf8_lossy(&out);
        assert!(!canary.exists(), "BatBadBut injection created canary file! output: {text:?}");
        assert!(text.contains("ARG1=\"safe\""), "expected ARG1 in batch output: {text:?}");
        assert!(text.contains(&format!("ARG2=\"{payload}\"")), "expected literal ARG2 in output: {text:?}");
    }
}
