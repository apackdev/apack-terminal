//! Windows Job Object process-tree ownership and native `JobObjectBasicProcessIdList` queries.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and the Windows CI mutation
//! job tests every mutant directly on `windows-latest`.

#![cfg(windows)]

use std::io;
use std::mem::{offset_of, size_of};

use windows_sys::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, FALSE, GetLastError, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

use crate::tree::TreeGuard;

/// Maximum retries when `QueryInformationJobObject` reports `ERROR_MORE_DATA`.
const MAX_QUERY_RETRIES: usize = 4;

/// Initial PID-list capacity (in entries) for `QueryInformationJobObject`.
const INITIAL_PID_CAPACITY: usize = 64;

/// Affine wrapper around a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Dropping
/// it ends every process in the job; [`TreeGuard::release`] lets them live.
pub struct JobGuard {
    job: HANDLE,
}

// SAFETY: A Windows Job Object HANDLE is a kernel object usable across threads; it holds no
// thread-affine state and is closed exactly once in `Drop`.
unsafe impl Send for JobGuard {}

// SAFETY: `QueryInformationJobObject` is thread-safe on a live Job Object handle, and `CloseHandle`
// only runs in `Drop` when no shared references remain.
unsafe impl Sync for JobGuard {}

impl JobGuard {
    /// Creates a `KILL_ON_JOB_CLOSE` Job Object without assigning any process yet.
    fn create_kill_on_close_job() -> io::Result<HANDLE> {
        // SAFETY: Every handle returned by Win32 is null-checked and closed on failure paths.
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            if let Err(err) = Self::set_limits(job, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) {
                CloseHandle(job);
                return Err(err);
            }
            Ok(job)
        }
    }

    /// Replaces the limits of `job` with `flags`, none of which may need a value of its own.
    fn set_limits(job: HANDLE, flags: JOB_OBJECT_LIMIT) -> io::Result<()> {
        // SAFETY: an all-zero `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a valid one, with no limit set.
        let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limits.BasicLimitInformation.LimitFlags = flags;
        // SAFETY: `limits` is a live value of the type and size this class of information has; a `job` that is
        // no job handle is refused.
        let set = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                std::ptr::from_mut(&mut limits).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if set == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    }

    /// Creates an empty `KILL_ON_JOB_CLOSE` Job Object for a process to be created inside
    /// (`PROC_THREAD_ATTRIBUTE_JOB_LIST`, `crate::conpty_windows`), so the process is never outside it.
    pub(crate) fn create() -> io::Result<Self> {
        Self::create_kill_on_close_job().map(|job| Self { job })
    }

    /// The job's handle, valid for as long as `self`.
    pub(crate) fn raw(&self) -> HANDLE {
        self.job
    }

    /// Creates a `KILL_ON_JOB_CLOSE` Job Object and assigns `pid` to it.
    pub fn attach(pid: u32) -> Option<Self> {
        let job = Self::create_kill_on_close_job().ok()?;
        // SAFETY: `job` is valid; `process` is null-checked and closed before returning.
        unsafe {
            let process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, pid);
            if process.is_null() {
                CloseHandle(job);
                return None;
            }
            let assigned = AssignProcessToJobObject(job, process);
            CloseHandle(process);
            if assigned == 0 {
                CloseHandle(job);
                return None;
            }
            Some(Self { job })
        }
    }

    /// Queries the kernel via `JobObjectBasicProcessIdList` to check whether `pid` is currently
    /// assigned to this Job Object.
    pub fn owns(&self, pid: u32) -> io::Result<bool> {
        self.owns_with_capacity(pid, INITIAL_PID_CAPACITY)
    }

    /// The PIDs of the processes now in this Job Object.
    #[cfg(test)]
    pub(crate) fn pids(&self) -> io::Result<Vec<u32>> {
        self.pids_with_capacity(INITIAL_PID_CAPACITY)
    }

    /// How many processes have ever been in this Job Object, those that have exited included
    /// (`JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::TotalProcesses`).
    #[cfg(test)]
    pub(crate) fn total_processes(&self) -> io::Result<u32> {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
        };
        // SAFETY: `self.job` is a live job handle and `info` a correctly sized, aligned out-buffer.
        unsafe {
            let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
            if QueryInformationJobObject(
                self.job,
                JobObjectBasicAccountingInformation,
                std::ptr::from_mut(&mut info).cast(),
                size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(info.TotalProcesses)
        }
    }

    fn owns_with_capacity(&self, pid: u32, initial_capacity: usize) -> io::Result<bool> {
        if pid == 0 {
            return Ok(false);
        }
        Ok(self.pids_with_capacity(initial_capacity)?.contains(&pid))
    }

    fn pids_with_capacity(&self, initial_capacity: usize) -> io::Result<Vec<u32>> {
        let header_bytes = offset_of!(JOBOBJECT_BASIC_PROCESS_ID_LIST, ProcessIdList);
        let mut capacity = initial_capacity.max(1);

        for _ in 0..MAX_QUERY_RETRIES {
            let pid_bytes = capacity
                .checked_mul(size_of::<usize>())
                .ok_or_else(|| io::Error::other("JobObjectBasicProcessIdList size overflow"))?;
            let total_bytes = header_bytes
                .checked_add(pid_bytes)
                .ok_or_else(|| io::Error::other("JobObjectBasicProcessIdList size overflow"))?;
            let word_count = total_bytes.div_ceil(size_of::<usize>());
            let alloc_bytes = word_count
                .checked_mul(size_of::<usize>())
                .ok_or_else(|| io::Error::other("JobObjectBasicProcessIdList size overflow"))?;
            let buf_len = u32::try_from(alloc_bytes)
                .map_err(|_| io::Error::other("JobObjectBasicProcessIdList exceeds u32::MAX"))?;

            let mut buffer = vec![0usize; word_count];
            let mut returned: u32 = 0;

            // SAFETY: `self.job` is a valid open Job Object handle, `buffer` is `usize`-aligned
            // (satisfying `JOBOBJECT_BASIC_PROCESS_ID_LIST`'s alignment) and holds `buf_len` bytes.
            let ok = unsafe {
                QueryInformationJobObject(
                    self.job,
                    JobObjectBasicProcessIdList,
                    buffer.as_mut_ptr().cast(),
                    buf_len,
                    &mut returned,
                )
            };

            let list_ptr = buffer.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
            if ok != 0 {
                // SAFETY: `buffer` holds at least `size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()`
                // bytes; reading the header field via raw pointer preserves full `buffer` provenance
                // for the flexible `ProcessIdList` tail slice below.
                let reported = unsafe { std::ptr::addr_of!((*list_ptr).NumberOfProcessIdsInList).read() } as usize;
                let count = reported.min(capacity);
                // SAFETY: `header_bytes + count * size_of::<usize>() <= total_bytes <= alloc_bytes`
                // within `buffer`, and `header_bytes` (`8`) is aligned to `align_of::<usize>()`.
                let base = unsafe { buffer.as_ptr().cast::<u8>().add(header_bytes).cast::<usize>() };
                // SAFETY: `QueryInformationJobObject` initialized `count` `usize` entries at `base`
                // within `buffer`'s live allocation.
                let pids = unsafe { std::slice::from_raw_parts(base, count) };
                return Ok(pids.iter().filter_map(|&pid| u32::try_from(pid).ok()).collect());
            }

            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let err = unsafe { GetLastError() };
            if err == ERROR_MORE_DATA {
                // SAFETY: `buffer` holds the initialized header fields written by `QueryInformationJobObject`.
                let needed = unsafe { std::ptr::addr_of!((*list_ptr).NumberOfAssignedProcesses).read() } as usize;
                capacity = needed.max(capacity.saturating_mul(2));
                continue;
            }
            return Err(io::Error::from_raw_os_error(err as i32));
        }

        Err(io::Error::other("JobObjectBasicProcessIdList exceeded retry limit"))
    }
}

impl TreeGuard {
    /// Lets go of the tree without ending it: what a shell that exited by itself left running runs on.
    pub fn release(self) {
        let job = std::mem::ManuallyDrop::new(self.inner).job;
        // A job that keeps its limit keeps its handle too, as closing that would end everything in it.
        if JobGuard::set_limits(job, 0).is_ok() {
            // SAFETY: `job` was created by `CreateJobObjectW`, and its guard, which will not drop, was its only
            // other user.
            unsafe { CloseHandle(job) };
        }
    }
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        // SAFETY: `self.job` was created by `CreateJobObjectW` and is closed once here.
        unsafe {
            // Closing the job ends its processes as well, but does not say with what exit code: 1, as for a
            // leader ended on its own (`TerminateProcess`), is no success.
            TerminateJobObject(self.job, 1);
            CloseHandle(self.job);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct ReapGuard(std::process::Child);
    impl Drop for ReapGuard {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn long_child() -> ReapGuard {
        ReapGuard(
            std::process::Command::new("cmd.exe")
                .args(["/C", "ping -n 30 127.0.0.1 >nul"])
                .spawn()
                .expect("spawn child"),
        )
    }

    #[test]
    fn job_guard_owns_assigned_child_grows_on_more_data_and_kills_on_drop() {
        let empty = JobGuard::create().expect("create empty job");
        assert!(!empty.raw().is_null());
        assert_eq!(empty.pids().expect("pids of an empty job"), Vec::<u32>::new());
        assert_eq!(empty.total_processes().expect("accounting"), 0);
        drop(empty);

        let mut child = long_child();
        let child_pid = child.0.id();
        let guard = JobGuard::attach(child_pid).expect("attach job via pid");
        // Wait for `cmd.exe` to start `ping.exe` so the Job Object has >= 2 processes, exercising
        // the `ERROR_MORE_DATA` growth path when queried with `initial_capacity = 1`.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while guard.pids().expect("pids").len() < 2 {
            assert!(std::time::Instant::now() < deadline, "cmd.exe never started ping.exe");
            std::thread::yield_now();
        }
        assert!(guard.owns_with_capacity(child_pid, 1).expect("query with cap 1"));
        assert!(guard.pids_with_capacity(1).expect("pids with cap 1").len() >= 2);
        assert!(guard.owns(child_pid).expect("query child pid"));
        assert!(!guard.owns(0).expect("pid 0 never owned"));
        assert!(!guard.owns(std::process::id()).expect("broker process not in child job"));
        assert!(guard.total_processes().expect("accounting") >= 2);

        // Dropping the JobGuard must terminate the 30-second ping child promptly via
        // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Poll with `try_wait` so a broken `Drop` fails
        // cleanly within 3s instead of hanging for the full 30s ping.
        let drop_started = std::time::Instant::now();
        drop(guard);
        let exited = loop {
            if let Some(status) = child.0.try_wait().expect("try_wait") {
                break Some(status);
            }
            if drop_started.elapsed() >= std::time::Duration::from_secs(3) {
                break None;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let status = exited.expect("child outlived JobGuard drop instead of being killed by KILL_ON_JOB_CLOSE");
        assert_eq!(status.code(), Some(1), "a child that was killed did not succeed");

        assert!(JobGuard::attach(0).is_none());
    }

    /// A broker that is itself ended drops no guard: Windows closes its handles, and that has to do.
    #[test]
    fn closing_the_last_handle_of_a_job_ends_its_processes() {
        let mut child = ReapGuard(
            std::process::Command::new("ping.exe")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn child"),
        );
        let guard = std::mem::ManuallyDrop::new(JobGuard::attach(child.0.id()).expect("attach job via pid"));
        // SAFETY: the guard, which will not drop, is not used again, and nothing else has its handle.
        assert_ne!(unsafe { CloseHandle(guard.raw()) }, 0);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while child.0.try_wait().expect("try_wait").is_none() {
            assert!(std::time::Instant::now() < deadline, "the child outlived its job");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn a_released_tree_lives_on() {
        let mut child = ReapGuard(
            std::process::Command::new("ping.exe")
                .args(["-n", "30", "127.0.0.1"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .expect("spawn child"),
        );
        let tree = TreeGuard::attach(child.0.id()).expect("attach job via pid");
        assert!(tree.owns(child.0.id()).expect("query job"));
        tree.release();
        std::thread::sleep(std::time::Duration::from_secs(1));
        assert!(child.0.try_wait().expect("try_wait").is_none(), "releasing the tree ended it");
    }
}
