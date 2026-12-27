//! Noticing that nothing reads an output any more, without writing to it.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd};
#[cfg(all(unix, not(target_os = "linux")))]
use std::os::fd::{FromRawFd, OwnedFd};

/// Repeats `call` while a signal interrupts it, turning `-1` into the error it stands for.
fn retry_interrupted(mut call: impl FnMut() -> libc::c_int) -> io::Result<libc::c_int> {
    loop {
        let result = call();
        if result != -1 {
            return Ok(result);
        }
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

/// Blocks until nothing can read what is written to `output`: the last reader of its pipe closed it, or the
/// other end of its socket or terminal is gone. A socket peer that has only stopped writing still reads.
///
/// Never returns for an output without a reader to lose, such as a file, or fails where the system cannot
/// watch it.
pub fn wait_until_unread(output: BorrowedFd<'_>) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // With no events asked for, `poll` returns only for an error or a full hang-up.
        let mut watched = libc::pollfd { fd: output.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: `watched` is one initialized `pollfd` that outlives the call; no timeout waits for ever, and no
        // signal mask leaves the thread's.
        retry_interrupted(|| unsafe { libc::ppoll(&raw mut watched, 1, std::ptr::null(), std::ptr::null()) }).map(drop)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    wait_on_kqueue(output)
}

/// `poll` does not do on macOS: with no events asked for it does not report a lost reader, and `POLLHUP` is
/// also what a peer gives that has only stopped writing.
#[cfg(all(unix, not(target_os = "linux")))]
fn wait_on_kqueue(output: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: `kqueue` takes no arguments.
    let queue = retry_interrupted(|| unsafe { libc::kqueue() })?;
    // SAFETY: `queue` was just returned by `kqueue` and is owned by nothing else.
    let queue = unsafe { OwnedFd::from_raw_fd(queue) };
    // SAFETY: an all-zero `kevent` is a valid value of a plain C struct.
    let mut watch: libc::kevent = unsafe { std::mem::zeroed() };
    watch.ident = output.as_raw_fd() as _;
    watch.filter = libc::EVFILT_WRITE;
    // `EV_CLEAR` has the filter report changes, not that the output can be written to all along.
    watch.flags = libc::EV_ADD | libc::EV_CLEAR;
    let mut event = watch;
    let mut changes = 1;
    loop {
        // SAFETY: both pointers are to an initialized `kevent` that outlives the call, `changes` is at most
        // the one there is, and a null timeout waits for ever.
        retry_interrupted(|| unsafe {
            libc::kevent(queue.as_raw_fd(), &raw const watch, changes, &raw mut event, 1, std::ptr::null())
        })?;
        changes = 0;
        if event.flags & libc::EV_ERROR != 0 {
            return Err(io::Error::from_raw_os_error(event.data as i32));
        }
        if event.flags & libc::EV_EOF != 0 {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;
    use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
    use std::thread;
    use std::time::Duration;

    use super::*;

    /// Watches `output` on a thread of its own.
    fn watch(output: impl AsFd + Send + 'static) -> Receiver<io::Result<()>> {
        let (tx, rx) = channel();
        thread::spawn(move || tx.send(wait_until_unread(output.as_fd())));
        rx
    }

    fn still_waiting(watched: &Receiver<io::Result<()>>) -> bool {
        matches!(watched.recv_timeout(Duration::from_millis(100)), Err(RecvTimeoutError::Timeout))
    }

    fn returns(watched: &Receiver<io::Result<()>>) -> bool {
        matches!(watched.recv_timeout(Duration::from_secs(5)), Ok(Ok(())))
    }

    #[test]
    fn a_pipe_is_unread_once_its_last_reader_is_gone() {
        let (mut reader, mut writer) = io::pipe().unwrap();
        let second_reader = reader.try_clone().unwrap();
        let watched = watch(writer.try_clone().unwrap());
        assert!(still_waiting(&watched));
        writer.write_all(b"seen").unwrap();
        let mut seen = [0u8; 4];
        reader.read_exact(&mut seen).unwrap();
        drop(reader);
        assert!(still_waiting(&watched), "the output was used, and one reader is left");
        drop(second_reader);
        assert!(returns(&watched));

        let (reader, writer) = io::pipe().unwrap();
        drop(reader);
        assert!(returns(&watch(writer)), "gone before it was watched");
    }

    #[test]
    fn a_full_pipe_is_not_an_unread_one() {
        let (reader, writer) = io::pipe().unwrap();
        crate::pty::set_fd_nonblocking(writer.as_fd(), true).unwrap();
        let mut filling = writer.try_clone().unwrap();
        while filling.write(&[0u8; 1024]).is_ok() {}
        let watched = watch(writer);
        assert!(still_waiting(&watched));
        drop(reader);
        assert!(returns(&watched));
    }

    #[test]
    fn a_socket_whose_peer_only_stopped_writing_is_still_read() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let watched = watch(ours);
        theirs.shutdown(Shutdown::Write).unwrap();
        assert!(still_waiting(&watched));
        drop(theirs);
        assert!(returns(&watched));
    }

    #[test]
    fn an_output_without_a_reader_is_never_unread() {
        let file = tempfile::tempfile().unwrap();
        let null = std::fs::OpenOptions::new().write(true).open("/dev/null").unwrap();
        for watched in [watch(file), watch(null)] {
            assert!(!matches!(watched.recv_timeout(Duration::from_millis(100)), Ok(Ok(()))));
        }
    }

    #[test]
    fn an_interrupted_call_is_repeated_and_a_failed_one_reported() {
        let mut calls = 0;
        let result = retry_interrupted(|| {
            calls += 1;
            fail_with(if calls == 3 { libc::EBADF } else { libc::EINTR })
        });
        assert_eq!((result.unwrap_err().raw_os_error(), calls), (Some(libc::EBADF), 3));
        assert_eq!(retry_interrupted(|| 0).unwrap(), 0);
        assert_eq!(retry_interrupted(|| 7).unwrap(), 7);
    }

    /// Fails as a system call does: `-1`, with the reason in this thread's `errno`.
    fn fail_with(reason: libc::c_int) -> libc::c_int {
        #[cfg(target_os = "linux")]
        // SAFETY: `__errno_location` returns this thread's own `errno`.
        let errno = unsafe { libc::__errno_location() };
        #[cfg(not(target_os = "linux"))]
        // SAFETY: `__error` returns this thread's own `errno`.
        let errno = unsafe { libc::__error() };
        // SAFETY: `errno` is valid for as long as the thread runs.
        unsafe { *errno = reason };
        -1
    }
}
