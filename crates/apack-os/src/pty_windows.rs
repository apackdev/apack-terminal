//! Bounded-channel Windows ConPTY bridge with non-blocking off-shard teardown.
//!
//! ConPTY handles do not support `poll(2)`/`epoll` and closing a ConPTY master handle can block
//! synchronously while flushing the pseudo-console. This bridge isolates each Windows PTY behind
//! thin reader/writer threads communicating over bounded `sync_channel`s and drops the master
//! handle on a short-lived background thread so session shards never stall.
//!
//! Listed in `.cargo/windows-only` so Linux mutation shards skip it and Windows CI mutates it.

#![cfg(windows)]

use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};

use apack_proto::types::{CellPx, GridSize};
use portable_pty::MasterPty;

use crate::OsError;
pub use crate::conpty_windows::prepare_conpty_host;
use crate::pty::{PtyMaster, to_pty_size};

/// Returns this machine's name as its shells report it, or an empty string if the system gives none.
pub fn host_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Read chunk size for the ConPTY reader thread (64 KiB, matching Unix shard reads).
pub const READ_CHUNK_BYTES: usize = 64 * 1024;

/// Bounded output queue depth between a ConPTY reader thread and its owning shard.
pub const OUTPUT_CHANNEL_DEPTH: usize = 16;

/// Maximum buffered input bytes allowed before rejecting additional input writes.
pub const MAX_INPUT_QUEUE_BYTES: usize = 256 * 1024;

/// Event produced by a ConPTY reader thread for the owning session shard.
#[derive(Debug)]
pub enum ConPtyOutput {
    /// Non-empty chunk of bytes read from the ConPTY output pipe.
    Data(Vec<u8>),
    /// Output pipe closed (EOF or error).
    Eof,
}

/// Flow-control pause gate shared between the shard and the ConPTY reader thread.
#[derive(Default)]
struct PauseGate {
    state: Mutex<PauseState>,
    changed: Condvar,
}

#[derive(Default)]
struct PauseState {
    paused: bool,
    draining: bool,
}

impl PauseGate {
    fn set_paused(&self, paused: bool) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.draining {
            return;
        }
        st.paused = paused;
        if !paused {
            self.changed.notify_all();
        }
    }

    /// Permanently unpauses the reader so it drains all remaining ConPTY output through true EOF.
    fn begin_drain(&self) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.draining = true;
        st.paused = false;
        self.changed.notify_all();
    }

    #[cfg(test)]
    fn is_paused(&self) -> bool {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).paused
    }

    /// Blocks while paused (and not draining).
    fn wait_unpaused(&self) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while st.paused && !st.draining {
            st = self.changed.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}

/// Bounded input queue shared between the shard and the ConPTY writer thread.
struct InputQueue {
    state: Mutex<InputState>,
    changed: Condvar,
}

struct InputState {
    chunks: std::collections::VecDeque<Vec<u8>>,
    buffered_bytes: usize,
    closed: bool,
    broken: bool,
}

impl InputQueue {
    fn new() -> Self {
        Self {
            state: Mutex::new(InputState {
                chunks: std::collections::VecDeque::new(),
                buffered_bytes: 0,
                closed: false,
                broken: false,
            }),
            changed: Condvar::new(),
        }
    }

    fn push(&self, data: Vec<u8>) -> Result<(), OsError> {
        if data.is_empty() {
            return Ok(());
        }
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if st.closed || st.broken {
            return Err(OsError::io(
                "writing to conpty",
                io::Error::new(io::ErrorKind::BrokenPipe, "conpty input closed"),
            ));
        }
        if st.buffered_bytes.saturating_add(data.len()) > MAX_INPUT_QUEUE_BYTES {
            return Err(OsError::io(
                "writing to conpty",
                io::Error::new(io::ErrorKind::WouldBlock, "conpty input queue full"),
            ));
        }
        st.buffered_bytes += data.len();
        st.chunks.push_back(data);
        self.changed.notify_one();
        Ok(())
    }

    fn pop(&self) -> Option<Vec<u8>> {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        loop {
            if let Some(chunk) = st.chunks.pop_front() {
                st.buffered_bytes = st.buffered_bytes.saturating_sub(chunk.len());
                return Some(chunk);
            }
            if st.closed {
                return None;
            }
            st = self.changed.wait(st).unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }

    fn mark_broken(&self) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.broken = true;
        st.chunks.clear();
        st.buffered_bytes = 0;
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        st.closed = true;
        st.chunks.clear();
        st.buffered_bytes = 0;
        self.changed.notify_all();
    }
}

/// Non-blocking shard-facing facade over a Windows ConPTY master.
pub struct ConPtyBridge {
    master: Mutex<Option<Box<dyn MasterPty + Send>>>,
    input: Arc<InputQueue>,
    pause: Arc<PauseGate>,
    output_rx: Mutex<Option<mpsc::Receiver<ConPtyOutput>>>,
    closed: AtomicBool,
}

impl ConPtyBridge {
    /// Wraps a spawned [`PtyMaster`] in bounded reader/writer threads, invoking `on_ready`
    /// whenever a new [`ConPtyOutput`] item is pushed, input queue space frees up, or input can no
    /// longer be written: whatever a [`Self::write`] that was refused waits for.
    pub fn start(master: PtyMaster, on_ready: impl Fn() + Send + Sync + 'static) -> Result<Self, OsError> {
        Self::start_returning_master(master, on_ready).map_err(|(_, err)| err)
    }

    /// Same as [`Self::start`], returning `master` back on failure so callers can terminate the
    /// child process tree before dropping `master` (preventing synchronous `ClosePseudoConsole`
    /// deadlocks when no reader thread is draining the ConPTY pipe).
    pub fn start_returning_master(
        master: PtyMaster,
        on_ready: impl Fn() + Send + Sync + 'static,
    ) -> Result<Self, (PtyMaster, OsError)> {
        let _ = conpty_reaper_tx();
        let raw_master = master.master;
        let mut reader = match raw_master.try_clone_reader() {
            Ok(r) => r,
            Err(err) => {
                return Err((
                    PtyMaster { master: raw_master },
                    OsError::io("cloning conpty reader", io::Error::other(err.to_string())),
                ));
            }
        };
        let mut writer = match raw_master.take_writer() {
            Ok(w) => w,
            Err(err) => {
                return Err((
                    PtyMaster { master: raw_master },
                    OsError::io("taking conpty writer", io::Error::other(err.to_string())),
                ));
            }
        };

        let (output_tx, output_rx) = mpsc::sync_channel::<ConPtyOutput>(OUTPUT_CHANNEL_DEPTH);
        let pause = Arc::new(PauseGate::default());
        let input = Arc::new(InputQueue::new());
        let wake = Arc::new(on_ready);

        let reader_pause = Arc::clone(&pause);
        let reader_wake = Arc::clone(&wake);
        if let Err(err) = std::thread::Builder::new().name("conpty-reader".to_owned()).spawn(move || {
            let mut buf = vec![0u8; READ_CHUNK_BYTES];
            let mut consumer_alive = true;
            loop {
                if consumer_alive {
                    reader_pause.wait_unpaused();
                }
                match reader.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        // Once the shard drops `output_rx` (teardown / failed spawn), keep draining
                        // the ConPTY output pipe until EOF without allocating or waking so
                        // `ClosePseudoConsole` can never deadlock on a full kernel pipe buffer.
                        if consumer_alive {
                            if output_tx.send(ConPtyOutput::Data(buf[..n].to_vec())).is_err() {
                                consumer_alive = false;
                            } else {
                                reader_wake();
                            }
                        }
                    }
                }
            }
            if consumer_alive {
                let _ = output_tx.send(ConPtyOutput::Eof);
                reader_wake();
            }
        }) {
            return Err((PtyMaster { master: raw_master }, OsError::io("spawning conpty reader thread", err)));
        }

        let writer_input = Arc::clone(&input);
        let writer_wake = Arc::clone(&wake);
        if let Err(err) = std::thread::Builder::new().name("conpty-writer".to_owned()).spawn(move || {
            while let Some(chunk) = writer_input.pop() {
                writer_wake();
                if writer.write_all(&chunk).is_err() {
                    writer_input.mark_broken();
                    writer_wake();
                    break;
                }
            }
        }) {
            pause.begin_drain();
            return Err((PtyMaster { master: raw_master }, OsError::io("spawning conpty writer thread", err)));
        }

        Ok(Self {
            master: Mutex::new(Some(raw_master)),
            input,
            pause,
            output_rx: Mutex::new(Some(output_rx)),
            closed: AtomicBool::new(false),
        })
    }

    /// Resizes the ConPTY dimensions if still open.
    pub fn resize(&self, size: GridSize, cell_px: CellPx) -> Result<(), OsError> {
        let guard = self.master.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(master) = guard.as_ref() {
            master
                .resize(to_pty_size(size, cell_px))
                .map_err(|err| OsError::io("resizing conpty", io::Error::other(err.to_string())))?;
        }
        Ok(())
    }

    /// Queries the current ConPTY dimensions if still open.
    pub fn get_size(&self) -> Result<Option<portable_pty::PtySize>, OsError> {
        let guard = self.master.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .as_ref()
            .map(|master| {
                master.get_size().map_err(|err| OsError::io("querying conpty size", io::Error::other(err.to_string())))
            })
            .transpose()
    }

    /// Enqueues input bytes for the ConPTY writer thread without blocking.
    pub fn write(&self, data: Vec<u8>) -> Result<(), OsError> {
        self.input.push(data)
    }

    /// Pauses or resumes ConPTY reading for `BACKPRESSURE_PTY` flow control.
    pub fn set_paused(&self, paused: bool) {
        self.pause.set_paused(paused);
    }

    /// Drains the next available output chunk without blocking.
    pub fn try_recv_output(&self) -> Option<ConPtyOutput> {
        self.output_rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).as_ref()?.try_recv().ok()
    }
}

/// Fixed pool size for off-shard ConPTY teardown so one slow/wedged `ClosePseudoConsole` never
/// head-of-line blocks other sessions' teardowns.
const CONPTY_REAPER_WORKERS: usize = 4;

/// Bounded multi-worker background reaper pool that drops ConPTY master handles
/// (`ClosePseudoConsole`) off-shard without head-of-line blocking or permanently latching `None`
/// after a transient OS thread-creation failure.
fn conpty_reaper_tx() -> Option<mpsc::Sender<Box<dyn MasterPty + Send>>> {
    static REAPER: Mutex<Option<mpsc::Sender<Box<dyn MasterPty + Send>>>> = Mutex::new(None);
    let mut slot = REAPER.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(tx) = slot.as_ref() {
        return Some(tx.clone());
    }
    let (tx, rx) = mpsc::channel::<Box<dyn MasterPty + Send>>();
    let shared_rx = Arc::new(Mutex::new(rx));
    let mut ready = false;
    for idx in 0..CONPTY_REAPER_WORKERS {
        let worker_rx = Arc::clone(&shared_rx);
        if std::thread::Builder::new()
            .name(format!("conpty-reaper-{idx}"))
            .spawn(move || {
                loop {
                    let next = worker_rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).recv();
                    match next {
                        Ok(master) => drop(master),
                        Err(_) => break,
                    }
                }
            })
            .is_ok()
        {
            ready = true;
        }
    }
    if !ready {
        return None;
    }
    *slot = Some(tx.clone());
    Some(tx)
}

fn close_master_with_reaper<T>(
    master: Option<T>,
    output_rx: &Mutex<Option<mpsc::Receiver<ConPtyOutput>>>,
    reaper_tx: Option<&mpsc::Sender<T>>,
) {
    let Some(master) = master else {
        return;
    };
    let unsent = match reaper_tx {
        Some(tx) => match tx.send(master) {
            Ok(()) => return,
            Err(err) => err.0,
        },
        None => master,
    };
    // Synchronous fallback: disconnect `output_rx` STRICTLY BEFORE dropping `unsent`
    // (`ClosePseudoConsole`) so a full `sync_channel(16)` unblocks the reader thread into its
    // drain loop regardless of whether teardown arrived via `close_master_async` or `Drop`.
    drop(output_rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take());
    drop(unsent);
}

impl ConPtyBridge {
    /// Releases the ConPTY master handle on the pre-spawned background reaper thread so closing
    /// the pseudo-console flushes remaining output without stalling the calling shard thread.
    pub fn close_master_async(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.input.close();
        self.pause.begin_drain();
        let master = self.master.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        let tx = conpty_reaper_tx();
        close_master_with_reaper(master, &self.output_rx, tx.as_ref());
    }
}

impl Drop for ConPtyBridge {
    fn drop(&mut self) {
        drop(self.output_rx.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take());
        self.close_master_async();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pty::{PtySpawnConfig, spawn_pty};
    use std::sync::atomic::AtomicUsize;
    use std::time::{Duration, Instant};

    #[test]
    fn pause_gate_blocks_unblocks_and_drains_permanently() {
        // Verify the ConPTY reaper pool runs at least 2 concurrent drops without head-of-line blocking.
        struct ConcurrentDropMaster {
            gate: Arc<(Mutex<usize>, Condvar)>,
        }
        impl MasterPty for ConcurrentDropMaster {
            fn resize(&self, _size: portable_pty::PtySize) -> anyhow::Result<()> {
                Ok(())
            }
            fn get_size(&self) -> anyhow::Result<portable_pty::PtySize> {
                Ok(portable_pty::PtySize::default())
            }
            fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
                Ok(Box::new(io::empty()))
            }
            fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
                Ok(Box::new(io::sink()))
            }
        }
        impl Drop for ConcurrentDropMaster {
            fn drop(&mut self) {
                let (lock, cv) = &*self.gate;
                let mut count = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                *count += 1;
                cv.notify_all();
                let deadline = Instant::now() + Duration::from_secs(2);
                while *count < 2 {
                    let rem = deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (next, _) = cv.wait_timeout(count, rem).unwrap_or_else(std::sync::PoisonError::into_inner);
                    count = next;
                }
            }
        }
        let tx = conpty_reaper_tx().expect("conpty background reaper pool must initialize");
        let drop_gate = Arc::new((Mutex::new(0usize), Condvar::new()));
        tx.send(Box::new(ConcurrentDropMaster { gate: Arc::clone(&drop_gate) })).expect("send 1");
        tx.send(Box::new(ConcurrentDropMaster { gate: Arc::clone(&drop_gate) })).expect("send 2");
        let (lock, cv) = &*drop_gate;
        let mut count = lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let deadline = Instant::now() + Duration::from_secs(2);
        while *count < 2 {
            let rem = deadline.saturating_duration_since(Instant::now());
            assert!(!rem.is_zero(), "conpty reaper pool must run concurrent drops without HOL blocking");
            let (next, _) = cv.wait_timeout(count, rem).unwrap_or_else(std::sync::PoisonError::into_inner);
            count = next;
        }
        drop(count);

        let gate = Arc::new(PauseGate::default());
        gate.set_paused(true);
        let gate_bg = Arc::clone(&gate);
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            gate_bg.wait_unpaused();
            let _ = tx.send(());
        });
        assert!(rx.recv_timeout(Duration::from_millis(40)).is_err(), "paused gate must block");
        gate.set_paused(false);
        rx.recv_timeout(Duration::from_secs(2)).expect("unpaused gate must wake");

        // Once draining begins, `set_paused(true)` is ignored so reader never stalls before EOF.
        gate.begin_drain();
        gate.set_paused(true);
        let gate_drain = Arc::clone(&gate);
        let (dtx, drx) = mpsc::channel();
        std::thread::spawn(move || {
            gate_drain.wait_unpaused();
            let _ = dtx.send(());
        });
        drx.recv_timeout(Duration::from_millis(500)).expect("draining gate must never block");
    }

    #[test]
    fn input_queue_enforces_bounds_fifo_broken_and_close() {
        assert_eq!(READ_CHUNK_BYTES, 65_536);
        assert_eq!(MAX_INPUT_QUEUE_BYTES, 262_144);

        let q = Arc::new(InputQueue::new());
        q.push(Vec::new()).expect("empty push is a no-op");
        q.push(b"abc".to_vec()).expect("push 1");
        q.push(vec![0u8; MAX_INPUT_QUEUE_BYTES - 3]).expect("fill to exact cap");
        let full_err = q.push(vec![1u8]).expect_err("over cap fails");
        assert!(matches!(full_err, OsError::Io { source, .. } if source.kind() == io::ErrorKind::WouldBlock));

        assert_eq!(q.pop(), Some(b"abc".to_vec()));
        assert_eq!(q.pop().expect("big chunk").len(), MAX_INPUT_QUEUE_BYTES - 3);

        // Broken queue clears buffered data and rejects further writes with BrokenPipe.
        q.push(b"pending".to_vec()).expect("push before broken");
        q.mark_broken();
        let broken_err = q.push(b"x".to_vec()).expect_err("broken rejects");
        assert!(matches!(broken_err, OsError::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe));

        q.close();
        let closed_err = q.push(b"y".to_vec()).expect_err("closed rejects");
        assert!(matches!(closed_err, OsError::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe));

        // Closing a live queue with queued bytes releases buffered memory immediately.
        let q2 = InputQueue::new();
        q2.push(b"drop-on-close".to_vec()).expect("push before close");
        q2.close();
        {
            let st = q2.state.lock().unwrap();
            assert!(st.chunks.is_empty());
            assert_eq!(st.buffered_bytes, 0);
        }
        let q_bg = Arc::clone(&q);
        let (ptx, prx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = ptx.send(q_bg.pop());
        });
        assert_eq!(prx.recv_timeout(Duration::from_millis(500)).expect("closed pop must not block"), None);
    }

    /// A shard whose input was refused for want of space sleeps until it is woken, so it is woken for space
    /// and for a pipe that broke.
    #[test]
    fn the_shard_is_woken_when_input_was_taken_and_when_it_could_not_be_written() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        struct BrokenMaster;
        impl MasterPty for BrokenMaster {
            fn resize(&self, _size: portable_pty::PtySize) -> anyhow::Result<()> {
                Ok(())
            }
            fn get_size(&self) -> anyhow::Result<portable_pty::PtySize> {
                Ok(portable_pty::PtySize::default())
            }
            fn try_clone_reader(&self) -> anyhow::Result<Box<dyn Read + Send>> {
                Ok(Box::new(io::empty()))
            }
            fn take_writer(&self) -> anyhow::Result<Box<dyn Write + Send>> {
                Ok(Box::new(Broken))
            }
        }
        let (tx, wakes) = mpsc::channel();
        let bridge = ConPtyBridge::start(PtyMaster { master: Box::new(BrokenMaster) }, move || {
            let _ = tx.send(());
        })
        .expect("start bridge");
        wakes.recv_timeout(Duration::from_secs(5)).expect("woken for the end of the output");
        bridge.write(b"x".to_vec()).expect("queued");
        wakes.recv_timeout(Duration::from_secs(5)).expect("woken for the space");
        wakes.recv_timeout(Duration::from_secs(5)).expect("woken for the pipe that broke");
        let refused = bridge.write(b"y".to_vec()).expect_err("the pipe is broken by then");
        assert!(matches!(refused, OsError::Io { source, .. } if source.kind() == io::ErrorKind::BrokenPipe));
    }

    #[test]
    fn conpty_bridge_runs_interactive_write_pause_resume_and_drains_on_close() {
        let config = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx { width: 8, height: 16 },
            shell: Some("cmd.exe".to_owned()),
            args: vec![
                "/V:ON".to_owned(),
                "/C".to_owned(),
                "echo READY && set /p line= && echo APACK_WIN_GOT:!line!".to_owned(),
            ],
            env: vec![],
            unset: vec![],
            cwd: None,
        };
        let mut spawned = spawn_pty(&config).expect("spawn conpty");
        let wakes = Arc::new(AtomicUsize::new(0));
        let wakes_bg = Arc::clone(&wakes);
        let bridge = ConPtyBridge::start(spawned.master, move || {
            wakes_bg.fetch_add(1, Ordering::Relaxed);
        })
        .expect("start bridge");

        bridge.resize(GridSize::new(90, 25).expect("grid"), CellPx { width: 8, height: 16 }).expect("resize");
        let sz = bridge.get_size().expect("get_size").expect("open master");
        assert_eq!((sz.cols, sz.rows), (90, 25));
        bridge.set_paused(true);
        assert!(bridge.pause.is_paused());
        bridge.set_paused(false);
        assert!(!bridge.pause.is_paused());

        // With `PSEUDOCONSOLE_FLAGS == 0`, ConPTY delivers `READY` immediately without a DSR reply.
        let mut collected = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !String::from_utf8_lossy(&collected).contains("READY") {
            assert!(
                Instant::now() < deadline,
                "timed out waiting for READY: {:?}",
                String::from_utf8_lossy(&collected)
            );
            match bridge.try_recv_output() {
                Some(ConPtyOutput::Data(bytes)) => {
                    collected.extend_from_slice(&bytes);
                }
                Some(ConPtyOutput::Eof) => panic!("unexpected ConPTY EOF before READY"),
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        }

        bridge.write(b"HELLO\r\n".to_vec()).expect("write input");

        let status = spawned.child.wait().expect("wait child");
        assert!(status.success());
        // Closing master flushes ConPTY output and terminates the reader stream without losing output.
        bridge.close_master_async();
        // Second call is idempotent.
        bridge.close_master_async();

        loop {
            assert!(Instant::now() < deadline, "timed out waiting for ConPTY EOF");
            match bridge.try_recv_output() {
                Some(ConPtyOutput::Data(bytes)) => collected.extend_from_slice(&bytes),
                Some(ConPtyOutput::Eof) => break,
                None => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        let text = String::from_utf8_lossy(&collected);
        assert!(text.contains("APACK_WIN_GOT:HELLO"), "unexpected ConPTY output: {text:?}");
        assert!(wakes.load(Ordering::Relaxed) >= 1);

        // Dropping a live bridge without calling `close_master_async` closes its input queue via `Drop`.
        let quick = PtySpawnConfig {
            size: GridSize::new(80, 24).expect("grid"),
            cell_px: CellPx::default(),
            shell: Some("cmd.exe".to_owned()),
            args: vec!["/C".to_owned(), "echo ok".to_owned()],
            env: vec![],
            unset: vec![],
            cwd: None,
        };
        let mut quick_spawn = spawn_pty(&quick).expect("spawn quick");
        let quick_bridge = ConPtyBridge::start(quick_spawn.master, || {}).expect("start quick bridge");
        let quick_input = Arc::clone(&quick_bridge.input);
        drop(quick_bridge);
        assert!(quick_input.push(b"x".to_vec()).is_err(), "Drop must close ConPtyBridge input queue");
        let _ = quick_spawn.child.wait();

        // Audit-12: `close_master_with_reaper` keeps `output_rx` alive on async reaper success,
        // and strictly disconnects `output_rx` BEFORE dropping `master` on synchronous fallback
        // (both `reaper_tx == None` and disconnected `reaper_tx`).
        struct AssertRxDisconnectedOnDrop {
            tx: mpsc::SyncSender<ConPtyOutput>,
            was_disconnected: Arc<AtomicBool>,
        }
        impl Drop for AssertRxDisconnectedOnDrop {
            fn drop(&mut self) {
                let disconnected =
                    matches!(self.tx.try_send(ConPtyOutput::Eof), Err(mpsc::TrySendError::Disconnected(_)));
                self.was_disconnected.store(disconnected, Ordering::SeqCst);
            }
        }
        // 1. Live reaper: master transferred, `output_rx` stays `Some` for exit draining.
        let (reaper_tx, reaper_rx) = mpsc::channel::<usize>();
        let (_out_tx, out_rx) = mpsc::sync_channel::<ConPtyOutput>(1);
        let rx_slot = Mutex::new(Some(out_rx));
        close_master_with_reaper(Some(42usize), &rx_slot, Some(&reaper_tx));
        assert_eq!(reaper_rx.recv().unwrap(), 42);
        assert!(rx_slot.lock().unwrap().is_some(), "async reaper handoff must keep output_rx open for draining");

        // 2. `reaper_tx == None` and disconnected `reaper_tx`: `output_rx` drops BEFORE `master`.
        for use_dead_tx in [false, true] {
            let (out_tx, out_rx) = mpsc::sync_channel::<ConPtyOutput>(1);
            let rx_slot = Mutex::new(Some(out_rx));
            let was_disconnected = Arc::new(AtomicBool::new(false));
            let probe = AssertRxDisconnectedOnDrop { tx: out_tx, was_disconnected: Arc::clone(&was_disconnected) };
            let dead_tx = {
                let (tx, rx) = mpsc::channel::<AssertRxDisconnectedOnDrop>();
                drop(rx);
                tx
            };
            close_master_with_reaper(Some(probe), &rx_slot, use_dead_tx.then_some(&dead_tx));
            assert!(
                was_disconnected.load(Ordering::SeqCst),
                "output_rx must be disconnected BEFORE synchronous master drop (use_dead_tx={use_dead_tx})"
            );
            assert!(rx_slot.lock().unwrap().is_none());
        }
    }
}
