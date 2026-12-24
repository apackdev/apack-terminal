//! Top-level [`BrokerServer`] and in-process [`BrokerHandle`] lifecycle wrapper.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use apack_os::OsError;
use apack_os::signal::init_signal_descriptions;
use apack_os::transport::{
    ShutdownSignalGuard, SocketHold, acquire_socket_hold, bind_local_listener, ensure_private_directory,
    install_shutdown_signals,
};
use interprocess::local_socket::Listener;

use crate::config::BrokerConfig;
use crate::transport_loop::{ReactorWake, run_control_reactor};

/// Bound v2 terminal broker ready to run on the current thread or spawn onto a background thread.
pub struct BrokerServer {
    config: BrokerConfig,
    listener: Listener,
    _hold: SocketHold,
}

impl BrokerServer {
    /// Ensures the socket directory is user-private, acquires the exclusive broker hold, and binds
    /// the local Unix socket or Windows protected named pipe. On Windows it first restricts DLL loads
    /// to the executable's directory and System32 and loads the bundled `conpty.dll`, failing here,
    /// by name, if it is missing.
    pub fn bind(config: BrokerConfig) -> Result<Self, OsError> {
        init_signal_descriptions();
        #[cfg(windows)]
        apack_os::pty_windows::prepare_conpty_host()
            .map_err(|err| OsError::io("preparing to host ConPTY sessions", err))?;
        ensure_private_directory(&config.socket_path)?;
        let hold = acquire_socket_hold(&config.socket_path)?;
        let listener = bind_local_listener(&config.socket_path)?;
        Ok(Self { config, listener, _hold: hold })
    }

    /// Returns the socket/pipe path this broker is listening on.
    pub fn socket_path(&self) -> &str {
        &self.config.socket_path
    }

    /// Runs the broker reactor loop on the calling thread until shutdown or idle exit.
    pub fn run(self) -> Result<(), OsError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let sig_shutdown = Arc::clone(&shutdown);
        let mut sig_guard: Option<ShutdownSignalGuard> = None;
        let res = run_control_reactor(self.config, self._hold, self.listener, shutdown, |wake| {
            sig_guard = install_shutdown_signals(sig_shutdown, move || wake.wake()).ok();
        })
        .map_err(|err| OsError::io("running control reactor", err));
        drop(sig_guard);
        res
    }

    /// Spawns the broker reactor loop onto a background thread and returns a [`BrokerHandle`]
    /// supporting clean programmatic shutdown (ideal for integration tests and embedded hosts).
    pub fn spawn(self) -> Result<BrokerHandle, OsError> {
        let socket_path = self.config.socket_path.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let (wake_tx, wake_rx) = mpsc::sync_channel::<ReactorWake>(1);
        let thread_shutdown = Arc::clone(&shutdown);
        let thread = thread::Builder::new()
            .name(String::from("apack-reactor"))
            .spawn(move || {
                // Move `self` as a single struct so if thread creation fails, `BrokerServer`'s
                // field drop order guarantees `listener` (`unlink`) drops before `_hold` (`flock`).
                let BrokerServer { config, listener, _hold } = self;
                run_control_reactor(config, _hold, listener, thread_shutdown, |wake| {
                    let _ = wake_tx.send(wake);
                })
            })
            .map_err(|err| OsError::io("spawning reactor thread", err))?;

        let wake = wake_rx
            .recv()
            .map_err(|_| OsError::io("starting reactor", std::io::Error::other("reactor exited before ready")))?;

        Ok(BrokerHandle { socket_path, shutdown, wake, thread: Some(thread) })
    }
}

/// Handle to a background [`BrokerServer`] spawned via [`BrokerServer::spawn`].
pub struct BrokerHandle {
    socket_path: String,
    shutdown: Arc<AtomicBool>,
    wake: ReactorWake,
    thread: Option<JoinHandle<std::io::Result<()>>>,
}

impl BrokerHandle {
    /// Returns the socket/pipe path clients should connect to.
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    #[cfg(test)]
    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }

    /// Signals clean shutdown and waits for the reactor and all shards to exit.
    pub fn shutdown(&mut self) -> std::io::Result<()> {
        self.shutdown.store(true, Ordering::Release);
        self.wake.wake();
        if let Some(handle) = self.thread.take() {
            return handle.join().unwrap_or_else(|_| Err(std::io::Error::other("broker reactor thread panicked")));
        }
        Ok(())
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}
