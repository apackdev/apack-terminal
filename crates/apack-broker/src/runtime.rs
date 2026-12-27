//! Top-level [`BrokerServer`] and in-process [`BrokerHandle`] lifecycle wrapper.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use apack_os::OsError;
use apack_os::transport::{
    Listener, ShutdownSignalGuard, SocketHold, acquire_socket_hold, bind_local_listener, ensure_private_directory,
    install_shutdown_signals,
};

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

    /// Runs the broker reactor loop on the calling thread until shutdown or idle exit. `SIGINT` and
    /// `SIGTERM` (console events on Windows) shut it down; a broker that could not be told to, and would
    /// leave its recordings unsealed, does not start.
    pub fn run(self) -> Result<(), OsError> {
        let shutdown = Arc::new(AtomicBool::new(false));
        let sig_shutdown = Arc::clone(&shutdown);
        let mut sig_guard: Option<ShutdownSignalGuard> = None;
        let res = run_control_reactor(self.config, self._hold, self.listener, shutdown, |wake| {
            let guard = install_shutdown_signals(sig_shutdown, move || wake.wake())
                .map_err(|err| io::Error::new(err.kind(), format!("cannot handle shutdown signals: {err}")))?;
            sig_guard = Some(guard);
            Ok(())
        })
        .map_err(|err| OsError::io("running control reactor", err));
        drop(sig_guard);
        res
    }

    /// Spawns the broker reactor loop onto a background thread and returns a [`BrokerHandle`]
    /// supporting clean programmatic shutdown (ideal for integration tests and embedded hosts), once
    /// the broker is able to serve. A failure to start is returned here.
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
                    Ok(())
                })
            })
            .map_err(|err| OsError::io("spawning reactor thread", err))?;

        let Ok(wake) = wake_rx.recv() else {
            let err = join_reactor(thread).err().unwrap_or_else(|| io::Error::other("reactor exited before ready"));
            return Err(OsError::io("starting reactor", err));
        };

        Ok(BrokerHandle { socket_path, shutdown, wake, thread: Some(thread) })
    }
}

/// Waits for a reactor thread to exit and returns how it did.
fn join_reactor(thread: JoinHandle<io::Result<()>>) -> io::Result<()> {
    thread.join().unwrap_or_else(|_| Err(io::Error::other("broker reactor thread panicked")))
}

/// Handle to a background [`BrokerServer`] spawned via [`BrokerServer::spawn`].
pub struct BrokerHandle {
    socket_path: String,
    shutdown: Arc<AtomicBool>,
    wake: ReactorWake,
    thread: Option<JoinHandle<io::Result<()>>>,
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
    pub fn shutdown(&mut self) -> io::Result<()> {
        self.shutdown.store(true, Ordering::Release);
        self.wake.wake();
        self.thread.take().map_or(Ok(()), join_reactor)
    }
}

impl Drop for BrokerHandle {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn config(dir: &std::path::Path, name: &str) -> BrokerConfig {
        let mut config = BrokerConfig::for_socket(crate::tests::unique_endpoint(dir, name));
        config.shard_count = 1;
        config.start_grace = Duration::from_secs(60);
        config
    }

    /// A broker that no signal could shut down does not start, says why, and gives its socket up.
    #[test]
    fn a_broker_that_cannot_handle_signals_does_not_start() {
        let dir = tempfile::tempdir().unwrap();
        let config = config(dir.path(), "no-signals");
        let installed = install_shutdown_signals(Arc::new(AtomicBool::new(false)), || {}).unwrap();
        let err = BrokerServer::bind(config.clone()).unwrap().run().unwrap_err().to_string();
        assert!(err.contains("cannot handle shutdown signals: "), "{err}");
        drop(installed);
        BrokerServer::bind(config).expect("the socket is free again");
    }

    /// What keeps a background broker from starting is returned to whoever starts it.
    #[test]
    fn a_background_broker_that_does_not_start_says_why() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = config(dir.path(), "no-start");
        // No reactor holds that many shards: it panics before it is ready.
        config.shard_count = usize::MAX;
        let err = BrokerServer::bind(config).unwrap().spawn().map(|_| ()).unwrap_err().to_string();
        assert!(err.contains("starting reactor") && err.contains("panicked"), "{err}");

        let failed = thread::spawn(|| Err(io::Error::other("out of descriptors")));
        assert_eq!(join_reactor(failed).unwrap_err().to_string(), "out of descriptors");
        assert!(join_reactor(thread::spawn(|| Ok(()))).is_ok());
    }
}
