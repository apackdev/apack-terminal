//! `apack-terminal` v2 broker CLI entrypoint (`serve`, `proxy`, `inspect`, `version`).

#![deny(unsafe_code)]

use std::fmt::Display;
use std::io::{self, Write as _};
use std::process::ExitCode;

use apack_broker::config::{AUTH_KEY_ENV, BrokerConfig, CliCommand, clamp_shard_count, parse_cli, resolve_socket_path};
use apack_broker::inspect::{collect_report, format_report};
use apack_broker::proxy::run_stdio_proxy;
use apack_broker::runtime::BrokerServer;
use apack_os::OsError;
use apack_os::signal::restore_child_waits;
use apack_os::transport::{HELD_EXIT, START_GRACE_ENV, prepare_detached_daemon, take_secret_env_at_startup};
use apack_proto::PROTOCOL_VERSION;

/// Writes `text` to standard output. A reader that has stopped reading, as `head` does, has what it wanted.
fn print(text: &str) -> ExitCode {
    let mut out = io::stdout();
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(err) if err.kind() != io::ErrorKind::BrokenPipe => {
            fail(1, format_args!("apack-terminal: writing the output: {err}"))
        }
        _ => ExitCode::SUCCESS,
    }
}

/// Says why on standard error, if anything reads that, and returns `status`.
fn fail(status: u8, reason: impl Display) -> ExitCode {
    let _ = writeln!(io::stderr(), "{reason}");
    ExitCode::from(status)
}

fn main() -> ExitCode {
    let mut args = Vec::new();
    for raw in std::env::args_os().skip(1) {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                let bad = bad.to_string_lossy();
                return fail(2, format_args!("apack-terminal: invalid non-UTF-8 CLI argument: {bad}"));
            }
        }
    }
    let cmd = match parse_cli(&args) {
        Ok(c) => c,
        Err(msg) => return fail(2, msg),
    };

    match cmd {
        CliCommand::Help(text) => print(text),
        CliCommand::Version => {
            print(&format!("apack-terminal {} (protocol v{PROTOCOL_VERSION})\n", env!("CARGO_PKG_VERSION")))
        }
        CliCommand::Serve { socket, shards, detached } => {
            restore_child_waits();
            #[cfg(unix)]
            apack_os::descriptors::raise_descriptor_limit();
            let socket_path = match resolve_socket_path(socket) {
                Ok(p) => p,
                Err(msg) => return fail(2, format_args!("apack-terminal: {msg}")),
            };
            // Read and strip `APACK_TERMINAL_AUTH_KEY` from the broker process `environ` while
            // still strictly single-threaded so spawned child shells cannot inherit it.
            let grace_env = std::env::var(START_GRACE_ENV).ok();
            #[allow(unsafe_code)]
            // SAFETY: invoked strictly at single-threaded `main()` startup before any threads exist.
            let auth_key = unsafe { take_secret_env_at_startup(AUTH_KEY_ENV) };
            let mut cfg = match BrokerConfig::for_socket(&socket_path)
                .apply_env_overrides(grace_env.as_deref(), auth_key.as_deref())
            {
                Ok(cfg) => cfg,
                Err(msg) => return fail(2, format_args!("apack-terminal: {msg}")),
            };
            if let Some(n) = shards {
                cfg.shard_count = clamp_shard_count(n);
            }
            let server = match BrokerServer::bind(cfg) {
                Ok(s) => s,
                Err(OsError::AlreadyHeld) => {
                    let reason = format_args!("apack-terminal: another broker already holds {socket_path}");
                    return fail(HELD_EXIT as u8, reason);
                }
                Err(err) => return fail(1, format_args!("apack-terminal: {err}")),
            };
            // Still strictly single-threaded: ignore SIGHUP when stdin is not a TTY, and redirect
            // piped startup stderr to /dev/null (NUL on Windows) ONLY when `--detached` was passed
            // by `proxy` autostart so supervised `serve` invocations keep stderr intact.
            prepare_detached_daemon(detached);
            if let Err(err) = server.run() {
                return fail(1, format_args!("apack-terminal: {err}"));
            }
            ExitCode::SUCCESS
        }
        CliCommand::Proxy { socket, autostart } => {
            let socket_path = match resolve_socket_path(socket) {
                Ok(p) => p,
                Err(msg) => return fail(2, format_args!("apack-terminal proxy: {msg}")),
            };
            if let Err(err) = run_stdio_proxy(&socket_path, autostart) {
                return fail(1, format_args!("apack-terminal proxy: {err}"));
            }
            ExitCode::SUCCESS
        }
        CliCommand::Inspect { socket, json } => {
            let socket_path = match resolve_socket_path(socket) {
                Ok(p) => p,
                Err(msg) => return fail(2, format_args!("apack-terminal inspect: {msg}")),
            };
            let cfg = match BrokerConfig::for_socket(socket_path).with_env_overrides() {
                Ok(cfg) => cfg,
                Err(msg) => return fail(2, format_args!("apack-terminal inspect: {msg}")),
            };
            match collect_report(&cfg.socket_path, &cfg.auth) {
                Ok(report) => print(&format_report(&report, json)),
                Err(err) => fail(1, format_args!("apack-terminal inspect: {err}")),
            }
        }
    }
}
