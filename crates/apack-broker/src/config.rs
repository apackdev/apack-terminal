//! Broker configuration and CLI argument parsing.

use std::time::Duration;

use apack_core::MAX_CONTROL_QUEUE_BYTES;
use apack_core::auth::{AuthConfig, AuthSecret};
use apack_os::transport::{START_GRACE, START_GRACE_ENV, default_socket_path, start_grace};
use apack_wal::WalConfig;
use sha2::{Digest, Sha256};

/// Derives a 32-byte [`AuthSecret`] from an arbitrary passphrase/key slice via SHA-256.
pub fn derive_auth_secret(secret: &[u8]) -> AuthSecret {
    let digest = Sha256::digest(secret);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    AuthSecret::new(out)
}

/// Maximum number of session shards spawned by default (`min(cores, 8)`).
pub const MAX_DEFAULT_SHARDS: usize = 8;

/// Default idle duration before a shard cooperatively compresses a session's scrollback (`2 s`).
pub const DEFAULT_IDLE_COMPRESS: Duration = Duration::from_secs(2);

/// Default escalation delay after `SIGHUP` before `SIGKILL` of surviving descendants (`2 s`).
pub const DEFAULT_KILL_ESCALATE: Duration = Duration::from_secs(2);

/// Default time a closing connection's peer may go without reading any of its last replies before it is
/// hung up on (`5 s`). A client behind a slow SSH link reads in bursts more than a second apart.
pub const DEFAULT_GRACEFUL_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

/// Environment variable supplying the optional mutual-HMAC authentication secret.
///
/// Kept distinct from [`apack_os::pty::MARKS_KEY_ENV`] (`APACK_TERMINAL_KEY`) so stripping
/// the broker auth secret from spawned shells never clobbers caller-supplied vouched marks keys.
pub const AUTH_KEY_ENV: &str = "APACK_TERMINAL_AUTH_KEY";

/// Runtime configuration for [`crate::BrokerServer`].
#[derive(Debug, Clone)]
pub struct BrokerConfig {
    /// Local Unix socket path or Windows named pipe (`\\.\pipe\...`).
    pub socket_path: String,
    /// Optional mutual HMAC-SHA256 authentication configuration.
    pub auth: AuthConfig,
    /// How long a freshly started broker waits for its first connection before exiting.
    pub start_grace: Duration,
    /// Number of session shard threads (`>= 1`).
    pub shard_count: usize,
    /// Per-connection outbound queue hard byte cap.
    pub max_queue_bytes: usize,
    /// Idle duration before cooperative scrollback compression starts.
    pub idle_compress_after: Duration,
    /// Escalation delay after graceful `SIGHUP` before `SIGKILL` of surviving descendants.
    pub kill_escalate_after: Duration,
    /// Longest a closing connection's peer may go without reading any of its last replies.
    pub graceful_drain_timeout: Duration,
    /// Segmented WAL defaults for recorded sessions.
    pub wal_config: WalConfig,
}

impl BrokerConfig {
    /// Builds a standard configuration bound to `socket_path` with `min(cores, 8)` shards.
    pub fn for_socket(socket_path: impl Into<String>) -> Self {
        let cores = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
        Self {
            socket_path: socket_path.into(),
            auth: AuthConfig::None,
            start_grace: START_GRACE,
            shard_count: clamp_shard_count(cores),
            max_queue_bytes: MAX_CONTROL_QUEUE_BYTES,
            idle_compress_after: DEFAULT_IDLE_COMPRESS,
            kill_escalate_after: DEFAULT_KILL_ESCALATE,
            graceful_drain_timeout: DEFAULT_GRACEFUL_DRAIN_TIMEOUT,
            wal_config: WalConfig::default(),
        }
    }

    /// Applies optional `start_grace` and `auth_key` overrides.
    ///
    /// An `auth_key` that is set but empty or non-UTF-8 is refused fail-closed rather than read as
    /// "no auth": whoever set it meant to require a key, and a broker that silently accepted every
    /// client would hide the mistake (`L3`).
    pub fn apply_env_overrides(
        mut self,
        grace: Option<&str>,
        auth_key: Option<&std::ffi::OsStr>,
    ) -> Result<Self, String> {
        if let Some(raw) = grace {
            self.start_grace = start_grace(Some(raw));
        }
        match auth_key {
            None => {}
            Some(raw) => match raw.to_str() {
                None => {
                    return Err(format!(
                        "{AUTH_KEY_ENV} is set but is not valid UTF-8; provide a valid UTF-8 key or unset it"
                    ));
                }
                Some("") => {
                    return Err(format!(
                        "{AUTH_KEY_ENV} is set but empty; give it a key, or unset it to run without authentication"
                    ));
                }
                Some(secret) => self.auth = AuthConfig::Required(derive_auth_secret(secret.as_bytes())),
            },
        }
        Ok(self)
    }

    /// Loads `start_grace` and optional `APACK_TERMINAL_AUTH_KEY` from process environment variables.
    pub fn with_env_overrides(self) -> Result<Self, String> {
        let grace_env = std::env::var(START_GRACE_ENV).ok();
        let key_env = std::env::var_os(AUTH_KEY_ENV);
        self.apply_env_overrides(grace_env.as_deref(), key_env.as_deref())
    }
}

/// Clamps requested shard count to `1..=MAX_DEFAULT_SHARDS`.
pub fn clamp_shard_count(requested: usize) -> usize {
    requested.clamp(1, MAX_DEFAULT_SHARDS)
}

/// Parsed top-level CLI subcommand for `apack-terminal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Run the broker daemon listening on a local socket/pipe.
    Serve {
        /// Optional explicit socket/pipe path (defaults to per-user path).
        socket: Option<String>,
        /// Optional explicit shard count override (`1..=8`).
        shards: Option<usize>,
        /// True when spawned detached by `proxy` autostart (redirects post-bind stderr and ignores `SIGHUP`).
        detached: bool,
    },
    /// Run the dumb single-channel stdio-to-broker proxy (for SSH remote connections).
    Proxy {
        /// Optional explicit socket/pipe path.
        socket: Option<String>,
        /// Automatically spawn a detached broker when no broker is listening.
        autostart: bool,
    },
    /// Inspect live broker sessions and telemetry metrics.
    Inspect {
        /// Optional explicit socket/pipe path.
        socket: Option<String>,
        /// Emit machine-readable JSON instead of human-readable text.
        json: bool,
    },
    /// Print version and protocol version.
    Version,
    /// Print top-level or per-subcommand usage help to stdout and exit 0.
    Help(&'static str),
}

/// Usage banner returned when `apack-terminal` is invoked with no subcommand.
pub const CLI_USAGE: &str = "usage: apack-terminal <serve | proxy | inspect | version> [options]";

/// Full top-level `--help` text.
pub const CLI_HELP: &str = "\
usage: apack-terminal <command> [options]

commands:
  serve [--socket <path>] [--shards <1..=8>]   Run the terminal broker daemon
  proxy [--socket <path>] [--no-autostart]     Bridge stdio to a local broker
  inspect [--socket <path>] [--json]           Inspect live sessions and metrics
  version                                      Print version and protocol version

options:
  -h, --help                                   Print help information
  -V, --version                                Print version and protocol version
";

/// Help text for `apack-terminal serve --help`.
pub const SERVE_HELP: &str = "\
usage: apack-terminal serve [--socket <path>] [--shards <1..=8>] [--detached]

options:
  --socket <path>   Explicit Unix socket or Windows named pipe path
  --shards <1..=8>  Number of session shard threads
  --detached        Detach stderr after bind (used by proxy autostart)
  -h, --help        Print help information

exit status:
  0  the broker shut down in order
  1  it could not start, or failed
  2  the arguments or the environment are wrong
  3  another broker already holds the socket
";

/// Help text for `apack-terminal proxy --help`.
pub const PROXY_HELP: &str = "\
usage: apack-terminal proxy [--socket <path>] [--no-autostart]

options:
  --socket <path>   Explicit Unix socket or Windows named pipe path
  --no-autostart    Fail instead of auto-starting a detached broker
  -h, --help        Print help information

exit status:
  0  the client ended the connection, or no longer reads stdout
  1  the broker could not be reached, or closed the connection first
  2  the arguments or the environment are wrong
";

/// Help text for `apack-terminal inspect --help`.
pub const INSPECT_HELP: &str = "\
usage: apack-terminal inspect [--socket <path>] [--json]

options:
  --socket <path>   Explicit Unix socket or Windows named pipe path
  --json            Emit machine-readable JSON output
  -h, --help        Print help information
";

/// Help text for `apack-terminal version --help`.
pub const VERSION_HELP: &str = "\
usage: apack-terminal version

Print the binary version and wire protocol version.
";

/// Parses CLI arguments (excluding `argv[0]`) into a [`CliCommand`].
pub fn parse_cli(args: &[String]) -> Result<CliCommand, String> {
    let Some((cmd, rest)) = args.split_first() else {
        return Err(String::from(CLI_USAGE));
    };
    match cmd.as_str() {
        "-h" | "--help" => {
            if !rest.is_empty() {
                return Err(format!("unexpected arguments to {cmd}: {}", rest.join(" ")));
            }
            Ok(CliCommand::Help(CLI_HELP))
        }
        "help" => match rest {
            [] => Ok(CliCommand::Help(CLI_HELP)),
            [sub] => match sub.as_str() {
                "serve" => Ok(CliCommand::Help(SERVE_HELP)),
                "proxy" => Ok(CliCommand::Help(PROXY_HELP)),
                "inspect" => Ok(CliCommand::Help(INSPECT_HELP)),
                "version" => Ok(CliCommand::Help(VERSION_HELP)),
                other => Err(format!("unknown subcommand: {other} (expected serve, proxy, inspect, or version)")),
            },
            _ => Err(format!("unexpected arguments to help: {}", rest.join(" "))),
        },
        "serve" => {
            let mut socket = None;
            let mut shards = None;
            let mut detached = false;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help(SERVE_HELP)),
                    "--socket" => {
                        let val = iter.next().ok_or_else(|| String::from("--socket requires a value"))?;
                        socket = Some(val.clone());
                    }
                    "--shards" => {
                        let val = iter.next().ok_or_else(|| String::from("--shards requires a number"))?;
                        let parsed = val.parse::<usize>().map_err(|_| format!("invalid --shards value: {val}"))?;
                        if parsed == 0 || parsed > MAX_DEFAULT_SHARDS {
                            return Err(format!("--shards must be in 1..={MAX_DEFAULT_SHARDS}"));
                        }
                        shards = Some(parsed);
                    }
                    "--detached" => {
                        detached = true;
                    }
                    other => return Err(format!("unknown serve flag: {other}")),
                }
            }
            Ok(CliCommand::Serve { socket, shards, detached })
        }
        "proxy" => {
            let mut socket = None;
            let mut autostart = true;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help(PROXY_HELP)),
                    "--socket" => {
                        let val = iter.next().ok_or_else(|| String::from("--socket requires a value"))?;
                        socket = Some(val.clone());
                    }
                    "--no-autostart" => {
                        autostart = false;
                    }
                    other => return Err(format!("unknown proxy flag: {other}")),
                }
            }
            Ok(CliCommand::Proxy { socket, autostart })
        }
        "inspect" => {
            let mut socket = None;
            let mut json = false;
            let mut iter = rest.iter();
            while let Some(arg) = iter.next() {
                match arg.as_str() {
                    "-h" | "--help" => return Ok(CliCommand::Help(INSPECT_HELP)),
                    "--socket" => {
                        let val = iter.next().ok_or_else(|| String::from("--socket requires a value"))?;
                        socket = Some(val.clone());
                    }
                    "--json" => {
                        json = true;
                    }
                    other => return Err(format!("unknown inspect flag: {other}")),
                }
            }
            Ok(CliCommand::Inspect { socket, json })
        }
        "--version" | "-V" | "version" => match rest {
            [] => Ok(CliCommand::Version),
            [flag] if cmd == "version" && (flag == "-h" || flag == "--help") => Ok(CliCommand::Help(VERSION_HELP)),
            _ => Err(format!("unexpected arguments to version: {}", rest.join(" "))),
        },
        other => Err(format!("unknown subcommand: {other} (expected serve, proxy, inspect, or version)")),
    }
}

/// Resolves an explicit `--socket` flag or falls back to [`default_socket_path`].
pub fn resolve_socket_path(explicit: Option<String>) -> Result<String, String> {
    match explicit {
        Some(path) if !path.is_empty() => Ok(path),
        Some(_) => Err(String::from("--socket path must not be empty")),
        None => default_socket_path().ok_or_else(|| String::from("could not determine default broker socket path")),
    }
}
