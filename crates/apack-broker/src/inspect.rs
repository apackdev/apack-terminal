//! Live broker inspection (`apack-terminal inspect [--socket <path>] [--json]`).

use std::io;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use apack_core::auth::AuthConfig;
use apack_proto::messages::SessionSummary;
use apack_proto::types::MetricsSnapshot;
use serde::Serialize;

use crate::client::{BrokerClient, ClientError};

/// Combined diagnostics report returned by [`collect_report`].
#[derive(Debug, Clone, Serialize)]
pub struct InspectReport {
    /// Active sessions.
    pub sessions: Vec<InspectSession>,
    /// Broker-wide telemetry snapshot.
    pub metrics: InspectMetrics,
}

/// Serializable summary of one session for `inspect --json`.
#[derive(Debug, Clone, Serialize)]
pub struct InspectSession {
    /// Session ID.
    pub id: u64,
    /// Grid columns.
    pub cols: u16,
    /// Grid rows.
    pub rows: u16,
    /// Whether the process is running.
    pub alive: bool,
    /// Whether the session is kept across lease release.
    pub kept: bool,
    /// Whether this is a read-only rewound recording.
    pub rewound: bool,
    /// Terminal title.
    pub title: String,
    /// Last reported working directory.
    pub cwd: Option<String>,
    /// Leader PID, if live.
    pub pid: Option<i32>,
    /// Foreground process name, if available.
    pub foreground: Option<String>,
    /// Creation timestamp (ms since Unix epoch).
    pub created_ms: u64,
    /// Bursty push events dropped by the session's rate limit.
    pub dropped_events: u64,
}

/// Serializable broker telemetry snapshot for `inspect --json`.
#[derive(Debug, Clone, Serialize)]
pub struct InspectMetrics {
    /// Number of live sessions.
    pub live_sessions: u32,
    /// Number of open rewound recording sessions.
    pub rewound_sessions: u32,
    /// Number of active client connections.
    pub connections: u32,
    /// Total scrollback bytes across all sessions.
    pub scrollback_bytes: u64,
    /// Deduplicated image store footprint in bytes.
    pub image_store_bytes: u64,
    /// Cumulative PTY bytes parsed.
    pub total_pty_bytes: u64,
}

/// Builds an [`InspectReport`] from wire [`SessionSummary`]s and [`MetricsSnapshot`].
pub fn build_report(sessions: &[SessionSummary], metrics: MetricsSnapshot) -> InspectReport {
    InspectReport {
        sessions: sessions
            .iter()
            .map(|s| InspectSession {
                id: s.id.get(),
                cols: s.size.cols.get(),
                rows: s.size.rows.get(),
                alive: s.alive,
                kept: s.kept,
                rewound: s.rewound,
                title: s.title.clone(),
                cwd: s.cwd.clone(),
                pid: s.pid.map(|p| p.pid()),
                foreground: s.foreground.as_ref().and_then(|f| f.name.clone()),
                created_ms: s.created_ms,
                dropped_events: s.dropped_events,
            })
            .collect(),
        metrics: InspectMetrics {
            live_sessions: metrics.live_sessions,
            rewound_sessions: metrics.rewound_sessions,
            connections: metrics.connections,
            scrollback_bytes: metrics.scrollback_bytes,
            image_store_bytes: metrics.image_store_bytes,
            total_pty_bytes: metrics.total_pty_bytes,
        },
    }
}

/// Longest [`collect_report`] waits for the broker (`10 s`): the list of sessions needs an answer from every
/// shard, so one that is stuck leaves it unanswered.
const REPORT_TIMEOUT: Duration = Duration::from_secs(10);

/// Connects to the broker at `socket_path` and collects a live [`InspectReport`], or fails with
/// [`io::ErrorKind::TimedOut`] once the broker has not answered for 10 s.
pub fn collect_report(socket_path: &str, auth: &AuthConfig) -> Result<InspectReport, ClientError> {
    collect_report_within(socket_path, auth, REPORT_TIMEOUT)
}

/// Asks on a thread of its own, because a named pipe has no timeout to read with. One that is never answered
/// is left behind.
fn collect_report_within(
    socket_path: &str,
    auth: &AuthConfig,
    timeout: Duration,
) -> Result<InspectReport, ClientError> {
    let (tx, rx) = mpsc::channel();
    let (path, auth) = (socket_path.to_owned(), auth.clone());
    thread::spawn(move || tx.send(request_report(&path, &auth)));
    rx.recv_timeout(timeout).unwrap_or_else(|_| {
        let message = format!("the broker at {socket_path} did not answer within {timeout:?}");
        Err(ClientError::Io(io::Error::new(io::ErrorKind::TimedOut, message)))
    })
}

fn request_report(socket_path: &str, auth: &AuthConfig) -> Result<InspectReport, ClientError> {
    let mut client = BrokerClient::connect(socket_path, auth, apack_core::broker::INSPECT_CLIENT_NAME)?;
    let sessions = client.list_sessions()?;
    let metrics = client.metrics()?;
    let _ = client.send_fin();
    Ok(build_report(&sessions, metrics))
}

/// Whether `ch` changes the direction in which the text after it is shown (Unicode's `Bidi_Control`), which
/// lets a name read as another one.
fn is_bidi_control(ch: char) -> bool {
    matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Escapes ASCII and Unicode control characters so untrusted process names can neither inject
/// terminal escape sequences (CSI/OSC/CR/BEL) nor reorder the line when `format_report` is printed to a
/// terminal (`L5`).
fn sanitize_display_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() || is_bidi_control(ch) {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escapes DEL (`U+007F`), C1 control characters (`U+0080..=U+009F`) and those that reorder text as
/// RFC 8259 `\uxxxx` escapes so `inspect --json` cannot emit raw terminal escape sequences, or read as
/// something it is not, while remaining lossless.
fn escape_json_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ('\u{007f}'..='\u{009f}').contains(&ch) || is_bidi_control(ch) {
            use std::fmt::Write as _;
            let _ = write!(out, "\\u{:04x}", ch as u32);
        } else {
            out.push(ch);
        }
    }
    out
}

/// Formats an [`InspectReport`] as either pretty JSON (with trailing newline) or human-readable plain text.
pub fn format_report(report: &InspectReport, json: bool) -> String {
    if json {
        let raw = serde_json::to_string_pretty(report).expect("InspectReport is serializable");
        let mut s = escape_json_controls(&raw);
        s.push('\n');
        return s;
    }
    let mut out = format!(
        "sessions: {} live / {} rewound  connections: {}  scrollback: {} B  images: {} B  pty_bytes: {}\n",
        report.metrics.live_sessions,
        report.metrics.rewound_sessions,
        report.metrics.connections,
        report.metrics.scrollback_bytes,
        report.metrics.image_store_bytes,
        report.metrics.total_pty_bytes,
    );
    for s in &report.sessions {
        let mode = if s.rewound {
            "rewound"
        } else if !s.alive {
            "exited"
        } else if s.kept {
            "kept"
        } else {
            "live"
        };
        let fg = s.foreground.as_deref().map_or_else(|| String::from("-"), sanitize_display_field);
        out.push_str(&format!(
            "  #{:<4} {:>3}x{:<3} {:<7} pid={:<7} fg={:<16} dropped={:<6} title={:?}\n",
            s.id,
            s.cols,
            s.rows,
            mode,
            s.pid.map_or_else(|| String::from("-"), |p| p.to_string()),
            fg,
            s.dropped_events,
            s.title,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit8_l5_format_report_sanitizes_control_chars_in_fg() {
        let report = InspectReport {
            sessions: vec![
                InspectSession {
                    id: 1,
                    cols: 80,
                    rows: 24,
                    alive: true,
                    kept: false,
                    rewound: false,
                    title: String::from("ok"),
                    cwd: None,
                    pid: Some(42),
                    foreground: Some(String::from("bad\x1b]52;c;AAAA\x07\x1b[2J\r\n\u{009b}end")),
                    created_ms: 0,
                    dropped_events: 0,
                },
                InspectSession {
                    id: 2,
                    cols: 80,
                    rows: 24,
                    alive: true,
                    kept: true,
                    rewound: false,
                    title: String::from("plain"),
                    cwd: None,
                    pid: Some(43),
                    foreground: Some(String::from("zsh")),
                    created_ms: 0,
                    dropped_events: 0,
                },
            ],
            metrics: InspectMetrics {
                live_sessions: 2,
                rewound_sessions: 0,
                connections: 1,
                scrollback_bytes: 0,
                image_store_bytes: 0,
                total_pty_bytes: 0,
            },
        };
        let rendered = format_report(&report, false);
        assert!(!rendered.contains('\x1b'), "raw ESC must not appear in formatted report: {rendered:?}");
        assert!(!rendered.contains('\x07'), "raw BEL must not appear in formatted report: {rendered:?}");
        assert!(!rendered.contains('\u{009b}'), "raw C1 CSI must not appear in formatted report: {rendered:?}");
        assert!(!rendered.contains('\r'), "raw CR must not appear in formatted report: {rendered:?}");
        assert!(rendered.contains("fg=zsh "), "normal fg names remain unquoted: {rendered}");

        // Audit-9 M3: `inspect --json` escapes DEL (0x7f) and C1 controls (0x80..=0x9f) as `\u00xx`
        // so untrusted titles/cwds/fg cannot inject terminal escapes while remaining valid lossless JSON.
        let json_report = InspectReport {
            sessions: vec![InspectSession {
                id: 3,
                cols: 80,
                rows: 24,
                alive: true,
                kept: false,
                rewound: false,
                title: String::from("t\u{007f}\u{009b}2J\u{009d}52;c;AAAA\u{009c}"),
                cwd: Some(String::from("/tmp/\u{0085}dir")),
                pid: Some(99),
                foreground: Some(String::from("fg\u{009b}31m")),
                created_ms: 0,
                dropped_events: 0,
            }],
            metrics: report.metrics,
        };
        let rendered_json = format_report(&json_report, true);
        assert!(!rendered_json.chars().any(|c| ('\u{007f}'..='\u{009f}').contains(&c)));
        assert!(rendered_json.contains("\\u007f"));
        assert!(rendered_json.contains("\\u009b"));
        assert!(rendered_json.contains("\\u009d"));
        assert!(rendered_json.contains("\\u009c"));
        let parsed: serde_json::Value = serde_json::from_str(&rendered_json).expect("valid JSON");
        assert_eq!(parsed["sessions"][0]["title"].as_str(), Some(json_report.sessions[0].title.as_str()));
        assert_eq!(parsed["sessions"][0]["cwd"].as_str(), json_report.sessions[0].cwd.as_deref());
    }

    /// A name with an override in it reads backwards: `gpj.exe` shows as `exe.jpg`.
    #[test]
    fn text_that_reorders_its_line_is_escaped() {
        let reordering = "\u{061c}\u{200e}\u{200f}\u{202a}\u{202c}\u{202e}\u{2066}\u{2069}";
        // The characters next to those, and a word that is written from right to left by itself.
        let harmless = "\u{061b}\u{061d}\u{200d}\u{2010}\u{2029}\u{202f}\u{2065}\u{206a}\u{05e9}\u{05dc}";
        assert!(reordering.chars().all(is_bidi_control));
        assert!(!harmless.chars().any(is_bidi_control));
        assert_eq!(sanitize_display_field("a\u{202e}gpj.exe"), "a\\u{202e}gpj.exe");
        assert_eq!(sanitize_display_field(harmless), harmless);
        assert_eq!(escape_json_controls("a\u{202e}gpj.exe"), "a\\u202egpj.exe");
        assert_eq!(escape_json_controls(harmless), harmless);
        assert_eq!(
            serde_json::from_str::<String>(&escape_json_controls(&format!("\"{reordering}\""))).unwrap(),
            reordering
        );
    }

    /// A shard that is stuck leaves the list of sessions unanswered for as long as the broker lives.
    #[test]
    fn a_broker_that_does_not_answer_is_given_up_on() {
        use interprocess::local_socket::traits::Listener as _;
        let dir = tempfile::tempdir().unwrap();
        let path = crate::tests::unique_endpoint(dir.path(), "silent");
        #[cfg(unix)]
        apack_os::transport::ensure_private_directory(&path).unwrap();
        let listener = apack_os::transport::bind_local_listener(&path).unwrap();
        let answering = thread::spawn(move || listener.accept().unwrap());
        let err = collect_report_within(&path, &AuthConfig::None, Duration::from_millis(200)).unwrap_err();
        let ClientError::Io(reason) = &err else { panic!("{err}") };
        assert_eq!(reason.kind(), io::ErrorKind::TimedOut);
        assert_eq!(reason.to_string(), format!("the broker at {path} did not answer within 200ms"));
        drop(answering.join().unwrap());
    }
}
