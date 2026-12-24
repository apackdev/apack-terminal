//! Live broker inspection (`apack-terminal inspect [--socket <path>] [--json]`).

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

/// Connects to the broker at `socket_path` and collects a live [`InspectReport`].
pub fn collect_report(socket_path: &str, auth: &AuthConfig) -> Result<InspectReport, ClientError> {
    let mut client = BrokerClient::connect(socket_path, auth, apack_core::broker::INSPECT_CLIENT_NAME)?;
    let sessions = client.list_sessions()?;
    let metrics = client.metrics()?;
    let _ = client.send_fin();
    Ok(build_report(&sessions, metrics))
}

/// Escapes ASCII and Unicode control characters so untrusted process names cannot inject terminal
/// escape sequences (CSI/OSC/CR/BEL) when `format_report` is printed to a terminal (`L5`).
fn sanitize_display_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_control() {
            for esc in ch.escape_default() {
                out.push(esc);
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Escapes DEL (`U+007F`) and C1 control characters (`U+0080..=U+009F`) as RFC 8259 `\u00xx`
/// escapes so `inspect --json` cannot emit raw terminal escape sequences while remaining lossless.
fn escape_json_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ('\u{007f}'..='\u{009f}').contains(&ch) {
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
}
