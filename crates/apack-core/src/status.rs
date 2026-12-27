//! Bounded OSC 7501 program-status table with hierarchical clearing, ancestor `app` inheritance,
//! identical-report deduplication, and asynchronous foreground-process verification.
//!
//! Takes the reports the VT engine parsed out of what programs inside the PTY print (untrusted), enforces a
//! hard [`MAX_STATUSES`] (`256`) LRU entry bound, and supports non-blocking foreground confirmation
//! using pure sans-IO `argv[0]` + interpreter + alias matching.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use apack_proto::MAX_STATUSES;
use apack_proto::types::{Confirmed, StatusRecord, StatusState};

use crate::time::WallMs;
use crate::truncate_utf8;
use crate::vt::ProgramStatusUpdate;

/// Maximum UTF-8 byte length accepted for any single OSC 7501 string field.
const MAX_FIELD_BYTES: usize = 512;

/// Maximum hierarchical `'/'` ancestor steps walked before falling back to root `""`.
const MAX_STATUS_DEPTH: usize = 32;

/// Program names invoked under a different executable name than the `app` they report.
pub const ALIASES: &[(&str, &[&str])] = &[("claude-code", &["claude"])];

/// Script interpreters whose foreground identity is determined by their first non-flag script argument.
/// Python's name may end in a version (`python3`, `python3.12`).
pub const INTERPRETERS: &[&str] = &["node", "bun", "deno", "python"];

/// Effect emitted when an OSC 7501 status sequence is ingested, cleared, or confirmed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatusEffect {
    /// Status record was created or updated.
    Updated(StatusRecord),
    /// Existing status record was cleared via `state=clear` or session exit.
    Cleared {
        /// Status record ID (`""` for root).
        id: String,
    },
    /// Request the OS Blocking Pool to verify whether the foreground process matches `app`.
    VerifyForeground {
        /// Status record ID (`""` for root).
        id: String,
        /// Monotonic revision to match when applying the async confirmation.
        changed: u64,
        /// Claimed (or inherited) application name.
        app: String,
    },
}

#[derive(Debug, Clone)]
struct StatusEntry {
    record: StatusRecord,
    /// Explicitly declared `app` on this record (`None` when inheriting from an ancestor).
    own_app: Option<String>,
    /// `true` while an async `VerifyForeground` check is in flight for the current `record.changed`.
    pending_verify: bool,
    /// `true` once a terminal (`Done`/`Error`) record survived a command boundary and must no
    /// longer inherit ancestor `app=` updates from subsequent commands (`B2`).
    frozen: bool,
}

/// Bounded per-session OSC 7501 status registry (`<= MAX_STATUSES`).
#[derive(Debug, Default)]
pub struct StatusTable {
    revision: u64,
    records: BTreeMap<String, StatusEntry>,
    needs_descendant_refresh: bool,
}

/// Determines whether a foreground process's `argv` matches a claimed OSC 7501 `app` name.
///
/// Inspects only `argv[0]` (stripping leading `-` login-shell markers, path prefixes across `/`
/// and `\`, and trailing `.exe`), or when `argv[0]` is one of [`INTERPRETERS`], the stem of the first
/// non-flag script argument (after `run` for `bun` and `deno`). Never scans arbitrary trailing arguments
/// so `cat claude` cannot spoof `app=claude`.
pub fn confirm_foreground_app(app: &str, argv: Option<&[String]>) -> Confirmed {
    let app = app.trim();
    if app.is_empty() {
        return Confirmed::Unknown;
    }
    let Some(name) = argv.and_then(foreground_program_name) else {
        return Confirmed::Unknown;
    };
    let named = |candidate: &str| candidate.eq_ignore_ascii_case(&name);
    let aliased = ALIASES
        .iter()
        .any(|(of, names)| of.eq_ignore_ascii_case(app) && names.iter().any(|candidate| named(candidate)));
    if named(app) || aliased { Confirmed::Matched } else { Confirmed::Mismatched }
}

/// Extracts the effective program name from a process's `argv` slice.
pub(crate) fn foreground_program_name(argv: &[String]) -> Option<String> {
    let run_as = path_base(argv.first()?.trim_start_matches('-'));
    let run_as = strip_exe_suffix(run_as);
    if run_as.is_empty() {
        return None;
    }
    let unversioned = if is_python(run_as) { "python" } else { run_as };
    if INTERPRETERS.iter().any(|interpreter| interpreter.eq_ignore_ascii_case(unversioned))
        && let Some(script) = interpreter_script_arg(unversioned, &argv[1..])
    {
        let base = path_base(script);
        let stem = base.rsplit_once('.').map_or(base, |(s, _)| s);
        if !stem.is_empty() {
            return Some(String::from(stem));
        }
    }
    Some(String::from(run_as))
}

/// `python`, alone or with a version: `python3`, `python3.12`.
fn is_python(name: &str) -> bool {
    name.split_at_checked("python".len()).is_some_and(|(stem, version)| {
        stem.eq_ignore_ascii_case("python") && version.bytes().all(|b| b.is_ascii_digit() || b == b'.')
    })
}

/// Returns the first positional script (or Python `-m` module) argument passed to an interpreter,
/// failing closed (`None`) on stdin (`-`), inline-eval flags, subcommands other than `run`, and unknown
/// space-separated options so flag values or trailing arguments cannot spoof `app` confirmation.
fn interpreter_script_arg<'a>(interpreter: &str, args: &'a [String]) -> Option<&'a str> {
    let is_python = interpreter.eq_ignore_ascii_case("python");
    let is_bun = interpreter.eq_ignore_ascii_case("bun");
    let is_deno = interpreter.eq_ignore_ascii_case("deno");
    let is_node = !is_bun && !is_deno;
    let mut is_subcommand_next = is_bun || is_deno;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        let s = arg.as_str();
        if s == "--" {
            return iter.next().map(String::as_str);
        }
        if s == "-" {
            return None;
        }
        if !s.starts_with('-') {
            if is_subcommand_next && s == "run" {
                is_subcommand_next = false;
                continue;
            }
            // Without `run`, a bare word is a subcommand (`deno test claude`) and only a file name is a script.
            return (!is_subcommand_next || s.contains(['.', '/', '\\'])).then_some(s);
        }
        if is_python {
            if let Some(rest) = s.strip_prefix("--") {
                if rest == "check-hash-based-pycs" {
                    let _ = iter.next();
                    continue;
                }
                if rest.starts_with("check-hash-based-pycs=") {
                    continue;
                }
                return None;
            }
            let tail = &s[1..];
            for (idx, ch) in tail.char_indices() {
                match ch {
                    'm' => {
                        let mod_name = &tail[idx + 1..];
                        return if mod_name.is_empty() { iter.next().map(String::as_str) } else { Some(mod_name) };
                    }
                    'W' | 'X' => {
                        if tail[idx + 1..].is_empty() {
                            let _ = iter.next();
                        }
                        break;
                    }
                    'b' | 'B' | 'd' | 'E' | 'i' | 'I' | 'O' | 'P' | 'q' | 's' | 'S' | 'u' | 'v' | 'x' => {}
                    // Includes `-c` inline code and any unknown option: fail closed.
                    _ => return None,
                }
            }
        } else {
            if let Some(rest) = s.strip_prefix("--") {
                if rest.starts_with("eval=") || rest.starts_with("print=") || rest.starts_with("run=") {
                    return None;
                }
                if rest.contains('=') {
                    continue;
                }
                let takes_value = (!is_deno
                    && matches!(
                        rest,
                        "require" | "preload" | "import" | "loader" | "conditions" | "title" | "env-file"
                    ))
                    || (is_node && rest == "env-file-if-exists")
                    || (is_bun && rest == "cwd");
                if takes_value {
                    let _ = iter.next();
                    continue;
                }
                if rest.starts_with("no-") || rest == "enable-source-maps" {
                    continue;
                }
                // Deno's permissions take a value only after `=`.
                if is_deno && (rest.starts_with("allow-") || rest.starts_with("deny-")) {
                    continue;
                }
                // Fail closed on unknown space-separated `--flag` so value-taking flags
                // (e.g. `--diagnostic-dir /nonexistent/claude evil.js`) cannot spoof `app`.
                return None;
            }
            let tail = &s[1..];
            for (idx, ch) in tail.char_indices() {
                match ch {
                    'r' if !is_deno => {
                        if tail[idx + 1..].is_empty() {
                            let _ = iter.next();
                        }
                        break;
                    }
                    'C' if is_node => {
                        if tail[idx + 1..].is_empty() {
                            let _ = iter.next();
                        }
                        break;
                    }
                    // Bun's bare `-c` does not consume the next arg (only attached `-c<file>` does).
                    'c' if is_bun => {
                        if tail[idx + 1..].is_empty() {
                            return None;
                        }
                        break;
                    }
                    'b' if is_bun => {}
                    // The same permissions (`-A`, `-RW`, `-N=example.com`)
                    'A' | 'E' | 'I' | 'N' | 'R' | 'S' | 'W' if is_deno => {}
                    '=' if is_deno => break,
                    _ => return None,
                }
            }
        }
    }
    None
}

fn path_base(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn strip_exe_suffix(name: &str) -> &str {
    let bytes = name.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &name[..bytes.len() - 4]
    } else {
        name
    }
}

/// Returns `true` when `id` is hierarchically beneath `of` (e.g., `"build/test"` is beneath `"build"`).
fn beneath(id: &str, of: &str) -> bool {
    id.strip_prefix(of).is_some_and(|rest| rest.starts_with('/'))
}

impl StatusTable {
    /// Creates an empty status table.
    pub fn new() -> Self {
        Self { revision: 0, records: BTreeMap::new(), needs_descendant_refresh: false }
    }

    /// Returns the number of tracked status records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns `true` if no status records are stored.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns all currently active status record IDs (`<= MAX_STATUSES`).
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.records.keys().map(String::as_str)
    }

    /// Returns all currently live status entries awaiting foreground confirmation (`<= MAX_STATUSES`).
    pub fn pending_fg_verifications(&self) -> Vec<(String, u64, String)> {
        self.records
            .iter()
            .filter_map(|(id, entry)| {
                if entry.pending_verify
                    && let Some(app) = &entry.record.app
                {
                    Some((id.clone(), entry.record.changed, app.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    /// Returns the root (`id == ""`) program status, if present.
    pub fn root(&self) -> Option<&StatusRecord> {
        self.records.get("").map(|e| &e.record)
    }

    /// Returns the root status state only when it is eligible to wake `WaitCondition::Status`:
    /// foreground verification has completed and positively matched (`Confirmed::Matched`).
    pub fn root_ready_for_wait(&self) -> Option<StatusState> {
        let entry = self.records.get("")?;
        if entry.pending_verify || entry.record.confirmed != Confirmed::Matched {
            return None;
        }
        Some(entry.record.state)
    }

    /// Returns a specific status record by `id`.
    pub fn get(&self, id: &str) -> Option<&StatusRecord> {
        self.records.get(id).map(|e| &e.record)
    }

    /// Returns all active status records sorted deterministically by `id`.
    pub fn all(&self) -> Vec<StatusRecord> {
        self.records.values().map(|e| e.record.clone()).collect()
    }

    /// Ingests one [`ProgramStatusUpdate`] and immediately refreshes any inheriting descendants.
    pub fn ingest_update(&mut self, update: ProgramStatusUpdate, now: WallMs, effects: &mut Vec<StatusEffect>) {
        self.ingest_update_deferred(update, now, effects);
        self.flush_descendant_apps(effects);
    }

    /// Ingests one [`ProgramStatusUpdate`] while deferring descendant `app`
    /// inheritance refreshes until [`Self::flush_descendant_apps`] is called once at the end of a
    /// VT feed batch (`O(1)` amortized per OSC instead of `O(MAX_STATUSES)` per OSC).
    pub fn ingest_update_deferred(
        &mut self,
        update: ProgramStatusUpdate,
        now: WallMs,
        effects: &mut Vec<StatusEffect>,
    ) {
        let (id, state, kind, progress, own_app, title, message) = match update {
            ProgramStatusUpdate::Clear { id } => {
                let id = truncate_utf8(&id, MAX_FIELD_BYTES);
                self.clear_prefix(&id, effects);
                return;
            }
            ProgramStatusUpdate::Set { id, state, kind, progress, app, title, message } => (
                truncate_utf8(&id, MAX_FIELD_BYTES),
                state,
                // Enforce StatusRecord invariant: `kind` is only valid in `Blocked` state.
                if state == StatusState::Blocked { kind } else { None },
                progress.filter(|&p| p <= 100),
                app.filter(|s| !s.is_empty()).map(|s| truncate_utf8(&s, MAX_FIELD_BYTES)),
                title.filter(|s| !s.is_empty()).map(|s| truncate_utf8(&s, MAX_FIELD_BYTES)),
                message.filter(|s| !s.is_empty()).map(|s| truncate_utf8(&s, MAX_FIELD_BYTES)),
            ),
        };

        // Identical-report deduplication: a program repeating the exact same record emits nothing.
        // Never deduplicate against a `frozen` terminal record retained from a prior command:
        // unfreezing must fall through to reset `confirmed = Unknown`, re-verify the current
        // foreground process, refresh `since_ms`, and refresh descendants if `own_app` is set.
        let effective_app = own_app.clone().or_else(|| self.ancestor_app_of(&id));
        if let Some(prev) = self.records.get_mut(&id)
            && !prev.frozen
            && prev.record.state == state
            && prev.record.kind == kind
            && prev.record.progress == progress
            && prev.own_app == own_app
            && prev.record.app == effective_app
            && prev.record.title == title
            && prev.record.message == message
        {
            if prev.record.confirmed != Confirmed::Matched
                && !prev.pending_verify
                && let Some(app_name) = effective_app
            {
                prev.pending_verify = true;
                effects.push(StatusEffect::VerifyForeground { id, changed: prev.record.changed, app: app_name });
            }
            return;
        }

        let prev_own_app = self.records.get(&id).filter(|e| !e.frozen).and_then(|e| e.own_app.clone());
        let since_ms = self
            .records
            .get(&id)
            .filter(|prev| !prev.frozen && prev.record.state == state)
            .map_or(now.as_millis(), |prev| prev.record.since_ms);

        let mut evicted_had_app = false;
        if !self.records.contains_key(&id) && self.records.len() >= MAX_STATUSES {
            // Evict the oldest non-root entry (lowest `changed` revision) so root `""` is never evicted.
            if let Some(evict_key) = self
                .records
                .iter()
                .filter(|(k, _)| !k.is_empty())
                .min_by_key(|(_, entry)| entry.record.changed)
                .map(|(k, _)| k.clone())
            {
                evicted_had_app = self.records.remove(&evict_key).is_some_and(|e| e.own_app.is_some());
                effects.push(StatusEffect::Cleared { id: evict_key });
            }
        }

        // Compute effective `app` AFTER any LRU eviction so a newly inserted descendant of the
        // evicted ancestor never emits a transient double `Updated` event.
        let effective_app = own_app.clone().or_else(|| self.ancestor_app_of(&id));

        self.revision += 1;
        let changed = self.revision;
        let pending_verify = effective_app.is_some();

        let record = StatusRecord {
            id: id.clone(),
            state,
            kind,
            progress,
            app: effective_app.clone(),
            title,
            message,
            changed,
            since_ms,
            confirmed: Confirmed::Unknown,
        };
        self.records.insert(
            id.clone(),
            StatusEntry { record: record.clone(), own_app: own_app.clone(), pending_verify, frozen: false },
        );
        effects.push(StatusEffect::Updated(record));

        if let Some(app_name) = effective_app {
            effects.push(StatusEffect::VerifyForeground { id: id.clone(), changed, app: app_name });
        }

        // If this record's declared `own_app` changed (or an evicted ancestor had `own_app`),
        // mark descendants for a single coalesced inheritance refresh.
        if evicted_had_app || prev_own_app != own_app {
            self.needs_descendant_refresh = true;
        }
    }

    /// Runs a single coalesced descendant `app`-inheritance refresh if any ancestor's `own_app`
    /// changed since the last flush.
    pub fn flush_descendant_apps(&mut self, effects: &mut Vec<StatusEffect>) {
        if !self.needs_descendant_refresh {
            return;
        }
        self.needs_descendant_refresh = false;
        self.refresh_descendant_apps(effects);
    }

    /// Applies an asynchronous foreground-process verification result iff `changed` still matches.
    ///
    /// Returns `true` when the root record (`id == ""`) is now positively confirmed
    /// (`Confirmed::Matched`) so deferred `WaitCondition::Status` waiters can be woken immediately.
    pub fn apply_confirmation(
        &mut self,
        id: &str,
        changed: u64,
        confirmed: Confirmed,
        effects: &mut Vec<StatusEffect>,
    ) -> bool {
        let Some(entry) = self.records.get_mut(id) else {
            return false;
        };
        if entry.record.changed != changed {
            return false;
        }
        entry.pending_verify = false;
        if entry.record.confirmed != confirmed {
            entry.record.confirmed = confirmed;
            effects.push(StatusEffect::Updated(entry.record.clone()));
        }
        id.is_empty() && entry.record.confirmed == Confirmed::Matched
    }

    /// Clears active/in-progress statuses (`Idle`, `Working`, `Blocked`) when a live foreground
    /// command finishes, retaining terminal `Done` and `Error` records AND preserving their
    /// `pending_verify` flags so in-flight foreground verification still gates/wakes waiters.
    pub fn clear_active_on_command_finished(&mut self, effects: &mut Vec<StatusEffect>) {
        // Resolve any deferred ancestor `own_app` change ONLY for unfrozen terminal (`Done`/`Error`)
        // records that are being retained (active records are removed right below, and previously
        // frozen terminal records never inherit from later commands).
        if self.needs_descendant_refresh {
            self.needs_descendant_refresh = false;
            self.refresh_descendant_apps_where(
                |e| {
                    matches!(e.record.state, StatusState::Done | StatusState::Error) && !e.frozen && e.own_app.is_none()
                },
                effects,
            );
        }
        let to_clear: Vec<String> = self
            .records
            .iter()
            .filter(|(_, e)| !matches!(e.record.state, StatusState::Done | StatusState::Error))
            .map(|(k, _)| k.clone())
            .collect();
        for id in to_clear {
            self.records.remove(&id);
            effects.push(StatusEffect::Cleared { id });
        }
        // Freeze every retained terminal (`Done`/`Error`) record so neither removing its active
        // ancestor nor later commands' root `app=` changes ever re-scan it (`B2`), and without
        // mutating `own_app` or letting frozen records act as ancestors for subsequent commands.
        for entry in self.records.values_mut() {
            entry.frozen = true;
        }
    }

    /// Clears active/in-progress statuses (`Idle`, `Working`, `Blocked`) when a session exits
    /// (or transitions from a dead recording), retaining terminal `Done` and `Error` records
    /// and clearing `pending_verify` since no live foreground process remains to verify.
    pub fn on_session_exit(&mut self, effects: &mut Vec<StatusEffect>) {
        self.clear_active_on_command_finished(effects);
        for entry in self.records.values_mut() {
            entry.pending_verify = false;
        }
    }

    /// Clears every status record (used when resetting session state on `Seek` / replay).
    pub fn clear_all(&mut self, effects: &mut Vec<StatusEffect>) {
        self.needs_descendant_refresh = false;
        let keys: Vec<String> = self.records.keys().cloned().collect();
        self.records.clear();
        for id in keys {
            effects.push(StatusEffect::Cleared { id });
        }
    }

    /// Marks all stored statuses as no longer awaiting live foreground verification (after historical replay).
    pub fn finish_replay_verification(&mut self) {
        for entry in self.records.values_mut() {
            entry.pending_verify = false;
        }
    }

    fn clear_prefix(&mut self, id: &str, effects: &mut Vec<StatusEffect>) {
        let to_clear: Vec<String> =
            self.records.keys().filter(|k| id.is_empty() || k.as_str() == id || beneath(k, id)).cloned().collect();
        for key in to_clear {
            self.records.remove(&key);
            effects.push(StatusEffect::Cleared { id: key });
        }
    }

    /// Resolves the nearest unfrozen ancestor's declared `own_app` strictly above `id`, capped at
    /// [`MAX_STATUS_DEPTH`] `'/'` steps before falling back to unfrozen root `""`.
    fn ancestor_app_of(&self, id: &str) -> Option<String> {
        if id.is_empty() {
            return None;
        }
        let mut at = id;
        for _ in 0..MAX_STATUS_DEPTH {
            at = at.rsplit_once('/').map_or("", |(parent, _)| parent);
            if let Some(app) = self.records.get(at).filter(|e| !e.frozen).and_then(|e| e.own_app.clone()) {
                return Some(app);
            }
            if at.is_empty() {
                return None;
            }
        }
        self.records.get("").filter(|e| !e.frozen).and_then(|e| e.own_app.clone())
    }

    fn refresh_descendant_apps(&mut self, effects: &mut Vec<StatusEffect>) {
        self.refresh_descendant_apps_where(|e| !e.frozen && e.own_app.is_none(), effects);
    }

    fn refresh_descendant_apps_where(&mut self, pred: impl Fn(&StatusEntry) -> bool, effects: &mut Vec<StatusEffect>) {
        let inheriting: Vec<String> = self.records.iter().filter(|(_, e)| pred(e)).map(|(k, _)| k.clone()).collect();
        for key in inheriting {
            let next_app = self.ancestor_app_of(&key);
            let Some(entry) = self.records.get_mut(&key) else {
                continue;
            };
            if entry.record.app == next_app {
                continue;
            }
            self.revision += 1;
            let changed = self.revision;
            entry.record.app = next_app.clone();
            entry.record.changed = changed;
            entry.record.confirmed = Confirmed::Unknown;
            entry.pending_verify = next_app.is_some();
            effects.push(StatusEffect::Updated(entry.record.clone()));
            if let Some(app_name) = next_app {
                effects.push(StatusEffect::VerifyForeground { id: key, changed, app: app_name });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finish_replay_verification_clears_pending_verify_on_all_entries() {
        let mut table = StatusTable::new();
        let mut effects = Vec::new();
        table.ingest_update(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("codex")),
                title: None,
                message: None,
            },
            WallMs::from_millis(100),
            &mut effects,
        );
        assert!(table.records.get("").expect("root entry").pending_verify);
        table.finish_replay_verification();
        assert!(!table.records.get("").expect("root entry").pending_verify);
    }

    #[test]
    fn pr114_round3_strip_exe_utf8_interpreter_flags_and_mismatched_reverify() {
        // H1: Non-ASCII argv[0] basenames where `len - 4` falls mid-codepoint must NEVER panic.
        assert_eq!(strip_exe_suffix("éabc"), "éabc");
        assert_eq!(strip_exe_suffix("🦀x"), "🦀x");
        assert_eq!(strip_exe_suffix("é.EXE"), "é");
        assert_eq!(strip_exe_suffix("foo.exe"), "foo");
        assert_eq!(strip_exe_suffix("abc"), "abc");
        let non_ascii_argv = vec![String::from("/tmp/éabc")];
        assert_eq!(confirm_foreground_app("claude", Some(&non_ascii_argv)), Confirmed::Mismatched);

        // L2: Interpreter preload/eval/value flags cannot spoof `app` and legitimate flags work.
        let s = |vals: &[&str]| vals.iter().map(|v| String::from(*v)).collect::<Vec<_>>();
        let cases: &[(&[&str], &str)] = &[
            (&["node", "-r", "claude.js", "evil.js"], "evil"),
            (&["node", "--require", "claude.js", "--preload", "codex.js", "app.mjs"], "app"),
            (&["node", "--conditions", "dev", "claude.js"], "claude"),
            (&["node", "-C", "claude", "evil.js"], "evil"),
            (&["node", "--title", "claude", "-e", "1"], "node"),
            (&["node", "--eval=evil()", "claude"], "node"),
            (&["node", "--print=1", "claude"], "node"),
            (&["node", "--run=evil", "--", "claude"], "node"),
            (&["node", "--eval", "evil()", "claude"], "node"),
            (&["node", "--print", "1", "claude"], "node"),
            (&["node", "-", "claude"], "node"),
            (&["node", "-pe", "claude"], "node"),
            (&["node", "-e", "claude"], "node"),
            (&["node", "-c", "claude", "evil.js"], "node"),
            (&["node", "-cfoo", "claude.js"], "node"),
            (&["node", "-b", "claude.js"], "node"),
            (&["node", "-rpreload", "claude.js"], "claude"),
            (&["node", "--no-warnings", "--enable-source-maps", "claude.js"], "claude"),
            (&["node", "--max-old-space-size=4096", "claude.js"], "claude"),
            (&["node", "--env-file-if-exists", ".env", "claude.js"], "claude"),
            (&["node", "--cwd", "/tmp/claude", "evil.js"], "node"),
            (&["node", "--diagnostic-dir", "/nonexistent/claude", "evil.js"], "node"),
            (&["node", "--report-filename", "claude", "evil.js"], "node"),
            (&["node", "--", "claude.js"], "claude"),
            (&["node", "--import", "claude.mjs"], "node"),
            (&["bun", "-c", "evil.ts", "claude"], "bun"),
            (&["bun", "-C", "evil.ts", "claude"], "bun"),
            (&["bun", "--config", "evil.ts", "claude"], "bun"),
            (&["bun", "--config=bunfig.toml", "claude.ts"], "claude"),
            (&["bun", "--env-file-if-exists", "evil.ts", "claude"], "bun"),
            (&["bun", "-cbunfig.toml", "-b", "claude.ts"], "claude"),
            (&["bun", "--cwd", "/tmp", "claude.ts"], "claude"),
            (&["node", "-=x", "claude"], "node"),
            (&["bun", "-b=x", "claude"], "bun"),
            (&["deno", "-r", "evil.ts", "claude"], "deno"),
            (&["deno", "-C", "evil.ts", "claude"], "deno"),
            (&["deno", "--env-file", "evil.ts", "claude"], "deno"),
            (&["deno", "--no-warnings", "claude.ts"], "claude"),
            (&["deno", "run", "claude.ts"], "claude"),
            (&["deno", "run", "-A", "--allow-net", "--deny-env", "/opt/claude.ts", "evil.ts"], "claude"),
            (&["deno", "run", "-RW", "-N=example.com", "-EIS", "claude.ts"], "claude"),
            (&["deno", "--no-check", "run", "claude"], "claude"),
            (&["deno", "run", "run"], "run"),
            (&["deno", "run", "--config", "claude.ts", "evil.ts"], "deno"),
            (&["deno", "run", "-L", "claude", "evil.ts"], "deno"),
            (&["deno", "run"], "deno"),
            (&["deno", "test", "claude"], "deno"),
            (&["deno", "task", "claude"], "deno"),
            (&["bun", "run", "claude.ts"], "claude"),
            (&["bun", "run", "claude"], "claude"),
            (&["bun", "--cwd", "/tmp", "run", "bin/claude"], "claude"),
            (&["bun", "bin/claude"], "claude"),
            (&["bun", "bin\\claude"], "claude"),
            (&["bun", "run", "-A", "claude.ts"], "bun"),
            (&["bun", "run", "--allow-net", "claude.ts"], "bun"),
            (&["bun", "x", "claude"], "bun"),
            (&["bun", "claude"], "bun"),
            (&["node", "run", "claude.js"], "run"),
            (&["node", "-A", "claude.js"], "node"),
            (&["python3.12", "claude.py"], "claude"),
            (&["/usr/bin/Python3.13", "-m", "claude"], "claude"),
            (&["python3.12", "-c", "claude"], "python3.12"),
            (&["python", "run", "claude.py"], "run"),
            (&["python3-config", "claude"], "python3-config"),
            (&["pythonista", "claude"], "pythonista"),
            (&["pytho\u{144}", "claude"], "pytho\u{144}"),
            (&["python3", "-", "claude"], "python3"),
            (&["python3", "-c", "claude"], "python3"),
            (&["python3", "-cimport os", "claude"], "python3"),
            (&["python3", "-uc", "1", "claude"], "python3"),
            (&["python", "-W", "ignore", "claude.py"], "claude"),
            (&["python3", "-Wonce", "claude.py"], "claude"),
            (&["python3", "-Xtracemalloc", "claude.py"], "claude"),
            (&["python3", "-X", "claude", "evil.py"], "evil"),
            (&["python3", "-uX", "claude", "evil.py"], "evil"),
            (&["python3", "-uXfoo", "claude.py"], "claude"),
            (&["python3", "-mclaude"], "claude"),
            (&["python3", "-m", "claude"], "claude"),
            (&["python3", "-mhttp.server", "claude"], "http"),
            (&["python3", "-umbase64", "claude"], "base64"),
            (&["python3", "--check-hash-based-pycs", "claude", "evil.py"], "evil"),
            (&["python3", "--check-hash-based-pycs=default", "claude.py"], "claude"),
            (&["python3", "--unknown", "claude.py"], "python3"),
        ];
        for &(argv, expected) in cases {
            assert_eq!(foreground_program_name(&s(argv)).as_deref(), Some(expected), "argv={argv:?}");
        }
        for argv in [
            &["node", "--diagnostic-dir", "/x/claude", "evil.js"][..],
            &["python3", "-uX", "claude", "evil.py"],
            &["python3", "-", "claude"],
        ] {
            assert_eq!(confirm_foreground_app("claude", Some(&s(argv))), Confirmed::Mismatched);
        }

        // L1/L4: Deduplication re-verifies idle Mismatched entries with `app` in place (emitting ONLY
        // `VerifyForeground`, never flapping `Updated(Unknown)`), while deduplicating all other cases.
        let mut table = StatusTable::new();
        let mut fx = Vec::new();
        let report = |app: Option<&str>| ProgramStatusUpdate::Set {
            id: String::new(),
            state: StatusState::Working,
            kind: None,
            progress: None,
            app: app.map(String::from),
            title: None,
            message: None,
        };
        table.ingest_update(report(Some("claude")), WallMs::from_millis(10), &mut fx);
        assert_eq!(fx.len(), 2);
        let ch1 = table.get("").unwrap().changed;
        fx.clear();
        table.ingest_update(report(Some("claude")), WallMs::from_millis(11), &mut fx);
        assert!(fx.is_empty(), "pending_verify entry must deduplicate identical repeat");
        table.apply_confirmation("", ch1, Confirmed::Mismatched, &mut fx);
        fx.clear();
        table.ingest_update(report(Some("claude")), WallMs::from_millis(12), &mut fx);
        assert_eq!(
            fx,
            vec![StatusEffect::VerifyForeground { id: String::new(), changed: ch1, app: String::from("claude") }],
            "idle Mismatched entry with app must re-verify in place without flapping Updated"
        );
        assert_eq!(table.get("").unwrap().confirmed, Confirmed::Mismatched);
        table.apply_confirmation("", ch1, Confirmed::Matched, &mut fx);
        fx.clear();
        table.ingest_update(report(Some("claude")), WallMs::from_millis(13), &mut fx);
        assert!(fx.is_empty(), "Matched entry must deduplicate identical repeat");
        let mut t2 = StatusTable::new();
        t2.ingest_update(report(None), WallMs::from_millis(20), &mut fx);
        fx.clear();
        t2.ingest_update(report(None), WallMs::from_millis(21), &mut fx);
        assert!(fx.is_empty(), "app-less entry must deduplicate identical repeat");

        // L12: clear_active_on_command_finished freezes inherited `app` onto retained Done/Error records.
        let mut t3 = StatusTable::new();
        t3.ingest_update(report(Some("codex")), WallMs::from_millis(30), &mut fx);
        t3.ingest_update(
            ProgramStatusUpdate::Set {
                id: String::from("sub"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: Some(String::from("finished")),
                message: None,
            },
            WallMs::from_millis(31),
            &mut fx,
        );
        assert_eq!(t3.get("sub").unwrap().app.as_deref(), Some("codex"));
        fx.clear();
        t3.clear_active_on_command_finished(&mut fx);
        assert!(t3.get("").is_none());
        assert_eq!(t3.get("sub").unwrap().app.as_deref(), Some("codex"));
        // Trigger refresh_descendant_apps via a new sibling update: retained `sub` MUST keep `codex`!
        t3.ingest_update(
            ProgramStatusUpdate::Set {
                id: String::from("other"),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("other-app")),
                title: None,
                message: None,
            },
            WallMs::from_millis(32),
            &mut fx,
        );
        t3.ingest_update(ProgramStatusUpdate::Clear { id: String::from("other") }, WallMs::from_millis(33), &mut fx);
        assert_eq!(t3.get("sub").unwrap().app.as_deref(), Some("codex"));
    }

    #[test]
    fn audit9_b2_deferred_descendant_refresh_and_depth_cap() {
        let mut table = StatusTable::new();
        let mut fx = Vec::new();
        // Populate 200 inheriting children + root.
        table.ingest_update(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("app0")),
                title: None,
                message: None,
            },
            WallMs::from_millis(1),
            &mut fx,
        );
        for i in 0..200 {
            table.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: format!("child/{i}"),
                    state: StatusState::Working,
                    kind: None,
                    progress: None,
                    app: None,
                    title: None,
                    message: None,
                },
                WallMs::from_millis(2),
                &mut fx,
            );
        }
        table.flush_descendant_apps(&mut fx);
        fx.clear();

        // Toggle root `app` 100 times deferred: emits ONLY 100 root updates + 100 root verifies
        // (zero intermediate descendant refresh storms!), then ONE flush updates all 200 children once.
        for i in 1..=100 {
            table.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: String::new(),
                    state: StatusState::Working,
                    kind: None,
                    progress: None,
                    app: Some(format!("app{i}")),
                    title: None,
                    message: None,
                },
                WallMs::from_millis(10 + i),
                &mut fx,
            );
        }
        assert_eq!(fx.len(), 200, "deferred toggles must not emit 200*100 descendant updates: len={}", fx.len());
        fx.clear();
        table.flush_descendant_apps(&mut fx);
        assert_eq!(fx.len(), 400, "single flush updates 200 children once (Updated + VerifyForeground each)");
        assert_eq!(table.get("child/0").unwrap().app.as_deref(), Some("app100"));

        // Second flush is a no-op.
        fx.clear();
        table.flush_descendant_apps(&mut fx);
        assert!(fx.is_empty());

        // Deeply nested '/' path (> MAX_STATUS_DEPTH) still falls back to root `""` cleanly.
        let deep_id = (0..100).map(|_| "a").collect::<Vec<_>>().join("/");
        table.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: deep_id.clone(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: None,
                title: None,
                message: None,
            },
            WallMs::from_millis(200),
            &mut fx,
        );
        assert_eq!(table.get(&deep_id).unwrap().app.as_deref(), Some("app100"));

        // Deferred ancestor change followed immediately by `clear_active_on_command_finished`
        // flushes before freezing inherited app on a retained Done child.
        let mut t2 = StatusTable::new();
        fx.clear();
        t2.ingest_update(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("old")),
                title: None,
                message: None,
            },
            WallMs::from_millis(1),
            &mut fx,
        );
        t2.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("done_child"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: None,
                message: None,
            },
            WallMs::from_millis(2),
            &mut fx,
        );
        t2.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("new")),
                title: None,
                message: None,
            },
            WallMs::from_millis(3),
            &mut fx,
        );
        t2.clear_active_on_command_finished(&mut fx);
        assert_eq!(t2.get("done_child").unwrap().app.as_deref(), Some("new"));

        // Review #1 (B2 bypass): retained `Done` records with `app == None` are frozen across
        // command boundaries so repeated `idle;app=x / idle / clear_active_on_command_finished`
        // cannot re-trigger O(N * depth) inheritance refreshes or mutate old terminal records.
        let mut t3 = StatusTable::new();
        fx.clear();
        let slash_base = "a/".repeat(250);
        for i in 0..255u16 {
            t3.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: alloc::format!("{slash_base}{i}"),
                    state: StatusState::Done,
                    kind: None,
                    progress: None,
                    app: None,
                    title: None,
                    message: None,
                },
                WallMs::from_millis(1),
                &mut fx,
            );
        }
        t3.clear_active_on_command_finished(&mut fx);
        fx.clear();
        for n in 0..100u64 {
            t3.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: String::new(),
                    state: StatusState::Idle,
                    kind: None,
                    progress: None,
                    app: Some(String::from("x")),
                    title: None,
                    message: None,
                },
                WallMs::from_millis(10 + n * 2),
                &mut fx,
            );
            t3.clear_active_on_command_finished(&mut fx);
        }
        assert!(
            t3.get(&alloc::format!("{slash_base}0")).unwrap().app.is_none(),
            "frozen Done record from an earlier command must not inherit app from later commands"
        );
        // Active child record about to be deleted by `clear_active_on_command_finished` must NOT
        // emit a wasted `Updated` refresh right before being `Cleared`.
        let mut t4 = StatusTable::new();
        fx.clear();
        t4.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("active_child"),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: None,
                title: None,
                message: None,
            },
            WallMs::from_millis(1),
            &mut fx,
        );
        t4.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("app_x")),
                title: None,
                message: None,
            },
            WallMs::from_millis(2),
            &mut fx,
        );
        fx.clear();
        t4.clear_active_on_command_finished(&mut fx);
        assert!(
            !fx.iter().any(|e| matches!(e, StatusEffect::Updated(r) if r.id == "active_child")),
            "active child deleted on command finish must not emit spurious Updated refresh: {fx:?}"
        );

        // Round-2 #11: Frozen terminal records from Command 1 MUST NOT poison Command 2's `app`
        // inheritance (neither frozen child overriding Command 2's live root `app`, nor frozen
        // root poisoning Command 2's app-less child), and dedup re-emission clears `frozen`.
        let mut t5 = StatusTable::new();
        fx.clear();
        t5.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("codex")),
                title: None,
                message: None,
            },
            WallMs::from_millis(1),
            &mut fx,
        );
        t5.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("build"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: None,
                message: None,
            },
            WallMs::from_millis(2),
            &mut fx,
        );
        t5.clear_active_on_command_finished(&mut fx);
        assert_eq!(t5.get("build").unwrap().app.as_deref(), Some("codex"));
        // Command 2 sets live root `app=claude` and creates `build/step1` without explicit app.
        t5.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("claude")),
                title: None,
                message: None,
            },
            WallMs::from_millis(3),
            &mut fx,
        );
        t5.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("build/step1"),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: None,
                title: None,
                message: None,
            },
            WallMs::from_millis(4),
            &mut fx,
        );
        assert_eq!(
            t5.get("build/step1").unwrap().app.as_deref(),
            Some("claude"),
            "frozen child from Command 1 must not override Command 2's live root app"
        );
        assert_eq!(
            t5.get("build").unwrap().app.as_deref(),
            Some("codex"),
            "frozen child itself must keep its Command 1 app"
        );

        // Sequence B: frozen root `Done` with `app=codex` must not poison Command 2's deep or shallow children.
        let mut t6 = StatusTable::new();
        fx.clear();
        t6.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: Some(String::from("codex")),
                title: None,
                message: None,
            },
            WallMs::from_millis(1),
            &mut fx,
        );
        t6.clear_active_on_command_finished(&mut fx);
        let deep_id = alloc::format!("{slash_base}leaf");
        for child_id in [String::from("compile"), deep_id.clone()] {
            t6.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: child_id,
                    state: StatusState::Working,
                    kind: None,
                    progress: None,
                    app: None,
                    title: None,
                    message: None,
                },
                WallMs::from_millis(2),
                &mut fx,
            );
        }
        assert!(t6.get("compile").unwrap().app.is_none(), "frozen root must not poison Command 2 shallow child");
        assert!(t6.get(&deep_id).unwrap().app.is_none(), "frozen root must not poison Command 2 deep child");

        // Sequence C: Command 2 re-emitting an app-less frozen `Done` record (dedup path) must
        // unfreeze it so Command 2's subsequent root `app=claude` propagates on flush.
        let mut t7 = StatusTable::new();
        fx.clear();
        let sub_done = ProgramStatusUpdate::Set {
            id: String::from("sub"),
            state: StatusState::Done,
            kind: None,
            progress: None,
            app: None,
            title: None,
            message: None,
        };
        t7.ingest_update_deferred(sub_done.clone(), WallMs::from_millis(1), &mut fx);
        t7.clear_active_on_command_finished(&mut fx);
        t7.ingest_update_deferred(sub_done, WallMs::from_millis(2), &mut fx);
        t7.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("claude")),
                title: None,
                message: None,
            },
            WallMs::from_millis(3),
            &mut fx,
        );
        t7.flush_descendant_apps(&mut fx);
        assert_eq!(
            t7.get("sub").unwrap().app.as_deref(),
            Some("claude"),
            "dedup re-emission must unfreeze retained record for the new command"
        );

        // Verifier #3: Command 2 re-using a frozen ancestor's identical `app="codex"` (both via
        // non-dedup state change AND via dedup re-emission) MUST refresh Command 2's active child.
        for reemit_state in [StatusState::Working, StatusState::Done] {
            let mut t8 = StatusTable::new();
            fx.clear();
            t8.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: String::new(),
                    state: StatusState::Done,
                    kind: None,
                    progress: None,
                    app: Some(String::from("codex")),
                    title: None,
                    message: None,
                },
                WallMs::from_millis(1),
                &mut fx,
            );
            t8.clear_active_on_command_finished(&mut fx);
            t8.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: String::from("sub"),
                    state: StatusState::Working,
                    kind: None,
                    progress: None,
                    app: None,
                    title: None,
                    message: None,
                },
                WallMs::from_millis(2),
                &mut fx,
            );
            assert!(t8.get("sub").unwrap().app.is_none());
            t8.ingest_update_deferred(
                ProgramStatusUpdate::Set {
                    id: String::new(),
                    state: reemit_state,
                    kind: None,
                    progress: None,
                    app: Some(String::from("codex")),
                    title: None,
                    message: None,
                },
                WallMs::from_millis(3),
                &mut fx,
            );
            t8.flush_descendant_apps(&mut fx);
            assert_eq!(
                t8.get("sub").unwrap().app.as_deref(),
                Some("codex"),
                "re-emitting root app=codex ({reemit_state:?}) after freeze must refresh child sub"
            );
        }

        // Round-3 #8: Cross-command unfreeze MUST NOT inherit Command 1's `Confirmed::Matched` or
        // stale `since_ms` (both on identical dedup re-emission AND on changed-title overwrite).
        let mut t9 = StatusTable::new();
        fx.clear();
        t9.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("codex")),
                title: None,
                message: None,
            },
            WallMs::from_millis(10),
            &mut fx,
        );
        t9.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("sub"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: Some(String::from("ok")),
                message: None,
            },
            WallMs::from_millis(10),
            &mut fx,
        );
        let sub_changed = t9.get("sub").unwrap().changed;
        t9.apply_confirmation("sub", sub_changed, Confirmed::Matched, &mut fx);
        assert_eq!(t9.get("sub").unwrap().confirmed, Confirmed::Matched);
        t9.clear_active_on_command_finished(&mut fx);
        // Command 2 (untrusted `cat`) spoofs root `app=codex`, fails verification, then re-emits `sub`.
        fx.clear();
        t9.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::new(),
                state: StatusState::Working,
                kind: None,
                progress: None,
                app: Some(String::from("codex")),
                title: None,
                message: None,
            },
            WallMs::from_millis(200),
            &mut fx,
        );
        let root_changed = t9.get("").unwrap().changed;
        t9.apply_confirmation("", root_changed, Confirmed::Mismatched, &mut fx);
        fx.clear();
        t9.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("sub"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: Some(String::from("ok")),
                message: None,
            },
            WallMs::from_millis(250),
            &mut fx,
        );
        let sub2 = t9.get("sub").unwrap();
        assert_eq!(sub2.confirmed, Confirmed::Unknown, "unfrozen sub must reset Confirmed::Matched");
        assert_eq!(sub2.since_ms, 250, "unfrozen sub must refresh since_ms");
        assert!(
            fx.iter()
                .any(|e| matches!(e, StatusEffect::VerifyForeground { id, app, .. } if id == "sub" && app == "codex")),
            "unfrozen sub must re-request foreground verification: {fx:?}"
        );
        // Also verify non-dedup overwrite (different title, same Done state) refreshes `since_ms`.
        t9.clear_active_on_command_finished(&mut fx);
        t9.ingest_update_deferred(
            ProgramStatusUpdate::Set {
                id: String::from("sub"),
                state: StatusState::Done,
                kind: None,
                progress: None,
                app: None,
                title: Some(String::from("different")),
                message: None,
            },
            WallMs::from_millis(500),
            &mut fx,
        );
        assert_eq!(t9.get("sub").unwrap().since_ms, 500, "overwriting frozen Done record must refresh since_ms");
    }
}
