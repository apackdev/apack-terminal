//! Typestate shell marker tracker distinguishing vouched (`MarksKey`) vs claimed shell facts.
//!
//! Hostile PTY output can emit arbitrary `OSC 133` / `OSC 633` sequences. In [`MarksMode::Keyed`],
//! only marks carrying the session's secret [`MarksKey`] (verified in constant time) AND a strictly
//! monotonic command sequence number can ever produce [`CommandOutcome::Exited`] ([`VouchedExitCode`])
//! or transition a keyed session to idle.

use alloc::collections::{BTreeSet, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;
use core::num::NonZeroU64;

use apack_proto::types::{CommandOutcome, CommandRecord, MarksKey, UnknownReason, VouchedExitCode};
use apack_proto::{MAX_COMMANDS, MAX_WIRE_U64};

use crate::auth::ct_eq_32;
use crate::time::WallMs;
use crate::vt::{AnchorId, AnchorPos};
use crate::{MAX_EVENT_STRING_BYTES, truncate_utf8};

/// Shell integration trust model for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarksMode {
    /// Unkeyed session: all `OSC 133` / `OSC 633` marks are untrusted [`CommandOutcome::Claimed`].
    Claimed,
    /// Keyed session: only marks verified against [`MarksKey`] + monotonic sequence produce [`CommandOutcome::Exited`].
    Keyed(MarksKey),
}

/// A command and the places it began and ended.
///
/// The places are anchors in the terminal's text rather than line numbers, which are true only until
/// the text moves: a resize wraps it elsewhere, and another screen numbers its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedCommand {
    /// What is known of the command. Its lines are always `None` here: [`Self::resolve`] fills them.
    pub record: CommandRecord,
    /// Where the prompt it was typed at began.
    pub prompt: Option<AnchorId>,
    /// Where its output began.
    pub output: Option<AnchorId>,
    /// Where its output ended.
    pub end: Option<AnchorId>,
}

impl TrackedCommand {
    /// The record with the line `pos` finds each of its places on now.
    pub fn resolve(&self, pos: impl Fn(AnchorId) -> Option<AnchorPos>) -> CommandRecord {
        let line = |anchor: Option<AnchorId>| anchor.and_then(&pos).map(|at| at.line);
        CommandRecord {
            prompt_line: line(self.prompt),
            output_line: line(self.output),
            end_line: line(self.end),
            ..self.record.clone()
        }
    }
}

/// Side effect emitted when a shell marker advances session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkEffect {
    /// A new shell command started execution, or the text of the running one arrived after its start.
    CommandStarted(TrackedCommand),
    /// A shell command finished (vouched, unknown, or claimed).
    CommandFinished(TrackedCommand),
    /// Shell returned to an idle prompt (in keyed mode, emitted ONLY on vouched marks).
    PromptArrived,
    /// Shell reported a working directory update: a vouched `633;V;F` in keyed mode, `OSC 633;P;Cwd=...` or
    /// OSC 7 in claimed mode.
    CwdChanged(String),
}

/// Transient per-mode mark state. Encoding `Claimed` and `Keyed` as separate variants makes it
/// compile-time impossible for a `Claimed` session to carry `active_vouched_seq`, for a `Keyed`
/// session to carry an unvouched `pending_command`, or for a mode transition to forget resetting a
/// sibling transient field.
/// Active running keyed command paired with its non-zero vouched sequence number (`1..=MAX_WIRE_U64`),
/// making `Running`-without-`vouched_seq` and `seq == 0` compile-time unrepresentable.
#[derive(Debug, Clone, Copy)]
struct ActiveVouched {
    index: usize,
    seq: NonZeroU64,
}

#[derive(Debug)]
enum ModeState {
    Claimed {
        active_index: Option<usize>,
        pending_prompt: Option<AnchorId>,
        pending_command: Option<String>,
        at_prompt: bool,
    },
    Keyed {
        key: MarksKey,
        active: Option<ActiveVouched>,
        pending_prompt: Option<AnchorId>,
        at_prompt: bool,
    },
}

impl ModeState {
    fn new(mode: MarksMode) -> Self {
        match mode {
            MarksMode::Claimed => {
                Self::Claimed { active_index: None, pending_prompt: None, pending_command: None, at_prompt: false }
            }
            MarksMode::Keyed(key) => Self::Keyed { key, active: None, pending_prompt: None, at_prompt: false },
        }
    }

    fn mode(&self) -> MarksMode {
        match self {
            Self::Claimed { .. } => MarksMode::Claimed,
            Self::Keyed { key, .. } => MarksMode::Keyed(*key),
        }
    }

    fn active_index(&self) -> Option<usize> {
        match self {
            Self::Claimed { active_index, .. } => *active_index,
            Self::Keyed { active, .. } => active.map(|a| a.index),
        }
    }

    fn pending_prompt(&self) -> Option<AnchorId> {
        match self {
            Self::Claimed { pending_prompt, .. } | Self::Keyed { pending_prompt, .. } => *pending_prompt,
        }
    }
}

/// Bounded per-session shell marker & command history state machine.
#[derive(Debug)]
pub struct MarksTracker {
    state: ModeState,
    next_id: u64,
    last_seq: u64,
    refused: u64,
    commands: VecDeque<TrackedCommand>,
    /// Where the shell last said it is. In keyed mode only a vouched finish says so.
    last_cwd: Option<String>,
}

impl MarksTracker {
    /// Creates a new tracker in `Claimed` or `Keyed` mode.
    pub fn new(mode: MarksMode) -> Self {
        Self {
            state: ModeState::new(mode),
            next_id: 1,
            last_seq: 0,
            refused: 0,
            commands: VecDeque::new(),
            last_cwd: None,
        }
    }

    /// Finalizes any outgoing active command using the outgoing trust mode, replaces all transient
    /// per-mode fields wholesale via [`ModeState::new`], unvouches history when entering
    /// [`MarksMode::Claimed`], and clears `last_cwd` when transitioning into a new
    /// [`MarksMode::Keyed`].
    fn transition_mode(&mut self, next_mode: MarksMode, finalize_keyed: UnknownReason, finished_ms: Option<u64>) {
        let outgoing_mode = self.state.mode();
        if let Some(idx) = self.state.active_index()
            && let Some(cmd) = self.commands.get_mut(idx)
        {
            if let Some(ms) = finished_ms {
                cmd.record.finished_ms = Some(ms);
            }
            cmd.record.outcome = match outgoing_mode {
                MarksMode::Keyed(_) => CommandOutcome::Unknown(finalize_keyed),
                MarksMode::Claimed => CommandOutcome::Claimed(None),
            };
        }
        self.state = ModeState::new(next_mode);
        match next_mode {
            MarksMode::Claimed => unvouch(self.commands.iter_mut().map(|c| &mut c.record)),
            MarksMode::Keyed(_) if next_mode != outgoing_mode => self.last_cwd = None,
            MarksMode::Keyed(_) => {}
        }
    }

    /// Restores tracker state transactionally from a WAL [`KeyframeV2`](apack_wal) snapshot.
    ///
    /// Historical commands have no places: the anchors a keyframe's line numbers came from were the
    /// recorded engine's, and a restored VT numbers its lines afresh.
    /// A keyframe is read from a client-chosen directory, so it is held to what a live tracker
    /// could hold: in [`MarksMode::Claimed`] no command is [`CommandOutcome::Exited`] (nothing
    /// vouches for it; it becomes the claim [`CommandOutcome::Claimed`] with the same code), and no
    /// two commands share an ID (a repeated ID, or `0`, is given a fresh one).
    pub fn restore_from_keyframe(
        &mut self,
        mode: MarksMode,
        last_seq: u64,
        active_vouched_seq: Option<u64>,
        refused: u64,
        last_cwd: Option<String>,
        mut commands: Vec<CommandRecord>,
    ) {
        let drop_n = commands.len().saturating_sub(MAX_COMMANDS);
        commands.drain(..drop_n);
        unique_command_ids(&mut commands);
        if matches!(mode, MarksMode::Claimed) {
            unvouch(commands.iter_mut());
        }
        let last_seq = last_seq.min(MAX_WIRE_U64);
        let raw_active_index = commands.iter().rposition(|c| matches!(c.outcome, CommandOutcome::Running));
        let keyed_active = raw_active_index.and_then(|index| {
            active_vouched_seq
                .filter(|&seq| seq <= last_seq)
                .and_then(NonZeroU64::new)
                .map(|seq| ActiveVouched { index, seq })
        });
        let effective_active_index = match mode {
            MarksMode::Claimed => raw_active_index,
            MarksMode::Keyed(_) => keyed_active.map(|a| a.index),
        };
        for (idx, cmd) in commands.iter_mut().enumerate() {
            cmd.command =
                cmd.command.take().map(|s| truncate_utf8(&s, MAX_EVENT_STRING_BYTES)).filter(|s| !s.is_empty());
            cmd.cwd = cmd.cwd.take().map(|s| truncate_utf8(&s, MAX_EVENT_STRING_BYTES)).filter(|s| !s.is_empty());
            cmd.prompt_line = None;
            cmd.output_line = None;
            cmd.end_line = None;
            cmd.started_ms = cmd.started_ms.map(|ms| ms.min(MAX_WIRE_U64));
            cmd.finished_ms = cmd.finished_ms.map(|ms| ms.min(MAX_WIRE_U64));
            if matches!(cmd.outcome, CommandOutcome::Running) && Some(idx) != effective_active_index {
                cmd.outcome = match mode {
                    MarksMode::Keyed(_) => CommandOutcome::Unknown(UnknownReason::Superseded),
                    MarksMode::Claimed => CommandOutcome::Claimed(None),
                };
            }
        }
        let max_cmd_id = commands.iter().map(|c| c.id).max().unwrap_or(0);
        self.state = match mode {
            MarksMode::Claimed => ModeState::Claimed {
                active_index: raw_active_index,
                pending_prompt: None,
                pending_command: None,
                at_prompt: false,
            },
            MarksMode::Keyed(key) => {
                ModeState::Keyed { key, active: keyed_active, pending_prompt: None, at_prompt: false }
            }
        };
        self.last_seq = last_seq;
        self.refused = refused.min(MAX_WIRE_U64);
        self.next_id = next_command_id(max_cmd_id.max(last_seq));
        self.commands = commands
            .into_iter()
            .map(|record| TrackedCommand { record, prompt: None, output: None, end: None })
            .collect();
        self.last_cwd = last_cwd.map(|s| truncate_utf8(&s, MAX_EVENT_STRING_BYTES)).filter(|s| !s.is_empty());
    }

    /// Applies a replayed WAL `Marks` checkpoint record, restoring the trust mode and monotonic
    /// sequence. Any mode or key change atomically finalizes an active command and resets all
    /// transient per-mode state via [`Self::transition_mode`].
    pub fn apply_wal_marks(&mut self, key: Option<MarksKey>, last_seq: u64) {
        let next_mode = match key {
            Some(k) => MarksMode::Keyed(k),
            None => MarksMode::Claimed,
        };
        if next_mode != self.state.mode() {
            self.transition_mode(next_mode, UnknownReason::Superseded, None);
        }
        self.last_seq = self.last_seq.max(last_seq.min(MAX_WIRE_U64));
        if self.last_seq < MAX_WIRE_U64 {
            self.next_id = self.next_id.max(self.last_seq + 1);
        }
    }

    /// Transitions a historically restored tracker into a fresh live shell process:
    /// finalizes any still-running command from the dead recording, resets prompt/sequence state
    /// unconditionally for the new shell, and preserves historical commands with non-colliding IDs.
    pub fn prepare_for_live_after_restore(&mut self, mode: MarksMode, now: WallMs) {
        self.transition_mode(mode, UnknownReason::SessionEnded, Some(now.as_millis()));
        self.last_seq = 0;
    }

    fn alloc_id(&mut self, preferred: Option<u64>) -> u64 {
        let mut candidate = preferred.map_or(self.next_id, |p| self.next_id.max(p));
        while self.commands.iter().any(|c| c.record.id == candidate) {
            candidate = next_command_id(candidate);
        }
        self.next_id = next_command_id(candidate);
        candidate
    }

    /// Returns `true` when the shell is currently idle at a prompt (no running command).
    pub fn is_idle(&self) -> bool {
        let at_prompt = match &self.state {
            ModeState::Claimed { at_prompt, .. } | ModeState::Keyed { at_prompt, .. } => *at_prompt,
        };
        at_prompt && self.state.active_index().is_none()
    }

    /// Returns the shell marker trust mode (`Claimed` or `Keyed`).
    pub fn mode(&self) -> MarksMode {
        self.state.mode()
    }

    /// Returns the last accepted monotonic vouched sequence number.
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Returns the vouched sequence number of the currently running keyed command, if any.
    pub fn active_vouched_seq(&self) -> Option<u64> {
        match &self.state {
            ModeState::Keyed { active: Some(a), .. } => Some(a.seq.get()),
            ModeState::Keyed { active: None, .. } | ModeState::Claimed { .. } => None,
        }
    }

    /// Returns how many `OSC 633;V;...` marks were refused (bad key, bad/replayed sequence, or wrong mode).
    pub fn refused(&self) -> u64 {
        self.refused
    }

    /// Returns a snapshot of the bounded command ring (`<= MAX_COMMANDS`), with the line `pos` finds
    /// each place on now.
    pub fn commands(&self, pos: impl Fn(AnchorId) -> Option<AnchorPos>) -> Vec<CommandRecord> {
        self.commands.iter().map(|c| c.resolve(&pos)).collect()
    }

    /// Finds a command by ID without cloning the ring.
    pub fn find_command(&self, id: u64) -> Option<&TrackedCommand> {
        self.commands.iter().find(|c| c.record.id == id)
    }

    /// Every anchor this tracker still asks about: what [`VtEngine::retain_anchors`] must keep.
    ///
    /// [`VtEngine::retain_anchors`]: crate::vt::VtEngine::retain_anchors
    pub fn anchors(&self) -> Vec<AnchorId> {
        let held = self.commands.iter().flat_map(|c| [c.prompt, c.output, c.end]);
        held.chain([self.state.pending_prompt()]).flatten().collect()
    }

    /// Returns the last working directory reported via shell integration, if any.
    pub fn last_cwd(&self) -> Option<&str> {
        self.last_cwd.as_deref()
    }

    /// Records a working directory reported via OSC 7. An empty one says the shell has none now. In
    /// [`MarksMode::Keyed`] it is ignored: an embedder starts programs where the shell says it is, so a file
    /// that a program prints must not choose the directory.
    ///
    /// Returns `Some(accepted_cwd)` iff the update was accepted and changed the working directory, empty when
    /// there is none any more.
    pub fn on_cwd(&mut self, cwd: &str) -> Option<String> {
        if matches!(self.state, ModeState::Keyed { .. }) {
            return None;
        }
        if cwd.is_empty() {
            return self.last_cwd.take().map(|_| String::new());
        }
        self.set_cwd(truncate_utf8(cwd, MAX_EVENT_STRING_BYTES))
    }

    fn set_cwd(&mut self, cwd: String) -> Option<String> {
        if cwd.is_empty() || self.last_cwd.as_ref() == Some(&cwd) {
            return None;
        }
        self.last_cwd = Some(cwd.clone());
        Some(cwd)
    }

    /// Handles a full terminal reset (RIS, `ESC c`).
    ///
    /// In [`MarksMode::Claimed`], clears `last_cwd` (returning `true` iff it was previously set),
    /// resets pending prompt state, and closes any unvouched running command. In
    /// [`MarksMode::Keyed`], vouched CWD and commands remain protected from hostile PTY resets.
    pub fn on_reset(&mut self, wall: WallMs, effects: &mut Vec<MarkEffect>) -> bool {
        let ModeState::Claimed { active_index, pending_prompt, pending_command, at_prompt } = &mut self.state else {
            return false;
        };
        *pending_prompt = None;
        *pending_command = None;
        *at_prompt = false;
        if let Some(idx) = active_index.take()
            && let Some(cmd) = self.commands.get_mut(idx)
            && matches!(cmd.record.outcome, CommandOutcome::Running)
        {
            cmd.record.outcome = CommandOutcome::Claimed(None);
            cmd.record.finished_ms = Some(wall.as_millis());
            effects.push(MarkEffect::CommandFinished(cmd.clone()));
        }
        self.last_cwd.take().is_some()
    }

    /// Feeds an `OSC 133;<payload>` sequence (always unvouched) that arrived with the cursor `at` a place.
    pub fn on_osc133(&mut self, payload: &str, at: Option<AnchorId>, now: WallMs, effects: &mut Vec<MarkEffect>) {
        self.handle_claimed_mark(payload, at, now, effects);
    }

    /// Feeds an `OSC 633;<payload>` sequence that arrived with the cursor `at` a place.
    ///
    /// Supported vouched forms in [`MarksMode::Keyed`]:
    /// - `V;A;<seq>;<32-hex-key>` — prompt start (`seq > last_seq`); a command still running ends with it,
    ///   as [`UnknownReason::Superseded`], so a shell reports a command's finish before its next prompt
    /// - `V;S;<seq>;<32-hex-key>;<command>` — command start (`seq > last_seq`)
    /// - `V;F;<seq>;<32-hex-key>;<status>;<cwd>` — command finish (`seq == active.id`)
    ///
    /// A `V` / `V;...` mark that fails validation increments [`Self::refused`] and is NEVER read as a claim.
    pub fn on_osc633(&mut self, payload: &str, at: Option<AnchorId>, now: WallMs, effects: &mut Vec<MarkEffect>) {
        if payload == "V" {
            self.refused = self.refused.saturating_add(1).min(MAX_WIRE_U64);
            return;
        }
        if let Some(after_v) = payload.strip_prefix("V;") {
            if !self.handle_vouched_mark(after_v, at, now, effects) {
                self.refused = self.refused.saturating_add(1).min(MAX_WIRE_U64);
            }
            return;
        }
        self.handle_claimed_mark(payload, at, now, effects);
    }

    /// Finalizes any currently running command when the session process exits.
    pub fn on_session_exit(&mut self, now: WallMs, effects: &mut Vec<MarkEffect>) {
        let mode = self.state.mode();
        let active = self.state.active_index();
        self.state = ModeState::new(mode);
        let Some(idx) = active else {
            return;
        };
        if let Some(cmd) = self.commands.get_mut(idx) {
            cmd.record.finished_ms = Some(now.as_millis());
            cmd.record.outcome = match mode {
                MarksMode::Keyed(_) => CommandOutcome::Unknown(UnknownReason::SessionEnded),
                MarksMode::Claimed => CommandOutcome::Claimed(None),
            };
            effects.push(MarkEffect::CommandFinished(cmd.clone()));
        }
    }

    fn handle_vouched_mark(
        &mut self,
        fields: &str,
        at: Option<AnchorId>,
        now: WallMs,
        effects: &mut Vec<MarkEffect>,
    ) -> bool {
        let ModeState::Keyed { key: expected, .. } = self.state else {
            return false;
        };
        let mut parts = fields.splitn(4, ';');
        let (Some(kind), Some(seq_str), Some(carried)) = (parts.next(), parts.next(), parts.next()) else {
            return false;
        };
        if carried.len() != 32 || !ct_eq_32(expected.as_bytes(), &to_32(carried.as_bytes())) {
            return false;
        }
        let Some(seq_nz) = parse_counted(seq_str).and_then(NonZeroU64::new) else {
            return false;
        };
        let seq = seq_nz.get();
        let rest = parts.next();

        match kind {
            "A" => {
                if rest.is_some() || seq <= self.last_seq {
                    return false;
                }
                self.last_seq = seq;
                let ModeState::Keyed { active, pending_prompt, at_prompt, .. } = &mut self.state else {
                    unreachable!()
                };
                *pending_prompt = at;
                *at_prompt = true;
                let running = active.take();
                self.supersede(running, at, now, effects);
                effects.push(MarkEffect::PromptArrived);
                true
            }
            "S" => {
                let Some(raw_cmd) = rest else {
                    return false;
                };
                if seq <= self.last_seq {
                    return false;
                }
                self.last_seq = seq;
                let (running, prompt) = match &mut self.state {
                    ModeState::Keyed { active, pending_prompt, at_prompt, .. } => {
                        *at_prompt = false;
                        (active.take(), pending_prompt.take())
                    }
                    ModeState::Claimed { .. } => unreachable!(),
                };
                self.supersede(running, at, now, effects);
                let id = self.alloc_id(Some(seq));
                let decoded = truncate_utf8(&unescape_osc633(raw_cmd), MAX_EVENT_STRING_BYTES);
                let command = (!decoded.is_empty()).then_some(decoded);
                let started = self.started(id, command, prompt, at, now);
                self.push_command(started.clone(), Some(seq_nz));
                effects.push(MarkEffect::CommandStarted(started));
                true
            }
            "F" => {
                let Some(rest_str) = rest else {
                    return false;
                };
                let Some((status_str, raw_cwd)) = rest_str.split_once(';') else {
                    return false;
                };
                let ModeState::Keyed { active, at_prompt, .. } = &mut self.state else { unreachable!() };
                let Some(cur_active) = *active else {
                    return false;
                };
                if cur_active.seq != seq_nz {
                    return false;
                }
                let outcome = if status_str.is_empty() {
                    CommandOutcome::Unknown(UnknownReason::NoStatus)
                } else {
                    let Some(code) = parse_exit_status(status_str) else {
                        return false;
                    };
                    CommandOutcome::Exited(VouchedExitCode::from_vouched(code))
                };

                let idx = cur_active.index;
                *active = None;
                *at_prompt = true;
                let new_cwd = if raw_cwd.is_empty() {
                    None
                } else {
                    let decoded = truncate_utf8(&unescape_osc633(raw_cwd), MAX_EVENT_STRING_BYTES);
                    (!decoded.is_empty()).then_some(decoded)
                };
                if let Some(cwd) = new_cwd.clone() {
                    effects.extend(self.set_cwd(cwd).map(MarkEffect::CwdChanged));
                }
                if let Some(cmd) = self.commands.get_mut(idx) {
                    cmd.record.finished_ms = Some(now.as_millis());
                    cmd.end = at;
                    cmd.record.outcome = outcome;
                    if let Some(cwd) = new_cwd {
                        cmd.record.cwd = Some(cwd);
                    }
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
                true
            }
            _ => false,
        }
    }

    /// Ends the keyed command that was `running` when the shell vouched for what only comes after it.
    fn supersede(
        &mut self,
        running: Option<ActiveVouched>,
        at: Option<AnchorId>,
        now: WallMs,
        effects: &mut Vec<MarkEffect>,
    ) {
        if let Some(running) = running
            && let Some(cmd) = self.commands.get_mut(running.index)
        {
            cmd.record.finished_ms = Some(now.as_millis());
            cmd.end = at;
            cmd.record.outcome = CommandOutcome::Unknown(UnknownReason::Superseded);
            effects.push(MarkEffect::CommandFinished(cmd.clone()));
        }
    }

    fn handle_claimed_mark(&mut self, payload: &str, at: Option<AnchorId>, now: WallMs, effects: &mut Vec<MarkEffect>) {
        // In keyed mode, completely ignore unvouched control marks so hostile PTY output cannot
        // spoof prompts, command boundaries, directories, or exit codes.
        if !matches!(self.state, ModeState::Claimed { .. }) {
            return;
        }

        let (kind, arg) = match payload.split_once(';') {
            Some((k, rest)) => (k, Some(rest)),
            None => (payload, None),
        };
        match kind {
            "A" => {
                let ModeState::Claimed { active_index, pending_prompt, pending_command, at_prompt } = &mut self.state
                else {
                    unreachable!()
                };
                let prev_idx = active_index.take();
                *pending_command = None;
                *pending_prompt = at;
                *at_prompt = true;
                if let Some(idx) = prev_idx
                    && let Some(cmd) = self.commands.get_mut(idx)
                {
                    cmd.record.finished_ms = Some(now.as_millis());
                    cmd.end = at;
                    cmd.record.outcome = CommandOutcome::Claimed(None);
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
            }
            "E" => {
                if let Some(cmd_text) = arg {
                    let trimmed = truncate_utf8(&unescape_osc633(cmd_text), MAX_EVENT_STRING_BYTES);
                    if !trimmed.is_empty()
                        && let ModeState::Claimed { active_index, pending_command, .. } = &mut self.state
                    {
                        // A shell may name a command just after its start mark. Text that comes while a named
                        // one runs is the next one's, from a shell that marks no ends.
                        match active_index.and_then(|idx| self.commands.get_mut(idx)) {
                            Some(running) if running.record.command.is_none() => {
                                running.record.command = Some(trimmed);
                                effects.push(MarkEffect::CommandStarted(running.clone()));
                            }
                            _ => *pending_command = Some(trimmed),
                        }
                    }
                }
            }
            "P" => {
                if let Some(props) = arg {
                    for prop in props.split(';') {
                        if let Some(cwd) = prop.strip_prefix("Cwd=") {
                            let decoded = truncate_utf8(&unescape_osc633(cwd), MAX_EVENT_STRING_BYTES);
                            effects.extend(self.set_cwd(decoded).map(MarkEffect::CwdChanged));
                        }
                    }
                }
            }
            "C" => {
                let (prev_idx, command, prompt) = match &mut self.state {
                    ModeState::Claimed { active_index, pending_prompt, pending_command, at_prompt } => {
                        *at_prompt = false;
                        (active_index.take(), pending_command.take(), pending_prompt.take())
                    }
                    ModeState::Keyed { .. } => unreachable!(),
                };
                if let Some(prev_idx) = prev_idx
                    && let Some(prev) = self.commands.get_mut(prev_idx)
                {
                    prev.record.finished_ms = Some(now.as_millis());
                    prev.end = at;
                    prev.record.outcome = CommandOutcome::Claimed(None);
                    effects.push(MarkEffect::CommandFinished(prev.clone()));
                }
                let id = self.alloc_id(None);
                let started = self.started(id, command, prompt, at, now);
                self.push_command(started.clone(), None);
                effects.push(MarkEffect::CommandStarted(started));
            }
            "D" => {
                let ModeState::Claimed { active_index, pending_command, at_prompt, .. } = &mut self.state else {
                    unreachable!()
                };
                let prev_idx = active_index.take();
                *pending_command = None;
                *at_prompt = true;
                let status_str = arg.map(|s| s.split(';').next().unwrap_or(s));
                let parsed_code = status_str.and_then(parse_exit_status);
                if let Some(idx) = prev_idx
                    && let Some(cmd) = self.commands.get_mut(idx)
                {
                    cmd.record.finished_ms = Some(now.as_millis());
                    cmd.end = at;
                    cmd.record.outcome = CommandOutcome::Claimed(parsed_code);
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
            }
            _ => {}
        }
    }

    fn started(
        &self,
        id: u64,
        command: Option<String>,
        prompt: Option<AnchorId>,
        output: Option<AnchorId>,
        now: WallMs,
    ) -> TrackedCommand {
        let record = CommandRecord {
            id,
            command,
            cwd: self.last_cwd.clone(),
            started_ms: Some(now.as_millis()),
            finished_ms: None,
            outcome: CommandOutcome::Running,
            prompt_line: None,
            output_line: None,
            end_line: None,
        };
        TrackedCommand { record, prompt, output, end: None }
    }

    fn push_command(&mut self, command: TrackedCommand, vouched_seq: Option<NonZeroU64>) {
        if self.commands.len() == MAX_COMMANDS {
            self.commands.pop_front();
        }
        self.commands.push_back(command);
        let index = self.commands.len() - 1;
        match &mut self.state {
            ModeState::Claimed { active_index, .. } => *active_index = Some(index),
            ModeState::Keyed { active, .. } => {
                *active = vouched_seq.map(|seq| ActiveVouched { index, seq });
            }
        }
    }
}

/// Turns every vouched exit ([`CommandOutcome::Exited`]) into the claim of the same code: what a
/// tracker in [`MarksMode::Claimed`], which nothing vouches for, may hold.
fn unvouch<'a>(commands: impl Iterator<Item = &'a mut CommandRecord>) {
    for cmd in commands {
        if let CommandOutcome::Exited(code) = cmd.outcome {
            cmd.outcome = CommandOutcome::Claimed(Some(code.code()));
        }
    }
}

/// Gives each command whose ID is `0`, `> MAX_WIRE_U64`, or an earlier command's a fresh ID in
/// `1..=MAX_WIRE_U64`, unused by any of them, so IDs are unique and wire-addressable as a live
/// tracker's are. The first valid command with an ID keeps it.
fn unique_command_ids(commands: &mut [CommandRecord]) {
    let mut taken: BTreeSet<u64> = commands.iter().map(|c| c.id).filter(|&id| id != 0 && id <= MAX_WIRE_U64).collect();
    let mut next = taken.last().copied().unwrap_or(0);
    let mut seen = BTreeSet::new();
    for cmd in commands {
        if cmd.id != 0 && cmd.id <= MAX_WIRE_U64 && seen.insert(cmd.id) {
            continue;
        }
        loop {
            next = next_command_id(next);
            if taken.insert(next) {
                break;
            }
        }
        cmd.id = next;
    }
}

/// The command id after `id`, within the wire's `1..=MAX_WIRE_U64` (wrapping to 1).
///
/// A command id is sent to every view, so it never leaves the range a TypeScript peer decodes.
fn next_command_id(id: u64) -> u64 {
    if id >= MAX_WIRE_U64 { 1 } else { id + 1 }
}

/// Strictly positive canonical decimal sequence number (`1..=MAX_WIRE_U64`, no leading zero, no sign).
///
/// A vouched sequence number becomes a command id on the wire, so one above [`MAX_WIRE_U64`] is
/// refused here rather than sent to a view that cannot decode it.
fn parse_counted(text: &str) -> Option<u64> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.parse::<u64>().ok().filter(|&n| n <= MAX_WIRE_U64)
}

/// Strict decimal exit status (optional leading `-`, ASCII digits only).
fn parse_exit_status(text: &str) -> Option<i32> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn to_32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes[..32]);
    out
}

/// Percent-decodes `%XX` escapes in OSC 633 fields (matching v1 `master:src/markers.rs`), leaving
/// stray `%` and all backslashes verbatim so Windows paths (`\\server\share`, `C:\temp\x41`) are
/// never mangled.
fn unescape_osc633(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%'
            && let Some(&[hi_b, lo_b]) = bytes.get(index + 1..index + 3)
            && let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b))
        {
            out.push((hi << 4) + lo);
            index += 3;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The place at the start of line `line`, as [`on_line`] reads it back.
    fn at(line: u64) -> Option<AnchorId> {
        Some(AnchorId(line))
    }

    fn on_line(anchor: AnchorId) -> Option<AnchorPos> {
        Some(AnchorPos { line: anchor.0, col: 0 })
    }

    #[test]
    fn unkeyed_d_and_session_exit_clear_stale_pending_command() {
        let mut tracker = MarksTracker::new(MarksMode::Claimed);
        let mut fx = Vec::new();
        tracker.on_osc633("E;stale-cmd", at(0), WallMs::from_millis(1), &mut fx);
        tracker.on_osc633("D;0", at(0), WallMs::from_millis(2), &mut fx);
        fx.clear();
        tracker.on_osc633("C", at(1), WallMs::from_millis(3), &mut fx);
        assert!(
            matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)] if c.record.command.is_none()),
            "unkeyed D must clear pending_command before next C: {fx:?}"
        );

        tracker.on_osc633("D;0", at(2), WallMs::from_millis(4), &mut fx);
        tracker.on_osc633("E;before-exit", at(2), WallMs::from_millis(4), &mut fx);
        tracker.on_session_exit(WallMs::from_millis(5), &mut fx);
        fx.clear();
        tracker.on_osc633("C", at(3), WallMs::from_millis(6), &mut fx);
        assert!(
            matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)] if c.record.command.is_none()),
            "on_session_exit must clear pending_command: {fx:?}"
        );
    }

    /// A shell may send a command's text just after its start: the running command takes it, once.
    #[test]
    fn command_text_after_the_start_mark_names_the_running_command() {
        let mut t = MarksTracker::new(MarksMode::Claimed);
        let mut fx = Vec::new();
        t.on_osc633("C", at(1), WallMs::from_millis(1), &mut fx);
        fx.clear();
        t.on_osc633("E;", at(1), WallMs::from_millis(2), &mut fx);
        assert!(fx.is_empty(), "an empty line names nothing: {fx:?}");
        t.on_osc633("E;make%20all", at(1), WallMs::from_millis(2), &mut fx);
        assert!(
            matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)]
                if c.record.id == 1 && c.record.command.as_deref() == Some("make all")
                    && c.record.outcome == CommandOutcome::Running),
            "clients are told the running command's text: {fx:?}"
        );

        // Text that comes while a named command runs belongs to the next one
        fx.clear();
        t.on_osc633("E;ls", at(2), WallMs::from_millis(3), &mut fx);
        assert!(fx.is_empty(), "{fx:?}");
        t.on_osc633("C", at(3), WallMs::from_millis(4), &mut fx);
        let commands: Vec<_> = t.commands(on_line).into_iter().map(|c| c.command).collect();
        assert_eq!(commands, [Some("make all".into()), Some("ls".into())]);
    }

    fn keyed_mark(kind: &str, seq: u64, rest: &str) -> String {
        alloc::format!("V;{kind};{seq};{KEY}{rest}")
    }

    /// Only the shell can vouch for a prompt, and it draws one only after the command it ran is over. How
    /// that ended nothing vouches for.
    #[test]
    fn a_vouched_prompt_ends_the_command_still_running() {
        let mut t = MarksTracker::new(MarksMode::Keyed(MarksKey::parse(KEY.as_bytes()).unwrap()));
        let mut fx = Vec::new();
        t.on_osc633(&keyed_mark("S", 5, ";exec zsh"), at(1), WallMs::from_millis(1), &mut fx);
        fx.clear();

        // A replayed prompt, one with another key and an unkeyed one end nothing
        t.on_osc633(&keyed_mark("A", 5, ""), at(2), WallMs::from_millis(2), &mut fx);
        t.on_osc633("V;A;6;fedcba9876543210fedcba9876543210", at(2), WallMs::from_millis(2), &mut fx);
        t.on_osc633("A", at(2), WallMs::from_millis(2), &mut fx);
        assert!(fx.is_empty(), "{fx:?}");
        assert!(!t.is_idle());
        assert_eq!((t.active_vouched_seq(), t.refused()), (Some(5), 2));

        t.on_osc633(&keyed_mark("A", 6, ""), at(7), WallMs::from_millis(9), &mut fx);
        let [MarkEffect::CommandFinished(ended), MarkEffect::PromptArrived] = fx.as_slice() else {
            panic!("the command ends before the prompt arrives: {fx:?}")
        };
        assert_eq!(ended.record.outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
        assert_eq!((ended.record.id, ended.record.finished_ms, ended.end), (5, Some(9), at(7)));
        assert!(t.is_idle());

        // Its own finish comes too late to vouch for an exit, and the next command starts at this prompt
        fx.clear();
        t.on_osc633(&keyed_mark("F", 5, ";0;/tmp"), at(7), WallMs::from_millis(10), &mut fx);
        assert!(fx.is_empty(), "{fx:?}");
        assert_eq!(t.refused(), 3);
        t.on_osc633(&keyed_mark("S", 7, ";ls"), at(8), WallMs::from_millis(11), &mut fx);
        assert!(matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)] if c.prompt == at(7)), "{fx:?}");
    }

    /// An embedder starts programs where the shell says it is, so only what the shell vouched for counts: a file
    /// printed with `cat` can claim any directory.
    #[test]
    fn a_keyed_session_takes_its_directory_only_from_a_vouched_finish() {
        let mut t = MarksTracker::new(MarksMode::Keyed(MarksKey::parse(KEY.as_bytes()).unwrap()));
        let mut fx = Vec::new();
        let mut claim = |t: &mut MarksTracker| {
            t.on_osc633("P;Cwd=/forged", at(0), WallMs::from_millis(1), &mut fx);
            assert_eq!((t.on_cwd("/forged"), t.on_cwd("")), (None, None));
            assert!(!t.on_reset(WallMs::from_millis(1), &mut fx));
            assert!(core::mem::take(&mut fx).is_empty());
        };
        claim(&mut t);
        assert_eq!(t.last_cwd(), None);

        let mut fx = Vec::new();
        t.on_osc633(&keyed_mark("S", 1, ";ls"), at(1), WallMs::from_millis(2), &mut fx);
        claim(&mut t);
        fx.clear();
        t.on_osc633(&keyed_mark("F", 1, ";0;/repo"), at(2), WallMs::from_millis(3), &mut fx);
        assert_eq!(fx[0], MarkEffect::CwdChanged("/repo".into()));
        claim(&mut t);
        assert_eq!(t.last_cwd(), Some("/repo"));
        t.on_osc633(&keyed_mark("S", 2, ";cat log"), at(3), WallMs::from_millis(4), &mut fx);
        assert_eq!(t.find_command(2).unwrap().record.cwd.as_deref(), Some("/repo"));
    }

    fn record(id: u64, outcome: CommandOutcome) -> CommandRecord {
        CommandRecord {
            id,
            command: None,
            cwd: None,
            started_ms: Some(1),
            finished_ms: Some(2),
            outcome,
            prompt_line: None,
            output_line: None,
            end_line: None,
        }
    }

    fn ids_and_outcomes(t: &MarksTracker) -> Vec<(u64, CommandOutcome)> {
        t.commands(on_line).into_iter().map(|c| (c.id, c.outcome)).collect()
    }

    /// Audit (keyframe trust): a keyframe comes from a client-chosen directory, so a restored
    /// tracker holds only what a live one could: unkeyed, nothing is vouched for; keyed, what the
    /// recording's key vouched for stays; and no two commands share an ID, whatever the keyframe says.
    #[test]
    fn audit_restore_from_keyframe_vouches_for_nothing_unkeyed_and_keeps_ids_unique() {
        let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
        let exited = CommandOutcome::Exited(VouchedExitCode::from_vouched(3));
        let claimed = CommandOutcome::Claimed(Some(3));
        let unknown = CommandOutcome::Unknown(UnknownReason::NoStatus);
        let keyframe = vec![
            record(5, exited),
            record(5, CommandOutcome::Claimed(Some(1))),
            record(0, CommandOutcome::Claimed(None)),
            record(7, exited),
            record(5, unknown),
        ];

        let mut t = MarksTracker::new(MarksMode::Claimed);
        t.restore_from_keyframe(MarksMode::Claimed, 0, None, 0, None, keyframe.clone());
        assert_eq!(
            ids_and_outcomes(&t),
            vec![
                (5, claimed),
                (8, CommandOutcome::Claimed(Some(1))),
                (9, CommandOutcome::Claimed(None)),
                (7, claimed),
                (10, unknown),
            ]
        );
        let mut fx = Vec::new();
        t.on_osc133("C", at(0), WallMs::from_millis(3), &mut fx);
        assert!(matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)] if c.record.id == 11), "{fx:?}");

        // Keyed: what the recording's key vouched for stays vouched, and IDs are still unique.
        let mut t = MarksTracker::new(MarksMode::Keyed(key));
        t.restore_from_keyframe(MarksMode::Keyed(key), 9, None, 0, None, keyframe);
        let restored = ids_and_outcomes(&t);
        assert_eq!(restored.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![5, 8, 9, 7, 10]);
        assert_eq!((restored[0].1, restored[3].1), (exited, exited));

        // A replayed `Marks` record without a key, and a live shell without one, vouch for nothing.
        t.apply_wal_marks(Some(key), 9);
        assert_eq!(ids_and_outcomes(&t)[0].1, exited);
        t.apply_wal_marks(None, 9);
        assert_eq!((ids_and_outcomes(&t)[0].1, ids_and_outcomes(&t)[3].1), (claimed, claimed));
        let mut t = MarksTracker::new(MarksMode::Keyed(key));
        t.restore_from_keyframe(MarksMode::Keyed(key), 9, None, 0, None, vec![record(4, exited)]);
        t.prepare_for_live_after_restore(MarksMode::Keyed(key), WallMs::from_millis(5));
        assert_eq!(ids_and_outcomes(&t), vec![(4, exited)]);
        t.prepare_for_live_after_restore(MarksMode::Claimed, WallMs::from_millis(5));
        assert_eq!(ids_and_outcomes(&t), vec![(4, claimed)]);

        // IDs above `MAX_WIRE_U64` are reassigned into `1..=MAX_WIRE_U64`, wrapping past
        // `MAX_WIRE_U64` without colliding with `0` or existing IDs.
        let mut t = MarksTracker::new(MarksMode::Claimed);
        let top = vec![
            record(MAX_WIRE_U64, unknown),
            record(1, unknown),
            record(u64::MAX, unknown),
            record(MAX_WIRE_U64, unknown),
        ];
        t.restore_from_keyframe(MarksMode::Claimed, u64::MAX, None, 0, None, top);
        assert_eq!(t.commands(on_line).iter().map(|c| c.id).collect::<Vec<_>>(), vec![MAX_WIRE_U64, 1, 2, 3]);
        assert_eq!(t.last_seq(), MAX_WIRE_U64);
    }

    /// `2^53 - 1`, the largest u64 a TypeScript peer decodes. Spelled out so this test does not
    /// lean on the constant the fix adds.
    const WIRE_MAX: u64 = (1 << 53) - 1;
    const KEY: &str = "0123456789abcdef0123456789abcdef";

    fn round_trips(rec: &CommandRecord) -> bool {
        use apack_proto::codec::Writer;
        use apack_proto::messages::BrokerMsg;
        let msg = BrokerMsg::CommandStarted(alloc::boxed::Box::new(rec.clone()));
        let mut w = Writer::new();
        msg.encode(&mut w);
        BrokerMsg::decode(msg.msg_type(), w.as_slice()).as_ref() == Ok(&msg)
    }

    /// The audit's trace: a process holding the marks key prints a sequence number above 2^53; it
    /// became a command id the view could not decode, and the view closed the whole connection.
    #[test]
    fn audit15_vouched_seq_above_wire_u64_is_refused() {
        let mut t = MarksTracker::new(MarksMode::Keyed(MarksKey::parse(KEY.as_bytes()).unwrap()));
        let mut fx = Vec::new();
        t.on_osc633(&alloc::format!("V;S;9007199254740993;{KEY};ls"), at(0), WallMs::from_millis(1), &mut fx);
        assert!(fx.is_empty(), "a sequence number a peer cannot decode must not start a command: {fx:?}");
        assert_eq!(t.refused(), 1);

        t.on_osc633(&alloc::format!("V;S;{WIRE_MAX};{KEY};ls"), at(0), WallMs::from_millis(2), &mut fx);
        let [MarkEffect::CommandStarted(TrackedCommand { record: rec, .. })] = fx.as_slice() else {
            panic!("the largest wire u64 is a valid sequence number: {fx:?}")
        };
        assert_eq!(rec.id, WIRE_MAX);
        assert!(round_trips(rec), "{rec:?}");
    }

    /// Ids allocated after a restore whose history already holds the largest id stay decodable.
    #[test]
    fn audit15_command_ids_stay_within_wire_u64_after_restore() {
        let record = |id| CommandRecord {
            id,
            command: None,
            cwd: None,
            started_ms: Some(1),
            finished_ms: Some(2),
            outcome: CommandOutcome::Claimed(Some(0)),
            prompt_line: None,
            output_line: None,
            end_line: None,
        };
        for mode in [MarksMode::Claimed, MarksMode::Keyed(MarksKey::parse(KEY.as_bytes()).unwrap())] {
            let mut t = MarksTracker::new(mode);
            t.restore_from_keyframe(mode, WIRE_MAX, None, 0, None, alloc::vec![record(WIRE_MAX), record(1)]);
            let mut fx = Vec::new();
            t.on_osc633("C", at(0), WallMs::from_millis(3), &mut fx);
            t.on_osc633("D;0", at(1), WallMs::from_millis(4), &mut fx);
            t.on_osc633("C", at(2), WallMs::from_millis(5), &mut fx);
            let started: Vec<_> = fx
                .iter()
                .filter_map(|e| match e {
                    MarkEffect::CommandStarted(started) => Some(&started.record),
                    _ => None,
                })
                .collect();
            if mode == MarksMode::Claimed {
                assert_eq!(started.len(), 2, "{fx:?}");
            }
            for rec in started {
                assert!(rec.id >= 1 && rec.id <= WIRE_MAX, "{mode:?}: {rec:?}");
                assert!(rec.id != WIRE_MAX && rec.id != 1, "ids stay unique in the ring: {rec:?}");
                assert!(round_trips(rec), "{rec:?}");
            }
        }
    }

    /// A timestamp from a recording is not trusted to fit either: a record stamped `u64::MAX`
    /// still yields a command a peer can decode.
    #[test]
    fn audit15_timestamps_stay_within_wire_u64() {
        let mut t = MarksTracker::new(MarksMode::Claimed);
        let mut fx = Vec::new();
        t.on_osc633("C", at(0), WallMs::from_millis(u64::MAX), &mut fx);
        let [MarkEffect::CommandStarted(TrackedCommand { record: rec, .. })] = fx.as_slice() else { panic!("{fx:?}") };
        assert_eq!(rec.started_ms, Some(WIRE_MAX));
        assert!(round_trips(rec), "{rec:?}");
    }

    /// A WAL marks checkpoint moves command ids past its sequence number, and never past the wire's range.
    #[test]
    fn wal_marks_checkpoint_moves_ids_past_its_sequence_within_the_wire() {
        for (last_seq, expected) in [(10, 11), (WIRE_MAX - 1, WIRE_MAX), (WIRE_MAX, 1)] {
            let mut t = MarksTracker::new(MarksMode::Claimed);
            t.apply_wal_marks(None, last_seq);
            let mut fx = Vec::new();
            t.on_osc633("C", at(0), WallMs::from_millis(1), &mut fx);
            let [MarkEffect::CommandStarted(TrackedCommand { record: rec, .. })] = fx.as_slice() else {
                panic!("{fx:?}")
            };
            assert_eq!(rec.id, expected, "after a checkpoint at {last_seq}");
            assert!(round_trips(rec), "{rec:?}");
        }
    }

    #[test]
    fn audit10_marks_wal_transition_clears_vouched_seq_and_keyframe_truncates_strings() {
        let k1 = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
        let k2 = MarksKey::parse(b"fedcba9876543210fedcba9876543210").unwrap();
        let mut fx = Vec::new();

        // 1. Keyed(K1) -> Claimed -> unvouched E+C -> Keyed(K2) -> V;F;5;K2;0;/tmp must NOT vouch forged cmd!
        let mut t = MarksTracker::new(MarksMode::Keyed(k1));
        t.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", at(0), WallMs::from_millis(1), &mut fx);
        assert_eq!(t.active_vouched_seq(), Some(5));
        t.apply_wal_marks(None, 5);
        assert_eq!(t.active_vouched_seq(), None, "Keyed -> Claimed must clear active_vouched_seq");
        t.on_osc133("E;forged_cmd", at(1), WallMs::from_millis(2), &mut fx);
        t.on_osc133("C", at(1), WallMs::from_millis(3), &mut fx);
        t.apply_wal_marks(Some(k2), 5);
        t.on_osc633("V;F;5;fedcba9876543210fedcba9876543210;0;/tmp", at(2), WallMs::from_millis(4), &mut fx);
        let forged = t.commands(on_line).into_iter().find(|c| c.command.as_deref() == Some("forged_cmd")).unwrap();
        assert!(
            !matches!(forged.outcome, CommandOutcome::Exited(_)),
            "unvouched command must never become Exited across mode switch: {forged:?}"
        );

        // 1b. Claimed -> Keyed transition finalizes any running claimed command, clears `at_prompt`,
        //     `pending_prompt_line`, and unvouched `last_cwd`, so `V;A` works cleanly and unvouched
        //     CWD / prompt line never leak onto the first vouched command!
        let mut t_idle = MarksTracker::new(MarksMode::Claimed);
        t_idle.on_cwd("/evil");
        t_idle.on_osc133("A", at(5), WallMs::from_millis(1), &mut fx);
        assert!(t_idle.is_idle());
        t_idle.on_osc133("C", at(6), WallMs::from_millis(2), &mut fx);
        t_idle.apply_wal_marks(Some(k2), 0);
        assert!(!t_idle.is_idle(), "Claimed -> Keyed transition must clear unvouched at_prompt");
        assert_eq!(t_idle.last_cwd(), None, "Claimed -> Keyed transition must clear unvouched last_cwd");
        assert_eq!(
            t_idle.commands(on_line)[0].outcome,
            CommandOutcome::Claimed(None),
            "Claimed -> Keyed transition must finalize outgoing Running claimed command"
        );
        fx.clear();
        t_idle.on_osc633("V;A;1;fedcba9876543210fedcba9876543210", at(8), WallMs::from_millis(3), &mut fx);
        assert!(t_idle.is_idle(), "V;A after Claimed -> Keyed must not be wedged by stale active_index");
        assert!(fx.contains(&MarkEffect::PromptArrived));
        fx.clear();
        t_idle.on_osc633("V;S;2;fedcba9876543210fedcba9876543210;ls", at(9), WallMs::from_millis(4), &mut fx);
        assert_eq!(t_idle.commands(on_line)[1].prompt_line, Some(8));
        assert_eq!(t_idle.commands(on_line)[1].cwd, None, "Claimed -> Keyed must not stamp unvouched CWD");

        // 1c. Claimed(at_prompt=true, no active cmd) -> Keyed clears at_prompt & pending_prompt_line.
        let mut t_prompt = MarksTracker::new(MarksMode::Claimed);
        t_prompt.on_osc133("A", at(5), WallMs::from_millis(1), &mut fx);
        t_prompt.apply_wal_marks(Some(k2), 0);
        assert!(!t_prompt.is_idle());
        t_prompt.on_osc633("V;S;1;fedcba9876543210fedcba9876543210;ls", at(9), WallMs::from_millis(2), &mut fx);
        assert_eq!(t_prompt.commands(on_line)[0].prompt_line, None);

        // 2. Direct Keyed(K1) -> Keyed(K2) key rotation finalizes active command as Superseded,
        //    clears active_vouched_seq, and unblocks V;A under K2.
        let mut t2 = MarksTracker::new(MarksMode::Keyed(k1));
        t2.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", at(0), WallMs::from_millis(1), &mut fx);
        t2.apply_wal_marks(Some(k2), 5);
        assert_eq!(t2.active_vouched_seq(), None, "key rotation must clear active_vouched_seq");
        assert_eq!(t2.commands(on_line)[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
        t2.on_osc633("V;F;5;fedcba9876543210fedcba9876543210;0;/tmp", at(1), WallMs::from_millis(2), &mut fx);
        assert_eq!(t2.commands(on_line)[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
        fx.clear();
        t2.on_osc633("V;A;6;fedcba9876543210fedcba9876543210", at(2), WallMs::from_millis(3), &mut fx);
        assert!(t2.is_idle(), "V;A after key rotation must succeed");

        // 2b. restore_from_keyframe clamps refused to MAX_WIRE_U64 and on_osc633 saturates.
        let mut t_ref = MarksTracker::new(MarksMode::Claimed);
        t_ref.restore_from_keyframe(MarksMode::Claimed, 0, None, u64::MAX, Some(String::new()), Vec::new());
        assert_eq!(t_ref.refused(), MAX_WIRE_U64);
        assert_eq!(t_ref.last_cwd(), None, "empty last_cwd in keyframe must normalize to None");
        t_ref.on_osc633("V", at(0), WallMs::from_millis(1), &mut fx);
        t_ref.on_osc633("V;bad", at(0), WallMs::from_millis(2), &mut fx);
        assert_eq!(t_ref.refused(), MAX_WIRE_U64);

        // 3. Same-key checkpoint preserves active_vouched_seq so a legitimate in-flight V;F still vouches,
        //    and prepare_for_live_after_restore preserves last_cwd when staying in the same Keyed mode.
        let mut t3 = MarksTracker::new(MarksMode::Keyed(k1));
        t3.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", at(0), WallMs::from_millis(1), &mut fx);
        t3.apply_wal_marks(Some(k1), 5);
        assert_eq!(t3.active_vouched_seq(), Some(5), "same-key checkpoint preserves active_vouched_seq");
        t3.on_osc633("V;F;5;0123456789abcdef0123456789abcdef;0;/repo", at(1), WallMs::from_millis(2), &mut fx);
        assert_eq!(t3.commands(on_line)[0].outcome, CommandOutcome::Exited(VouchedExitCode::from_vouched(0)));
        assert_eq!(t3.last_cwd(), Some("/repo"));
        t3.prepare_for_live_after_restore(MarksMode::Keyed(k1), WallMs::from_millis(3));
        assert_eq!(t3.last_cwd(), Some("/repo"), "same-key live resume preserves last_cwd");

        // 3b. A prompt's place is an anchor, so a command begun after the text moved still has its prompt,
        //     on whatever line the engine finds it now; one the engine finds nowhere has no line.
        let mut t_moved = MarksTracker::new(MarksMode::Claimed);
        t_moved.on_osc133("A", at(10), WallMs::from_millis(1), &mut fx);
        t_moved.on_osc133("C", at(2), WallMs::from_millis(2), &mut fx);
        let moved = t_moved.commands(|a| (a.0 == 10).then_some(AnchorPos { line: 7, col: 3 }));
        assert_eq!((moved[0].prompt_line, moved[0].output_line, moved[0].end_line), (Some(7), None, None));

        // 4. Audit-10 #7 & PR #145 R2 M1/M2: restore_from_keyframe truncates oversized command/cwd/last_cwd,
        //    never resurrects Claimed cwd when `last_cwd` is None, and finalizes orphaned Keyed Running records.
        let huge_cmd = "A".repeat(MAX_EVENT_STRING_BYTES + 2048);
        let huge_cwd = alloc::format!("/{}", "b".repeat(MAX_EVENT_STRING_BYTES + 2048));
        let mut t4 = MarksTracker::new(MarksMode::Claimed);
        t4.restore_from_keyframe(
            MarksMode::Claimed,
            2,
            None,
            0,
            Some(huge_cwd.clone()),
            alloc::vec![
                CommandRecord {
                    id: 1,
                    command: Some(huge_cmd),
                    cwd: Some(huge_cwd),
                    started_ms: Some(1),
                    finished_ms: Some(2),
                    outcome: CommandOutcome::Claimed(Some(0)),
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
                CommandRecord {
                    id: 2,
                    command: Some(String::new()),
                    cwd: Some(String::new()),
                    started_ms: Some(3),
                    finished_ms: Some(4),
                    outcome: CommandOutcome::Claimed(Some(0)),
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
            ],
        );
        let cmds = t4.commands(on_line);
        assert_eq!(cmds[0].command.as_deref().map(str::len), Some(MAX_EVENT_STRING_BYTES));
        assert_eq!(cmds[0].cwd.as_deref().map(str::len), Some(MAX_EVENT_STRING_BYTES));
        assert_eq!(cmds[1].command, None, "empty command must normalize to None");
        assert_eq!(cmds[1].cwd, None, "empty cwd must normalize to None");
        assert_eq!(t4.last_cwd().map(str::len), Some(MAX_EVENT_STRING_BYTES));

        let mut t_keyed_orphan = MarksTracker::new(MarksMode::Claimed);
        t_keyed_orphan.restore_from_keyframe(
            MarksMode::Keyed(k1),
            5,
            None,
            0,
            None,
            alloc::vec![
                CommandRecord {
                    id: 1,
                    command: Some(String::from("claimed")),
                    cwd: Some(String::from("/evil")),
                    started_ms: Some(1),
                    finished_ms: Some(2),
                    outcome: CommandOutcome::Claimed(Some(0)),
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
                CommandRecord {
                    id: 2,
                    command: Some(String::from("orphan")),
                    cwd: None,
                    started_ms: Some(3),
                    finished_ms: None,
                    outcome: CommandOutcome::Running,
                    prompt_line: None,
                    output_line: None,
                    end_line: None,
                },
            ],
        );
        assert_eq!(t_keyed_orphan.last_cwd(), None, "Keyed restore with last_cwd=None must not resurrect /evil");
        assert_eq!(
            t_keyed_orphan.commands(on_line)[1].outcome,
            CommandOutcome::Unknown(UnknownReason::Superseded),
            "Running Keyed command without valid active_vouched_seq must be finalized"
        );
        fx.clear();
        t_keyed_orphan.on_osc633("V;A;6;0123456789abcdef0123456789abcdef", at(0), WallMs::from_millis(4), &mut fx);
        assert!(t_keyed_orphan.is_idle(), "V;A after orphaned Keyed Running restore must reach idle");
    }

    /// The engine is asked to keep exactly what a command or the waiting prompt still names, which is
    /// never more than [`MAX_ANCHORS`], whatever a program prints.
    #[test]
    fn anchors_are_those_of_the_commands_kept_and_the_waiting_prompt() {
        use crate::vt::MAX_ANCHORS;
        let mut t = MarksTracker::new(MarksMode::Claimed);
        let mut fx = Vec::new();
        assert!(t.anchors().is_empty());
        t.on_osc133("A", at(1), WallMs::from_millis(1), &mut fx);
        assert_eq!(t.anchors(), [AnchorId(1)]);
        t.on_osc133("A", at(2), WallMs::from_millis(1), &mut fx);
        assert_eq!(t.anchors(), [AnchorId(2)], "the prompt it replaced is let go");
        t.on_osc133("C", at(3), WallMs::from_millis(1), &mut fx);
        t.on_osc133("D;0", at(4), WallMs::from_millis(1), &mut fx);
        t.on_osc133("P;Cwd=/x", at(5), WallMs::from_millis(1), &mut fx);
        assert_eq!(t.anchors(), [AnchorId(2), AnchorId(3), AnchorId(4)]);

        for n in 0..2 * MAX_COMMANDS as u64 {
            t.on_osc133("A", at(10 + 3 * n), WallMs::from_millis(2), &mut fx);
            t.on_osc133("C", at(11 + 3 * n), WallMs::from_millis(2), &mut fx);
            t.on_osc133("D", at(12 + 3 * n), WallMs::from_millis(2), &mut fx);
        }
        t.on_osc133("A", at(9_999), WallMs::from_millis(3), &mut fx);
        let held = t.anchors();
        assert_eq!(held.len(), MAX_ANCHORS);
        assert_eq!(held[0], AnchorId(10 + 3 * MAX_COMMANDS as u64), "the commands let go keep nothing");
        assert_eq!(held.last(), Some(&AnchorId(9_999)));

        // A mark the engine could not keep a place for still tells of the command.
        let mut t = MarksTracker::new(MarksMode::Claimed);
        t.on_osc133("C", None, WallMs::from_millis(1), &mut fx);
        assert!(t.anchors().is_empty());
        assert_eq!(t.commands(on_line)[0].output_line, None);
    }
}
