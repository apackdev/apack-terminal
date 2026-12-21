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
use crate::{MAX_EVENT_STRING_BYTES, truncate_utf8};

/// Shell integration trust model for a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarksMode {
    /// Unkeyed session: all `OSC 133` / `OSC 633` marks are untrusted [`CommandOutcome::Claimed`].
    Claimed,
    /// Keyed session: only marks verified against [`MarksKey`] + monotonic sequence produce [`CommandOutcome::Exited`].
    Keyed(MarksKey),
}

/// Side effect emitted when a shell marker advances session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MarkEffect {
    /// A new shell command started execution.
    CommandStarted(CommandRecord),
    /// A shell command finished (vouched, unknown, or claimed).
    CommandFinished(CommandRecord),
    /// Shell returned to an idle prompt (in keyed mode, emitted ONLY on vouched marks).
    PromptArrived,
    /// Shell reported a working directory update (`OSC 633;P;Cwd=...` or vouched `633;V;F`).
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
        pending_prompt_line: Option<u64>,
        pending_command: Option<String>,
        at_prompt: bool,
    },
    Keyed {
        key: MarksKey,
        active: Option<ActiveVouched>,
        pending_prompt_line: Option<u64>,
        at_prompt: bool,
    },
}

impl ModeState {
    fn new(mode: MarksMode) -> Self {
        match mode {
            MarksMode::Claimed => {
                Self::Claimed { active_index: None, pending_prompt_line: None, pending_command: None, at_prompt: false }
            }
            MarksMode::Keyed(key) => Self::Keyed { key, active: None, pending_prompt_line: None, at_prompt: false },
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

    fn clear_prompt_line(&mut self) {
        match self {
            Self::Claimed { pending_prompt_line, .. } | Self::Keyed { pending_prompt_line, .. } => {
                *pending_prompt_line = None;
            }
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
    commands: VecDeque<CommandRecord>,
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
                cmd.finished_ms = Some(ms);
            }
            cmd.outcome = match outgoing_mode {
                MarksMode::Keyed(_) => CommandOutcome::Unknown(finalize_keyed),
                MarksMode::Claimed => CommandOutcome::Claimed(None),
            };
        }
        self.state = ModeState::new(next_mode);
        match next_mode {
            MarksMode::Claimed => unvouch(self.commands.make_contiguous()),
            MarksMode::Keyed(_) if next_mode != outgoing_mode => self.last_cwd = None,
            MarksMode::Keyed(_) => {}
        }
    }

    /// Restores tracker state transactionally from a WAL [`KeyframeV2`](apack_wal) snapshot.
    ///
    /// Historical line coordinates are invalidated unconditionally because a restored VT begins a
    /// fresh line-numbering space rather than inheriting the live session's evicted-line offset.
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
            unvouch(&mut commands);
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
                pending_prompt_line: None,
                pending_command: None,
                at_prompt: false,
            },
            MarksMode::Keyed(key) => {
                ModeState::Keyed { key, active: keyed_active, pending_prompt_line: None, at_prompt: false }
            }
        };
        self.last_seq = last_seq;
        self.refused = refused.min(MAX_WIRE_U64);
        self.next_id = next_command_id(max_cmd_id.max(last_seq));
        self.commands = commands.into();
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
        while self.commands.iter().any(|c| c.id == candidate) {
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

    /// Returns a snapshot of the bounded command ring (`<= MAX_COMMANDS`).
    pub fn commands(&self) -> Vec<CommandRecord> {
        self.commands.iter().cloned().collect()
    }

    /// Finds a command record by ID without cloning the ring.
    pub fn find_command(&self, id: u64) -> Option<&CommandRecord> {
        self.commands.iter().find(|c| c.id == id)
    }

    /// Returns the last working directory reported via shell integration, if any.
    pub fn last_cwd(&self) -> Option<&str> {
        self.last_cwd.as_deref()
    }

    /// Records a working directory reported via OSC 7 (honoured in [`MarksMode::Claimed`] only).
    ///
    /// Returns `Some(accepted_cwd)` iff the update was accepted and changed the working directory.
    pub fn on_cwd(&mut self, cwd: &str) -> Option<String> {
        if matches!(self.state, ModeState::Claimed { .. }) && !cwd.is_empty() {
            let accepted = truncate_utf8(cwd, MAX_EVENT_STRING_BYTES);
            if self.last_cwd.as_deref() == Some(accepted.as_str()) {
                return None;
            }
            self.last_cwd = Some(accepted.clone());
            Some(accepted)
        } else {
            None
        }
    }

    /// Handles a full terminal reset (RIS, `ESC c`).
    ///
    /// In [`MarksMode::Claimed`], clears `last_cwd` (returning `true` iff it was previously set),
    /// resets pending prompt state, and closes any unvouched running command. In
    /// [`MarksMode::Keyed`], vouched CWD and commands remain protected from hostile PTY resets.
    pub fn on_reset(&mut self, wall: WallMs, effects: &mut Vec<MarkEffect>) -> bool {
        let ModeState::Claimed { active_index, pending_prompt_line, pending_command, at_prompt } = &mut self.state
        else {
            return false;
        };
        *pending_prompt_line = None;
        *pending_command = None;
        *at_prompt = false;
        if let Some(idx) = active_index.take()
            && let Some(cmd) = self.commands.get_mut(idx)
            && matches!(cmd.outcome, CommandOutcome::Running)
        {
            cmd.outcome = CommandOutcome::Claimed(None);
            cmd.finished_ms = Some(wall.as_millis());
            effects.push(MarkEffect::CommandFinished(cmd.clone()));
        }
        self.last_cwd.take().is_some()
    }

    /// Invalidates line coordinates across all stored commands when the screen epoch changes (reflow/alt-screen).
    pub fn on_epoch_change(&mut self) {
        self.state.clear_prompt_line();
        for cmd in &mut self.commands {
            cmd.prompt_line = None;
            cmd.output_line = None;
            cmd.end_line = None;
        }
    }

    /// Feeds an `OSC 133;<payload>` sequence (always unvouched).
    pub fn on_osc133(&mut self, payload: &str, cursor_line: u64, now: WallMs, effects: &mut Vec<MarkEffect>) {
        self.handle_claimed_mark(payload, cursor_line, now, effects);
    }

    /// Feeds an `OSC 633;<payload>` sequence.
    ///
    /// Supported vouched forms in [`MarksMode::Keyed`]:
    /// - `V;A;<seq>;<32-hex-key>` — prompt start (`seq > last_seq`)
    /// - `V;S;<seq>;<32-hex-key>;<command>` — command start (`seq > last_seq`)
    /// - `V;F;<seq>;<32-hex-key>;<status>;<cwd>` — command finish (`seq == active.id`)
    ///
    /// A `V` / `V;...` mark that fails validation increments [`Self::refused`] and is NEVER read as a claim.
    pub fn on_osc633(&mut self, payload: &str, cursor_line: u64, now: WallMs, effects: &mut Vec<MarkEffect>) {
        if payload == "V" {
            self.refused = self.refused.saturating_add(1).min(MAX_WIRE_U64);
            return;
        }
        if let Some(after_v) = payload.strip_prefix("V;") {
            if !self.handle_vouched_mark(after_v, cursor_line, now, effects) {
                self.refused = self.refused.saturating_add(1).min(MAX_WIRE_U64);
            }
            return;
        }
        self.handle_claimed_mark(payload, cursor_line, now, effects);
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
            cmd.finished_ms = Some(now.as_millis());
            cmd.outcome = match mode {
                MarksMode::Keyed(_) => CommandOutcome::Unknown(UnknownReason::SessionEnded),
                MarksMode::Claimed => CommandOutcome::Claimed(None),
            };
            effects.push(MarkEffect::CommandFinished(cmd.clone()));
        }
    }

    fn handle_vouched_mark(
        &mut self,
        fields: &str,
        cursor_line: u64,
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
                if let ModeState::Keyed { active, pending_prompt_line, at_prompt, .. } = &mut self.state {
                    *pending_prompt_line = Some(cursor_line);
                    if active.is_none() {
                        *at_prompt = true;
                        effects.push(MarkEffect::PromptArrived);
                    }
                }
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
                let (prev_idx, prompt_line) = match &mut self.state {
                    ModeState::Keyed { active, pending_prompt_line, at_prompt, .. } => {
                        *at_prompt = false;
                        (active.take().map(|a| a.index), pending_prompt_line.take())
                    }
                    ModeState::Claimed { .. } => unreachable!(),
                };
                if let Some(prev_idx) = prev_idx
                    && let Some(prev) = self.commands.get_mut(prev_idx)
                {
                    prev.finished_ms = Some(now.as_millis());
                    prev.end_line = Some(cursor_line);
                    prev.outcome = CommandOutcome::Unknown(UnknownReason::Superseded);
                    effects.push(MarkEffect::CommandFinished(prev.clone()));
                }
                let id = self.alloc_id(Some(seq));
                let decoded = truncate_utf8(&unescape_osc633(raw_cmd), MAX_EVENT_STRING_BYTES);
                let command = (!decoded.is_empty()).then_some(decoded);
                let record = CommandRecord {
                    id,
                    command,
                    cwd: self.last_cwd.clone(),
                    started_ms: Some(now.as_millis()),
                    finished_ms: None,
                    outcome: CommandOutcome::Running,
                    prompt_line,
                    output_line: Some(cursor_line),
                    end_line: None,
                };
                self.push_command(record.clone(), Some(seq_nz));
                effects.push(MarkEffect::CommandStarted(record));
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
                if let Some(cwd) = new_cwd.clone()
                    && self.last_cwd.as_deref() != Some(cwd.as_str())
                {
                    self.last_cwd = Some(cwd.clone());
                    effects.push(MarkEffect::CwdChanged(cwd));
                }
                if let Some(cmd) = self.commands.get_mut(idx) {
                    cmd.finished_ms = Some(now.as_millis());
                    cmd.end_line = Some(cursor_line);
                    cmd.outcome = outcome;
                    if let Some(cwd) = new_cwd {
                        cmd.cwd = Some(cwd);
                    }
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
                true
            }
            _ => false,
        }
    }

    fn handle_claimed_mark(&mut self, payload: &str, cursor_line: u64, now: WallMs, effects: &mut Vec<MarkEffect>) {
        // In keyed mode, completely ignore unvouched control marks so hostile PTY output cannot
        // spoof prompts, command boundaries, or exit codes.
        if !matches!(self.state, ModeState::Claimed { .. }) {
            return;
        }

        let (kind, arg) = match payload.split_once(';') {
            Some((k, rest)) => (k, Some(rest)),
            None => (payload, None),
        };
        match kind {
            "A" => {
                let ModeState::Claimed { active_index, pending_prompt_line, pending_command, at_prompt } =
                    &mut self.state
                else {
                    unreachable!()
                };
                let prev_idx = active_index.take();
                *pending_command = None;
                *pending_prompt_line = Some(cursor_line);
                *at_prompt = true;
                if let Some(idx) = prev_idx
                    && let Some(cmd) = self.commands.get_mut(idx)
                {
                    cmd.finished_ms = Some(now.as_millis());
                    cmd.end_line = Some(cursor_line);
                    cmd.outcome = CommandOutcome::Claimed(None);
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
            }
            "E" => {
                if let Some(cmd_text) = arg {
                    let trimmed = truncate_utf8(&unescape_osc633(cmd_text), MAX_EVENT_STRING_BYTES);
                    if !trimmed.is_empty()
                        && let ModeState::Claimed { pending_command, .. } = &mut self.state
                    {
                        *pending_command = Some(trimmed);
                    }
                }
            }
            "P" => {
                if let Some(props) = arg {
                    for prop in props.split(';') {
                        if let Some(cwd) = prop.strip_prefix("Cwd=") {
                            let decoded = truncate_utf8(&unescape_osc633(cwd), MAX_EVENT_STRING_BYTES);
                            if !decoded.is_empty() && self.last_cwd.as_deref() != Some(decoded.as_str()) {
                                self.last_cwd = Some(decoded.clone());
                                effects.push(MarkEffect::CwdChanged(decoded));
                            }
                        }
                    }
                }
            }
            "C" => {
                let (prev_idx, command, prompt_line) = match &mut self.state {
                    ModeState::Claimed { active_index, pending_prompt_line, pending_command, at_prompt } => {
                        *at_prompt = false;
                        (active_index.take(), pending_command.take(), pending_prompt_line.take())
                    }
                    ModeState::Keyed { .. } => unreachable!(),
                };
                if let Some(prev_idx) = prev_idx
                    && let Some(prev) = self.commands.get_mut(prev_idx)
                {
                    prev.finished_ms = Some(now.as_millis());
                    prev.end_line = Some(cursor_line);
                    prev.outcome = CommandOutcome::Claimed(None);
                    effects.push(MarkEffect::CommandFinished(prev.clone()));
                }
                let id = self.alloc_id(None);
                let record = CommandRecord {
                    id,
                    command,
                    cwd: self.last_cwd.clone(),
                    started_ms: Some(now.as_millis()),
                    finished_ms: None,
                    outcome: CommandOutcome::Running,
                    prompt_line,
                    output_line: Some(cursor_line),
                    end_line: None,
                };
                self.push_command(record.clone(), None);
                effects.push(MarkEffect::CommandStarted(record));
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
                    cmd.finished_ms = Some(now.as_millis());
                    cmd.end_line = Some(cursor_line);
                    cmd.outcome = CommandOutcome::Claimed(parsed_code);
                    effects.push(MarkEffect::CommandFinished(cmd.clone()));
                }
                effects.push(MarkEffect::PromptArrived);
            }
            _ => {}
        }
    }

    fn push_command(&mut self, record: CommandRecord, vouched_seq: Option<NonZeroU64>) {
        if self.commands.len() == MAX_COMMANDS {
            self.commands.pop_front();
        }
        self.commands.push_back(record);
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
fn unvouch(commands: &mut [CommandRecord]) {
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

    #[test]
    fn unkeyed_d_and_session_exit_clear_stale_pending_command() {
        let mut tracker = MarksTracker::new(MarksMode::Claimed);
        let mut fx = Vec::new();
        tracker.on_osc633("E;stale-cmd", 0, WallMs::from_millis(1), &mut fx);
        tracker.on_osc633("D;0", 0, WallMs::from_millis(2), &mut fx);
        fx.clear();
        tracker.on_osc633("C", 1, WallMs::from_millis(3), &mut fx);
        assert!(
            matches!(fx.as_slice(), [MarkEffect::CommandStarted(rec)] if rec.command.is_none()),
            "unkeyed D must clear pending_command before next C: {fx:?}"
        );

        fx.clear();
        tracker.on_osc633("E;before-exit", 2, WallMs::from_millis(4), &mut fx);
        tracker.on_session_exit(WallMs::from_millis(5), &mut fx);
        fx.clear();
        tracker.on_osc633("C", 3, WallMs::from_millis(6), &mut fx);
        assert!(
            matches!(fx.as_slice(), [MarkEffect::CommandStarted(rec)] if rec.command.is_none()),
            "on_session_exit must clear pending_command: {fx:?}"
        );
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
        t.commands().into_iter().map(|c| (c.id, c.outcome)).collect()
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
        t.on_osc133("C", 0, WallMs::from_millis(3), &mut fx);
        assert!(matches!(fx.as_slice(), [MarkEffect::CommandStarted(c)] if c.id == 11), "{fx:?}");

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
        assert_eq!(t.commands().iter().map(|c| c.id).collect::<Vec<_>>(), vec![MAX_WIRE_U64, 1, 2, 3]);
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
        t.on_osc633(&alloc::format!("V;S;9007199254740993;{KEY};ls"), 0, WallMs::from_millis(1), &mut fx);
        assert!(fx.is_empty(), "a sequence number a peer cannot decode must not start a command: {fx:?}");
        assert_eq!(t.refused(), 1);

        t.on_osc633(&alloc::format!("V;S;{WIRE_MAX};{KEY};ls"), 0, WallMs::from_millis(2), &mut fx);
        let [MarkEffect::CommandStarted(rec)] = fx.as_slice() else {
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
            t.on_osc633("C", 0, WallMs::from_millis(3), &mut fx);
            t.on_osc633("D;0", 1, WallMs::from_millis(4), &mut fx);
            t.on_osc633("C", 2, WallMs::from_millis(5), &mut fx);
            let started: Vec<_> = fx
                .iter()
                .filter_map(|e| match e {
                    MarkEffect::CommandStarted(rec) => Some(rec),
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
        t.on_osc633("C", 0, WallMs::from_millis(u64::MAX), &mut fx);
        let [MarkEffect::CommandStarted(rec)] = fx.as_slice() else { panic!("{fx:?}") };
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
            t.on_osc633("C", 0, WallMs::from_millis(1), &mut fx);
            let [MarkEffect::CommandStarted(rec)] = fx.as_slice() else { panic!("{fx:?}") };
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
        t.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", 0, WallMs::from_millis(1), &mut fx);
        assert_eq!(t.active_vouched_seq(), Some(5));
        t.apply_wal_marks(None, 5);
        assert_eq!(t.active_vouched_seq(), None, "Keyed -> Claimed must clear active_vouched_seq");
        t.on_osc133("E;forged_cmd", 1, WallMs::from_millis(2), &mut fx);
        t.on_osc133("C", 1, WallMs::from_millis(3), &mut fx);
        t.apply_wal_marks(Some(k2), 5);
        t.on_osc633("V;F;5;fedcba9876543210fedcba9876543210;0;/tmp", 2, WallMs::from_millis(4), &mut fx);
        let forged = t.commands().into_iter().find(|c| c.command.as_deref() == Some("forged_cmd")).unwrap();
        assert!(
            !matches!(forged.outcome, CommandOutcome::Exited(_)),
            "unvouched command must never become Exited across mode switch: {forged:?}"
        );

        // 1b. Claimed -> Keyed transition finalizes any running claimed command, clears `at_prompt`,
        //     `pending_prompt_line`, and unvouched `last_cwd`, so `V;A` works cleanly and unvouched
        //     CWD / prompt line never leak onto the first vouched command!
        let mut t_idle = MarksTracker::new(MarksMode::Claimed);
        t_idle.on_cwd("/evil");
        t_idle.on_osc133("A", 5, WallMs::from_millis(1), &mut fx);
        assert!(t_idle.is_idle());
        t_idle.on_osc133("C", 6, WallMs::from_millis(2), &mut fx);
        t_idle.apply_wal_marks(Some(k2), 0);
        assert!(!t_idle.is_idle(), "Claimed -> Keyed transition must clear unvouched at_prompt");
        assert_eq!(t_idle.last_cwd(), None, "Claimed -> Keyed transition must clear unvouched last_cwd");
        assert_eq!(
            t_idle.commands()[0].outcome,
            CommandOutcome::Claimed(None),
            "Claimed -> Keyed transition must finalize outgoing Running claimed command"
        );
        fx.clear();
        t_idle.on_osc633("V;A;1;fedcba9876543210fedcba9876543210", 8, WallMs::from_millis(3), &mut fx);
        assert!(t_idle.is_idle(), "V;A after Claimed -> Keyed must not be wedged by stale active_index");
        assert!(fx.contains(&MarkEffect::PromptArrived));
        fx.clear();
        t_idle.on_osc633("V;S;2;fedcba9876543210fedcba9876543210;ls", 9, WallMs::from_millis(4), &mut fx);
        assert_eq!(t_idle.commands()[1].prompt_line, Some(8));
        assert_eq!(t_idle.commands()[1].cwd, None, "Claimed -> Keyed must not stamp unvouched CWD");

        // 1c. Claimed(at_prompt=true, no active cmd) -> Keyed clears at_prompt & pending_prompt_line.
        let mut t_prompt = MarksTracker::new(MarksMode::Claimed);
        t_prompt.on_osc133("A", 5, WallMs::from_millis(1), &mut fx);
        t_prompt.apply_wal_marks(Some(k2), 0);
        assert!(!t_prompt.is_idle());
        t_prompt.on_osc633("V;S;1;fedcba9876543210fedcba9876543210;ls", 9, WallMs::from_millis(2), &mut fx);
        assert_eq!(t_prompt.commands()[0].prompt_line, None);

        // 2. Direct Keyed(K1) -> Keyed(K2) key rotation finalizes active command as Superseded,
        //    clears active_vouched_seq, and unblocks V;A under K2.
        let mut t2 = MarksTracker::new(MarksMode::Keyed(k1));
        t2.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", 0, WallMs::from_millis(1), &mut fx);
        t2.apply_wal_marks(Some(k2), 5);
        assert_eq!(t2.active_vouched_seq(), None, "key rotation must clear active_vouched_seq");
        assert_eq!(t2.commands()[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
        t2.on_osc633("V;F;5;fedcba9876543210fedcba9876543210;0;/tmp", 1, WallMs::from_millis(2), &mut fx);
        assert_eq!(t2.commands()[0].outcome, CommandOutcome::Unknown(UnknownReason::Superseded));
        fx.clear();
        t2.on_osc633("V;A;6;fedcba9876543210fedcba9876543210", 2, WallMs::from_millis(3), &mut fx);
        assert!(t2.is_idle(), "V;A after key rotation must succeed");

        // 2b. restore_from_keyframe clamps refused to MAX_WIRE_U64 and on_osc633 saturates.
        let mut t_ref = MarksTracker::new(MarksMode::Claimed);
        t_ref.restore_from_keyframe(MarksMode::Claimed, 0, None, u64::MAX, Some(String::new()), Vec::new());
        assert_eq!(t_ref.refused(), MAX_WIRE_U64);
        assert_eq!(t_ref.last_cwd(), None, "empty last_cwd in keyframe must normalize to None");
        t_ref.on_osc633("V", 0, WallMs::from_millis(1), &mut fx);
        t_ref.on_osc633("V;bad", 0, WallMs::from_millis(2), &mut fx);
        assert_eq!(t_ref.refused(), MAX_WIRE_U64);

        // 3. Same-key checkpoint preserves active_vouched_seq so a legitimate in-flight V;F still vouches,
        //    and prepare_for_live_after_restore preserves last_cwd when staying in the same Keyed mode.
        let mut t3 = MarksTracker::new(MarksMode::Keyed(k1));
        t3.on_osc633("V;S;5;0123456789abcdef0123456789abcdef;legit", 0, WallMs::from_millis(1), &mut fx);
        t3.apply_wal_marks(Some(k1), 5);
        assert_eq!(t3.active_vouched_seq(), Some(5), "same-key checkpoint preserves active_vouched_seq");
        t3.on_osc633("V;F;5;0123456789abcdef0123456789abcdef;0;/repo", 1, WallMs::from_millis(2), &mut fx);
        assert_eq!(t3.commands()[0].outcome, CommandOutcome::Exited(VouchedExitCode::from_vouched(0)));
        assert_eq!(t3.last_cwd(), Some("/repo"));
        t3.prepare_for_live_after_restore(MarksMode::Keyed(k1), WallMs::from_millis(3));
        assert_eq!(t3.last_cwd(), Some("/repo"), "same-key live resume preserves last_cwd");

        // 3b. on_epoch_change clears pending_prompt_line so a post-reflow command does not inherit a stale prompt row.
        let mut t_ep = MarksTracker::new(MarksMode::Claimed);
        t_ep.on_osc133("A", 10, WallMs::from_millis(1), &mut fx);
        t_ep.on_epoch_change();
        t_ep.on_osc133("C", 2, WallMs::from_millis(2), &mut fx);
        assert_eq!(t_ep.commands()[0].prompt_line, None, "on_epoch_change must clear pending_prompt_line");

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
        let cmds = t4.commands();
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
            t_keyed_orphan.commands()[1].outcome,
            CommandOutcome::Unknown(UnknownReason::Superseded),
            "Running Keyed command without valid active_vouched_seq must be finalized"
        );
        fx.clear();
        t_keyed_orphan.on_osc633("V;A;6;0123456789abcdef0123456789abcdef", 0, WallMs::from_millis(4), &mut fx);
        assert!(t_keyed_orphan.is_idle(), "V;A after orphaned Keyed Running restore must reach idle");
    }
}
