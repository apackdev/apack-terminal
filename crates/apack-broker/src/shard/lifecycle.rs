//! Ending sessions (`End::HangUp` / `End::Kill`), child reaping, and Tier-2 idle compression.

#[cfg(unix)]
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use apack_core::time::TimestampMs;
use apack_core::vt::VtEngine;
use apack_os::image_sources::Scanner as ImageScanner;
#[cfg(any(unix, test))]
use apack_os::signal::Reach;
#[cfg(unix)]
use apack_os::signal::{
    ChildExitProbe, Member, ProcessTable, deliver_signal, merge_members, probe_child_exit_unreaped, retain_running,
    signal_member, tree_members,
};
use apack_proto::types::{ErrorCode, SessionId, SignalTarget};
#[cfg(unix)]
use apack_proto::types::{SignalKind, SignalScope};

use crate::now_wall_ms;
#[cfg(windows)]
use crate::shard_windows::{WIN_TAIL_BYTES, progress_ending};

use super::commands::reap_off_shard;
#[cfg(unix)]
use super::pty_io::drain_unix_pty_nonblocking;
use super::{COMPRESS_PAGES_PER_TURN, LivePty, ReactorEvent, ShardRunner, TERMINATE_POLL_INTERVAL};
#[cfg(unix)]
use super::{PTY_READ_BUF_BYTES, PTY_READ_QUANTUM_BYTES};

/// How a session is ended. Every caller of [`ShardRunner::end_session`] names one; there is no default.
///
/// Both give the session's processes a `SIGHUP` and the full grace (`kill_escalate_after`) to act on
/// it. They differ in what is killed when the grace runs out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    /// The client went away from a session it did not keep (lease released or expired, connection
    /// closed, broker shutting down): what a terminal closing does. Every process in the session
    /// (`sid == leader`) is sent `SIGHUP`; if the leader has still not exited when the grace runs
    /// out, it is killed with its process group. Nothing else is: a `nohup` job (which ignores the
    /// hang-up) or a `setsid` child (which left the session and is not hung up) outlives the
    /// terminal, as it asked to, and is listed in `Exited::survivors`. A `disown`ed job is hung up
    /// like any member of the session, as in v1. The session ends as soon as its leader has.
    /// On Windows nothing can be spared: the job object kills the whole tree.
    HangUp,
    /// The explicit `Kill` command: everything in the session's tree, `setsid()` descendants
    /// included, is sent `SIGHUP` and given the same grace so handlers can finish; whatever is left
    /// when it runs out, `nohup` and `setsid` descendants included, is killed, and so is what is found
    /// to have been started since. The session ends once nothing in the tree is left. A process that
    /// cannot be killed (it runs as another user) holds it up for [`KILL_SETTLE`] and is listed in
    /// `Exited::survivors`. The same meaning as the Windows job object.
    Kill,
}

/// How long a process sent `SIGKILL` has to go. One still running then is one the broker cannot kill: it
/// runs as another user (`sudo`), or is stuck in the kernel.
pub(crate) const KILL_SETTLE: Duration = Duration::from_millis(500);

/// How long a leader the broker cannot kill has to go once its terminal has been closed, for which the
/// kernel hangs it up whichever user it runs as. The session ends without it then.
#[cfg(any(unix, test))]
pub(crate) const HANG_UP_SETTLE: Duration = Duration::from_secs(1);

/// The most that departed members ([`hold_departed`]) are looked at again for what they started, and the
/// most of them whose trees are read: a program can start any number.
#[cfg(unix)]
const HOLD_ROUNDS: usize = 4;
#[cfg(unix)]
const HOLD_TREES: usize = 64;

/// A session being ended.
pub(crate) struct Ending {
    /// What it is being ended as. A `Kill` arriving during a `HangUp` turns it into a `Kill`.
    pub(crate) end: End,
    /// When it was asked to end as that; the SIGKILL sweep runs at `since + kill_escalate_after`.
    pub(crate) since: Instant,
    /// Processes in the session's tree when it was asked to end (found while the leader was still
    /// there to link them), narrowed to those still running as it goes.
    #[cfg(unix)]
    pub(crate) members: Vec<Member>,
    /// When the SIGKILL sweep ran.
    pub(crate) swept: Option<Instant>,
    /// When a kill last looked for processes started since its sweep.
    #[cfg(unix)]
    pub(crate) looked: Option<Instant>,
    /// When the terminal was closed on a leader still running after the sweep.
    #[cfg(unix)]
    pub(crate) terminal_closed: Option<Instant>,
    /// PIDs still running when the session ended, for `Exited::survivors`.
    pub(crate) survivors: Vec<SignalTarget>,
}

impl Ending {
    pub(crate) fn new(end: End, since: Instant) -> Self {
        Self {
            end,
            since,
            #[cfg(unix)]
            members: Vec::new(),
            swept: None,
            #[cfg(unix)]
            looked: None,
            #[cfg(unix)]
            terminal_closed: None,
            survivors: Vec::new(),
        }
    }
}

/// What ending a session needs next. On Windows it is always to reap: the job object ends the tree at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(windows, allow(dead_code))]
pub(crate) enum EndingStep {
    /// Something is still to be waited for.
    Wait,
    /// The leader may be reaped and the session finished.
    Reap,
    /// The leader outlived its SIGKILL: its terminal is to be closed on it.
    CloseTerminal,
    /// The leader outlived that too: the session is to be finished without it.
    Abandon,
}

/// What the endings looked at together are decided on. Which leaders still run is seen before the
/// processes are read, so the table has whatever a leader seen to be gone left behind.
#[derive(Default)]
struct Sight {
    #[cfg(unix)]
    leaders: HashMap<SessionId, bool>,
    #[cfg(unix)]
    table: Option<ProcessTable>,
}

#[cfg(unix)]
impl Sight {
    /// A leader not looked at before the table was read counts as running until it is looked at anew.
    fn leader_running(&self, session: SessionId) -> bool {
        self.leaders.get(&session).copied().unwrap_or(true)
    }

    fn tree_members(&mut self, leader: u32, reach: Reach) -> Vec<Member> {
        self.table.get_or_insert_with(ProcessTable::read).tree_members(leader, reach)
    }
}

impl ShardRunner {
    /// Ends `session_id` as `end` ([`End`]). A session already ending is left as it is, except that
    /// a `Kill` turns a hang-up into a kill. A rewound session has no process and ends at once.
    pub(super) fn end_session(&mut self, session_id: SessionId, end: End) {
        self.end_sessions(&[session_id], end);
    }

    /// Ends each of `sessions` as [`Self::end_session`] does one, reading the machine's processes once
    /// for all of them.
    pub(super) fn end_sessions(&mut self, sessions: &[SessionId], end: End) {
        let mut sight = Sight::default();
        for &session_id in sessions {
            self.begin_ending(session_id, end, &mut sight);
        }
        // What they started to stop is looked at afresh.
        let mut sight = self.look_at_leaders();
        for &session_id in sessions {
            self.reap_if_ended(session_id, &mut sight);
        }
    }

    /// Sees which leaders of the sessions being ended still run.
    fn look_at_leaders(&self) -> Sight {
        #[cfg(unix)]
        {
            // The probe only reads the leader's state; it never reaps (`WNOWAIT`), so an exited leader
            // stays a zombie pinning its PID until `try_wait` reaps it.
            let running =
                |pid: SignalTarget| probe_child_exit_unreaped(pid.pid() as u32) == ChildExitProbe::StillRunning;
            let ending = self.sessions.iter().filter(|(_, sess)| sess.ending.is_some());
            let leaders = ending.filter_map(|(&id, sess)| Some((id, running(sess.pid?)))).collect();
            Sight { leaders, table: None }
        }
        #[cfg(windows)]
        Sight::default()
    }

    #[cfg_attr(windows, allow(unused_variables))]
    fn begin_ending(&mut self, session_id: SessionId, end: End, sight: &mut Sight) {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        if sess.rewound {
            self.finish_and_remove_session(session_id, None, None);
            return;
        }
        if let Some(ending) = sess.ending.as_mut() {
            if end == End::Kill && ending.end == End::HangUp {
                ending.end = End::Kill;
                // What left the session is hung up only now, and is given the whole grace from here.
                ending.since = Instant::now();
                ending.swept = None;
                // The tree is read again, so any `setsid` descendant started since the hang-up is
                // hung up along with the members it spared.
                #[cfg(unix)]
                if let Some(leader) = sess.pid.map(|p| p.pid() as u32) {
                    merge_members(&mut ending.members, sight.tree_members(leader, Reach::Tree));
                    for member in ending.members.iter().filter(|m| !m.in_session_of(leader)) {
                        let _ = signal_member(member, SignalKind::Hup);
                    }
                }
            }
            return;
        }
        sess.ending = Some(Ending::new(end, Instant::now()));
        // A session being ended stops replaying the recording it was restored from: its shell's
        // last output and its end are not held behind the rest of a replay (which a recording a
        // client chose could make last hours of VT time).
        let mut replay_effects = Vec::new();
        if super::replay::abandon_replay(sess, &self.shared.wal_reaper, &mut replay_effects) {
            self.apply_effects(session_id, replay_effects);
        }
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        // If `libghostty-vt` is currently sitting inside an open APC (either awaiting an off-shard
        // image load, mid-Tier-1 image feed, or mid-scan), abort it with CAN (0x18) so subsequent
        // teardown output is not swallowed inside the unclosed APC string. Fed like any output, so
        // the recording, whose last bytes opened that APC, is closed too.
        let mut st = Vec::new();
        if let Some(feed) = sess.pending_image_feed.take() {
            st = feed.st;
            if feed.is_query {
                sess.machine.vt_mut().set_kitty_command_bytes(None);
            }
            sess.feed_vt(&[0x18], |machine, _, input| {
                machine.vt_mut().feed(input, &mut Vec::new());
                (input.len(), ())
            });
            if !sess.flush_wal_output_whole(crate::now_unix_ms()) {
                sess.pending_wal_rollover = true;
            }
        } else if sess.pending_image.is_some() || sess.image_scanner.as_ref().is_some_and(ImageScanner::reading) {
            let st_len = super::images::leading_st_len(&sess.pending_image_tail);
            st = sess.pending_image_tail.drain(..st_len).collect();
            sess.feed_vt(&[0x18], |machine, _, input| {
                machine.vt_mut().feed(input, &mut Vec::new());
                (input.len(), ())
            });
            sess.flush_wal_output(crate::now_unix_ms());
        }
        // Cancel any in-flight named-source read immediately so Kill / teardown never stalls on a
        // stuck mount, and stop scanning new named sources while draining teardown bytes.
        sess.image_scanner = None;
        sess.image_ticket = sess.image_ticket.wrapping_add(1);
        sess.pending_image = None;
        // CAN closed the APC for the VT and WAL. Raw readers still need the original terminator.
        // A lone ESC may introduce another sequence or a split ST, so feed it with the rest of
        // the already-read output, ahead of any teardown bytes and before finalizing exit.
        if st == b"\x1b" {
            sess.vt_backlog.append(&mut st);
        }
        sess.vt_backlog.append(&mut sess.pending_image_tail);
        // Unpause PTY reads during teardown so macOS/BSD kernel `ttydrain()` cannot wedge an
        // exiting child in `?Es` state waiting for unread master PTY bytes!
        sess.paused_by_stream = false;
        sess.paused_by_raw_flow = false;
        sess.paused_by_pty_inflight = false;
        #[cfg(unix)]
        let raw_pid = sess.pid.map(|p| p.pid() as u32);
        self.publish_pty_output(session_id, &st);
        self.sync_pty_interest(session_id);

        #[cfg(unix)]
        if let Some(raw) = raw_pid {
            // The tree is read WHILE the leader is alive (its `setsid()` children are linked to it
            // only through it), the descendants are hung up first, then the leader's group.
            let members = sight.tree_members(raw, Reach::Tree);
            for member in members.iter().filter(|m| end == End::Kill || m.in_session_of(raw)) {
                let _ = signal_member(member, SignalKind::Hup);
            }
            let _ = deliver_signal(raw, SignalKind::Hup, SignalScope::Group);
            if let Some(ending) = self.sessions.get_mut(&session_id).and_then(|s| s.ending.as_mut()) {
                ending.members = members;
            }
        }
        #[cfg(windows)]
        {
            if let Some(sess) = self.sessions.get_mut(&session_id) {
                // Dropping TreeGuard closes the Windows Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`),
                // terminating the entire process tree atomically; close ConPTY master asynchronously.
                sess.tree = None;
                if let Some(killer) = sess.killer.as_mut() {
                    let _ = killer.kill();
                }
                if let Some(LivePty::Windows { bridge, .. }) = &sess.pty {
                    bridge.close_master_async();
                }
            }
        }
    }

    pub(crate) fn try_reap_session(&mut self, session_id: SessionId) {
        let mut sight = self.look_at_leaders();
        self.reap_if_ended(session_id, &mut sight);
    }

    #[cfg_attr(windows, allow(unused_variables))]
    fn reap_if_ended(&mut self, session_id: SessionId, sight: &mut Sight) {
        let now_instant = Instant::now();
        let grace = self.shared.kill_escalate_after;
        let exit_opt = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                return;
            };
            // Defer natural exit while an off-shard Kitty named-source load or Tier-1 feed is in
            // flight; explicit termination clears both before calling `try_reap_session`.
            if sess.pending_image.is_some() || sess.pending_image_feed.is_some() {
                return;
            }
            if sess.exit_drain.is_some() {
                let pty_at_eof = match &sess.pty {
                    #[cfg(unix)]
                    Some(LivePty::Unix { eof, .. }) => *eof,
                    #[cfg(windows)]
                    Some(LivePty::Windows { eof, .. }) => *eof,
                    None => true,
                };
                match take_ready_exit_drain(&mut sess.exit_drain, pty_at_eof, now_instant) {
                    Some(exit) => Some(exit),
                    None => return,
                }
            } else if let Some(exit) = sess.reaped_exit.take() {
                Some(exit)
            } else {
                // A session being ended is reaped only once its `End` has nothing left to wait for;
                // until then the leader, even exited, stays an unreaped zombie so its PID (and so its
                // process group ID) cannot be reused while the sweep may still signal them.
                #[cfg(unix)]
                let step = progress_ending(sess, sight, now_instant, grace);
                #[cfg(windows)]
                let step = progress_ending(sess, now_instant, grace);
                match step {
                    EndingStep::Wait => return,
                    EndingStep::CloseTerminal => {
                        self.drain_and_close_pty(session_id);
                        return;
                    }
                    EndingStep::Reap | EndingStep::Abandon => {}
                }
                let Some(mut child) = sess.child.take() else {
                    return;
                };
                match child.try_wait() {
                    Ok(None) if step == EndingStep::Abandon => {
                        // Never signalled again: once it is reaped its PID is anyone's.
                        reap_off_shard(child, None);
                        sess.killer = None;
                        sess.pid = None;
                        sess.tree = None;
                        Some((None, None))
                    }
                    Ok(None) => {
                        sess.child = Some(child);
                        None
                    }
                    waited => {
                        let parsed = parse_exit(waited);
                        // Clear reaped child handles and PID immediately so a PID recycled by the OS
                        // can never be signalled by a late `Kill`/`Signal`/shutdown.
                        sess.killer = None;
                        sess.pid = None;
                        #[cfg(unix)]
                        {
                            sess.tree = None;
                        }
                        #[cfg(windows)]
                        let ready_exit =
                            crate::shard_windows::finish_or_begin_win_exit_drain(sess, parsed, now_instant);
                        #[cfg(unix)]
                        let ready_exit = Some(parsed);
                        ready_exit
                    }
                }
            }
        };

        let Some((code, signal)) = exit_opt else {
            return;
        };

        // Output still waiting for VT budget is fed (in later turns) before the tail is read.
        // Clear flow-control pauses when latching `reaped_exit` so `vt_backlog` always drains (`H3`).
        if let Some(sess) = self.sessions.get_mut(&session_id)
            && (!sess.vt_backlog.is_empty() || sess.replay.is_some())
        {
            sess.reaped_exit = Some((code, signal));
            sess.paused_by_stream = false;
            sess.paused_by_raw_flow = false;
            sess.paused_by_pty_inflight = false;
            self.sync_pty_interest(session_id);
            return;
        }
        // Drain tail PTY bytes ONCE BEFORE finalizing exit so both ordinary tail output and
        // short-lived commands that print a `t=f` / `t=s` APC and exit immediately are ingested
        // before `Exited`, then detach and drop the PTY master immediately so a surviving
        // background descendant holding the slave open can never keep feeding bytes and pin exit.
        self.drain_and_close_pty(session_id);
        if let Some(sess) = self.sessions.get_mut(&session_id)
            && (sess.pending_image.is_some() || !sess.vt_backlog.is_empty())
        {
            sess.reaped_exit = Some((code, signal));
            sess.paused_by_stream = false;
            sess.paused_by_raw_flow = false;
            sess.paused_by_pty_inflight = false;
            self.sync_pty_interest(session_id);
            return;
        }

        self.finish_and_remove_session(session_id, code, signal);
    }

    /// Reads what the session's terminal still holds, once, and closes it.
    fn drain_and_close_pty(&mut self, session_id: SessionId) {
        if self.sessions.get(&session_id).is_none_or(|s| s.tail_drained) {
            return;
        }
        self.drain_tail_pty_bytes(session_id);
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.tail_drained = true;
        }
        self.close_session_pty(session_id);
    }

    pub(super) fn close_session_pty(&mut self, session_id: SessionId) {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        if let Some(pty) = sess.pty.take() {
            #[cfg(unix)]
            {
                let LivePty::Unix { token, .. } = pty;
                let _ = self.poller.deregister(token);
                self.token_to_session.remove(&token);
            }
            #[cfg(windows)]
            {
                let LivePty::Windows { bridge, .. } = pty;
                bridge.close_master_async();
                drop(bridge);
            }
        }
    }

    pub(super) fn drain_tail_pty_bytes(&mut self, session_id: SessionId) {
        let mut tail = Vec::new();
        #[cfg(unix)]
        {
            // Use a fresh buffer instead of taking `self.read_buf` so re-entrant calls from
            // `read_unix_pty_quantum -> apply_effects -> drain_pty_writes_for -> try_reap_session`
            // never see a 0-length `self.read_buf`.
            let mut buf = vec![0u8; PTY_READ_BUF_BYTES];
            // Also from a terminal that was let go of, which can have been opened again since.
            if let Some(LivePty::Unix { master, .. }) = self.sessions.get(&session_id).and_then(|s| s.pty.as_ref()) {
                drain_unix_pty_nonblocking(master, &mut buf, PTY_READ_QUANTUM_BYTES, |chunk| {
                    tail.extend_from_slice(chunk);
                });
            }
        }
        #[cfg(windows)]
        {
            if let Some(LivePty::Windows { bridge, eof: false, .. }) =
                self.sessions.get(&session_id).and_then(|s| s.pty.as_ref())
            {
                let _ = crate::shard_windows::drain_conpty_quantum(bridge, WIN_TAIL_BYTES, |b| {
                    tail.extend_from_slice(b);
                });
            }
        }
        if !tail.is_empty() {
            self.ingest_pty_bytes(session_id, &tail);
        }
    }

    pub(super) fn finish_and_remove_session(
        &mut self,
        session_id: SessionId,
        code: Option<i32>,
        signal: Option<String>,
    ) {
        self.fg_pending.remove(&session_id);
        self.fg_inflight.remove(&session_id);
        let mut effects = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            #[cfg(unix)]
            {
                if let Some(LivePty::Unix { token, .. }) = sess.pty {
                    let _ = self.poller.deregister(token);
                    self.token_to_session.remove(&token);
                }
            }
            #[cfg(windows)]
            if let Some(LivePty::Windows { ref bridge, .. }) = sess.pty {
                bridge.close_master_async();
            }
            sess.pty = None;
            super::replay::close_session_wal(
                sess,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
                &self.shared.wal_reaper,
            );
            if sess.rewound {
                sess.machine.on_rewound_close(&mut effects);
            } else {
                let survivors = sess.ending.as_mut().map(|e| std::mem::take(&mut e.survivors)).unwrap_or_default();
                sess.machine.on_process_exit(code, signal, survivors, now_wall_ms(), &mut effects);
            }
        }
        // Apply exit effects while `sess` is still in `self.sessions` (after WAL seal/shutdown and
        // descendant teardown) so final dirty views flush strictly before `Exited` / `Waited`.
        self.apply_effects(session_id, effects);
        self.remove_session_and_report_raw_loss(session_id);
        self.load.store(self.sessions.len(), Ordering::Relaxed);
        self.emit(ReactorEvent::SessionEnded { session: session_id });
    }

    /// Drops `session_id` at once (the shard is exiting or recovering from a panic in `fail()`):
    /// tears down OS resources (poller, child/process tree, PTY, WAL) strictly BEFORE touching
    /// VT/machine/effects so a poisoned VT engine or panicking `apply_effects` can never leak
    /// processes, file descriptors, or an unsealed WAL (`M5`).
    pub(super) fn force_drop_session(&mut self, session_id: SessionId) {
        self.fg_pending.remove(&session_id);
        self.fg_inflight.remove(&session_id);
        let mut exit_effects = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.image_scanner = None;
            sess.image_ticket = sess.image_ticket.wrapping_add(1);
            sess.pending_image = None;
            sess.pending_image_feed = None;
            sess.pending_image_tail.clear();

            #[cfg(unix)]
            {
                if let Some(LivePty::Unix { token, .. }) = sess.pty {
                    let _ = self.poller.deregister(token);
                    self.token_to_session.remove(&token);
                }
                if let Some(raw) = sess.pid.map(|p| p.pid() as u32) {
                    let leader_running = probe_child_exit_unreaped(raw) == ChildExitProbe::StillRunning;
                    let now = Instant::now();
                    let ending = sess.ending.get_or_insert_with(|| {
                        for member in tree_members(raw, Reach::Tree).iter().filter(|m| m.in_session_of(raw)) {
                            let _ = signal_member(member, SignalKind::Hup);
                        }
                        Ending::new(End::HangUp, now)
                    });
                    if ending.end == End::Kill {
                        merge_members(&mut ending.members, tree_members(raw, sweep_reach(leader_running)));
                    }
                    sweep(ending, raw, leader_running, now);
                }
            }
            #[cfg(windows)]
            {
                sess.tree = None;
                if let Some(LivePty::Windows { ref bridge, .. }) = sess.pty {
                    bridge.close_master_async();
                }
            }
            if let Some(mut killer) = sess.killer.take() {
                let _ = killer.kill();
            }
            // The terminal is closed first: a macOS or BSD kernel holds an exiting child back until what
            // it wrote has been read, or the terminal is gone.
            sess.pty = None;
            if let Some(child) = sess.child.take() {
                let _ = reap_off_shard(child, None).recv_timeout(KILL_SETTLE);
            }
            let abi_hash = &self.shared.engine_abi_hash;
            let image_store = &self.shared.image_store;
            let wal_reaper = &self.shared.wal_reaper;
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                super::replay::close_session_wal(sess, abi_hash, image_store, wal_reaper);
            }))
            .is_err()
                && let Some(wal) = sess.wal.take()
            {
                wal_reaper.close_async(wal);
            }
            // Clear any in-flight replay ONLY after `close_session_wal` so a mid-replay drop
            // never snapshots a partially reconstructed VT into the recording.
            sess.replay = None;
            // Resolve any registered `Wait`s (and release their holds) before removing the session
            // so clients waiting on a panicking shard never hang forever.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if sess.rewound {
                    sess.machine.on_rewound_close(&mut exit_effects);
                } else if sess.machine.is_alive() {
                    let survivors = sess.ending.as_mut().map(|e| std::mem::take(&mut e.survivors)).unwrap_or_default();
                    sess.machine.on_process_exit(None, None, survivors, now_wall_ms(), &mut exit_effects);
                }
            }));
        }
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.apply_effects(session_id, exit_effects);
        }));
        self.remove_session_and_report_raw_loss(session_id);
    }

    /// The reactor records the missed tail before `SessionEnded` unregisters the streams.
    /// It can then flush each stream's own pending output ahead of its loss notice.
    pub(super) fn remove_session_and_report_raw_loss(&mut self, session_id: SessionId) {
        self.scrollbacks.remove(&session_id);
        // A rewound session can end while a moment of its recording is being read for a `Seek`.
        self.refuse_opening_of(session_id, (ErrorCode::NoSuchSession, String::from("no such session")));
        let Some(sess) = self.sessions.remove(&session_id) else {
            return;
        };
        for (attachment_id, ((conn, stream_id), start)) in sess.raw.active {
            let bytes = sess.raw.shed.saturating_sub(start);
            if bytes != 0 {
                self.emit(ReactorEvent::RawOutputDropped { conn, stream_id, attachment_id, bytes });
            }
        }
    }

    pub(super) fn run_tier2(&mut self, now: TimestampMs) {
        let ids: Vec<SessionId> = self.sessions.keys().copied().collect();
        let now_instant = Instant::now();
        #[cfg(unix)]
        self.reopen_terminals(now_instant);
        let mut sight = self.look_at_leaders();

        for id in ids {
            // 0. Liveness safety check: if in-flight raw-output bytes drained below caps, unpause PTY.
            let should_resume_raw = self.sessions.get(&id).is_some_and(|s| {
                s.paused_by_pty_inflight
                    && !super::protocol::should_pause_pty_inflight(
                        s.pty_inflight.load(Ordering::Acquire),
                        self.pty_inflight.load(Ordering::Acquire),
                    )
            });
            if should_resume_raw {
                if let Some(sess) = self.sessions.get_mut(&id) {
                    sess.paused_by_pty_inflight = false;
                }
                self.sync_pty_interest(id);
                // Wake the shard (crucial on Windows, where Tier 2 runs after Tier 1 ConPTY drain)
                // so any buffered ConPTY output drains immediately instead of sleeping up to 5s.
                self.self_wake.wake();
            }

            // 1. Child reap and an ending's SIGKILL sweep (`progress_ending`) BEFORE firing timers so
            //    tail PTY bytes from an exited child satisfy pending `Wait` conditions before any
            //    deadline expires.
            let is_live = self
                .sessions
                .get(&id)
                .is_some_and(|s| s.child.is_some() || s.reaped_exit.is_some() || s.exit_drain.is_some());
            if is_live {
                self.reap_if_ended(id, &mut sight);
            }

            // 2. Session timers (DEC 2026 hold cap, search debounce, Wait deadlines), and whether its
            //    recording is being written, which the recording's thread wakes the shard to say.
            let mut effects = Vec::new();
            if let Some(sess) = self.sessions.get_mut(&id) {
                sess.machine.poll_timers(now, &mut effects);
                sess.machine.set_recording(sess.recording(), &mut effects);
            }
            self.apply_effects(id, effects);

            // 3. Process async WAL blob headroom retries and pending rollover while idle.
            if let Some(sess) = self.sessions.get_mut(&id)
                && sess.wal.is_some()
                && sess.pending_image_feed.is_none()
            {
                let at_ground = sess.machine.vt().at_ground();
                super::replay::flush_wal_rollover_and_blobs(
                    sess,
                    crate::now_unix_ms(),
                    at_ground,
                    &self.shared.engine_abi_hash,
                    &self.shared.image_store,
                );
            }

            // 4. Cooperative idle scrollback compression (4 pages/turn after idle_compress_after).
            let mut compressed = false;
            if let Some(sess) = self.sessions.get_mut(&id) {
                maybe_compress_idle(
                    &mut sess.compressed_idle,
                    now_instant.saturating_duration_since(sess.last_activity),
                    self.shared.idle_compress_after,
                    || {
                        compressed = true;
                        sess.machine.vt_mut().compress_step(COMPRESS_PAGES_PER_TURN)
                    },
                );
            }

            // 5. Its scrollback's size, for the metrics.
            self.measure_scrollback(id, compressed);
        }
    }

    /// Measures the memory `session_id`'s scrollback takes, which walks it, if it may have changed since
    /// it was last measured: its screen has, or it was `compressed`.
    pub(super) fn measure_scrollback(&mut self, session_id: SessionId, compressed: bool) {
        let Some(sess) = self.sessions.get(&session_id) else {
            return;
        };
        let of = (sess.machine.vt().generations().grid, sess.last_activity);
        if compressed || self.scrollbacks.get(&session_id).is_none_or(|(measured, _)| *measured != of) {
            self.scrollbacks.insert(session_id, (of, sess.machine.vt().scrollback_bytes()));
        }
    }

    pub(super) fn refresh_telemetry_atomics(&self) {
        let scrollback_bytes: u64 = self.scrollbacks.values().map(|(_, bytes)| bytes).sum();
        self.telemetry.scrollback_bytes.store(scrollback_bytes, Ordering::Relaxed);
        self.telemetry.total_pty_bytes.store(self.total_pty_bytes, Ordering::Relaxed);
    }
}

/// What a hang-up does on one tick before its sweep ([`End::HangUp`]).
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HangUpTick {
    /// The leader is still there inside the grace: wait.
    Wait,
    /// The leader is still there at the grace: kill it with its group, then wait for it to go.
    SweepThenWait,
    /// The leader has gone: list what still runs and finish.
    Finish,
}

/// Whether an ending begun at `since` has had its `grace` by `now` and not yet been swept: when the
/// Windows ending step kills a leader still there. Pure, so it is held on every platform.
#[cfg(any(windows, test))]
pub(crate) fn sweep_due(since: Instant, now: Instant, grace: Duration, swept: bool) -> bool {
    !swept && now.saturating_duration_since(since) >= grace
}

/// Decides a hang-up's tick from the leader's state and the grace.
#[cfg(any(unix, test))]
pub(crate) fn hang_up_tick(leader_running: bool, grace_over: bool) -> HangUpTick {
    match (leader_running, grace_over) {
        (false, _) => HangUpTick::Finish,
        (true, true) => HangUpTick::SweepThenWait,
        (true, false) => HangUpTick::Wait,
    }
}

/// What a kill does on one tick before its sweep ([`End::Kill`]), after narrowing its members to those
/// running.
#[cfg(any(unix, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KillTick {
    /// Look once more for session members started after the hang-up before calling it over.
    pub(crate) rescan: bool,
    /// Run the SIGKILL sweep now.
    pub(crate) sweep: bool,
    /// The leader may be reaped and the session finished.
    pub(crate) finish: bool,
}

/// Whether a kill looks once more for session members before calling it over: the leader and
/// every member found so far have gone.
#[cfg(any(unix, test))]
pub(crate) fn kill_needs_rescan(leader_running: bool, members_left: bool) -> bool {
    !leader_running && !members_left
}

/// Decides a kill's tick. `members_left` is read before a rescan; `members_left_after_rescan` is
/// what a rescan (if `rescan`) found.
#[cfg(any(unix, test))]
pub(crate) fn kill_tick(
    leader_running: bool,
    members_left: bool,
    members_left_after_rescan: bool,
    grace_over: bool,
) -> KillTick {
    let rescan = kill_needs_rescan(leader_running, members_left);
    let finish = rescan && !members_left_after_rescan;
    KillTick { rescan, sweep: !finish && grace_over, finish }
}

/// What an ending does once its sweep has run. `members_left` is whether a kill still finds any of the
/// tree; `terminal_closed` is how long ago the leader's terminal was closed on it, if it was.
#[cfg(any(unix, test))]
pub(crate) fn step_after_sweep(
    leader_running: bool,
    members_left: bool,
    since_sweep: Duration,
    terminal_closed: Option<Duration>,
) -> EndingStep {
    if since_sweep < KILL_SETTLE {
        return if leader_running || members_left { EndingStep::Wait } else { EndingStep::Reap };
    }
    match terminal_closed {
        _ if !leader_running => EndingStep::Reap,
        None => EndingStep::CloseTerminal,
        Some(since) if since < HANG_UP_SETTLE => EndingStep::Wait,
        Some(_) => EndingStep::Abandon,
    }
}

/// Which of the tree a kill reads afresh from its sweep on: the whole tree while the leader still links it,
/// only the session (by session ID) once the leader has gone.
#[cfg(any(unix, test))]
pub(crate) fn sweep_reach(leader_running: bool) -> Reach {
    if leader_running { Reach::Tree } else { Reach::Session }
}

/// Whether the sweep kills the leader's process group: always for a kill; for a hang-up only while
/// the leader is still there, since once it has left what remains outlived its terminal.
#[cfg(any(unix, test))]
pub(crate) fn sweep_kills_leader_group(end: End, leader_running: bool) -> bool {
    end == End::Kill || leader_running
}

/// Advances an ending session ([`End`]) and says whether its leader may now be reaped. A session
/// that is not ending (its shell exited by itself) is reaped as soon as it exits, and nothing is
/// signalled: whatever it left running is left running.
#[cfg(unix)]
fn progress_ending(sess: &mut super::LiveSession, sight: &mut Sight, now: Instant, grace: Duration) -> EndingStep {
    let session = sess.machine.id();
    let Some(ending) = sess.ending.as_mut() else {
        return EndingStep::Reap;
    };
    let Some(leader) = sess.pid.map(|p| p.pid() as u32) else {
        return EndingStep::Reap;
    };
    let leader_running = sight.leader_running(session);
    let step = if let Some(swept) = ending.swept {
        let members_left = ending.end == End::Kill && look_again(ending, leader, leader_running, sight, now);
        step_after_sweep(
            leader_running,
            members_left,
            now.saturating_duration_since(swept),
            ending.terminal_closed.map(|at| now.saturating_duration_since(at)),
        )
    } else {
        let grace_over = now.saturating_duration_since(ending.since) >= grace;
        let (sweep_now, finish) = match ending.end {
            End::HangUp => {
                let tick = hang_up_tick(leader_running, grace_over);
                (tick == HangUpTick::SweepThenWait, tick == HangUpTick::Finish)
            }
            End::Kill => {
                retain_running(&mut ending.members);
                let members_left = !ending.members.is_empty();
                if kill_needs_rescan(leader_running, members_left) {
                    ending.members = sight.tree_members(leader, Reach::Session);
                }
                let tick = kill_tick(leader_running, members_left, !ending.members.is_empty(), grace_over);
                (tick.sweep, tick.finish)
            }
        };
        if sweep_now {
            if ending.end == End::Kill {
                merge_members(&mut ending.members, sight.tree_members(leader, sweep_reach(leader_running)));
                hold_departed(&mut ending.members, leader);
            }
            sweep(ending, leader, leader_running, now);
            if let Some(killer) = sess.killer.as_mut() {
                let _ = killer.kill();
            }
        }
        if finish { EndingStep::Reap } else { EndingStep::Wait }
    };
    match step {
        EndingStep::Wait => {}
        EndingStep::CloseTerminal => ending.terminal_closed = Some(now),
        EndingStep::Reap | EndingStep::Abandon => {
            // What still runs outlived its terminal, or cannot be killed.
            if ending.end == End::HangUp {
                merge_members(&mut ending.members, sight.tree_members(leader, Reach::Session));
            }
            retain_running(&mut ending.members);
            let left = (step == EndingStep::Abandon).then_some(leader);
            ending.survivors = left
                .into_iter()
                .chain(ending.members.iter().map(Member::pid))
                .filter_map(|pid| i32::try_from(pid).ok().and_then(SignalTarget::new))
                .take(apack_proto::MAX_EXIT_SURVIVORS)
                .collect();
        }
    }
    step
}

/// Stops the members that left the leader's session, and adds what they started since the tree was
/// read, before any of them is killed: a supervisor would answer its worker's death with another, which
/// nothing links to the tree once the supervisor has gone too. (What a member of the leader's own
/// session starts is found by that session, which lasts until the leader is reaped.)
#[cfg(unix)]
fn hold_departed(members: &mut Vec<Member>, leader: u32) {
    let mut held = 0;
    for _ in 0..HOLD_ROUNDS {
        let departed: Vec<Member> = members.iter().filter(|m| !m.in_session_of(leader)).copied().collect();
        if departed.len() == held {
            return;
        }
        held = departed.len();
        for member in &departed {
            let _ = signal_member(member, SignalKind::Stop);
        }
        let table = ProcessTable::read();
        // Only from one there still, whose PID is its own.
        retain_running(members);
        let there: Vec<u32> =
            members.iter().filter(|m| !m.in_session_of(leader)).map(Member::pid).take(HOLD_TREES).collect();
        for pid in there {
            merge_members(members, table.tree_members(pid, Reach::Tree));
        }
    }
}

/// Kills what of the tree is found running after a kill's sweep, and says whether there was any: the
/// processes are read again at most every [`TERMINATE_POLL_INTERVAL`], and there is some until they are.
#[cfg(unix)]
fn look_again(ending: &mut Ending, leader: u32, leader_running: bool, sight: &mut Sight, now: Instant) -> bool {
    if ending.looked.is_some_and(|at| now.saturating_duration_since(at) < TERMINATE_POLL_INTERVAL) {
        return true;
    }
    ending.looked = Some(now);
    merge_members(&mut ending.members, sight.tree_members(leader, sweep_reach(leader_running)));
    retain_running(&mut ending.members);
    for member in &ending.members {
        let _ = signal_member(member, SignalKind::Kill);
    }
    !ending.members.is_empty()
}

/// The SIGKILL an ending's grace running out sends, by its [`End`]: for a hang-up, the leader that
/// would not leave and its process group; for a kill, every member of the tree, then the leader's
/// group. Each member is killed only while it is still the process that was found, and in no order that
/// matters: one started by another as it dies is found afterwards ([`look_again`]).
#[cfg(unix)]
fn sweep(ending: &mut Ending, leader: u32, leader_running: bool, now: Instant) {
    ending.swept = Some(now);
    ending.looked = Some(now);
    if ending.end == End::Kill {
        for member in &ending.members {
            let _ = signal_member(member, SignalKind::Kill);
        }
    }
    // The leader is unreaped here (alive or a zombie), so its PID and process group ID are its own.
    if sweep_kills_leader_group(ending.end, leader_running) {
        let _ = deliver_signal(leader, SignalKind::Kill, SignalScope::Group);
    }
}

/// Runs one cooperative idle-compression step once `idle_elapsed >= idle_after`.
pub(crate) fn maybe_compress_idle(
    compressed_idle: &mut bool,
    idle_elapsed: Duration,
    idle_after: Duration,
    compress_fn: impl FnOnce() -> apack_core::vt::CompressStep,
) {
    if !*compressed_idle && idle_elapsed >= idle_after && compress_fn() == apack_core::vt::CompressStep::Done {
        *compressed_idle = true;
    }
}

/// Computes the next shard wait timeout contribution for a single session.
#[allow(clippy::too_many_arguments)]
pub(crate) fn shard_session_wait_timeout(
    next_deadline: Option<TimestampMs>,
    now: TimestampMs,
    terminating: bool,
    compressed_idle: bool,
    idle_elapsed: Duration,
    idle_compress_after: Duration,
) -> Duration {
    let mut timeout = Duration::from_secs(5);
    if let Some(dl) = next_deadline {
        timeout = timeout.min(Duration::from_millis(dl.saturating_sub(now)));
    }
    if terminating {
        timeout = timeout.min(TERMINATE_POLL_INTERVAL);
    } else if !compressed_idle {
        if idle_elapsed >= idle_compress_after {
            timeout = timeout.min(Duration::from_millis(5));
        } else {
            timeout = timeout.min(idle_compress_after - idle_elapsed);
        }
    }
    timeout
}

pub(crate) fn take_ready_exit_drain(
    exit_drain: &mut Option<super::ExitDrainState>,
    pty_at_eof: bool,
    now: Instant,
) -> Option<(Option<i32>, Option<String>)> {
    let ready = exit_drain.as_ref().is_some_and(|d| pty_at_eof || now >= d.deadline);
    if ready { exit_drain.take().map(|d| (d.code, d.signal)) } else { None }
}

/// How a leader that is no longer running ended, as `(code, signal)`.
///
/// Neither is known when it can no longer be waited for, which does not change: something else reaped
/// it. A session left waiting for its status would never end.
fn parse_exit(waited: std::io::Result<Option<portable_pty::ExitStatus>>) -> (Option<i32>, Option<String>) {
    waited.ok().flatten().map_or((None, None), |status| parse_exit_status(&status))
}

pub(crate) fn parse_exit_status(status: &portable_pty::ExitStatus) -> (Option<i32>, Option<String>) {
    if let Some(signal) = status.signal() {
        (None, Some(signal.to_owned()))
    } else {
        (Some(status.exit_code() as i32), None)
    }
}

#[cfg(test)]
mod tests {
    /// A kill's search for what was started since its sweep reads the processes at intervals, and until one
    /// is over it counts something as left.
    #[cfg(unix)]
    #[test]
    fn a_kill_looks_again_once_an_interval() {
        use super::{End, Ending, Sight, TERMINATE_POLL_INTERVAL, look_again};
        use apack_os::signal::{ChildExitProbe, probe_child_exit_unreaped};
        use std::time::{Duration, Instant};
        // Gone, with its PID kept from anything else until it is waited for.
        let mut leader = std::process::Command::new("true").spawn().unwrap();
        while probe_child_exit_unreaped(leader.id()) == ChildExitProbe::StillRunning {
            std::thread::sleep(Duration::from_millis(1));
        }
        let start = Instant::now();
        let mut ending = Ending::new(End::Kill, start);
        let next = start + TERMINATE_POLL_INTERVAL;
        for (now, left, looked) in
            [(start, false, start), (next - Duration::from_nanos(1), true, start), (next, false, next)]
        {
            assert_eq!(look_again(&mut ending, leader.id(), false, &mut Sight::default(), now), left);
            assert_eq!(ending.looked, Some(looked));
        }
        leader.wait().unwrap();
    }
}
