//! Session effect dispatch, PTY read/write pumps, and Unix poller interest management.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use apack_core::broker::estimate_encoded_bytes;
use apack_core::flow::{FinalCommands, OutboundPriority};
use apack_core::session::{SessionEffect, StreamAttachmentId, StreamKey};
use apack_core::time::WallMs;
use apack_core::vt::VtEngine;
use apack_os::image_sources::Load;
#[cfg(unix)]
use apack_os::pty::{NonBlockingRead, PtyMaster};
#[cfg(unix)]
use apack_os::pty_poller::{Interest, PollEvent};
use apack_proto::messages::{BrokerMsg, FrameUpdate};
use apack_proto::types::{CellPx, ErrorCode, GridSize, MarksKey, RequestId, SessionId};
use apack_wal::WalHandle;

#[cfg(windows)]
use crate::shard_windows::drain_windows_pty_writes;
use crate::{now_monotonic_ms, now_unix_ms};

use super::images::{ImageRefusal, probe_named_image_load};
use super::protocol::{FgVerifyReq, InflightCredit, ShardCmdPermit};
use super::{LivePty, LiveSession, ReactorEvent, ShardRunner};
#[cfg(unix)]
use super::{PTY_READ_QUANTUM_BYTES, PTY_WRITE_CHUNK_BYTES, TERMINAL_RECHECK};

pub(super) enum ChargeInflight {
    Charged(InflightCredit),
    Shed,
    NoSession,
}

impl ShardRunner {
    pub(super) fn apply_effects(&mut self, session_id: SessionId, effects: Vec<SessionEffect>) {
        self.apply_effects_inner(session_id, effects, true, None);
    }

    pub(super) fn apply_effects_with_permit(
        &mut self,
        session_id: SessionId,
        effects: Vec<SessionEffect>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        self.apply_effects_inner(session_id, effects, true, permit);
    }

    pub(super) fn apply_effects_inner(
        &mut self,
        session_id: SessionId,
        effects: Vec<SessionEffect>,
        sync_and_reap: bool,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let mut views_dirty = false;
        let mut write_ready = false;
        let mut fg_dirty = false;
        let exit_history = std::cell::OnceCell::new();

        for effect in effects {
            match effect {
                SessionEffect::Send { conn, stream_id, attachment, req_id, priority, msg } => {
                    if let (BrokerMsg::Exited { .. }, true) = (&msg, views_dirty) {
                        views_dirty = false;
                        self.try_publish_dirty_views(session_id);
                    }
                    // A `Wait`'s answer carries the wait's hold regardless of `req_id` (even
                    // `RequestId::PUSH == 0`), released once the reactor processes the reply.
                    let hold = if stream_id == apack_proto::types::StreamId::CONTROL
                        && matches!(msg, BrokerMsg::Waited { .. } | BrokerMsg::Error { .. })
                    {
                        self.sessions.get_mut(&session_id).and_then(|s| {
                            let queue = s.wait_holds.get_mut(&(conn, req_id))?;
                            let h = queue.pop_front();
                            if queue.is_empty() {
                                s.wait_holds.remove(&(conn, req_id));
                            }
                            h
                        })
                    } else {
                        None
                    };
                    if req_id == RequestId::PUSH && hold.is_none() {
                        // Unsolicited: charged against the session's in-flight credit like raw output.
                        // Protect the final searches and running command's completion only once the
                        // machine is dead. During the drain a child can still generate arbitrarily
                        // many command events, so those must obey the same cap as other pushes.
                        // A recording changes state once a second at most, and nothing repeats it.
                        let must_deliver = match msg {
                            BrokerMsg::Exited { .. } | BrokerMsg::StreamClosed { .. } | BrokerMsg::Recording { .. } => {
                                true
                            }
                            BrokerMsg::SearchMatches { .. }
                            | BrokerMsg::SearchDelta { .. }
                            | BrokerMsg::CommandFinished(_) => {
                                self.sessions.get(&session_id).is_some_and(|s| !s.machine.is_alive())
                            }
                            _ => false,
                        };
                        match self.charge_inflight(session_id, estimate_encoded_bytes(&msg), must_deliver) {
                            ChargeInflight::Charged(credit) => {
                                // The ring can be several MiB. Share it across every EVENTS
                                // recipient, including those without a view or a dirty frame.
                                let final_commands = if matches!(msg, BrokerMsg::Exited { .. }) {
                                    exit_history.get_or_init(|| self.exit_history(session_id)).clone()
                                } else {
                                    None
                                };
                                self.emit(ReactorEvent::PushEvent {
                                    conn,
                                    stream_id,
                                    attachment,
                                    priority,
                                    msg,
                                    credit,
                                    final_commands,
                                });
                            }
                            ChargeInflight::Shed => {
                                // The watch has advanced but the client missed its update. A
                                // later delta alone cannot restore the client's search state.
                                if matches!(msg, BrokerMsg::SearchDelta { .. } | BrokerMsg::SearchMatches { .. })
                                    && let Some(sess) = self.sessions.get_mut(&session_id)
                                {
                                    sess.machine.retry_search_on_exit(conn, stream_id);
                                }
                            }
                            ChargeInflight::NoSession => self.emit(ReactorEvent::SendMsg {
                                conn,
                                stream_id,
                                attachment,
                                req_id,
                                priority,
                                msg,
                                permit: permit.clone(),
                            }),
                        }
                    } else {
                        self.emit(ReactorEvent::SendMsg {
                            conn,
                            stream_id,
                            attachment,
                            req_id,
                            priority,
                            msg,
                            permit: hold.or_else(|| permit.clone()),
                        });
                    }
                }
                SessionEffect::ResizePty { size, cell_px } => {
                    if let Some(sess) = self.sessions.get_mut(&session_id) {
                        match &sess.pty {
                            #[cfg(unix)]
                            Some(LivePty::Unix { master, .. }) => {
                                let _ = master.resize(size, cell_px);
                            }
                            #[cfg(windows)]
                            Some(LivePty::Windows { bridge, .. }) => {
                                let _ = bridge.resize(size, cell_px);
                            }
                            None => {}
                        }
                        record_wal_resize_with(sess, now_unix_ms(), size, cell_px, WalHandle::write_resize);
                    }
                }
                SessionEffect::PtyWriteReady => {
                    write_ready = true;
                }
                SessionEffect::ViewsDirty => {
                    views_dirty = true;
                }
                SessionEffect::VerifyForeground { .. } => {
                    self.fg_pending.insert(session_id);
                    fg_dirty = true;
                }
                SessionEffect::FetchImageBlob { conn, stream_id, attachment, req_id, blob, offset, max_bytes } => {
                    let mut chunk_opt = {
                        let mut store = self.shared.image_store.lock().unwrap_or_else(|e| e.into_inner());
                        store.get_chunk(blob, offset, max_bytes)
                    };
                    if chunk_opt.is_none()
                        && let Some(sess) = self.sessions.get_mut(&session_id)
                        && sess.machine.vt_mut().rehydrate_image_blob(blob)
                    {
                        let mut store = self.shared.image_store.lock().unwrap_or_else(|e| e.into_inner());
                        chunk_opt = store.get_chunk(blob, offset, max_bytes);
                    }
                    let msg = match chunk_opt {
                        Some(chunk) => BrokerMsg::ImageBlobChunk {
                            blob: chunk.blob,
                            encoding: chunk.encoding,
                            total_bytes: chunk.total_bytes,
                            offset: chunk.offset,
                            data: chunk.data,
                        },
                        None => BrokerMsg::Error {
                            code: ErrorCode::ResourceLimit,
                            message: String::from("image blob evicted or unknown"),
                        },
                    };
                    self.emit(ReactorEvent::SendMsg {
                        conn,
                        stream_id: stream_id.as_stream_id(),
                        attachment: Some(attachment),
                        req_id,
                        priority: OutboundPriority::Bulk,
                        msg,
                        permit: permit.clone(),
                    });
                }
                SessionEffect::SetPtyPaused(paused) => {
                    if let Some(sess) = self.sessions.get_mut(&session_id) {
                        sess.paused_by_stream = paused;
                        self.sync_pty_interest(session_id);
                    }
                }
            }
        }

        if write_ready {
            self.drain_pty_writes_for(session_id, sync_and_reap);
        }
        if views_dirty {
            self.try_publish_dirty_views(session_id);
        }
        if fg_dirty {
            self.flush_pending_fg_verify(session_id);
        }
    }

    pub(super) fn flush_all_pending_fg_verify(&mut self) {
        let pending_ids: Vec<SessionId> = self.fg_pending.iter().copied().collect();
        for sid in pending_ids {
            self.flush_pending_fg_verify(sid);
        }
    }

    pub(super) fn flush_pending_fg_verify(&mut self, session_id: SessionId) {
        if self.fg_inflight.contains(&session_id) {
            return;
        }
        if !self.fg_pending.remove(&session_id) {
            return;
        }
        let Some(sess) = self.sessions.get(&session_id) else {
            return;
        };
        let items = sess.machine.pending_fg_verifications();
        if items.is_empty() {
            return;
        }
        let pgid = match sess.pty.as_ref() {
            #[cfg(unix)]
            Some(LivePty::Unix { master, .. }) => master.foreground_pgid(),
            _ => None,
        };
        // Dispatch all currently live pending status verifications (`<= MAX_STATUSES`) as one
        // off-shard batch (one `argv_for_pid` lookup per session, bounded memory, zero hot-shard
        // sysinfo blocking, and zero dropped slots).
        if let Some(tx) = &self.fg_tx {
            match tx.try_send(FgVerifyReq { session_id, pgid, items }) {
                Ok(()) => {
                    self.fg_inflight.insert(session_id);
                    return;
                }
                Err(std::sync::mpsc::TrySendError::Full(_)) => {
                    // Retain `session_id` in `fg_pending` and retry once any in-flight verification
                    // finishes; never degrade a spoofed `app=` to `Confirmed::Unknown` under transient
                    // backpressure, and never retain cleared/evicted status IDs off-table.
                    self.fg_pending.insert(session_id);
                    return;
                }
                Err(std::sync::mpsc::TrySendError::Disconnected(req)) => {
                    let results: Vec<(String, u64, apack_proto::types::Confirmed)> = req
                        .items
                        .into_iter()
                        .map(|(id, changed, _)| (id, changed, apack_proto::types::Confirmed::Unknown))
                        .collect();
                    {
                        let mut state = self.mailbox.lock().unwrap_or_else(|e| e.into_inner());
                        state.push_back(
                            super::ShardCmd::ForegroundVerified { session_id, results, from_worker: false },
                            None,
                        );
                        state.woken = true;
                    }
                    self.self_wake.wake();
                    return;
                }
            }
        }
        // Fallback ONLY when `fg_tx` is absent: resolve as `Confirmed::Unknown` so
        // `pending_verify` cannot deadlock a `WaitCondition::Status` waiter forever.
        let results: Vec<(String, u64, apack_proto::types::Confirmed)> =
            items.into_iter().map(|(id, changed, _)| (id, changed, apack_proto::types::Confirmed::Unknown)).collect();
        {
            let mut state = self.mailbox.lock().unwrap_or_else(|e| e.into_inner());
            state.push_back(super::ShardCmd::ForegroundVerified { session_id, results, from_worker: false }, None);
            state.woken = true;
        }
        self.self_wake.wake();
    }

    pub(super) fn try_publish_dirty_views(&mut self, session_id: SessionId) {
        let (force_final, targets): (bool, Vec<(StreamKey, StreamAttachmentId)>) = match self.sessions.get(&session_id)
        {
            Some(sess) => {
                // Never publish a half-replayed frame while a `Seek` or restore replay is in
                // progress; keep `view_slot_free` intact so `finish_replay` publishes when done.
                if sess.replay.is_some() {
                    return;
                }
                let force_final = !sess.machine.is_alive();
                let list = sess
                    .machine
                    .view_subscribers()
                    .into_iter()
                    .filter(|(_, att)| sess.view_slot_free.contains(att) || force_final)
                    .collect();
                (force_final, list)
            }
            None => return,
        };
        if force_final {
            if !targets.is_empty() {
                let view = self.sessions[&session_id].machine.final_view();
                for ((conn, stream_id), attachment_id) in targets {
                    self.emit(ReactorEvent::FinalView { conn, stream_id, attachment_id, view: view.clone() });
                }
            }
            return;
        }
        for (key, attachment_id) in targets {
            let mut emitted_frame: Option<Box<FrameUpdate>> = None;
            let published = match self.sessions.get_mut(&session_id) {
                Some(sess) => sess.machine.try_publish_view(key, |frame| {
                    emitted_frame = Some(frame);
                    true
                }),
                None => return,
            };
            if published && let Some(frame) = emitted_frame {
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    sess.view_slot_free.remove(&attachment_id);
                }
                self.emit(ReactorEvent::PublishFrame {
                    conn: key.0,
                    stream_id: key.1,
                    attachment_id,
                    session: session_id,
                    frame,
                });
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn handle_unix_poll_events(&mut self, events: &[PollEvent]) {
        for ev in events {
            let Some(&session_id) = self.token_to_session.get(&ev.token) else {
                continue;
            };
            if ev.writable || ev.hangup {
                self.drain_pty_writes_for(session_id, true);
            }
            if ev.hangup {
                // Level-triggered progress invariant: once the slave closes (`POLLHUP`/`EPOLLHUP`),
                // a full slave input buffer can return `EAGAIN` without `POLLOUT` ever firing again.
                // Latch `write_broken` and re-sync poller interest so a paused PTY drops to
                // `Interest::NONE` instead of spinning the shard at 100% CPU.
                if let Some(sess) = self.sessions.get_mut(&session_id) {
                    let pending_after_drain = sess.machine.pty_write_len();
                    if let Some(LivePty::Unix { write_broken, .. }) = sess.pty.as_mut() {
                        *write_broken = unix_pty_write_broken_after_poll(*write_broken, ev.hangup, pending_after_drain);
                    }
                }
                self.sync_pty_interest(session_id);
            }
            if ev.readable || ev.hangup {
                self.read_unix_pty_quantum(session_id);
            }
            if ev.hangup {
                self.try_reap_session(session_id);
            }
        }
    }

    #[cfg(unix)]
    pub(super) fn read_unix_pty_quantum(&mut self, session_id: SessionId) {
        let mut budget = PTY_READ_QUANTUM_BYTES;
        let mut buf = std::mem::take(&mut self.read_buf);
        while budget != 0 {
            let turn = self.turn;
            if !self.sessions.get(&session_id).is_some_and(|s| s.may_read_pty(turn)) {
                break;
            }
            let read_res = match self.sessions.get(&session_id).and_then(|s| s.pty.as_ref()) {
                Some(LivePty::Unix { master, eof: false, .. }) => {
                    let cap = budget.min(buf.len());
                    master.read_nonblocking(&mut buf[..cap])
                }
                _ => break,
            };
            match read_res {
                Ok(NonBlockingRead::Bytes(n)) => {
                    budget = budget.saturating_sub(n);
                    self.ingest_pty_bytes(session_id, &buf[..n]);
                }
                Ok(NonBlockingRead::WouldBlock) => break,
                Ok(NonBlockingRead::Eof) | Err(_) => {
                    if let Some(sess) = self.sessions.get_mut(&session_id)
                        && let Some(LivePty::Unix { token, eof, .. }) = sess.pty.as_mut()
                    {
                        *eof = true;
                        let tok = *token;
                        let _ = self.poller.deregister(tok);
                        self.token_to_session.remove(&tok);
                    }
                    self.read_buf = buf;
                    self.try_reap_session(session_id);
                    return;
                }
            }
        }
        self.read_buf = buf;
    }

    /// Looks, once every [`TERMINAL_RECHECK`], at the terminals let go of while their session's leader still
    /// runs, and goes back to reading those that have been opened again.
    #[cfg(unix)]
    pub(super) fn reopen_terminals(&mut self, now: Instant) {
        if now.saturating_duration_since(self.terminals_checked) < TERMINAL_RECHECK {
            return;
        }
        self.terminals_checked = now;
        let turn = self.turn;
        let let_go: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, sess)| sess.terminal_let_go() && sess.may_read_pty(turn))
            .map(|(&id, _)| id)
            .collect();
        for session_id in let_go {
            let Some(LivePty::Unix { master, token, eof, write_broken }) =
                self.sessions.get_mut(&session_id).and_then(|sess| sess.pty.as_mut())
            else {
                continue;
            };
            let read = match master.read_nonblocking(&mut self.read_buf) {
                Ok(NonBlockingRead::Bytes(read)) => read,
                Ok(NonBlockingRead::WouldBlock) => 0,
                Ok(NonBlockingRead::Eof) | Err(_) => continue,
            };
            // One the poller has no room for is looked at again next time.
            if self.poller.register(*token, master.fd(), Interest::READ).is_ok() {
                (*eof, *write_broken) = (false, false);
                self.token_to_session.insert(*token, session_id);
            }
            let output = self.read_buf[..read].to_vec();
            self.ingest_pty_bytes(session_id, &output);
            self.sync_pty_interest(session_id);
        }
    }

    /// Feeds, at the start of a turn, the recording each session is replaying ([`super::replay::PendingReplay`])
    /// within its VT budget. A replay that is over is finished, and what waited behind it follows:
    /// the session's PTY output (in its backlog) and its recording's first keyframe.
    pub(super) fn feed_replays(&mut self) {
        let ids: Vec<SessionId> = self.sessions.iter().filter(|(_, s)| s.replay.is_some()).map(|(&id, _)| id).collect();
        for id in ids {
            let mut effects = Vec::new();
            let Some(sess) = self.sessions.get_mut(&id) else {
                continue;
            };
            if !super::replay::feed_replay(sess, self.turn, &mut effects) {
                continue;
            }
            let at_ground = sess.machine.vt().at_ground();
            super::replay::flush_wal_rollover_and_blobs(
                sess,
                now_unix_ms(),
                at_ground,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
            );
            self.apply_effects(id, effects);
        }
    }

    /// Feeds, at the start of a turn, the output each session read but had no VT budget left for
    /// (unless the session's reads are paused, which stops what it read being fed too; a session
    /// still replaying a recording keeps it waiting, [`Self::ingest_pty_bytes`]).
    pub(super) fn feed_vt_backlogs(&mut self) {
        let ids: Vec<SessionId> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.vt_backlog.is_empty() && !s.is_pty_paused())
            .map(|(&id, _)| id)
            .collect();
        for id in ids {
            let Some(backlog) = self.sessions.get_mut(&id).map(|s| std::mem::take(&mut s.vt_backlog)) else {
                continue;
            };
            self.ingest_pty_bytes(id, &backlog);
        }
    }

    /// Feeds `bytes` of a session's PTY output to its VT engine, within the session's VT budget
    /// for this turn ([`super::VtBudget`]): what the budget leaves unfed waits in its backlog, as
    /// do `bytes` arriving while a backlog waits or a recording is still being replayed into the
    /// session, so output is always fed in the order it was read, after the replay.
    pub(crate) fn ingest_pty_bytes(&mut self, session_id: SessionId, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let now_ms = now_unix_ms();
        let wall = WallMs::from_millis(now_ms);
        let now = now_monotonic_ms();
        let turn = self.turn;
        let mut effects = Vec::new();
        let mut consumed = bytes.len();
        let mut dispatch: Option<(Load, ImageRefusal, Vec<u8>)> = None;

        if let Some(sess) = self.sessions.get_mut(&session_id) {
            if sess.pending_image.is_some() || sess.pending_image_feed.is_some() {
                sess.pending_image_tail.extend_from_slice(bytes);
                return;
            }
            if !sess.vt_backlog.is_empty() || sess.replay.is_some() {
                sess.vt_backlog.extend_from_slice(bytes);
                return;
            }
            sess.last_activity = Instant::now();
            sess.compressed_idle = false;

            sess.vt_budget.enter(turn);
            let mut last = Instant::now();
            let prev_marks_seq = sess.machine.marks_last_seq();
            // Asked before every slice: charges the slice before to the session's VT budget and
            // answers how many bytes the next may take.
            let mut pace_with = |budget: &mut super::VtBudget, fed: usize| {
                let at = Instant::now();
                if fed != 0 {
                    budget.charge_slice(fed, at.saturating_duration_since(last));
                    last = at;
                }
                budget.allowance(turn)
            };
            if let Some(mut scanner) = sess.image_scanner.take() {
                let mut rest = bytes;
                consumed = 0;
                while !rest.is_empty() {
                    if !scanner.reading() {
                        let (n, entered_apc) = sess.feed_vt(rest, |machine, budget, input| {
                            machine.on_vt_feed_with(now, wall, &mut effects, |vt, evs| {
                                vt.feed_paced(input, true, evs, &mut |fed| pace_with(budget, fed))
                            })
                        });
                        rest = &rest[n..];
                        consumed = consumed.saturating_add(n);
                        if entered_apc {
                            scanner.begin();
                        } else if !rest.is_empty() {
                            // The VT budget is spent: the rest waits for the next turn.
                            break;
                        }
                    } else {
                        let mut passthrough = Vec::new();
                        let (n, maybe_load) = scanner.read(rest, |b| passthrough.extend_from_slice(b));
                        debug_assert!(n != 0 || !scanner.reading());
                        rest = &rest[n..];
                        consumed = consumed.saturating_add(n);
                        if !passthrough.is_empty() {
                            sess.feed_vt(&passthrough, |machine, _, input| {
                                machine.on_vt_feed_with(now, wall, &mut effects, |vt, evs| vt.feed(input, evs));
                                (input.len(), ())
                            });
                            pace_with(&mut sess.vt_budget, passthrough.len());
                        }
                        if let Some(load) = maybe_load
                            && let Some(refusal) = probe_named_image_load(sess, &load, &mut effects)
                        {
                            dispatch = Some((load, refusal, rest.to_vec()));
                            break;
                        }
                    }
                }
                sess.image_scanner = Some(scanner);
            } else {
                consumed = sess
                    .feed_vt(bytes, |machine, budget, input| {
                        let n = machine.on_vt_feed_with(now, wall, &mut effects, |vt, evs| {
                            vt.feed_paced(input, false, evs, &mut |fed| pace_with(budget, fed)).0
                        });
                        (n, ())
                    })
                    .0;
            }
            // What the feed did once its slices were fed (render refresh, search and wait checks).
            sess.vt_budget.charge(last.elapsed());
            if dispatch.is_none() {
                sess.vt_backlog.extend_from_slice(&bytes[consumed..]);
            }

            // Flush staged VT output and marks first, then run rollover + blob sync in canonical
            // order so inline `t=d` blobs neither crowd out PTY output nor double-charge rollover.
            sess.flush_wal_output(now_ms);
            record_wal_marks_with(sess, now_ms, prev_marks_seq, WalHandle::write_marks);
            let at_ground = sess.machine.vt().at_ground();
            super::replay::flush_wal_rollover_and_blobs(
                sess,
                now_ms,
                at_ground,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
            );
        }

        self.publish_pty_output(session_id, &bytes[..consumed]);
        if let Some((load, refusal, tail)) = dispatch {
            self.dispatch_image_load(session_id, load, refusal, &tail);
        }
        self.apply_effects(session_id, effects);
    }

    fn exit_history(&self, session_id: SessionId) -> Option<Arc<(FinalCommands, InflightCredit)>> {
        let sess = self.sessions.get(&session_id)?;
        let commands = sess.machine.commands();
        if commands.is_empty() {
            return None;
        }
        let msg = FinalCommands::new(commands);
        let (credit, _) =
            InflightCredit::charge(msg.wire_bytes(), &sess.pty_inflight, &self.pty_inflight, &self.inflight_drained);
        Some(Arc::new((msg, credit)))
    }

    /// Counts `bytes` of a session's PTY output as fed to its VT engine, and publishes them to its
    /// raw-output subscribers, in the order they were read.
    pub(super) fn publish_pty_output(&mut self, session_id: SessionId, bytes: &[u8]) {
        self.total_pty_bytes = self.total_pty_bytes.saturating_add(bytes.len() as u64);
        let Some(sess) = self.sessions.get(&session_id) else {
            return;
        };
        if sess.raw.active.is_empty() || bytes.is_empty() {
            return;
        }
        if sess.raw.shed == 0
            && let ChargeInflight::Charged(credit) = self.charge_inflight(session_id, bytes.len(), false)
        {
            self.emit(ReactorEvent::PublishRawOutput { session: session_id, bytes: bytes.to_vec(), credit });
        } else if let Some(sess) = self.sessions.get_mut(&session_id) {
            sess.raw.shed = sess.raw.shed.saturating_add(bytes.len() as u64);
        }
    }

    /// Charges `bytes` of PTY-driven output to `session_id`'s and this shard's in-flight credit,
    /// pausing the session's PTY reads once either reaches its high-water mark. A session that is
    /// draining exit (`ending` / `exit_drain` / `reaped_exit`) is never paused (so its exiting
    /// child cannot wedge in kernel `ttydrain()`), and instead sheds excess non-terminal output
    /// once either watermark would be exceeded so `reactor_tx` stays bounded and sibling sessions
    /// are never starved (`H4`).
    pub(super) fn charge_inflight(
        &mut self,
        session_id: SessionId,
        bytes: usize,
        must_deliver: bool,
    ) -> ChargeInflight {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return ChargeInflight::NoSession;
        };
        if !must_deliver && sess.is_draining_exit() {
            let sess_bytes = sess.pty_inflight.load(Ordering::Acquire);
            let shard_bytes = self.pty_inflight.load(Ordering::Acquire);
            if super::should_pause_pty_inflight(sess_bytes.saturating_add(bytes), shard_bytes.saturating_add(bytes)) {
                return ChargeInflight::Shed;
            }
        }
        let (credit, over) =
            InflightCredit::charge(bytes, &sess.pty_inflight, &self.pty_inflight, &self.inflight_drained);
        if over && !sess.is_draining_exit() && !sess.paused_by_pty_inflight {
            sess.paused_by_pty_inflight = true;
            self.sync_pty_interest(session_id);
        }
        ChargeInflight::Charged(credit)
    }

    pub(super) fn drain_pty_writes_for(&mut self, session_id: SessionId, sync_and_reap: bool) {
        let Some(sess) = self.sessions.get_mut(&session_id) else {
            return;
        };
        #[cfg(unix)]
        {
            let mut hit_write_err = false;
            while sess.machine.pty_write_len() != 0 {
                sess.machine.peek_pty_write(PTY_WRITE_CHUNK_BYTES, &mut self.write_scratch);
                let written = match &sess.pty {
                    Some(LivePty::Unix { master, eof: false, write_broken: false, .. }) => {
                        master.write_nonblocking(&self.write_scratch)
                    }
                    _ => break,
                };
                match written {
                    Ok(0) => break, // EAGAIN -> arm writable interest below
                    Ok(n) => sess.machine.consume_pty_write(n),
                    Err(_) => {
                        if let Some(LivePty::Unix { write_broken, .. }) = sess.pty.as_mut() {
                            *write_broken = true;
                        }
                        hit_write_err = true;
                        break;
                    }
                }
            }
            if sync_and_reap {
                self.sync_pty_interest(session_id);
                if hit_write_err {
                    self.try_reap_session(session_id);
                }
            }
        }
        #[cfg(windows)]
        {
            let _ = sync_and_reap;
            drain_windows_pty_writes(sess);
        }
    }

    pub(super) fn sync_pty_interest(&mut self, session_id: SessionId) {
        #[cfg(unix)]
        {
            let Some(sess) = self.sessions.get(&session_id) else {
                return;
            };
            if let Some(LivePty::Unix { token, eof: false, write_broken, .. }) = &sess.pty {
                let interest = unix_pty_interest(sess.is_pty_paused(), *write_broken, sess.machine.pty_write_len());
                let _ = self.poller.modify(*token, interest);
            }
        }
        #[cfg(windows)]
        {
            if let Some(sess) = self.sessions.get(&session_id)
                && let Some(LivePty::Windows { bridge, .. }) = &sess.pty
            {
                bridge.set_paused(sess.is_pty_paused());
            }
        }
    }
}

/// Drains up to `budget` bytes of immediately available non-blocking Unix PTY output.
#[cfg(unix)]
pub(crate) fn drain_unix_pty_nonblocking(
    master: &PtyMaster,
    buf: &mut [u8],
    mut budget: usize,
    mut on_bytes: impl FnMut(&[u8]),
) {
    if buf.is_empty() {
        return;
    }
    while budget != 0 {
        let cap = budget.min(buf.len());
        match master.read_nonblocking(&mut buf[..cap]) {
            Ok(NonBlockingRead::Bytes(n)) => {
                budget = budget.saturating_sub(n);
                on_bytes(&buf[..n]);
            }
            _ => break,
        }
    }
}

/// Records a WAL resize event and arms `pending_wal_rollover` if backpressure drops the control record.
pub(super) fn record_wal_resize_with(
    sess: &mut LiveSession,
    at_ms: u64,
    size: GridSize,
    cell_px: CellPx,
    write_resize: impl FnOnce(&WalHandle, u64, GridSize, CellPx) -> bool,
) {
    if sess.wal_has_segment
        && let Some(wal) = &sess.wal
        && !write_resize(wal, at_ms, size, cell_px)
    {
        sess.pending_wal_rollover = true;
    }
}

/// Records a WAL marks-sequence update and arms `pending_wal_rollover` if backpressure drops it.
pub(super) fn record_wal_marks_with(
    sess: &mut LiveSession,
    at_ms: u64,
    prev_marks_seq: u64,
    write_marks: impl FnOnce(&WalHandle, u64, Option<MarksKey>, u64) -> bool,
) {
    let marks_seq = sess.machine.marks_last_seq();
    if sess.wal_has_segment
        && marks_seq != prev_marks_seq
        && let Some(wal) = &sess.wal
        && !write_marks(wal, at_ms, sess.machine.marks_key(), marks_seq)
    {
        sess.pending_wal_rollover = true;
    }
}

/// Computes Unix PTY `Interest` flags from pause state, broken-write latch, and queued input length.
#[cfg(unix)]
pub(crate) const fn unix_pty_interest(paused: bool, write_broken: bool, pending_writes: usize) -> Interest {
    Interest { readable: !paused, writable: !write_broken && pending_writes != 0 }
}

/// Computes the post-poll `write_broken` latch on Unix PTYs: if the slave hung up (`POLLHUP`/
/// `EPOLLHUP`) and queued writes still could not drain, latches `write_broken` so `Interest::WRITE`
/// is disarmed instead of spinning in a level-triggered poll loop.
#[cfg(unix)]
pub(crate) const fn unix_pty_write_broken_after_poll(
    write_broken: bool,
    hangup: bool,
    pending_writes_after_drain: usize,
) -> bool {
    write_broken || (hangup && pending_writes_after_drain != 0)
}
