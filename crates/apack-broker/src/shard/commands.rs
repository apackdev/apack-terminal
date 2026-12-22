//! Session creation, rewind/seek, kill/signal/owns, and stream attachment commands.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use apack_core::flow::OutboundPriority;
use apack_core::lease::ConnId;
use apack_core::marks::MarksMode;
use apack_core::session::{SessionMachine, StreamAttachmentId};
use apack_core::vt::VtEngine;
use apack_os::image_sources::{Scanner as ImageScanner, Worker as ImageWorker};
use apack_os::pty::{PtySpawnConfig, spawn_pty};
#[cfg(unix)]
use apack_os::pty_poller::{Interest, PollToken};
#[cfg(windows)]
use apack_os::pty_windows::ConPtyBridge;
use apack_os::signal::deliver_signal;
use apack_proto::messages::{BrokerMsg, SpawnSpec};
use apack_proto::types::{
    ErrorCode, NonZeroStreamId, RequestId, SessionId, SignalKind, SignalScope, SignalTarget, StreamId, SubFlags,
    ViewportHint,
};
use apack_vt_ghostty::{GhosttyConfig, GhosttyEngine};
use apack_wal::{WalReader, WalWorker, WalWriter};

use crate::config::AUTH_KEY_ENV;
use crate::{fill_random, now_unix_ms};

use super::protocol::ShardCmdPermit;
use super::replay::{
    build_keyframe_engine, maybe_rollover_wal, read_moment, replaying_machine, restore_machine_from_dir,
};
use super::{DEFAULT_SCROLLBACK_LINES, End, LivePty, LiveSession, ReactorEvent, ShardRunner};

impl ShardRunner {
    pub(super) fn spawn_wal(&self, writer: WalWriter) -> apack_wal::WalHandle {
        let wake = self.self_wake.clone();
        WalWorker::spawn_with_rollover_wake(writer, move || wake.wake())
    }

    pub(super) fn handle_spawn(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        spec: SpawnSpec,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if self.tearing_down_all {
            self.emit(ReactorEvent::SpawnOrRewindFailed);
            self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Busy, "broker is shutting down", permit);
            return;
        }
        let scrollback_lines = resolve_scrollback_lines(spec.scrollback_limit);
        let mut vt_cfg = GhosttyConfig::new(spec.size);
        vt_cfg.cell_px = spec.cell_px;
        vt_cfg.scrollback_lines = scrollback_lines;
        vt_cfg.image_store = Some(Arc::clone(&self.shared.image_store));

        let engine = match GhosttyEngine::new(vt_cfg) {
            Ok(e) => e,
            Err(err) => {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                return;
            }
        };

        let marks_mode = match spec.marks_key {
            Some(key) => MarksMode::Keyed(key),
            None => MarksMode::Claimed,
        };
        let mut machine = SessionMachine::new(session_id, engine, spec.resize_policy, marks_mode, spec.cell_px);

        // Optional dual-layer restoration BEFORE spawning the live shell: the keyframe now, its
        // records replayed by the shard within the session's VT budget, the shell's output after them.
        let mut replay = None;
        if let Some(restore_dir) = &spec.restore_from {
            match restore_machine_from_dir(
                &mut machine,
                Path::new(restore_dir),
                &self.shared.wal_registry,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
                scrollback_lines,
                spec.marks_key,
                spec.size,
                spec.cell_px,
            ) {
                Ok(pending) => replay = pending,
                Err(err) => {
                    self.emit(ReactorEvent::SpawnOrRewindFailed);
                    self.send_error(
                        conn,
                        StreamId::CONTROL,
                        req_id,
                        ErrorCode::Pty,
                        &format!("restore failed: {err}"),
                        permit,
                    );
                    return;
                }
            }
        }

        // Optional segmented WAL recording setup.
        let created_ms = now_unix_ms();
        let wal = if let Some(record_dir) = &spec.record_dir {
            let mut uuid = [0u8; 16];
            if let Err(err) = fill_random(&mut uuid) {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err, permit);
                return;
            }
            match WalWriter::open_or_create(
                record_dir,
                uuid,
                created_ms,
                self.shared.wal_config,
                self.shared.wal_registry.clone(),
            ) {
                Ok(writer) => Some(self.spawn_wal(writer)),
                Err(err) => {
                    self.emit(ReactorEvent::SpawnOrRewindFailed);
                    self.send_error(
                        conn,
                        StreamId::CONTROL,
                        req_id,
                        ErrorCode::Pty,
                        &format!("recording failed: {err}"),
                        permit,
                    );
                    return;
                }
            }
        } else {
            None
        };

        // Spawn OS PTY process. Never leak `AUTH_KEY_ENV` or `spec.marks_key` into child env!
        let (shell, args) = match spec.argv.split_first() {
            Some((prog, rest)) => (Some(prog.clone()), rest.to_vec()),
            None => (None, Vec::new()),
        };
        let pty_cfg = PtySpawnConfig {
            size: spec.size,
            cell_px: spec.cell_px,
            shell,
            args,
            env: spec.env,
            unset: vec![String::from(AUTH_KEY_ENV)],
            cwd: spec.cwd,
        };
        let mut spawned = match spawn_pty(&pty_cfg) {
            Ok(s) => s,
            Err(err) => {
                if let Some(w) = wal {
                    self.shared.wal_reaper.close_async(w);
                }
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(conn, StreamId::CONTROL, req_id, err.error_code(), &err.to_string(), permit);
                return;
            }
        };

        // Register PTY with shard multiplexer; kill & reap child if registration fails.
        // Keep `master` alive until the child is terminated on Windows (so `ClosePseudoConsole`
        // never blocks on a live child), and drop `master` BEFORE `child.wait()` on all platforms
        // so macOS/BSD `ttydrain()` releases any child waiting for unread master bytes (`L5`).
        #[cfg(unix)]
        let live_pty: Result<LivePty, (apack_os::pty::PtyMaster, ErrorCode, String)> = {
            let token = PollToken(session_id.get());
            match self.poller.register(token, spawned.master.fd(), Interest::READ) {
                Ok(()) => {
                    self.token_to_session.insert(token, session_id);
                    Ok(LivePty::Unix { master: spawned.master, token, eof: false, write_broken: false })
                }
                Err(err) => Err((spawned.master, ErrorCode::Pty, err.to_string())),
            }
        };

        #[cfg(windows)]
        let live_pty: Result<LivePty, (apack_os::pty::PtyMaster, ErrorCode, String)> = {
            let wake = self.self_wake.clone();
            ConPtyBridge::start_returning_master(spawned.master, move || wake.wake())
                .map(|bridge| LivePty::Windows { bridge, eof: false, write_broken: false })
                .map_err(|(master, err)| (master, err.error_code(), err.to_string()))
        };

        let live_pty = match live_pty {
            Ok(pty) => pty,
            Err((master, code, msg)) => {
                if let Some(w) = wal {
                    self.shared.wal_reaper.close_async(w);
                }
                #[cfg(windows)]
                {
                    // Close the `KILL_ON_JOB_CLOSE` job, terminate the child, and wait for exit
                    // BEFORE dropping `master` (`ClosePseudoConsole`), since Windows has no BSD
                    // `ttydrain()` and `MasterInner` closes pipe handles before `ClosePseudoConsole`.
                    drop(spawned.tree);
                    let _ = spawned.killer.kill();
                    let _ = spawned.child.wait();
                    drop(master);
                }
                #[cfg(unix)]
                {
                    let _ = deliver_signal(spawned.pid, SignalKind::Kill, SignalScope::Group);
                    let _ = spawned.killer.kill();
                    drop(master);
                    let _ = spawned.child.wait();
                }
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(conn, StreamId::CONTROL, req_id, code, &msg, permit);
                return;
            }
        };

        let pid_target = i32::try_from(spawned.pid).ok().and_then(SignalTarget::new);
        let kept = spec.kept;
        let (image_scanner, image_worker) = if spec.image_files {
            (Some(ImageScanner::default()), Some(Arc::new(ImageWorker::default())))
        } else {
            (None, None)
        };
        let mut live_sess = LiveSession {
            machine,
            pty: Some(live_pty),
            child: Some(spawned.child),
            killer: Some(spawned.killer),
            tree: spawned.tree,
            pid: pid_target,
            kept,
            rewound: false,
            created_ms,
            wal,
            wal_has_segment: false,
            wal_stage: Default::default(),
            pending_wal_rollover: false,
            wal_images_gen: 0,
            wal_written_blobs: HashMap::new(),
            wal_blob_retry_needed: false,
            rewind_reader: None,
            rewind_at_ms: 0,
            last_activity: Instant::now(),
            compressed_idle: false,
            paused_by_stream: false,
            paused_by_raw_flow: false,
            paused_by_pty_inflight: false,
            pty_inflight: Arc::new(AtomicUsize::new(0)),
            ending: None,
            view_slot_free: HashSet::new(),
            raw: Default::default(),
            image_scanner,
            image_worker,
            image_ticket: 0,
            pending_image: None,
            pending_image_feed: None,
            pending_image_tail: Vec::new(),
            reaped_exit: None,
            tail_drained: false,
            exit_drain: None,
            wait_holds: std::collections::HashMap::new(),
            vt_budget: super::VtBudget::default(),
            vt_backlog: Vec::new(),
            replay,
        };

        // Persist any restored image blobs BEFORE starting segment 0's KeyframeV2 via the unified
        // blob-gated rollover path (deferring cleanly if large restored blobs fill WAL backlog).
        if live_sess.wal.is_some() {
            live_sess.pending_wal_rollover = true;
            maybe_rollover_wal(
                &mut live_sess,
                created_ms,
                true,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
                &self.shared.wal_reaper,
            );
        }

        self.sessions.insert(session_id, live_sess);
        self.load.store(self.sessions.len(), Ordering::Relaxed);

        self.emit(ReactorEvent::SessionRegistered {
            session: session_id,
            owner: conn,
            shard_idx: self.shard_idx,
            rewound: false,
            kept,
        });
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Spawned { session: session_id, pid: pid_target },
            permit,
        });
    }

    pub(super) fn handle_rewind(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        record_dir: &str,
        at_ms: Option<u64>,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if self.tearing_down_all {
            self.emit(ReactorEvent::SpawnOrRewindFailed);
            self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Busy, "broker is shutting down", permit);
            return;
        }
        let reader = match WalReader::open(record_dir, &self.shared.wal_registry) {
            Ok(r) => r,
            Err(err) => {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(
                    conn,
                    StreamId::CONTROL,
                    req_id,
                    ErrorCode::Pty,
                    &format!("rewind failed: {err}"),
                    permit,
                );
                return;
            }
        };
        let Some((first_ms, last_ms)) = reader.span() else {
            self.emit(ReactorEvent::SpawnOrRewindFailed);
            self.send_error(
                conn,
                StreamId::CONTROL,
                req_id,
                ErrorCode::Malformed,
                "recording contains no segments",
                permit,
            );
            return;
        };
        let target_ms = at_ms.map_or(last_ms, |t| first_ms.saturating_add(t).min(last_ms));
        let duration_ms = last_ms.saturating_sub(first_ms);

        let (slice, target_ms) = match read_moment(&reader, target_ms, &self.shared.image_store) {
            Ok(Some(s)) => s,
            Ok(None) => {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(
                    conn,
                    StreamId::CONTROL,
                    req_id,
                    ErrorCode::Malformed,
                    "recording has no seek slice",
                    permit,
                );
                return;
            }
            Err(err) => {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(
                    conn,
                    StreamId::CONTROL,
                    req_id,
                    ErrorCode::Pty,
                    &format!("rewind read failed: {err}"),
                    permit,
                );
                return;
            }
        };

        let fresh_engine = match build_keyframe_engine(
            &slice,
            &self.shared.engine_abi_hash,
            &self.shared.image_store,
            DEFAULT_SCROLLBACK_LINES,
        ) {
            Ok(e) => e,
            Err(err) => {
                self.emit(ReactorEvent::SpawnOrRewindFailed);
                self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                return;
            }
        };

        let (machine, replay) = replaying_machine(session_id, fresh_engine, slice);
        let actual_offset_ms = target_ms.saturating_sub(first_ms);

        self.sessions.insert(
            session_id,
            LiveSession {
                machine,
                pty: None,
                child: None,
                killer: None,
                tree: None,
                pid: None,
                kept: false,
                rewound: true,
                created_ms: reader.meta().created_ms,
                wal: None,
                wal_has_segment: false,
                wal_stage: Default::default(),
                pending_wal_rollover: false,
                wal_images_gen: 0,
                wal_written_blobs: HashMap::new(),
                wal_blob_retry_needed: false,
                rewind_reader: Some(reader),
                rewind_at_ms: actual_offset_ms,
                last_activity: Instant::now(),
                compressed_idle: false,
                paused_by_stream: false,
                paused_by_raw_flow: false,
                paused_by_pty_inflight: false,
                pty_inflight: Arc::new(AtomicUsize::new(0)),
                ending: None,
                view_slot_free: HashSet::new(),
                raw: Default::default(),
                image_scanner: None,
                image_worker: None,
                image_ticket: 0,
                pending_image: None,
                pending_image_feed: None,
                pending_image_tail: Vec::new(),
                reaped_exit: None,
                tail_drained: false,
                exit_drain: None,
                wait_holds: std::collections::HashMap::new(),
                vt_budget: super::VtBudget::default(),
                vt_backlog: Vec::new(),
                replay: Some(replay),
            },
        );
        self.load.store(self.sessions.len(), Ordering::Relaxed);

        self.emit(ReactorEvent::SessionRegistered {
            session: session_id,
            owner: conn,
            shard_idx: self.shard_idx,
            rewound: true,
            kept: false,
        });
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Rewound { session: session_id, duration_ms, at_ms: actual_offset_ms },
            permit,
        });
    }

    pub(super) fn handle_seek(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        at_ms: u64,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let mut effects = Vec::new();
        let actual_offset_ms = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                self.send_no_such_session(conn, req_id, permit);
                return;
            };
            let Some(reader) = &sess.rewind_reader else {
                self.send_error(
                    conn,
                    StreamId::CONTROL,
                    req_id,
                    ErrorCode::Malformed,
                    "session is not a rewound recording",
                    permit,
                );
                return;
            };
            let Some((first_ms, last_ms)) = reader.span() else {
                self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Malformed, "recording is empty", permit);
                return;
            };
            let target_ms = first_ms.saturating_add(at_ms).min(last_ms);
            let (slice, target_ms) = match read_moment(reader, target_ms, &self.shared.image_store) {
                Ok(Some(s)) => s,
                Ok(None) => {
                    self.send_error(
                        conn,
                        StreamId::CONTROL,
                        req_id,
                        ErrorCode::Malformed,
                        "seek target missing",
                        permit,
                    );
                    return;
                }
                Err(err) => {
                    self.send_error(
                        conn,
                        StreamId::CONTROL,
                        req_id,
                        ErrorCode::Pty,
                        &format!("seek failed: {err}"),
                        permit,
                    );
                    return;
                }
            };

            let fresh_engine = match build_keyframe_engine(
                &slice,
                &self.shared.engine_abi_hash,
                &self.shared.image_store,
                DEFAULT_SCROLLBACK_LINES,
            ) {
                Ok(e) => e,
                Err(err) => {
                    self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                    return;
                }
            };

            sess.install_restored_engine(fresh_engine, slice, None, true, &mut effects);
            let actual = target_ms.saturating_sub(first_ms);
            sess.rewind_at_ms = actual;
            actual
        };

        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::Sought { at_ms: actual_offset_ms },
            permit: permit.clone(),
        });
        self.apply_effects_with_permit(session_id, effects, permit);
    }

    pub(super) fn handle_kill(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        if !self.sessions.contains_key(&session_id) {
            self.send_no_such_session(conn, req_id, permit);
            return;
        }
        self.end_session(session_id, End::Kill);
        self.send_ok(conn, StreamId::CONTROL, req_id, permit);
    }

    pub(super) fn handle_signal(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        signal: SignalKind,
        scope: SignalScope,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let Some(sess) = self.sessions.get(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let Some(pid) = sess.pid else {
            self.send_error(
                conn,
                StreamId::CONTROL,
                req_id,
                ErrorCode::Malformed,
                "session has no live process",
                permit,
            );
            return;
        };
        match deliver_signal(pid.pid() as u32, signal, scope) {
            Ok(()) => self.send_ok(conn, StreamId::CONTROL, req_id, permit),
            Err(err) => self.send_error(conn, StreamId::CONTROL, req_id, err.error_code(), &err.to_string(), permit),
        }
    }

    pub(super) fn handle_owns(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        pid: SignalTarget,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let Some(sess) = self.sessions.get(&session_id) else {
            self.send_no_such_session(conn, req_id, permit);
            return;
        };
        let owned = match &sess.tree {
            Some(tree) => match tree.owns(pid.pid() as u32) {
                Ok(v) => v,
                Err(err) => {
                    self.send_error(conn, StreamId::CONTROL, req_id, ErrorCode::Pty, &err.to_string(), permit);
                    return;
                }
            },
            None => false,
        };
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: None,
            req_id,
            priority: OutboundPriority::Control,
            msg: BrokerMsg::OwnsReply { owned },
            permit,
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_attach(
        &mut self,
        session_id: SessionId,
        conn: ConnId,
        req_id: RequestId,
        stream_id: NonZeroStreamId,
        attachment_id: StreamAttachmentId,
        flags: SubFlags,
        initial_viewport: Option<ViewportHint>,
        already_detached: bool,
        permit: Option<Arc<ShardCmdPermit>>,
    ) {
        let mut effects = Vec::new();
        let reply = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                self.send_no_such_session(conn, req_id, permit);
                return;
            };
            // If a priority `Detach` already overtook this queued `Attach`, skip mutating session
            // state (`attach_stream`, viewport resize / `SIGWINCH`, WAL `Resize`, and view publish)
            // and emit only the correlated `Attached` reply so the stream's request ID resolves cleanly.
            if !already_detached {
                sess.machine.attach_stream((conn, stream_id), attachment_id, flags, initial_viewport, &mut effects);
                if flags.contains(SubFlags::VIEW) {
                    sess.view_slot_free.insert(attachment_id);
                }
                if flags.contains(SubFlags::RAW_OUTPUT) {
                    sess.raw.active.insert(attachment_id, ((conn, stream_id), sess.raw.shed));
                }
            }
            let meta = sess.machine.vt().meta();
            let foreground = match &sess.pty {
                #[cfg(unix)]
                Some(LivePty::Unix { master, .. }) => master.foreground_process(),
                _ => None,
            };
            BrokerMsg::Attached {
                session: session_id,
                stream_id,
                size: meta.size,
                epoch: meta.epoch,
                first_active_line: meta.first_active_line,
                scrollback_lines: meta.scrollback_lines,
                foreground,
                statuses: sess.machine.active_statuses(),
            }
        };
        if already_detached {
            self.emit(ReactorEvent::SendMsg {
                conn,
                stream_id: StreamId::CONTROL,
                attachment: Some(attachment_id),
                req_id,
                priority: OutboundPriority::Control,
                msg: reply,
                permit,
            });
            return;
        }
        self.emit(ReactorEvent::SendMsg {
            conn,
            stream_id: StreamId::CONTROL,
            attachment: Some(attachment_id),
            req_id,
            priority: OutboundPriority::Control,
            msg: reply,
            permit: permit.clone(),
        });
        self.apply_effects_with_permit(session_id, effects, permit);
    }
}

/// Resolves `SpawnSpec::scrollback_limit` (`0` selects [`DEFAULT_SCROLLBACK_LINES`], clamped to
/// [`apack_proto::MAX_SCROLLBACK_LINES`]).
pub(crate) fn resolve_scrollback_lines(limit: u32) -> usize {
    let requested = if limit == 0 { DEFAULT_SCROLLBACK_LINES } else { limit as usize };
    requested.min(apack_proto::MAX_SCROLLBACK_LINES as usize)
}
