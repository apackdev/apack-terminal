//! Off-shard Kitty graphics named-source (`t=f` / `t=s`) probing, dispatch, and inline feeding.

use std::collections::VecDeque;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use apack_core::session::SessionEffect;
use apack_core::time::WallMs;
use apack_core::vt::{VtEngine, VtEvent};
use apack_os::image_sources::{
    Body, Load, Loaded, QUIET as IMAGE_SOURCE_QUIET, Quiet as ImageQuiet, Refused as ImageRefused, says_unreadable,
};
use apack_proto::types::SessionId;
use apack_vt_ghostty::NamedImageProbe;

use crate::{now_monotonic_ms, now_unix_ms};

use super::{ShardCmd, ShardRunner};

/// How to emit a Kitty graphics refusal if an off-shard named-source read fails or times out.
pub(super) enum ImageRefusal {
    /// Core already emitted a native `EINVAL: invalid data` reply during `Load::asked()` probe.
    Said { reply: String, quiet: ImageQuiet },
    /// Unaskable command (`!askable() && read_unasked()`): feed validated `Load::refusal()` probe to core.
    ByCore(Option<NamedImageProbe>),
}

/// State for the single in-flight off-shard Kitty named-source load on a session.
pub(super) struct PendingImageLoad {
    pub(super) ticket: u64,
    pub(super) refusal: ImageRefusal,
}

/// Incremental Tier-1 feed state for a loaded Kitty named-source inline body (`M4`).
///
/// Fed in bounded slices under `LiveSession::vt_budget` in Tier 1 so an 85 MiB base64 body never
/// blocks Tier 0 priority commands or sibling sessions on the same shard.
pub(super) struct PendingImageFeed {
    body: Body,
    pending_chunks: VecDeque<Vec<u8>>,
    offset: usize,
    pub(super) st: Vec<u8>,
    pub(super) is_query: bool,
}

impl ShardRunner {
    pub(super) fn dispatch_image_load(
        &mut self,
        session_id: SessionId,
        load: Load,
        refusal: ImageRefusal,
        tail: &[u8],
    ) {
        let (worker, ticket) = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                return;
            };
            let Some(worker) = sess.image_worker.as_ref().map(Arc::clone) else {
                return;
            };
            sess.image_ticket = sess.image_ticket.wrapping_add(1);
            let ticket = sess.image_ticket;
            sess.pending_image = Some(PendingImageLoad { ticket, refusal });
            sess.pending_image_tail.extend_from_slice(tail);
            (worker, ticket)
        };

        let mailbox = Arc::clone(&self.mailbox);
        let wake = self.self_wake.clone();
        let spawned = thread::Builder::new().name(format!("apack-img-{}", session_id.get())).spawn(move || {
            let loaded = worker.run(IMAGE_SOURCE_QUIET, move |progress| load.read_with(progress));
            {
                let mut state = mailbox.lock().unwrap_or_else(|e| e.into_inner());
                state.push_back(ShardCmd::ImageSourceLoaded { session_id, ticket, loaded }, None);
                state.woken = true;
            }
            wake.wake();
        });
        if spawned.is_err() {
            // Queue the failure via the mailbox instead of recursing synchronously so thread
            // exhaustion cannot overflow the shard stack on consecutive named-source commands.
            {
                let mut state = self.mailbox.lock().unwrap_or_else(|e| e.into_inner());
                state.push_back(ShardCmd::ImageSourceLoaded { session_id, ticket, loaded: None }, None);
                state.woken = true;
            }
            self.self_wake.wake();
        }
        self.sync_pty_interest(session_id);
    }

    pub(super) fn handle_image_source_loaded(&mut self, session_id: SessionId, ticket: u64, loaded: Option<Loaded>) {
        let mut effects = Vec::new();
        let tail = {
            let Some(sess) = self.sessions.get_mut(&session_id) else {
                return;
            };
            if sess.pending_image.as_ref().is_none_or(|p| p.ticket != ticket) {
                return;
            }
            let pending = sess.pending_image.take().expect("checked pending_image");
            let body_res = match loaded {
                Some(loaded) => loaded.body(),
                None => Err(ImageRefused::InvalidData),
            };
            match body_res {
                Ok(body) => {
                    let query_bytes = body.query_bytes();
                    let is_query = query_bytes.is_some();
                    if is_query {
                        sess.machine.vt_mut().set_kitty_command_bytes(query_bytes);
                    }
                    super::replay::detach_failed_wal(sess, &self.shared.wal_reaper);
                    // The body leaves the parser inside its APC between pieces, so it is recorded
                    // whole or not at all, with the String Terminator that closes the command
                    // (the tail's first bytes), which is fed with it in Tier 1 under `vt_budget`.
                    sess.begin_whole_wal_batch();
                    let st_len = leading_st_len(&sess.pending_image_tail);
                    let st: Vec<u8> = sess.pending_image_tail.drain(..st_len).collect();
                    sess.pending_image_feed =
                        Some(PendingImageFeed { body, pending_chunks: VecDeque::new(), offset: 0, st, is_query });
                    // Keep PTY reads paused and `pending_image_tail` buffered until Tier 1 finishes
                    // feeding `pending_image_feed`; `ShardRunner::run` calls `feed_pending_images`
                    // immediately after `drain_mailbox`.
                    return;
                }
                Err(why) => match pending.refusal {
                    ImageRefusal::Said { reply, quiet } => {
                        if quiet != ImageQuiet::Failures {
                            let msg = why.reworded(&reply);
                            sess.machine.enqueue_pty_reply(msg.as_bytes(), &mut effects);
                        }
                    }
                    ImageRefusal::ByCore(refusal_probe) => {
                        if let Some(probe) = refusal_probe {
                            feed_probe(sess, &probe, &mut effects, |_| true);
                        }
                    }
                },
            }
            // A refusal's probe is given to the WAL with the tail, which a dispatched load always
            // has: it starts with the command's String Terminator.
            std::mem::take(&mut sess.pending_image_tail)
        };

        self.apply_effects_inner(session_id, effects, false, None);
        if !tail.is_empty() {
            self.ingest_pty_bytes(session_id, &tail);
        }
        self.sync_pty_interest(session_id);
        self.try_reap_session(session_id);
    }

    /// Tier 1: incrementally feeds any loaded Kitty named-source inline body within each session's
    /// [`super::VtBudget`], keeping the whole-batch WAL invariant and finishing with `st` + `tail`.
    pub(crate) fn feed_pending_images(&mut self) {
        let ids: Vec<SessionId> =
            self.sessions.iter().filter(|(_, s)| s.pending_image_feed.is_some()).map(|(&id, _)| id).collect();
        let turn = self.turn;
        for id in ids {
            let now_ms = now_unix_ms();
            let wall = WallMs::from_millis(now_ms);
            let now = now_monotonic_ms();
            let mut effects = Vec::new();
            let mut finished_st_and_tail: Option<(Vec<u8>, Vec<u8>)> = None;

            if let Some(sess) = self.sessions.get_mut(&id) {
                let Some(mut feed) = sess.pending_image_feed.take() else {
                    continue;
                };
                sess.last_activity = Instant::now();
                sess.compressed_idle = false;
                sess.vt_budget.enter(turn);
                let mut last = Instant::now();
                let mut pace_with = |budget: &mut super::VtBudget, fed: usize| {
                    let at = Instant::now();
                    if fed != 0 {
                        budget.charge_slice(fed, at.saturating_duration_since(last));
                        last = at;
                    }
                    budget.allowance(turn)
                };

                let mut finished = false;
                while !sess.vt_budget.exhausted(turn) {
                    if feed.pending_chunks.is_empty() {
                        match feed.body.next() {
                            Some(piece) => {
                                // Split at the piece's String Terminator so the WAL sees the
                                // return to ground before the next chunk's APC opens.
                                match split_st_ground_chunk(&piece) {
                                    Some((before, after)) => {
                                        if !before.is_empty() {
                                            feed.pending_chunks.push_back(before.to_vec());
                                        }
                                        if !after.is_empty() {
                                            feed.pending_chunks.push_back(after.to_vec());
                                        }
                                    }
                                    None => feed.pending_chunks.push_back(piece),
                                }
                                feed.offset = 0;
                                continue;
                            }
                            None => {
                                if !feed.st.is_empty() {
                                    let st_slice = &feed.st;
                                    sess.feed_vt(st_slice, |machine, _, input| {
                                        machine.on_vt_feed_with(now, wall, &mut effects, |vt, evs| vt.feed(input, evs));
                                        (input.len(), ())
                                    });
                                }
                                if !sess.flush_wal_output_whole(now_ms) {
                                    sess.pending_wal_rollover = true;
                                }
                                if feed.is_query {
                                    sess.machine.vt_mut().set_kitty_command_bytes(None);
                                }
                                finished = true;
                                break;
                            }
                        }
                    }

                    let Some(front) = feed.pending_chunks.front() else {
                        continue;
                    };
                    let remaining = &front[feed.offset..];
                    let consumed = sess
                        .feed_vt(remaining, |machine, budget, input| {
                            let n = machine.on_vt_feed_with(now, wall, &mut effects, |vt, evs| {
                                vt.feed_paced(input, false, evs, &mut |fed| pace_with(budget, fed)).0
                            });
                            (n, ())
                        })
                        .0;
                    feed.offset = feed.offset.saturating_add(consumed);
                    if feed.offset >= front.len() {
                        feed.pending_chunks.pop_front();
                        feed.offset = 0;
                    } else {
                        break;
                    }
                }
                sess.vt_budget.charge(last.elapsed());

                if finished {
                    let tail = std::mem::take(&mut sess.pending_image_tail);
                    if tail.is_empty() || sess.pending_wal_rollover {
                        let at_ground = sess.machine.vt().at_ground();
                        super::replay::flush_wal_rollover_and_blobs(
                            sess,
                            now_ms,
                            at_ground,
                            &self.shared.engine_abi_hash,
                            &self.shared.image_store,
                            &self.shared.wal_reaper,
                        );
                    }
                    finished_st_and_tail = Some((feed.st, tail));
                } else {
                    sess.pending_image_feed = Some(feed);
                }
            }

            if let Some((st, tail)) = finished_st_and_tail {
                // Read with the tail, fed with the body: counted and published as output before the rest.
                self.publish_pty_output(id, &st);
                self.apply_effects_inner(id, effects, false, None);
                if !tail.is_empty() {
                    self.ingest_pty_bytes(id, &tail);
                }
                self.sync_pty_interest(id);
                self.try_reap_session(id);
            } else {
                self.apply_effects_inner(id, effects, false, None);
            }
        }
    }
}

/// Returns the byte length of a leading APC terminator (`\x1b\\`, C1 `\x9c`, or a split/escaping
/// leading `\x1b` which triggers `apc_end` in `libghostty-vt`), or `0` if none is present.
pub(crate) fn leading_st_len(bytes: &[u8]) -> usize {
    if bytes.starts_with(b"\x1b\\") {
        2
    } else if bytes.starts_with(b"\x9c") || bytes.starts_with(b"\x1b") {
        1
    } else {
        0
    }
}

/// Splits a resolved Kitty chunk right after its `\x1b\\` String Terminator so the WAL writer
/// observes the return-to-ground transition before opening the next inline APC chunk.
pub(crate) fn split_st_ground_chunk(piece: &[u8]) -> Option<(&[u8], &[u8])> {
    let st_pos = piece.windows(2).position(|w| w == b"\x1b\\")?;
    Some(piece.split_at(st_pos + 2))
}

/// Determines whether a non-`EINVAL: invalid data` reply from a `Load::asked()` probe should be
/// forwarded to the PTY according to the original command's `q=` quietness level.
pub(crate) fn should_forward_probe_reply(reply: &str, quiet: ImageQuiet) -> bool {
    match quiet {
        ImageQuiet::No => true,
        ImageQuiet::Ok => !reply.ends_with(";OK\x1b\\"),
        ImageQuiet::Failures => false,
    }
}

/// Feeds `probe` to the session's VT engine (through [`super::LiveSession::feed_vt`], so it is
/// recorded as it is fed), queueing as PTY replies the device responses `forward` accepts and
/// returning the first one.
fn feed_probe(
    sess: &mut super::LiveSession,
    probe: &NamedImageProbe,
    effects: &mut Vec<SessionEffect>,
    mut forward: impl FnMut(&str) -> bool,
) -> Option<String> {
    // Record the same in-flight `m=1` abandon prefix into the WAL that `feed_named_probe` feeds
    // to the live VT (skipped on `a=q` queries, which must not abort unrelated `m=1` transfers)
    // so WAL replay/rewind/restore cannot diverge (`L1`).
    let abandon = if probe.is_query() { &[][..] } else { apack_vt_ghostty::NAMED_PROBE_ABANDON };
    let mut recorded = Vec::with_capacity(abandon.len() + probe.as_bytes().len());
    recorded.extend_from_slice(abandon);
    recorded.extend_from_slice(probe.as_bytes());
    let (_, events) = sess.feed_vt(&recorded, |machine, _, input| {
        let mut events = Vec::new();
        machine.vt_mut().feed_named_probe(probe, &mut events);
        (input.len(), events)
    });
    let mut first = None;
    for ev in events {
        if let VtEvent::DeviceResponse(resp) = ev {
            let text = String::from_utf8_lossy(&resp).into_owned();
            if forward(&text) {
                sess.machine.enqueue_pty_reply(&resp, effects);
            }
            first.get_or_insert(text);
        }
    }
    first
}

/// Probes a named Kitty graphics command against `libghostty-vt` with NUL payload (`AA==`) and
/// returns `Some(ImageRefusal)` when the command should be dispatched to the off-shard `Worker`.
/// The probe is fed like any output ([`feed_probe`]), so the recording holds it.
pub(super) fn probe_named_image_load(
    sess: &mut super::LiveSession,
    load: &Load,
    effects: &mut Vec<SessionEffect>,
) -> Option<ImageRefusal> {
    if load.askable() {
        let probe = NamedImageProbe::parse(load.asked())?;
        // The asked probe's reply is forwarded (or not) below, once it is known what it says.
        let reply = feed_probe(sess, &probe, effects, |_| false)?;
        if says_unreadable(&reply) {
            Some(ImageRefusal::Said { reply, quiet: load.quiet() })
        } else {
            if should_forward_probe_reply(&reply, load.quiet()) {
                sess.machine.enqueue_pty_reply(reply.as_bytes(), effects);
            }
            None
        }
    } else if load.read_unasked() {
        Some(ImageRefusal::ByCore(NamedImageProbe::parse(load.refusal())))
    } else {
        if let Some(probe) = NamedImageProbe::parse(load.refusal()) {
            feed_probe(sess, &probe, effects, |_| true);
        }
        None
    }
}
