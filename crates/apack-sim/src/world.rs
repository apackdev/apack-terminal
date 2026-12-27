//! Deterministic seeded simulation world connecting clients, `BrokerCore`, and `SessionMachine<MockVt>`.
//!
//! Runs completely in-memory over virtual [`TimestampMs`], verifying wire round-trip totality,
//! differential view-replication fidelity (rows, cursor, modes, scrollback, first_active_line,
//! images_gen), every raw output byte delivered or reported dropped, session state rebuilt from events,
//! exact keyed-mark forgery & replay immunity, `SearchWatch` ground-truth parity across
//! resizes/alt-screen/eviction, DEC 2026 hold bounds, and the outcome of every wait.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use apack_core::auth::{AuthConfig, AuthSecret, compute_client_proof};
use apack_core::broker::{BrokerAction, BrokerCore, CloseReason};
use apack_core::lease::ConnId;
use apack_core::marks::MarksMode;
use apack_core::session::{SessionEffect, SessionMachine, StreamAttachmentId, StreamKey};
use apack_core::time::TimestampMs;
use apack_core::vt::VtEngine;
use apack_proto::frame::FrameDecoder;
use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, decode_broker_frame};
use apack_proto::types::{
    CellPx, CellSpan, CommandOutcome, CommandRecord, CursorShape, CursorState, FrameCredit, GridSize, MarksKey,
    NonZeroStreamId, RequestId, ResizePolicy, SessionId, StatusRecord, StreamId, SubFlags, ViewModes, ViewportHint,
    VouchedExitCode, WaitCondition, WaitOutcome,
};
use apack_proto::{MAX_COMMANDS, MAX_SEARCH_MATCHES, PROTOCOL_VERSION};

use crate::mock_vt::MockVt;

/// Deterministic xorshift64* PRNG for repeatable chaos simulation.
#[derive(Debug, Clone)]
pub struct Rng64 {
    state: u64,
}

impl Rng64 {
    /// Creates a new PRNG from `seed` (mapping `0` to a fixed non-zero constant).
    pub fn new(seed: u64) -> Self {
        Self { state: if seed == 0 { 0x9E37_79B9_7F4A_7C15 } else { seed } }
    }

    /// Generates the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Generates a pseudo-random index in `0..upper`.
    pub fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

/// Client-side reconstructed view projection verifying differential `FrameUpdate` fidelity.
#[derive(Debug, Clone)]
pub struct ClientViewModel {
    /// Last applied frame sequence number (must increase strictly monotonically).
    pub last_seq: u64,
    /// Active epoch.
    pub epoch: u64,
    /// Grid dimensions.
    pub size: GridSize,
    /// Monotonic epoch-local line number of viewport row `0`.
    pub first_active_line: u64,
    /// Scrollback depth reported in the last frame.
    pub scrollback_lines: u64,
    /// Last cursor state applied.
    pub cursor: CursorState,
    /// Last view modes applied.
    pub modes: ViewModes,
    /// Last images generation counter applied.
    pub images_gen: u64,
    /// Reconstructed viewport row strings (`len == size.rows`).
    pub rows: Vec<String>,
}

impl ClientViewModel {
    /// Creates an empty client view projection.
    pub fn new(size: GridSize) -> Self {
        Self {
            last_seq: 0,
            epoch: 0,
            size,
            first_active_line: 0,
            scrollback_lines: 0,
            cursor: CursorState { col: 0, row: 0, shape: CursorShape::Block, blinking: false, hidden: false },
            modes: ViewModes::default(),
            images_gen: 0,
            rows: vec![String::new(); usize::from(size.rows.get())],
        }
    }

    /// Applies a broker `FrameUpdate`, asserting strict monotonicity and valid row indices.
    pub fn apply_frame(&mut self, frame: &FrameUpdate) {
        assert!(frame.seq > self.last_seq, "frame seq regressed: {} <= {}", frame.seq, self.last_seq);
        self.last_seq = frame.seq;
        let height = usize::from(frame.size.rows.get());
        if frame.epoch != self.epoch || frame.size != self.size {
            assert!(
                frame.full_sync,
                "broker must set full_sync=true on epoch ({} -> {}) or size ({:?} -> {:?}) change",
                self.epoch, frame.epoch, self.size, frame.size
            );
        }
        if frame.full_sync {
            self.epoch = frame.epoch;
            self.size = frame.size;
            self.rows = vec![String::new(); height];
        } else if frame.scroll_delta > 0 {
            let shift = (frame.scroll_delta as usize).min(height);
            self.rows.drain(0..shift);
            self.rows.resize(height, String::new());
        } else if frame.scroll_delta < 0 {
            let shift = (frame.scroll_delta.unsigned_abs() as usize).min(height);
            self.rows.truncate(height - shift);
            for _ in 0..shift {
                self.rows.insert(0, String::new());
            }
        }
        self.first_active_line = frame.first_active_line;
        self.scrollback_lines = frame.scrollback_lines;
        self.cursor = frame.cursor;
        self.modes = frame.modes;
        self.images_gen = frame.images_gen;
        for row in &frame.rows {
            assert!(
                row.line >= frame.first_active_line,
                "frame row line {} below viewport start {}",
                row.line,
                frame.first_active_line
            );
            let idx = (row.line - frame.first_active_line) as usize;
            assert!(idx < height, "frame row index {idx} out of viewport height {height}");
            self.rows[idx] = row.text.clone();
        }
    }
}

/// Client-side reconstructed search highlight projection verifying `SearchMatches` + `SearchDelta` parity.
#[derive(Debug, Clone)]
pub struct ClientSearchModel {
    /// Active query.
    pub query: String,
    /// Case sensitivity.
    pub case_sensitive: bool,
    /// Last applied epoch.
    pub epoch: u64,
    /// Current reconstructed match spans.
    pub matches: Vec<CellSpan>,
    /// Whether the broker last said there were more matches than [`MAX_SEARCH_MATCHES`].
    pub truncated: bool,
    /// Every `truncated` the broker sent, in order (`SearchMatches` and applied `SearchDelta`s).
    pub truncated_history: Vec<bool>,
}

impl ClientSearchModel {
    /// Creates an empty client search projection.
    pub fn new(query: String, case_sensitive: bool) -> Self {
        Self { query, case_sensitive, epoch: 0, matches: Vec::new(), truncated: false, truncated_history: Vec::new() }
    }

    /// Applies a full `SearchMatches` snapshot.
    pub fn apply_full(&mut self, epoch: u64, matches: Vec<CellSpan>, truncated: bool) {
        self.epoch = epoch;
        self.matches = matches;
        self.truncated = truncated;
        self.truncated_history.push(truncated);
    }

    /// Applies an incremental `SearchDelta` replacing `[from_line, to_line)`.
    pub fn apply_delta(&mut self, epoch: u64, from_line: u64, to_line: u64, added: Vec<CellSpan>, truncated: bool) {
        if epoch != self.epoch {
            return;
        }
        self.truncated = truncated;
        self.truncated_history.push(truncated);
        self.matches.retain(|s| s.start.line < from_line || s.start.line >= to_line);
        self.matches.extend(added);
        self.matches.sort_by_key(|s| (s.start.line, s.start.col, s.end.line, s.end.col));
    }
}

/// What a `SUB_RAW_OUTPUT` client was sent of a session's output, checked against all there was to send.
#[derive(Debug, Clone, Default)]
struct RawReader {
    /// Everything the session printed since the client attached.
    printed: Vec<u8>,
    /// How much of it the client has, or was told it lost.
    told_of: usize,
    /// How much of it the client was told it lost.
    dropped: usize,
    backpressure: bool,
}

impl RawReader {
    /// Takes in `text`, which must be what the session printed next.
    fn receive(&mut self, text: &str) {
        for ch in text.chars() {
            let next = &self.printed[self.told_of..];
            let mut utf8 = [0; 4];
            let ch = ch.encode_utf8(&mut utf8);
            self.told_of += if next.starts_with(ch.as_bytes()) {
                ch.len()
            } else {
                let invalid =
                    next.utf8_chunks().next().filter(|c| c.valid().is_empty()).map_or(0, |c| c.invalid().len());
                assert!(ch == "\u{FFFD}" && invalid > 0, "{ch:?} where {:?} was printed", &next[..next.len().min(8)]);
                invalid
            };
        }
    }

    fn assert_told_of_everything(&self) {
        let left = &self.printed[self.told_of..];
        assert!(left.is_empty(), "a raw reader never heard of its last {} bytes: {left:?}", left.len());
    }

    fn told_dropped(&mut self, bytes: u64) {
        assert!(!self.backpressure, "a paused PTY has nothing to drop");
        self.dropped += bytes as usize;
        self.told_of += bytes as usize;
        assert!(self.told_of <= self.printed.len(), "more dropped than was printed");
    }
}

/// A session's state as a `SUB_EVENTS` client puts it together from what it is sent.
#[derive(Debug, Clone, Default, PartialEq)]
struct EventsModel {
    title: String,
    cwd: Option<String>,
    statuses: BTreeMap<String, StatusRecord>,
    commands: BTreeMap<u64, CommandRecord>,
}

impl EventsModel {
    fn of(session: &SessionMachine<MockVt>) -> Self {
        let mut model = Self { title: session.title().into(), cwd: session.cwd().map(Into::into), ..Self::default() };
        model.statuses.extend(session.active_statuses().into_iter().map(|status| (status.id.clone(), status)));
        session.commands().into_iter().for_each(|command| model.heard_of(command));
        model
    }

    fn heard_of(&mut self, command: CommandRecord) {
        // Its lines are where its text is now, which no event follows.
        let placeless = CommandRecord { prompt_line: None, output_line: None, end_line: None, ..command };
        self.commands.insert(placeless.id, placeless);
        if self.commands.len() > MAX_COMMANDS {
            self.commands.pop_first();
        }
    }
}

/// Summary statistics and deterministic digest returned by [`SimWorld::run_chaos`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimReport {
    /// Total virtual milliseconds elapsed.
    pub elapsed_ms: u64,
    /// Total wire frames decoded end-to-end by simulated clients.
    pub wire_frames_decoded: u64,
    /// Total differential/full `FrameUpdate`s verified against `MockVt` ground truth.
    pub frames_verified: u64,
    /// Total `CommandFinished` events verified in keyed sessions.
    pub keyed_commands_finished: u64,
    /// Total reactive `Wait` calls completed.
    pub waits_completed: u64,
    /// Total `RowsReply` responses verified against `MockVt` ground truth.
    pub rows_replies_verified: u64,
    /// Total OSC 7501 `ProgramStatus` / `ProgramStatusCleared` events observed.
    pub program_statuses_seen: u64,
    /// Total `BACKPRESSURE_PTY` pause/resume transitions observed.
    pub pty_pause_toggles: u64,
    /// Raw output bytes best-effort readers were told they lost.
    pub raw_bytes_dropped: usize,
    /// Forged or replayed keyed marks the session refused.
    pub marks_refused: u64,
    /// Deterministic FNV-1a digest of every byte the broker sent, for exact-reproducibility checks.
    pub trace_hash: u64,
}

/// Deterministic simulation world wiring `BrokerCore` + `SessionMachine<MockVt>` + virtual clients.
#[derive(Debug)]
pub struct SimWorld {
    now: TimestampMs,
    rng: Rng64,
    broker: BrokerCore,
    auth_secret: Option<AuthSecret>,
    client_nonces: BTreeMap<ConnId, [u8; 32]>,
    sessions: BTreeMap<SessionId, SessionMachine<MockVt>>,
    stream_sessions: BTreeMap<StreamKey, SessionId>,
    keyed_sessions: BTreeMap<SessionId, MarksKey>,
    expected_vouched: BTreeMap<SessionId, VecDeque<(u64, i32)>>,
    views: BTreeMap<StreamKey, ClientViewModel>,
    searches: BTreeMap<StreamKey, ClientSearchModel>,
    pending_acks: BTreeMap<StreamKey, u64>,
    /// How many more frames each view has granted since its last ack, or since it attached.
    frames_granted: BTreeMap<StreamKey, u16>,
    auto_ack: bool,
    pub(crate) auto_output_credit: bool,
    pending_output_credits: BTreeMap<StreamKey, u32>,
    raw_readers: BTreeMap<StreamKey, RawReader>,
    /// Raw readers whose session ended after they had heard of everything it printed.
    pub(crate) raw_readers_closed: usize,
    events_models: BTreeMap<StreamKey, EventsModel>,
    /// How each `Wait` still unanswered must end.
    expected_waits: BTreeMap<(ConnId, RequestId), WaitOutcome>,
    /// What each session's program has printed that the broker has not read, for as long as it is in `paused`.
    unread_pty: BTreeMap<SessionId, VecDeque<u8>>,
    paused: BTreeSet<SessionId>,
    client_decoders: BTreeMap<ConnId, FrameDecoder>,
    wire_frames_decoded: u64,
    frames_verified: u64,
    keyed_commands_finished: u64,
    waits_completed: u64,
    rows_replies_verified: u64,
    program_statuses_seen: u64,
    pty_pause_toggles: u64,
    trace_hash: u64,
}

impl SimWorld {
    /// Creates a new simulation world with deterministic `seed` and `AuthConfig::None`.
    pub fn new(seed: u64) -> Self {
        Self::with_auth(seed, AuthConfig::None)
    }

    /// Creates a new simulation world with deterministic `seed` and explicit [`AuthConfig`].
    pub fn with_auth(seed: u64, auth: AuthConfig) -> Self {
        let auth_secret = match &auth {
            AuthConfig::Required(s) => Some(s.clone()),
            AuthConfig::None => None,
        };
        Self {
            now: TimestampMs::ZERO,
            rng: Rng64::new(seed),
            broker: BrokerCore::new(auth),
            auth_secret,
            client_nonces: BTreeMap::new(),
            sessions: BTreeMap::new(),
            stream_sessions: BTreeMap::new(),
            keyed_sessions: BTreeMap::new(),
            expected_vouched: BTreeMap::new(),
            views: BTreeMap::new(),
            searches: BTreeMap::new(),
            pending_acks: BTreeMap::new(),
            frames_granted: BTreeMap::new(),
            auto_ack: true,
            auto_output_credit: true,
            pending_output_credits: BTreeMap::new(),
            raw_readers: BTreeMap::new(),
            raw_readers_closed: 0,
            events_models: BTreeMap::new(),
            expected_waits: BTreeMap::new(),
            unread_pty: BTreeMap::new(),
            paused: BTreeSet::new(),
            client_decoders: BTreeMap::new(),
            wire_frames_decoded: 0,
            frames_verified: 0,
            keyed_commands_finished: 0,
            waits_completed: 0,
            rows_replies_verified: 0,
            program_statuses_seen: 0,
            pty_pause_toggles: 0,
            trace_hash: 0xcbf2_9ce4_8422_2325,
        }
    }

    /// Current virtual timestamp.
    pub fn now(&self) -> TimestampMs {
        self.now
    }

    /// Advances virtual time by `delta_ms` and fires all due broker and session timers.
    pub fn advance(&mut self, delta_ms: u64) {
        self.now = self.now.saturating_add(delta_ms);
        let mut b_actions = Vec::new();
        self.broker.poll_timers(self.now, &mut b_actions);
        self.process_broker_actions(b_actions);

        let sids: Vec<SessionId> = self.sessions.keys().copied().collect();
        for sid in sids {
            let mut s_effects = Vec::new();
            if let Some(sess) = self.sessions.get_mut(&sid) {
                sess.poll_timers(self.now, &mut s_effects);
            }
            self.process_session_effects(sid, s_effects);
        }
        self.pump_all_outbound();
        self.read_unpaused_ptys();
    }

    /// Spawns a simulated session inside the world and registers it with `BrokerCore`.
    pub fn add_session(&mut self, id: SessionId, size: GridSize, policy: ResizePolicy, marks_mode: MarksMode) {
        self.add_session_with_scrollback(id, size, 256, policy, marks_mode);
    }

    /// Spawns a simulated session with a custom scrollback depth (useful for scrollback-eviction stress).
    pub fn add_session_with_scrollback(
        &mut self,
        id: SessionId,
        size: GridSize,
        scrollback_limit: usize,
        policy: ResizePolicy,
        marks_mode: MarksMode,
    ) {
        if let MarksMode::Keyed(k) = marks_mode {
            self.keyed_sessions.insert(id, k);
            self.expected_vouched.insert(id, VecDeque::new());
        }
        let vt = MockVt::new(size, scrollback_limit);
        let sess = SessionMachine::new(id, vt, policy, marks_mode, CellPx { width: 8, height: 16 });
        let mut actions = Vec::new();
        self.broker.register_session(id, apack_core::broker::SessionLifetime::Kept, false, &mut actions);
        self.sessions.insert(id, sess);
    }

    /// Opens a client connection and completes the v2 `Hello` (and `Auth` if required) handshake
    /// via random-chunk framing.
    pub fn connect_client(&mut self, conn: ConnId) {
        let server_nonce = [(conn.get() as u8).wrapping_add(0x42); 32];
        let client_nonce = [(conn.get() as u8).wrapping_add(0x11); 32];
        self.client_nonces.insert(conn, client_nonce);
        self.broker.open_connection(conn, server_nonce, self.now).unwrap();
        self.client_decoders.insert(conn, FrameDecoder::new());
        self.send_client_msg(
            conn,
            StreamId::CONTROL,
            RequestId::from_raw(1),
            &ClientMsg::Hello {
                protocol_version: PROTOCOL_VERSION,
                client_nonce,
                client_name: format!("sim-{}", conn.get()),
            },
        );
    }

    /// Encodes `msg` and feeds it into `BrokerCore` in random 1..=13 byte chunks (chunk-boundary totality!).
    pub fn send_client_msg(&mut self, conn: ConnId, stream: StreamId, req: RequestId, msg: &ClientMsg) {
        if let ClientMsg::SetSearch { query, case_sensitive } = msg
            && let Some(nz) = NonZeroStreamId::new(stream.raw())
        {
            if query.is_empty() {
                self.searches.remove(&(conn, nz));
            } else {
                self.searches.insert((conn, nz), ClientSearchModel::new(query.clone(), *case_sensitive));
            }
        }
        if let ClientMsg::Attach { stream_id, initial_frame_credit, .. } = msg {
            self.frames_granted.insert((conn, *stream_id), initial_frame_credit.max_frames);
        }
        let mut wire = Vec::new();
        msg.encode_to_frame(stream, req, &mut wire).unwrap();
        let mut offset = 0usize;
        while offset < wire.len() {
            let chunk_len = (self.rng.gen_range(13) + 1).min(wire.len() - offset);
            let mut b_actions = Vec::new();
            self.broker.feed_bytes(conn, &wire[offset..offset + chunk_len], self.now, &mut b_actions);
            self.process_broker_actions(b_actions);
            offset += chunk_len;
        }
        self.pump_all_outbound();
        self.read_unpaused_ptys();
    }

    /// Sends a `Wait` on `sid` that must end with `outcome`.
    fn wait(
        &mut self,
        conn: ConnId,
        req: RequestId,
        session: SessionId,
        condition: WaitCondition,
        timeout_ms: u32,
        outcome: WaitOutcome,
    ) {
        self.expected_waits.insert((conn, req), outcome);
        self.send_client_msg(conn, StreamId::CONTROL, req, &ClientMsg::Wait { session, condition, timeout_ms });
    }

    /// Has the program of session `sid` print `bytes`, which the broker reads at once unless a reader has paused
    /// the PTY, and then once it no longer does.
    pub fn feed_pty(&mut self, sid: SessionId, bytes: &[u8]) {
        self.unread_pty.entry(sid).or_default().extend(bytes);
        self.read_unpaused_ptys();
    }

    fn read_unpaused_ptys(&mut self) {
        while let Some((&sid, _)) =
            self.unread_pty.iter().find(|(sid, unread)| !unread.is_empty() && !self.paused.contains(sid))
        {
            self.read_pty(sid);
        }
    }

    /// Reads a random chunk of what the program of session `sid` has printed and pumps outbound. Returns `false`
    /// when there was nothing to read.
    fn read_pty(&mut self, sid: SessionId) -> bool {
        let Some(unread) = self.unread_pty.get_mut(&sid).filter(|unread| !unread.is_empty()) else {
            return false;
        };
        // Now and then more than a reader has credit for, so that some of it waits
        let most = if self.rng.gen_range(8) == 0 { 1_024 } else { 16 };
        let chunk_len = (self.rng.gen_range(most) + 1).min(unread.len());
        let chunk: Vec<u8> = unread.drain(..chunk_len).collect();
        for (key, reader) in &mut self.raw_readers {
            if self.stream_sessions.get(key) == Some(&sid) {
                reader.printed.extend(&chunk);
            }
        }
        let mut b_actions = Vec::new();
        self.broker.publish_raw_output(sid, &chunk, self.now, &mut b_actions);
        self.process_broker_actions(b_actions);
        let mut s_effects = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&sid) {
            sess.on_pty_output(
                &chunk,
                self.now,
                apack_core::time::WallMs::from_millis(self.now.as_millis()),
                &mut s_effects,
            );
        }
        self.process_session_effects(sid, s_effects);
        self.pump_all_outbound();
        true
    }

    /// Returns the reconstructed client search model for `(conn, stream)`, if it set a search.
    pub fn client_search(&self, conn: ConnId, stream: NonZeroStreamId) -> Option<&ClientSearchModel> {
        self.searches.get(&(conn, stream))
    }

    /// Returns the reconstructed client view model for `(conn, stream)`, if any frames were received.
    pub fn client_view(&self, conn: ConnId, stream: NonZeroStreamId) -> Option<&ClientViewModel> {
        self.views.get(&(conn, stream))
    }

    /// Simulates process exit for session `sid`, reading what it had printed even while its PTY is paused,
    /// flushing exit effects and pumping outbound frames.
    pub fn exit_session(&mut self, sid: SessionId, exit_code: Option<i32>, signal: Option<String>) {
        while self.read_pty(sid) {}
        self.paused.remove(&sid);
        let mut s_effects = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&sid) {
            sess.on_process_exit(
                exit_code,
                signal,
                Vec::new(),
                apack_core::time::WallMs::from_millis(self.now.as_millis()),
                &mut s_effects,
            );
        }
        self.process_session_effects(sid, s_effects);
        self.sessions.remove(&sid);
        let mut b_actions = Vec::new();
        self.broker.unregister_session(sid, "session ended", self.now, &mut b_actions);
        self.process_broker_actions(b_actions);
        self.pump_all_outbound();
    }

    /// Enables or disables automatic client `FrameAck` responses (used by backpressure tests).
    pub fn set_auto_ack(&mut self, enabled: bool) {
        self.auto_ack = enabled;
    }

    /// Flushes any delayed client `FrameAck`s accumulated while `auto_ack == false`.
    pub fn flush_pending_acks(&mut self) {
        let pending = core::mem::take(&mut self.pending_acks);
        for (key, seq) in pending {
            self.ack_frame(key, seq);
        }
        self.pump_all_outbound();
    }

    fn ack_frame(&mut self, key: StreamKey, seq: u64) {
        let credit = FrameCredit { max_frames: 2, max_bytes: 262_144 };
        self.frames_granted.insert(key, credit.max_frames);
        let mut ack_wire = Vec::new();
        ClientMsg::FrameAck { seq, credit }
            .encode_to_frame(key.1.as_stream_id(), RequestId::PUSH, &mut ack_wire)
            .unwrap();
        let mut b_actions = Vec::new();
        self.broker.feed_bytes(key.0, &ack_wire, self.now, &mut b_actions);
        self.process_broker_actions(b_actions);
    }

    /// Verifies that every attached `SUB_VIEW` client's reconstructed viewport matches `MockVt` ground truth
    /// across rows, epoch, size, `first_active_line`, `scrollback_lines`, cursor, modes, and `images_gen`.
    pub fn assert_views_match_ground_truth(&self) {
        for (&key, client_view) in &self.views {
            let Some(&sid) = self.stream_sessions.get(&key) else {
                continue;
            };
            let Some(sess) = self.sessions.get(&sid) else {
                continue;
            };
            if !sess.is_sync_held() {
                let meta = sess.vt().meta();
                assert_eq!(client_view.epoch, meta.epoch, "epoch mismatch for view {key:?}");
                assert_eq!(client_view.size, meta.size, "size mismatch for view {key:?}");
                assert_eq!(
                    client_view.first_active_line, meta.first_active_line,
                    "first_active_line mismatch for view {key:?}"
                );
                assert_eq!(
                    client_view.scrollback_lines, meta.scrollback_lines,
                    "scrollback_lines mismatch for view {key:?}"
                );
                assert_eq!(client_view.cursor, meta.cursor, "cursor mismatch for view {key:?}");
                assert_eq!(client_view.modes, meta.modes, "modes mismatch for view {key:?}");
                assert_eq!(client_view.images_gen, meta.images_gen, "images_gen mismatch for view {key:?}");
                for r in 0..meta.size.rows.get() {
                    let abs = meta.first_active_line + u64::from(r);
                    let expected = sess.vt().line_text(abs).unwrap_or("").trim_end_matches(' ');
                    assert_eq!(
                        client_view.rows[usize::from(r)],
                        expected,
                        "viewport row {r} diverged between broker MockVt and client view"
                    );
                }
            }
        }
    }

    /// Verifies every active `SearchWatch` client's reconstructed matches equal a full VT ground-truth scan.
    pub fn assert_searches_match_ground_truth(&self) {
        for (&key, model) in &self.searches {
            let Some(&sid) = self.stream_sessions.get(&key) else {
                continue;
            };
            let Some(sess) = self.sessions.get(&sid) else {
                continue;
            };
            let meta = sess.vt().meta();
            assert_eq!(model.epoch, meta.epoch, "search watch epoch diverged for {key:?}");
            let mut expected = Vec::new();
            let more = sess.vt().search_lines(
                meta.oldest_line(),
                meta.total_lines(),
                &model.query,
                model.case_sensitive,
                MAX_SEARCH_MATCHES,
                &mut expected,
            );
            assert_eq!(model.matches, expected, "SearchWatch highlights diverged from VT ground truth for {key:?}");
            assert_eq!(model.truncated, more, "SearchWatch truncation diverged from VT ground truth for {key:?}");
        }
    }

    /// Verifies that every raw reader has, or was told it lost, each byte its session's PTY gave the broker, and
    /// that no pause is left in the way of the rest.
    pub fn assert_raw_output_accounted_for(&self) {
        assert!(self.paused.is_empty() && self.unread_pty.values().all(VecDeque::is_empty), "a pause nobody lifted");
        self.raw_readers.values().for_each(RawReader::assert_told_of_everything);
    }

    /// Verifies that what each events client put together from events is what its session has.
    pub fn assert_events_rebuild_the_sessions(&self) {
        for (key, model) in &self.events_models {
            if let Some(session) = self.stream_sessions.get(key).and_then(|sid| self.sessions.get(sid)) {
                assert_eq!(*model, EventsModel::of(session), "events left {key:?} with another state");
            }
        }
    }

    /// Flushes any delayed client `OutputCredit`s accumulated while `auto_output_credit == false`.
    pub fn flush_pending_output_credits(&mut self) {
        let pending = core::mem::take(&mut self.pending_output_credits);
        for ((cid, nz), bytes) in pending {
            if bytes == 0 {
                continue;
            }
            let mut cr_wire = Vec::new();
            ClientMsg::OutputCredit { bytes }
                .encode_to_frame(nz.as_stream_id(), RequestId::PUSH, &mut cr_wire)
                .unwrap();
            let mut b_actions = Vec::new();
            self.broker.feed_bytes(cid, &cr_wire, self.now, &mut b_actions);
            self.process_broker_actions(b_actions);
        }
        self.pump_all_outbound();
        self.read_unpaused_ptys();
    }

    /// Runs a deterministic seeded chaos workload exercising mutual HMAC auth, multi-client views,
    /// soft-wrapped lines, delayed acks, `BACKPRESSURE_PTY`, `FetchRows` clamping, opposing-sign
    /// scrolls, scrollback eviction, alt-screen, DEC 2026 holds, hostile forged/replayed marks,
    /// keyed vouched marks, OSC 7501 status, incremental search, reactive waits, and resizes.
    pub fn run_chaos(seed: u64, steps: usize) -> SimReport {
        let mut world = Self::with_auth(seed, AuthConfig::Required(AuthSecret::new([0x5A; 32])));
        let key = MarksKey::parse(b"0123456789abcdef0123456789abcdef").unwrap();
        let s1 = SessionId::new(1).unwrap();
        let c1 = ConnId::new(1).unwrap();
        let c2 = ConnId::new(2).unwrap();
        let st1 = NonZeroStreamId::new(1).unwrap();
        let st2 = NonZeroStreamId::new(1).unwrap();

        // Small scrollback limit (32) guarantees scrollback eviction occurs heavily under chaos!
        world.add_session_with_scrollback(
            s1,
            GridSize::new(40, 8).unwrap(),
            32,
            ResizePolicy::LatestActive,
            MarksMode::Keyed(key),
        );
        world.connect_client(c1);
        world.connect_client(c2);
        world.send_client_msg(
            c1,
            StreamId::CONTROL,
            RequestId::from_raw(2),
            &ClientMsg::Attach {
                session: s1,
                stream_id: st1,
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS | SubFlags::RAW_OUTPUT).unwrap(),
                initial_viewport: Some(ViewportHint {
                    size: GridSize::new(40, 8).unwrap(),
                    cell_px: CellPx { width: 8, height: 16 },
                    visible: true,
                    focused: true,
                }),
                // Less than the other reader, whose pause would otherwise come before anything is dropped.
                initial_output_credit: 128,
                initial_frame_credit: FrameCredit { max_frames: 1, max_bytes: 262_144 },
            },
        );
        world.send_client_msg(
            c2,
            StreamId::CONTROL,
            RequestId::from_raw(2),
            &ClientMsg::Attach {
                session: s1,
                stream_id: st2,
                flags: SubFlags::from_bits(SubFlags::VIEW | SubFlags::RAW_OUTPUT | SubFlags::BACKPRESSURE_PTY).unwrap(),
                initial_viewport: Some(ViewportHint {
                    size: GridSize::new(40, 8).unwrap(),
                    cell_px: CellPx { width: 8, height: 16 },
                    visible: true,
                    focused: false,
                }),
                initial_output_credit: 256,
                initial_frame_credit: FrameCredit { max_frames: 2, max_bytes: 262_144 },
            },
        );
        world.send_client_msg(
            c1,
            st1.as_stream_id(),
            RequestId::from_raw(3),
            &ClientMsg::SetSearch { query: "needle".into(), case_sensitive: true },
        );

        let mut req_seq = 10u32;
        let mut mark_seq = 0u64;
        let mut in_alt = false;
        // Marks no shell with the key makes: unkeyed ones, those of a command that has ended, and ones with
        // another key that would do for the newest command and after it.
        let forged = |ended: u64, newest: u64| {
            let (key, wrong, next) = (key.as_str(), "ffffffffffffffffffffffffffffffff", newest + 1);
            format!(
                "\x1b]633;C\x07forged\r\n\x1b]633;D;0\x07\x1b]133;D;0\x07\x1b]133;A\x07\
                 \x1b]633;V;S;{ended};{key};replay\x07\x1b]633;V;F;{ended};{key};0;/tmp\x07\
                 \x1b]633;V;F;{newest};{wrong};0;/tmp\x07\x1b]633;V;A;{next};{wrong}\x07"
            )
        };
        const FORGED_KEYED_MARKS: u64 = 4;
        for step in 0..steps {
            match world.rng.gen_range(14) {
                0 | 1 => {
                    // Mix short lines and soft-wrapped lines (> 40 cols) with `needle` crossing the wrap!
                    let line = if step % 3 == 0 {
                        format!("{:0>37}needle-wrap-{step}\r\n", step)
                    } else {
                        format!("step-{step} needle-{}\r\n", world.rng.gen_range(100))
                    };
                    world.feed_pty(s1, line.as_bytes());
                }
                2 => {
                    // Hostile marks with no command running MUST NEVER produce CommandStarted or CommandFinished!
                    let refused = world.sessions[&s1].marks_refused();
                    world.feed_pty(s1, forged(mark_seq, mark_seq).as_bytes());
                    assert_eq!(world.sessions[&s1].marks_refused(), refused + FORGED_KEYED_MARKS);
                }
                3 => {
                    // Genuine keyed shell command lifecycle with strictly monotonic seq!
                    mark_seq += 1;
                    let cmd_seq = mark_seq;
                    let code = (world.rng.gen_range(5)) as i32;
                    world.expected_vouched.get_mut(&s1).unwrap().push_back((cmd_seq, code));
                    let start = format!("\x1b]633;V;S;{cmd_seq};{};run-{step}\x07needle-out-{step}\r\n", key.as_str());
                    world.feed_pty(s1, start.as_bytes());
                    if world.rng.gen_range(2) == 0 {
                        // The command itself prints hostile marks. None ends it, or wakes who waits for that.
                        req_seq += 1;
                        let idle = RequestId::from_raw(req_seq);
                        world.wait(c1, idle, s1, WaitCondition::Idle, 60_000, WaitOutcome::Met);
                        let refused = world.sessions[&s1].marks_refused();
                        world.feed_pty(s1, forged(cmd_seq - 1, cmd_seq).as_bytes());
                        assert_eq!(world.sessions[&s1].marks_refused(), refused + FORGED_KEYED_MARKS);
                        assert_eq!(world.sessions[&s1].marks_active_vouched_seq(), Some(cmd_seq));
                        assert!(world.expected_waits.contains_key(&(c1, idle)), "a forged mark ended a wait");
                    }
                    let finish = format!("\x1b]633;V;F;{cmd_seq};{};{code};/tmp/{code}\x07", key.as_str());
                    world.feed_pty(s1, finish.as_bytes());
                }
                4 => {
                    // DEC 2026 hold + output + either release or safety-cap expiry
                    world.feed_pty(s1, b"\x1b[?2026hheld-frame\r\n");
                    if world.rng.gen_range(2) == 0 {
                        world.feed_pty(s1, b"\x1b[?2026l");
                    } else {
                        world.advance(1_000);
                        assert!(!world.sessions.get(&s1).unwrap().is_sync_held(), "DEC 2026 hold exceeded 1000ms cap");
                    }
                }
                5 => {
                    // ViewportHint resize
                    let cols = 30 + (world.rng.gen_range(40) as u16);
                    let rows = 6 + (world.rng.gen_range(10) as u16);
                    req_seq += 1;
                    world.send_client_msg(
                        c1,
                        st1.as_stream_id(),
                        RequestId::from_raw(req_seq),
                        &ClientMsg::ViewportHint(ViewportHint {
                            size: GridSize::new(cols, rows).unwrap(),
                            cell_px: CellPx { width: 8, height: 16 },
                            visible: true,
                            focused: true,
                        }),
                    );
                }
                6 => {
                    // Reactive Wait with short deadline
                    req_seq += 1;
                    let printed = world.rng.gen_range(2) == 0;
                    let outcome = if printed { WaitOutcome::Met } else { WaitOutcome::Timeout };
                    let text = WaitCondition::Text(format!("wake-{step}"));
                    world.wait(c1, RequestId::from_raw(req_seq), s1, text, 50, outcome);
                    if printed {
                        world.feed_pty(s1, format!("wake-{step}\r\n").as_bytes());
                    } else {
                        world.advance(50);
                    }
                }
                7 => {
                    // Toggle alt-screen (?1049h / ?1049l) + needle output
                    in_alt = !in_alt;
                    let seq = if in_alt { "\x1b[?1049halt-needle\r\n" } else { "\x1b[?1049lmain-needle\r\n" };
                    world.feed_pty(s1, seq.as_bytes());
                }
                8 => {
                    // Backpressured view: pause acks, accumulate opposing-sign scrolls + dirty lines, then flush acks!
                    world.auto_ack = false;
                    world.feed_pty(s1, format!("coalesce-up-{step}\r\n\x1b[Tcoalesce-down-needle\r\n").as_bytes());
                    world.auto_ack = true;
                    world.flush_pending_acks();
                }
                9 => {
                    // Valid OSC 7501 program status burst, for the program itself and a task of its.
                    let task = ["state=working:progress=50", "state=blocked:kind=auth:msg=cGFzc3dvcmQ/", "state=clear"];
                    let task = task[world.rng.gen_range(3)];
                    let burst = format!("\x1b]7501;state=working:app=build\x07\x1b]7501;id=task:{task}\x07");
                    world.feed_pty(s1, burst.as_bytes());
                }
                10 => {
                    // Scroll down + needle
                    world.feed_pty(s1, b"\x1b[Ttop-needle\r\n");
                }
                11 => {
                    // FetchRows including below-oldest clamping (H8) when scrollback has evicted.
                    let epoch = world.sessions[&s1].vt().meta().epoch;
                    req_seq += 1;
                    world.send_client_msg(
                        c1,
                        st1.as_stream_id(),
                        RequestId::from_raw(req_seq),
                        &ClientMsg::FetchRows { epoch, from_line: 0, count: 16 },
                    );
                }
                12 => {
                    // Exercise BACKPRESSURE_PTY: withhold OutputCredit across a burst, then replenish.
                    world.auto_output_credit = false;
                    let mut burst = "bp-needle-é日🚀".repeat(60).into_bytes();
                    // Bytes that are no UTF-8, one of them the start of a character that never ends
                    burst.extend(b"\xFF\xF0\x9F.\r\n");
                    world.feed_pty(s1, &burst);
                    world.auto_output_credit = true;
                    world.flush_pending_output_credits();
                }
                _ => {
                    // Longer than a watch waits before it searches what output changed
                    world.advance(150);
                    world.assert_searches_match_ground_truth();
                }
            }
            world.assert_views_match_ground_truth();
        }

        // Release any active DEC 2026 hold, flush acks & SearchFlush timers, and verify ALL oracles!
        world.auto_ack = true;
        world.auto_output_credit = true;
        world.flush_pending_acks();
        world.flush_pending_output_credits();
        world.advance(1_100);
        world.assert_views_match_ground_truth();
        world.assert_searches_match_ground_truth();
        world.assert_raw_output_accounted_for();
        world.assert_events_rebuild_the_sessions();
        assert!(world.expected_waits.is_empty(), "waits nobody answered: {:?}", world.expected_waits);
        assert!(world.expected_vouched.get(&s1).unwrap().is_empty(), "not all expected vouched commands finished");

        SimReport {
            elapsed_ms: world.now.as_millis(),
            wire_frames_decoded: world.wire_frames_decoded,
            frames_verified: world.frames_verified,
            keyed_commands_finished: world.keyed_commands_finished,
            waits_completed: world.waits_completed,
            rows_replies_verified: world.rows_replies_verified,
            program_statuses_seen: world.program_statuses_seen,
            pty_pause_toggles: world.pty_pause_toggles,
            raw_bytes_dropped: world.raw_readers.values().map(|reader| reader.dropped).sum(),
            marks_refused: world.sessions[&s1].marks_refused(),
            trace_hash: world.trace_hash,
        }
    }

    fn process_broker_actions(&mut self, actions: Vec<BrokerAction>) {
        for action in actions {
            match action {
                BrokerAction::StreamAttached {
                    conn,
                    stream_id,
                    attachment_id,
                    session,
                    flags,
                    initial_viewport,
                    ..
                } => {
                    let _ = self.broker.confirm_attach(conn, stream_id, attachment_id);
                    self.stream_sessions.insert((conn, stream_id), session);
                    if flags.contains(SubFlags::VIEW) {
                        let size = self
                            .sessions
                            .get(&session)
                            .map_or(GridSize::new(80, 24).unwrap(), SessionMachine::current_size);
                        self.views.insert((conn, stream_id), ClientViewModel::new(size));
                    }
                    if flags.contains(SubFlags::RAW_OUTPUT) {
                        let backpressure = flags.contains(SubFlags::BACKPRESSURE_PTY);
                        self.raw_readers.insert((conn, stream_id), RawReader { backpressure, ..RawReader::default() });
                    }
                    if flags.contains(SubFlags::EVENTS)
                        && let Some(session) = self.sessions.get(&session)
                    {
                        self.events_models.insert((conn, stream_id), EventsModel::of(session));
                    }
                    let mut s_effects = Vec::new();
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        sess.attach_stream((conn, stream_id), attachment_id, flags, initial_viewport, &mut s_effects);
                    }
                    self.process_session_effects(session, s_effects);
                }
                BrokerAction::StreamDetached { conn, stream_id, session, .. } => {
                    self.stream_sessions.remove(&(conn, stream_id));
                    self.views.remove(&(conn, stream_id));
                    self.searches.remove(&(conn, stream_id));
                    self.pending_acks.remove(&(conn, stream_id));
                    self.frames_granted.remove(&(conn, stream_id));
                    // A session that ended still owes what its readers had no credit for, until `StreamClosed`
                    if self.sessions.contains_key(&session) {
                        self.raw_readers.remove(&(conn, stream_id));
                    }
                    self.events_models.remove(&(conn, stream_id));
                    let mut s_effects = Vec::new();
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        sess.detach_stream((conn, stream_id), &mut s_effects);
                    }
                    self.process_session_effects(session, s_effects);
                }
                BrokerAction::DispatchToSession { conn, stream_id, attachment_id, req_id, session, msg } => {
                    let mut s_effects = Vec::new();
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        sess.handle_stream_msg((conn, stream_id), attachment_id, req_id, msg, &mut s_effects);
                    }
                    self.process_session_effects(session, s_effects);
                }
                BrokerAction::WaitSession { conn, req_id, session, condition, timeout_ms } => {
                    let mut s_effects = Vec::new();
                    if let Some(sess) = self.sessions.get_mut(&session) {
                        sess.register_wait(conn, req_id, condition, timeout_ms, self.now, &mut s_effects);
                    }
                    self.process_session_effects(session, s_effects);
                }
                BrokerAction::FrameCreditUpdated { conn, stream_id, attachment_id, session, .. } => {
                    self.publish_dirty_view(session, (conn, stream_id), attachment_id);
                }
                BrokerAction::ClientFin(conn) => {
                    let mut extra = Vec::new();
                    self.broker.close_connection(conn, CloseReason::ClientFin, self.now, &mut extra);
                    self.process_broker_actions(extra);
                }
                BrokerAction::SetPtyPaused { session, paused } => {
                    let changed = if paused { self.paused.insert(session) } else { self.paused.remove(&session) };
                    assert!(changed, "told twice in a row that paused is {paused}");
                    self.pty_pause_toggles += 1;
                }
                BrokerAction::CloseConn { conn, reason, .. } => {
                    let _ = reason;
                    self.client_decoders.remove(&conn);
                    self.client_nonces.remove(&conn);
                    for sess in self.sessions.values_mut() {
                        sess.cancel_waiters_for_conn(conn);
                    }
                }
                _ => {}
            }
        }
    }

    fn flush_dirty_views(&mut self, sid: SessionId) {
        let subs = self.sessions.get(&sid).map_or_else(Vec::new, SessionMachine::view_subscribers);
        for (key, att) in subs {
            self.publish_dirty_view(sid, key, att);
        }
    }

    fn flush_final_views(&mut self, sid: SessionId) {
        let Some(session) = self.sessions.get(&sid) else { return };
        let view = session.final_view();
        for ((conn, stream_id), att) in session.view_subscribers() {
            let mut actions = Vec::new();
            self.broker.publish_final_view(conn, stream_id, att, &view, self.now, &mut actions);
            self.process_broker_actions(actions);
        }
    }

    fn process_session_effects(&mut self, sid: SessionId, effects: Vec<SessionEffect>) {
        let mut views_dirty = false;
        let mut fg_verifies = Vec::new();
        for ef in effects {
            match ef {
                SessionEffect::Send { conn, stream_id, attachment, req_id, priority, msg } => {
                    if let (BrokerMsg::Exited { .. }, true) = (&msg, views_dirty) {
                        views_dirty = false;
                        self.flush_final_views(sid);
                    }
                    if let Some(att) = attachment {
                        let Some(nz) = NonZeroStreamId::new(stream_id.raw()) else {
                            continue;
                        };
                        if !self.broker.is_attachment_active(conn, nz, att) {
                            continue;
                        }
                    }
                    let mut b_actions = Vec::new();
                    self.broker.enqueue_message(conn, stream_id, req_id, priority, msg, self.now, &mut b_actions);
                    self.process_broker_actions(b_actions);
                }
                SessionEffect::ViewsDirty => views_dirty = true,
                SessionEffect::VerifyForeground { id, changed, .. } => fg_verifies.push((id, changed)),
                _ => {}
            }
        }
        if !fg_verifies.is_empty() {
            let mut follow = Vec::new();
            if let Some(sess) = self.sessions.get_mut(&sid) {
                for (id, changed) in fg_verifies {
                    sess.apply_status_confirmation(
                        &id,
                        changed,
                        apack_proto::types::Confirmed::Matched,
                        self.now,
                        &mut follow,
                    );
                }
            }
            self.process_session_effects(sid, follow);
        }
        if views_dirty {
            if self.sessions.get(&sid).is_some_and(|s| !s.is_alive()) {
                self.flush_final_views(sid);
            } else {
                self.flush_dirty_views(sid);
            }
        }
    }

    fn publish_dirty_view(&mut self, sid: SessionId, key: StreamKey, attachment_id: StreamAttachmentId) {
        let (conn, stream_id) = key;
        let now = self.now;
        let broker = &mut self.broker;
        let mut b_actions = Vec::new();
        if let Some(sess) = self.sessions.get_mut(&sid) {
            let _ = sess.try_publish_view(key, |frame| {
                broker.publish_frame(conn, stream_id, attachment_id, frame, now, &mut b_actions)
            });
        }
        self.process_broker_actions(b_actions);
    }

    fn pump_all_outbound(&mut self) {
        loop {
            let cids: Vec<ConnId> = self.client_decoders.keys().copied().collect();
            let mut progressed = false;
            for cid in cids {
                while let Some(queued) = self.broker.pop_outbound(cid) {
                    progressed = true;
                    // Encode and stream-decode through FrameDecoder + BrokerMsg::decode (wire totality!).
                    let mut wire = Vec::new();
                    queued
                        .msg
                        .encode_to_frame(queued.stream_id, queued.req_id, &mut wire)
                        .expect("broker message must frame");
                    let dec = self.client_decoders.get_mut(&cid).expect("client decoder");
                    let mut decoded_frame = None;
                    let mut offset = 0usize;
                    while offset < wire.len() {
                        let step = (self.rng.gen_range(17) + 1).min(wire.len() - offset);
                        let (used, item) = dec.step(&wire[offset..offset + step]).expect("valid broker wire");
                        offset += used;
                        if item.is_some() {
                            decoded_frame = item;
                        }
                    }
                    let (hdr, msg) = decode_broker_frame(decoded_frame.expect("complete frame"))
                        .expect("valid BrokerMsg decode")
                        .expect("non-FIN frame");
                    assert_eq!(msg, queued.msg);
                    self.wire_frames_decoded += 1;
                    self.record_trace_hash(&wire);

                    if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                        && let Some(model) = self.events_models.get_mut(&(cid, nz))
                    {
                        match &msg {
                            BrokerMsg::Title { title } => model.title.clone_from(title),
                            BrokerMsg::CwdChanged { cwd } => {
                                model.cwd = Some(cwd.clone()).filter(|cwd| !cwd.is_empty())
                            }
                            BrokerMsg::ProgramStatus(rec) => {
                                model.statuses.insert(rec.id.clone(), (**rec).clone());
                            }
                            BrokerMsg::ProgramStatusCleared { id } => {
                                model.statuses.remove(id);
                            }
                            BrokerMsg::CommandStarted(rec) | BrokerMsg::CommandFinished(rec) => {
                                model.heard_of((**rec).clone());
                            }
                            _ => {}
                        }
                    }

                    // Inspect invariants and send AuthProof / FrameAck / OutputCredit from the simulated client.
                    match &msg {
                        BrokerMsg::HelloOk { auth_required: true, server_nonce, .. } => {
                            if let (Some(secret), Some(c_nonce)) =
                                (self.auth_secret.as_ref(), self.client_nonces.get(&cid))
                            {
                                let hmac = compute_client_proof(secret, c_nonce, server_nonce);
                                let mut auth_wire = Vec::new();
                                ClientMsg::AuthProof { hmac }
                                    .encode_to_frame(StreamId::CONTROL, RequestId::from_raw(1), &mut auth_wire)
                                    .unwrap();
                                let mut b_actions = Vec::new();
                                self.broker.feed_bytes(cid, &auth_wire, self.now, &mut b_actions);
                                self.process_broker_actions(b_actions);
                            }
                        }
                        BrokerMsg::Frame(frame) => {
                            let nz = NonZeroStreamId::new(hdr.stream_id.raw()).unwrap();
                            if let Some(view) = self.views.get_mut(&(cid, nz)) {
                                view.apply_frame(frame);
                                self.frames_verified += 1;
                            }
                            // The last screen of a session that ended needs no credit
                            if self.stream_sessions.get(&(cid, nz)).is_some_and(|sid| self.sessions.contains_key(sid)) {
                                let granted = self.frames_granted.get_mut(&(cid, nz)).expect("a view's credit");
                                *granted = granted.checked_sub(1).expect("a frame its view had no credit for");
                            }
                            if self.auto_ack {
                                self.ack_frame((cid, nz), frame.seq);
                            } else {
                                self.pending_acks.insert((cid, nz), frame.seq);
                            }
                        }
                        BrokerMsg::SearchMatches { epoch, matches, truncated } => {
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(model) = self.searches.get_mut(&(cid, nz))
                            {
                                model.apply_full(*epoch, matches.clone(), *truncated);
                            }
                        }
                        BrokerMsg::SearchDelta { epoch, from_line, to_line, added, truncated } => {
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(model) = self.searches.get_mut(&(cid, nz))
                            {
                                model.apply_delta(*epoch, *from_line, *to_line, added.clone(), *truncated);
                            }
                        }
                        BrokerMsg::CommandStarted(rec) => {
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(expected) =
                                    self.stream_sessions.get(&(cid, nz)).and_then(|sid| self.expected_vouched.get(sid))
                            {
                                let next = expected.front().map(|&(seq, _)| seq);
                                assert_eq!(Some(rec.id), next, "a command no vouched mark started");
                            }
                        }
                        BrokerMsg::CommandFinished(rec) => {
                            // Exact keyed-session forgery & replay oracle: ONLY expected vouched (seq, code)
                            // may ever appear on a keyed session stream!
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(&sid) = self.stream_sessions.get(&(cid, nz))
                                && self.keyed_sessions.contains_key(&sid)
                            {
                                let (exp_seq, exp_code) = self
                                    .expected_vouched
                                    .get_mut(&sid)
                                    .and_then(VecDeque::pop_front)
                                    .expect("unexpected/forged CommandFinished on keyed session!");
                                assert_eq!(rec.id, exp_seq, "keyed command seq mismatch (replay/forgery?)");
                                assert_eq!(
                                    rec.outcome,
                                    CommandOutcome::Exited(VouchedExitCode::from_vouched(exp_code)),
                                    "keyed session outcome mismatch"
                                );
                                self.keyed_commands_finished += 1;
                            }
                        }
                        BrokerMsg::StreamClosed { .. } => {
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(reader) = self.raw_readers.remove(&(cid, nz))
                            {
                                reader.assert_told_of_everything();
                                self.raw_readers_closed += 1;
                            }
                        }
                        BrokerMsg::OutputDropped { bytes } => {
                            let nz = NonZeroStreamId::new(hdr.stream_id.raw()).unwrap();
                            self.raw_readers.get_mut(&(cid, nz)).expect("a raw reader").told_dropped(*bytes);
                        }
                        BrokerMsg::Output { text } => {
                            let nz = NonZeroStreamId::new(hdr.stream_id.raw()).unwrap();
                            self.raw_readers.get_mut(&(cid, nz)).expect("a raw reader").receive(text);
                            if self.auto_output_credit {
                                let mut cr_wire = Vec::new();
                                ClientMsg::OutputCredit { bytes: text.len() as u32 }
                                    .encode_to_frame(hdr.stream_id, RequestId::PUSH, &mut cr_wire)
                                    .unwrap();
                                let mut b_actions = Vec::new();
                                self.broker.feed_bytes(cid, &cr_wire, self.now, &mut b_actions);
                                self.process_broker_actions(b_actions);
                            } else {
                                *self.pending_output_credits.entry((cid, nz)).or_insert(0) += text.len() as u32;
                            }
                        }
                        BrokerMsg::Rows { epoch, rows, .. } => {
                            if let Some(nz) = NonZeroStreamId::new(hdr.stream_id.raw())
                                && let Some(&sid) = self.stream_sessions.get(&(cid, nz))
                                && let Some(sess) = self.sessions.get(&sid)
                                && sess.vt().meta().epoch == *epoch
                            {
                                let oldest = sess.vt().meta().oldest_line();
                                for row in rows {
                                    assert!(
                                        row.line >= oldest,
                                        "RowsReply returned evicted line {} < {oldest}",
                                        row.line
                                    );
                                    let expected = sess.vt().line_text(row.line).unwrap_or("").trim_end_matches(' ');
                                    assert_eq!(row.text, expected, "RowsReply row {} diverged from MockVt", row.line);
                                }
                                self.rows_replies_verified += 1;
                            }
                        }
                        BrokerMsg::ProgramStatus(_) | BrokerMsg::ProgramStatusCleared { .. } => {
                            self.program_statuses_seen += 1;
                        }
                        BrokerMsg::Waited { outcome } => {
                            let expected = self.expected_waits.remove(&(cid, hdr.req_id));
                            assert_eq!(Some(*outcome), expected, "the wait {:?} of {cid:?}", hdr.req_id);
                            self.waits_completed += 1;
                        }
                        _ => {}
                    }
                }
            }
            if !progressed {
                break;
            }
        }
    }

    fn record_trace_hash(&mut self, wire: &[u8]) {
        for &byte in wire {
            self.trace_hash ^= u64::from(byte);
            self.trace_hash = self.trace_hash.wrapping_mul(0x0100_0000_01b3);
        }
    }

    /// Cleanly disconnects a simulated client (useful in tests verifying disconnect/teardown).
    pub fn disconnect_client(&mut self, conn: ConnId) {
        let mut b_actions = Vec::new();
        self.broker.close_connection(conn, CloseReason::TransportClosed, self.now, &mut b_actions);
        self.process_broker_actions(b_actions);
    }
}
