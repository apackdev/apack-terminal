//! Each golden vector's decoded value as JSON, keyed by the field names the TypeScript codec gives it.
//!
//! Written by hand from the Rust types, never from `xtask/src/wire_codegen.rs`: the TypeScript side
//! decodes each vector and must arrive at exactly this object, so a field the TS schema reads into
//! the wrong name (two same-typed fields swapped, say) fails there even though its bytes round-trip.
//! Every match below is exhaustive and every struct is destructured whole, so a field or variant added
//! to `apack-proto` does not compile here until it is given a name.
//!
//! [`Coverage`] records what the vectors exercise, so the test can require that they make a swap
//! visible: every pair of sibling fields differs in some vector, every `Option` is seen both empty and
//! full, and every variant of every enum is seen.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use apack_proto::messages::{BrokerMsg, ClientMsg, FrameUpdate, SessionSummary, SpawnSpec};
use apack_proto::types::{
    BlobHash, BlockedKind, CellPos, CellPx, CellSpan, CommandOutcome, CommandRecord, Confirmed, CursorShape,
    CursorState, ErrorCode, ForegroundProcess, FrameCredit, GridSize, ImageEncoding, ImagePiece, ImagePlacement,
    KeyAction, KeyInput, LeaseKind, MetricsSnapshot, PackedRow, PackedRun, PackedStyle, PaletteOverrides, PasteOutcome,
    PointerAction, PointerInput, ProgressState, RecordingState, ResizePolicy, Rgb, SignalKind, SignalScope,
    StatusRecord, StatusState, TextCursor, UnknownReason, ViewModes, ViewportHint, WaitCondition, WaitOutcome,
};

/// A JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum J {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
}

impl J {
    fn kind(&self) -> u8 {
        match self {
            Self::Null => 0,
            Self::Bool(_) => 1,
            Self::Int(_) => 2,
            Self::Str(_) => 3,
            Self::Arr(_) => 4,
            Self::Obj(_) => 5,
        }
    }

    /// Compact JSON text.
    pub fn render(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => out.push_str(&super::json_str(s)),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.render(out);
                }
                out.push(']');
            }
            Self::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&super::json_str(k));
                    out.push(':');
                    v.render(out);
                }
                out.push('}');
            }
        }
    }
}

fn int(n: impl Into<i128>) -> J {
    J::Int(n.into())
}

fn s(text: &str) -> J {
    J::Str(text.to_owned())
}

/// Bytes, as the TypeScript side writes a `Uint8Array` before comparing: lowercase hex.
fn hex(bytes: &[u8]) -> J {
    J::Str(super::to_hex(bytes))
}

/// One occurrence of an object: its fields, by name.
type Fields = Vec<(&'static str, J)>;

/// What the vectors exercised.
#[derive(Default)]
pub struct Coverage {
    /// Each occurrence of each object type, by field.
    objects: BTreeMap<Cow<'static, str>, Vec<Fields>>,
    /// Each `Option` field: (seen empty, seen full).
    options: BTreeMap<&'static str, (bool, bool)>,
    /// Each enum: its variants, and those seen.
    variants: BTreeMap<&'static str, (BTreeSet<&'static str>, BTreeSet<&'static str>)>,
}

impl Coverage {
    fn obj(&mut self, ty: impl Into<Cow<'static, str>>, fields: Vec<(&'static str, J)>) -> J {
        self.objects.entry(ty.into()).or_default().push(fields.clone());
        J::Obj(fields)
    }

    /// A fixed-size tuple, kept as an array, whose elements are checked like sibling fields.
    fn tuple(&mut self, ty: impl Into<Cow<'static, str>>, items: Vec<J>) -> J {
        const NAMES: [&str; 4] = ["0", "1", "2", "3"];
        let fields = items.iter().cloned().enumerate().map(|(i, v)| (NAMES[i], v)).collect();
        self.objects.entry(ty.into()).or_default().push(fields);
        J::Arr(items)
    }

    fn opt<T>(&mut self, site: &'static str, value: Option<T>, f: impl FnOnce(&mut Self, T) -> J) -> J {
        let entry = self.options.entry(site).or_default();
        match value {
            None => {
                entry.0 = true;
                J::Null
            }
            Some(v) => {
                entry.1 = true;
                f(self, v)
            }
        }
    }

    /// Records that `name` of `all` (the enum's every variant) was seen.
    fn variant(&mut self, ty: &'static str, all: &[&'static str], name: &'static str) -> &'static str {
        let entry = self.variants.entry(ty).or_default();
        entry.0.extend(all.iter().copied());
        assert!(entry.0.contains(name), "{ty}::{name} is not in its variant list");
        entry.1.insert(name);
        name
    }

    /// Every way the vectors leave a swap invisible.
    pub fn gaps(&self) -> Vec<String> {
        let mut gaps = Vec::new();
        for (ty, occurrences) in &self.objects {
            let names: BTreeSet<&str> = occurrences.iter().flatten().map(|(k, _)| *k).collect();
            let names: Vec<&str> = names.into_iter().collect();
            for (i, a) in names.iter().enumerate() {
                for b in &names[i + 1..] {
                    if *a == "kind" || *b == "kind" {
                        continue;
                    }
                    let mut comparable = false;
                    let mut differs = false;
                    for fields in occurrences {
                        let get = |name: &str| fields.iter().find(|(k, _)| *k == name).map(|(_, v)| v);
                        let (Some(x), Some(y)) = (get(a), get(b)) else { continue };
                        if x.kind() == 0 || x.kind() != y.kind() {
                            continue;
                        }
                        comparable = true;
                        differs |= x != y;
                    }
                    if comparable && !differs {
                        gaps.push(format!("{ty}: `{a}` and `{b}` are equal in every vector"));
                    }
                }
            }
        }
        for (ty, occurrences) in &self.objects {
            let mut seen: BTreeMap<&str, (bool, bool)> = BTreeMap::new();
            for (name, value) in occurrences.iter().flatten() {
                if let J::Bool(value) = value {
                    let entry = seen.entry(name).or_default();
                    entry.0 |= !*value;
                    entry.1 |= *value;
                }
            }
            for (name, (no, yes)) in seen {
                if !no {
                    gaps.push(format!("{ty}.{name} is never false"));
                }
                if !yes {
                    gaps.push(format!("{ty}.{name} is never true"));
                }
            }
        }
        for (site, (none, some)) in &self.options {
            if !none {
                gaps.push(format!("{site} is never None"));
            }
            if !some {
                gaps.push(format!("{site} is never Some"));
            }
        }
        for (ty, (all, seen)) in &self.variants {
            for missing in all.difference(seen) {
                gaps.push(format!("{ty}::{missing} is in no vector"));
            }
        }
        gaps
    }
}

// --- Simple enums: their TypeScript names ---

fn signal_kind(c: &mut Coverage, v: SignalKind) -> J {
    const ALL: &[&str] = &["hup", "int", "quit", "term", "kill", "usr1", "usr2", "stop", "cont"];
    let name = match v {
        SignalKind::Hup => "hup",
        SignalKind::Int => "int",
        SignalKind::Quit => "quit",
        SignalKind::Term => "term",
        SignalKind::Kill => "kill",
        SignalKind::Usr1 => "usr1",
        SignalKind::Usr2 => "usr2",
        SignalKind::Stop => "stop",
        SignalKind::Cont => "cont",
    };
    s(c.variant("SignalKind", ALL, name))
}

fn unknown_reason(c: &mut Coverage, v: UnknownReason) -> J {
    const ALL: &[&str] = &["noStatus", "superseded", "sessionEnded"];
    let name = match v {
        UnknownReason::NoStatus => "noStatus",
        UnknownReason::Superseded => "superseded",
        UnknownReason::SessionEnded => "sessionEnded",
    };
    s(c.variant("UnknownReason", ALL, name))
}

fn error_code(c: &mut Coverage, v: ErrorCode) -> J {
    const ALL: &[&str] = &[
        "handshake",
        "unauthorized",
        "malformed",
        "noSuchSession",
        "noSuchStream",
        "staleEpoch",
        "pty",
        "outsideSession",
        "unsupported",
        "resourceLimit",
        "busy",
    ];
    let name = match v {
        ErrorCode::Handshake => "handshake",
        ErrorCode::Unauthorized => "unauthorized",
        ErrorCode::Malformed => "malformed",
        ErrorCode::NoSuchSession => "noSuchSession",
        ErrorCode::NoSuchStream => "noSuchStream",
        ErrorCode::StaleEpoch => "staleEpoch",
        ErrorCode::Pty => "pty",
        ErrorCode::OutsideSession => "outsideSession",
        ErrorCode::Unsupported => "unsupported",
        ErrorCode::ResourceLimit => "resourceLimit",
        ErrorCode::Busy => "busy",
    };
    s(c.variant("ErrorCode", ALL, name))
}

fn resize_policy(c: &mut Coverage, v: ResizePolicy) -> J {
    const ALL: &[&str] = &["latestActive", "minFit", "explicitOverride"];
    let name = match v {
        ResizePolicy::LatestActive => "latestActive",
        ResizePolicy::MinFit => "minFit",
        ResizePolicy::ExplicitOverride => "explicitOverride",
    };
    s(c.variant("ResizePolicy", ALL, name))
}

fn recording_state(c: &mut Coverage, v: RecordingState) -> J {
    const ALL: &[&str] = &["off", "active", "failed"];
    let name = match v {
        RecordingState::Off => "off",
        RecordingState::Active => "active",
        RecordingState::Failed => "failed",
    };
    s(c.variant("RecordingState", ALL, name))
}

fn text_cursor(c: &mut Coverage, v: TextCursor) -> J {
    let TextCursor { epoch, pos } = v;
    let pos = cell_pos(c, pos);
    c.obj("TextCursor", vec![("epoch", int(epoch)), ("pos", pos)])
}

fn cursor_shape(c: &mut Coverage, v: CursorShape) -> J {
    const ALL: &[&str] = &["block", "bar", "underline", "hollow"];
    let name = match v {
        CursorShape::Block => "block",
        CursorShape::Bar => "bar",
        CursorShape::Underline => "underline",
        CursorShape::Hollow => "hollow",
    };
    s(c.variant("CursorShape", ALL, name))
}

fn image_encoding(c: &mut Coverage, v: ImageEncoding) -> J {
    const ALL: &[&str] = &["png", "zstdRgba"];
    let name = match v {
        ImageEncoding::Png => "png",
        ImageEncoding::ZstdRgba => "zstdRgba",
    };
    s(c.variant("ImageEncoding", ALL, name))
}

fn status_state(c: &mut Coverage, v: StatusState) -> J {
    const ALL: &[&str] = &["idle", "working", "blocked", "done", "error"];
    let name = match v {
        StatusState::Idle => "idle",
        StatusState::Working => "working",
        StatusState::Blocked => "blocked",
        StatusState::Done => "done",
        StatusState::Error => "error",
    };
    s(c.variant("StatusState", ALL, name))
}

fn blocked_kind(c: &mut Coverage, v: BlockedKind) -> J {
    const ALL: &[&str] = &["permission", "question", "auth"];
    let name = match v {
        BlockedKind::Permission => "permission",
        BlockedKind::Question => "question",
        BlockedKind::Auth => "auth",
    };
    s(c.variant("BlockedKind", ALL, name))
}

fn confirmed(c: &mut Coverage, v: Confirmed) -> J {
    const ALL: &[&str] = &["matched", "mismatched", "unknown"];
    let name = match v {
        Confirmed::Matched => "matched",
        Confirmed::Mismatched => "mismatched",
        Confirmed::Unknown => "unknown",
    };
    s(c.variant("Confirmed", ALL, name))
}

fn progress_state(c: &mut Coverage, v: ProgressState) -> J {
    const ALL: &[&str] = &["none", "running", "error", "indeterminate", "paused"];
    let name = match v {
        ProgressState::None => "none",
        ProgressState::Running => "running",
        ProgressState::Error => "error",
        ProgressState::Indeterminate => "indeterminate",
        ProgressState::Paused => "paused",
    };
    s(c.variant("ProgressState", ALL, name))
}

fn key_action(c: &mut Coverage, v: KeyAction) -> J {
    const ALL: &[&str] = &["press", "repeat", "release"];
    let name = match v {
        KeyAction::Press => "press",
        KeyAction::Repeat => "repeat",
        KeyAction::Release => "release",
    };
    s(c.variant("KeyAction", ALL, name))
}

fn pointer_action(c: &mut Coverage, v: PointerAction) -> J {
    const ALL: &[&str] = &["press", "release", "motion", "wheelUp", "wheelDown", "wheelLeft", "wheelRight"];
    let name = match v {
        PointerAction::Press => "press",
        PointerAction::Release => "release",
        PointerAction::Motion => "motion",
        PointerAction::WheelUp => "wheelUp",
        PointerAction::WheelDown => "wheelDown",
        PointerAction::WheelLeft => "wheelLeft",
        PointerAction::WheelRight => "wheelRight",
    };
    s(c.variant("PointerAction", ALL, name))
}

fn paste_outcome(c: &mut Coverage, v: PasteOutcome) -> J {
    const ALL: &[&str] = &["pasted", "unsafe"];
    let name = match v {
        PasteOutcome::Pasted => "pasted",
        PasteOutcome::Unsafe => "unsafe",
    };
    s(c.variant("PasteOutcome", ALL, name))
}

fn wait_outcome(c: &mut Coverage, v: WaitOutcome) -> J {
    const ALL: &[&str] = &["met", "timeout", "exited"];
    let name = match v {
        WaitOutcome::Met => "met",
        WaitOutcome::Timeout => "timeout",
        WaitOutcome::Exited => "exited",
    };
    s(c.variant("WaitOutcome", ALL, name))
}

// --- Tagged unions ---

fn signal_scope(c: &mut Coverage, v: SignalScope) -> J {
    const ALL: &[&str] = &["leader", "group", "pid"];
    match v {
        SignalScope::Leader => {
            let kind = c.variant("SignalScope", ALL, "leader");
            c.obj("SignalScope.leader", vec![("kind", s(kind))])
        }
        SignalScope::Group => {
            let kind = c.variant("SignalScope", ALL, "group");
            c.obj("SignalScope.group", vec![("kind", s(kind))])
        }
        SignalScope::Pid(pid) => {
            let kind = c.variant("SignalScope", ALL, "pid");
            c.obj("SignalScope.pid", vec![("kind", s(kind)), ("pid", int(pid.pid()))])
        }
    }
}

fn command_outcome(c: &mut Coverage, v: CommandOutcome) -> J {
    const ALL: &[&str] = &["running", "exited", "unknown", "claimed"];
    match v {
        CommandOutcome::Running => {
            let kind = c.variant("CommandOutcome", ALL, "running");
            c.obj("CommandOutcome.running", vec![("kind", s(kind))])
        }
        CommandOutcome::Exited(code) => {
            let kind = c.variant("CommandOutcome", ALL, "exited");
            c.obj("CommandOutcome.exited", vec![("kind", s(kind)), ("code", int(code.code()))])
        }
        CommandOutcome::Unknown(reason) => {
            let kind = c.variant("CommandOutcome", ALL, "unknown");
            let reason = unknown_reason(c, reason);
            c.obj("CommandOutcome.unknown", vec![("kind", s(kind)), ("reason", reason)])
        }
        CommandOutcome::Claimed(code) => {
            let kind = c.variant("CommandOutcome", ALL, "claimed");
            let code = c.opt("CommandOutcome.claimed.code", code, |_, n| int(n));
            c.obj("CommandOutcome.claimed", vec![("kind", s(kind)), ("code", code)])
        }
    }
}

fn lease_kind(c: &mut Coverage, v: &LeaseKind) -> J {
    const ALL: &[&str] = &["brokerImmediate", "brokerGrace", "session"];
    match v {
        LeaseKind::BrokerImmediate => {
            let kind = c.variant("LeaseKind", ALL, "brokerImmediate");
            c.obj("LeaseKind.brokerImmediate", vec![("kind", s(kind))])
        }
        LeaseKind::BrokerGrace { grace_ms, resume_token } => {
            let kind = c.variant("LeaseKind", ALL, "brokerGrace");
            c.obj(
                "LeaseKind.brokerGrace",
                vec![
                    ("kind", s(kind)),
                    ("graceMs", int(grace_ms.get())),
                    ("resumeToken", hex(resume_token.as_bytes())),
                ],
            )
        }
        LeaseKind::Session(session) => {
            let kind = c.variant("LeaseKind", ALL, "session");
            c.obj("LeaseKind.session", vec![("kind", s(kind)), ("session", int(session.get()))])
        }
    }
}

fn wait_condition(c: &mut Coverage, v: &WaitCondition) -> J {
    const ALL: &[&str] = &["idle", "text", "status", "exit"];
    match v {
        WaitCondition::Idle => {
            let kind = c.variant("WaitCondition", ALL, "idle");
            c.obj("WaitCondition.idle", vec![("kind", s(kind))])
        }
        WaitCondition::Text(needle) => {
            let kind = c.variant("WaitCondition", ALL, "text");
            c.obj("WaitCondition.text", vec![("kind", s(kind)), ("needle", s(needle))])
        }
        WaitCondition::Status(states) => {
            let kind = c.variant("WaitCondition", ALL, "status");
            let states = J::Arr(states.iter().map(|st| status_state(c, *st)).collect());
            c.obj("WaitCondition.status", vec![("kind", s(kind)), ("states", states)])
        }
        WaitCondition::Exit => {
            let kind = c.variant("WaitCondition", ALL, "exit");
            c.obj("WaitCondition.exit", vec![("kind", s(kind))])
        }
    }
}

// --- Structs ---

fn rgb(Rgb([r, g, b]): Rgb) -> J {
    int((u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b))
}

fn blob(hash: &BlobHash) -> J {
    hex(&hash.0)
}

fn grid_size(c: &mut Coverage, v: GridSize) -> J {
    let GridSize { cols, rows } = v;
    c.obj("GridSize", vec![("cols", int(cols.get())), ("rows", int(rows.get()))])
}

fn cell_px(c: &mut Coverage, v: CellPx) -> J {
    let CellPx { width, height } = v;
    c.obj("CellPx", vec![("width", int(width)), ("height", int(height))])
}

fn viewport_hint(c: &mut Coverage, v: &ViewportHint) -> J {
    let ViewportHint { size, cell_px: px, visible, focused } = *v;
    let size = grid_size(c, size);
    let px = cell_px(c, px);
    c.obj(
        "ViewportHint",
        vec![("size", size), ("cellPx", px), ("visible", J::Bool(visible)), ("focused", J::Bool(focused))],
    )
}

fn frame_credit(c: &mut Coverage, v: FrameCredit) -> J {
    let FrameCredit { max_frames, max_bytes } = v;
    c.obj("FrameCredit", vec![("maxFrames", int(max_frames)), ("maxBytes", int(max_bytes))])
}

fn cursor_state(c: &mut Coverage, v: CursorState) -> J {
    let CursorState { col, row, shape, blinking, hidden } = v;
    let shape = cursor_shape(c, shape);
    c.obj(
        "CursorState",
        vec![
            ("col", int(col)),
            ("row", int(row)),
            ("shape", shape),
            ("blinking", J::Bool(blinking)),
            ("hidden", J::Bool(hidden)),
        ],
    )
}

fn view_modes(c: &mut Coverage, v: ViewModes) -> J {
    let ViewModes { alt_screen, mouse, reverse_video, bracketed_paste } = v;
    c.obj(
        "ViewModes",
        vec![
            ("altScreen", J::Bool(alt_screen)),
            ("mouse", J::Bool(mouse)),
            ("reverseVideo", J::Bool(reverse_video)),
            ("bracketedPaste", J::Bool(bracketed_paste)),
        ],
    )
}

fn palette_overrides(c: &mut Coverage, v: &PaletteOverrides) -> J {
    let PaletteOverrides { fg, bg, cursor, palette } = v;
    let fg = c.opt("PaletteOverrides.fg", *fg, |_, x| rgb(x));
    let bg = c.opt("PaletteOverrides.bg", *bg, |_, x| rgb(x));
    let cursor = c.opt("PaletteOverrides.cursor", *cursor, |_, x| rgb(x));
    let palette = J::Arr(
        palette
            .iter()
            .map(|&(index, color)| {
                c.obj("PaletteOverrides.palette[]", vec![("index", int(index)), ("rgb", rgb(color))])
            })
            .collect(),
    );
    c.obj("PaletteOverrides", vec![("fg", fg), ("bg", bg), ("cursor", cursor), ("palette", palette)])
}

fn image_piece(c: &mut Coverage, v: &ImagePiece) -> J {
    let ImagePiece { blob: hash, col_start, col_len, src_rect, dst_px } = v;
    let src = c.tuple("ImagePiece.srcRect", src_rect.iter().map(|&n| int(n)).collect());
    let dst = c.tuple("ImagePiece.dstPx", dst_px.iter().map(|&n| int(n)).collect());
    c.obj(
        "ImagePiece",
        vec![
            ("blob", blob(hash)),
            ("colStart", int(*col_start)),
            ("colLen", int(*col_len)),
            ("srcRect", src),
            ("dstPx", dst),
        ],
    )
}

/// A row as what it means, not how either side packs it: each run's text instead of its offsets
/// (bytes in Rust, UTF-16 units in TypeScript), and each run and style as named fields.
fn packed_row(c: &mut Coverage, v: &PackedRow) -> J {
    let PackedRow { line, flags, text, runs, styles, links, pieces } = v;
    let runs = J::Arr(
        runs.iter()
            .map(|run| {
                let PackedRun { col_start, col_len, byte_offset, byte_len, style_idx, link_idx, flags } = *run;
                let start = byte_offset as usize;
                let run_text = &text[start..start + byte_len as usize];
                c.obj(
                    "PackedRun",
                    vec![
                        ("colStart", int(col_start)),
                        ("colLen", int(col_len)),
                        ("text", s(run_text)),
                        ("styleIdx", int(style_idx)),
                        ("linkIdx", int(link_idx)),
                        ("flags", int(flags)),
                    ],
                )
            })
            .collect(),
    );
    let styles = J::Arr(
        styles
            .iter()
            .map(|style| {
                let PackedStyle { fg, bg, underline_color, flags } = *style;
                c.obj(
                    "PackedStyle",
                    vec![
                        ("fg", int(fg)),
                        ("bg", int(bg)),
                        ("underlineColor", int(underline_color)),
                        ("flags", int(flags)),
                    ],
                )
            })
            .collect(),
    );
    let links = J::Arr(links.iter().map(|l| s(l)).collect());
    let pieces = J::Arr(pieces.iter().map(|p| image_piece(c, p)).collect());
    c.obj(
        "PackedRow",
        vec![
            ("line", int(*line)),
            ("flags", int(*flags)),
            ("text", s(text)),
            ("runs", runs),
            ("styles", styles),
            ("links", links),
            ("pieces", pieces),
        ],
    )
}

fn cell_pos(c: &mut Coverage, v: CellPos) -> J {
    let CellPos { line, col } = v;
    c.obj("CellPos", vec![("line", int(line)), ("col", int(col))])
}

fn cell_span(c: &mut Coverage, v: CellSpan) -> J {
    let CellSpan { start, end } = v;
    let start = cell_pos(c, start);
    let end = cell_pos(c, end);
    c.obj("CellSpan", vec![("start", start), ("end", end)])
}

fn image_placement(c: &mut Coverage, v: &ImagePlacement) -> J {
    let ImagePlacement { blob: hash, line, col, source_rect, cell_offset, pixel_size, cell_span: span, z_index } = v;
    let source_rect = c.tuple("ImagePlacement.sourceRect", source_rect.iter().map(|&n| int(n)).collect());
    let cell_offset = c.tuple("ImagePlacement.cellOffset", cell_offset.iter().map(|&n| int(n)).collect());
    let pixel_size = c.tuple("ImagePlacement.pixelSize", pixel_size.iter().map(|&n| int(n)).collect());
    let span = c.tuple("ImagePlacement.cellSpan", span.iter().map(|&n| int(n)).collect());
    c.obj(
        "ImagePlacement",
        vec![
            ("blob", blob(hash)),
            ("line", int(*line)),
            ("col", int(*col)),
            ("sourceRect", source_rect),
            ("cellOffset", cell_offset),
            ("pixelSize", pixel_size),
            ("cellSpan", span),
            ("zIndex", int(*z_index)),
        ],
    )
}

fn command_record(c: &mut Coverage, v: &CommandRecord) -> J {
    let CommandRecord { id, command, cwd, started_ms, finished_ms, outcome, prompt_line, output_line, end_line } = v;
    let command = c.opt("CommandRecord.command", command.as_deref(), |_, x| s(x));
    let cwd = c.opt("CommandRecord.cwd", cwd.as_deref(), |_, x| s(x));
    let started_ms = c.opt("CommandRecord.startedMs", *started_ms, |_, x| int(x));
    let finished_ms = c.opt("CommandRecord.finishedMs", *finished_ms, |_, x| int(x));
    let outcome = command_outcome(c, *outcome);
    let prompt_line = c.opt("CommandRecord.promptLine", *prompt_line, |_, x| int(x));
    let output_line = c.opt("CommandRecord.outputLine", *output_line, |_, x| int(x));
    let end_line = c.opt("CommandRecord.endLine", *end_line, |_, x| int(x));
    c.obj(
        "CommandRecord",
        vec![
            ("id", int(*id)),
            ("command", command),
            ("cwd", cwd),
            ("startedMs", started_ms),
            ("finishedMs", finished_ms),
            ("outcome", outcome),
            ("promptLine", prompt_line),
            ("outputLine", output_line),
            ("endLine", end_line),
        ],
    )
}

fn status_record(c: &mut Coverage, v: &StatusRecord) -> J {
    let StatusRecord { id, state, kind, progress, app, title, message, changed, since_ms, confirmed: conf } = v;
    let state = status_state(c, *state);
    let kind = c.opt("StatusRecord.kind", *kind, blocked_kind);
    let progress = c.opt("StatusRecord.progress", *progress, |_, x| int(x));
    let app = c.opt("StatusRecord.app", app.as_deref(), |_, x| s(x));
    let title = c.opt("StatusRecord.title", title.as_deref(), |_, x| s(x));
    let message = c.opt("StatusRecord.message", message.as_deref(), |_, x| s(x));
    let conf = confirmed(c, *conf);
    c.obj(
        "StatusRecord",
        vec![
            ("id", s(id)),
            ("state", state),
            // Not a union tag: the record's own field, and never a sibling of a tag.
            ("kind", kind),
            ("progress", progress),
            ("app", app),
            ("title", title),
            ("message", message),
            ("changed", int(*changed)),
            ("sinceMs", int(*since_ms)),
            ("confirmed", conf),
        ],
    )
}

fn key_input(c: &mut Coverage, v: &KeyInput) -> J {
    let KeyInput { code, action, modifiers, text, unshifted_codepoint, composed } = v;
    let action = key_action(c, *action);
    c.obj(
        "KeyInput",
        vec![
            ("code", s(code)),
            ("action", action),
            ("modifiers", int(*modifiers)),
            ("text", s(text)),
            ("unshiftedCodepoint", int(*unshifted_codepoint)),
            ("composed", J::Bool(*composed)),
        ],
    )
}

fn pointer_input(c: &mut Coverage, v: &PointerInput) -> J {
    let PointerInput { action, button, modifiers, x_px, y_px, cell_px: px } = *v;
    let action = pointer_action(c, action);
    let px = cell_px(c, px);
    c.obj(
        "PointerInput",
        vec![
            ("action", action),
            ("button", int(button)),
            ("modifiers", int(modifiers)),
            ("xPx", int(x_px)),
            ("yPx", int(y_px)),
            ("cellPx", px),
        ],
    )
}

fn foreground(c: &mut Coverage, v: &ForegroundProcess) -> J {
    let ForegroundProcess { pid, name } = v;
    let name = c.opt("ForegroundProcess.name", name.as_deref(), |_, x| s(x));
    c.obj("ForegroundProcess", vec![("pid", int(pid.pid())), ("name", name)])
}

fn metrics(c: &mut Coverage, v: &MetricsSnapshot) -> J {
    let MetricsSnapshot {
        live_sessions,
        rewound_sessions,
        connections,
        active_timers,
        scrollback_bytes,
        image_store_bytes,
        total_pty_bytes,
        total_throttled_us,
    } = *v;
    c.obj(
        "MetricsSnapshot",
        vec![
            ("liveSessions", int(live_sessions)),
            ("rewoundSessions", int(rewound_sessions)),
            ("connections", int(connections)),
            ("activeTimers", int(active_timers)),
            ("scrollbackBytes", int(scrollback_bytes)),
            ("imageStoreBytes", int(image_store_bytes)),
            ("totalPtyBytes", int(total_pty_bytes)),
            ("totalThrottledUs", int(total_throttled_us)),
        ],
    )
}

fn spawn_spec(c: &mut Coverage, v: &SpawnSpec) -> J {
    let SpawnSpec {
        argv,
        cwd,
        env,
        size,
        cell_px: px,
        scrollback_limit,
        marks_key,
        resize_policy: policy,
        record_dir,
        restore_from,
        image_files,
        kept,
    } = v;
    let argv = J::Arr(argv.iter().map(|a| s(a)).collect());
    let cwd = c.opt("SpawnSpec.cwd", cwd.as_deref(), |_, x| s(x));
    let env = J::Arr(env.iter().map(|(k, val)| c.tuple("SpawnSpec.env[]", vec![s(k), s(val)])).collect());
    let size = grid_size(c, *size);
    let px = cell_px(c, *px);
    let marks_key = c.opt("SpawnSpec.marksKey", marks_key.as_ref(), |_, k| s(k.as_str()));
    let policy = resize_policy(c, *policy);
    let record_dir = c.opt("SpawnSpec.recordDir", record_dir.as_deref(), |_, x| s(x));
    let restore_from = c.opt("SpawnSpec.restoreFrom", restore_from.as_deref(), |_, x| s(x));
    c.obj(
        "SpawnSpec",
        vec![
            ("argv", argv),
            ("cwd", cwd),
            ("env", env),
            ("size", size),
            ("cellPx", px),
            ("scrollbackLimit", int(*scrollback_limit)),
            ("marksKey", marks_key),
            ("resizePolicy", policy),
            ("recordDir", record_dir),
            ("restoreFrom", restore_from),
            ("imageFiles", J::Bool(*image_files)),
            ("kept", J::Bool(*kept)),
        ],
    )
}

fn session_summary(c: &mut Coverage, v: &SessionSummary) -> J {
    let SessionSummary {
        id,
        size,
        alive,
        kept,
        rewound,
        title,
        cwd,
        pid,
        foreground: fg,
        created_ms,
        dropped_events,
        recording,
    } = v;
    let recording = recording_state(c, *recording);
    let size = grid_size(c, *size);
    let cwd = c.opt("SessionSummary.cwd", cwd.as_deref(), |_, x| s(x));
    let pid = c.opt("SessionSummary.pid", *pid, |_, p| int(p.pid()));
    let fg = c.opt("SessionSummary.foreground", fg.as_ref(), foreground);
    c.obj(
        "SessionSummary",
        vec![
            ("id", int(id.get())),
            ("size", size),
            ("alive", J::Bool(*alive)),
            ("kept", J::Bool(*kept)),
            ("rewound", J::Bool(*rewound)),
            ("title", s(title)),
            ("cwd", cwd),
            ("pid", pid),
            ("foreground", fg),
            ("createdMs", int(*created_ms)),
            ("droppedEvents", int(*dropped_events)),
            ("recording", recording),
        ],
    )
}

fn frame_update(c: &mut Coverage, v: &FrameUpdate) -> J {
    let FrameUpdate {
        seq,
        epoch,
        size,
        first_active_line,
        scrollback_lines,
        scroll_delta,
        cursor,
        modes,
        palette,
        rows,
        images_gen,
        full_sync,
    } = v;
    let size = grid_size(c, *size);
    let cursor = cursor_state(c, *cursor);
    let modes = view_modes(c, *modes);
    let palette = c.opt("FrameUpdate.palette", palette.as_ref(), palette_overrides);
    let rows = J::Arr(rows.iter().map(|r| packed_row(c, r)).collect());
    c.obj(
        "FrameUpdate",
        vec![
            ("seq", int(*seq)),
            ("epoch", int(*epoch)),
            ("size", size),
            ("firstActiveLine", int(*first_active_line)),
            ("scrollbackLines", int(*scrollback_lines)),
            ("scrollDelta", int(*scroll_delta)),
            ("cursor", cursor),
            ("modes", modes),
            ("palette", palette),
            ("rows", rows),
            ("imagesGen", int(*images_gen)),
            ("fullSync", J::Bool(*full_sync)),
        ],
    )
}

// --- Messages ---

fn message(
    c: &mut Coverage,
    side: &'static str,
    all: &[&'static str],
    kind: &'static str,
    mut fields: Vec<(&'static str, J)>,
) -> J {
    let kind = c.variant(side, all, kind);
    fields.insert(0, ("kind", s(kind)));
    let ty = format!("{side}.{kind}");
    c.obj(ty, fields)
}

const CLIENT_KINDS: &[&str] = &[
    "hello",
    "authProof",
    "acquireLease",
    "releaseLease",
    "spawn",
    "kill",
    "signal",
    "owns",
    "listSessions",
    "rewind",
    "seek",
    "metrics",
    "attach",
    "detach",
    "keep",
    "wait",
    "frameAck",
    "viewportHint",
    "explicitResize",
    "setCursorDefaults",
    "key",
    "text",
    "pointer",
    "focus",
    "paste",
    "write",
    "pause",
    "resume",
    "outputCredit",
    "fetchRows",
    "wordAt",
    "lineAt",
    "textOf",
    "textOfRect",
    "setSearch",
    "commands",
    "commandOutput",
    "images",
    "getImageBlob",
];

/// `ClientMsg` as `decodeClientMsg` returns it.
pub fn client_msg(c: &mut Coverage, msg: &ClientMsg) -> J {
    let m = |c: &mut Coverage, kind: &'static str, fields: Vec<(&'static str, J)>| {
        message(c, "ClientMsg", CLIENT_KINDS, kind, fields)
    };
    match msg {
        ClientMsg::Hello { protocol_version, client_nonce, client_name } => m(
            c,
            "hello",
            vec![
                ("protocolVersion", int(*protocol_version)),
                ("clientNonce", hex(client_nonce)),
                ("clientName", s(client_name)),
            ],
        ),
        ClientMsg::AuthProof { hmac } => m(c, "authProof", vec![("hmac", hex(hmac))]),
        ClientMsg::AcquireLease { kind } => {
            let lease = lease_kind(c, kind);
            m(c, "acquireLease", vec![("lease", lease)])
        }
        ClientMsg::ReleaseLease { lease_id } => m(c, "releaseLease", vec![("leaseId", int(*lease_id))]),
        ClientMsg::Spawn(spec) => {
            let spec = spawn_spec(c, spec);
            m(c, "spawn", vec![("spec", spec)])
        }
        ClientMsg::Kill { session } => m(c, "kill", vec![("session", int(session.get()))]),
        ClientMsg::Signal { session, signal, scope } => {
            let signal = signal_kind(c, *signal);
            let scope = signal_scope(c, *scope);
            m(c, "signal", vec![("session", int(session.get())), ("signal", signal), ("scope", scope)])
        }
        ClientMsg::Owns { session, pid } => {
            m(c, "owns", vec![("session", int(session.get())), ("pid", int(pid.pid()))])
        }
        ClientMsg::ListSessions => m(c, "listSessions", vec![]),
        ClientMsg::Rewind { record_dir, at_ms } => {
            let at_ms = c.opt("ClientMsg.rewind.atMs", *at_ms, |_, x| int(x));
            m(c, "rewind", vec![("recordDir", s(record_dir)), ("atMs", at_ms)])
        }
        ClientMsg::Seek { session, at_ms } => {
            m(c, "seek", vec![("session", int(session.get())), ("atMs", int(*at_ms))])
        }
        ClientMsg::Metrics => m(c, "metrics", vec![]),
        ClientMsg::Attach {
            session,
            stream_id,
            flags,
            initial_viewport,
            initial_output_credit,
            initial_frame_credit,
        } => {
            let viewport = c.opt("ClientMsg.attach.initialViewport", initial_viewport.as_ref(), viewport_hint);
            let credit = frame_credit(c, *initial_frame_credit);
            m(
                c,
                "attach",
                vec![
                    ("session", int(session.get())),
                    ("streamId", int(stream_id.raw())),
                    ("flags", int(flags.bits())),
                    ("initialViewport", viewport),
                    ("initialOutputCredit", int(*initial_output_credit)),
                    ("initialFrameCredit", credit),
                ],
            )
        }
        ClientMsg::Detach { stream_id } => m(c, "detach", vec![("streamId", int(stream_id.raw()))]),
        ClientMsg::Keep { session, kept } => {
            m(c, "keep", vec![("session", int(session.get())), ("kept", J::Bool(*kept))])
        }
        ClientMsg::Wait { session, condition, timeout_ms } => {
            let condition = wait_condition(c, condition);
            m(
                c,
                "wait",
                vec![("session", int(session.get())), ("condition", condition), ("timeoutMs", int(*timeout_ms))],
            )
        }
        ClientMsg::FrameAck { seq, credit } => {
            let credit = frame_credit(c, *credit);
            m(c, "frameAck", vec![("seq", int(*seq)), ("credit", credit)])
        }
        ClientMsg::ViewportHint(hint) => {
            let hint = viewport_hint(c, hint);
            m(c, "viewportHint", vec![("hint", hint)])
        }
        ClientMsg::ExplicitResize { size, cell_px: px } => {
            let size = grid_size(c, *size);
            let px = cell_px(c, *px);
            m(c, "explicitResize", vec![("size", size), ("cellPx", px)])
        }
        ClientMsg::SetCursorDefaults { shape, blinking } => {
            let shape = cursor_shape(c, *shape);
            m(c, "setCursorDefaults", vec![("shape", shape), ("blinking", J::Bool(*blinking))])
        }
        ClientMsg::Key(input) => {
            let input = key_input(c, input);
            m(c, "key", vec![("input", input)])
        }
        ClientMsg::Text { text } => m(c, "text", vec![("text", s(text))]),
        ClientMsg::Pointer(input) => {
            let input = pointer_input(c, input);
            m(c, "pointer", vec![("input", input)])
        }
        ClientMsg::Focus { focused } => m(c, "focus", vec![("focused", J::Bool(*focused))]),
        ClientMsg::Paste { text, allow_unsafe } => {
            m(c, "paste", vec![("text", s(text)), ("allowUnsafe", J::Bool(*allow_unsafe))])
        }
        ClientMsg::Write { data } => m(c, "write", vec![("data", hex(data))]),
        ClientMsg::Pause => m(c, "pause", vec![]),
        ClientMsg::Resume => m(c, "resume", vec![]),
        ClientMsg::OutputCredit { bytes } => m(c, "outputCredit", vec![("bytes", int(*bytes))]),
        ClientMsg::FetchRows { epoch, from_line, count } => {
            m(c, "fetchRows", vec![("epoch", int(*epoch)), ("fromLine", int(*from_line)), ("count", int(*count))])
        }
        ClientMsg::WordAt { epoch, pos } => {
            let pos = cell_pos(c, *pos);
            m(c, "wordAt", vec![("epoch", int(*epoch)), ("pos", pos)])
        }
        ClientMsg::LineAt { epoch, line } => m(c, "lineAt", vec![("epoch", int(*epoch)), ("line", int(*line))]),
        ClientMsg::TextOf { epoch, span } => {
            let span = cell_span(c, *span);
            m(c, "textOf", vec![("epoch", int(*epoch)), ("span", span)])
        }
        ClientMsg::TextOfRect { epoch, span } => {
            let span = cell_span(c, *span);
            m(c, "textOfRect", vec![("epoch", int(*epoch)), ("span", span)])
        }
        ClientMsg::SetSearch { query, case_sensitive } => {
            m(c, "setSearch", vec![("query", s(query)), ("caseSensitive", J::Bool(*case_sensitive))])
        }
        ClientMsg::Commands => m(c, "commands", vec![]),
        ClientMsg::CommandOutput { command_id, from } => {
            let from = c.opt("ClientMsg.commandOutput.from", *from, text_cursor);
            m(c, "commandOutput", vec![("commandId", int(*command_id)), ("from", from)])
        }
        ClientMsg::Images => m(c, "images", vec![]),
        ClientMsg::GetImageBlob { blob: hash, offset, max_bytes } => {
            m(c, "getImageBlob", vec![("blob", blob(hash)), ("offset", int(*offset)), ("maxBytes", int(*max_bytes))])
        }
    }
}

const BROKER_KINDS: &[&str] = &[
    "helloOk",
    "authOk",
    "error",
    "ok",
    "leaseAck",
    "spawned",
    "ownsReply",
    "sessionsList",
    "rewound",
    "sought",
    "metricsReply",
    "attached",
    "waited",
    "frame",
    "rows",
    "pasted",
    "spanReply",
    "textReply",
    "searchMatches",
    "searchDelta",
    "commandsReply",
    "commandOutputReply",
    "imagesReply",
    "imageBlobChunk",
    "title",
    "bell",
    "clipboard",
    "notification",
    "progress",
    "programStatus",
    "programStatusCleared",
    "commandStarted",
    "commandFinished",
    "cwdChanged",
    "exited",
    "output",
    "throttled",
    "outputDropped",
    "streamClosed",
    "recording",
];

/// `BrokerMsg` as `decodeBrokerMsg` returns it.
pub fn broker_msg(c: &mut Coverage, msg: &BrokerMsg) -> J {
    let m = |c: &mut Coverage, kind: &'static str, fields: Vec<(&'static str, J)>| {
        message(c, "BrokerMsg", BROKER_KINDS, kind, fields)
    };
    match msg {
        BrokerMsg::HelloOk { protocol_version, auth_required, server_nonce, word_delimiters, capabilities } => m(
            c,
            "helloOk",
            vec![
                ("protocolVersion", int(*protocol_version)),
                ("authRequired", J::Bool(*auth_required)),
                ("serverNonce", hex(server_nonce)),
                ("wordDelimiters", s(word_delimiters)),
                ("capabilities", int(*capabilities)),
            ],
        ),
        BrokerMsg::AuthOk { server_hmac } => m(c, "authOk", vec![("serverHmac", hex(server_hmac))]),
        BrokerMsg::Error { code, message } => {
            let code = error_code(c, *code);
            m(c, "error", vec![("code", code), ("message", s(message))])
        }
        BrokerMsg::Ok => m(c, "ok", vec![]),
        BrokerMsg::LeaseAck { lease_id, resumed } => {
            m(c, "leaseAck", vec![("leaseId", int(*lease_id)), ("resumed", J::Bool(*resumed))])
        }
        BrokerMsg::Spawned { session, pid } => {
            let pid = c.opt("BrokerMsg.spawned.pid", *pid, |_, p| int(p.pid()));
            m(c, "spawned", vec![("session", int(session.get())), ("pid", pid)])
        }
        BrokerMsg::OwnsReply { owned } => m(c, "ownsReply", vec![("owned", J::Bool(*owned))]),
        BrokerMsg::SessionsList { sessions } => {
            let sessions = J::Arr(sessions.iter().map(|x| session_summary(c, x)).collect());
            m(c, "sessionsList", vec![("sessions", sessions)])
        }
        BrokerMsg::Rewound { session, duration_ms, at_ms } => m(
            c,
            "rewound",
            vec![("session", int(session.get())), ("durationMs", int(*duration_ms)), ("atMs", int(*at_ms))],
        ),
        BrokerMsg::Sought { at_ms } => m(c, "sought", vec![("atMs", int(*at_ms))]),
        BrokerMsg::MetricsReply(snapshot) => {
            let snapshot = metrics(c, snapshot);
            m(c, "metricsReply", vec![("metrics", snapshot)])
        }
        BrokerMsg::Attached {
            session,
            stream_id,
            size,
            epoch,
            first_active_line,
            scrollback_lines,
            foreground: fg,
            statuses,
        } => {
            let size = grid_size(c, *size);
            let fg = c.opt("BrokerMsg.attached.foreground", fg.as_ref(), foreground);
            let statuses = J::Arr(statuses.iter().map(|x| status_record(c, x)).collect());
            m(
                c,
                "attached",
                vec![
                    ("session", int(session.get())),
                    ("streamId", int(stream_id.raw())),
                    ("size", size),
                    ("epoch", int(*epoch)),
                    ("firstActiveLine", int(*first_active_line)),
                    ("scrollbackLines", int(*scrollback_lines)),
                    ("foreground", fg),
                    ("statuses", statuses),
                ],
            )
        }
        BrokerMsg::Waited { outcome } => {
            let outcome = wait_outcome(c, *outcome);
            m(c, "waited", vec![("outcome", outcome)])
        }
        BrokerMsg::Frame(frame) => {
            let frame = frame_update(c, frame);
            m(c, "frame", vec![("frame", frame)])
        }
        BrokerMsg::Rows { epoch, rows, truncated } => {
            let rows = J::Arr(rows.iter().map(|r| packed_row(c, r)).collect());
            m(c, "rows", vec![("epoch", int(*epoch)), ("rows", rows), ("truncated", J::Bool(*truncated))])
        }
        BrokerMsg::Pasted { outcome } => {
            let outcome = paste_outcome(c, *outcome);
            m(c, "pasted", vec![("outcome", outcome)])
        }
        BrokerMsg::SpanReply { span } => {
            let span = c.opt("BrokerMsg.spanReply.span", *span, cell_span);
            m(c, "spanReply", vec![("span", span)])
        }
        BrokerMsg::TextReply { text, next } => {
            let next = c.opt("BrokerMsg.textReply.next", *next, cell_pos);
            m(c, "textReply", vec![("text", s(text)), ("next", next)])
        }
        BrokerMsg::SearchMatches { epoch, matches, truncated } => {
            let matches = J::Arr(matches.iter().map(|x| cell_span(c, *x)).collect());
            m(
                c,
                "searchMatches",
                vec![("epoch", int(*epoch)), ("matches", matches), ("truncated", J::Bool(*truncated))],
            )
        }
        BrokerMsg::SearchDelta { epoch, from_line, to_line, added, truncated } => {
            let added = J::Arr(added.iter().map(|x| cell_span(c, *x)).collect());
            m(
                c,
                "searchDelta",
                vec![
                    ("epoch", int(*epoch)),
                    ("fromLine", int(*from_line)),
                    ("toLine", int(*to_line)),
                    ("added", added),
                    ("truncated", J::Bool(*truncated)),
                ],
            )
        }
        BrokerMsg::CommandsReply { commands } => {
            let commands = J::Arr(commands.iter().map(|x| command_record(c, x)).collect());
            m(c, "commandsReply", vec![("commands", commands)])
        }
        BrokerMsg::CommandOutputReply { text, next } => {
            let text = c.opt("BrokerMsg.commandOutputReply.text", text.as_deref(), |_, x| s(x));
            let next = c.opt("BrokerMsg.commandOutputReply.next", *next, text_cursor);
            m(c, "commandOutputReply", vec![("text", text), ("next", next)])
        }
        BrokerMsg::ImagesReply { images_gen, placements } => {
            let placements = J::Arr(placements.iter().map(|x| image_placement(c, x)).collect());
            m(c, "imagesReply", vec![("imagesGen", int(*images_gen)), ("placements", placements)])
        }
        BrokerMsg::ImageBlobChunk { blob: hash, encoding, total_bytes, offset, data } => {
            let encoding = image_encoding(c, *encoding);
            m(
                c,
                "imageBlobChunk",
                vec![
                    ("blob", blob(hash)),
                    ("encoding", encoding),
                    ("totalBytes", int(*total_bytes)),
                    ("offset", int(*offset)),
                    ("data", hex(data)),
                ],
            )
        }
        BrokerMsg::Title { title } => m(c, "title", vec![("title", s(title))]),
        BrokerMsg::Bell => m(c, "bell", vec![]),
        BrokerMsg::Clipboard { selection, data } => {
            m(c, "clipboard", vec![("selection", s(selection)), ("data", s(data))])
        }
        BrokerMsg::Notification { title, body } => m(c, "notification", vec![("title", s(title)), ("body", s(body))]),
        BrokerMsg::Progress { state, percent } => {
            let state = progress_state(c, *state);
            let percent = c.opt("BrokerMsg.progress.percent", *percent, |_, x| int(x));
            m(c, "progress", vec![("state", state), ("percent", percent)])
        }
        BrokerMsg::ProgramStatus(record) => {
            let record = status_record(c, record);
            m(c, "programStatus", vec![("record", record)])
        }
        BrokerMsg::ProgramStatusCleared { id } => m(c, "programStatusCleared", vec![("id", s(id))]),
        BrokerMsg::CommandStarted(record) => {
            let record = command_record(c, record);
            m(c, "commandStarted", vec![("record", record)])
        }
        BrokerMsg::CommandFinished(record) => {
            let record = command_record(c, record);
            m(c, "commandFinished", vec![("record", record)])
        }
        BrokerMsg::CwdChanged { cwd } => m(c, "cwdChanged", vec![("cwd", s(cwd))]),
        BrokerMsg::Exited { exit_code, signal, survivors } => {
            let exit_code = c.opt("BrokerMsg.exited.exitCode", *exit_code, |_, x| int(x));
            let signal = c.opt("BrokerMsg.exited.signal", signal.as_deref(), |_, x| s(x));
            let survivors = J::Arr(survivors.iter().map(|p| int(p.pid())).collect());
            m(c, "exited", vec![("exitCode", exit_code), ("signal", signal), ("survivors", survivors)])
        }
        BrokerMsg::Output { text } => m(c, "output", vec![("text", s(text))]),
        BrokerMsg::Throttled { waited_us } => m(c, "throttled", vec![("waitedUs", int(*waited_us))]),
        BrokerMsg::OutputDropped { bytes } => m(c, "outputDropped", vec![("bytes", int(*bytes))]),
        BrokerMsg::StreamClosed { reason } => m(c, "streamClosed", vec![("reason", s(reason))]),
        BrokerMsg::Recording { state } => {
            let state = recording_state(c, *state);
            m(c, "recording", vec![("state", state)])
        }
    }
}
