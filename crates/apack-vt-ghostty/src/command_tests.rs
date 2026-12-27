//! A session's commands, with the lines of the terminal that are theirs.
//!
//! `apack-core` covers the bookkeeping with scripted places. What only the terminal can show is that each
//! mark is where the cursor was when the shell made it, whatever else arrived in the same read, and that
//! it stays with its text as the screen scrolls, is reflowed, or is covered by another one.

use apack_core::lease::ConnId;
use apack_core::marks::MarksMode;
use apack_core::session::{SessionEffect, SessionMachine, StreamAttachmentId};
use apack_core::time::{TimestampMs, WallMs};
use apack_core::vt::{AnchorId, AnchorPos, MAX_ANCHORS, VtEngine, VtEvent};
use apack_proto::MAX_STRING_BYTES;
use apack_proto::messages::{BrokerMsg, ClientMsg};
use apack_proto::types::{
    CellPos, CellPx, CellSpan, GridSize, NonZeroStreamId, RequestId, ResizePolicy, SessionId, SubFlags, TextCursor,
};

use crate::{GhosttyConfig, GhosttyEngine};

const BEL: &str = "\x07";

fn engine(cols: u16, rows: u16, scrollback_lines: usize) -> GhosttyEngine {
    let size = GridSize::new(cols, rows).unwrap();
    GhosttyEngine::new(GhosttyConfig { scrollback_lines, ..GhosttyConfig::new(size) }).unwrap()
}

/// A session whose shell marks its prompts, and one client attached to it.
struct Shell(SessionMachine<GhosttyEngine>);

impl Shell {
    fn new(cols: u16, rows: u16) -> Self {
        Self::with_history(cols, rows, 1_000)
    }

    fn with_history(cols: u16, rows: u16, scrollback_lines: usize) -> Self {
        let mut session = SessionMachine::new(
            SessionId::new(1).unwrap(),
            engine(cols, rows, scrollback_lines),
            ResizePolicy::ExplicitOverride,
            MarksMode::Claimed,
            CellPx::default(),
        );
        let flags = SubFlags::from_bits(SubFlags::VIEW | SubFlags::EVENTS).unwrap();
        session.attach_stream(Self::client(), Self::attachment(), flags, None, &mut Vec::new());
        Self(session)
    }

    fn client() -> (ConnId, NonZeroStreamId) {
        (ConnId::new(1).unwrap(), NonZeroStreamId::new(1).unwrap())
    }

    fn attachment() -> StreamAttachmentId {
        StreamAttachmentId::new(1).unwrap()
    }

    fn prints(&mut self, bytes: impl AsRef<[u8]>) {
        let (at, wall) = (TimestampMs::from_millis(1), WallMs::from_millis(1));
        self.0.on_pty_output(bytes.as_ref(), at, wall, &mut Vec::new());
    }

    fn ask(&mut self, msg: ClientMsg) -> Vec<BrokerMsg> {
        let mut fx = Vec::new();
        self.0.handle_stream_msg(Self::client(), Self::attachment(), RequestId::from_raw(9), msg, &mut fx);
        let sent = fx.into_iter().filter_map(|effect| match effect {
            SessionEffect::Send { req_id, msg, .. } if req_id == RequestId::from_raw(9) => Some(msg),
            _ => None,
        });
        sent.collect()
    }

    fn resize(&mut self, cols: u16, rows: u16) {
        let size = GridSize::new(cols, rows).unwrap();
        self.ask(ClientMsg::ExplicitResize { size, cell_px: CellPx::default() });
        assert_eq!(self.0.current_size(), size);
    }

    fn output(&mut self, command_id: u64) -> Option<String> {
        match self.ask(ClientMsg::CommandOutput { command_id, from: None }).pop() {
            Some(BrokerMsg::CommandOutputReply { text, .. }) => text,
            other => panic!("{other:?}"),
        }
    }

    /// Each command's prompt, output and end lines.
    fn lines(&self) -> Vec<[Option<u64>; 3]> {
        self.0.commands().iter().map(|c| [c.prompt_line, c.output_line, c.end_line]).collect()
    }
}

/// A prompt, a command line and its output, as a shell with the standard marks writes them.
fn ran(command: &str, output: &str) -> String {
    format!("\x1b]133;A{BEL}$ \x1b]133;B{BEL}{command}\r\n\x1b]133;C{BEL}{output}\x1b]133;D;0{BEL}")
}

#[test]
fn each_mark_is_where_the_cursor_was_however_the_stream_is_cut() {
    // The text of a screen's worth of commands in one read: the cursor ends nowhere near where any began.
    let stream = [ran("one", "a\r\nb\r\n"), ran("two", ""), ran("three", "c\r\n")].concat();
    let known = [[Some(0), Some(1), Some(3)], [Some(3), Some(4), Some(4)], [Some(4), Some(5), Some(6)]];
    for cut in 0..stream.len() {
        let mut shell = Shell::new(40, 20);
        shell.prints(&stream[..cut]);
        shell.prints(&stream[cut..]);
        assert_eq!(shell.lines(), known, "cut at {cut}");
    }
}

#[test]
fn a_commands_output_is_read_from_where_it_began_to_where_it_ended() {
    let mut shell = Shell::new(12, 14);
    shell.prints(ran("seq", "1\r\n2\r\n3\r\n"));
    // A line longer than the screen is wide is one line of output.
    shell.prints(ran("long", "abcdefghijklmnopqrst\r\n"));
    shell.prints(ran("quiet", ""));
    // A last line with no newline is output all the same, and what the shell draws after it is not.
    shell.prints(ran("printf", "no newline"));
    shell.prints(format!("%\r\n\x1b]133;A{BEL}$ typed"));
    assert_eq!(shell.output(1).as_deref(), Some("1\n2\n3"));
    assert_eq!(shell.output(2).as_deref(), Some("abcdefghijklmnopqrst"));
    assert_eq!(shell.output(3).as_deref(), Some(""));
    assert_eq!(shell.output(4).as_deref(), Some("no newline"));
    assert_eq!(shell.output(99), None, "a command that is not kept");
}

#[test]
fn output_that_fills_its_last_row_is_all_of_it() {
    let mut shell = Shell::new(12, 10);
    // The cursor waits on the last column after twelve letters, and has not wrapped yet.
    shell.prints(ran("printf", "abcdefghijkl"));
    shell.prints(format!("%\r\n\x1b]133;A{BEL}$ "));
    assert_eq!(shell.output(1).as_deref(), Some("abcdefghijkl"));
    // One letter fewer, and the last column is the shell's.
    shell.prints(ran("printf", "abcdefghijk"));
    shell.prints("%");
    assert_eq!(shell.output(2).as_deref(), Some("abcdefghijk"));
    // A wide character in the last two columns, and then one that only half fits and wraps.
    shell.prints(format!("\r\n{}", ran("printf", "abcdefghij漢")));
    assert_eq!(shell.output(3).as_deref(), Some("abcdefghij漢"));
    shell.prints(format!("\r\n{}", ran("printf", "abcdefghijk漢")));
    shell.prints("%");
    assert_eq!(shell.output(4).as_deref(), Some("abcdefghijk漢"));
}

#[test]
fn a_command_keeps_its_place_as_the_screen_scrolls_until_the_text_is_gone() {
    let mut shell = Shell::new(40, 5);
    shell.prints(ran("first", "out\r\n"));
    let before = shell.lines();
    assert_eq!(before, [[Some(0), Some(1), Some(2)]]);
    shell.prints((0..60).map(|line| format!("line {line}\r\n")).collect::<String>());
    assert_eq!(shell.lines(), before, "scrolling into the history moved a command's lines");
    assert_eq!(shell.output(1).as_deref(), Some("out"));

    // Erasing the history takes the text, and the place with it.
    shell.prints("\x1b[3J");
    assert_eq!(shell.lines(), [[None; 3]]);
    assert_eq!(shell.output(1), None);
    assert_eq!(shell.0.commands().len(), 1, "what is known of the command is kept");

    // So does history running out.
    let mut shell = Shell::with_history(40, 5, 10);
    shell.prints(ran("first", "out\r\n"));
    let page = "more\r\n".repeat(1_000);
    for _ in 0..200 {
        shell.prints(&page);
    }
    assert_eq!(shell.lines(), [[None; 3]]);
    assert_eq!(shell.output(1), None);

    // A full reset clears the screen the marks were on.
    let mut shell = Shell::new(40, 5);
    shell.prints(ran("first", "out\r\n"));
    shell.prints("\x1bc");
    shell.prints(ran("second", "new\r\n"));
    assert_eq!(shell.lines(), [[None; 3], [Some(0), Some(1), Some(2)]]);
    assert_eq!(shell.output(1), None);
    assert_eq!(shell.output(2).as_deref(), Some("new"));
}

/// The shell's screen and a full-screen program's count their rows from their own tops, so while `vim` is
/// showing, the shell's lines would name rows of `vim`.
#[test]
fn a_command_has_no_place_while_another_screen_is_showing_and_has_it_back_after() {
    let mut shell = Shell::new(40, 10);
    shell.prints(ran("ls", "a.txt\r\nb.txt\r\n"));
    shell.prints(format!("\x1b]133;A{BEL}$ \x1b]133;B{BEL}vim\r\n\x1b]133;C{BEL}"));
    let on_the_shell = shell.lines();
    assert_eq!(on_the_shell, [[Some(0), Some(1), Some(3)], [Some(3), Some(4), None]]);

    shell.prints("\x1b[?1049h\x1b[2J\x1b[Hthe editor's first line\r\nits second\r\nits third\r\nits fourth");
    assert_eq!(shell.lines(), [[None; 3], [None; 3]], "a line of the shell's, told as one of the editor's");
    assert_eq!(shell.output(1), None, "read out of the editor");
    assert_eq!(shell.output(2), None, "the editor's own command, begun on the shell");

    // A command marked while the editor is up is on the editor's screen, and is read there.
    shell.prints(format!("\x1b[2;1H\x1b]133;C{BEL}"));
    assert_eq!(shell.lines()[2], [None, Some(1), None]);
    assert_eq!(shell.output(3).as_deref().map(str::trim_end), Some("its second\nits third\nits fourth"));

    // Resizing under the editor reflows the shell's screen too.
    shell.resize(4, 12);
    shell.prints("\x1b[?1049l");
    assert_eq!(shell.output(1).as_deref(), Some("a.txt\nb.txt"));
    assert_eq!(shell.output(3), None, "the editor's, read out of the shell");
    shell.resize(40, 10);
    assert_eq!(shell.lines()[0], on_the_shell[0]);
    assert_eq!(shell.lines()[2], [None; 3]);

    // The next full-screen program draws a screen of its own: nothing on it is the editor's.
    shell.prints("\x1b[?1049h\x1b[2J\x1b[Hpager");
    assert_eq!(shell.lines()[2], [None; 3]);
}

/// A command whose last line stopped a hundred columns along a grid of a hundred and twenty ends, once
/// the grid is eighty wide, twenty columns along the next row.
#[test]
fn a_commands_output_is_all_of_it_after_a_resize_wraps_it_elsewhere() {
    let mut shell = Shell::new(120, 10);
    let printed = "x".repeat(100);
    shell.prints(ran("long", &format!("first\r\n{printed}")));
    shell.prints(format!("%\r\n\x1b]133;A{BEL}$ "));
    let expected = format!("first\n{printed}");
    assert_eq!(shell.output(1).as_deref(), Some(expected.as_str()));
    let before = shell.lines();
    for (cols, rows) in [(80, 10), (30, 20), (100, 20), (7, 30), (200, 5), (120, 10)] {
        shell.resize(cols, rows);
        assert_eq!(shell.output(1).as_deref(), Some(expected.as_str()), "at {cols} columns");
        assert_eq!(shell.lines().len(), 1);
        assert!(shell.lines()[0].iter().all(Option::is_some), "at {cols} columns");
    }
    assert_eq!(shell.lines(), before, "back at its first size");
}

/// The places `events` were made at, oldest first.
fn anchors(events: &[VtEvent]) -> Vec<AnchorId> {
    let at = events.iter().map(|event| match event {
        VtEvent::Osc133 { at, .. } | VtEvent::Osc633 { at, .. } => at.expect("an anchor"),
        other => panic!("{other:?}"),
    });
    at.collect()
}

#[test]
fn an_engine_holds_a_bounded_number_of_anchors_and_never_drops_one_it_was_asked_to_keep() {
    let mut vt = engine(40, 5, 100);
    let mut events = Vec::new();
    vt.feed(b"ab\x1b]133;A\x07", &mut events);
    let kept = anchors(&events);
    let at_kept = Some(AnchorPos { line: 1, col: 0 });
    assert_eq!(vt.anchor_pos(kept[0]), at_kept, "a prompt starts a line of its own");
    vt.retain_anchors(&kept);
    assert_eq!(vt.anchors_held(), 1);

    // Two marks of one sequence share a place, and one anchor.
    events.clear();
    vt.feed(b"\r\ncd\x1b]133;C;cmdline=ls\x07", &mut events);
    let shared = anchors(&events);
    assert_eq!(shared.len(), 2, "{events:?}");
    assert_eq!(shared[0], shared[1]);
    assert_eq!(vt.anchors_held(), 2);
    assert_eq!(vt.anchor_pos(shared[0]), Some(AnchorPos { line: 2, col: 2 }));

    // More in one feed than a session can ever name: the oldest of the new ones go.
    events.clear();
    vt.feed("\x1b]633;A\x07".repeat(3 * MAX_ANCHORS).as_bytes(), &mut events);
    let flood = anchors(&events);
    assert_eq!(flood.len(), 3 * MAX_ANCHORS);
    assert_eq!(vt.anchors_held(), 2 * MAX_ANCHORS);
    assert_eq!(vt.anchor_pos(kept[0]), at_kept, "one it was asked to keep");
    assert_eq!(vt.anchor_pos(flood[0]), None);
    assert!(vt.anchor_pos(flood[2 * MAX_ANCHORS]).is_some(), "as many of the newest as a session can name");
    assert!(vt.anchor_pos(*flood.last().unwrap()).is_some());

    vt.retain_anchors(&kept);
    assert_eq!(vt.anchors_held(), 1);
    assert_eq!(vt.anchor_pos(*flood.last().unwrap()), None);
    assert_eq!(vt.anchor_pos(kept[0]), at_kept);

    // A restored terminal is other text. An anchor of the old one names nothing in it, now or later.
    let snapshot = vt.export_snapshot(1 << 20).unwrap();
    vt.restore_snapshot(&snapshot).unwrap();
    assert_eq!(vt.anchors_held(), 0);
    assert_eq!(vt.anchor_pos(kept[0]), None);
    events.clear();
    vt.feed(b"\x1b]133;A\x07", &mut events);
    assert!(anchors(&events)[0] > *flood.last().unwrap(), "an id is given once");
    assert_eq!(vt.anchor_pos(kept[0]), None);
}

/// A client reads all of a long output by asking again for the rest, each of the three ways to ask.
#[test]
fn text_longer_than_a_reply_is_read_page_by_page() {
    let mut shell = Shell::with_history(120, 10, 40_000);
    let lines: Vec<String> = (0..24_000).map(|n| format!("{n} {}", "日本é ".repeat(n % 23))).collect();
    let printed = lines.iter().map(|line| line.trim_end()).collect::<Vec<_>>().join("\n");
    shell.prints(format!("before\r\n\x1b]133;C\x07{}\r\n\x1b]133;D;0\x07after", lines.join("\r\n")));

    let meta = shell.0.vt().meta();
    assert_eq!((meta.oldest_line(), meta.epoch), (0, 1));
    let last = CellPos { line: meta.total_lines() - 1, col: 119 };
    let whole = CellSpan { start: CellPos { line: 0, col: 0 }, end: last };
    let mut page = |msg| match shell.ask(msg).pop() {
        Some(BrokerMsg::TextReply { text, next }) => (text, next),
        Some(BrokerMsg::CommandOutputReply { text: Some(text), next }) => {
            assert!(next.is_none_or(|next| next.epoch == 1));
            (text, next.map(|next| next.pos))
        }
        other => panic!("{other:?}"),
    };
    let mut read = |ask: &dyn Fn(Option<CellPos>) -> ClientMsg| {
        let mut pages = Vec::new();
        let mut from = None;
        loop {
            let (text, next) = page(ask(from));
            assert!(text.len() <= MAX_STRING_BYTES);
            pages.push(text);
            if next.is_none() {
                return pages;
            }
            from = next;
        }
    };

    let output =
        read(&|from| ClientMsg::CommandOutput { command_id: 1, from: from.map(|pos| TextCursor { epoch: 1, pos }) });
    assert!(output.len() > 2 && output.concat() == printed);

    let text =
        read(&|from| ClientMsg::TextOf { span: CellSpan { start: from.unwrap_or(whole.start), ..whole }, epoch: 1 });
    assert!(text.len() > 2 && text.concat() == format!("before\n{printed}\nafter"));

    let block = read(&|from| ClientMsg::TextOfRect {
        span: CellSpan { start: CellPos { line: from.map_or(0, |next| next.line), col: 0 }, end: last },
        epoch: 1,
    });
    // A block has a line for each row, and rows that wrap are not joined
    let rows = shell.0.vt().text_of_rect(whole, usize::MAX);
    assert!(block.len() > 2 && block.concat() == rows && rows.lines().count() > 24_002);
}
