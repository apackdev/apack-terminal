//! `check-workflows`: fails on a workflow step whose code is not pinned to the bytes it runs.
//!
//! A `uses:` naming a tag or a branch runs whatever that ref points at when the job starts, which its
//! owner (or whoever takes over the repository) can move. So every action is named by a full commit SHA,
//! with the tag it was resolved from in a trailing comment for whoever updates it, and every container
//! image by its digest. A local action (`./.github/...`) is this repository's own code and needs neither, being
//! checked itself; one elsewhere in the repository would not be, so it is refused.

use std::collections::{HashSet, VecDeque};
use std::path::Path;

/// The directories whose YAML is a workflow or an action
const DIRS: [&str; 2] = [".github/workflows", ".github/actions"];

/// Registries whose images a step can pull by name
const REGISTRIES: [&str; 4] = ["quay.io/", "ghcr.io/", "docker.io/", "mcr.microsoft.com/"];

fn is_sha(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Whether `image` names a digest (`...@sha256:<64 hex>`)
fn pinned_image(image: &str) -> bool {
    image.split_once("@sha256:").is_some_and(|(_, digest)| is_sha(digest, 64))
}

/// In YAML 1.2, `'`/`"` only begin a quoted scalar at scalar start (not mid-word like `don't`).
fn is_yaml_quote_start(bytes: &[u8], i: usize) -> bool {
    i == 0 || bytes[i - 1].is_ascii_whitespace() || matches!(bytes[i - 1], b':' | b',' | b'{' | b'[' | b'-' | b'?')
}

/// Counts YAML 1.2 indentation (ASCII spaces only, guaranteed valid UTF-8 byte offset).
fn yaml_space_indent(s: &str) -> usize {
    s.bytes().take_while(|&b| b == b' ').count()
}

/// Advances byte index `i` (currently pointing at `\` in `s`) past the backslash and the single
/// following UTF-8 scalar value, if any.
fn advance_past_escape(s: &str, i: usize) -> usize {
    let next = i + 1;
    if let Some(ch) = s.get(next..).and_then(|rest| rest.chars().next()) { next + ch.len_utf8() } else { s.len() }
}

/// Returns `true` when `s` ends with an odd run of backslashes (an unescaped trailing `\`).
fn ends_with_unescaped_backslash(s: &str) -> bool {
    let bs_count = s.bytes().rev().take_while(|&b| b == b'\\').count();
    bs_count % 2 == 1
}

/// Decodes `n` hexadecimal digits from `chars` into a Unicode scalar value without consuming
/// characters if fewer than `n` valid hex digits are present.
fn decode_hex_escape(chars: &mut std::str::Chars<'_>, n: usize) -> Option<char> {
    let mut probe = chars.clone();
    let mut val = 0u32;
    for _ in 0..n {
        let digit = probe.next()?.to_digit(16)?;
        val = (val << 4) | digit;
    }
    let ch = char::from_u32(val)?;
    *chars = probe;
    Some(ch)
}

/// Unquotes a YAML 1.2 double-quoted (`"..."`, including §5.7 escapes `\xNN`, `\uNNNN`,
/// `\UNNNNNNNN`, `\ `, etc.) or single-quoted (`'...'`) scalar value into its logical string.
fn unquote_yaml_scalar(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('0') => out.push('\0'),
                    Some('a') => out.push('\x07'),
                    Some('b') => out.push('\x08'),
                    Some('t') | Some('\t') => out.push('\t'),
                    Some('n') => out.push('\n'),
                    Some('v') => out.push('\x0B'),
                    Some('f') => out.push('\x0C'),
                    Some('r') => out.push('\r'),
                    Some('e') => out.push('\x1B'),
                    Some(' ') => out.push(' '),
                    Some('"') => out.push('"'),
                    Some('/') => out.push('/'),
                    Some('\\') => out.push('\\'),
                    Some('N') => out.push('\u{0085}'),
                    Some('_') => out.push('\u{00A0}'),
                    Some('L') => out.push('\u{2028}'),
                    Some('P') => out.push('\u{2029}'),
                    Some('x') => {
                        if let Some(decoded) = decode_hex_escape(&mut chars, 2) {
                            out.push(decoded);
                        } else {
                            out.push_str("\\x");
                        }
                    }
                    Some('u') => {
                        if let Some(decoded) = decode_hex_escape(&mut chars, 4) {
                            out.push(decoded);
                        } else {
                            out.push_str("\\u");
                        }
                    }
                    Some('U') => {
                        if let Some(decoded) = decode_hex_escape(&mut chars, 8) {
                            out.push(decoded);
                        } else {
                            out.push_str("\\U");
                        }
                    }
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    if trimmed.len() >= 2 && trimmed.starts_with('\'') && trimmed.ends_with('\'') {
        return trimmed[1..trimmed.len() - 1].replace("''", "'");
    }
    trimmed.to_owned()
}

/// Parses a YAML 1.2 mapping entry `[? ]<key> : <value>` supporting unquoted, single-quoted, and
/// double-quoted keys, optional explicit-key `? ` prefix (in flow mappings), and optional
/// whitespace before `:`.
///
/// For unquoted keys, YAML 1.2 requires whitespace or EOL immediately after `:` (so image names
/// like `ubuntu:24.04` or URLs like `https://...` are never mistaken for mapping entries). For
/// JSON-like quoted keys (`"uses":val` / `'uses':val`), YAML 1.2 permits `:` with no space after.
fn split_yaml_mapping_entry(s: &str) -> Option<(String, &str)> {
    let mut trimmed = s.trim_start();
    if let Some(after_q) = trimmed.strip_prefix('?')
        && after_q.starts_with(char::is_whitespace)
    {
        trimmed = after_q.trim_start();
    }
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes[0] == b'"' {
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                i = advance_past_escape(trimmed, i);
                continue;
            }
            if bytes[i] == b'"' {
                let key = unquote_yaml_scalar(&trimmed[..=i]);
                let after_quote = trimmed[i + 1..].trim_start();
                let rhs = after_quote.strip_prefix(':')?;
                return Some((key, rhs));
            }
            i += 1;
        }
        return None;
    }
    if bytes[0] == b'\'' {
        let mut i = 1usize;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                let key = unquote_yaml_scalar(&trimmed[..=i]);
                let after_quote = trimmed[i + 1..].trim_start();
                let rhs = after_quote.strip_prefix(':')?;
                return Some((key, rhs));
            }
            i += 1;
        }
        return None;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            let after = &trimmed[idx + 1..];
            if after.is_empty() || after.starts_with(char::is_whitespace) {
                let key = trimmed[..idx].trim();
                if !key.is_empty() {
                    return Some((key.to_owned(), after));
                }
            }
        }
    }
    None
}

/// If `rhs` begins a YAML quoted scalar (`"` or `'`) whose closing quote does not appear on the
/// same line, returns `Some(quote_byte)`.
fn is_unclosed_yaml_quoted_scalar(rhs: &str) -> Option<u8> {
    let trimmed = rhs.trim_start();
    let bytes = trimmed.as_bytes();
    let quote = *bytes.first()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut i = 1usize;
    while i < bytes.len() {
        let b = bytes[i];
        if quote == b'"' {
            if b == b'\\' {
                i = advance_past_escape(trimmed, i);
                continue;
            }
            if b == b'"' {
                return None;
            }
        } else if b == b'\'' {
            if bytes.get(i + 1) == Some(&b'\'') {
                i += 2;
                continue;
            }
            return None;
        }
        i += 1;
    }
    Some(quote)
}

/// Quote-aware YAML comment splitter: splits `line` at the first `#` outside YAML `'...'` (with
/// `''` escape) and `"..."` (with `\"` escape) strings that sits at index 0 or after whitespace.
/// Returns `(code, comment)` where `comment` is the trimmed text *after* `#`.
fn split_yaml_comment(line: &str) -> (&str, &str) {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if b == b'\\' {
                i = advance_past_escape(line, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' if is_yaml_quote_start(bytes, i) => in_double = true,
            b'\'' if is_yaml_quote_start(bytes, i) => in_single = true,
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                return (&line[..i], line[i + 1..].trim());
            }
            _ => {}
        }
        i += 1;
    }
    (line, "")
}

/// Shell-aware comment splitter: tracks `'...'`, bash `$'...'`, `"..."` (with `\"`), and unquoted
/// `\` escapes before splitting at a `#` preceded by whitespace or start-of-line.
fn split_shell_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_ansi_single {
            if b == b'\\' {
                i = advance_past_escape(line, i);
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i = advance_past_escape(line, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                i = advance_past_escape(line, i);
                continue;
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                i += 2;
                continue;
            }
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => return &line[..i],
            _ => {}
        }
        i += 1;
    }
    line
}

/// Returns `true` iff `line` (already stripped of any leading YAML sequence `- `) opens a YAML
/// flow collection at a valid YAML value position (line start, or mapping value immediately after
/// `:`). Plain scalar values containing `{` or `[` mid-text (such as `name: Validate { image: foo }`
/// or `name: Fix [issue 123`) and `run:` commands (such as `run: { cmd; }` or `run: [ -f x ] && ...`)
/// return `false` and never corrupt `flow_depth`.
fn starts_flow_collection_at_top_level(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with('{') || trimmed.starts_with('[') {
        return true;
    }
    if let Some((key, rhs)) = split_yaml_mapping_entry(trimmed) {
        if key == "run" {
            return false;
        }
        let val = rhs.trim_start();
        return val.starts_with('{') || val.starts_with('[');
    }
    false
}

/// GitHub Actions metadata keys whose plain values are human-readable descriptions/labels/flags,
/// never shell command lines (so `name: docker run integration suite` never false-positives).
fn is_metadata_only_key(key: &str) -> bool {
    matches!(
        key,
        "name"
            | "description"
            | "id"
            | "shell"
            | "working-directory"
            | "if"
            | "author"
            | "runs-on"
            | "timeout-minutes"
            | "continue-on-error"
    )
}

fn directive_kind_for_key(key: &str) -> DirectiveKind {
    match key {
        "uses" => DirectiveKind::Uses,
        "image" | "container" => DirectiveKind::Image,
        "run" => DirectiveKind::Run,
        k if is_metadata_only_key(k) => DirectiveKind::Metadata,
        _ => DirectiveKind::Other,
    }
}

fn check_uses_parts(at: &str, raw_value: &str, comment: &str, found: &mut Vec<String>) {
    let value_owned = unquote_yaml_scalar(raw_value);
    let value = value_owned.trim();
    if value.is_empty() {
        return;
    }
    if let Some(local) = value.strip_prefix("./") {
        let checked = DIRS.iter().any(|dir| local.strip_prefix(dir).is_some_and(|rest| rest.starts_with('/')));
        if !checked || local.split('/').any(|part| part == "..") {
            found.push(format!("{at}: `{value}` is outside {}, the only directories checked", DIRS.join(" and ")));
        }
        return;
    }
    if let Some(image) = value.strip_prefix("docker://") {
        if !pinned_image(image) {
            found.push(format!("{at}: `{value}` names no digest"));
        }
        return;
    }
    match value.rsplit_once('@') {
        Some((_, reference)) if is_sha(reference, 40) => {
            if comment.trim().is_empty() {
                found.push(format!("{at}: `{value}` says in no comment which tag the commit is"));
            }
        }
        _ => found.push(format!("{at}: `{value}` is not pinned to a full commit SHA")),
    }
}

fn check_image_ref(at: &str, raw_value: &str, found: &mut Vec<String>) {
    let (code, _) = split_yaml_comment(raw_value);
    let trimmed = code.trim().trim_matches(|c| c == ',' || c == '}' || c == ']');
    let unquoted = unquote_yaml_scalar(trimmed);
    let value = unquoted.trim();
    if value.is_empty() {
        return;
    }
    if value.starts_with('$') {
        found.push(format!("{at}: image `{value}` is known only when the job runs; name it here by its digest"));
    } else if !pinned_image(value) {
        found.push(format!("{at}: image `{value}` names no digest"));
    }
}

fn check_registry_tokens(at: &str, text: &str, found: &mut Vec<String>) {
    for tok in text.split_whitespace() {
        let candidate = tok.split_once('=').map_or(tok, |(_, rhs)| rhs);
        if REGISTRIES.iter().any(|registry| candidate.starts_with(registry)) && !pinned_image(candidate) {
            found.push(format!("{at}: image `{candidate}` names no digest"));
        }
    }
}

fn check_flow_segment(at: &str, segment: &str, comment: &str, found: &mut Vec<String>) {
    let trimmed = segment.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Some((key, val)) = split_yaml_mapping_entry(trimmed) {
        match key.as_str() {
            "uses" => {
                if !val.trim().is_empty() {
                    check_uses_parts(at, val, comment, found);
                }
            }
            "image" | "container" => {
                if !val.trim().is_empty() {
                    check_image_ref(at, val, found);
                }
            }
            "run" => {
                let script = unquote_yaml_scalar(val);
                if !script.trim().is_empty() {
                    check_shell_snippet(at, &script, 0, found);
                }
            }
            _ => {
                let unquoted = unquote_yaml_scalar(val);
                check_registry_tokens(at, &unquoted, found);
            }
        }
    } else {
        let unquoted = unquote_yaml_scalar(trimmed);
        check_registry_tokens(at, &unquoted, found);
    }
}

/// Stateful scanner for YAML flow collections (`{ ... }` / `[ ... ]`) that preserves quote state
/// (`"..."` / `'...'`) across newlines so multi-line quoted scalars inside flow collections never
/// swallow sibling keys, emit bogus comments, or corrupt `depth`.
#[derive(Default)]
struct FlowScanner {
    depth: usize,
    quote: Option<u8>,
    cur_segment: String,
    cur_segment_line: usize,
    cur_segment_comment: String,
    pending_blank_lines: usize,
}

impl FlowScanner {
    fn is_active(&self) -> bool {
        self.depth > 0
    }

    fn scan_line(&mut self, path: &str, line_no: usize, raw_text: &str, found: &mut Vec<String>) {
        let text = if self.quote.is_some() {
            let trimmed = raw_text.trim_start();
            if trimmed.is_empty() {
                self.pending_blank_lines += 1;
                return;
            }
            if self.pending_blank_lines > 0 {
                for _ in 0..self.pending_blank_lines {
                    self.cur_segment.push('\n');
                }
                self.pending_blank_lines = 0;
            } else if self.quote == Some(b'"') && ends_with_unescaped_backslash(&self.cur_segment) {
                // YAML 1.2 §7.3.1: escaped line break inside double quotes joins directly.
                self.cur_segment.pop();
            } else if !self.cur_segment.is_empty() {
                self.cur_segment.push(' ');
            }
            trimmed
        } else {
            let trimmed = raw_text.trim_start();
            if trimmed.is_empty() {
                return;
            }
            if !self.cur_segment.is_empty() && !self.cur_segment.ends_with(char::is_whitespace) {
                self.cur_segment.push(' ');
            }
            trimmed
        };

        let bytes = text.as_bytes();
        let mut completed: Vec<(usize, String, String)> = Vec::new();
        let mut line_comment = "";
        let mut cur_segment_touched = false;
        let mut i = 0usize;

        while i < bytes.len() {
            if let Some(q) = self.quote {
                let b = bytes[i];
                if q == b'"' {
                    if b == b'\\' {
                        let next_i = advance_past_escape(text, i);
                        self.cur_segment.push_str(&text[i..next_i]);
                        cur_segment_touched = true;
                        i = next_i;
                        continue;
                    }
                    if b == b'"' {
                        self.cur_segment.push('"');
                        self.quote = None;
                        cur_segment_touched = true;
                        i += 1;
                        continue;
                    }
                } else if b == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        self.cur_segment.push_str("''");
                        cur_segment_touched = true;
                        i += 2;
                        continue;
                    }
                    self.cur_segment.push('\'');
                    self.quote = None;
                    cur_segment_touched = true;
                    i += 1;
                    continue;
                }
                let ch = text[i..].chars().next().expect("valid utf8");
                self.cur_segment.push(ch);
                cur_segment_touched = true;
                i += ch.len_utf8();
                continue;
            }

            // Outside quotes: skip unquoted GitHub Actions `${{ ... }}` so its braces never
            // alter `self.depth` or split segments.
            if bytes[i..].starts_with(b"${{") {
                let mut j = i + 3;
                let mut matched_end = None;
                while j < bytes.len() {
                    if bytes[j..].starts_with(b"}}") {
                        matched_end = Some(j + 2);
                        break;
                    }
                    if matches!(bytes[j], b',' | b'}' | b']') {
                        break;
                    }
                    j += 1;
                }
                if self.cur_segment.trim().is_empty() {
                    self.cur_segment_line = line_no;
                }
                self.cur_segment.push_str("$EXPR");
                cur_segment_touched = true;
                i = matched_end.unwrap_or(i + 3);
                continue;
            }

            let b = bytes[i];
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                line_comment = text[i + 1..].trim();
                break;
            }
            if (b == b'"' || b == b'\'') && is_yaml_quote_start(bytes, i) {
                if self.cur_segment.trim().is_empty() {
                    self.cur_segment_line = line_no;
                }
                self.quote = Some(b);
                self.cur_segment.push(b as char);
                cur_segment_touched = true;
                i += 1;
                continue;
            }
            if matches!(b, b'{' | b'[' | b'}' | b']' | b',') {
                if b == b'{' || b == b'[' {
                    self.depth = self.depth.saturating_add(1);
                } else if b == b'}' || b == b']' {
                    self.depth = self.depth.saturating_sub(1);
                }
                let seg = std::mem::take(&mut self.cur_segment);
                let seg_comment = std::mem::take(&mut self.cur_segment_comment);
                let seg_line = if self.cur_segment_line == 0 { line_no } else { self.cur_segment_line };
                self.cur_segment_line = 0;
                cur_segment_touched = false;
                if !seg.trim().is_empty() {
                    completed.push((seg_line, seg, seg_comment));
                }
                i += 1;
                continue;
            }

            let ch = text[i..].chars().next().expect("valid utf8");
            if !ch.is_whitespace() && self.cur_segment.trim().is_empty() {
                self.cur_segment_line = line_no;
            }
            self.cur_segment.push(ch);
            if !ch.is_whitespace() {
                cur_segment_touched = true;
            }
            i += ch.len_utf8();
        }

        if cur_segment_touched && !line_comment.is_empty() && !self.cur_segment.trim().is_empty() {
            self.cur_segment_comment = line_comment.to_owned();
        }

        for (seg_line, seg, seg_comment) in completed {
            let effective_comment = if seg_comment.is_empty() { line_comment } else { seg_comment.as_str() };
            let at = format!("{path}:{seg_line}");
            check_flow_segment(&at, &seg, effective_comment, found);
        }
    }

    fn finish(&mut self, path: &str, found: &mut Vec<String>) {
        if !self.cur_segment.trim().is_empty() {
            let seg = std::mem::take(&mut self.cur_segment);
            let seg_comment = std::mem::take(&mut self.cur_segment_comment);
            let seg_line = self.cur_segment_line.max(1);
            let at = format!("{path}:{seg_line}");
            check_flow_segment(&at, &seg, &seg_comment, found);
        }
        self.depth = 0;
        self.quote = None;
        self.cur_segment_line = 0;
        self.pending_blank_lines = 0;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DirectiveKind {
    Uses,
    Image,
    Run,
    Metadata,
    Other,
}

#[derive(Clone, Copy)]
struct BlockScalarHeader {
    kind: DirectiveKind,
    folded: bool,
    explicit_indent: Option<usize>,
}

/// Parses a YAML block scalar indicator (`|`, `>`, `|-`, `|+`, `>-`, `>+`, `|2`, `>2-`, etc.).
fn parse_block_scalar_indicator(rhs: &str, kind: DirectiveKind) -> Option<BlockScalarHeader> {
    let indicator = rhs.trim();
    let mut chars = indicator.chars();
    let first = chars.next()?;
    let folded = match first {
        '|' => false,
        '>' => true,
        _ => return None,
    };
    let mut explicit_indent = None;
    let mut saw_chomp = false;
    for c in chars {
        if c == '-' || c == '+' {
            if saw_chomp {
                return None;
            }
            saw_chomp = true;
        } else if ('1'..='9').contains(&c) {
            if explicit_indent.is_some() {
                return None;
            }
            explicit_indent = Some((c as u8 - b'0') as usize);
        } else {
            return None;
        }
    }
    Some(BlockScalarHeader { kind, folded, explicit_indent })
}

/// If `yaml_code` (already comment-stripped) opens a YAML block scalar (`|`, `>`, `|-`, `|+`,
/// `>-`, `>+`, `|2`, `>2-`, etc.), returns its parsed header.
fn block_scalar_header(yaml_code: &str) -> Option<BlockScalarHeader> {
    let (key, rhs) = split_yaml_mapping_entry(yaml_code.trim_end())?;
    parse_block_scalar_indicator(rhs, directive_kind_for_key(&key))
}

struct ActiveBlockScalar {
    base_indent: usize,
    header: BlockScalarHeader,
    at: String,
    comment: String,
    raw_lines: Vec<String>,
}

fn render_block_scalar(block: &ActiveBlockScalar) -> String {
    let content_indent = match block.header.explicit_indent {
        Some(n) => block.base_indent + n,
        None => {
            block.raw_lines.iter().filter(|l| !l.trim().is_empty()).map(|l| yaml_space_indent(l)).min().unwrap_or(0)
        }
    };
    let stripped: Vec<&str> = block
        .raw_lines
        .iter()
        .map(|l| {
            if l.trim().is_empty() {
                ""
            } else {
                // `yaml_space_indent` counts ASCII `0x20` bytes only, so `drop` is always a valid
                // UTF-8 char boundary even when non-ASCII whitespace (e.g. U+3000) follows.
                let drop = content_indent.min(yaml_space_indent(l));
                &l[drop..]
            }
        })
        .collect();

    if !block.header.folded {
        return stripped.join("\n");
    }

    // YAML 1.2 §8.1.3 folded scalar: consecutive base-indented non-empty lines fold with a single
    // space, whereas blank lines and more-indented lines preserve line breaks.
    let mut out = String::new();
    let mut prev_was_base_text = false;
    for line in stripped {
        if line.is_empty() {
            if !out.is_empty() {
                out.push('\n');
            }
            prev_was_base_text = false;
            continue;
        }
        let is_more_indented = line.starts_with([' ', '\t']);
        if !out.is_empty() {
            if prev_was_base_text && !is_more_indented {
                out.push(' ');
            } else {
                out.push('\n');
            }
        }
        out.push_str(line);
        prev_was_base_text = !is_more_indented;
    }
    out
}

fn dispatch_directive_value(kind: DirectiveKind, at: &str, value: &str, comment: &str, found: &mut Vec<String>) {
    if value.trim().is_empty() {
        return;
    }
    match kind {
        DirectiveKind::Uses => check_uses_parts(at, value, comment, found),
        DirectiveKind::Image => check_image_ref(at, value, found),
        DirectiveKind::Metadata => check_registry_tokens(at, value, found),
        DirectiveKind::Run | DirectiveKind::Other => check_shell_snippet(at, value, 0, found),
    }
}

fn flush_block_scalar(pending: Option<ActiveBlockScalar>, found: &mut Vec<String>) {
    let Some(block) = pending else {
        return;
    };
    let rendered = render_block_scalar(&block);
    match block.header.kind {
        DirectiveKind::Uses => {
            let joined = rendered.lines().map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            if !joined.is_empty() {
                check_uses_parts(&block.at, &joined, &block.comment, found);
            }
        }
        DirectiveKind::Image => {
            let joined = rendered.lines().map(str::trim).filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
            if !joined.is_empty() {
                check_image_ref(&block.at, &joined, found);
            }
        }
        DirectiveKind::Metadata => check_registry_tokens(&block.at, &rendered, found),
        DirectiveKind::Run | DirectiveKind::Other => {
            check_shell_snippet(&block.at, &rendered, 0, found);
        }
    }
}

struct ActiveQuotedScalar {
    kind: DirectiveKind,
    quote: u8,
    at: String,
    comment: String,
    raw: String,
    pending_blank_lines: usize,
}

impl ActiveQuotedScalar {
    /// Consumes a continuation line; returns `true` once the closing quote is encountered.
    fn push_line(&mut self, raw_line: &str) -> bool {
        let trimmed = raw_line.trim_start();
        if trimmed.is_empty() {
            self.pending_blank_lines += 1;
            return false;
        }
        if self.pending_blank_lines > 0 {
            for _ in 0..self.pending_blank_lines {
                self.raw.push('\n');
            }
            self.pending_blank_lines = 0;
        } else if self.quote == b'"' && ends_with_unescaped_backslash(&self.raw) {
            self.raw.pop();
        } else {
            self.raw.push(' ');
        }

        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            let b = bytes[i];
            if self.quote == b'"' {
                if b == b'\\' {
                    let next_i = advance_past_escape(trimmed, i);
                    self.raw.push_str(&trimmed[i..next_i]);
                    i = next_i;
                    continue;
                }
                if b == b'"' {
                    self.raw.push('"');
                    let (_, after_comment) = split_yaml_comment(&trimmed[i + 1..]);
                    if self.comment.is_empty() && !after_comment.is_empty() {
                        self.comment = after_comment.to_owned();
                    }
                    return true;
                }
            } else if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    self.raw.push_str("''");
                    i += 2;
                    continue;
                }
                self.raw.push('\'');
                let (_, after_comment) = split_yaml_comment(&trimmed[i + 1..]);
                if self.comment.is_empty() && !after_comment.is_empty() {
                    self.comment = after_comment.to_owned();
                }
                return true;
            }
            let ch = trimmed[i..].chars().next().expect("valid utf8");
            self.raw.push(ch);
            i += ch.len_utf8();
        }
        false
    }

    fn flush(self, found: &mut Vec<String>) {
        let value = unquote_yaml_scalar(&self.raw);
        match self.kind {
            DirectiveKind::Other | DirectiveKind::Metadata => check_registry_tokens(&self.at, &value, found),
            _ => dispatch_directive_value(self.kind, &self.at, &value, &self.comment, found),
        }
    }
}

struct ActivePlainScalar {
    base_indent: usize,
    kind: DirectiveKind,
    at: String,
    comment: String,
    text: String,
    pending_blank_lines: usize,
}

impl ActivePlainScalar {
    fn push_continuation(&mut self, part: &str) {
        if self.pending_blank_lines > 0 {
            for _ in 0..self.pending_blank_lines {
                self.text.push('\n');
            }
            self.pending_blank_lines = 0;
        } else if !self.text.is_empty() {
            self.text.push(' ');
        }
        self.text.push_str(part);
    }

    fn flush(self, found: &mut Vec<String>) {
        dispatch_directive_value(self.kind, &self.at, &self.text, &self.comment, found);
    }
}

struct PendingNextLine {
    base_indent: usize,
    kind: DirectiveKind,
    at: String,
    comment: String,
}

struct PendingExplicitKey {
    base_indent: usize,
    kind: DirectiveKind,
    at: String,
    comment: String,
}

/// Strips a leading YAML sequence item marker (`- ` / `-\t` / bare `-`) from a trimmed line.
fn strip_yaml_seq_dash(trimmed: &str) -> &str {
    match trimmed.strip_prefix('-') {
        Some(after) if after.is_empty() || after.starts_with(char::is_whitespace) => after.trim_start(),
        _ => trimmed,
    }
}

/// Returns `true` when `trimmed` starts with a YAML sequence item marker (`- `, `-\t`, or `-`).
fn is_yaml_seq_item(trimmed: &str) -> bool {
    trimmed.strip_prefix('-').is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace))
}

/// Returns `true` when `trimmed` starts with a YAML explicit key marker (`? `, `?\t`, or `?`).
fn is_yaml_explicit_key(trimmed: &str) -> bool {
    trimmed.strip_prefix('?').is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace))
}

/// Returns `true` when `trimmed` starts with a YAML explicit value marker (`: `, `:\t`, or `:`).
fn is_yaml_explicit_val(trimmed: &str) -> bool {
    trimmed.strip_prefix(':').is_some_and(|after| after.is_empty() || after.starts_with(char::is_whitespace))
}

/// Returns `true` when `code` (already shell-comment-stripped) ends with an unescaped trailing
/// shell line continuation `\` (odd run of backslashes).
fn has_shell_line_continuation(code: &str) -> bool {
    ends_with_unescaped_backslash(code.trim_end())
}

/// Returns `true` when `next_raw` starts a new YAML entry/comment rather than a continuation line.
fn starts_new_yaml_entry(next_raw: &str) -> bool {
    let trimmed = next_raw.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || is_yaml_seq_item(trimmed)
        || is_yaml_explicit_key(trimmed)
        || is_yaml_explicit_val(trimmed)
    {
        return true;
    }
    if let Some((key, _)) = split_yaml_mapping_entry(trimmed)
        && matches!(
            key.as_str(),
            "uses" | "image" | "container" | "name" | "run" | "with" | "env" | "id" | "if" | "steps" | "services"
        )
    {
        return true;
    }
    false
}

/// Extracts the inner body of a `$(...)` command substitution starting immediately after `$(`.
/// Respects single/double/ANSI-C quotes, backslash escapes, `#` comments, and nested `(` / `)`.
/// Returns `(inner_body, next_byte_index_after_closing_paren)`.
fn extract_dollar_cmd_subst(input: &str, start: usize) -> (&str, usize) {
    extract_dollar_cmd_subst_depth(input, start, 0)
}

fn extract_dollar_cmd_subst_depth(input: &str, start: usize, nest_depth: usize) -> (&str, usize) {
    if nest_depth >= 16 {
        return (&input[start..], input.len());
    }
    let bytes = input.as_bytes();
    let mut i = start;
    let mut depth = 1usize;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_ansi_single {
            if b == b'\\' {
                i = advance_past_escape(input, i);
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i = advance_past_escape(input, i);
                continue;
            }
            // Recursively skip nested `$(...)` and `` `...` `` inside double quotes so inner
            // quotes/parens (e.g. `echo "$(echo "$(echo "a)")"; cmd)"`) never desynchronize `in_double`.
            if bytes[i..].starts_with(b"$(") {
                let (_, next_i) = extract_dollar_cmd_subst_depth(input, i + 2, nest_depth + 1);
                i = next_i;
                continue;
            }
            if b == b'`' {
                let (_, next_i) = extract_backtick_cmd_subst(input, i + 1, true);
                i = next_i;
                continue;
            }
            if b == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\\' => {
                i = advance_past_escape(input, i);
                continue;
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                i += 2;
                continue;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (_, next_i) = extract_dollar_cmd_subst_depth(input, i + 2, nest_depth + 1);
                i = next_i;
                continue;
            }
            b'`' => {
                let (_, next_i) = extract_backtick_cmd_subst(input, i + 1, false);
                i = next_i;
                continue;
            }
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'#' if i == start || bytes[i - 1].is_ascii_whitespace() => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return (&input[start..i], i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    (&input[start..], bytes.len())
}

/// Extracts the inner body of a `` `...` `` command substitution starting immediately after the
/// opening backtick, unescaping POSIX backtick escapes (`\\`, `` \` ``, `\$`, and `\"` when inside
/// double quotes). Returns `(inner_body, next_byte_index_after_closing_backtick)`.
fn extract_backtick_cmd_subst(input: &str, start: usize, in_double: bool) -> (String, usize) {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            if let Some(&next_b) = bytes.get(i + 1) {
                if matches!(next_b, b'\\' | b'`' | b'$') || (in_double && next_b == b'"') {
                    out.push(next_b as char);
                    i += 2;
                    continue;
                }
                if next_b == b'\n' {
                    i += 2;
                    continue;
                }
            }
            out.push('\\');
            i += 1;
            continue;
        }
        if b == b'`' {
            return (out, i + 1);
        }
        let ch = input[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }
    (out, bytes.len())
}

/// Consumes a single shell redirection target word starting at `start` (after optional horizontal
/// whitespace), recursively scanning any `$(...)` / `` `...` `` command substitutions inside it.
fn consume_redirect_target(input: &str, start: usize, depth: usize, cmds: &mut Vec<Vec<String>>) -> usize {
    let bytes = input.as_bytes();
    let mut i = start;
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_ansi_single {
            if b == b'\\' {
                i = advance_past_escape(input, i);
                continue;
            }
            if b == b'\'' {
                in_ansi_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'\\' {
                i = advance_past_escape(input, i);
                continue;
            }
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (inner, next_i) = extract_dollar_cmd_subst(input, i + 2);
                tokenize_shell_commands_inner(inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            if b == b'`' {
                let (inner, next_i) = extract_backtick_cmd_subst(input, i + 1, true);
                tokenize_shell_commands_inner(&inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>') {
            break;
        }
        match b {
            b'\\' => {
                i = advance_past_escape(input, i);
                continue;
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                i += 2;
                continue;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (inner, next_i) = extract_dollar_cmd_subst(input, i + 2);
                tokenize_shell_commands_inner(inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            b'`' => {
                let (inner, next_i) = extract_backtick_cmd_subst(input, i + 1, false);
                tokenize_shell_commands_inner(&inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            b'\'' => in_single = true,
            b'"' => in_double = true,
            _ => {}
        }
        i += 1;
    }
    i
}

/// Scans an unquoted heredoc body for `$(...)` and `` `...` `` command substitutions (quotes like
/// `don't` are literal in POSIX heredoc bodies).
fn scan_heredoc_substitutions(body: &str, depth: usize, out: &mut Vec<Vec<String>>) {
    if depth >= 8 {
        return;
    }
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = advance_past_escape(body, i);
            continue;
        }
        if bytes[i..].starts_with(b"$(") {
            let (inner, next_i) = extract_dollar_cmd_subst(body, i + 2);
            tokenize_shell_commands_inner(inner, depth + 1, out);
            i = next_i;
            continue;
        }
        if bytes[i] == b'`' {
            let (inner, next_i) = extract_backtick_cmd_subst(body, i + 1, false);
            tokenize_shell_commands_inner(&inner, depth + 1, out);
            i = next_i;
            continue;
        }
        i += 1;
    }
}

struct PendingHeredoc {
    delimiter: String,
    strip_tabs: bool,
    expand_substs: bool,
}

/// Parses a POSIX heredoc delimiter starting immediately after `<<` (or `<<-`).
/// Returns `Some((PendingHeredoc, next_byte_index))` if a valid delimiter word was found.
fn parse_heredoc_spec(input: &str, start: usize) -> Option<(PendingHeredoc, usize)> {
    let bytes = input.as_bytes();
    let mut i = start;
    let strip_tabs = if bytes.get(i) == Some(&b'-') {
        i += 1;
        true
    } else {
        false
    };
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    let mut delim = String::new();
    let mut quoted = false;
    while i < bytes.len() {
        let b = bytes[i];
        if b.is_ascii_whitespace() || matches!(b, b';' | b'|' | b'&' | b'(' | b')' | b'<' | b'>') {
            break;
        }
        if b == b'\'' {
            quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'\'' {
                let ch = input[i..].chars().next().expect("valid utf8");
                delim.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'"' {
            quoted = true;
            i += 1;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let ch = input[i + 1..].chars().next().expect("valid utf8");
                    delim.push(ch);
                    i += 1 + ch.len_utf8();
                    continue;
                }
                let ch = input[i..].chars().next().expect("valid utf8");
                delim.push(ch);
                i += ch.len_utf8();
            }
            if i < bytes.len() {
                i += 1;
            }
            continue;
        }
        if b == b'\\' && i + 1 < bytes.len() {
            quoted = true;
            let ch = input[i + 1..].chars().next().expect("valid utf8");
            delim.push(ch);
            i += 1 + ch.len_utf8();
            continue;
        }
        let ch = input[i..].chars().next().expect("valid utf8");
        delim.push(ch);
        i += ch.len_utf8();
    }
    if delim.is_empty() {
        return None;
    }
    Some((PendingHeredoc { delimiter: delim, strip_tabs, expand_substs: !quoted }, i))
}

/// Tokenizes a POSIX/bash shell snippet into simple commands split on unquoted shell operators
/// (`;`, `&&`, `||`, `|`, `(`, `)`, `&`, `\n`), preserving multi-line quotes and `$'...'` ANSI-C
/// quotes, stripping I/O redirections (`2>/dev/null`, `2>&1`, `>/dev/null`, `&>/dev/null`),
/// splicing `\`+`\n` line continuations without inserting whitespace, handling heredocs, and
/// recursively extracting `$(...)` and `` `...` `` command substitutions outside single quotes.
fn tokenize_shell_commands(input: &str) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    tokenize_shell_commands_inner(input, 0, &mut cmds);
    cmds
}

fn tokenize_shell_commands_inner(input: &str, depth: usize, cmds: &mut Vec<Vec<String>>) {
    if depth >= 8 {
        return;
    }
    let bytes = input.as_bytes();
    let mut cur_cmd: Vec<String> = Vec::new();
    let mut cur_word = String::new();
    let mut in_word = false;
    let mut in_single = false;
    let mut in_ansi_single = false;
    let mut in_double = false;
    let mut pending_heredocs: VecDeque<PendingHeredoc> = VecDeque::new();
    let mut i = 0usize;

    let flush_word = |cur_cmd: &mut Vec<String>, cur_word: &mut String, in_word: &mut bool| {
        if *in_word {
            cur_cmd.push(std::mem::take(cur_word));
            *in_word = false;
        }
    };
    let flush_cmd = |cmds: &mut Vec<Vec<String>>, cur_cmd: &mut Vec<String>| {
        if !cur_cmd.is_empty() {
            cmds.push(std::mem::take(cur_cmd));
        }
    };

    while i < bytes.len() {
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
                i += 1;
            } else {
                let ch = input[i..].chars().next().expect("valid utf8");
                cur_word.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if in_ansi_single {
            let b = bytes[i];
            if b == b'\\' {
                let (decoded, next_i) = decode_ansi_c_escape(input, i);
                cur_word.push_str(&decoded);
                i = next_i;
            } else if b == b'\'' {
                in_ansi_single = false;
                i += 1;
            } else {
                let ch = input[i..].chars().next().expect("valid utf8");
                cur_word.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if in_double {
            let b = bytes[i];
            if b == b'\\' {
                if bytes.get(i + 1) == Some(&b'\n') {
                    // POSIX double-quoted `\`+newline splices directly with no space.
                    i += 2;
                    continue;
                }
                if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                    continue;
                }
                if let Some(next_ch) = input.get(i + 1..).and_then(|rest| rest.chars().next()) {
                    // POSIX §2.2.3: inside double quotes, `\` only escapes `$`, `` ` ``, `"`, `\`,
                    // and `<newline>`; before any other char (e.g. `\x`, `\'`), `\` stays literal.
                    if !matches!(next_ch, '$' | '`' | '"' | '\\') {
                        cur_word.push('\\');
                    }
                    cur_word.push(next_ch);
                    i += 1 + next_ch.len_utf8();
                } else {
                    i += 1;
                }
                continue;
            }
            if b == b'"' {
                in_double = false;
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"$(") {
                let (inner, next_i) = extract_dollar_cmd_subst(input, i + 2);
                tokenize_shell_commands_inner(inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            if b == b'`' {
                let (inner, next_i) = extract_backtick_cmd_subst(input, i + 1, true);
                tokenize_shell_commands_inner(&inner, depth + 1, cmds);
                i = next_i;
                continue;
            }
            let ch = input[i..].chars().next().expect("valid utf8");
            cur_word.push(ch);
            i += ch.len_utf8();
            continue;
        }

        let b = bytes[i];
        match b {
            b'\'' => {
                in_single = true;
                in_word = true;
                i += 1;
            }
            b'"' => {
                in_double = true;
                in_word = true;
                i += 1;
            }
            b'\\' => {
                if bytes.get(i + 1) == Some(&b'\n') {
                    // POSIX unquoted `\`+newline splices directly without breaking the word.
                    i += 2;
                } else if bytes.get(i + 1) == Some(&b'\r') && bytes.get(i + 2) == Some(&b'\n') {
                    i += 3;
                } else if let Some(next_ch) = input.get(i + 1..).and_then(|rest| rest.chars().next()) {
                    cur_word.push(next_ch);
                    in_word = true;
                    i += 1 + next_ch.len_utf8();
                } else {
                    i += 1;
                }
            }
            b'$' if bytes.get(i + 1) == Some(&b'\'') => {
                in_ansi_single = true;
                in_word = true;
                i += 2;
            }
            b'$' if bytes.get(i + 1) == Some(&b'(') => {
                let (inner, next_i) = extract_dollar_cmd_subst(input, i + 2);
                tokenize_shell_commands_inner(inner, depth + 1, cmds);
                in_word = true;
                i = next_i;
            }
            b'`' => {
                let (inner, next_i) = extract_backtick_cmd_subst(input, i + 1, false);
                tokenize_shell_commands_inner(&inner, depth + 1, cmds);
                in_word = true;
                i = next_i;
            }
            b'<' if bytes.get(i + 1) == Some(&b'<') => {
                if in_word && !cur_word.is_empty() && cur_word.bytes().all(|c| c.is_ascii_digit()) {
                    cur_word.clear();
                    in_word = false;
                } else {
                    flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
                }
                if bytes.get(i + 2) == Some(&b'<') {
                    // Bash `<<<` here-string, not a heredoc.
                    i = consume_redirect_target(input, i + 3, depth, cmds);
                } else if let Some((spec, next_i)) = parse_heredoc_spec(input, i + 2) {
                    pending_heredocs.push_back(spec);
                    i = next_i;
                } else {
                    i += 2;
                }
            }
            // Bash `&>` / `&>>` combined stdout+stderr redirection.
            b'&' if bytes.get(i + 1) == Some(&b'>') => {
                flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
                let after_op = if bytes.get(i + 2) == Some(&b'>') { i + 3 } else { i + 2 };
                i = consume_redirect_target(input, after_op, depth, cmds);
            }
            // POSIX I/O redirections (`>`, `>>`, `>&`, `>|`, `<`, `<&`, `<>`, with optional fd).
            b'>' | b'<' => {
                if in_word && !cur_word.is_empty() && cur_word.bytes().all(|c| c.is_ascii_digit()) {
                    // Numeric fd prefix (e.g. `2` in `2>/dev/null` or `2>&1`), not a command arg.
                    cur_word.clear();
                    in_word = false;
                } else {
                    flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
                }
                let after_op = match (b, bytes.get(i + 1).copied()) {
                    (b'>', Some(b'>' | b'&' | b'|')) | (b'<', Some(b'&' | b'>')) => i + 2,
                    _ => i + 1,
                };
                i = consume_redirect_target(input, after_op, depth, cmds);
            }
            b';' | b'|' | b'&' | b'(' | b')' => {
                flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
                if (b == b'|' || b == b'&') && bytes.get(i + 1) == Some(&b) {
                    i += 2;
                } else {
                    i += 1;
                }
                flush_cmd(cmds, &mut cur_cmd);
            }
            b'#' if !in_word => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            _ => {
                let ch = input[i..].chars().next().expect("valid utf8");
                if ch.is_whitespace() {
                    flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
                    i += ch.len_utf8();
                    if ch == '\n' {
                        flush_cmd(cmds, &mut cur_cmd);
                        while let Some(hd) = pending_heredocs.pop_front() {
                            let body_start = i;
                            let mut body_end = bytes.len();
                            while i < bytes.len() {
                                let line_start = i;
                                while i < bytes.len() && bytes[i] != b'\n' {
                                    i += 1;
                                }
                                let raw_line = input[line_start..i].trim_end_matches('\r');
                                let candidate =
                                    if hd.strip_tabs { raw_line.trim_start_matches('\t') } else { raw_line };
                                if i < bytes.len() && bytes[i] == b'\n' {
                                    i += 1;
                                }
                                if candidate == hd.delimiter {
                                    body_end = line_start;
                                    break;
                                }
                            }
                            if hd.expand_substs && body_start < body_end {
                                scan_heredoc_substitutions(&input[body_start..body_end], depth, cmds);
                            }
                        }
                    }
                } else {
                    cur_word.push(ch);
                    in_word = true;
                    i += ch.len_utf8();
                }
            }
        }
    }
    flush_word(&mut cur_cmd, &mut cur_word, &mut in_word);
    flush_cmd(cmds, &mut cur_cmd);
}

/// Decodes a bash ANSI-C escape sequence starting at `input[i] == '\\'` inside `$'...'`
/// (handling `\n`, `\t`, `\r`, `\'`, `\\`, `\xHH`, `\uHHHH`, `\UHHHHHHHH`, `\NNN` octal, etc.).
fn decode_ansi_c_escape(input: &str, i: usize) -> (String, usize) {
    let bytes = input.as_bytes();
    let Some(&esc) = bytes.get(i + 1) else {
        return ("\\".to_owned(), input.len());
    };
    let simple = match esc {
        b'a' => Some('\x07'),
        b'b' => Some('\x08'),
        b'e' | b'E' => Some('\x1B'),
        b'f' => Some('\x0C'),
        b'n' => Some('\n'),
        b'r' => Some('\r'),
        b't' => Some('\t'),
        b'v' => Some('\x0B'),
        b'\\' => Some('\\'),
        b'\'' => Some('\''),
        b'"' => Some('"'),
        b'?' => Some('?'),
        _ => None,
    };
    if let Some(ch) = simple {
        return (ch.to_string(), i + 2);
    }
    if matches!(esc, b'x' | b'u' | b'U') {
        let max_digits = match esc {
            b'x' => 2,
            b'u' => 4,
            _ => 8,
        };
        let mut j = i + 2;
        let mut val = 0u32;
        let mut count = 0usize;
        while count < max_digits && j < bytes.len() && bytes[j].is_ascii_hexdigit() {
            val = (val << 4) | (bytes[j] as char).to_digit(16).expect("hex digit");
            j += 1;
            count += 1;
        }
        if count > 0
            && let Some(ch) = char::from_u32(val)
        {
            return (ch.to_string(), j);
        }
    }
    if (b'0'..=b'7').contains(&esc) {
        let mut j = i + 1;
        let mut val = 0u32;
        let mut count = 0usize;
        while count < 3 && j < bytes.len() && (b'0'..=b'7').contains(&bytes[j]) {
            val = (val << 3) | u32::from(bytes[j] - b'0');
            j += 1;
            count += 1;
        }
        if let Some(ch) = char::from_u32(val & 0xFF) {
            return (ch.to_string(), j);
        }
    }
    if esc == b'c'
        && let Some(&ctrl) = bytes.get(i + 2)
        && ctrl.is_ascii()
    {
        let ch = char::from(ctrl.to_ascii_uppercase() ^ 0x40);
        return (ch.to_string(), i + 3);
    }
    let next_i = advance_past_escape(input, i);
    (input[i..next_i].to_owned(), next_i)
}

/// Returns `true` when `flag` is a `docker run`/`docker create`/`docker pull` flag that consumes
/// NO separate following token, following `spf13/pflag` rules for `--flag=val`, long booleans, and
/// short-flag clusters (e.g. `-it` takes 0, `-p80:80` takes 0, `-iv`/`-dp`/`-iu`/`-itw` take 1;
/// `-a` is boolean `--all-tags` on `pull`, but value-taking `--attach` on `run`/`create`).
fn docker_subcmd_flag_takes_no_next_token(flag: &str, is_pull: bool) -> bool {
    if flag.contains('=') {
        return true;
    }
    if flag.starts_with("--") {
        return matches!(
            flag,
            "--rm"
                | "--interactive"
                | "--tty"
                | "--detach"
                | "--init"
                | "--privileged"
                | "--read-only"
                | "--publish-all"
                | "--quiet"
                | "--all-tags"
                | "--disable-content-trust"
                | "--sig-proxy"
                | "--oom-kill-disable"
                | "--no-healthcheck"
        );
    }
    if let Some(short) = flag.strip_prefix('-')
        && !short.is_empty()
    {
        let chars: Vec<char> = short.chars().collect();
        for (idx, &c) in chars.iter().enumerate() {
            let is_bool = matches!(c, 'i' | 't' | 'd' | 'P' | 'q') || (is_pull && c == 'a');
            if !is_bool {
                // First value-taking short flag in the cluster: if it is the last char
                // (e.g. `-e`, `-iv`, `-dp`, `-itw`, `run -a`), the value is in the NEXT token;
                // otherwise the remaining chars in this same token are its attached value (`-p80:80`).
                return idx + 1 < chars.len();
            }
        }
        return true;
    }
    false
}

/// Returns `true` when a global `docker` flag (before `run`/`create`/`pull`) takes a separate next
/// token, following `spf13/pflag` rules for long flags and short-flag clusters (`-c`, `-Dc`,
/// `-DH`, `-Dl` take 1; `-D`, `-Dcmyctx`, `--context=foo` take 0).
fn docker_global_flag_takes_next_token(flag: &str) -> bool {
    if flag.contains('=') {
        return false;
    }
    if flag.starts_with("--") {
        return matches!(
            flag,
            "--host" | "--context" | "--config" | "--log-level" | "--tlscacert" | "--tlscert" | "--tlskey"
        );
    }
    if let Some(short) = flag.strip_prefix('-')
        && !short.is_empty()
    {
        let chars: Vec<char> = short.chars().collect();
        for (idx, &c) in chars.iter().enumerate() {
            if matches!(c, 'H' | 'c' | 'l') {
                return idx + 1 == chars.len();
            }
        }
    }
    false
}

/// Returns `true` when a `sudo` option (including short-flag clusters like `-Eu`) consumes the
/// next token as its value.
fn sudo_flag_takes_next_token(flag: &str) -> bool {
    if flag.contains('=') {
        return false;
    }
    if flag.starts_with("--") {
        return matches!(
            flag,
            "--user"
                | "--group"
                | "--chdir"
                | "--chroot"
                | "--close-from"
                | "--host"
                | "--prompt"
                | "--role"
                | "--type"
                | "--other-user"
                | "--command-timeout"
        );
    }
    if let Some(short) = flag.strip_prefix('-')
        && !short.is_empty()
    {
        let chars: Vec<char> = short.chars().collect();
        for (idx, &c) in chars.iter().enumerate() {
            if matches!(c, 'u' | 'g' | 'C' | 'D' | 'h' | 'p' | 'r' | 't' | 'T' | 'U' | 'R' | 'a' | 'c') {
                return idx + 1 == chars.len();
            }
        }
    }
    false
}

fn is_shell_env_assignment(word: &str) -> bool {
    word.split_once('=')
        .is_some_and(|(lhs, _)| !lhs.is_empty() && lhs.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

fn is_posix_shell_binary(cmd: &str) -> bool {
    let base = cmd.rsplit('/').next().unwrap_or(cmd);
    matches!(base, "sh" | "bash" | "dash" | "zsh" | "ash" | "ksh")
}

/// Inspects a shell command word vector, recursing up to depth 4 into `sh -c <script>`,
/// `bash -lc <script>`, and `env -S <script>` subshell/split-string invocations.
fn check_shell_command(at: &str, words: &[String], depth: usize, found: &mut Vec<String>) {
    let mut checked_indices = HashSet::new();
    // Skip leading shell keywords, wrappers (`sudo`, `env`, `exec`, `nohup`, `time`, `command`),
    // and `KEY=VAL` assignments before inspecting the invoked executable.
    let mut cmd_idx = 0usize;
    while cmd_idx < words.len() {
        let w = words[cmd_idx].as_str();
        let base = w.rsplit('/').next().unwrap_or(w);
        if is_shell_env_assignment(w)
            || matches!(w, "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "!" | "{")
        {
            cmd_idx += 1;
        } else if matches!(base, "command" | "nohup") {
            cmd_idx += 1;
            while cmd_idx < words.len() && words[cmd_idx].starts_with('-') {
                let f = words[cmd_idx].as_str();
                cmd_idx += 1;
                if f == "--" {
                    break;
                }
            }
        } else if base == "exec" {
            cmd_idx += 1;
            while cmd_idx < words.len() && words[cmd_idx].starts_with('-') {
                let f = words[cmd_idx].as_str();
                if f == "--" {
                    cmd_idx += 1;
                    break;
                }
                if f == "-a" || (!f.starts_with("--") && f.ends_with('a')) {
                    cmd_idx += 2;
                } else {
                    cmd_idx += 1;
                }
            }
        } else if base == "time" {
            cmd_idx += 1;
            while cmd_idx < words.len() && words[cmd_idx].starts_with('-') {
                let f = words[cmd_idx].as_str();
                if f == "--" {
                    cmd_idx += 1;
                    break;
                }
                if matches!(f, "-f" | "-o" | "--format" | "--output") {
                    cmd_idx += 2;
                } else {
                    cmd_idx += 1;
                }
            }
        } else if base == "sudo" {
            cmd_idx += 1;
            while cmd_idx < words.len() && words[cmd_idx].starts_with('-') {
                let f = words[cmd_idx].as_str();
                if f == "--" {
                    cmd_idx += 1;
                    break;
                }
                if sudo_flag_takes_next_token(f) {
                    cmd_idx += 2;
                } else {
                    cmd_idx += 1;
                }
            }
        } else if base == "env" {
            cmd_idx += 1;
            let mut env_split_handled = false;
            while cmd_idx < words.len() && words[cmd_idx].starts_with('-') {
                let f = words[cmd_idx].as_str();
                if f == "--" {
                    cmd_idx += 1;
                    break;
                }
                let split_script: Option<(&str, usize)> = if let Some(script) = f.strip_prefix("--split-string=") {
                    Some((script, cmd_idx + 1))
                } else if f == "--split-string" {
                    words.get(cmd_idx + 1).map(|s| (s.as_str(), cmd_idx + 2))
                } else if let Some(short) = f.strip_prefix('-')
                    && !short.starts_with('-')
                    && let Some(s_pos) = short.find('S')
                {
                    let attached = &short[s_pos + 1..];
                    if !attached.is_empty() {
                        Some((attached, cmd_idx + 1))
                    } else {
                        words.get(cmd_idx + 1).map(|s| (s.as_str(), cmd_idx + 2))
                    }
                } else {
                    None
                };
                if let Some((script, after_s)) = split_script {
                    if depth < 4 {
                        // GNU `env -S` splits `script` into an argv prefix and appends any
                        // trailing argv operands (`env -S 'docker run' ubuntu:24.04`).
                        for idx in cmd_idx..words.len() {
                            checked_indices.insert(idx);
                        }
                        let mut sub_cmds = tokenize_shell_commands(script);
                        let trailing = &words[after_s..];
                        if let Some(last_cmd) = sub_cmds.last_mut() {
                            last_cmd.extend(trailing.iter().cloned());
                        } else if !trailing.is_empty() {
                            sub_cmds.push(trailing.to_vec());
                        }
                        for sub_words in sub_cmds {
                            check_shell_command(at, &sub_words, depth + 1, found);
                        }
                    }
                    cmd_idx = words.len();
                    env_split_handled = true;
                    break;
                } else if matches!(f, "-u" | "-C" | "--unset" | "--chdir")
                    || (!f.starts_with("--") && matches!(f.as_bytes().last(), Some(b'u' | b'C')))
                {
                    cmd_idx += 2;
                } else {
                    cmd_idx += 1;
                }
            }
            if env_split_handled {
                break;
            }
        } else {
            break;
        }
    }
    if let Some(cmd_word) = words.get(cmd_idx) {
        if depth < 4 && cmd_word == "eval" {
            let mut j = cmd_idx + 1;
            if words.get(j).is_some_and(|w| w == "--") {
                j += 1;
            }
            if j < words.len() {
                for idx in j..words.len() {
                    checked_indices.insert(idx);
                }
                let joined = words[j..].join(" ");
                check_shell_snippet(at, &joined, depth + 1, found);
            }
        } else if depth < 4 && is_posix_shell_binary(cmd_word) {
            let mut j = cmd_idx + 1;
            let mut saw_c = false;
            while j < words.len() && (words[j].starts_with('-') || words[j].starts_with('+')) {
                let f = words[j].as_str();
                if f == "--" || f == "-" {
                    j += 1;
                    break;
                }
                let is_short_flag = (f.starts_with('-') || f.starts_with('+'))
                    && !f.starts_with("--")
                    && f.len() > 1
                    && f[1..].chars().all(|c| c.is_ascii_alphabetic());
                if is_short_flag && f.starts_with('-') && f[1..].contains('c') {
                    saw_c = true;
                }
                let extra_opt_args = if matches!(f, "--rcfile" | "--init-file") {
                    1
                } else if is_short_flag {
                    f[1..].bytes().filter(|&b| b == b'o' || b == b'O').count()
                } else {
                    0
                };
                j += 1 + extra_opt_args;
            }
            if saw_c && let Some(script) = words.get(j) {
                checked_indices.insert(j);
                check_shell_snippet(at, script, depth + 1, found);
            }
        } else if cmd_word == "docker" || cmd_word.ends_with("/docker") {
            let mut j = cmd_idx + 1;
            while j < words.len() && words[j].starts_with('-') {
                if words[j] == "--" {
                    j += 1;
                    break;
                }
                if docker_global_flag_takes_next_token(&words[j]) {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            let sub_info = match (words.get(j).map(String::as_str), words.get(j + 1).map(String::as_str)) {
                (Some("pull"), _) => Some((j + 1, true)),
                (Some("run" | "create"), _) => Some((j + 1, false)),
                (Some("container"), Some("run" | "create")) => Some((j + 2, false)),
                (Some("image"), Some("pull")) => Some((j + 2, true)),
                _ => None,
            };
            if let Some((mut k, is_pull)) = sub_info {
                while k < words.len() && words[k].starts_with('-') {
                    if words[k] == "--" {
                        k += 1;
                        break;
                    }
                    if docker_subcmd_flag_takes_no_next_token(&words[k], is_pull) {
                        k += 1;
                    } else {
                        k += 2;
                    }
                }
                if let Some(img) = words.get(k) {
                    checked_indices.insert(k);
                    check_image_ref(at, img, found);
                }
            }
        }
    }
    for (i, token) in words.iter().enumerate() {
        if checked_indices.contains(&i) {
            continue;
        }
        let candidate = token.split_once('=').map_or(token.as_str(), |(_, rhs)| rhs);
        if REGISTRIES.iter().any(|registry| candidate.starts_with(registry)) && !pinned_image(candidate) {
            found.push(format!("{at}: image `{candidate}` names no digest"));
        }
    }
}

fn check_shell_snippet(at: &str, snippet: &str, depth: usize, found: &mut Vec<String>) {
    for words in tokenize_shell_commands(snippet) {
        check_shell_command(at, &words, depth, found);
    }
}

/// Every unpinned `uses:` or image in one file's text, as `path:line: why`
pub fn violations(path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let raw_lines: Vec<&str> = text.lines().collect();

    // Pass 1: quote-aware, block-scalar-aware, multi-line-flow-aware YAML directive check.
    let mut active_block: Option<ActiveBlockScalar> = None;
    let mut active_quoted: Option<ActiveQuotedScalar> = None;
    let mut active_plain: Option<ActivePlainScalar> = None;
    let mut pending_next_line: Option<PendingNextLine> = None;
    let mut awaiting_explicit_key_name: Option<(usize, String, String)> = None;
    let mut active_explicit_key_block: Option<ActiveBlockScalar> = None;
    let mut active_explicit_key_quoted: Option<(usize, ActiveQuotedScalar)> = None;
    let mut pending_explicit_key: Option<PendingExplicitKey> = None;
    let mut flow = FlowScanner::default();
    let mut handled_in_pass1 = vec![false; raw_lines.len()];

    for (idx, &raw) in raw_lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = raw.trim_start();
        let indent = yaml_space_indent(raw);

        // 0a. Active multi-line block scalar for an explicit key (`? |-\n  uses\n: val`).
        if let Some(ref mut kblock) = active_explicit_key_block {
            if trimmed.is_empty() || indent > kblock.base_indent {
                kblock.raw_lines.push(raw.to_owned());
                handled_in_pass1[idx] = true;
                continue;
            }
            let finished = active_explicit_key_block.take().expect("active_explicit_key_block is Some");
            let rendered = render_block_scalar(&finished);
            let key_name = rendered.trim();
            pending_explicit_key = Some(PendingExplicitKey {
                base_indent: finished.base_indent,
                kind: directive_kind_for_key(key_name),
                at: finished.at,
                comment: finished.comment,
            });
        }

        // 0b. Active multi-line quoted scalar for an explicit key (`? "us\\\n  es"\n: val`).
        if let Some((_, ref mut kquoted)) = active_explicit_key_quoted {
            handled_in_pass1[idx] = true;
            if kquoted.push_line(raw) {
                let (k_indent, finished) =
                    active_explicit_key_quoted.take().expect("active_explicit_key_quoted is Some");
                let key_name = unquote_yaml_scalar(&finished.raw);
                pending_explicit_key = Some(PendingExplicitKey {
                    base_indent: k_indent,
                    kind: directive_kind_for_key(key_name.trim()),
                    at: finished.at,
                    comment: finished.comment,
                });
            }
            continue;
        }

        // 1. Active block scalar (`|`, `>`, etc.): consume all blank or deeper-indented lines.
        if let Some(ref mut block) = active_block {
            if trimmed.is_empty() || indent > block.base_indent {
                block.raw_lines.push(raw.to_owned());
                handled_in_pass1[idx] = true;
                continue;
            }
            flush_block_scalar(active_block.take(), &mut found);
        }

        // 2. Active multi-line YAML quoted scalar (`"..."` / `'...'`) in block mode.
        if let Some(ref mut quoted) = active_quoted {
            handled_in_pass1[idx] = true;
            if quoted.push_line(raw) {
                active_quoted.take().expect("active_quoted is Some").flush(&mut found);
            }
            continue;
        }

        // 3. Active multi-line YAML flow collection (`{ ... }` / `[ ... ]`).
        if flow.is_active() {
            handled_in_pass1[idx] = true;
            flow.scan_line(path, line_no, raw, &mut found);
            continue;
        }

        // Preserve blank lines inside multi-line plain scalars (YAML 1.2 folds blank lines to `\n`).
        if trimmed.is_empty() {
            if let Some(ref mut plain) = active_plain {
                plain.pending_blank_lines += 1;
                handled_in_pass1[idx] = true;
            }
            continue;
        }
        if trimmed.starts_with('#') {
            continue;
        }

        let (code, comment) = split_yaml_comment(trimmed);
        let at = format!("{path}:{line_no}");

        // 4. Active multi-line plain scalar (`uses:` / `image:` / `container:` / `run:`).
        if let Some(ref mut plain) = active_plain {
            let code_trimmed = code.trim_start();
            let is_continuation = indent > plain.base_indent
                && !is_yaml_seq_item(code_trimmed)
                && !is_yaml_explicit_key(code_trimmed)
                && !is_yaml_explicit_val(code_trimmed)
                && !code_trimmed.starts_with('{')
                && !code_trimmed.starts_with('[')
                && split_yaml_mapping_entry(code).is_none();
            if is_continuation {
                plain.push_continuation(code.trim());
                if plain.comment.is_empty() && !comment.is_empty() {
                    plain.comment = comment.to_owned();
                }
                handled_in_pass1[idx] = true;
                continue;
            }
            active_plain.take().expect("active_plain is Some").flush(&mut found);
        }

        // 4b. Explicit `?` on previous line awaiting key name on a deeper-indented line.
        if let Some((q_indent, q_at, q_comment)) = awaiting_explicit_key_name.take()
            && indent > q_indent
            && !is_yaml_explicit_val(code.trim_start())
        {
            let eff_comment = if q_comment.is_empty() { comment.to_owned() } else { q_comment };
            let key_part = code.trim();
            handled_in_pass1[idx] = true;
            if let Some(header) = parse_block_scalar_indicator(key_part, DirectiveKind::Other) {
                active_explicit_key_block = Some(ActiveBlockScalar {
                    base_indent: q_indent,
                    header,
                    at: q_at,
                    comment: eff_comment,
                    raw_lines: Vec::new(),
                });
            } else if let Some(q) = is_unclosed_yaml_quoted_scalar(key_part) {
                active_explicit_key_quoted = Some((
                    q_indent,
                    ActiveQuotedScalar {
                        kind: DirectiveKind::Other,
                        quote: q,
                        at: q_at,
                        comment: eff_comment,
                        raw: key_part.to_owned(),
                        pending_blank_lines: 0,
                    },
                ));
            } else {
                let key_name = unquote_yaml_scalar(key_part);
                pending_explicit_key = Some(PendingExplicitKey {
                    base_indent: q_indent,
                    kind: directive_kind_for_key(&key_name),
                    at: q_at,
                    comment: eff_comment,
                });
            }
            continue;
        }

        // 5. Pending next-line scalar value for an empty-RHS `uses:` / `image:` / `container:` / `run:`.
        if let Some(pending) = pending_next_line.take() {
            let code_trimmed = code.trim_start();
            let is_nested_structure = is_yaml_seq_item(code_trimmed)
                || is_yaml_explicit_key(code_trimmed)
                || is_yaml_explicit_val(code_trimmed)
                || code_trimmed.starts_with('{')
                || code_trimmed.starts_with('[')
                || split_yaml_mapping_entry(code).is_some();
            if indent > pending.base_indent && !is_nested_structure {
                let eff_comment = if pending.comment.is_empty() { comment.to_owned() } else { pending.comment };
                handled_in_pass1[idx] = true;
                if let Some(q) = is_unclosed_yaml_quoted_scalar(code) {
                    active_quoted = Some(ActiveQuotedScalar {
                        kind: pending.kind,
                        quote: q,
                        at: pending.at,
                        comment: eff_comment,
                        raw: code.trim_start().to_owned(),
                        pending_blank_lines: 0,
                    });
                } else {
                    let trimmed_code = code.trim();
                    if trimmed_code.starts_with('"') || trimmed_code.starts_with('\'') {
                        let val = unquote_yaml_scalar(trimmed_code);
                        dispatch_directive_value(pending.kind, &pending.at, &val, &eff_comment, &mut found);
                    } else {
                        active_plain = Some(ActivePlainScalar {
                            base_indent: pending.base_indent,
                            kind: pending.kind,
                            at: pending.at,
                            comment: eff_comment,
                            text: trimmed_code.to_owned(),
                            pending_blank_lines: 0,
                        });
                    }
                }
                continue;
            }
        }

        let unseq_trimmed = strip_yaml_seq_dash(trimmed);
        let key_indent = indent + (trimmed.len() - unseq_trimmed.len());
        let line = strip_yaml_seq_dash(code.trim_start());

        // 5b. YAML 1.2 explicit block mapping key (`? uses`, `? |-`, `? "us\\\n es"`) and value (`: ...`).
        if is_yaml_explicit_key(line) {
            pending_explicit_key = None;
            handled_in_pass1[idx] = true;
            let key_part = line[1..].trim();
            if key_part.is_empty() {
                awaiting_explicit_key_name = Some((key_indent, at, comment.to_owned()));
            } else if let Some(header) = parse_block_scalar_indicator(key_part, DirectiveKind::Other) {
                active_explicit_key_block = Some(ActiveBlockScalar {
                    base_indent: key_indent,
                    header,
                    at,
                    comment: comment.to_owned(),
                    raw_lines: Vec::new(),
                });
            } else if let Some(q) = is_unclosed_yaml_quoted_scalar(key_part) {
                active_explicit_key_quoted = Some((
                    key_indent,
                    ActiveQuotedScalar {
                        kind: DirectiveKind::Other,
                        quote: q,
                        at,
                        comment: comment.to_owned(),
                        raw: key_part.to_owned(),
                        pending_blank_lines: 0,
                    },
                ));
            } else {
                let key_name = unquote_yaml_scalar(key_part);
                pending_explicit_key = Some(PendingExplicitKey {
                    base_indent: key_indent,
                    kind: directive_kind_for_key(&key_name),
                    at,
                    comment: comment.to_owned(),
                });
            }
            continue;
        }
        if is_yaml_explicit_val(line)
            && let Some(explicit) = pending_explicit_key.take()
            && key_indent >= explicit.base_indent
        {
            let rhs = &line[1..];
            let eff_comment = if comment.is_empty() { explicit.comment } else { comment.to_owned() };
            let val = rhs.trim();
            handled_in_pass1[idx] = true;
            if let Some(header) = parse_block_scalar_indicator(rhs, explicit.kind) {
                active_block = Some(ActiveBlockScalar {
                    base_indent: key_indent,
                    header,
                    at: explicit.at,
                    comment: eff_comment,
                    raw_lines: Vec::new(),
                });
            } else if explicit.kind != DirectiveKind::Run && (val.starts_with('{') || val.starts_with('[')) {
                flow.scan_line(path, line_no, unseq_trimmed[1..].trim_start(), &mut found);
            } else if let Some(q) = is_unclosed_yaml_quoted_scalar(rhs) {
                active_quoted = Some(ActiveQuotedScalar {
                    kind: explicit.kind,
                    quote: q,
                    at: explicit.at,
                    comment: eff_comment,
                    raw: rhs.trim_start().to_owned(),
                    pending_blank_lines: 0,
                });
            } else if val.is_empty() {
                pending_next_line = Some(PendingNextLine {
                    base_indent: key_indent,
                    kind: explicit.kind,
                    at: explicit.at,
                    comment: eff_comment,
                });
            } else if val.starts_with('"') || val.starts_with('\'') {
                let unquoted = unquote_yaml_scalar(val);
                dispatch_directive_value(explicit.kind, &explicit.at, &unquoted, &eff_comment, &mut found);
            } else {
                active_plain = Some(ActivePlainScalar {
                    base_indent: key_indent,
                    kind: explicit.kind,
                    at: explicit.at,
                    comment: eff_comment,
                    text: val.to_owned(),
                    pending_blank_lines: 0,
                });
            }
            continue;
        }
        if pending_explicit_key.as_ref().is_some_and(|p| key_indent <= p.base_indent) {
            pending_explicit_key = None;
        }

        // 6. Block scalar header (`|`, `>`, `|-`, `>-`, `|2`, etc.).
        if let Some(header) = block_scalar_header(line) {
            handled_in_pass1[idx] = true;
            active_block = Some(ActiveBlockScalar {
                base_indent: key_indent,
                header,
                at,
                comment: comment.to_owned(),
                raw_lines: Vec::new(),
            });
            continue;
        }

        // 7. Flow collection opening at a valid YAML value position.
        if starts_flow_collection_at_top_level(line) {
            handled_in_pass1[idx] = true;
            flow.scan_line(path, line_no, unseq_trimmed, &mut found);
            continue;
        }

        // 8. Block-level YAML mapping entry (`uses:`, `image:`, `container:`, `run:`, or quoted scalar).
        if let Some((key, rhs)) = split_yaml_mapping_entry(line) {
            let kind = directive_kind_for_key(&key);
            let val = rhs.trim();

            if let Some(q) = is_unclosed_yaml_quoted_scalar(rhs) {
                handled_in_pass1[idx] = true;
                active_quoted = Some(ActiveQuotedScalar {
                    kind,
                    quote: q,
                    at,
                    comment: comment.to_owned(),
                    raw: rhs.trim_start().to_owned(),
                    pending_blank_lines: 0,
                });
                continue;
            }

            if matches!(kind, DirectiveKind::Uses | DirectiveKind::Image | DirectiveKind::Run) {
                handled_in_pass1[idx] = true;
                if val.is_empty() {
                    pending_next_line =
                        Some(PendingNextLine { base_indent: key_indent, kind, at, comment: comment.to_owned() });
                } else if val.starts_with('"') || val.starts_with('\'') {
                    let unquoted = unquote_yaml_scalar(val);
                    dispatch_directive_value(kind, &at, &unquoted, comment, &mut found);
                } else {
                    active_plain = Some(ActivePlainScalar {
                        base_indent: key_indent,
                        kind,
                        at,
                        comment: comment.to_owned(),
                        text: val.to_owned(),
                        pending_blank_lines: 0,
                    });
                }
                continue;
            }
        }
    }

    flush_block_scalar(active_block.take(), &mut found);
    if let Some(quoted) = active_quoted.take() {
        quoted.flush(&mut found);
    }
    if let Some(plain) = active_plain.take() {
        plain.flush(&mut found);
    }
    flow.finish(path, &mut found);

    // Pass 2: remaining non-directive YAML lines (e.g. `env:` / `with:` / `args:` values that
    // reference unpinned registry images or shell commands under non-`run:` keys).
    let mut idx = 0usize;
    while idx < raw_lines.len() {
        let start_line = idx + 1;
        let raw = raw_lines[idx];
        let trimmed = raw.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') || handled_in_pass1[idx] {
            idx += 1;
            continue;
        }
        let (code, _) = split_yaml_comment(trimmed);
        let unseq = strip_yaml_seq_dash(code.trim_start());
        let mut metadata_only = false;
        let owned_val;
        let shell_part = if let Some((key, rhs)) = split_yaml_mapping_entry(unseq) {
            metadata_only = is_metadata_only_key(&key);
            let rhs_trimmed = rhs.trim();
            if rhs_trimmed.starts_with('"') || rhs_trimmed.starts_with('\'') {
                owned_val = unquote_yaml_scalar(rhs_trimmed);
                owned_val.as_str()
            } else {
                split_shell_comment(rhs_trimmed)
            }
        } else {
            split_shell_comment(unseq)
        };
        let mut combined = shell_part.to_owned();
        while !metadata_only
            && has_shell_line_continuation(&combined)
            && idx + 1 < raw_lines.len()
            && !handled_in_pass1[idx + 1]
            && !starts_new_yaml_entry(raw_lines[idx + 1])
        {
            let trimmed_len = combined.trim_end().len();
            combined.truncate(trimmed_len - 1);
            combined.push(' ');
            idx += 1;
            combined.push_str(split_shell_comment(raw_lines[idx].trim_start()));
        }
        idx += 1;
        let at = format!("{path}:{start_line}");
        if metadata_only {
            check_registry_tokens(&at, &combined, &mut found);
        } else {
            check_shell_snippet(&at, &combined, 0, &mut found);
        }
    }
    found
}

fn yaml_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        if path.is_dir() {
            yaml_files(&path, out)?;
        } else if path.extension().is_some_and(|ext| ext == "yml" || ext == "yaml") {
            out.push(path);
        }
    }
    Ok(())
}

/// Fails naming every unpinned action and image in the repository's workflows and actions.
pub fn check(root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    for dir in DIRS {
        yaml_files(&root.join(dir), &mut files)?;
    }
    files.sort();
    if files.is_empty() {
        return Err("check-workflows: found no workflow to check".to_owned());
    }
    let mut found = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let shown = file.strip_prefix(root).unwrap_or(file).display().to_string();
        found.extend(violations(&shown, &text));
    }
    if found.is_empty() {
        println!("check-workflows: {} files, every action and image pinned", files.len());
        Ok(())
    } else {
        Err(format!(
            "check-workflows: {} unpinned (resolve a tag with `gh api repos/<owner>/<repo>/commits/<tag> -q .sha`):\n  {}",
            found.len(),
            found.join("\n  ")
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::violations;

    const SHA: &str = "11d5960a326750d5838078e36cf38b85af677262";

    #[test]
    fn a_full_sha_with_its_tag_and_a_local_action_pass() {
        let text = format!(
            "steps:\n  - uses: actions/checkout@{SHA} # v4\n    uses: ./.github/actions/x\n  - uses: \"o/r/sub@{SHA}\" # v1\n"
        );
        assert_eq!(violations("w.yml", &text), Vec::<String>::new());
    }

    #[test]
    fn a_tag_a_branch_a_short_sha_or_a_missing_tag_comment_fails() {
        let text = format!(
            "- uses: actions/checkout@v4\n- uses: dtolnay/rust-toolchain@nightly\n- uses: o/r@11d5960\n- uses: o/r@{SHA}\n- uses: o/r\n"
        );
        let found = violations("w.yml", &text);
        assert_eq!(found.len(), 5, "{found:#?}");
        assert!(found[0].starts_with("w.yml:1:"));
        assert!(found[3].contains("no comment"));
    }

    #[test]
    fn a_local_action_is_one_that_is_checked_itself() {
        for checked in ["./.github/actions/x", "./.github/workflows/reused.yml"] {
            assert_eq!(violations("w.yml", &format!("- uses: {checked}\n")), Vec::<String>::new());
        }
        for elsewhere in ["./tools/x", "./.github/actionsx/y", "./.github/actions/../../tools/x", "./"] {
            let v = violations("w.yml", &format!("- uses: {elsewhere}\n"));
            assert_eq!(v.len(), 1, "{elsewhere}: {v:#?}");
            assert!(v[0].contains("outside .github/workflows and .github/actions"), "{v:#?}");
        }
    }

    #[test]
    fn images_need_a_digest() {
        let digest = "a".repeat(64);
        let good =
            format!("- uses: docker://alpine@sha256:{digest}\n  run: docker run quay.io/pypa/x:1@sha256:{digest} sh\n");
        assert_eq!(violations("w.yml", &good), Vec::<String>::new());
        let bad = "- uses: docker://alpine:3\n  run: docker run --rm quay.io/pypa/manylinux_2_28_x86_64 bash\n";
        assert_eq!(violations("w.yml", bad).len(), 2);
        assert_eq!(violations("w.yml", "# uses: actions/checkout@v4 in a comment\n").len(), 0);

        // Audit-12: multi-space `-   uses:`, flow mappings, unqualified Docker Hub images, and `VAR=registry/...`.
        let tricky = "\
-   uses: actions/checkout@v4
- { name: step, uses: actions/setup-node@v4 }
container: ubuntu:22.04
  image: alpine:3.19
  run: docker pull postgres:16
  run: docker run --rm -e FOO=1 node:22 node -v
  run: IMG=ghcr.io/org/tool:latest echo hi
";
        let v = violations("w.yml", tricky);
        assert_eq!(v.len(), 7, "all 7 unpinned forms must be caught: {v:#?}");

        // An image named elsewhere, in a matrix or a variable, has no digest to check here.
        let named_elsewhere = "\
strategy:
  matrix:
    image: [ubuntu:24.04, debian:12]
container: ${{ matrix.image }}
container:
  image: ${{ matrix.image }}
  run: docker run --rm \"$IMAGE\" sh
";
        let v = violations("w.yml", named_elsewhere);
        assert_eq!(v.iter().filter(|line| line.contains("known only when the job runs")).count(), 3, "{v:#?}");

        // Backslash-newline shell continuation for `docker run`.
        let cont_good = format!("  run: |\n    docker run --rm -e FOO \\\n      ubuntu@sha256:{digest} sh\n");
        assert_eq!(violations("w.yml", &cont_good), Vec::<String>::new());
        let cont_bad = "  run: |\n    docker run --rm -e FOO \\\n      ubuntu:24.04 sh\n";
        assert_eq!(violations("w.yml", cont_bad).len(), 1);

        // Quote-aware comments, multi-line flow mappings, unclosed `${{`, `run:` false positives,
        // `spf13/pflag` short-flag clusters, quoted env values, subcommands/global flags, and `;`.
        assert_eq!(violations("w.yml", "- run: echo ok # trailing \\\n- uses: actions/checkout@v4\n").len(), 1);
        assert_eq!(
            violations("w.yml", "- name: step\n  with:\n    path: C:\\build\\\n  uses: actions/checkout@v4\n").len(),
            1
        );
        assert_eq!(violations("w.yml", "- { name: \"step #1\", uses: actions/checkout@v4 }\n").len(), 1);
        assert_eq!(
            violations("w.yml", &format!("- {{ uses: actions/checkout@{SHA}, name: \"step #1\" }}\n")).len(),
            1,
            "quoted `#1` must not spoof a missing tag comment"
        );
        assert_eq!(violations("w.yml", "  run: echo \"build #1\" && docker run ubuntu:24.04\n").len(), 1);
        assert_eq!(
            violations("w.yml", "steps: [{ uses: actions/checkout@v4 }]\nservices: { db: { image: postgres:16 } }\n")
                .len(),
            2
        );
        assert_eq!(
            violations("w.yml", "steps:\n  - { name: a,\n      id: b, uses: actions/checkout@v4 }\n").len(),
            1,
            "multi-line flow mapping must be caught"
        );
        assert_eq!(violations("w.yml", "- { name: \"${{\", uses: actions/checkout@v4 }\n").len(), 1);
        assert_eq!(
            violations("w.yml", "- { name: \"foo\\é\", uses: actions/checkout@v4 }\n").len(),
            1,
            "backslash before multi-byte UTF-8 inside double quotes must not panic"
        );
        assert_eq!(
            violations("w.yml", "services: { a: { x: \"${{\", image: postgres:16 }}\n").len(),
            1,
            "quoted unclosed `${{` must not pair with closing nested flow `}}`"
        );
        assert_eq!(
            violations("w.yml", "- { name: don't, uses: actions/checkout@v4 }\n").len(),
            1,
            "mid-word apostrophe in plain YAML scalar must not open a single-quoted string"
        );
        assert_eq!(
            violations("w.yml", "steps:\n  - if: >-\n      true\n    uses: actions/checkout@v4\n").len(),
            1,
            "sequence-item block scalar must use key indent, not `-` indent"
        );
        assert_eq!(
            violations("w.yml", "steps:\n  - {\n      run: echo hi, uses: actions/checkout@v4 }\n").len(),
            1,
            "flow-mode `run:` line must not bypass `check_flow_entries`"
        );
        assert_eq!(
            violations("w.yml", "steps: [\n  {\n    uses: ./.github/actions/x }, { uses: actions/checkout@v4 }\n]\n")
                .len(),
            1,
            "flow-mode local `uses:` must not bypass sibling flow entries on the same line"
        );
        assert_eq!(
            violations(
                "w.yml",
                &format!("steps:\n  - {{\n      uses: actions/checkout@{SHA}, # v4\n      name: checkout\n    }}\n")
            ),
            Vec::<String>::new(),
            "pinned multi-line flow `uses:` with trailing comma must pass"
        );
        assert_eq!(
            violations("w.yml", "  run: jq '{image: .tag}'\n  run: |\n    node -e 'console.log({ image: \"ok\" })'\n"),
            Vec::<String>::new(),
            "shell `run:` scripts containing `{{ image: ... }}` must not false-positive"
        );
        // Final Reviewer 4 regressions: quoted `run:`, `sh -c`, flow `run:`, block scalars on
        // `uses:`/`image:`/`container:`, and plain scalar `{`/`[` not corrupting `flow_depth`.
        for bad_extra in [
            "- run: \"docker run --rm quay.io/pypa/manylinux_2_28_x86_64 bash\"\n",
            "- run: 'docker pull ubuntu:24.04'\n",
            "- run: \"# setup\\ndocker pull ubuntu:24.04\"\n",
            "- run: \"echo ok # note\\ndocker run --rm quay.io/pypa/manylinux_2_28_x86_64 bash\"\n",
            "  run: sh -c \"docker run --rm quay.io/pypa/manylinux_2_28_x86_64 bash\"\n",
            "  run: sh -ce 'docker pull ubuntu:24.04'\n",
            "  run: bash -ceu 'docker run ubuntu:24.04'\n",
            "  run: bash -ec 'docker pull ubuntu:24.04'\n",
            "- { name: step, run: docker run --rm ubuntu:24.04 }\n",
            "- { name: step, run: \"docker pull postgres:16\" }\n",
            "- { name: step, run: \"# setup\\ndocker pull ubuntu:24.04\" }\n",
            "env: { IMG: ghcr.io/org/tool:latest }\n",
            "matrix: { img: [quay.io/org/tool:latest] }\n",
            "- { name: step, with: { tool: ghcr.io/org/tool:latest } }\n",
            "steps:\n  - uses: |-\n      actions/checkout@v4\n",
            "container: >-\n  ubuntu:24.04\n",
            "services:\n  db:\n    image: |-\n      postgres:16\n",
        ] {
            assert_eq!(violations("w.yml", bad_extra).len(), 1, "must catch unpinned form: {bad_extra}");
        }
        assert_eq!(
            violations(
                "w.yml",
                "- name: Validate { image: foo }\n- name: Fix [issue 123\n  run: |\n    cat <<EOF\n    { image: foo }\n    EOF\n"
            ),
            Vec::<String>::new(),
            "plain YAML scalars containing `{{` or `[` mid-text must not corrupt flow_depth"
        );
        assert_eq!(
            violations("w.yml", &format!("steps:\n  - uses: |- # v4\n      actions/checkout@{SHA}\n")),
            Vec::<String>::new(),
            "pinned block-scalar `uses:` with tag comment must pass"
        );
        for bad_docker in [
            "  run: docker run --rm --user $UID ubuntu:24.04\n",
            "  run: docker run -iv $PWD:/work ubuntu:24.04\n",
            "  run: docker run --rm -e \"FOO=a $B\" ubuntu:24.04\n",
            "  run: docker container run ubuntu:24.04\n",
            "  run: docker image pull ubuntu:24.04\n",
            "  run: docker --context foo run ubuntu:24.04\n",
            "  run: docker -c myctx run ubuntu:24.04\n",
            "  run: /usr/bin/docker run ubuntu:24.04\n",
            "  run: (docker run ubuntu:24.04)\n",
            "  run: echo ok;docker pull ubuntu:24.04\n",
            "  run: sudo docker run ubuntu:24.04\n",
            "  run: if docker run ubuntu:24.04; then echo ok; fi\n",
            "  run: if true; then docker run ubuntu:24.04; fi\n",
            "  run: ! docker run ubuntu:24.04\n",
            "  run: { docker run ubuntu:24.04; }\n",
            "  run: exec docker run ubuntu:24.04\n",
            "  run: env FOO=1 docker run ubuntu:24.04\n",
            "  run: |\n    docker run --rm --label \\\n      name:ci \\\n      ubuntu:24.04\n",
        ] {
            assert_eq!(violations("w.yml", bad_docker).len(), 1, "must catch unpinned docker cmd: {bad_docker}");
        }
        for good_docker in [
            format!(
                "  run: docker run --rm -it --user root --entrypoint /bin/sh --mount type=bind,src=.,dst=/a --cpus 2 ubuntu@sha256:{digest}\n"
            ),
            format!("  run: docker run -dp 80:80 ubuntu@sha256:{digest}\n"),
            format!("  run: docker run --rm -e \"RUSTFLAGS=-C target-cpu=native\" ubuntu@sha256:{digest}\n"),
            format!("  run: docker pull ubuntu@sha256:{digest}; echo done\n"),
            format!("  run: IMG=ghcr.io/org/x@sha256:{digest}; echo $IMG\n"),
        ] {
            assert_eq!(
                violations("w.yml", &good_docker),
                Vec::<String>::new(),
                "must accept pinned docker cmd: {good_docker}"
            );
        }
    }

    #[test]
    fn round3_yaml_and_shell_edge_cases() {
        let digest = "b".repeat(64);
        // Finding #1: multi-line quoted scalars inside flow collections must preserve quote state
        // across newlines without swallowing sibling `uses:` or leaving `flow_depth > 0`.
        let flow_multiline_cases = [
            "- { name: \"hello\n  world \", uses: actions/checkout@v4 }\n",
            "- { name: 'hello\n  world', uses: actions/checkout@v4 }\n",
            "- { name: \"hello }\n  world\", uses: actions/checkout@v4 }\n",
            "- { name: \"hello # not a comment\n  world # still string\", uses: actions/checkout@v4 }\n",
            "- { name: step, run: \"docker run\n    ubuntu:24.04\" }\n",
            "- { name: step, run: \"dock\\\n    er run ubuntu:24.04\" }\n",
            "- { name: \"hello\n  world\" }\n- run: |\n    docker run ubuntu:24.04\n",
        ];
        for case in flow_multiline_cases {
            assert_eq!(violations("w.yml", case).len(), 1, "Finding #1 must catch: {case}");
        }

        // Finding #2 + Verifier #3/#4: multi-line shell quotes, ANSI-C `$'...'`, multi-line YAML
        // quoted/plain `run:` (including blank lines), folded `run: >`, heredocs, and `\`+newline.
        let shell_multiline_cases = [
            "  run: |\n    echo 'hello\n    world' && docker run ghcr.io/org/tool:latest\n",
            "  run: |\n    echo \"hello\n    world\" && docker run ubuntu:24.04\n",
            "  run: echo $'\\'' && docker run ghcr.io/org/tool:latest\n",
            "  run: bash -c $'echo ok\\ndocker run ubuntu:24.04'\n",
            "  run: bash -c \"$'\x5cx64ocker' run ubuntu:24.04\"\n",
            "  run: bash -c \"echo $'\\'' && docker run ubuntu:24.04\"\n",
            "  run: $'\\x64ocker' run ubuntu:24.04\n",
            "  run: echo \"$(echo \"$(echo \"a)\")\"; docker run ubuntu:24.04)\"\n",
            "  run: |\n    echo $'don\\'t'\n    docker run ghcr.io/org/tool:latest\n",
            "- run: \"docker run\n    ubuntu:24.04\"\n",
            "- run: 'docker run\n    ubuntu:24.04'\n",
            "- run: \"dock\\\n    er run ubuntu:24.04\"\n",
            "  run: |\n    dock\\\n    er run ubuntu:24.04\n",
            "  run: >\n    docker run\n    ubuntu:24.04\n",
            "steps:\n  - run: echo ok\n\n      docker run ubuntu:24.04\n",
            "  run: |\n    cat <<'EOF'\n    don't break shell quote tracking\n    EOF\n    docker run ubuntu:24.04\n",
            "  run: |\n    cat <<EOF\n    $(docker run ubuntu:24.04)\n    EOF\n",
        ];
        for case in shell_multiline_cases {
            assert_eq!(violations("w.yml", case).len(), 1, "Finding #2 must catch: {case}");
        }

        // Finding #3 + Verifier #1/#2: quoted/escaped YAML keys, whitespace before `:`, explicit
        // `? key` / `: value` mappings, and next-line indented scalars.
        let yaml_key_and_nextline_cases = [
            "- \"uses\": actions/checkout@v4\n",
            "- 'uses': actions/checkout@v4\n",
            "- uses : actions/checkout@v4\n",
            "- \"uses\" : actions/checkout@v4\n",
            "- \"uses\":actions/checkout@v4\n",
            "- \"\\u0075ses\": actions/checkout@v4\n",
            "services:\n  db:\n    \"\\x69mage\": postgres:16\n",
            "- run: \"\\x64ocker run ubuntu:24.04\"\n",
            "- run: \"docker\\ run ubuntu:24.04\"\n",
            "steps:\n  - ? uses\n    : actions/checkout@v4\n",
            "steps:\n  - ? \"us\\\n      es\"\n    : actions/checkout@v4\n",
            "steps:\n  - ? |-\n      uses\n    : actions/checkout@v4\n",
            "steps:\n  - ?\n      uses\n    : actions/checkout@v4\n",
            "steps:\n  - ? run\n    : docker run ubuntu:24.04\n",
            "steps:\n  - ? run\n    : |\n      docker run ubuntu:24.04\n",
            "steps:\n  - { ? uses : actions/checkout@v4 }\n",
            "services: { db: { ? image : postgres:16 } }\n",
            "- \"image\": postgres:16\n",
            "- 'image' : postgres:16\n",
            "- image : postgres:16\n",
            "- \"container\": ubuntu:24.04\n",
            "- \"run\": \"docker run ubuntu:24.04\"\n",
            "- run : |\n    docker run ubuntu:24.04\n",
            "- \"uses\" : |-\n    actions/checkout@v4\n",
            "- { \"uses\": actions/checkout@v4 }\n",
            "- { 'image' : postgres:16 }\n",
            "- { \"run\" : \"docker pull ubuntu:24.04\" }\n",
            "services:\n  db:\n    image:\n      postgres:16\n",
            "container:\n  ubuntu:24.04\n",
            "container:\n  image:\n    ubuntu:24.04\n",
            "steps:\n  - uses:\n      actions/checkout@v4\n",
            "steps:\n  - run:\n      docker run ubuntu:24.04\n",
            "steps:\n  - run: docker run\n      ubuntu:24.04\n",
        ];
        for case in yaml_key_and_nextline_cases {
            assert_eq!(violations("w.yml", case).len(), 1, "Finding #3 must catch: {case}");
        }

        // Finding #4 + Verifier #5: shell `-c --`, `bash -O`, `-oc` clusters, I/O redirections,
        // wrapper flags (`env -S`, `command -p`, `exec --`, `time -p`, `sudo -Eu`), command
        // substitutions, `docker create`, and combined short global flags `-Dc`.
        let shell_docker_cases = [
            "  run: sh -c -- 'docker run ubuntu:24.04'\n",
            "  run: bash -O extglob -c 'docker run ubuntu:24.04'\n",
            "  run: bash +O extglob -o pipefail --norc -ceu -- 'docker run ubuntu:24.04'\n",
            "  run: bash -co errexit 'docker run ubuntu:24.04'\n",
            "  run: bash -oc errexit 'docker run ubuntu:24.04'\n",
            "  run: bash -Oc extglob 'docker run ubuntu:24.04'\n",
            "  run: 2>/dev/null docker run ubuntu:24.04\n",
            "  run: 2>&1 docker run ubuntu:24.04\n",
            "  run: docker 2>/dev/null run ubuntu:24.04\n",
            "  run: &>/dev/null docker run ubuntu:24.04\n",
            "  run: echo hi > $(docker run ubuntu:24.04)\n",
            "  run: env -S 'docker run ubuntu:24.04'\n",
            "  run: env -S 'docker run' ubuntu:24.04\n",
            "  run: env -S'docker run' ubuntu:24.04\n",
            "  run: env --split-string='docker run' ubuntu:24.04\n",
            "  run: env -S'docker run ubuntu:24.04'\n",
            "  run: env --split-string='docker pull postgres:16'\n",
            "  run: /usr/bin/env docker run ubuntu:24.04\n",
            "  run: /usr/bin/sudo docker run ubuntu:24.04\n",
            "  run: eval \"docker run ubuntu:24.04\"\n",
            "  run: eval docker run ubuntu:24.04\n",
            "  run: command -p docker run ubuntu:24.04\n",
            "  run: exec -- docker run ubuntu:24.04\n",
            "  run: exec -a foo docker run ubuntu:24.04\n",
            "  run: time -p docker run ubuntu:24.04\n",
            "  run: sudo -Eu root docker run ubuntu:24.04\n",
            "  run: echo `docker run ubuntu:24.04`\n",
            "  run: echo \"$(docker run ubuntu:24.04)\"\n",
            "  run: echo $(docker pull postgres:16)\n",
            "  run: echo \"`docker run ubuntu:24.04`\"\n",
            "  run: echo \"$(echo \"$(docker run ubuntu:24.04)\")\"\n",
            "  run: docker create ubuntu:24.04\n",
            "  run: docker container create --name c1 ubuntu:24.04\n",
            "  run: docker -Dc myctx run ubuntu:24.04\n",
            "  run: docker -Dl info pull postgres:16\n",
            "  run: docker -DH tcp://127.0.0.1:2375 create ubuntu:24.04\n",
            "  run: [ -f foo ] && docker run ubuntu:24.04\n",
        ];
        for case in shell_docker_cases {
            assert_eq!(violations("w.yml", case).len(), 1, "Finding #4 must catch: {case}");
        }

        // Zero false positives and zero panics (including non-ASCII whitespace U+3000 in block
        // scalars, metadata `name: docker run ...`, and redirected pinned `docker run`).
        let valid_cases = [
            format!("- \"uses\": \"actions/checkout@{SHA}\" # v4\n"),
            format!("- uses :\n    actions/checkout@{SHA} # v4\n"),
            format!("steps:\n  - ? uses\n    : actions/checkout@{SHA} # v4\n"),
            format!("container:\n  ubuntu@sha256:{digest}\n"),
            format!("container:\n  image: ubuntu@sha256:{digest}\n"),
            "steps:\n  - name: docker run integration suite\n    run: cargo test\n".to_owned(),
            "  run: |\n     \u{3000}echo foo\n      echo hi\n".to_owned(),
            "  run: echo $'\\cé'\n".to_owned(),
            format!("  run: docker run >/dev/null ubuntu@sha256:{digest}\n"),
            format!("  run: docker run -a STDOUT ubuntu@sha256:{digest}\n"),
            "  run: echo '$(docker run ubuntu:24.04)'\n".to_owned(),
            "  run: echo '`docker run ubuntu:24.04`'\n".to_owned(),
            "  run: echo \"\\$(docker run ubuntu:24.04)\"\n".to_owned(),
            "  run: |\n    cat <<'EOF'\n    $(docker run ubuntu:24.04)\n    EOF\n".to_owned(),
            format!("  run: docker -Dc myctx create --name c1 ubuntu@sha256:{digest}\n"),
            format!("- {{ name: \"hello\n  world\", uses: actions/checkout@{SHA} }} # v4\n"),
        ];
        for case in valid_cases {
            assert_eq!(violations("w.yml", &case), Vec::<String>::new(), "must accept valid form: {case}");
        }
    }
}
