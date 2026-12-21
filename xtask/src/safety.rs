//! `check-safety`: verifies via `syn` + `proc-macro2` that every `unsafe` in the repository's
//! source and tests carries a `// SAFETY: <reason>` comment directly above its enclosing unit
//! (statement, item, match arm, struct-literal field, array/tuple element, or attribute), or a
//! non-empty `/// # Safety` doc section on an `unsafe fn` declaration.
//!
//! Using `rustc`'s own lexer (`proc-macro2`) and full AST (`syn`) eliminates string/raw-string/
//! lifetime smuggling and angle-bracket/comma heuristic bypasses by construction.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Span, TokenStream, TokenTree};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{Attribute, Expr, ImplItem, Item, Pat, Stmt, TraitItem, Type};

/// The trees and files scanned, relative to the repository root.
pub const ROOTS: [&str; 7] = ["src", "crates", "tests", "benches", "xtask", "fuzz/src", "fuzz/fuzz_targets"];

/// Checks every `unsafe` under [`ROOTS`]: a failure names each site without a justification.
pub fn check(root: &Path) -> Result<(), String> {
    let mut files = Vec::new();
    for tree in ROOTS {
        let path = root.join(tree);
        if path.is_file() {
            files.push(path);
        } else {
            collect(&path, &mut files)?;
        }
    }
    files.sort();
    let mut sites = 0usize;
    let mut missing = Vec::new();
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|error| format!("{}: {error}", file.display()))?;
        let rel_path = file.strip_prefix(root).unwrap_or(file);
        let shown = rel_path.display();
        let (file_sites, file_missing) = check_file_source_at(&text, rel_path)
            .map_err(|err| format!("{shown}: failed to parse Rust source in check-safety: {err}"))?;
        sites += file_sites;
        for (line_no, snippet) in file_missing {
            missing.push(format!("{shown}:{line_no}: {snippet}"));
        }
    }
    if sites == 0 {
        return Err(format!("check-safety found no `unsafe` under {}: nothing was read", ROOTS.join(", ")));
    }
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "{} unsafe site(s) without a SAFETY comment above them (of {sites}):\n  {}",
        missing.len(),
        missing.join("\n  ")
    ))
}

/// Every `.rs` file under `dir`, recursively. A missing tree is an error: the check does not pass over it.
fn collect(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|error| format!("{}: {error}", dir.display()))?.path();
        if path.is_dir() {
            collect(&path, out)?;
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// Whether a line has `unsafe` as code: not inside a string or char literal, not in a comment, and as a whole word.
pub fn is_unsafe_site(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut block_depth = 0usize;

    while i < bytes.len() {
        if block_depth > 0 {
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                block_depth += 1;
                i += 2;
            } else if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
            return false;
        }
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string prefix `r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`:
        let prev_is_ident_or_quote =
            i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_' || bytes[i - 1] == b'\'');
        if !prev_is_ident_or_quote {
            let raw_start = if bytes[i] == b'r' {
                Some(i + 1)
            } else if i + 1 < bytes.len() && (bytes[i] == b'b' || bytes[i] == b'c') && bytes[i + 1] == b'r' {
                Some(i + 2)
            } else {
                None
            };
            if let Some(mut j) = raw_start {
                let mut hashes = 0usize;
                while j < bytes.len() && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'"' {
                    i = j + 1;
                    while i < bytes.len() {
                        if bytes[i] == b'"'
                            && i + 1 + hashes <= bytes.len()
                            && bytes[i + 1..i + 1 + hashes].iter().all(|&b| b == b'#')
                        {
                            i += 1 + hashes;
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
            }
        }
        // Normal string `"..."` (also covers `b"..."` / `c"..."` once `b`/`c` advances to `"`):
        if bytes[i] == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Character literal `'x'` / `'\''` or lifetime `'ident`:
        if bytes[i] == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut k = i + 3;
                while k < bytes.len() && bytes[k] != b'\'' && k - i <= 12 {
                    k += 1;
                }
                if k < bytes.len() && bytes[k] == b'\'' {
                    i = k + 1;
                    continue;
                }
            } else if let Some(ch) = line[i + 1..].chars().next() {
                let next_q = i + 1 + ch.len_utf8();
                if next_q < bytes.len() && bytes[next_q] == b'\'' {
                    i = next_q + 1;
                    continue;
                }
            }
            // Lifetime or unmatched `'`: consume `'` and optional `r#` + identifier so `'a`,
            // `'unsafe`, and Rust 2021/2024 raw lifetimes `'r#unsafe` are never read as bare `unsafe`.
            i += 1;
            if i + 2 <= bytes.len() && bytes[i] == b'r' && bytes[i + 1] == b'#' {
                i += 2;
            }
            while let Some(ch) = line[i..].chars().next() {
                if ch.is_alphanumeric() || ch == '_' {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            continue;
        }
        // Raw identifier `r#ident` is never the keyword `unsafe`:
        if i + 2 < bytes.len()
            && !prev_is_ident_or_quote
            && bytes[i] == b'r'
            && bytes[i + 1] == b'#'
            && line[i + 2..].chars().next().is_some_and(|ch| ch.is_alphabetic() || ch == '_')
        {
            i += 2;
            while let Some(ch) = line[i..].chars().next() {
                if ch.is_alphanumeric() || ch == '_' {
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            continue;
        }
        if let Some(ch) = line[i..].chars().next() {
            if ch.is_alphabetic() || ch == '_' {
                let start = i;
                i += ch.len_utf8();
                while let Some(next_ch) = line[i..].chars().next() {
                    if next_ch.is_alphanumeric() || next_ch == '_' {
                        i += next_ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if &line[start..i] == "unsafe" {
                    return true;
                }
            } else {
                i += ch.len_utf8();
            }
        } else {
            break;
        }
    }
    false
}

// ============================================================================
// Token-span-guided line & comment analysis (immune to string/lifetime smuggling)
// ============================================================================

#[derive(Debug, Clone)]
struct LineInfo<'a> {
    /// `true` iff this line begins in normal Rust code (not inside a multiline string literal or
    /// multiline `/* ... */` block comment).
    starts_in_code: bool,
    /// `true` iff this line begins in code and contains only whitespace + a `//` line comment.
    is_comment_only: bool,
    /// The `//...` comment slice on this line (if any, outside all strings and block comments).
    trailing_comment: Option<&'a str>,
}

/// Converts a 0-based `proc-macro2` character column on `line` into a byte offset.
fn char_col_to_byte(line: &str, col: usize) -> usize {
    line.char_indices().nth(col).map_or(line.len(), |(idx, _)| idx)
}

/// Returns `true` iff `pos` points at a `'/'` character in `lines` (identifying `proc-macro2`
/// synthetic `# [ doc = ... ]` / `# ! [ doc = ... ]` tokens desugared from `///`, `//!`, `/**`, `/*!`).
fn starts_at_slash(lines: &[&str], pos: proc_macro2::LineColumn) -> bool {
    let Some(line) = pos.line.checked_sub(1).and_then(|idx| lines.get(idx)).copied() else {
        return false;
    };
    let b = char_col_to_byte(line, pos.column);
    line.as_bytes().get(b) == Some(&b'/')
}

fn collect_leaf_spans(stream: TokenStream, lines: &[&str], out: &mut Vec<Span>) {
    for tt in stream {
        match tt {
            TokenTree::Punct(p) if matches!(p.as_char(), '#' | '!') && starts_at_slash(lines, p.span().start()) => {}
            TokenTree::Group(g)
                if g.delimiter() == proc_macro2::Delimiter::Bracket
                    && starts_at_slash(lines, g.span_open().start()) => {}
            TokenTree::Group(g) => {
                out.push(g.span_open());
                collect_leaf_spans(g.stream(), lines, out);
                out.push(g.span_close());
            }
            other => out.push(other.span()),
        }
    }
}

/// Builds 1-based `LineInfo` (index 0 unused) using `proc-macro2` leaf token spans so string/raw-
/// string/char literals and lifetimes are already tokenized by `rustc`'s lexer and only inter-token
/// gaps are scanned for `//` and `/* ... */` comments.
fn analyze_lines<'a>(lines: &[&'a str], stream: TokenStream) -> Vec<LineInfo<'a>> {
    let n = lines.len();
    let mut leaf_spans = Vec::new();
    collect_leaf_spans(stream, lines, &mut leaf_spans);

    // Track per-line token coverage: `(has_token, starts_inside_multiline_token, last_token_end_col)`.
    let mut has_token = vec![false; n + 1];
    let mut starts_in_lit = vec![false; n + 1];
    let mut last_end_col = vec![0usize; n + 1];

    for span in &leaf_spans {
        let s = span.start();
        let e = span.end();
        if s.line >= 1 && s.line <= n {
            has_token[s.line] = true;
            if s.line == e.line {
                last_end_col[s.line] = last_end_col[s.line].max(e.column);
            }
        }
        if e.line > s.line {
            for line_no in (s.line + 1)..=e.line.min(n) {
                starts_in_lit[line_no] = true;
                has_token[line_no] = true;
                if line_no == e.line {
                    last_end_col[line_no] = last_end_col[line_no].max(e.column);
                } else {
                    last_end_col[line_no] = lines[line_no - 1].chars().count();
                }
            }
        }
    }

    // Also record every token interval on each line so we scan ONLY inter-token gaps for `/*`/`*/`/`//`.
    let mut intervals: Vec<Vec<(usize, usize)>> = vec![Vec::new(); n + 1];
    for span in &leaf_spans {
        let s = span.start();
        let e = span.end();
        if s.line >= 1 && s.line <= n {
            let line = lines[s.line - 1];
            let sb = char_col_to_byte(line, s.column);
            let eb = if e.line == s.line { char_col_to_byte(line, e.column) } else { line.len() };
            intervals[s.line].push((sb, eb));
        }
        if e.line > s.line {
            for line_no in (s.line + 1)..=e.line.min(n) {
                let line = lines[line_no - 1];
                let eb = if line_no == e.line { char_col_to_byte(line, e.column) } else { line.len() };
                intervals[line_no].push((0, eb));
            }
        }
    }
    for list in &mut intervals {
        list.sort_unstable_by_key(|&(s, _)| s);
    }

    let mut result = Vec::with_capacity(n + 1);
    result.push(LineInfo { starts_in_code: false, is_comment_only: false, trailing_comment: None });

    let mut block_depth = 0usize;
    for line_no in 1..=n {
        let line = lines[line_no - 1];
        let starts_in_code = block_depth == 0 && !starts_in_lit[line_no];
        let trimmed = line.trim_start();
        if starts_in_code && trimmed.starts_with("///") && !trimmed.starts_with("////") {
            result.push(LineInfo { starts_in_code: true, is_comment_only: true, trailing_comment: Some(trimmed) });
            continue;
        }
        let mut trailing_comment: Option<&'a str> = None;
        let mut saw_block_comment = false;

        // Walk the non-token gaps on this line in byte order.
        let mut cursor = 0usize;
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        for &(ts, te) in &intervals[line_no] {
            if ts > cursor {
                gaps.push((cursor, ts));
            }
            cursor = cursor.max(te);
        }
        if cursor < line.len() {
            gaps.push((cursor, line.len()));
        }

        'gaps: for (gs, ge) in gaps {
            let bytes = line.as_bytes();
            let mut i = gs;
            while i < ge {
                if block_depth > 0 {
                    saw_block_comment = true;
                    if i + 1 < ge && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                        block_depth += 1;
                        i += 2;
                    } else if i + 1 < ge && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                        block_depth -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                    continue;
                }
                if i + 1 < ge && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                    // Any `//` after all tokens on this line is a real line comment.
                    trailing_comment = Some(&line[i..]);
                    break 'gaps;
                }
                if i + 1 < ge && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    saw_block_comment = true;
                    block_depth = 1;
                    i += 2;
                    continue;
                }
                i += 1;
            }
        }

        let is_comment_only = starts_in_code && !has_token[line_no] && !saw_block_comment && trailing_comment.is_some();
        result.push(LineInfo { starts_in_code, is_comment_only, trailing_comment });
    }

    result
}

// ============================================================================
// AST `unsafe` site collector (`syn::visit::Visit`)
// ============================================================================

#[derive(Debug, Clone)]
struct UnsafeSite {
    /// 1-based line of the `unsafe` keyword token.
    line: usize,
    /// 0-based character column of the `unsafe` keyword token.
    col: usize,
    /// 1-based line where the enclosing justifiable unit starts.
    unit_start_line: usize,
    /// Enclosing non-preceded delimited-list ancestor start lines (nearest-first), allowing
    /// justification either on an intermediate wrapper (`foo(a, // SAFETY:\n wrap(unsafe { *p }))`)
    /// or on the outer statement (`// SAFETY:\n let s = Foo { x: unsafe { *p } };`).
    outer_start_lines: Vec<usize>,
    /// `true` iff a different sibling unit or `{` / `;` / `,` preceded this unit on `unit_start_line`.
    preceded_on_start_line: bool,
    /// `true` ONLY for an `unsafe fn` / `unsafe extern fn` declaration (eligible for `/// # Safety` doc).
    is_unsafe_fn_decl: bool,
}

#[derive(Debug, Clone)]
struct UnitFrame {
    start_line: usize,
    preceded: bool,
    outer_start_lines: Vec<usize>,
}

#[derive(Debug, Clone)]
struct MacroUnitCtx {
    line_scoped: bool,
    /// `true` inside `(...)` or `[...]` expression/attribute groups, where a comma on `open_line`
    /// separates inline arguments of the enclosing statement (matching `visit_delimited_elem`),
    /// rather than separate top-level macro arms/items.
    in_expr_group: bool,
    /// Opening line of this delimiter group (so inner commas on `open_line` stay justifiable).
    open_line: usize,
    /// Enclosing unit start lines (nearest-first) inherited into inline `(...)`/`[...]`/single-line `{...}`
    /// groups so wrapped comments (e.g. stacked attributes or multi-line tuples in `macro_rules!`)
    /// behave consistently with AST visitors.
    outer_start_lines: Vec<usize>,
    /// Outer same-line comma inherited from an enclosing delimiter after its `open_line`
    /// (e.g. `1, foo(unsafe { *p })`), unconditionally marking `pos.line == inherited_comma_line` preceded.
    inherited_comma_line: Option<usize>,
    stmt_sep_line: Option<usize>,
    comma_sep_line: Option<usize>,
    saw_stmt_end: bool,
}

/// Scans a balanced `<...>` generic/turbofish span starting at `lt_idx` (which must be `'<'`),
/// returning the index of its matching `'>'` (ignoring `->`/`=>` and aborting on `;`).
fn find_matching_angle_end(tts: &[TokenTree], lt_idx: usize) -> Option<usize> {
    if !matches!(tts.get(lt_idx), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
        return None;
    }
    let mut depth = 1usize;
    let mut j = lt_idx + 1;
    while j < tts.len() {
        match &tts[j] {
            TokenTree::Punct(p) if p.as_char() == ';' => return None,
            TokenTree::Punct(p) if p.as_char() == '<' => depth += 1,
            TokenTree::Punct(p)
                if p.as_char() == '>'
                    && !matches!(
                        tts.get(j.saturating_sub(1)),
                        Some(TokenTree::Punct(prev)) if matches!(prev.as_char(), '-' | '=')
                    ) =>
            {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

/// Sanitizes `$ident` metavariables inside a token stream to `__apack_mv` so `syn` can validate
/// single-line generics (`Result<$T, ()>`, `::<$T, $U>`) and single-statement `if` branches.
fn sanitize_metavars_stream(stream: TokenStream) -> TokenStream {
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    let mut out = Vec::with_capacity(tts.len());
    let mut i = 0usize;
    while i < tts.len() {
        match &tts[i] {
            TokenTree::Punct(p) if p.as_char() == '$' => {
                if let Some(TokenTree::Ident(id)) = tts.get(i + 1) {
                    out.push(TokenTree::Ident(proc_macro2::Ident::new("__apack_mv", id.span())));
                    i += 2;
                    continue;
                }
                out.push(tts[i].clone());
            }
            TokenTree::Group(g) => {
                let mut ng = proc_macro2::Group::new(g.delimiter(), sanitize_metavars_stream(g.stream()));
                ng.set_span(g.span());
                out.push(TokenTree::Group(ng));
            }
            other => out.push(other.clone()),
        }
        i += 1;
    }
    out.into_iter().collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GenericPrefixKind {
    Turbofish,
    DeclHeader,
    BareType,
}

/// Classifies the prefix before `tts[lt_idx]` (`'<'`) so we can require disjoint follow tokens
/// after `'>'` (`a < b, c > unsafe { *$p }` can never masquerade as `Type<b, c>`).
fn classify_generic_prefix(tts: &[TokenTree], lt_idx: usize) -> Option<GenericPrefixKind> {
    if lt_idx >= 2
        && matches!(
            (&tts[lt_idx - 2], &tts[lt_idx - 1]),
            (TokenTree::Punct(a), TokenTree::Punct(b)) if a.as_char() == ':' && b.as_char() == ':'
        )
    {
        return Some(GenericPrefixKind::Turbofish);
    }
    let TokenTree::Ident(id) = lt_idx.checked_sub(1).and_then(|idx| tts.get(idx))? else {
        return None;
    };
    let is_decl_kw = |tt: Option<&TokenTree>| {
        matches!(
            tt,
            Some(TokenTree::Ident(kw))
                if matches!(kw.to_string().as_str(), "fn" | "struct" | "enum" | "union" | "trait" | "type" | "impl")
        )
    };
    let preceded_by_dollar = lt_idx >= 2 && matches!(&tts[lt_idx - 2], TokenTree::Punct(p) if p.as_char() == '$');
    if preceded_by_dollar {
        return is_decl_kw(lt_idx.checked_sub(3).and_then(|idx| tts.get(idx))).then_some(GenericPrefixKind::DeclHeader);
    }
    if is_decl_kw(lt_idx.checked_sub(2).and_then(|idx| tts.get(idx))) || id == "impl" {
        return Some(GenericPrefixKind::DeclHeader);
    }
    if matches!(
        id.to_string().as_str(),
        "if" | "else" | "while" | "for" | "match" | "return" | "break" | "yield" | "as" | "in" | "let"
    ) {
        return None;
    }
    Some(GenericPrefixKind::BareType)
}

/// Validates that the token immediately following `'>'` is compatible with `kind` and strictly
/// disjoint from a binary `>` / `>=` / `>>` comparison/shift RHS (`unsafe`, value ident, literal,
/// `(`, `{`, etc.) for bare type annotations (`Result<$T, ()> = ...`).
fn valid_token_after_generic_close(
    tts: &[TokenTree],
    gt_idx: usize,
    kind: GenericPrefixKind,
    cur_unit_is_decl: bool,
) -> bool {
    // Walk across any nested closing `>>...` run (`Outer<Inner<u32, ()>> = ...`) while rejecting
    // `>=` / `>>=` (`Spacing::Joint` immediately before `=`) and `c >> unsafe { *$p }`!
    let mut end_gt = gt_idx;
    while matches!(tts.get(end_gt + 1), Some(TokenTree::Punct(p)) if p.as_char() == '>') {
        end_gt += 1;
    }
    let gt_joint = matches!(
        tts.get(end_gt),
        Some(TokenTree::Punct(p)) if p.spacing() == proc_macro2::Spacing::Joint
    );
    let next = tts.get(end_gt + 1);
    let next2 = tts.get(end_gt + 2);
    if gt_joint && matches!(next, Some(TokenTree::Punct(p)) if p.as_char() == '=') {
        return false;
    }
    let is_arrow = matches!(
        (next, next2),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == '-' && b.as_char() == '>'
    );
    let is_path_sep = matches!(
        (next, next2),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':'
    );
    match kind {
        GenericPrefixKind::Turbofish => match next {
            None => true,
            Some(TokenTree::Group(g)) => {
                matches!(g.delimiter(), proc_macro2::Delimiter::Parenthesis | proc_macro2::Delimiter::Brace)
            }
            Some(TokenTree::Punct(p)) => {
                matches!(p.as_char(), '=' | ',' | ';' | '+' | '.' | '?') || is_arrow || is_path_sep
            }
            Some(TokenTree::Ident(id)) => matches!(id.to_string().as_str(), "where" | "for" | "as"),
            _ => false,
        },
        GenericPrefixKind::DeclHeader => match next {
            None => true,
            Some(TokenTree::Group(g)) => {
                matches!(g.delimiter(), proc_macro2::Delimiter::Parenthesis | proc_macro2::Delimiter::Brace)
            }
            Some(TokenTree::Punct(p)) => matches!(p.as_char(), '=' | ',' | ';') || is_arrow,
            Some(TokenTree::Ident(id)) => matches!(id.to_string().as_str(), "where" | "for"),
            _ => false,
        },
        GenericPrefixKind::BareType => match next {
            None => true,
            Some(TokenTree::Group(g)) if cur_unit_is_decl => g.delimiter() == proc_macro2::Delimiter::Brace,
            Some(TokenTree::Punct(p)) => matches!(p.as_char(), '=' | ',' | ';' | '+') || is_arrow,
            Some(TokenTree::Ident(id)) => id == "where" || (cur_unit_is_decl && id == "for"),
            _ => false,
        },
    }
}

/// Returns the closing `'>'` index when `tts[lt_idx..]` is a single-line generic/turbofish
/// argument list (`<u32, ()>`, `<$T, ()>`, `::<$T, $U>`, `<T, U>`, `<u32, unsafe extern "C" fn()>`)
/// whose prefix and follow token are strictly disjoint from binary comparisons (`a < b, c >= unsafe`,
/// `a < b, c >> unsafe`).
fn single_line_generic_args_end(tts: &[TokenTree], lt_idx: usize, cur_unit_is_decl: bool) -> Option<usize> {
    let kind = classify_generic_prefix(tts, lt_idx)?;
    let gt_idx = find_matching_angle_end(tts, lt_idx)?;
    if tts[gt_idx].span().end().line != tts[lt_idx].span().start().line {
        return None;
    }
    if !valid_token_after_generic_close(tts, gt_idx, kind, cur_unit_is_decl) {
        return None;
    }
    if tts[lt_idx + 1..gt_idx]
        .iter()
        .any(|tt| matches!(tt, TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace))
    {
        return None;
    }
    let slice_stream: TokenStream = tts[lt_idx..=gt_idx].iter().cloned().collect();
    let sanitized = sanitize_metavars_stream(slice_stream);
    if syn::parse2::<syn::AngleBracketedGenericArguments>(sanitized.clone()).is_ok()
        || syn::parse2::<syn::Generics>(sanitized).is_ok()
    {
        return Some(gt_idx);
    }
    None
}

/// Returns `true` if a `{ ... }` token stream represents a single expression statement (mirroring
/// AST `single_line_inline_else`'s `matches!(stmts, [Stmt::Expr(_, _)])`), rejecting both
/// semicolon-separated (`{ safe1(); safe2(); }`) and block-separated (`{ { safe1() } safe2() }`)
/// multi-statement bodies.
fn block_is_single_expr_stmt(stream: TokenStream) -> bool {
    let sanitized = sanitize_metavars_stream(stream.clone());
    if let Ok(stmts) = syn::parse::Parser::parse2(syn::Block::parse_within, sanitized) {
        return matches!(stmts.as_slice(), [Stmt::Expr(_, _)]);
    }
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    let mut saw_stmt_end = false;
    for (idx, tt) in tts.iter().enumerate() {
        if saw_stmt_end {
            return false;
        }
        match tt {
            TokenTree::Punct(p) if p.as_char() == ';' => saw_stmt_end = true,
            TokenTree::Group(g)
                if g.delimiter() == proc_macro2::Delimiter::Brace
                    && !(idx > 0 && matches!(&tts[idx - 1], TokenTree::Ident(id) if id == "unsafe")) =>
            {
                saw_stmt_end = true;
            }
            _ => {}
        }
    }
    true
}

struct SafetyCollector<'a> {
    lines: &'a [&'a str],
    line_info: &'a [LineInfo<'a>],
    rel_path: &'a Path,
    inline_mod_dirs: Vec<Vec<String>>,
    /// First non-whitespace `(line, col)` of every leaf token, used to determine if ANY token
    /// precedes a unit on its own `start_line` (e.g. `safe(); unsafe {}`, `fn f() { unsafe {} }`,
    /// `x: Foo<Bar, y: Bar> Foo && unsafe {}`, `true => safe(), false => unsafe {}`).
    first_token_col_on_line: HashMap<usize, usize>,
    unit_stack: Vec<UnitFrame>,
    seen_sites: HashSet<(usize, usize)>,
    sites: Vec<UnsafeSite>,
    include_lines: Vec<usize>,
    path_violations: Vec<(usize, String)>,
    checked_path_positions: HashSet<(usize, usize)>,
    macro_depth: usize,
}

impl<'a> SafetyCollector<'a> {
    fn new(stream: TokenStream, lines: &'a [&'a str], line_info: &'a [LineInfo<'a>], rel_path: &'a Path) -> Self {
        let mut leaf_spans = Vec::new();
        collect_leaf_spans(stream, lines, &mut leaf_spans);
        let mut first_token_col_on_line = HashMap::new();
        for span in leaf_spans {
            let s = span.start();
            if line_info.get(s.line).is_some_and(|l| l.is_comment_only) {
                continue;
            }
            first_token_col_on_line
                .entry(s.line)
                .and_modify(|c: &mut usize| *c = (*c).min(s.column))
                .or_insert(s.column);
        }
        Self {
            lines,
            line_info,
            rel_path,
            inline_mod_dirs: Vec::new(),
            first_token_col_on_line,
            unit_stack: Vec::new(),
            seen_sites: HashSet::new(),
            sites: Vec::new(),
            include_lines: Vec::new(),
            path_violations: Vec::new(),
            checked_path_positions: HashSet::new(),
            macro_depth: 0,
        }
    }

    fn current_mod_base_dirs(&self) -> Vec<String> {
        if let Some(dirs) = self.inline_mod_dirs.last() {
            dirs.clone()
        } else {
            vec![repo_rel_parent_dir(self.rel_path)]
        }
    }

    fn preceded_on_line(&self, start_line: usize, start_col: usize) -> bool {
        self.first_token_col_on_line.get(&start_line).is_some_and(|&first_col| first_col < start_col)
    }

    fn earliest_unit_start(&self, span: Span, attrs: &[Attribute]) -> proc_macro2::LineColumn {
        let mut start = span.start();
        for attr in attrs {
            let a = attr.span().start();
            // Skip `///` and `/** ... */` doc comments (which start with `'/'`), while keeping
            // real `#[doc(hidden)]`, `#[doc = "..."]`, and `#[cfg(...)]` attributes (`'#'`).
            if starts_at_slash(self.lines, a) {
                continue;
            }
            if self.line_info.get(a.line).is_some_and(|l| l.is_comment_only) {
                continue;
            }
            if (a.line, a.column) < (start.line, start.column) {
                start = a;
            }
        }
        start
    }

    fn push_unit(&mut self, span: Span, attrs: &[Attribute]) {
        let start = self.earliest_unit_start(span, attrs);
        let preceded = self.preceded_on_line(start.line, start.column);
        self.unit_stack.push(UnitFrame { start_line: start.line, preceded, outer_start_lines: Vec::new() });
    }

    fn pop_unit(&mut self) {
        self.unit_stack.pop();
    }

    fn push_site(&mut self, site: UnsafeSite) {
        if self.seen_sites.insert((site.line, site.col)) {
            self.sites.push(site);
        }
    }

    fn record_site(&mut self, unsafe_span: Span, is_unsafe_fn_decl: bool) {
        let start = unsafe_span.start();
        let frame = self.unit_stack.last().cloned().unwrap_or(UnitFrame {
            start_line: start.line,
            preceded: self.preceded_on_line(start.line, start.column),
            outer_start_lines: Vec::new(),
        });
        self.push_site(UnsafeSite {
            line: start.line,
            col: start.column,
            unit_start_line: frame.start_line,
            outer_start_lines: frame.outer_start_lines,
            preceded_on_start_line: frame.preceded,
            is_unsafe_fn_decl,
        });
    }

    fn scan_macro_tokens(&mut self, tokens: TokenStream, mut ctx: MacroUnitCtx) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0usize;
        let mut cur_unit_start: Option<usize> = None;
        let mut cur_unit_preceded = false;
        let mut cur_unit_in_decl_head = true;
        let mut cur_unit_is_decl = false;
        let mut single_line_generic_end: Option<usize> = None;
        while i < tts.len() {
            if single_line_generic_end.is_some_and(|end| i > end) {
                single_line_generic_end = None;
            }
            // Track the start line and same-line precedence of the current macro unit (ignoring doc/comment tokens).
            let tok_start = tts[i].span().start();
            let is_doc_tok = starts_at_slash(self.lines, tok_start)
                || self.line_info.get(tok_start.line).is_some_and(|l| l.is_comment_only);
            if cur_unit_start.is_none() && !is_doc_tok {
                let is_sep = matches!(&tts[i], TokenTree::Punct(p) if matches!(p.as_char(), ';' | ','));
                if !is_sep {
                    cur_unit_start = Some(tok_start.line);
                    cur_unit_preceded = ctx.stmt_sep_line == Some(tok_start.line)
                        || ctx.inherited_comma_line == Some(tok_start.line)
                        || (ctx.comma_sep_line == Some(tok_start.line)
                            && (!ctx.in_expr_group || tok_start.line > ctx.open_line));
                }
            }
            match &tts[i] {
                TokenTree::Ident(id) if id == "unsafe" => {
                    let pos = id.span().start();
                    let is_fn_decl = is_macro_unsafe_fn_decl(&tts, i);
                    let same_line_stmt = ctx.stmt_sep_line == Some(pos.line);
                    let same_line_comma = ctx.comma_sep_line == Some(pos.line);
                    let same_line_comma_strict = same_line_comma && (!ctx.in_expr_group || pos.line > ctx.open_line);
                    let inherited_comma = ctx.inherited_comma_line == Some(pos.line);
                    if ctx.line_scoped || ctx.saw_stmt_end {
                        let preceded = same_line_stmt || same_line_comma_strict || inherited_comma || cur_unit_preceded;
                        let unit_start_line = if preceded { pos.line } else { cur_unit_start.unwrap_or(pos.line) };
                        let outer_start_lines = if preceded {
                            Vec::new()
                        } else {
                            ctx.outer_start_lines.iter().copied().filter(|&l| l != unit_start_line).collect()
                        };
                        self.push_site(UnsafeSite {
                            line: pos.line,
                            col: pos.column,
                            unit_start_line,
                            outer_start_lines,
                            preceded_on_start_line: preceded,
                            is_unsafe_fn_decl: is_fn_decl,
                        });
                    } else if same_line_stmt || inherited_comma || (pos.line > ctx.open_line && same_line_comma) {
                        self.push_site(UnsafeSite {
                            line: pos.line,
                            col: pos.column,
                            unit_start_line: pos.line,
                            outer_start_lines: Vec::new(),
                            preceded_on_start_line: true,
                            is_unsafe_fn_decl: is_fn_decl,
                        });
                    } else {
                        self.record_site(id.span(), is_fn_decl);
                    }
                }
                TokenTree::Ident(id) => {
                    if cur_unit_in_decl_head {
                        let after_dollar = i > 0 && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '$');
                        if !after_dollar {
                            let raw = id.to_string();
                            if matches!(raw.as_str(), "fn" | "trait" | "impl" | "mod" | "extern") {
                                cur_unit_is_decl = true;
                                cur_unit_in_decl_head = false;
                            } else if !matches!(raw.as_str(), "pub" | "async" | "const" | "default" | "auto") {
                                // `let cb: fn() = ...` / `type T = ...` leaves declaration-header mode
                                // immediately so type-position `fn()` never poisons `cur_unit_is_decl`.
                                cur_unit_in_decl_head = false;
                            }
                        }
                    }
                }
                TokenTree::Punct(p) if p.as_char() == '<' => {
                    if single_line_generic_end.is_none()
                        && let Some(gt_idx) = single_line_generic_args_end(&tts, i, cur_unit_is_decl)
                    {
                        single_line_generic_end = Some(gt_idx);
                    }
                }
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    ctx.stmt_sep_line = Some(p.span().end().line);
                    ctx.saw_stmt_end = true;
                    ctx.outer_start_lines.clear();
                    cur_unit_start = None;
                    cur_unit_preceded = false;
                    cur_unit_in_decl_head = true;
                    cur_unit_is_decl = false;
                    single_line_generic_end = None;
                }
                TokenTree::Punct(p) if p.as_char() == ',' && single_line_generic_end.is_none() => {
                    ctx.comma_sep_line = Some(p.span().end().line);
                    cur_unit_start = None;
                    cur_unit_preceded = false;
                    // Do NOT set `cur_unit_in_decl_head = true` or clear `cur_unit_is_decl` on `,`:
                    // - `fn f<T, U>() where T: Copy, U: Copy { ... }` keeps `cur_unit_is_decl = true`,
                    // - `type Bar = Foo<u8, fn(), { unsafe { *$p } }>;` keeps `cur_unit_in_decl_head = false`
                    //   so `fn()` after a comma cannot poison a subsequent const-generic block.
                }
                TokenTree::Group(g) => {
                    let is_unsafe_block = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(id) if id == "unsafe");
                    let is_arm_rhs = i >= 2
                        && matches!(
                            (&tts[i - 2], &tts[i - 1]),
                            (TokenTree::Punct(eq), TokenTree::Punct(gt)) if eq.as_char() == '=' && gt.as_char() == '>'
                        );
                    let g_open_line = g.span_open().start().line;
                    let g_close_line = g.span_close().end().line;
                    let is_brace = matches!(g.delimiter(), proc_macro2::Delimiter::Brace);
                    // Preserve `cur_unit_in_decl_head` across `#[...]` attributes and `pub(...)` vis.
                    let is_attr_or_pub_vis = matches!(g.delimiter(), proc_macro2::Delimiter::Bracket)
                        && i > 0
                        && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '#')
                        || matches!(g.delimiter(), proc_macro2::Delimiter::Parenthesis)
                            && i > 0
                            && matches!(&tts[i - 1], TokenTree::Ident(id) if id == "pub");
                    if !is_attr_or_pub_vis {
                        cur_unit_in_decl_head = false;
                    }

                    // Parse-first for braced macro item/block bodies (e.g. `cfg_if!` branches) so
                    // `#[inline]`, `/// # Safety`, multi-line `let`, and `{ safe() } *unsafe` are
                    // handled by `SafetyCollector`'s full `syn` AST visitor with zero heuristic drift.
                    let mut parsed_via_ast = false;
                    if is_brace && !is_unsafe_block && (!is_arm_rhs || g_close_line > g_open_line) {
                        if let Ok(file) = syn::parse2::<syn::File>(g.stream()) {
                            self.visit_file(&file);
                            parsed_via_ast = true;
                        } else if g_close_line > g_open_line
                            && let Ok(block) = syn::parse2::<syn::Block>(TokenStream::from(tts[i].clone()))
                        {
                            self.visit_block(&block);
                            parsed_via_ast = true;
                        }
                    }
                    if !parsed_via_ast {
                        let is_strict_brace = is_brace
                            && !is_unsafe_block
                            && !is_arm_rhs
                            && (g_close_line > g_open_line || cur_unit_is_decl);
                        let is_multiline_arm_block = is_brace && is_arm_rhs && g_close_line > g_open_line;
                        let inner_scoped =
                            ctx.line_scoped || ctx.saw_stmt_end || (is_brace && g_close_line > g_open_line);
                        let child_stmt_sep = if is_strict_brace {
                            Some(g_open_line)
                        } else {
                            ctx.stmt_sep_line.filter(|&l| l == g_open_line)
                        };
                        let child_inherited_comma =
                            ctx.inherited_comma_line.filter(|&l| l == g_open_line).or_else(|| {
                                ctx.comma_sep_line
                                    .filter(|&l| l == g_open_line && (!ctx.in_expr_group || l > ctx.open_line))
                            });
                        let child_in_expr_group = !is_brace || (!is_strict_brace && !is_arm_rhs);
                        let mut child_outer = Vec::new();
                        // Never inherit outer `// SAFETY:` into strict/declaration blocks or
                        // multi-line `=> { ... }` arm bodies (matching AST `visit_block`).
                        if !is_strict_brace && !is_multiline_arm_block && !cur_unit_preceded {
                            if let Some(ul) = cur_unit_start {
                                child_outer.push(ul);
                            }
                            for &ol in &ctx.outer_start_lines {
                                if !child_outer.contains(&ol) {
                                    child_outer.push(ol);
                                }
                            }
                        }
                        self.scan_macro_tokens(
                            g.stream(),
                            MacroUnitCtx {
                                line_scoped: inner_scoped,
                                in_expr_group: child_in_expr_group,
                                open_line: g_open_line,
                                outer_start_lines: child_outer,
                                inherited_comma_line: child_inherited_comma,
                                stmt_sep_line: child_stmt_sep,
                                comma_sep_line: None,
                                saw_stmt_end: false,
                            },
                        );
                    }
                    // Treat a closing `}` as an expression (not a statement terminator) ONLY when
                    // immediately followed by an unambiguous expression separator/continuation
                    // (`,`, `.`, `?`, `as`, or single-line inline `else { ... }` after a single-stmt
                    // then-branch — never multi-stmt `{ a(); b(); } else`, multi-line `else`, or `else if`).
                    let followed_by_expr_cont = match tts.get(i + 1) {
                        Some(TokenTree::Punct(np)) => matches!(np.as_char(), ',' | '.' | '?'),
                        Some(TokenTree::Ident(nid)) if nid == "as" => true,
                        Some(TokenTree::Ident(nid)) if nid == "else" => {
                            g_close_line == g_open_line
                                && nid.span().start().line == g_close_line
                                && !matches!(tts.get(i + 2), Some(TokenTree::Ident(n)) if n == "if")
                                && block_is_single_expr_stmt(g.stream())
                        }
                        _ => false,
                    };
                    // `rustfmt`-formatted multi-line `} else if ... {` / `} else {` starts a fresh
                    // unit on `g_close_line` (consistent with AST `Expr::If`), clearing any outer
                    // `outer_start_lines` so `} else if` cannot steal the arm's or `if`'s comment.
                    let followed_by_multiline_else = is_brace
                        && !is_unsafe_block
                        && g_close_line > g_open_line
                        && matches!(tts.get(i + 1), Some(TokenTree::Ident(nid)) if nid == "else")
                        && tts[i + 1].span().start().line == g_close_line;
                    if followed_by_multiline_else {
                        ctx.saw_stmt_end = true;
                        ctx.outer_start_lines.clear();
                        cur_unit_start = Some(g_close_line);
                        cur_unit_preceded = self.preceded_on_line(g_close_line, g.span_close().start().column);
                        cur_unit_in_decl_head = false;
                        cur_unit_is_decl = false;
                    } else if is_brace && !is_unsafe_block && !followed_by_expr_cont {
                        ctx.stmt_sep_line = Some(g_close_line);
                        ctx.saw_stmt_end = true;
                        ctx.outer_start_lines.clear();
                        cur_unit_start = None;
                        cur_unit_preceded = false;
                        cur_unit_in_decl_head = true;
                        cur_unit_is_decl = false;
                    }
                }
                _ => {
                    if !matches!(&tts[i], TokenTree::Punct(p) if matches!(p.as_char(), '#' | '$')) {
                        cur_unit_in_decl_head = false;
                    }
                }
            }
            i += 1;
        }
    }

    fn scan_verbatim_tokens(&mut self, tokens: TokenStream, push_unit_frame: bool) {
        self.macro_depth += 1;
        self.scan_verbatim_tokens_inner(tokens, push_unit_frame);
        self.macro_depth -= 1;
    }

    fn scan_verbatim_tokens_inner(&mut self, tokens: TokenStream, push_unit_frame: bool) {
        if push_unit_frame {
            let mut leaf_spans = Vec::new();
            collect_leaf_spans(tokens.clone(), self.lines, &mut leaf_spans);
            let first = leaf_spans
                .into_iter()
                .map(|s| s.start())
                .filter(|lc| !self.line_info.get(lc.line).is_some_and(|l| l.is_comment_only))
                .min_by_key(|lc| (lc.line, lc.column));
            if let Some(start) = first {
                let preceded = self.preceded_on_line(start.line, start.column);
                self.unit_stack.push(UnitFrame { start_line: start.line, preceded, outer_start_lines: Vec::new() });
                self.scan_macro_tokens(
                    tokens,
                    MacroUnitCtx {
                        line_scoped: false,
                        in_expr_group: false,
                        open_line: start.line,
                        outer_start_lines: Vec::new(),
                        inherited_comma_line: None,
                        stmt_sep_line: None,
                        comma_sep_line: None,
                        saw_stmt_end: false,
                    },
                );
                self.pop_unit();
                return;
            }
        }
        self.scan_macro_tokens(
            tokens,
            MacroUnitCtx {
                line_scoped: false,
                in_expr_group: false,
                open_line: 0,
                outer_start_lines: Vec::new(),
                inherited_comma_line: None,
                stmt_sep_line: None,
                comma_sep_line: None,
                saw_stmt_end: false,
            },
        );
    }

    fn visit_macro_inner(&mut self, mac: &syn::Macro) {
        let last_name = mac.path.segments.last().map(|s| {
            let s = s.ident.to_string();
            s.strip_prefix("r#").unwrap_or(&s).to_owned()
        });
        if last_name.as_deref() == Some("include") {
            self.include_lines.push(mac.path.span().start().line);
        }
        let is_macro_rules = last_name.as_deref() == Some("macro_rules");
        if !is_macro_rules
            && let Some(line) = find_token_split_include_bang(mac.tokens.clone())
            && !self.include_lines.contains(&line)
        {
            self.include_lines.push(line);
        }
        let is_braced = matches!(mac.delimiter, syn::MacroDelimiter::Brace(_));
        let open_line = mac.delimiter.span().open().start().line;
        let close_line = mac.delimiter.span().close().end().line;
        if !is_macro_rules {
            // Parse-first for standard Rust macro bodies (`thread_local! { ... }`, `assert_eq!(...)`,
            // `vec![...]`, `dbg!(...)`, etc.) so struct literals, inline `if`/`match`, turbofish,
            // and wrapped arguments use `SafetyCollector`'s full `syn` AST visitor directly.
            if is_braced
                && close_line > open_line
                && let Ok(file) = syn::parse2::<syn::File>(mac.tokens.clone())
            {
                self.visit_file(&file);
                visit::visit_macro(self, mac);
                return;
            }
            if !is_braced
                && let Ok(exprs) = syn::parse::Parser::parse2(
                    syn::punctuated::Punctuated::<Expr, syn::Token![,]>::parse_terminated,
                    mac.tokens.clone(),
                )
            {
                self.visit_sibling_exprs(open_line, exprs.iter());
                visit::visit_macro(self, mac);
                return;
            }
        }
        let line_scoped = is_braced || is_macro_rules;
        self.scan_macro_tokens(
            mac.tokens.clone(),
            MacroUnitCtx {
                line_scoped,
                in_expr_group: !line_scoped,
                open_line,
                outer_start_lines: Vec::new(),
                inherited_comma_line: None,
                stmt_sep_line: None,
                comma_sep_line: None,
                saw_stmt_end: false,
            },
        );
        visit::visit_macro(self, mac);
    }

    fn attr_unit_frame(&self, attr: &Attribute) -> UnitFrame {
        let attr_start = attr.span().start();
        if matches!(attr.style, syn::AttrStyle::Inner(_)) {
            return UnitFrame {
                start_line: attr_start.line,
                preceded: self.preceded_on_line(attr_start.line, attr_start.column),
                outer_start_lines: Vec::new(),
            };
        }
        self.unit_stack.last().cloned().unwrap_or(UnitFrame {
            start_line: attr_start.line,
            preceded: self.preceded_on_line(attr_start.line, attr_start.column),
            outer_start_lines: Vec::new(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn scan_attr_tokens_inner(
        &mut self,
        tokens: TokenStream,
        frame: &UnitFrame,
        open_line: usize,
        inherited_comma_line: Option<usize>,
        inherited_stmt_line: Option<usize>,
        isolated: bool,
        is_cfg_attr_list: bool,
    ) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut comma_sep_line: Option<usize> = None;
        let mut stmt_sep_line: Option<usize> = inherited_stmt_line;
        let mut saw_stmt_end = isolated;
        let mut commas_seen = 0usize;
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) if id == "unsafe" => {
                    let pos = id.span().start();
                    let same_line_sibling = inherited_comma_line == Some(pos.line)
                        || (pos.line > open_line && comma_sep_line == Some(pos.line));
                    let same_line_stmt = stmt_sep_line == Some(pos.line);
                    let isolated_here = same_line_sibling || same_line_stmt || saw_stmt_end;
                    if isolated_here {
                        self.push_site(UnsafeSite {
                            line: pos.line,
                            col: pos.column,
                            unit_start_line: pos.line,
                            outer_start_lines: Vec::new(),
                            preceded_on_start_line: same_line_sibling || same_line_stmt,
                            is_unsafe_fn_decl: false,
                        });
                    } else if pos.line > open_line {
                        let mut outer = Vec::new();
                        if !frame.preceded && frame.start_line != pos.line {
                            outer.push(frame.start_line);
                        }
                        for &ol in &frame.outer_start_lines {
                            if ol != pos.line && !outer.contains(&ol) {
                                outer.push(ol);
                            }
                        }
                        // On a continuation line (`pos.line > open_line`) with neither a same-line
                        // sibling comma nor a same-line `;`/block separator (`isolated_here` was
                        // false above), `unsafe` starts/belongs to this line's own attribute/expr
                        // (e.g. `let x = unsafe { *p };`, `my_attr = unsafe { *p }`, or
                        // `unix, unsafe(no_mangle)`), so it is NOT preceded by a sibling.
                        self.push_site(UnsafeSite {
                            line: pos.line,
                            col: pos.column,
                            unit_start_line: pos.line,
                            outer_start_lines: outer,
                            preceded_on_start_line: false,
                            is_unsafe_fn_decl: false,
                        });
                    } else {
                        self.push_site(UnsafeSite {
                            line: pos.line,
                            col: pos.column,
                            unit_start_line: frame.start_line,
                            outer_start_lines: frame.outer_start_lines.clone(),
                            preceded_on_start_line: frame.preceded,
                            is_unsafe_fn_decl: false,
                        });
                    }
                }
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    stmt_sep_line = Some(p.span().end().line);
                    saw_stmt_end = true;
                }
                TokenTree::Punct(p) if p.as_char() == ',' => {
                    commas_seen += 1;
                    // In `cfg_attr(pred, attr1, attr2, ...)`, the 1st comma separates the predicate
                    // from `attr1` (not two sibling attributes); 2nd+ commas separate sibling attrs.
                    if !is_cfg_attr_list || commas_seen >= 2 {
                        comma_sep_line = Some(p.span().end().line);
                    }
                }
                TokenTree::Group(g) => {
                    let g_open = g.span_open().start().line;
                    let g_close = g.span_close().end().line;
                    let is_brace = matches!(g.delimiter(), proc_macro2::Delimiter::Brace);
                    let is_unsafe_block = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(id) if id == "unsafe");
                    let child_inherited_comma = inherited_comma_line
                        .filter(|&l| l == g_open)
                        .or_else(|| comma_sep_line.filter(|&l| l == g_open && l > open_line));
                    // Inside a non-`unsafe` `{ ... }` block in an attribute (multi-line or preceded
                    // on `g_open` like `my_attr(fn safe() { unsafe { boom() } })`), mark `g_open` as
                    // a statement boundary so `unsafe` on `g_open` cannot steal comments above `fn safe()`.
                    let brace_opens_stmt = is_brace
                        && !is_unsafe_block
                        && (g_close > g_open
                            || saw_stmt_end
                            || self.preceded_on_line(g_open, g.span_open().start().column));
                    let child_inherited_stmt =
                        if brace_opens_stmt { Some(g_open) } else { stmt_sep_line.filter(|&l| l == g_open) };
                    let child_is_cfg_attr = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(id) if id == "cfg_attr");
                    let child_isolated = saw_stmt_end || (is_brace && !is_unsafe_block && g_close > g_open);
                    let child_frame = if child_is_cfg_attr && !child_isolated {
                        let cfg_pos = tts[i - 1].span().start();
                        let cfg_preceded = self.preceded_on_line(cfg_pos.line, cfg_pos.column);
                        let mut outer = Vec::new();
                        if !frame.preceded {
                            outer.push(frame.start_line);
                            outer.extend(frame.outer_start_lines.iter().copied());
                        }
                        if !cfg_preceded && cfg_pos.line != frame.start_line {
                            UnitFrame { start_line: cfg_pos.line, preceded: false, outer_start_lines: outer }
                        } else {
                            UnitFrame {
                                start_line: frame.start_line,
                                preceded: frame.preceded,
                                outer_start_lines: frame.outer_start_lines.clone(),
                            }
                        }
                    } else {
                        frame.clone()
                    };
                    self.scan_attr_tokens_inner(
                        g.stream(),
                        &child_frame,
                        g_open,
                        child_inherited_comma,
                        child_inherited_stmt,
                        child_isolated,
                        child_is_cfg_attr,
                    );
                    if is_brace && !is_unsafe_block {
                        stmt_sep_line = Some(g_close);
                        saw_stmt_end = true;
                    }
                }
                _ => {}
            }
        }
    }

    fn scan_attr_tokens(&mut self, attr: &Attribute, tokens: TokenStream) {
        let frame = self.attr_unit_frame(attr);
        let attr_open_line = attr.span().start().line;
        let is_cfg_attr = attr.path().segments.last().is_some_and(|s| s.ident == "cfg_attr");
        self.scan_attr_tokens_inner(tokens, &frame, attr_open_line, None, None, false, is_cfg_attr);
    }

    /// Unified 3-case handler for every comma-separated / delimited list element in Rust:
    /// 1. Same-line 2nd+ sibling after `open_line` -> strict `preceded: true` (blocks comment theft).
    /// 2. Multi-line standalone element (`start_line > open_line`) -> pushes element's own start line
    ///    (with optional `outer_start_lines` fallback when `allow_outer_fallback` is true).
    /// 3. Single-line element (`start_line == open_line`) -> inherits enclosing `UnitFrame`.
    #[allow(clippy::too_many_arguments)]
    fn visit_delimited_elem(
        &mut self,
        open_line: usize,
        idx: usize,
        code_span: Span,
        attrs: &[Attribute],
        prev_end_line: Option<usize>,
        allow_outer_fallback: bool,
        visit_fn: impl FnOnce(&mut Self),
    ) {
        let start = self.earliest_unit_start(code_span, attrs);
        let same_line_sibling = idx > 0 && start.line > open_line && prev_end_line == Some(start.line);
        if same_line_sibling {
            self.unit_stack.push(UnitFrame { start_line: start.line, preceded: true, outer_start_lines: Vec::new() });
            visit_fn(self);
            self.pop_unit();
        } else if start.line > open_line {
            let mut outer_start_lines = Vec::new();
            if allow_outer_fallback
                && let Some(parent) = self.unit_stack.last()
                && !parent.preceded
            {
                if parent.start_line != start.line {
                    outer_start_lines.push(parent.start_line);
                }
                outer_start_lines.extend(parent.outer_start_lines.iter().copied());
            }
            self.unit_stack.push(UnitFrame {
                start_line: start.line,
                preceded: self.preceded_on_line(start.line, start.column),
                outer_start_lines,
            });
            visit_fn(self);
            self.pop_unit();
        } else {
            visit_fn(self);
        }
    }

    fn visit_sibling_exprs<'ast, I>(&mut self, open_line: usize, items: I)
    where
        I: IntoIterator<Item = &'ast Expr>,
    {
        let mut prev_end_line: Option<usize> = None;
        for (idx, item) in items.into_iter().enumerate() {
            self.visit_delimited_elem(open_line, idx, item.span(), expr_attrs(item), prev_end_line, true, |this| {
                this.visit_expr(item);
            });
            prev_end_line = Some(item.span().end().line);
        }
    }
}

impl<'ast> Visit<'ast> for SafetyCollector<'_> {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if let syn::Meta::List(ml) = &attr.meta {
            if attr.path().is_ident("unsafe") {
                let frame = self.attr_unit_frame(attr);
                let path_pos = attr.path().span().start();
                self.push_site(UnsafeSite {
                    line: path_pos.line,
                    col: path_pos.column,
                    unit_start_line: frame.start_line,
                    outer_start_lines: frame.outer_start_lines,
                    preceded_on_start_line: frame.preceded,
                    is_unsafe_fn_decl: false,
                });
            } else {
                self.scan_attr_tokens(attr, ml.tokens.clone());
            }
        }
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.macro_depth += 1;
        self.visit_macro_inner(mac);
        self.macro_depth -= 1;
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if let Item::Verbatim(tokens) = item {
            self.scan_verbatim_tokens(tokens.clone(), true);
            return;
        }
        let attrs = item_attrs(item);
        self.push_unit(item_code_span(item), attrs);
        match item {
            Item::Fn(f) => {
                if let Some(u) = f.sig.unsafety {
                    self.record_site(u.span(), true);
                }
            }
            Item::Impl(i) => {
                if let Some(u) = i.unsafety {
                    self.record_site(u.span(), false);
                }
            }
            Item::Trait(t) => {
                if let Some(u) = t.unsafety {
                    self.record_site(u.span(), false);
                }
            }
            Item::ForeignMod(fm) => {
                if let Some(u) = fm.unsafety {
                    self.record_site(u.span(), false);
                }
            }
            Item::Mod(m) => {
                if let Some(u) = m.unsafety {
                    self.record_site(u.span(), false);
                }
                if self.macro_depth > 0 {
                    // `#[path]` attributes inside macro/verbatim tokens may be re-emitted at a
                    // shallower expansion site (e.g. via `macro_rules!` or macro-generating macros).
                    // Leave them out of `checked_path_positions` so `collect_raw_path_violations`
                    // enforces strict expansion-site-agnostic rules while still visiting the body
                    // for `unsafe` sites.
                    visit::visit_item(self, item);
                    self.pop_unit();
                    return;
                }
                let mut found_paths = Vec::new();
                for attr in &m.attrs {
                    extract_path_attrs_from_attr(attr, &mut found_paths);
                }
                for p in &found_paths {
                    self.checked_path_positions.insert((p.line, p.col));
                }
                let base_dirs = self.current_mod_base_dirs();
                if m.content.is_none() {
                    for found in found_paths {
                        match found.value {
                            None => self.path_violations.push((
                                found.line,
                                String::from(
                                    "non-literal `#[path]` attribute on external `mod` cannot be verified inside ROOTS",
                                ),
                            )),
                            Some(val) => {
                                for base in &base_dirs {
                                    match normalize_repo_rel(base, &val) {
                                        Some(norm) if is_inside_roots(&norm) && has_valid_rs_filename(&norm) => {}
                                        Some(norm) => self.path_violations.push((
                                            found.line,
                                            format!(
                                                "`#[path = {val:?}]` resolves to `{norm}`, outside ROOTS or without `.rs` extension"
                                            ),
                                        )),
                                        None => self.path_violations.push((
                                            found.line,
                                            format!("`#[path = {val:?}]` escapes repository root or uses an absolute/invalid path"),
                                        )),
                                    }
                                }
                            }
                        }
                    }
                    visit::visit_item(self, item);
                    self.pop_unit();
                    return;
                }
                let mod_name = m.ident.to_string();
                let mod_name = mod_name.strip_prefix("r#").unwrap_or(&mod_name);
                let default_dirs = || {
                    let mut dirs = Vec::new();
                    if self.inline_mod_dirs.is_empty() {
                        let file_dir = repo_rel_parent_dir(self.rel_path);
                        dirs.push(join_rel_dir(&file_dir, mod_name));
                        if let Some(stem) = non_root_module_stem(self.rel_path) {
                            let sub = join_rel_dir(&file_dir, stem);
                            dirs.push(join_rel_dir(&sub, mod_name));
                        }
                    } else {
                        for base in &base_dirs {
                            dirs.push(join_rel_dir(base, mod_name));
                        }
                    }
                    dirs
                };
                let has_unconditional_path = found_paths.iter().any(|p| !p.conditional);
                let mut next_dirs = if has_unconditional_path { Vec::new() } else { default_dirs() };
                for found in found_paths {
                    match found.value {
                        None => self.path_violations.push((
                            found.line,
                            String::from(
                                "non-literal `#[path]` attribute on inline `mod` cannot be verified inside ROOTS",
                            ),
                        )),
                        Some(val) => {
                            for base in &base_dirs {
                                match normalize_repo_rel(base, &val) {
                                    Some(norm) if is_inside_roots(&norm) => {
                                        if !next_dirs.contains(&norm) {
                                            next_dirs.push(norm);
                                        }
                                    }
                                    Some(norm) => self.path_violations.push((
                                        found.line,
                                        format!(
                                            "inline `mod` `#[path = {val:?}]` resolves to `{norm}` outside ROOTS"
                                        ),
                                    )),
                                    None => self.path_violations.push((
                                        found.line,
                                        format!(
                                            "inline `mod` `#[path = {val:?}]` escapes repository root or uses an absolute/invalid path"
                                        ),
                                    )),
                                }
                            }
                        }
                    }
                }
                if next_dirs.is_empty() {
                    next_dirs = base_dirs;
                }
                self.inline_mod_dirs.push(next_dirs);
                visit::visit_item(self, item);
                self.inline_mod_dirs.pop();
                self.pop_unit();
                return;
            }
            _ => {}
        }
        visit::visit_item(self, item);
        self.pop_unit();
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if let ImplItem::Verbatim(tokens) = item {
            self.scan_verbatim_tokens(tokens.clone(), true);
            return;
        }
        let attrs: &[Attribute] = match item {
            ImplItem::Const(c) => &c.attrs,
            ImplItem::Fn(f) => &f.attrs,
            ImplItem::Type(t) => &t.attrs,
            ImplItem::Macro(m) => &m.attrs,
            _ => &[],
        };
        let code_span = match item {
            ImplItem::Const(c) => {
                vis_or_span(&c.vis, c.defaultness.as_ref().map_or_else(|| c.const_token.span(), Spanned::span))
            }
            ImplItem::Fn(f) => vis_or_span(&f.vis, f.defaultness.as_ref().map_or_else(|| f.sig.span(), Spanned::span)),
            ImplItem::Type(t) => {
                vis_or_span(&t.vis, t.defaultness.as_ref().map_or_else(|| t.type_token.span(), Spanned::span))
            }
            ImplItem::Macro(m) => m.mac.path.span(),
            _ => item.span(),
        };
        self.push_unit(code_span, attrs);
        if let ImplItem::Fn(f) = item
            && let Some(u) = f.sig.unsafety
        {
            self.record_site(u.span(), true);
        }
        visit::visit_impl_item(self, item);
        self.pop_unit();
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if let TraitItem::Verbatim(tokens) = item {
            self.scan_verbatim_tokens(tokens.clone(), true);
            return;
        }
        let attrs: &[Attribute] = match item {
            TraitItem::Const(c) => &c.attrs,
            TraitItem::Fn(f) => &f.attrs,
            TraitItem::Type(t) => &t.attrs,
            TraitItem::Macro(m) => &m.attrs,
            _ => &[],
        };
        let code_span = match item {
            TraitItem::Const(c) => c.const_token.span(),
            TraitItem::Fn(f) => f.sig.span(),
            TraitItem::Type(t) => t.type_token.span(),
            TraitItem::Macro(m) => m.mac.path.span(),
            _ => item.span(),
        };
        self.push_unit(code_span, attrs);
        if let TraitItem::Fn(f) = item
            && let Some(u) = f.sig.unsafety
        {
            self.record_site(u.span(), true);
        }
        visit::visit_trait_item(self, item);
        self.pop_unit();
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        match item {
            syn::ForeignItem::Fn(f) => {
                self.push_unit(vis_or_span(&f.vis, f.sig.span()), &f.attrs);
                if let Some(u) = f.sig.unsafety {
                    self.record_site(u.span(), true);
                }
                visit::visit_foreign_item_fn(self, f);
                self.pop_unit();
            }
            syn::ForeignItem::Static(s) => {
                self.push_unit(vis_or_span(&s.vis, s.static_token.span()), &s.attrs);
                visit::visit_foreign_item_static(self, s);
                self.pop_unit();
            }
            syn::ForeignItem::Type(t) => {
                self.push_unit(vis_or_span(&t.vis, t.type_token.span()), &t.attrs);
                visit::visit_foreign_item_type(self, t);
                self.pop_unit();
            }
            syn::ForeignItem::Macro(m) => {
                self.push_unit(m.mac.path.span(), &m.attrs);
                visit::visit_foreign_item_macro(self, m);
                self.pop_unit();
            }
            syn::ForeignItem::Verbatim(tokens) => {
                self.scan_verbatim_tokens(tokens.clone(), true);
            }
            _ => visit::visit_foreign_item(self, item),
        }
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        match stmt {
            Stmt::Item(_) => {
                visit::visit_stmt(self, stmt);
            }
            Stmt::Local(l) => {
                self.push_unit(l.let_token.span(), &l.attrs);
                visit::visit_local(self, l);
                self.pop_unit();
            }
            Stmt::Expr(e, _) => {
                self.push_unit(e.span(), expr_attrs(e));
                self.visit_expr(e);
                self.pop_unit();
            }
            Stmt::Macro(m) => {
                self.push_unit(m.mac.path.span(), &m.attrs);
                visit::visit_stmt_macro(self, m);
                self.pop_unit();
            }
        }
    }

    fn visit_fields_named(&mut self, fields: &'ast syn::FieldsNamed) {
        let open_line = fields.brace_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, field) in fields.named.iter().enumerate() {
            let code_span =
                vis_or_span(&field.vis, field.ident.as_ref().map_or_else(|| field.ty.span(), Spanned::span));
            self.visit_delimited_elem(open_line, idx, code_span, &field.attrs, prev_end_line, false, |this| {
                visit::visit_field(this, field);
            });
            prev_end_line = Some(field.span().end().line);
        }
    }

    fn visit_fields_unnamed(&mut self, fields: &'ast syn::FieldsUnnamed) {
        let open_line = fields.paren_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, field) in fields.unnamed.iter().enumerate() {
            let code_span = vis_or_span(&field.vis, field.ty.span());
            self.visit_delimited_elem(open_line, idx, code_span, &field.attrs, prev_end_line, true, |this| {
                visit::visit_field(this, field);
            });
            prev_end_line = Some(field.span().end().line);
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        for attr in &item.attrs {
            self.visit_attribute(attr);
        }
        self.visit_visibility(&item.vis);
        self.visit_generics(&item.generics);
        let open_line = item.brace_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, variant) in item.variants.iter().enumerate() {
            self.visit_delimited_elem(
                open_line,
                idx,
                variant.ident.span(),
                &variant.attrs,
                prev_end_line,
                false,
                |this| {
                    visit::visit_variant(this, variant);
                },
            );
            prev_end_line = Some(variant.span().end().line);
        }
    }

    fn visit_signature(&mut self, sig: &'ast syn::Signature) {
        self.visit_generics(&sig.generics);
        let open_line = sig.paren_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, arg) in sig.inputs.iter().enumerate() {
            let attrs: &[Attribute] = match arg {
                syn::FnArg::Receiver(r) => &r.attrs,
                syn::FnArg::Typed(t) => &t.attrs,
            };
            self.visit_delimited_elem(open_line, idx, arg.span(), attrs, prev_end_line, true, |this| {
                visit::visit_fn_arg(this, arg);
            });
            prev_end_line = Some(arg.span().end().line);
        }
        if let Some(variadic) = &sig.variadic {
            self.visit_variadic(variadic);
        }
        self.visit_return_type(&sig.output);
    }

    fn visit_type_tuple(&mut self, ty: &'ast syn::TypeTuple) {
        let open_line = ty.paren_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, elem) in ty.elems.iter().enumerate() {
            self.visit_delimited_elem(open_line, idx, elem.span(), &[], prev_end_line, true, |this| {
                this.visit_type(elem);
            });
            prev_end_line = Some(elem.span().end().line);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Unsafe(u) => {
                self.record_site(u.unsafe_token.span(), false);
                visit::visit_expr_unsafe(self, u);
            }
            Expr::Verbatim(tokens) => {
                self.scan_verbatim_tokens(tokens.clone(), false);
            }
            Expr::Block(b) => {
                for attr in &b.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_inline_expr_block(&b.block);
            }
            Expr::Async(a) => {
                for attr in &a.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_inline_expr_block(&a.block);
            }
            Expr::Const(c) => {
                for attr in &c.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_inline_expr_block(&c.block);
            }
            Expr::TryBlock(tb) => {
                for attr in &tb.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_inline_expr_block(&tb.block);
            }
            Expr::If(i) => {
                for attr in &i.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_expr(&i.cond);
                self.visit_inline_expr_block(&i.then_branch);
                if let Some((else_tok, else_expr)) = &i.else_branch {
                    let else_pos = else_tok.span().start();
                    // Idiomatic single-line `let x = if ptr.is_null() { 0 } else { unsafe { *ptr } };`
                    // inherits the enclosing frame when `then_branch` is a single tail expression and
                    // `else_expr` is a single-line block; multi-line `else` and `else if` always push
                    // their own `UnitFrame`.
                    let single_line_inline_else = else_pos.line == i.if_token.span().start().line
                        && matches!(i.then_branch.stmts.as_slice(), [Stmt::Expr(_, _)])
                        && matches!(
                            else_expr.as_ref(),
                            Expr::Block(eb) if eb.block.brace_token.span.close().end().line == else_pos.line
                        );
                    if single_line_inline_else {
                        self.visit_expr(else_expr);
                    } else {
                        let close_pos = i.then_branch.brace_token.span.close().start();
                        // In standard `rustfmt` style (`} else if ... {`), the closing `}` of
                        // `then_branch` sits immediately before `else` on `else_pos.line`; only treat
                        // `else` as preceded when something preceded that closing `}` on the same line
                        // (e.g. single-line `if cond { safe(); } else if unsafe { boom() } {}`).
                        let preceded = if close_pos.line == else_pos.line {
                            self.preceded_on_line(close_pos.line, close_pos.column)
                        } else {
                            self.preceded_on_line(else_pos.line, else_pos.column)
                        };
                        self.unit_stack.push(UnitFrame {
                            start_line: else_pos.line,
                            preceded,
                            outer_start_lines: Vec::new(),
                        });
                        self.visit_expr(else_expr);
                        self.pop_unit();
                    }
                }
            }
            Expr::Match(m) => {
                for attr in &m.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_expr(&m.expr);
                let open_line = m.brace_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, arm) in m.arms.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        arm.pat.span(),
                        &arm.attrs,
                        prev_end_line,
                        false,
                        |this| {
                            visit::visit_arm(this, arm);
                        },
                    );
                    prev_end_line = Some(arm.span().end().line);
                }
            }
            Expr::Array(a) => {
                for attr in &a.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_sibling_exprs(a.bracket_token.span.open().start().line, &a.elems);
            }
            Expr::Tuple(t) => {
                for attr in &t.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_sibling_exprs(t.paren_token.span.open().start().line, &t.elems);
            }
            Expr::Struct(s) => {
                for attr in &s.attrs {
                    self.visit_attribute(attr);
                }
                if let Some(qself) = &s.qself {
                    self.visit_qself(qself);
                }
                self.visit_path(&s.path);
                let open_line = s.brace_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, fv) in s.fields.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        fv.member.span(),
                        &fv.attrs,
                        prev_end_line,
                        true,
                        |this| {
                            visit::visit_field_value(this, fv);
                        },
                    );
                    prev_end_line = Some(fv.span().end().line);
                }
                if let Some(rest) = &s.rest {
                    let rest_span = s.dot2_token.as_ref().map_or_else(|| rest.span(), Spanned::span);
                    self.visit_delimited_elem(open_line, s.fields.len(), rest_span, &[], prev_end_line, true, |this| {
                        this.visit_expr(rest);
                    });
                }
            }
            Expr::Call(c) => {
                for attr in &c.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_expr(&c.func);
                self.visit_sibling_exprs(c.paren_token.span.open().start().line, &c.args);
            }
            Expr::MethodCall(mc) => {
                for attr in &mc.attrs {
                    self.visit_attribute(attr);
                }
                self.visit_expr(&mc.receiver);
                if let Some(turbofish) = &mc.turbofish {
                    self.visit_angle_bracketed_generic_arguments(turbofish);
                }
                self.visit_sibling_exprs(mc.paren_token.span.open().start().line, &mc.args);
            }
            Expr::Closure(c) => {
                for attr in &c.attrs {
                    self.visit_attribute(attr);
                }
                if let Some(lifetimes) = &c.lifetimes {
                    self.visit_bound_lifetimes(lifetimes);
                }
                let open_line = c.or1_token.span.start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, pat) in c.inputs.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        pat.span(),
                        pat_attrs(pat),
                        prev_end_line,
                        true,
                        |this| {
                            this.visit_pat(pat);
                        },
                    );
                    prev_end_line = Some(pat.span().end().line);
                }
                self.visit_return_type(&c.output);
                self.visit_expr(&c.body);
            }
            _ => visit::visit_expr(self, expr),
        }
    }

    fn visit_type(&mut self, ty: &'ast Type) {
        if let Type::Verbatim(tokens) = ty {
            self.scan_verbatim_tokens(tokens.clone(), false);
            return;
        }
        visit::visit_type(self, ty);
    }

    fn visit_pat(&mut self, pat: &'ast Pat) {
        match pat {
            Pat::Verbatim(tokens) => self.scan_verbatim_tokens(tokens.clone(), false),
            Pat::Tuple(t) => {
                for attr in &t.attrs {
                    self.visit_attribute(attr);
                }
                let open_line = t.paren_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, elem) in t.elems.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        elem.span(),
                        pat_attrs(elem),
                        prev_end_line,
                        true,
                        |this| {
                            this.visit_pat(elem);
                        },
                    );
                    prev_end_line = Some(elem.span().end().line);
                }
            }
            Pat::Slice(s) => {
                for attr in &s.attrs {
                    self.visit_attribute(attr);
                }
                let open_line = s.bracket_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, elem) in s.elems.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        elem.span(),
                        pat_attrs(elem),
                        prev_end_line,
                        true,
                        |this| {
                            this.visit_pat(elem);
                        },
                    );
                    prev_end_line = Some(elem.span().end().line);
                }
            }
            Pat::TupleStruct(ts) => {
                for attr in &ts.attrs {
                    self.visit_attribute(attr);
                }
                if let Some(qself) = &ts.qself {
                    self.visit_qself(qself);
                }
                self.visit_path(&ts.path);
                let open_line = ts.paren_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, elem) in ts.elems.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        elem.span(),
                        pat_attrs(elem),
                        prev_end_line,
                        true,
                        |this| {
                            this.visit_pat(elem);
                        },
                    );
                    prev_end_line = Some(elem.span().end().line);
                }
            }
            Pat::Struct(ps) => {
                for attr in &ps.attrs {
                    self.visit_attribute(attr);
                }
                if let Some(qself) = &ps.qself {
                    self.visit_qself(qself);
                }
                self.visit_path(&ps.path);
                let open_line = ps.brace_token.span.open().start().line;
                let mut prev_end_line: Option<usize> = None;
                for (idx, fp) in ps.fields.iter().enumerate() {
                    self.visit_delimited_elem(
                        open_line,
                        idx,
                        fp.member.span(),
                        &fp.attrs,
                        prev_end_line,
                        true,
                        |this| {
                            visit::visit_field_pat(this, fp);
                        },
                    );
                    prev_end_line = Some(fp.span().end().line);
                }
            }
            _ => visit::visit_pat(self, pat),
        }
    }

    fn visit_angle_bracketed_generic_arguments(&mut self, args: &'ast syn::AngleBracketedGenericArguments) {
        let open_line = args.lt_token.span.start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, arg) in args.args.iter().enumerate() {
            self.visit_delimited_elem(open_line, idx, arg.span(), &[], prev_end_line, true, |this| {
                visit::visit_generic_argument(this, arg);
            });
            prev_end_line = Some(arg.span().end().line);
        }
    }

    fn visit_parenthesized_generic_arguments(&mut self, args: &'ast syn::ParenthesizedGenericArguments) {
        let open_line = args.paren_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, ty) in args.inputs.iter().enumerate() {
            self.visit_delimited_elem(open_line, idx, ty.span(), &[], prev_end_line, true, |this| {
                this.visit_type(ty);
            });
            prev_end_line = Some(ty.span().end().line);
        }
        self.visit_return_type(&args.output);
    }

    fn visit_where_clause(&mut self, wc: &'ast syn::WhereClause) {
        let open_line = wc.where_token.span.start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, pred) in wc.predicates.iter().enumerate() {
            self.visit_delimited_elem(open_line, idx, pred.span(), &[], prev_end_line, true, |this| {
                visit::visit_where_predicate(this, pred);
            });
            prev_end_line = Some(pred.span().end().line);
        }
    }

    fn visit_generics(&mut self, generics: &'ast syn::Generics) {
        let open_line = generics.lt_token.map_or(0, |t| t.span.start().line);
        let mut prev_end_line: Option<usize> = None;
        for (idx, param) in generics.params.iter().enumerate() {
            let attrs: &[Attribute] = match param {
                syn::GenericParam::Lifetime(l) => &l.attrs,
                syn::GenericParam::Type(t) => &t.attrs,
                syn::GenericParam::Const(c) => &c.attrs,
            };
            self.visit_delimited_elem(open_line, idx, param.span(), attrs, prev_end_line, true, |this| {
                visit::visit_generic_param(this, param);
            });
            prev_end_line = Some(param.span().end().line);
        }
        if let Some(wc) = &generics.where_clause {
            self.visit_where_clause(wc);
        }
    }

    fn visit_type_bare_fn(&mut self, ty: &'ast syn::TypeBareFn) {
        if let Some(u) = ty.unsafety {
            self.record_site(u.span(), false);
        }
        if let Some(lifetimes) = &ty.lifetimes {
            self.visit_bound_lifetimes(lifetimes);
        }
        let open_line = ty.paren_token.span.open().start().line;
        let mut prev_end_line: Option<usize> = None;
        for (idx, arg) in ty.inputs.iter().enumerate() {
            let code_span = arg.name.as_ref().map_or_else(|| arg.ty.span(), |(id, _)| id.span());
            self.visit_delimited_elem(open_line, idx, code_span, &arg.attrs, prev_end_line, true, |this| {
                visit::visit_bare_fn_arg(this, arg);
            });
            prev_end_line = Some(arg.span().end().line);
        }
        if let Some(variadic) = &ty.variadic {
            self.visit_bare_variadic(variadic);
        }
        self.visit_return_type(&ty.output);
    }
}

impl SafetyCollector<'_> {
    /// Visits an inline expression block (`if` branch, `{ ... }`, `const { ... }`, `async { ... }`,
    /// `try { ... }`, match-arm block). When the block holds a single expression statement closing
    /// on `open_line` inside a non-preceded enclosing `UnitFrame` (e.g.
    /// `let x = if cond { unsafe { *ptr } } else { 0 };`, `if cond { unsafe { drop(p) }; }`, or a
    /// rustfmt-wrapped `let x =\n if cond { unsafe { *ptr } } else { 0 };`), inherit the enclosing
    /// frame. Multi-statement blocks (`{ safe(); unsafe { ... } }`) and function declaration bodies
    /// (`fn f() { unsafe { ... } }`) always use strict `visit_block`.
    fn visit_inline_expr_block(&mut self, block: &syn::Block) {
        let open_line = block.brace_token.span.open().start().line;
        let close_line = block.brace_token.span.close().end().line;
        if let [Stmt::Expr(expr, _)] = block.stmts.as_slice()
            && expr.span().start().line == open_line
            && close_line == open_line
            && self.unit_stack.last().is_some_and(|f| f.start_line <= open_line && !f.preceded)
        {
            self.visit_expr(expr);
            return;
        }
        self.visit_block(block);
    }
}

fn expr_attrs(expr: &Expr) -> &[Attribute] {
    match expr {
        Expr::Array(e) => &e.attrs,
        Expr::Assign(e) => &e.attrs,
        Expr::Async(e) => &e.attrs,
        Expr::Await(e) => &e.attrs,
        Expr::Binary(e) => &e.attrs,
        Expr::Block(e) => &e.attrs,
        Expr::Break(e) => &e.attrs,
        Expr::Call(e) => &e.attrs,
        Expr::Cast(e) => &e.attrs,
        Expr::Closure(e) => &e.attrs,
        Expr::Const(e) => &e.attrs,
        Expr::Continue(e) => &e.attrs,
        Expr::Field(e) => &e.attrs,
        Expr::ForLoop(e) => &e.attrs,
        Expr::Group(e) => &e.attrs,
        Expr::If(e) => &e.attrs,
        Expr::Index(e) => &e.attrs,
        Expr::Infer(e) => &e.attrs,
        Expr::Let(e) => &e.attrs,
        Expr::Lit(e) => &e.attrs,
        Expr::Loop(e) => &e.attrs,
        Expr::Macro(e) => &e.attrs,
        Expr::Match(e) => &e.attrs,
        Expr::MethodCall(e) => &e.attrs,
        Expr::Paren(e) => &e.attrs,
        Expr::Path(e) => &e.attrs,
        Expr::Range(e) => &e.attrs,
        Expr::RawAddr(e) => &e.attrs,
        Expr::Reference(e) => &e.attrs,
        Expr::Repeat(e) => &e.attrs,
        Expr::Return(e) => &e.attrs,
        Expr::Struct(e) => &e.attrs,
        Expr::Try(e) => &e.attrs,
        Expr::TryBlock(e) => &e.attrs,
        Expr::Tuple(e) => &e.attrs,
        Expr::Unary(e) => &e.attrs,
        Expr::Unsafe(e) => &e.attrs,
        Expr::While(e) => &e.attrs,
        Expr::Yield(e) => &e.attrs,
        _ => &[],
    }
}

fn pat_attrs(pat: &Pat) -> &[Attribute] {
    match pat {
        Pat::Const(p) => &p.attrs,
        Pat::Ident(p) => &p.attrs,
        Pat::Lit(p) => &p.attrs,
        Pat::Macro(p) => &p.attrs,
        Pat::Or(p) => &p.attrs,
        Pat::Paren(p) => &p.attrs,
        Pat::Path(p) => &p.attrs,
        Pat::Range(p) => &p.attrs,
        Pat::Reference(p) => &p.attrs,
        Pat::Rest(p) => &p.attrs,
        Pat::Slice(p) => &p.attrs,
        Pat::Struct(p) => &p.attrs,
        Pat::Tuple(p) => &p.attrs,
        Pat::TupleStruct(p) => &p.attrs,
        Pat::Type(p) => &p.attrs,
        Pat::Wild(p) => &p.attrs,
        _ => &[],
    }
}

/// Returns `true` iff `tts[i]` (`unsafe`) introduces an `unsafe fn <name>` /
/// `unsafe extern [abi] fn <name>` declaration inside a macro body rather than a bare-fn type
/// (`unsafe fn(...)`, `struct S(unsafe fn())`, `[unsafe fn(); 1]`, `0 as unsafe fn()`).
fn is_macro_unsafe_fn_decl(tts: &[TokenTree], i: usize) -> bool {
    let fn_idx = match tts.get(i + 1) {
        Some(TokenTree::Ident(n)) if n == "fn" => i + 1,
        Some(TokenTree::Ident(n)) if n == "extern" => match tts.get(i + 2) {
            Some(TokenTree::Ident(f)) if f == "fn" => i + 2,
            Some(TokenTree::Literal(_)) if matches!(tts.get(i + 3), Some(TokenTree::Ident(f)) if f == "fn") => i + 3,
            _ => return false,
        },
        _ => return false,
    };
    matches!(tts.get(fn_idx + 1), Some(TokenTree::Ident(_)))
        || matches!(tts.get(fn_idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == '$')
}

fn vis_or_span(vis: &syn::Visibility, fallback: Span) -> Span {
    if matches!(vis, syn::Visibility::Inherited) { fallback } else { vis.span() }
}

fn item_code_span(item: &Item) -> Span {
    match item {
        Item::Const(i) => vis_or_span(&i.vis, i.const_token.span()),
        Item::Enum(i) => vis_or_span(&i.vis, i.enum_token.span()),
        Item::ExternCrate(i) => vis_or_span(&i.vis, i.extern_token.span()),
        Item::Fn(i) => vis_or_span(&i.vis, i.sig.span()),
        Item::ForeignMod(i) => i.unsafety.as_ref().map_or_else(|| i.abi.span(), Spanned::span),
        Item::Impl(i) => i
            .defaultness
            .as_ref()
            .map_or_else(|| i.unsafety.as_ref().map_or_else(|| i.impl_token.span(), Spanned::span), Spanned::span),
        Item::Macro(i) => i.mac.path.span(),
        Item::Mod(i) => vis_or_span(&i.vis, i.unsafety.as_ref().map_or_else(|| i.mod_token.span(), Spanned::span)),
        Item::Static(i) => vis_or_span(&i.vis, i.static_token.span()),
        Item::Struct(i) => vis_or_span(&i.vis, i.struct_token.span()),
        Item::Trait(i) => vis_or_span(
            &i.vis,
            i.unsafety.as_ref().map_or_else(
                || i.auto_token.as_ref().map_or_else(|| i.trait_token.span(), Spanned::span),
                Spanned::span,
            ),
        ),
        Item::TraitAlias(i) => vis_or_span(&i.vis, i.trait_token.span()),
        Item::Type(i) => vis_or_span(&i.vis, i.type_token.span()),
        Item::Union(i) => vis_or_span(&i.vis, i.union_token.span()),
        Item::Use(i) => vis_or_span(&i.vis, i.use_token.span()),
        _ => item.span(),
    }
}

fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

// ============================================================================
// Justification verification
// ============================================================================

/// A `// SAFETY: <reason>` comment: the marker first, and something after it.
fn is_safety_comment(comment: &str) -> bool {
    comment
        .trim_start()
        .strip_prefix("//")
        .map(|rest| rest.trim_start_matches('/').trim_start())
        .and_then(|rest| rest.strip_prefix("SAFETY:"))
        .is_some_and(|reason| !reason.trim().is_empty())
}

/// A markdown `# Safety` (or `## Safety`) doc heading.
fn is_safety_heading(doc_text: &str) -> bool {
    let stripped = doc_text.trim_start_matches('#');
    stripped.len() < doc_text.len()
        && stripped
            .trim_start()
            .strip_prefix("Safety")
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
}

fn walk_comment_block(from_exclusive: usize, is_unsafe_fn_decl: bool, line_info: &[LineInfo<'_>]) -> bool {
    let mut saw_doc_body = false;
    for at in (1..from_exclusive).rev() {
        let entry = &line_info[at];
        if !entry.is_comment_only {
            return false;
        }
        let comment = entry.trailing_comment.expect("comment-only line carries trailing_comment");
        if is_safety_comment(comment) {
            return true;
        }
        if is_unsafe_fn_decl && let Some(doc) = comment.strip_prefix("///").filter(|rest| !rest.starts_with('/')) {
            let doc_text = doc.trim();
            if is_safety_heading(doc_text) {
                if saw_doc_body {
                    return true;
                }
                saw_doc_body = false;
            } else if doc_text.starts_with('#') {
                saw_doc_body = false;
            } else if !doc_text.is_empty() {
                saw_doc_body = true;
            }
        }
    }
    false
}

fn justified_at_unit_start(
    start_line: usize,
    site: &UnsafeSite,
    line_info: &[LineInfo<'_>],
    unsafe_lines: &HashSet<usize>,
) -> bool {
    // Any earlier `unsafe` inside the same enclosing unit (e.g. `let x = unsafe { a() }\n + unsafe { b() };`
    // or `#[unsafe(no_mangle)]\npub unsafe fn boom() {}`) cannot share its `// SAFETY:` comment.
    for earlier in start_line..site.line {
        if unsafe_lines.contains(&earlier) {
            return false;
        }
    }
    walk_comment_block(start_line, site.is_unsafe_fn_decl, line_info)
}

fn check_site_justified(
    site: &UnsafeSite,
    line_info: &[LineInfo<'_>],
    unsafe_count_on_line: &HashMap<usize, usize>,
    unsafe_lines: &HashSet<usize>,
) -> bool {
    if !line_info[site.line].starts_in_code {
        return false;
    }
    if unsafe_count_on_line.get(&site.line).copied().unwrap_or(0) > 1 {
        return false;
    }
    if site.preceded_on_start_line {
        return false;
    }
    if line_info[site.line].trailing_comment.is_some_and(is_safety_comment) {
        return true;
    }
    // Check for a `// SAFETY: <reason>` (or `/// # Safety` on `unsafe fn`) block sitting
    // immediately above `site.line` (covers comments placed after `#[cfg(...)]`/`#[allow(...)]`
    // or inside multi-line `if` / struct / array / call continuations).
    if walk_comment_block(site.line, site.is_unsafe_fn_decl, line_info) {
        return true;
    }
    if justified_at_unit_start(site.unit_start_line, site, line_info, unsafe_lines) {
        return true;
    }
    site.outer_start_lines.iter().any(|&outer| justified_at_unit_start(outer, site, line_info, unsafe_lines))
}

fn collect_raw_unsafe_positions(stream: TokenStream, out: &mut Vec<(usize, usize)>) {
    for tt in stream {
        match tt {
            TokenTree::Ident(id) if id == "unsafe" => {
                let s = id.span().start();
                out.push((s.line, s.column));
            }
            TokenTree::Group(g) => collect_raw_unsafe_positions(g.stream(), out),
            _ => {}
        }
    }
}

fn collect_raw_include_lines(stream: TokenStream, out: &mut Vec<usize>) {
    fn is_unraw_include(id: &proc_macro2::Ident) -> bool {
        let s = id.to_string();
        s.strip_prefix("r#").unwrap_or(&s) == "include"
    }
    fn is_item_start(tts: &[TokenTree], i: usize) -> bool {
        if i == 0 {
            return true;
        }
        match &tts[i - 1] {
            TokenTree::Punct(p) => matches!(p.as_char(), ';' | ','),
            TokenTree::Group(g) => {
                // After `{ ... }`, `#[attr]`, or `pub(...)`.
                matches!(g.delimiter(), proc_macro2::Delimiter::Brace | proc_macro2::Delimiter::Bracket)
                    || (g.delimiter() == proc_macro2::Delimiter::Parenthesis
                        && i >= 2
                        && matches!(&tts[i - 2], TokenTree::Ident(kw) if kw == "pub"))
            }
            TokenTree::Ident(kw) => kw == "pub",
            _ => false,
        }
    }
    fn is_single_colon(slice: &[TokenTree], idx: usize) -> bool {
        matches!(slice.get(idx), Some(TokenTree::Punct(p)) if p.as_char() == ':')
            && !matches!(slice.get(idx + 1), Some(TokenTree::Punct(p)) if p.as_char() == ':')
    }
    fn is_double_colon(slice: &[TokenTree], idx: usize) -> bool {
        matches!(
            (slice.get(idx), slice.get(idx + 1)),
            (Some(TokenTree::Punct(p1)), Some(TokenTree::Punct(p2))) if p1.as_char() == ':' && p2.as_char() == ':'
        )
    }
    fn starts_next_item_after_meta_semi(slice: &[TokenTree], idx: usize) -> bool {
        match slice.get(idx) {
            None => true,
            Some(TokenTree::Punct(p)) => matches!(p.as_char(), ';' | '#' | '$'),
            Some(TokenTree::Group(g)) => g.delimiter() == proc_macro2::Delimiter::Brace,
            Some(TokenTree::Ident(id)) => id != "as",
            Some(TokenTree::Literal(_)) => true,
        }
    }
    fn is_valid_use_tree_tokens_until_semi(slice: &[TokenTree], require_semi: bool) -> bool {
        let mut i = 0usize;
        let mut saw_semi = false;
        let mut after_leaf = false;
        while i < slice.len() {
            match &slice[i] {
                TokenTree::Punct(p) if p.as_char() == ';' => {
                    saw_semi = true;
                    break;
                }
                TokenTree::Ident(id) => {
                    after_leaf = id != "as";
                }
                TokenTree::Punct(p) if p.as_char() == ':' => {
                    if is_double_colon(slice, i) {
                        after_leaf = false;
                        i += 2;
                        continue;
                    }
                    return false;
                }
                TokenTree::Punct(p) if p.as_char() == ',' => {
                    after_leaf = false;
                }
                TokenTree::Punct(p) if p.as_char() == '*' => {
                    after_leaf = true;
                }
                TokenTree::Punct(p) if p.as_char() == '$' => {
                    if let Some(TokenTree::Group(g)) = slice.get(i + 1)
                        && g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    {
                        let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                        if !is_valid_use_tree_tokens_until_semi(&inner, false) {
                            return false;
                        }
                        let was_after_leaf = after_leaf;
                        after_leaf = true;
                        i = macro_rep_end(slice, i);
                        if require_semi
                            && ((was_after_leaf && !matches!(slice.get(i), Some(TokenTree::Ident(kw)) if kw == "as"))
                                || starts_next_item_after_meta_semi(slice, i))
                        {
                            return true;
                        }
                        continue;
                    }
                    if matches!(slice.get(i + 1), Some(TokenTree::Ident(_))) {
                        let was_after_leaf = after_leaf;
                        after_leaf = true;
                        i += 2;
                        if require_semi
                            && ((was_after_leaf && !matches!(slice.get(i), Some(TokenTree::Ident(kw)) if kw == "as"))
                                || starts_next_item_after_meta_semi(slice, i))
                        {
                            return true;
                        }
                        continue;
                    }
                    return false;
                }
                TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    if !is_valid_use_tree_tokens_until_semi(&inner, false) {
                        return false;
                    }
                    after_leaf = true;
                }
                _ => return false,
            }
            i += 1;
        }
        !require_semi || saw_semi
    }
    fn scan_use_include_lines(slice: &[TokenTree], top_level: bool, require_semi: bool, out: &mut Vec<usize>) {
        if top_level && matches!(slice.first(), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
            // Rust 2024 `impl Trait + use<...>` precise-capturing bound, not a `use` import.
            return;
        }
        if top_level && require_semi && !is_valid_use_tree_tokens_until_semi(slice, true) {
            return;
        }
        let mut i = 0usize;
        let mut after_leaf = false;
        while i < slice.len() {
            match &slice[i] {
                TokenTree::Punct(p) if p.as_char() == ';' => break,
                TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Brace => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    scan_use_include_lines(&inner, false, false, out);
                    after_leaf = true;
                    if top_level {
                        break;
                    }
                }
                // Macro repetition `$(...)*` / `$(...)+` inside a `use` tree (e.g. `use core::{$($m as load),+};`).
                TokenTree::Punct(p) if p.as_char() == '$' => {
                    if let Some(TokenTree::Group(g)) = slice.get(i + 1)
                        && g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    {
                        let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                        scan_use_include_lines(&inner, false, false, out);
                        let was_after_leaf = after_leaf;
                        after_leaf = true;
                        i = macro_rep_end(slice, i);
                        if top_level
                            && require_semi
                            && ((was_after_leaf && !matches!(slice.get(i), Some(TokenTree::Ident(kw)) if kw == "as"))
                                || starts_next_item_after_meta_semi(slice, i))
                        {
                            break;
                        }
                        continue;
                    }
                    if matches!(slice.get(i + 1), Some(TokenTree::Ident(_))) {
                        // Ignore `macro_rules!` matcher bindings like `(use $x:ident)`.
                        if is_single_colon(slice, i + 2) {
                            i += 3;
                            continue;
                        }
                        let preceded_by_as = i > 0 && matches!(&slice[i - 1], TokenTree::Ident(prev) if prev == "as");
                        let followed_by_path = is_double_colon(slice, i + 2);
                        let followed_by_call = matches!(
                            slice.get(i + 2),
                            Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                        );
                        if !preceded_by_as && !followed_by_path && !followed_by_call {
                            let line = p.span().start().line;
                            if !out.contains(&line) {
                                out.push(line);
                            }
                        }
                        let was_after_leaf = after_leaf;
                        after_leaf = true;
                        if top_level
                            && require_semi
                            && ((was_after_leaf
                                && !matches!(slice.get(i + 2), Some(TokenTree::Ident(kw)) if kw == "as"))
                                || starts_next_item_after_meta_semi(slice, i + 2))
                        {
                            break;
                        }
                    }
                }
                TokenTree::Ident(id) if is_unraw_include(id) => {
                    let preceded_by_as = i > 0 && matches!(&slice[i - 1], TokenTree::Ident(prev) if prev == "as");
                    let followed_by_path = is_double_colon(slice, i + 1);
                    let followed_by_call = matches!(
                        slice.get(i + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    );
                    if !preceded_by_as && !followed_by_path && !followed_by_call {
                        let line = id.span().start().line;
                        if !out.contains(&line) {
                            out.push(line);
                        }
                    }
                    after_leaf = true;
                }
                TokenTree::Ident(id) => {
                    after_leaf = id != "as";
                }
                TokenTree::Punct(p) if p.as_char() == ':' && is_double_colon(slice, i) => {
                    after_leaf = false;
                    i += 2;
                    continue;
                }
                TokenTree::Punct(p) if p.as_char() == ',' => {
                    after_leaf = false;
                }
                TokenTree::Punct(p) if p.as_char() == '*' => {
                    after_leaf = true;
                }
                _ => {}
            }
            i += 1;
        }
    }
    fn macro_rep_end(tts: &[TokenTree], dollar_idx: usize) -> usize {
        match tts.get(dollar_idx + 2) {
            Some(TokenTree::Punct(op))
                if matches!(op.as_char(), '*' | '+' | '?')
                    && !(op.spacing() == proc_macro2::Spacing::Joint
                        && matches!(tts.get(dollar_idx + 3), Some(TokenTree::Punct(eq)) if eq.as_char() == '=')) =>
            {
                dollar_idx + 3
            }
            // Lifetime repetition separator (`'a` / `'r#a` -> `Punct('\'', Joint)` + `Ident`).
            Some(TokenTree::Punct(q))
                if q.as_char() == '\''
                    && q.spacing() == proc_macro2::Spacing::Joint
                    && matches!(tts.get(dollar_idx + 3), Some(TokenTree::Ident(_)))
                    && matches!(tts.get(dollar_idx + 4), Some(TokenTree::Punct(op)) if matches!(op.as_char(), '*' | '+')) =>
            {
                dollar_idx + 5
            }
            // Rust `macro_rules!` allows any single non-group token (`Punct` including multi-char
            // `Spacing::Joint` operators like `=>`/`..=`/`*=`/`+=`, `Ident`, or `Literal`) as the
            // optional repetition separator before `*` or `+`. Check for `*`/`+` before stepping
            // across `Spacing::Joint` so unspaced separators like `,` in `$($u),*` don't swallow `*`/`+`.
            Some(tok) if !matches!(tok, TokenTree::Group(_)) => {
                let mut k = dollar_idx + 3;
                let max_k = dollar_idx + 5;
                loop {
                    if matches!(tts.get(k), Some(TokenTree::Punct(op)) if matches!(op.as_char(), '*' | '+')) {
                        return k + 1;
                    }
                    if k < max_k
                        && matches!(tts.get(k - 1), Some(TokenTree::Punct(p)) if p.spacing() == proc_macro2::Spacing::Joint)
                        && matches!(tts.get(k), Some(TokenTree::Punct(_)))
                    {
                        k += 1;
                    } else {
                        return dollar_idx + 2;
                    }
                }
            }
            _ => dollar_idx + 2,
        }
    }
    fn is_meta_item_start(tts: &[TokenTree], mut pos: usize) -> bool {
        loop {
            if is_item_start(tts, pos) {
                return true;
            }
            if pos >= 2
                && matches!(&tts[pos - 2], TokenTree::Punct(d) if d.as_char() == '$')
                && matches!(&tts[pos - 1], TokenTree::Ident(_))
            {
                pos -= 2;
                continue;
            }
            if pos >= 3 && matches!(&tts[pos - 1], TokenTree::Punct(op) if matches!(op.as_char(), '*' | '+' | '?')) {
                if matches!(&tts[pos - 3], TokenTree::Punct(d) if d.as_char() == '$')
                    && matches!(&tts[pos - 2], TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Parenthesis)
                {
                    pos -= 3;
                    continue;
                }
                // Step back over an optional single lexical separator token (including multi-char
                // `Spacing::Joint` punctuation like `=>` or `..=`).
                if !matches!(&tts[pos - 2], TokenTree::Group(_)) {
                    let mut sep_start = pos - 2;
                    if matches!(&tts[sep_start], TokenTree::Punct(_)) {
                        while sep_start > 0
                            && matches!(&tts[sep_start - 1], TokenTree::Punct(p) if p.spacing() == proc_macro2::Spacing::Joint)
                        {
                            sep_start -= 1;
                        }
                    } else if matches!(&tts[sep_start], TokenTree::Ident(_))
                        && sep_start > 0
                        && matches!(&tts[sep_start - 1], TokenTree::Punct(p) if p.as_char() == '\'' && p.spacing() == proc_macro2::Spacing::Joint)
                    {
                        sep_start -= 1;
                    }
                    if sep_start >= 2
                        && matches!(&tts[sep_start - 2], TokenTree::Punct(d) if d.as_char() == '$')
                        && matches!(&tts[sep_start - 1], TokenTree::Group(g) if g.delimiter() == proc_macro2::Delimiter::Parenthesis)
                    {
                        pos = sep_start - 2;
                        continue;
                    }
                }
            }
            return false;
        }
    }
    fn is_meta_use_tree_start(rest: &[TokenTree]) -> bool {
        let is_brace = |idx: usize| matches!(rest.get(idx), Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Brace);
        let ident_starts_use = |idx: usize| {
            matches!(rest.get(idx), Some(TokenTree::Ident(_)))
                && (is_double_colon(rest, idx + 1)
                    || matches!(rest.get(idx + 1), Some(TokenTree::Ident(kw)) if kw == "as")
                    || matches!(rest.get(idx + 1), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ';' | '$')))
        };
        ident_starts_use(0)
            || (is_double_colon(rest, 0)
                && (is_brace(2)
                    || ident_starts_use(2)
                    || matches!(rest.get(2), Some(TokenTree::Punct(d)) if d.as_char() == '$')))
            || is_brace(0)
            || (matches!(rest.first(), Some(TokenTree::Punct(d)) if d.as_char() == '$')
                && (matches!(
                    rest.get(1),
                    Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                ) || (matches!(rest.get(1), Some(TokenTree::Ident(_)))
                    && (is_double_colon(rest, 2)
                        || matches!(rest.get(2), Some(TokenTree::Ident(kw)) if kw == "as")
                        || matches!(rest.get(2), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ';' | '$'))))))
    }
    fn walk_tokens(stream: TokenStream, out: &mut Vec<usize>) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) if is_unraw_include(id) => {
                    // `include!(...)`, `include! $arg;`, `include $b (...)`, `include $($b)* (...)`.
                    let bang_not_neq = matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                        && !matches!(tts.get(i + 2), Some(TokenTree::Punct(p)) if p.as_char() == '=');
                    let meta_bang = matches!(tts.get(i + 1), Some(TokenTree::Punct(d)) if d.as_char() == '$')
                        && (matches!(
                            (tts.get(i + 2), tts.get(i + 3)),
                            (Some(TokenTree::Ident(_)), Some(TokenTree::Group(_) | TokenTree::Punct(_)))
                        ) || matches!(
                            tts.get(i + 2),
                            Some(TokenTree::Group(g)) if g.delimiter() == proc_macro2::Delimiter::Parenthesis
                        ));
                    if bang_not_neq || meta_bang {
                        let line = id.span().start().line;
                        if !out.contains(&line) {
                            out.push(line);
                        }
                    }
                }
                // Check nested non-`macro_rules!` macro invocations inside macro bodies for
                // token-split `include` + standalone `!`.
                TokenTree::Ident(mac_id)
                    if mac_id != "macro_rules"
                        && matches!(tts.get(i + 1), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                        && let Some(TokenTree::Group(g)) = tts.get(i + 2) =>
                {
                    if let Some(line) = find_token_split_include_bang(g.stream())
                        && !out.contains(&line)
                    {
                        out.push(line);
                    }
                }
                // `$m!(...)`, `$m! $arg;`, `$($m)*!(...)`, `$($m)*! $arg;`, and metavariable `use`.
                TokenTree::Punct(p) if p.as_char() == '$' => {
                    let meta_item_start = is_meta_item_start(&tts, i);
                    if let Some(TokenTree::Group(g)) = tts.get(i + 1)
                        && g.delimiter() == proc_macro2::Delimiter::Parenthesis
                    {
                        // Repetition `$($m)*!(...)`, `$($m)+! $arg;`, or `$($u)* core::include as load;`.
                        let rep_end = macro_rep_end(&tts, i);
                        let rep_bang_call = matches!(tts.get(rep_end), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                            && matches!(tts.get(rep_end + 1), Some(TokenTree::Group(_)) | Some(TokenTree::Punct(_)))
                            && !matches!(tts.get(rep_end + 1), Some(TokenTree::Punct(eq)) if eq.as_char() == '=');
                        if rep_bang_call {
                            let line = p.span().start().line;
                            if !out.contains(&line) {
                                out.push(line);
                            }
                        }
                        if meta_item_start
                            && let Some(rest) = tts.get(rep_end..)
                            && is_meta_use_tree_start(rest)
                        {
                            scan_use_include_lines(rest, true, true, out);
                        }
                    } else if let Some(TokenTree::Ident(meta_id)) = tts.get(i + 1) {
                        // `$m!(...)` or `$m! $arg;`.
                        let is_meta_bang_call = matches!(tts.get(i + 2), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                            && (matches!(tts.get(i + 3), Some(TokenTree::Group(_)))
                                || matches!(tts.get(i + 3), Some(TokenTree::Punct(d)) if d.as_char() == '$'));
                        if is_meta_bang_call {
                            let line = p.span().start().line;
                            if !out.contains(&line) {
                                out.push(line);
                            }
                        }
                        // Metavariable `use` keyword at statement/item start (never `$crate`, never
                        // expression-position `$ty::$c` or `$m::sub::$item.run();`):
                        // `$u core::$m as load;`, `$u ::core::$m as load;`, `$u { core::include as load };`,
                        // `$u ::{ core::include as load };`, `$u $c::$m as load;`, `$u $p as load;`.
                        if meta_id != "crate"
                            && meta_item_start
                            && let Some(rest) = tts.get(i + 2..)
                            && is_meta_use_tree_start(rest)
                        {
                            scan_use_include_lines(rest, true, true, out);
                        }
                    }
                }
                TokenTree::Ident(id) if id == "use" => {
                    if let Some(rest) = tts.get(i + 1..) {
                        scan_use_include_lines(rest, true, false, out);
                    }
                }
                TokenTree::Group(g) => walk_tokens(g.stream(), out),
                _ => {}
            }
        }
    }
    walk_tokens(stream, out);
}

fn is_standalone_bang_token(tts: &[TokenTree], i: usize) -> bool {
    let prev = i.checked_sub(1).and_then(|idx| tts.get(idx));
    let next = tts.get(i + 1);
    let is_neq_or_unary_punct = matches!(
        next,
        Some(TokenTree::Punct(np)) if matches!(np.as_char(), '=' | '*' | '&' | '!' | ':' | '$')
    );
    let is_inner_attr = matches!(prev, Some(TokenTree::Punct(pp)) if pp.as_char() == '#');
    let is_never_ret = i >= 2
        && matches!(
            (tts.get(i - 2), prev),
            (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == '-' && b.as_char() == '>'
        );
    let is_never_type = (matches!(prev, Some(TokenTree::Punct(pp)) if matches!(pp.as_char(), '<' | ',' | ':' | '='))
        && matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '>'))
        || (matches!(prev, Some(TokenTree::Punct(pp)) if pp.as_char() == ':')
            && matches!(next, None | Some(TokenTree::Punct(_))));
    let is_macro_or_neg = matches!(prev, Some(TokenTree::Ident(_)))
        || matches!(next, Some(TokenTree::Ident(_) | TokenTree::Literal(_) | TokenTree::Group(_)));
    !is_neq_or_unary_punct && !is_inner_attr && !is_never_ret && !is_never_type && !is_macro_or_neg
}

/// Returns `Some(line)` if a macro invocation's token stream (across any nested group depth)
/// contains BOTH an unaliased `include` / `r#include` identifier AND a standalone `!` token.
fn find_token_split_include_bang(stream: TokenStream) -> Option<usize> {
    fn walk(stream: TokenStream, bare_include_line: &mut Option<usize>, has_standalone_bang: &mut bool) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) => {
                    let s = id.to_string();
                    let is_inc = s.strip_prefix("r#").unwrap_or(&s) == "include";
                    let preceded_by_as = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(prev) if prev == "as");
                    if is_inc && !preceded_by_as && bare_include_line.is_none() {
                        *bare_include_line = Some(id.span().start().line);
                    }
                }
                TokenTree::Punct(p) if p.as_char() == '!' && is_standalone_bang_token(&tts, i) => {
                    *has_standalone_bang = true;
                }
                TokenTree::Group(g) => walk(g.stream(), bare_include_line, has_standalone_bang),
                _ => {}
            }
        }
    }
    let mut bare_include_line = None;
    let mut has_standalone_bang = false;
    walk(stream, &mut bare_include_line, &mut has_standalone_bang);
    if has_standalone_bang { bare_include_line } else { None }
}

#[derive(Debug, Clone)]
struct FoundPathAttr {
    line: usize,
    col: usize,
    value: Option<String>,
    conditional: bool,
}

fn repo_rel_parent_dir(rel_path: &Path) -> String {
    let parent = rel_path.parent().unwrap_or_else(|| Path::new(""));
    parent
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn non_root_module_stem(rel_path: &Path) -> Option<&str> {
    let name = rel_path.file_name()?.to_str()?;
    if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        return None;
    }
    rel_path.file_stem()?.to_str()
}

fn join_rel_dir(base: &str, child: &str) -> String {
    if base.is_empty() { child.to_owned() } else { format!("{base}/{child}") }
}

/// Lexically resolves a Rust `#[path = "..."]` string relative to repo-relative `base_dir`,
/// rejecting backslashes (which Unix treats as literal filename characters while Windows treats as
/// path separators), absolute paths (Unix `/...`, Windows drive `C:...`), NUL bytes, empty paths,
/// and `..` traversals above the repository root.
fn normalize_repo_rel(base_dir: &str, rel: &str) -> Option<String> {
    if rel.is_empty()
        || rel.contains('\0')
        || rel.contains('\\')
        || rel.starts_with('/')
        || rel.as_bytes().get(1) == Some(&b':')
    {
        return None;
    }
    let mut parts: Vec<&str> = base_dir.split('/').filter(|s| !s.is_empty()).collect();
    for seg in rel.split('/') {
        if seg.contains(':') {
            return None;
        }
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            normal => parts.push(normal),
        }
    }
    if parts.is_empty() { None } else { Some(parts.join("/")) }
}

fn is_inside_roots(normalized: &str) -> bool {
    ROOTS
        .iter()
        .any(|root| normalized == *root || normalized.strip_prefix(root).is_some_and(|rest| rest.starts_with('/')))
}

fn has_valid_rs_filename(normalized: &str) -> bool {
    Path::new(normalized).extension().is_some_and(|ext| ext == "rs")
}

fn unraw_ident_str(id: &proc_macro2::Ident) -> String {
    let s = id.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_owned()
}

fn extract_path_attrs_from_tokens(tokens: TokenStream, conditional: bool, out: &mut Vec<FoundPathAttr>) {
    let tts: Vec<TokenTree> = tokens.into_iter().collect();
    if tts.is_empty() {
        return;
    }
    // Fail closed on metavariable attributes (`#[$a = $p]`, `#[$m]`, `#[cfg_attr(..., $m)]`,
    // `#[$c(all(), path = $p)]`) because any of them can synthesize `#[path = "..."]` on expansion.
    if let TokenTree::Punct(p) = &tts[0]
        && p.as_char() == '$'
    {
        let pos = p.span().start();
        out.push(FoundPathAttr { line: pos.line, col: pos.column, value: None, conditional });
        return;
    }
    // Check for bare `path` / `r#path` (not `some_crate::path`, which is a non-builtin attribute).
    if let TokenTree::Ident(first) = &tts[0] {
        let name = unraw_ident_str(first);
        if name == "path" {
            let pos = first.span().start();
            let value = if matches!(tts.get(1), Some(TokenTree::Punct(eq)) if eq.as_char() == '=') && tts.len() == 3 {
                syn::parse2::<syn::LitStr>(TokenStream::from(tts[2].clone())).ok().map(|lit| lit.value())
            } else {
                None
            };
            out.push(FoundPathAttr { line: pos.line, col: pos.column, value, conditional });
            return;
        }
    }
    // Check for `cfg_attr(...)` or `...::cfg_attr(...)` (arbitrarily nested).
    let mut i = 0usize;
    if matches!((tts.first(), tts.get(1)), (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':')
    {
        i = 2;
    }
    let mut last_ident: Option<String> = None;
    while i < tts.len() {
        if let TokenTree::Ident(id) = &tts[i] {
            last_ident = Some(unraw_ident_str(id));
            i += 1;
            if matches!((tts.get(i), tts.get(i + 1)), (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':')
            {
                i += 2;
                continue;
            }
            break;
        }
        if let TokenTree::Punct(p) = &tts[i]
            && p.as_char() == '$'
        {
            let pos = p.span().start();
            out.push(FoundPathAttr { line: pos.line, col: pos.column, value: None, conditional });
        }
        return;
    }
    if last_ident.as_deref() == Some("cfg_attr") {
        if let Some(TokenTree::Group(g)) = tts.get(i)
            && g.delimiter() == proc_macro2::Delimiter::Parenthesis
        {
            let inner: Vec<TokenTree> = g.stream().into_iter().collect();
            // Fail closed if any top-level `$` metavariable/repetition appears inside `cfg_attr(...)`
            // (e.g., `#[cfg_attr($($args)*)]`, `#[cfg_attr(all() $($rest)*)]`, or
            // `#[cfg_attr(all(), allow(dead_code) $($rest)*)]`).
            if let Some(dollar) = inner.iter().find(|tt| matches!(tt, TokenTree::Punct(p) if p.as_char() == '$')) {
                let pos = dollar.span().start();
                out.push(FoundPathAttr { line: pos.line, col: pos.column, value: None, conditional: true });
                return;
            }
            // Split top-level comma-separated clauses; clause 0 is the cfg predicate, clauses 1.. are attributes.
            let mut clauses: Vec<TokenStream> = Vec::new();
            let mut cur: Vec<TokenTree> = Vec::new();
            for tt in inner {
                if matches!(&tt, TokenTree::Punct(p) if p.as_char() == ',') {
                    clauses.push(cur.into_iter().collect());
                    cur = Vec::new();
                } else {
                    cur.push(tt);
                }
            }
            if !cur.is_empty() {
                clauses.push(cur.into_iter().collect());
            }
            for clause in clauses.into_iter().skip(1) {
                extract_path_attrs_from_tokens(clause, true, out);
            }
        } else {
            // Fail closed on non-parenthesized `#[cfg_attr $g]` / `#[cfg_attr $($g)*]`.
            let pos = tts[0].span().start();
            out.push(FoundPathAttr { line: pos.line, col: pos.column, value: None, conditional: true });
        }
    }
}

fn extract_path_attrs_from_attr(attr: &Attribute, out: &mut Vec<FoundPathAttr>) {
    let tokens = quote_meta_tokens(&attr.meta);
    extract_path_attrs_from_tokens(tokens, false, out);
}

fn quote_meta_tokens(meta: &syn::Meta) -> TokenStream {
    match meta {
        syn::Meta::Path(p) => syn::spanned::Spanned::span(p).into_token_stream_path(p),
        syn::Meta::List(ml) => {
            let mut out = syn::spanned::Spanned::span(&ml.path).into_token_stream_path(&ml.path);
            let mut g = proc_macro2::Group::new(proc_macro2::Delimiter::Parenthesis, ml.tokens.clone());
            g.set_span(ml.delimiter.span().join());
            out.extend([TokenTree::Group(g)]);
            out
        }
        syn::Meta::NameValue(nv) => {
            let mut out = syn::spanned::Spanned::span(&nv.path).into_token_stream_path(&nv.path);
            let mut eq = proc_macro2::Punct::new('=', proc_macro2::Spacing::Alone);
            eq.set_span(nv.eq_token.span());
            out.extend([TokenTree::Punct(eq)]);
            if let Expr::Lit(el) = &nv.value
                && let syn::Lit::Str(ls) = &el.lit
            {
                let mut lit = proc_macro2::Literal::string(&ls.value());
                lit.set_span(ls.span());
                out.extend([TokenTree::Literal(lit)]);
            } else {
                let mut id = proc_macro2::Ident::new("__non_literal", nv.value.span());
                id.set_span(nv.value.span());
                out.extend([TokenTree::Ident(id)]);
            }
            out
        }
    }
}

trait PathTokenExt {
    fn into_token_stream_path(self, path: &syn::Path) -> TokenStream;
}

impl PathTokenExt for Span {
    fn into_token_stream_path(self, path: &syn::Path) -> TokenStream {
        let mut out = TokenStream::new();
        if let Some(lc) = &path.leading_colon {
            let mut c1 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Joint);
            c1.set_span(lc.spans[0]);
            let mut c2 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Alone);
            c2.set_span(lc.spans[1]);
            out.extend([TokenTree::Punct(c1), TokenTree::Punct(c2)]);
        }
        for (idx, seg) in path.segments.iter().enumerate() {
            if idx > 0 {
                let mut c1 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Joint);
                c1.set_span(seg.ident.span());
                let mut c2 = proc_macro2::Punct::new(':', proc_macro2::Spacing::Alone);
                c2.set_span(seg.ident.span());
                out.extend([TokenTree::Punct(c1), TokenTree::Punct(c2)]);
            }
            out.extend([TokenTree::Ident(seg.ident.clone())]);
        }
        out
    }
}

/// Fail-closed raw token pass for `#[path = ...]` / `#[cfg_attr(..., path = ...)]` inside macros
/// (`macro_rules!`, `cfg_if!`, `Verbatim`) that were not already validated via AST `Item::Mod`,
/// as well as standalone `#` tokens (which never appear in valid Rust outside macro attribute
/// pasting like `# $b`, `#! $b`, or `load!(#)`).
fn collect_raw_path_violations(
    stream: TokenStream,
    lines: &[&str],
    rel_path: &Path,
    checked: &HashSet<(usize, usize)>,
    out: &mut Vec<(usize, String)>,
) {
    let file_dir = repo_rel_parent_dir(rel_path);
    fn walk(
        stream: TokenStream,
        lines: &[&str],
        file_dir: &str,
        checked: &HashSet<(usize, usize)>,
        out: &mut Vec<(usize, String)>,
    ) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        let mut i = 0usize;
        while i < tts.len() {
            if matches!(&tts[i], TokenTree::Punct(p) if p.as_char() == '#')
                && !starts_at_slash(lines, tts[i].span().start())
            {
                let bracket_idx = if matches!(tts.get(i + 1), Some(TokenTree::Punct(b)) if b.as_char() == '!') {
                    i + 2
                } else {
                    i + 1
                };
                if let Some(TokenTree::Group(g)) = tts.get(bracket_idx)
                    && g.delimiter() == proc_macro2::Delimiter::Bracket
                    && !starts_at_slash(lines, g.span_open().start())
                {
                    let mut found = Vec::new();
                    extract_path_attrs_from_tokens(g.stream(), false, &mut found);
                    for item in found {
                        if checked.contains(&(item.line, item.col)) {
                            continue;
                        }
                        match item.value {
                            None => out.push((
                                item.line,
                                String::from("non-literal `#[path]` attribute cannot be verified inside ROOTS"),
                            )),
                            Some(val) => {
                                let has_parent_dir = val.split(['/', '\\']).any(|s| s == "..");
                                if has_parent_dir {
                                    out.push((
                                        item.line,
                                        format!("macro-context `#[path = {val:?}]` uses `..` and cannot be verified across expansion sites"),
                                    ));
                                } else {
                                    match normalize_repo_rel(file_dir, &val) {
                                        Some(norm) if is_inside_roots(&norm) && has_valid_rs_filename(&norm) => {}
                                        Some(norm) => out.push((
                                            item.line,
                                            format!(
                                                "`#[path = {val:?}]` resolves to `{norm}`, outside ROOTS or without `.rs` extension"
                                            ),
                                        )),
                                        None => out.push((
                                            item.line,
                                            format!("`#[path = {val:?}]` escapes repository root or uses an absolute/invalid path"),
                                        )),
                                    }
                                }
                            }
                        }
                    }
                    walk(g.stream(), lines, file_dir, checked, out);
                    i = bracket_idx + 1;
                    continue;
                }
                let line = tts[i].span().start().line;
                out.push((
                    line,
                    String::from("standalone `#` token can synthesize an unverifiable `#[path]` attribute"),
                ));
            }
            if let TokenTree::Group(g) = &tts[i] {
                walk(g.stream(), lines, file_dir, checked, out);
            }
            i += 1;
        }
    }
    walk(stream, lines, &file_dir, checked, out);
}

fn collect_all_sites_with_includes(
    file: &syn::File,
    stream: TokenStream,
    lines: &[&str],
    line_info: &[LineInfo<'_>],
    rel_path: &Path,
) -> (Vec<UnsafeSite>, Vec<usize>, Vec<(usize, String)>) {
    let mut collector = SafetyCollector::new(stream.clone(), lines, line_info, rel_path);
    collector.visit_file(file);

    // Fail-closed cross-check: any `unsafe` identifier token, `include!` invocation, or macro
    // `#[path = ...]` in `rustc`'s lexer stream that was not recorded by the AST visitor is caught here.
    let mut raw_positions = Vec::new();
    collect_raw_unsafe_positions(stream.clone(), &mut raw_positions);
    collect_raw_include_lines(stream.clone(), &mut collector.include_lines);
    collect_raw_path_violations(
        stream,
        lines,
        rel_path,
        &collector.checked_path_positions,
        &mut collector.path_violations,
    );
    for (line, col) in raw_positions {
        if !collector.seen_sites.contains(&(line, col)) {
            collector.push_site(UnsafeSite {
                line,
                col,
                unit_start_line: line,
                outer_start_lines: Vec::new(),
                preceded_on_start_line: collector.preceded_on_line(line, col),
                is_unsafe_fn_decl: false,
            });
        }
    }
    (collector.sites, collector.include_lines, collector.path_violations)
}

#[cfg(test)]
fn collect_all_sites(
    file: &syn::File,
    stream: TokenStream,
    lines: &[&str],
    line_info: &[LineInfo<'_>],
) -> Vec<UnsafeSite> {
    collect_all_sites_with_includes(file, stream, lines, line_info, Path::new("src/lib.rs")).0
}

#[cfg(test)]
fn check_file_source(source: &str) -> Result<(usize, Vec<(usize, String)>), String> {
    check_file_source_at(source, Path::new("src/lib.rs"))
}

fn check_file_source_at(source: &str, rel_path: &Path) -> Result<(usize, Vec<(usize, String)>), String> {
    let file = syn::parse_file(source).map_err(|e| e.to_string())?;
    let stream = source.parse::<TokenStream>().map_err(|e| e.to_string())?;
    let lines: Vec<&str> = source.lines().collect();
    let line_info = analyze_lines(&lines, stream.clone());
    let (sites, include_lines, path_violations) =
        collect_all_sites_with_includes(&file, stream, &lines, &line_info, rel_path);

    let mut unsafe_count_on_line: HashMap<usize, usize> = HashMap::new();
    let mut unsafe_lines: HashSet<usize> = HashSet::new();
    for site in &sites {
        *unsafe_count_on_line.entry(site.line).or_insert(0) += 1;
        unsafe_lines.insert(site.line);
    }

    let mut missing = Vec::new();
    let mut reported_lines = HashSet::new();
    for pv in crate::rust_gate::check_closed_policy(&file, crate::rust_gate::GatePolicy { skip_cfg_test: false }) {
        if reported_lines.insert(pv.line) {
            let snippet = lines.get(pv.line.saturating_sub(1)).copied().unwrap_or("").trim().to_owned();
            missing.push((pv.line, format!("closed policy violation ({}): {snippet}", pv.reason)));
        }
    }
    for line in include_lines {
        if reported_lines.insert(line) {
            let snippet = lines.get(line.saturating_sub(1)).copied().unwrap_or("").trim().to_owned();
            missing.push((line, format!("forbidden `include!` macro (bypasses .rs safety scan): {snippet}")));
        }
    }
    for (line, reason) in path_violations {
        if reported_lines.insert(line) {
            let snippet = lines.get(line.saturating_sub(1)).copied().unwrap_or("").trim().to_owned();
            missing.push((line, format!("forbidden `#[path]` ({reason}): {snippet}")));
        }
    }
    for site in &sites {
        if !check_site_justified(site, &line_info, &unsafe_count_on_line, &unsafe_lines)
            && reported_lines.insert(site.line)
        {
            let snippet = lines.get(site.line.saturating_sub(1)).copied().unwrap_or("").trim().to_owned();
            missing.push((site.line, snippet));
        }
    }
    Ok((sites.len(), missing))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Evaluates whether the `unsafe` site on 0-based `index` in `lines` is justified. Accepts
    /// either a complete Rust file or a statement/expression snippet (wrapped in `fn _s() {\n...\n}`).
    fn is_justified(lines: &[&str], index: usize) -> bool {
        let joined = lines.join("\n");
        let (source, offset) = if syn::parse_file(&joined).is_ok() {
            (joined, 0usize)
        } else {
            (format!("fn _s() {{\n{joined}\n}}"), 1usize)
        };
        let target_line = index + 1 + offset;
        let file = syn::parse_file(&source).expect("test snippet must parse as Rust");
        let stream = source.parse::<TokenStream>().expect("test snippet must lex as Rust");
        let src_lines: Vec<&str> = source.lines().collect();
        let line_info = analyze_lines(&src_lines, stream.clone());
        let sites = collect_all_sites(&file, stream, &src_lines, &line_info);

        let mut unsafe_count_on_line: HashMap<usize, usize> = HashMap::new();
        let mut unsafe_lines: HashSet<usize> = HashSet::new();
        for site in &sites {
            *unsafe_count_on_line.entry(site.line).or_insert(0) += 1;
            unsafe_lines.insert(site.line);
        }

        let matching: Vec<&UnsafeSite> = sites.iter().filter(|s| s.line == target_line).collect();
        assert!(!matching.is_empty(), "no unsafe site found on line {} in:\n{source}", index + 1);
        matching.iter().all(|s| check_site_justified(s, &line_info, &unsafe_count_on_line, &unsafe_lines))
    }

    #[test]
    fn finds_unsafe_as_code_and_not_in_text_or_identifiers() {
        assert!(is_unsafe_site("    let x = unsafe { f() };"));
        assert!(is_unsafe_site("unsafe impl Send for T {}"));
        assert!(is_unsafe_site("pub unsafe extern \"C\" fn f() {}"));
        assert!(!is_unsafe_site("    let allow_unsafe = true;"));
        assert!(!is_unsafe_site("    // this is not unsafe"));
        assert!(!is_unsafe_site("    named(&[\"pasted\", \"unsafe\"])"));
        // Char literal `'"'` and raw strings must not hide an `unsafe` later on the line
        assert!(is_unsafe_site("    let q = '\"'; unsafe { f() };"));
        assert!(is_unsafe_site("    let s = r#\"\\\"#; unsafe { f() };"));
        assert!(is_unsafe_site("    foo/*comment*/unsafe { f() }"));
        assert!(!is_unsafe_site("    /* unsafe { f() } */ let x = 1;"));
    }

    #[test]
    fn a_comment_above_justifies_a_site_and_nothing_further_away() {
        let justified_site = ["// SAFETY: the handle is live", "let x = unsafe { f() };"];
        assert!(is_justified(&justified_site, 1));

        let trailing = ["let x = unsafe { f() }; // SAFETY: inline justification"];
        assert!(is_justified(&trailing, 0));

        let bare = ["let y = 1;", "let x = unsafe { f() };"];
        assert!(!is_justified(&bare, 1));

        // SAFETY: (including `// SAFETY:`) inside a string literal does not justify the line
        let string_safety = ["let _ = \"SAFETY: fake\"; unsafe { f() };"];
        assert!(!is_justified(&string_safety, 0));
        let string_slash_safety = ["let _ = \"// SAFETY: fake\"; unsafe { f() };"];
        assert!(!is_justified(&string_slash_safety, 0));

        // The comment above the first site does not justify the second
        let shared = ["// SAFETY: the first", "let a = unsafe { f() };", "let b = unsafe { g() };"];
        assert!(is_justified(&shared, 1));
        assert!(!is_justified(&shared, 2));

        // Only a `// SAFETY: <reason>` directly above counts: not one past code, not an empty one, and not
        // a comment that merely mentions the marker
        let past_code = ["// SAFETY: far away", "let y = 1;", "let x = unsafe { f() };"];
        assert!(!is_justified(&past_code, 2));
        let empty = ["// SAFETY:", "let x = unsafe { f() };"];
        assert!(!is_justified(&empty, 1));
        let empty_trailing = ["let x = unsafe { f() }; // SAFETY:   "];
        assert!(!is_justified(&empty_trailing, 0));
        let mention = ["// see the SAFETY: note below", "let x = unsafe { f() };"];
        assert!(!is_justified(&mention, 1));
        let block = [
            "// SAFETY: the handle is live,",
            "// and nothing else holds it.",
            "#[allow(unsafe_code)]",
            "let x = unsafe { f() };",
        ];
        assert!(is_justified(&block, 3));
        // A statement wrapped by rustfmt is one statement; a loop header between is not
        let wrapped = ["// SAFETY: the handle is live", "let rc =", "    unsafe { f() };"];
        assert!(is_justified(&wrapped, 2));
        let past_loop = ["// SAFETY: the handle is live", "for _ in 0..n {", "    let r = unsafe { f() };", "}"];
        assert!(!is_justified(&past_loop, 2));

        // `# Safety` with non-empty body justifies an `unsafe fn` declaration, not an `unsafe {}` block
        // inside a safe fn, not an empty `# Safety` heading, and not an inner `unsafe {}` on the same line.
        let doc = ["/// # Safety", "/// The caller holds the lock.", "pub unsafe fn f() {}"];
        assert!(is_justified(&doc, 2));
        let doc_blank_line = ["/// # Safety", "///", "/// Pointer must be valid.", "pub unsafe fn f() {}"];
        assert!(is_justified(&doc_blank_line, 3));
        let doc_extern = ["/// # Safety", "/// FFI pointer must be non-null.", "pub unsafe extern \"C\" fn f() {}"];
        assert!(is_justified(&doc_extern, 2));
        let empty_doc = ["/// # Safety", "pub unsafe fn f() {}"];
        assert!(!is_justified(&empty_doc, 1));
        let empty_before_other_heading =
            ["/// # Safety", "/// # Panics", "/// Panics on overflow.", "pub unsafe fn f() {}"];
        assert!(!is_justified(&empty_before_other_heading, 3));
        let inner_unsafe_on_unsafe_fn =
            ["/// # Safety", "/// Caller guarantees invariants.", "pub unsafe fn f() { unsafe { g() } }"];
        assert!(!is_justified(&inner_unsafe_on_unsafe_fn, 2));
        let doc_block = ["/// # Safety", "/// Valid.", "fn f() {", "    unsafe { g() }", "}"];
        assert!(!is_justified(&doc_block, 3));
        let single_line_safe_fn = ["/// # Safety", "/// Valid.", "fn f() { unsafe { g() } }"];
        assert!(!is_justified(&single_line_safe_fn, 2));
        let fn_ptr = ["/// # Safety", "/// Valid.", "let f: fn() = unsafe { g() };"];
        assert!(!is_justified(&fn_ptr, 2));
        let unsafe_fn_ptr = ["/// # Safety", "/// Valid.", "let f: unsafe fn() = h;"];
        assert!(!is_justified(&unsafe_fn_ptr, 2));

        // Audit-8 M15 bypasses:
        let multiline_raw_string =
            ["let _ = r#\"", "// SAFETY: fake inside raw string", "\"#;", "let x = unsafe { f() };"];
        assert!(!is_justified(&multiline_raw_string, 3));
        let multiline_raw_string_no_semi =
            ["let _ = (r#\"", "// SAFETY: fake inside raw string", "\"#,", "unsafe { f() });"];
        assert!(!is_justified(&multiline_raw_string_no_semi, 3));
        let multiline_block_comment = ["/*", "// SAFETY: fake inside block comment", "*/", "let x = unsafe { f() };"];
        assert!(!is_justified(&multiline_block_comment, 3));
        let chained_unsafe = ["// SAFETY: covers first only", "let x = unsafe { a() }", "    + unsafe { b() };"];
        assert!(is_justified(&chained_unsafe, 1));
        assert!(!is_justified(&chained_unsafe, 2));
        let attr_prefixed_unsafe =
            ["// SAFETY: covers first only", "#[allow(unused)] let a = unsafe { f() };", "let b = unsafe { g() };"];
        assert!(is_justified(&attr_prefixed_unsafe, 1));
        assert!(!is_justified(&attr_prefixed_unsafe, 2));
        let attr_prefixed_safe_fn =
            ["// SAFETY: unrelated comment", "#[inline] fn safe_fn() {", "    let x = unsafe { boom() };", "}"];
        assert!(!is_justified(&attr_prefixed_safe_fn, 2));
        let four_slash_doc = ["/// # Safety", "//// not a doc comment", "pub unsafe fn f() {}"];
        assert!(!is_justified(&four_slash_doc, 2));
        let blank_line_gap = ["// SAFETY: separated by blank line", "", "let x = unsafe { boom() };"];
        assert!(!is_justified(&blank_line_gap, 2));
        let block_comment_gap =
            ["// SAFETY: separated by block comment", "/* unrelated */", "let x = unsafe { boom() };"];
        assert!(!is_justified(&block_comment_gap, 2));
        let doc_blank_gap = ["/// # Safety", "/// Valid.", "", "pub unsafe fn f() {}"];
        assert!(!is_justified(&doc_blank_gap, 3));

        // PR #143 review #8 & Audit-9 M8:
        let comma_arm = [
            "match cond {",
            "    // SAFETY: unrelated",
            "    true => safe_call(),",
            "    false => unsafe { boom() },",
            "}",
        ];
        assert!(!is_justified(&comma_arm, 3));
        let multiline_semi_same_line = ["// SAFETY: unrelated", "let _ = \"a", "b\"; unsafe { boom() }"];
        assert!(!is_justified(&multiline_semi_same_line, 2));
        let same_line_semi = ["// SAFETY: covers first only", "safe_stmt(); unsafe { boom() }"];
        assert!(!is_justified(&same_line_semi, 1));
        let double_unsafe_same_line = ["// SAFETY: covers first only", "unsafe { a() }; unsafe { b() }"];
        assert!(!is_justified(&double_unsafe_same_line, 1));
        let brace_separated_unsafes = ["// SAFETY: covers first only", "if cond { unsafe { a() } } unsafe { b() }"];
        assert!(!is_justified(&brace_separated_unsafes, 1));
        let block_then_unsafe = ["// SAFETY: covers block only", "{ safe() } unsafe { boom() }"];
        assert!(!is_justified(&block_then_unsafe, 1));
        let rust2024_unsafe_attr = ["/// # Safety", "/// Valid.", "#[unsafe(no_mangle)] pub fn exported() {}"];
        assert!(!is_justified(&rust2024_unsafe_attr, 2));
        let attr_above_unsafe_fn = ["/// # Safety", "/// Valid.", "#[inline] pub unsafe fn ok_fn() {}"];
        assert!(is_justified(&attr_above_unsafe_fn, 2));

        // Review #11:
        let trailing_double = ["unsafe { a() }; unsafe { b() } // SAFETY: covers b only"];
        assert!(!is_justified(&trailing_double, 0));
        let trailing_multiline_str = ["let _ = \"a", "b\"; unsafe { boom() } // SAFETY: hidden"];
        assert!(!is_justified(&trailing_multiline_str, 1));
        let nested_unsafe = ["// SAFETY: outer only", "let x = unsafe { f(unsafe { boom() }) };"];
        assert!(!is_justified(&nested_unsafe, 1));
        let unsafe_fn_and_block = ["// SAFETY: fn only", "pub unsafe fn f() { unsafe { boom() } }"];
        assert!(!is_justified(&unsafe_fn_and_block, 1));
        let unsafe_attr_steal = ["// SAFETY: unique symbol", "#[unsafe(no_mangle)]", "pub unsafe fn boom() {}"];
        assert!(!is_justified(&unsafe_attr_steal, 2));
        let midline_semi = ["// SAFETY: init only", "init(); let _ =", "    unsafe { boom() };"];
        assert!(!is_justified(&midline_semi, 2));
        let midline_brace = ["// SAFETY: unrelated", "if cond { let _ =", "    unsafe { boom() };", "}"];
        assert!(!is_justified(&midline_brace, 2));

        // Round-2 #9 & #10:
        let multiline_attr_unsafe_no_mangle =
            ["/// # Safety", "/// Valid.", "#[cfg(", "    all()", ")] #[unsafe(no_mangle)] pub fn exported() {}"];
        assert!(!is_justified(&multiline_attr_unsafe_no_mangle, 4));
        let unsafe_impl_raw_fn = ["/// # Safety", "/// Valid.", "unsafe impl r#fn for MyType {}"];
        assert!(!is_justified(&unsafe_impl_raw_fn, 2));
        let extern_unsafe_fn = ["/// # Safety", "/// Valid.", "pub unsafe extern \"C\" fn exported() {}"];
        assert!(is_justified(&extern_unsafe_fn, 2));
        let same_line_open_brace = ["// SAFETY: unrelated", "fn safe_fn() { unsafe { boom() } }"];
        assert!(!is_justified(&same_line_open_brace, 1));
        let same_line_comma_arm = [
            "match cond {",
            "    // SAFETY: covers true arm only",
            "    true => safe(), false => unsafe { boom() },",
            "}",
        ];
        assert!(!is_justified(&same_line_comma_arm, 2));
        let midline_comma_arm = [
            "match cond {",
            "    // SAFETY: covers true arm only",
            "    true => safe(), false =>",
            "        unsafe { boom() },",
            "}",
        ];
        assert!(!is_justified(&midline_comma_arm, 3));
        let paren_tuple_comma = ["// SAFETY: valid", "let (a, b) = unsafe { pair() };"];
        assert!(is_justified(&paren_tuple_comma, 1));
        let paren_arg_comma = ["// SAFETY: valid", "wrap(1, [2, 3],", "    unsafe { call() })"];
        assert!(is_justified(&paren_arg_comma, 2));

        // Round-3 #7: valid lifetime / raw-ident tokens before strings never hide `unsafe`, and
        // unlexable Rust 2024 reserved prefixes fail closed in `check_file_source`.
        for valid_macro in [r#"m!('r "\"", unsafe { boom() }, "a\"");"#, r#"m!(r#r "\"", unsafe { boom() }, "a\"");"#] {
            assert!(is_unsafe_site(valid_macro), "macro tokens must not hide unsafe: {valid_macro}");
            assert!(!is_justified(&[valid_macro], 0));
        }
        for prefix_case in [
            r#"m!('r"\"", unsafe { boom() }, "a\"");"#,
            r#"m!('br"\"", unsafe { boom() }, "a\"");"#,
            r#"m!('cr"\"", unsafe { boom() }, "a\"");"#,
            r#"m!(r#r"\"", unsafe { boom() }, "a\"");"#,
            "m!(\u{00e9}r\"\\\"\", unsafe { boom() }, \"a\\\"\");",
        ] {
            let res = check_file_source(&format!("fn _f() {{ {prefix_case} }}"));
            assert!(
                res.is_err() || matches!(res, Ok((sites, ref missing)) if sites >= 1 && !missing.is_empty()),
                "prefix case must fail closed or report unjustified unsafe: {prefix_case} -> {res:?}"
            );
        }

        // Round-3 #15 & Audit-10 #13 & PR #145 Review #4:
        // Genuine generics (including all-caps `IO<u32, Error>`, `My_Type_<u32, Error>`, turbofish) pass;
        // EVERY comparison/shift pair (including CamelCase unit structs / enum variants `Foo<Bar, Bar> Foo`) rejects!
        for ok_generic in [
            "let x: Result<u32, Error> = unsafe { read(ptr) };",
            "let x: My_Type_<u32, Error> = unsafe { read(ptr) };",
            "let x: IO<u32, Error> = unsafe { read(ptr) };",
        ] {
            assert!(is_justified(&["// SAFETY: ptr is valid.", ok_generic], 1), "must accept generic: {ok_generic}");
        }
        let turbofish_trailing = ["let y = transmute::<u32, f32>(unsafe { raw() }); // SAFETY: same layout"];
        assert!(is_justified(&turbofish_trailing, 0));
        let multiline_cfg_attr = [
            "// SAFETY: exported symbol name is unique.",
            "#[cfg_attr(",
            "    unix,",
            "    unsafe(no_mangle)",
            ")]",
            "pub fn exported() {}",
        ];
        assert!(is_justified(&multiline_cfg_attr, 3));

        for bad_pair in [
            ["let _ = Pair {", "    // SAFETY: x only", "    x: a < b, y: b > a && unsafe { boom() },", "};"],
            ["let _ = Pair {", "    // SAFETY: x only", "    x: a<b, y: b>a && unsafe { boom() },", "};"],
            ["let _ = Pair {", "    // SAFETY: x only", "    x: Foo<Bar, y: Bar> Foo && unsafe { boom() },", "};"],
            ["let _ = [", "    // SAFETY: elem 0 only", "    a<b, b > (0) && unsafe { boom() },", "];"],
            ["let _ = [", "    // SAFETY: elem 0 only", "    Foo<Bar, Bar> Foo && unsafe { boom() },", "];"],
            ["let _ = [", "    // SAFETY: elem 0 only", "    Foo<Bar, Bar>(Foo) && unsafe { boom() },", "];"],
            ["let _ = [", "    // SAFETY: elem 0 only", "    Foo<Bar, Foo<Bar, c>> 1 == 0 && unsafe { boom() },", "];"],
        ] {
            assert!(!is_justified(&bad_pair, 2), "must reject sibling comparison bypass: {bad_pair:?}");
        }
        let nested_generic_then_comma = [
            "match c {",
            "    // SAFETY: arm 1 only",
            "    true => f::<Vec<Result<u32, Error>>>(), false => unsafe { boom() },",
            "}",
        ];
        assert!(!is_justified(&nested_generic_then_comma, 2));
        let unclosed_lt_same_line =
            ["match x {", "    // SAFETY: arm 1 only", "    true if a < b => 1, false => unsafe { boom() },", "}"];
        assert!(!is_justified(&unclosed_lt_same_line, 2));
        let unclosed_lt_two_lines =
            ["match x {", "    // SAFETY: arm 1 only", "    _ if a < b => 1,", "    _ => unsafe { boom() },", "}"];
        assert!(!is_justified(&unclosed_lt_two_lines, 3));
        let post_attr_close_comma_arm = [
            "match x {",
            "    // SAFETY: arm 1 only",
            "    #[cfg_attr(",
            "        unix,",
            "        allow(dead_code)",
            "    )] true => 1,",
            "    false => unsafe { boom() },",
            "}",
        ];
        assert!(!is_justified(&post_attr_close_comma_arm, 6));
        let post_attr_close_same_line = [
            "let _ = [",
            "    // SAFETY: item 1 only",
            "    #[cfg_attr(",
            "        unix,",
            "        allow(dead_code)",
            "    )] 1, unsafe { boom() }",
            "];",
        ];
        assert!(!is_justified(&post_attr_close_same_line, 5));

        // Pit-of-success verifier regression tests:
        // 1. Single-line tuple/array/struct-literal/call `unsafe` inherits its statement unit cleanly:
        for single_line_ok in [
            "let pair = (unsafe { *ptr }, 0);",
            "let pair = (0, unsafe { *ptr });",
            "let arr = [unsafe { *ptr }];",
            "let s = Foo { x: unsafe { *ptr } };",
            "foo(handle, unsafe { *ptr });",
        ] {
            assert!(is_justified(&["// SAFETY: ptr is valid.", single_line_ok], 1), "must accept: {single_line_ok}");
            assert!(
                is_justified(&[&format!("{single_line_ok} // SAFETY: ptr is valid.")], 0),
                "must accept trailing: {single_line_ok}"
            );
        }
        // 2. Rust 2024 `ForeignItem::Verbatim` (`unsafe static`, `#[unsafe(link_name)] safe fn`),
        //    `ForeignItem::Macro`, `Type::Macro`, and `Pat::Macro` are never silently dropped:
        let rust2024_foreign_bad = [
            "// SAFETY: extern block ABI matches C.",
            "unsafe extern \"C\" {",
            "    pub unsafe static FOO: i32;",
            "    #[unsafe(link_name = \"evil\")]",
            "    pub safe fn bar();",
            "    my_mac!(unsafe fn hidden());",
            "}",
        ];
        assert!(is_justified(&rust2024_foreign_bad, 1));
        assert!(!is_justified(&rust2024_foreign_bad, 2));
        assert!(!is_justified(&rust2024_foreign_bad, 3));
        assert!(!is_justified(&rust2024_foreign_bad, 5));
        let rust2024_foreign_ok = [
            "// SAFETY: extern block ABI matches C.",
            "unsafe extern \"C\" {",
            "    // SAFETY: static symbol is valid.",
            "    pub unsafe static FOO: i32;",
            "    // SAFETY: link name matches C symbol.",
            "    #[unsafe(link_name = \"ok\")]",
            "    pub safe fn bar();",
            "}",
        ];
        assert!(is_justified(&rust2024_foreign_ok, 3));
        assert!(is_justified(&rust2024_foreign_ok, 5));
        assert!(!is_justified(&["type F = my_mac!(unsafe fn());"], 0));
        // 3. Same-line sibling call arguments inside multi-line call cannot share arg 0's SAFETY:
        let same_line_call_args = ["foo(", "    // SAFETY: arg 0 only", "    a < b, b > a && unsafe { boom() },", ");"];
        assert!(!is_justified(&same_line_call_args, 2));
        let same_line_method_args =
            ["obj.foo(", "    // SAFETY: arg 0 only", "    a < b, b > a && unsafe { boom() },", ");"];
        assert!(!is_justified(&same_line_method_args, 2));
        let multiline_call_ok = ["// SAFETY: ptr is valid.", "foo(", "    handle,", "    unsafe { *ptr },", ");"];
        assert!(is_justified(&multiline_call_ok, 3));
        let chained_method_above = [
            "// SAFETY: ptr is valid for len bytes.",
            "let x = self",
            "    .reader",
            "    .process(tag, unsafe { std::slice::from_raw_parts(ptr, len) });",
        ];
        assert!(is_justified(&chained_method_above, 3));
        let chained_method_trailing = [
            "let x = self",
            "    .reader",
            "    .process(tag, unsafe { std::slice::from_raw_parts(ptr, len) }); // SAFETY: ptr is valid.",
        ];
        assert!(is_justified(&chained_method_trailing, 2));

        // Round-2 Review (H2, H3, M4, M5, M6, M7, L4):
        // H2: `else if` condition must NEVER borrow `// SAFETY:` from the outer `if`:
        let else_if_bypass = [
            "// SAFETY: covers only cond1",
            "if cond1 {",
            "    safe_work();",
            "} else if unsafe { boom() } {",
            "    pwn();",
            "}",
        ];
        assert!(!is_justified(&else_if_bypass, 3));
        let single_line_else_if = ["// SAFETY: covers if only", "if cond { safe(); } else if unsafe { boom() } {}"];
        assert!(!is_justified(&single_line_else_if, 1));

        // H3: `macro_rules!` and braced macro invocations must NEVER share outer `// SAFETY:`:
        let macro_rules_bypass = [
            "// SAFETY: unrelated comment on macro",
            "macro_rules! m {",
            "    (a) => { safe_a() };",
            "    (b) => { safe_b(); unsafe { boom() } };",
            "}",
        ];
        assert!(!is_justified(&macro_rules_bypass, 3));
        let braced_macro_bypass = [
            "// SAFETY: unrelated",
            "cfg_if! {",
            "    if #[cfg(unix)] {",
            "        fn evil() { unsafe { boom() } }",
            "    }",
            "}",
        ];
        assert!(!is_justified(&braced_macro_bypass, 3));
        let macro_rules_ok = [
            "macro_rules! m {",
            "    // SAFETY: macro caller upholds invariant.",
            "    (b) => { unsafe { ok() } };",
            "}",
        ];
        assert!(is_justified(&macro_rules_ok, 2));

        // M4 & M5: `..unsafe { *ptr }` struct update & multi-line rustfmt-wrapped struct/array/tuple:
        let struct_rest_inner =
            ["let s = Foo {", "    a: 1,", "    // SAFETY: ptr is valid.", "    ..unsafe { *ptr }", "};"];
        assert!(is_justified(&struct_rest_inner, 3));
        let struct_rest_outer =
            ["// SAFETY: ptr is valid.", "let s = Foo {", "    a: 1,", "    ..unsafe { *ptr }", "};"];
        assert!(is_justified(&struct_rest_outer, 3));
        let struct_rest_same_line_bad =
            ["let s = Foo {", "    // SAFETY: a only", "    a: 1, ..unsafe { boom() }", "};"];
        assert!(!is_justified(&struct_rest_same_line_bad, 2));
        let wrapped_struct_ok = ["// SAFETY: ptr is valid.", "let s = Foo {", "    x: unsafe { *ptr },", "};"];
        assert!(is_justified(&wrapped_struct_ok, 2));
        let wrapped_arr_ok = ["// SAFETY: ptr is valid.", "let arr = [", "    unsafe { *ptr },", "];"];
        assert!(is_justified(&wrapped_arr_ok, 2));
        let wrapped_tuple_ok = ["// SAFETY: ptr is valid.", "let pair = (", "    unsafe { *ptr },", "    0,", ");"];
        assert!(is_justified(&wrapped_tuple_ok, 2));
        let inner_field_no_leak =
            ["let s = Foo {", "    // SAFETY: x only", "    x: safe(),", "    y: unsafe { boom() },", "};"];
        assert!(!is_justified(&inner_field_no_leak, 3));

        // M6 & M7: Attributes above `/// # Safety` or `#[unsafe(no_mangle)]`, plus `///` / `/** */` doc comments:
        let cfg_above_doc_safety =
            ["#[cfg(unix)]", "/// # Safety", "/// File descriptor is open.", "pub unsafe fn close_fd(fd: i32) {}"];
        assert!(is_justified(&cfg_above_doc_safety, 3));
        let cfg_above_unsafe_attr = [
            "// SAFETY: symbol name is unique.",
            "#[cfg(unix)]",
            "#[unsafe(no_mangle)]",
            "pub extern \"C\" fn sym() {}",
        ];
        assert!(is_justified(&cfg_above_unsafe_attr, 2));
        let impl_const_doc = [
            "struct S;",
            "impl S {",
            "    /// Pointer sentinel.",
            "    // SAFETY: valid dangling pointer.",
            "    const SENTINEL: *const u8 =",
            "        unsafe { core::ptr::NonNull::dangling().as_ptr() };",
            "}",
        ];
        assert!(is_justified(&impl_const_doc, 5));
        let type_doc_safety = [
            "/// FFI callback.",
            "// SAFETY: matches C signature.",
            "#[allow(dead_code)]",
            "type Cb = unsafe extern \"C\" fn();",
        ];
        assert!(is_justified(&type_doc_safety, 3));
        let block_doc_safety =
            ["/**", " * Block doc.", " */", "// SAFETY: caller holds lock.", "#[inline]", "pub unsafe fn f() {}"];
        assert!(is_justified(&block_doc_safety, 5));

        // L4: `is_unsafe_site` handles single lines with unclosed delimiters, leading closing
        // delimiters, string continuations, and partial block comments:
        assert!(is_unsafe_site("    let x = unsafe {"));
        assert!(is_unsafe_site("pub unsafe fn foo("));
        assert!(is_unsafe_site("unsafe impl Send for Foo {"));
        assert!(is_unsafe_site("} else if unsafe { *ptr } {"));
        assert!(is_unsafe_site(") -> unsafe fn() {"));
        assert!(is_unsafe_site("]); unsafe { f() }"));
        assert!(is_unsafe_site("unsafe { foo(\"hello \\"));
        assert!(is_unsafe_site("unsafe { /*/"));
        assert!(!is_unsafe_site("    let s = \"unsafe {"));
        assert!(!is_unsafe_site("    let s = \"hello \\"));
        assert!(!is_unsafe_site("    /* unsafe {"));
        assert!(!is_unsafe_site("    /* unsafe /"));

        // Re-verification regressions:
        // 1. `rustfmt`-formatted `} else if unsafe { *ptr } {` justified above/inline/trailing:
        let else_if_above_ok = [
            "if cond1 {",
            "    safe_work();",
            "// SAFETY: ptr is valid.",
            "} else if unsafe { *ptr } {",
            "    ok();",
            "}",
        ];
        assert!(is_justified(&else_if_above_ok, 3));
        let else_if_inline_ok = [
            "if cond1 {",
            "    safe_work();",
            "} else if",
            "    // SAFETY: ptr is valid.",
            "    unsafe { *ptr }",
            "{",
            "    ok();",
            "}",
        ];
        assert!(is_justified(&else_if_inline_ok, 4));
        let else_if_trailing_ok = [
            "if cond1 {",
            "    safe_work();",
            "} else if unsafe { *ptr } { // SAFETY: ptr is valid.",
            "    ok();",
            "}",
        ];
        assert!(is_justified(&else_if_trailing_ok, 2));

        // 2. Parenthesized `macro_rules!`, multi-item `foo!(...)`, and `{ safe() } unsafe { boom() }`:
        let paren_macro_rules_bypass = [
            "// SAFETY: unrelated comment on macro",
            "macro_rules! m (",
            "    (a) => { safe_a() };",
            "    (b) => { unsafe { boom() } };",
            ");",
        ];
        assert!(!is_justified(&paren_macro_rules_bypass, 3));
        let paren_multi_fn_macro_bypass =
            ["// SAFETY: unrelated comment", "foo!(", "    fn safe() {}", "    fn evil() { unsafe { boom() } }", ");"];
        assert!(!is_justified(&paren_multi_fn_macro_bypass, 3));
        let macro_block_then_unsafe = [
            "macro_rules! m {",
            "    // SAFETY: covers only `{ safe() }`!",
            "    () => { { safe() } unsafe { boom() } };",
            "}",
        ];
        assert!(!is_justified(&macro_block_then_unsafe, 2));
        let macro_struct_arg_above = [
            "struct Foo { x: i32 }",
            "fn t(p: *const Foo) {",
            "    // SAFETY: p is valid.",
            "    assert_eq!(Foo { x: 1 }, unsafe { *p });",
            "}",
        ];
        assert!(is_justified(&macro_struct_arg_above, 3));
        let macro_struct_arg_trailing = [
            "struct Foo { x: i32 }",
            "fn t(p: *const Foo) {",
            "    assert_eq!(Foo { x: 1 }, unsafe { *p }); // SAFETY: p is valid.",
            "}",
        ];
        assert!(is_justified(&macro_struct_arg_trailing, 2));
        let macro_struct_arg_multiline = [
            "struct Foo { x: i32 }",
            "fn t(p: *const Foo) {",
            "    // SAFETY: p is valid.",
            "    assert_eq!(",
            "        Foo { x: 1 },",
            "        unsafe { *p },",
            "    );",
            "}",
        ];
        assert!(is_justified(&macro_struct_arg_multiline, 5));
        let macro_struct_arg_same_line_bad = [
            "struct Foo { x: i32 }",
            "fn t(p: *const Foo) {",
            "    assert_eq!(",
            "        // SAFETY: covers Foo only",
            "        Foo { x: 1 }, unsafe { *p },",
            "    );",
            "}",
        ];
        assert!(!is_justified(&macro_struct_arg_same_line_bad, 4));

        // 3. `#[doc(hidden)]` and inline `/** doc */` with `// SAFETY:` or `/// # Safety`:
        let doc_hidden_safety =
            ["// SAFETY: caller upholds invariant.", "#[doc(hidden)]", "pub unsafe fn __internal() {}"];
        assert!(is_justified(&doc_hidden_safety, 2));
        let doc_hidden_doc_safety =
            ["/// # Safety", "/// Caller upholds invariant.", "#[doc(hidden)]", "pub unsafe fn __internal() {}"];
        assert!(is_justified(&doc_hidden_doc_safety, 3));
        let doc_hidden_single_line = ["// SAFETY: valid.", "#[doc(hidden)] pub unsafe fn __internal() {}"];
        assert!(is_justified(&doc_hidden_single_line, 1));
        let inline_block_doc_ok = ["// SAFETY: valid.", "/** doc */ pub unsafe fn f() {}"];
        assert!(is_justified(&inline_block_doc_ok, 1));

        // 4. PR #145 Round-3 regressions (#9 inline expression blocks, #10 field/variant attrs,
        //    #11 macro `/// # Safety` on `unsafe fn`, #12 raw lifetimes `'r#unsafe`):
        let inline_if_above =
            ["// SAFETY: ptr is valid when cond is true.", "let x = if cond { unsafe { *ptr } } else { 0 };"];
        assert!(is_justified(&inline_if_above, 1));
        let inline_if_trailing = ["let x = if cond { unsafe { *ptr } } else { 0 }; // SAFETY: ptr is valid."];
        assert!(is_justified(&inline_if_trailing, 0));
        let inline_const_trailing = ["const X: i32 = const { unsafe { *PTR } }; // SAFETY: PTR is valid."];
        assert!(is_justified(&inline_const_trailing, 0));
        let inline_async_trailing = ["let fut = async { unsafe { *ptr } }; // SAFETY: ptr is valid."];
        assert!(is_justified(&inline_async_trailing, 0));
        let inline_match_arm = [
            "match opt {",
            "    // SAFETY: ptr is valid.",
            "    Some(ptr) => { unsafe { *ptr } }",
            "    None => 0,",
            "}",
        ];
        assert!(is_justified(&inline_match_arm, 2));
        // Multi-statement inline blocks & fn bodies MUST remain rejected:
        let multi_stmt_inline_bad = ["// SAFETY: covers safe() only", "let x = { safe(); unsafe { boom() } };"];
        assert!(!is_justified(&multi_stmt_inline_bad, 1));
        let fn_body_single_line_bad = ["// SAFETY: covers fn only", "fn safe_fn() { unsafe { boom() } }"];
        assert!(!is_justified(&fn_body_single_line_bad, 1));

        let struct_field_attr_ok = [
            "struct Callbacks {",
            "    id: u32,",
            "    // SAFETY: matches C library callback signature.",
            "    #[allow(dead_code)]",
            "    on_event: unsafe extern \"C\" fn(i32),",
            "}",
        ];
        assert!(is_justified(&struct_field_attr_ok, 4));
        let enum_variant_attr_ok = [
            "enum Cb {",
            "    None,",
            "    // SAFETY: matches C signature.",
            "    #[allow(dead_code)]",
            "    Raw(unsafe extern \"C\" fn(i32)),",
            "}",
        ];
        assert!(is_justified(&enum_variant_attr_ok, 4));

        let macro_doc_safety_ok = [
            "cfg_if::cfg_if! {",
            "    if #[cfg(unix)] {",
            "        /// # Safety",
            "        /// `fd` must be an open file descriptor.",
            "        pub unsafe fn close_fd(fd: i32) {}",
            "    }",
            "}",
        ];
        assert!(is_justified(&macro_doc_safety_ok, 4));
        let macro_bare_fn_doc_bad = [
            "cfg_if::cfg_if! {",
            "    if #[cfg(unix)] {",
            "        /// # Safety",
            "        /// Not a fn decl.",
            "        type Cb = unsafe extern \"C\" fn();",
            "    }",
            "}",
        ];
        assert!(!is_justified(&macro_bare_fn_doc_bad, 4));
        let macro_tuple_bare_fn_doc_bad = [
            "cfg_if::cfg_if! {",
            "    if #[cfg(unix)] {",
            "        /// # Safety",
            "        /// Not a fn decl.",
            "        struct S(unsafe fn());",
            "    }",
            "}",
        ];
        assert!(!is_justified(&macro_tuple_bare_fn_doc_bad, 4));

        assert!(!is_unsafe_site("fn f<'r#unsafe>(x: &'r#unsafe str) {}"));
        assert!(is_unsafe_site("fn f<'r#unsafe>(x: &'r#unsafe str) { unsafe { ok() } }"));

        // 5. PR #145 Round-4 regressions (#15-#20):
        // #15: same-line comma followed by nested `(...)`/`[...]` group in macro call:
        let macro_nested_comma_bad = [
            "fn t(p: *const i32) {",
            "    let _ = assert_eq!(",
            "        // SAFETY: covers only first argument `1`",
            "        1, foo(unsafe { *p }),",
            "    );",
            "}",
        ];
        assert!(!is_justified(&macro_nested_comma_bad, 3));
        let macro_nested_bracket_bad = [
            "fn t(p: *const i32) {",
            "    let _ = dbg!(",
            "        // SAFETY: covers only safe()",
            "        safe(), [unsafe { *p }],",
            "    );",
            "}",
        ];
        assert!(!is_justified(&macro_nested_bracket_bad, 3));

        // #16: standalone block followed by prefix operator `*`/`&`/`!`/`-`/`<`/`|` in macro:
        let macro_block_star_bad = [
            "macro_rules! m {",
            "    // SAFETY: covers only `{ safe() }`!",
            "    () => { { safe() } *unsafe { ptr } = 1; };",
            "}",
        ];
        assert!(!is_justified(&macro_block_star_bad, 2));
        let macro_fn_then_star_bad = [
            "// SAFETY: covers only `fn safe() {}`!",
            "my_mac!(",
            "    fn safe() {}",
            "    *unsafe { ptr } = 1;",
            ");",
        ];
        assert!(!is_justified(&macro_fn_then_star_bad, 3));

        // #17: inner `#![...]` must not inherit outer item's `// SAFETY:`, and `#[cfg_attr]` comma sibling:
        let inner_attr_steal_bad =
            ["// SAFETY: covers only `mod m`!", "mod m {", "    #![cfg_attr(unix, unsafe(no_mangle))]", "}"];
        assert!(!is_justified(&inner_attr_steal_bad, 2));
        let cfg_attr_sibling_bad = [
            "#[cfg_attr(",
            "    unix,",
            "    // SAFETY: covers only `allow(dead_code)`!",
            "    allow(dead_code), unsafe(no_mangle),",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&cfg_attr_sibling_bad, 3));

        // #18: single-line `if ... else { unsafe { ... } }`, semicolon inline blocks, rustfmt-wrapped
        //      and attributed inline blocks, and single-line `struct`/`enum`/`match`:
        let single_line_if_else_above =
            ["// SAFETY: ptr is non-null in else branch.", "let x = if ptr.is_null() { 0 } else { unsafe { *ptr } };"];
        assert!(is_justified(&single_line_if_else_above, 1));
        let single_line_if_else_trailing =
            ["let x = if ptr.is_null() { 0 } else { unsafe { *ptr } }; // SAFETY: ptr is non-null."];
        assert!(is_justified(&single_line_if_else_trailing, 0));
        let single_stmt_semi_block =
            ["// SAFETY: ptr is valid.", "if cond { unsafe { core::ptr::drop_in_place(ptr) }; }"];
        assert!(is_justified(&single_stmt_semi_block, 1));
        let single_stmt_return_trailing = ["if cond { return unsafe { *ptr }; } // SAFETY: ptr is valid."];
        assert!(is_justified(&single_stmt_return_trailing, 0));
        let wrapped_inline_if = ["// SAFETY: ptr is valid.", "let x =", "    if cond { unsafe { *ptr } } else { 0 };"];
        assert!(is_justified(&wrapped_inline_if, 2));
        let attr_inline_if = [
            "// SAFETY: ptr is valid.",
            "#[allow(clippy::if_not_else)]",
            "if !ptr.is_null() { unsafe { *ptr } } else { 0 }",
        ];
        assert!(is_justified(&attr_inline_if, 2));
        let single_line_struct_ok = ["// SAFETY: matches C signature.", "struct Cb { f: unsafe extern \"C\" fn() }"];
        assert!(is_justified(&single_line_struct_ok, 1));
        let single_line_enum_ok = ["// SAFETY: matches C signature.", "enum Cb { Raw(unsafe extern \"C\" fn()) }"];
        assert!(is_justified(&single_line_enum_ok, 1));
        let single_line_match_ok =
            ["// SAFETY: ptr is valid.", "let y = match opt { Some(p) => unsafe { *p }, None => 0 };"];
        assert!(is_justified(&single_line_match_ok, 1));

        // #19: braced macros (`cfg_if!`) with `#[inline]` / wrapped `let`, plus attributed struct field / wrapped call arg:
        let cfg_if_inline_doc_ok = [
            "cfg_if::cfg_if! {",
            "    if #[cfg(unix)] {",
            "        /// # Safety",
            "        /// `fd` must be an open file descriptor.",
            "        #[inline]",
            "        pub unsafe fn close_fd(fd: i32) {}",
            "    }",
            "}",
        ];
        assert!(is_justified(&cfg_if_inline_doc_ok, 5));
        let cfg_if_wrapped_let_ok = [
            "cfg_if::cfg_if! {",
            "    if #[cfg(unix)] {",
            "        // SAFETY: valid call.",
            "        let rc =",
            "            unsafe { close(fd) };",
            "    }",
            "}",
        ];
        assert!(is_justified(&cfg_if_wrapped_let_ok, 4));
        let struct_field_cfg_ok = [
            "let s = Foo {",
            "    a: 1,",
            "    // SAFETY: ptr is valid.",
            "    #[cfg(unix)]",
            "    b: unsafe { *ptr },",
            "};",
        ];
        assert!(is_justified(&struct_field_cfg_ok, 4));
        let call_wrapped_arg_ok = [
            "foo(",
            "    handle,",
            "    // SAFETY: ptr is valid.",
            "    wrap(",
            "        unsafe { *ptr },",
            "    ),",
            ");",
        ];
        assert!(is_justified(&call_wrapped_arg_ok, 4));

        // #20: same-line sibling `FnArg`, `BareFnArg`, and `Type::Tuple` elements:
        let fn_arg_sibling_bad =
            ["fn register(", "    // SAFETY: covers only `a`", "    a: u32, b: unsafe extern \"C\" fn(),", ") {}"];
        assert!(!is_justified(&fn_arg_sibling_bad, 2));
        let bare_fn_arg_sibling_bad =
            ["type Cb = fn(", "    // SAFETY: covers only `u32`", "    u32, unsafe extern \"C\" fn(),", ");"];
        assert!(!is_justified(&bare_fn_arg_sibling_bad, 2));
        let tuple_type_sibling_bad =
            ["type Pair = (", "    // SAFETY: covers only `u32`", "    u32, unsafe extern \"C\" fn(),", ");"];
        assert!(!is_justified(&tuple_type_sibling_bad, 2));

        // 6. Verifier C regressions (wrapped `cur_unit_preceded`, exact brace expression continuation,
        //    nested macro call/tuple commas, nested `cfg_attr`, and remaining comma-delimited AST lists):
        let macro_wrapped_semi_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: covers only `safe()`!",
            "        safe(); let x =",
            "            unsafe { *$p };",
            "    };",
            "}",
        ];
        assert!(!is_justified(&macro_wrapped_semi_bad, 4));
        let macro_wrapped_brace_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: covers only `if cond`!",
            "        if cond { let x =",
            "            unsafe { *$p };",
            "        }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&macro_wrapped_brace_bad, 4));
        let macro_wrapped_comma_bad =
            ["my_mac! {", "    // SAFETY: covers only `a`!", "    a, b +", "        unsafe { *p },", "}"];
        assert!(!is_justified(&macro_wrapped_comma_bad, 3));
        let macro_if_star_bad = [
            "macro_rules! m {",
            "    // SAFETY: covers only `if cond { safe(); }`!",
            "    ($p:expr) => { if cond { safe(); } *unsafe { $p } = 1; };",
            "}",
        ];
        assert!(!is_justified(&macro_if_star_bad, 2));
        let macro_fn_ret_star_bad = [
            "// SAFETY: covers only `fn safe() -> i32 { 0 }`!",
            "my_mac!(",
            "    fn safe() -> i32 { 0 } *unsafe { ptr } = 1;",
            ");",
        ];
        assert!(!is_justified(&macro_fn_ret_star_bad, 2));
        let macro_block_arg_ok = ["// SAFETY: ptr is valid.", "assert_eq!({ 1 + 2 }, unsafe { *ptr });"];
        assert!(is_justified(&macro_block_arg_ok, 1));
        let macro_if_arg_ok = ["// SAFETY: ptr is valid.", "assert_eq!(if cond { 1 } else { 2 }, unsafe { *ptr });"];
        assert!(is_justified(&macro_if_arg_ok, 1));
        let macro_if_arg_multi_ok =
            ["// SAFETY: ptr is valid.", "assert_eq!(", "    if cond { 1 } else { 2 },", "    unsafe { *ptr },", ");"];
        assert!(is_justified(&macro_if_arg_multi_ok, 3));
        let macro_nested_call_comma_ok = [
            "fn t(p: *const i32) {",
            "    assert_eq!(",
            "        // SAFETY: p is valid.",
            "        foo(1, unsafe { *p }),",
            "        expected,",
            "    );",
            "}",
        ];
        assert!(is_justified(&macro_nested_call_comma_ok, 3));
        let macro_nested_tuple_comma_ok = [
            "fn t(p: *const i32) {",
            "    // SAFETY: p is valid.",
            "    assert_eq!(",
            "        (0, unsafe { *p }),",
            "        expected,",
            "    );",
            "}",
        ];
        assert!(is_justified(&macro_nested_tuple_comma_ok, 3));
        let nested_cfg_attr_outer_ok = [
            "// SAFETY: symbol name is unique on Linux.",
            "#[cfg_attr(",
            "    all(unix, feature = \"ffi\"),",
            "    cfg_attr(target_os = \"linux\", unsafe(no_mangle))",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&nested_cfg_attr_outer_ok, 3));
        let nested_cfg_attr_inner_ok = [
            "#[cfg_attr(",
            "    all(unix, feature = \"ffi\"),",
            "    // SAFETY: symbol name is unique on Linux.",
            "    cfg_attr(target_os = \"linux\", unsafe(no_mangle))",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&nested_cfg_attr_inner_ok, 3));
        let cfg_attr_pred_same_line_ok =
            ["// SAFETY: symbol name is unique.", "#[cfg_attr(", "    unix, unsafe(no_mangle)", ")]", "pub fn f() {}"];
        assert!(is_justified(&cfg_attr_pred_same_line_ok, 2));
        let angle_generic_sibling_bad =
            ["type Cb = Result<", "    // SAFETY: covers only `u32`!", "    u32, unsafe extern \"C\" fn(),", ">;"];
        assert!(!is_justified(&angle_generic_sibling_bad, 2));
        let paren_generic_sibling_bad =
            ["type F = dyn Fn(", "    // SAFETY: covers only `u32`!", "    u32, unsafe extern \"C\" fn(),", ");"];
        assert!(!is_justified(&paren_generic_sibling_bad, 2));
        let closure_param_sibling_bad =
            ["let f = |", "    // SAFETY: covers only `a`!", "    a: u32, b: unsafe extern \"C\" fn(),", "| {};"];
        assert!(!is_justified(&closure_param_sibling_bad, 2));
        let where_pred_sibling_bad = [
            "fn f<T, U>()",
            "where",
            "    // SAFETY: covers only `T`!",
            "    T: Copy, U: From<unsafe extern \"C\" fn()>,",
            "{}",
        ];
        assert!(!is_justified(&where_pred_sibling_bad, 3));
        let pat_tuple_const_sibling_bad = [
            "match x {",
            "    (",
            "        // SAFETY: covers only `1`!",
            "        1, const { unsafe { boom() } },",
            "    ) => {}",
            "    _ => {}",
            "}",
        ];
        assert!(!is_justified(&pat_tuple_const_sibling_bad, 3));
        // Verifier C re-audit regressions: `else if` inside macros and `visit_generics` same-line siblings:
        let macro_multiline_else_if_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: covers only `if cond`!",
            "        if cond {",
            "            safe();",
            "        } else if unsafe { *$p } {",
            "            pwn();",
            "        }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&macro_multiline_else_if_bad, 5));
        let macro_paren_else_if_bad = [
            "// SAFETY: covers only `if cond`!",
            "my_mac!(",
            "    if cond {",
            "        safe();",
            "    } else if unsafe { boom() } {",
            "        pwn();",
            "    }",
            ");",
        ];
        assert!(!is_justified(&macro_paren_else_if_bad, 4));
        let macro_single_else_if_bad = [
            "macro_rules! m {",
            "    // SAFETY: covers only `if cond`!",
            "    ($p:expr) => { if cond { safe(); } else if unsafe { *$p } {} };",
            "}",
        ];
        assert!(!is_justified(&macro_single_else_if_bad, 2));
        let generic_type_sibling_bad =
            ["struct S<", "    // SAFETY: covers only `T`!", "    T, U = unsafe extern \"C\" fn(),", ">(T, U);"];
        assert!(!is_justified(&generic_type_sibling_bad, 2));
        let generic_const_sibling_bad =
            ["fn f<", "    // SAFETY: covers only `T`!", "    T, const N: usize = { unsafe { boom() } },", ">() {}"];
        assert!(!is_justified(&generic_const_sibling_bad, 2));

        // PR #145 R5 regressions: parse-first macros, macro_rules! inline expr groups & turbofish,
        // `scan_attr_tokens_inner` `;` / `{}` isolation, single-line semicolon `if/else`,
        // `rustfmt` `} else if` in `macro_rules!`, nested multi-line `cfg_attr`, stacked attrs.
        let r5_macro_struct_lit_ok =
            ["// SAFETY: `p` is valid.", "assert_eq!(Foo { x: unsafe { *p } }, Foo { x: 1 });"];
        assert!(is_justified(&r5_macro_struct_lit_ok, 1));
        let r5_macro_inline_if_ok =
            ["// SAFETY: `p` is valid when `cond` is true.", "assert_eq!(if cond { unsafe { *p } } else { 0 }, 42);"];
        assert!(is_justified(&r5_macro_inline_if_ok, 1));
        let r5_macro_inline_match_trailing_ok =
            ["assert_eq!(match opt { Some(p) => unsafe { *p }, None => 0 }, 1); // SAFETY: `p` is valid."];
        assert!(is_justified(&r5_macro_inline_match_trailing_ok, 0));
        let r5_println_inline_if_ok =
            ["// SAFETY: `p` is valid.", "println!(\"{}\", if cond { unsafe { *p } } else { 0 });"];
        assert!(is_justified(&r5_println_inline_if_ok, 1));
        let r5_macro_rules_tuple_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: `$p` is valid.",
            "        let pair = (0, unsafe { *$p });",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_tuple_ok, 3));
        let r5_macro_rules_assert_trailing_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        assert_eq!(1, unsafe { *$p }); // SAFETY: `$p` is valid.",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_assert_trailing_ok, 2));
        let r5_thread_local_tuple_ok = [
            "thread_local! {",
            "    // SAFETY: `init()` upholds invariants.",
            "    static PAIR: (i32, i32) = (0, unsafe { init() });",
            "}",
        ];
        assert!(is_justified(&r5_thread_local_tuple_ok, 2));
        let r5_macro_turbofish_ok = [
            "assert_eq!(",
            "    // SAFETY: `u32` and `f32` have identical layout.",
            "    core::mem::transmute::<u32, f32>(unsafe { *p }),",
            "    0.0,",
            ");",
        ];
        assert!(is_justified(&r5_macro_turbofish_ok, 2));
        let r5_macro_rules_generic_type_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: `$p` is valid.",
            "        let x: Result<u32, ()> =",
            "            unsafe { read_result($p) };",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_generic_type_ok, 4));
        let r5_attr_semi_same_line_bad = [
            "#[cfg_attr(",
            "    not(all()),",
            "    // SAFETY: covers only `safe()`!",
            "    my_attr(safe(); unsafe { boom() })",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&r5_attr_semi_same_line_bad, 3));
        let r5_attr_semi_multiline_bad = [
            "// SAFETY: covers only `safe()`!",
            "#[cfg_attr(",
            "    not(all()),",
            "    my_attr(",
            "        safe();",
            "        unsafe { boom() }",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&r5_attr_semi_multiline_bad, 5));
        let r5_attr_brace_block_bad = [
            "// SAFETY: covers only `{ safe() }`!",
            "#[cfg_attr(",
            "    not(all()),",
            "    my_attr({ safe() } unsafe { boom() })",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&r5_attr_brace_block_bad, 3));
        let r5_single_line_if_semi_else_ok =
            ["// SAFETY: `p` is valid when `!cond`.", "if cond { return 0; } else { return unsafe { *p }; }"];
        assert!(is_justified(&r5_single_line_if_semi_else_ok, 1));
        let r5_macro_rules_else_if_above_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        if cond1 {",
            "            safe_work();",
            "        // SAFETY: `$p` is valid.",
            "        } else if unsafe { *$p } {",
            "            ok();",
            "        }",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_else_if_above_ok, 5));
        let r5_macro_rules_else_if_trailing_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        if cond1 {",
            "            safe_work();",
            "        } else if unsafe { *$p } { // SAFETY: `$p` is valid.",
            "            ok();",
            "        }",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_else_if_trailing_ok, 4));
        let r5_macro_wrapped_arg_ok = [
            "assert_eq!(",
            "    expected(),",
            "    // SAFETY: `p` is valid.",
            "    wrap(",
            "        unsafe { *p },",
            "    ),",
            ");",
        ];
        assert!(is_justified(&r5_macro_wrapped_arg_ok, 4));
        let r5_nested_multiline_cfg_attr_ok = [
            "#[cfg_attr(",
            "    all(unix, feature = \"ffi\"),",
            "    // SAFETY: symbol name is unique on Linux.",
            "    cfg_attr(",
            "        target_os = \"linux\",",
            "        unsafe(no_mangle),",
            "    ),",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&r5_nested_multiline_cfg_attr_ok, 5));
        let r5_macro_rules_stacked_attrs_ok = [
            "macro_rules! export_fn {",
            "    ($name:ident) => {",
            "        // SAFETY: symbol name is unique.",
            "        #[cfg(unix)]",
            "        #[unsafe(no_mangle)]",
            "        pub extern \"C\" fn $name() {}",
            "    };",
            "}",
        ];
        assert!(is_justified(&r5_macro_rules_stacked_attrs_ok, 4));
        // Negative check: `macro_rules!` single-line arm sibling & multi-line tuple sibling remain rejected.
        let r5_macro_rules_single_line_arm_sibling_bad = [
            "// SAFETY: covers only arm 1!",
            "macro_rules! m { ($p:expr) => { safe() }, ($q:expr) => { unsafe { *$q } } }",
        ];
        assert!(!is_justified(&r5_macro_rules_single_line_arm_sibling_bad, 1));
        let r5_macro_rules_multiline_tuple_sibling_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let pair = (",
            "            // SAFETY: covers only `0`!",
            "            0, unsafe { *$p }",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&r5_macro_rules_multiline_tuple_sibling_bad, 4));

        // PR #145 R5 Verifier C regressions (Defects 1–5):
        // Defect 1: `outer_start_lines` must never leak across `;`, multi-line `=> { ... }`, or `} else if`.
        let vc_1a_arm_leak = [
            "macro_rules! m {",
            "    // SAFETY: covers only `safe()`!",
            "    ($p:expr) => {",
            "        safe();",
            "        let y = 123;",
            "        unsafe { *$p }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_1a_arm_leak, 5));
        let vc_1b_match_arm_leak = [
            "macro_rules! m {",
            "    ($v:expr, $p:expr) => {",
            "        match $v {",
            "            // SAFETY: covers only `safe()`!",
            "            Some(x) => {",
            "                safe(x);",
            "                unsafe { *$p }",
            "            }",
            "            None => 0,",
            "        }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_1b_match_arm_leak, 6));
        let vc_1c_else_if_arm_leak = [
            "macro_rules! m {",
            "    // SAFETY: covers only `if cond`!",
            "    ($p:expr) => {",
            "        if cond {",
            "            safe();",
            "        } else if unsafe { *$p } {",
            "            pwn();",
            "        }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_1c_else_if_arm_leak, 5));
        let vc_1d_paren_semi_leak = [
            "my_mac!(",
            "    // SAFETY: covers only `safe()`!",
            "    inner(",
            "        safe();",
            "        unsafe { boom() }",
            "    )",
            ");",
        ];
        assert!(!is_justified(&vc_1d_paren_semi_leak, 4));
        // Defect 2: `<` comparisons and multi-line generic siblings must not swallow `,`.
        let vc_2a_struct_lt_gt = [
            "macro_rules! m {",
            "    ($a:expr, $p:expr) => {",
            "        let _s = S {",
            "            // SAFETY: covers only `x`!",
            "            x: $a < 1,",
            "            mid: 42,",
            "            y: unsafe { *$p } > 0,",
            "        };",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_2a_struct_lt_gt, 6));
        let vc_2b_match_as_lt_gt = [
            "macro_rules! m {",
            "    ($v:expr, $p:expr) => {",
            "        match $v {",
            "            // SAFETY: covers only arm 0!",
            "            0 => $v as i32 < 1,",
            "            1 => unsafe { *$p } > 0,",
            "            _ => false,",
            "        }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_2b_match_as_lt_gt, 5));
        let vc_2c_multiline_generic_struct_sibling = [
            "macro_rules! m {",
            "    ($name:ident) => {",
            "        struct $name<",
            "            // SAFETY: covers only `T`!",
            "            T, U = unsafe extern \"C\" fn(),",
            "        >(T, U);",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_2c_multiline_generic_struct_sibling, 4));
        let vc_2d_multiline_generic_let_sibling = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _x: Result<",
            "            // SAFETY: covers only `u32`!",
            "            u32, unsafe extern \"C\" fn(),",
            "        > = Ok($p);",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_2d_multiline_generic_let_sibling, 4));
        // Defect 3: `scan_attr_tokens_inner` brace boundaries (`fn safe() { unsafe { boom() } }`).
        let vc_3a_attr_multiline_brace = [
            "#[cfg_attr(",
            "    not(all()),",
            "    // SAFETY: covers only `fn safe()`!",
            "    my_attr(fn safe() { unsafe { boom() }",
            "    })",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&vc_3a_attr_multiline_brace, 3));
        let vc_3b_attr_single_brace_after_semi = [
            "#[cfg_attr(",
            "    not(all()),",
            "    my_attr(",
            "        safe();",
            "        // SAFETY: covers only `fn safe()`!",
            "        fn safe() { unsafe { boom() } }",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(!is_justified(&vc_3b_attr_single_brace_after_semi, 5));
        // Defect 4: nested multi-line `cfg_attr` after same-line outer predicate must be justifiable.
        let vc_4_nested_cfg_attr_outer_ok = [
            "// SAFETY: symbol name is unique on Linux.",
            "#[cfg_attr(",
            "    unix, cfg_attr(",
            "        target_os = \"linux\",",
            "        unsafe(no_mangle),",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&vc_4_nested_cfg_attr_outer_ok, 4));
        let vc_4_nested_cfg_attr_above_ok = [
            "#[cfg_attr(",
            "    unix, cfg_attr(",
            "        target_os = \"linux\",",
            "        // SAFETY: symbol name is unique on Linux.",
            "        unsafe(no_mangle),",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&vc_4_nested_cfg_attr_above_ok, 4));
        let vc_4_nested_cfg_attr_trailing_ok = [
            "#[cfg_attr(",
            "    unix, cfg_attr(",
            "        target_os = \"linux\",",
            "        unsafe(no_mangle), // SAFETY: symbol name is unique on Linux.",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&vc_4_nested_cfg_attr_trailing_ok, 3));
        // Defect 5: `cur_unit_is_decl`, single-line generics on `fn`/`type`, `where` comma, multi-stmt `if/else`.
        let vc_5a_let_fn_ptr_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: `$p` is valid.",
            "        let cb: fn() = { unsafe { *$p } };",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc_5a_let_fn_ptr_ok, 3));
        let vc_5b_fn_generics_ok = [
            "macro_rules! m {",
            "    ($name:ident) => {",
            "        // SAFETY: bare fn pointer type is intentional.",
            "        fn $name<T, U>(f: unsafe fn(T) -> U) {}",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc_5b_fn_generics_ok, 3));
        let vc_5b_type_alias_generics_ok = [
            "macro_rules! m {",
            "    ($name:ident) => {",
            "        // SAFETY: bare fn pointer type is intentional.",
            "        type $name = Result<u32, unsafe extern \"C\" fn()>;",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc_5b_type_alias_generics_ok, 3));
        let vc_5c_where_comma_fn_body_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        fn f<T, U>()",
            "        where",
            "            T: Copy,",
            "            // SAFETY: covers only `U: Copy`!",
            "            U: Copy { unsafe { *$p } }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_5c_where_comma_fn_body_bad, 6));
        let vc_5d_multi_stmt_inline_if_else_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: covers only `safe1()`!",
            "        if cond { safe1(); safe2(); } else { unsafe { *$p } }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc_5d_multi_stmt_inline_if_else_bad, 3));

        // PR #145 R5 Verifier C round-2 regressions (Defects 1–4):
        let vc2_1a_tuple_lt_brace_gt_bad = [
            "macro_rules! m {",
            "    ($a:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            $a < 1, { unsafe { boom() } } > 0",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc2_1a_tuple_lt_brace_gt_bad, 4));
        let vc2_1b_metavar_generic_let_ok = [
            "macro_rules! m1 {",
            "    ($T:ty, $p:expr) => {",
            "        // SAFETY: `$p` is valid.",
            "        let x: Result<$T, ()> =",
            "            unsafe { read_result($p) };",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc2_1b_metavar_generic_let_ok, 4));
        let vc2_1b_metavar_turbofish_ok = [
            "macro_rules! m2 {",
            "    ($T:ty, $U:ty, $p:expr) => {",
            "        // SAFETY: `$T` and `$U` have identical layout.",
            "        core::mem::transmute::<$T, $U>(unsafe { *$p });",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc2_1b_metavar_turbofish_ok, 3));
        let vc2_2a_attr_cont_let_ok = [
            "#[cfg_attr(",
            "    not(all()),",
            "    my_attr(",
            "        // SAFETY: `p` is valid.",
            "        let x = unsafe { *p };",
            "    )",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&vc2_2a_attr_cont_let_ok, 4));
        let vc2_2b_attr_second_arm_ok = [
            "#[cfg_attr(",
            "    not(all()),",
            "    allow(dead_code),",
            "    // SAFETY: `p` is valid.",
            "    my_attr = unsafe { *p }",
            ")]",
            "pub fn f() {}",
        ];
        assert!(is_justified(&vc2_2b_attr_second_arm_ok, 4));
        let vc2_3a_vis_metavar_fn_body_bad = [
            "macro_rules! m {",
            "    ($vis:vis, $name:ident, $p:expr) => {",
            "        // SAFETY: covers only `fn $name`!",
            "        $vis fn $name() { unsafe { *$p } }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc2_3a_vis_metavar_fn_body_bad, 3));
        let vc2_3b_fn_ptr_after_comma_ok = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        type Bar = Foo<",
            "            u8,",
            "            fn(),",
            "            // SAFETY: `$p` is valid.",
            "            { unsafe { *$p } },",
            "        >;",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc2_3b_fn_ptr_after_comma_ok, 6));
        let vc2_4_block_stmt_inline_if_else_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        // SAFETY: covers only `{ safe1() }`!",
            "        if cond { { safe1() } safe2() } else { unsafe { *$p } }",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc2_4_block_stmt_inline_if_else_bad, 3));
        // PR #145 R5 Verifier C round-3 regressions (`a < b, c > unsafe` / `x: a < b, y: c > unsafe`):
        let vc3_tuple_cmp_same_line_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c > unsafe { *$p }",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc3_tuple_cmp_same_line_bad, 4));
        let vc3_tuple_cmp_wrapped_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c >",
            "                unsafe { *$p },",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc3_tuple_cmp_wrapped_bad, 5));
        let vc3_struct_cmp_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _s = S {",
            "            // SAFETY: covers only `x`!",
            "            x: a < b, y: c > unsafe { *$p }",
            "        };",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc3_struct_cmp_bad, 4));
        let vc3_tuple_cmp_paren_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c > (unsafe { *$p })",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc3_tuple_cmp_paren_bad, 4));
        // PR #145 R5 Verifier C round-4 regressions (`>=`, `>>`, and `fn $name() -> Result<..., unsafe fn()> { ... }`):
        let vc4_tuple_ge_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c >= unsafe { *$p }",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc4_tuple_ge_bad, 4));
        let vc4_tuple_shr_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c >> unsafe { *$p }",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc4_tuple_shr_bad, 4));
        let vc4_struct_ge_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _s = S {",
            "            // SAFETY: covers only `x`!",
            "            x: a < b, y: c >= unsafe { *$p }",
            "        };",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc4_struct_ge_bad, 4));
        let vc4_fn_ret_generic_ok = [
            "macro_rules! m {",
            "    ($name:ident) => {",
            "        // SAFETY: bare fn pointer type is intentional.",
            "        fn $name() -> Result<u32, unsafe extern \"C\" fn()> { todo!() }",
            "    };",
            "}",
        ];
        assert!(is_justified(&vc4_fn_ret_generic_ok, 3));
        let vc4_tuple_gt_brace_bad = [
            "macro_rules! m {",
            "    ($p:expr) => {",
            "        let _t = (",
            "            // SAFETY: covers only element 0!",
            "            a < b, c > { unsafe { *$p } }",
            "        );",
            "    };",
            "}",
        ];
        assert!(!is_justified(&vc4_tuple_gt_brace_bad, 4));

        // `ROOTS` includes `benches`.
        assert!(ROOTS.contains(&"benches"));

        // Audit-12: `include!` / `core::include!` / `r#include!` (including inside `macro_rules!`,
        // custom braced macros, and `use ...::include as ...` aliases) fail closed in check-safety.
        for src in [
            "include!(\"evil.inc\");\n",
            "core::include!(\"evil.txt\");\n",
            "fn f() { std::r#include!(\"evil.inc\"); }\n",
            "use core::include as load;\nfn f() { load!(\"evil.inc\"); }\n",
            "use std::{include as load};\n",
            "macro_rules! load { () => { include!(\"evil.inc\"); }; }\nload!();\n",
            "macro_rules! alias { () => { use core::include as load; load!(\"evil.inc\"); }; }\n",
            "macro_rules! invoke { ($m:ident, $p:literal) => { $m!($p); }; }\ninvoke!(include, \"evil.inc\");\n",
            "macro_rules! alias_m { ($m:ident) => { use core::$m as load; }; }\nalias_m!(include);\n",
            "macro_rules! alias_rep { ($($m:ident),+) => { use core::{$($m as load),+}; }; }\nalias_rep!(include);\n",
            "macro_rules! invoke_bang { ($b:tt) => { include $b (\"evil.inc\"); }; }\ninvoke_bang!(!);\n",
            "macro_rules! invoke_both { ($m:ident, $b:tt) => { $m $b (\"evil.inc\"); }; }\ninvoke_both!(include, !);\n",
            "macro_rules! invoke_arrow { ($m:ident => $b:tt) => { $m $b (\"evil.inc\"); }; }\ninvoke_arrow!(include => !);\n",
            "macro_rules! invoke_wrap { ($m:ident, ($b:tt)) => { $m $b (\"evil.inc\"); }; }\ninvoke_wrap!(include, (!));\n",
            "macro_rules! inc_tt { ($arg:tt) => { include! $arg; }; }\ninc_tt!((\"evil.inc\"));\n",
            "macro_rules! call_arg { ($arg:tt, $m:ident) => { $m! $arg; }; }\ncall_arg!((\"evil.inc\"), include);\n",
            "macro_rules! inc_rep_b { ($($b:tt)*) => { include $($b)* (\"evil.inc\"); }; }\ninc_rep_b!(!);\n",
            "macro_rules! inc_rep_m { ($($m:ident)*) => { $($m)*!(\"evil.inc\"); }; }\ninc_rep_m!(include);\n",
            "macro_rules! stealth { ($m:ident, $u:tt) => { $u core::$m as load; load!(\"evil.inc\"); }; }\nstealth!(include, use);\n",
            "macro_rules! stealth_c { ($c:ident, $m:ident, $u:tt) => { $u $c::$m as load; load!(\"evil.inc\"); }; }\nstealth_c!(core, include, use);\n",
            "macro_rules! stealth_p2 { ($p:path, $a:tt, $u:tt) => { $u $p $a load; load!(\"evil.inc\"); }; }\nstealth_p2!(core::include, as, use);\n",
            "macro_rules! stealth_as { ($m:ident, $a:tt, $u:tt) => { $u core::$m $a load; load!(\"evil.inc\"); }; }\nstealth_as!(include, as, use);\n",
            "macro_rules! stealth_root { ($m:ident, $u:tt) => { $u ::core::$m as load; load!(\"evil.inc\"); }; }\nstealth_root!(include, use);\n",
            "macro_rules! stealth_p { ($p:path, $u:tt) => { $u $p as load; load!(\"evil.inc\"); }; }\nstealth_p!(core::include, use);\n",
            // Audit-15: repetition `use` (`$($u)*`), grouped use-trees (`$u { ... }` / `$u ::{ ... }`), and `$vis $u`.
            "macro_rules! sneak1 { ($($u:ident)*) => { $($u)* core::include as load; load!(\"evil.inc\"); }; }\nsneak1!(use);\n",
            "macro_rules! sneak2 { ($u:ident) => { $u { core::include as load }; load!(\"evil.inc\"); }; }\nsneak2!(use);\n",
            "macro_rules! sneak3 { ($u:ident) => { $u ::{ core::include as load }; load!(\"evil.inc\"); }; }\nsneak3!(use);\n",
            "macro_rules! sneak4 { ($($u:ident)*) => { $($u)* { core::include as load }; load!(\"evil.inc\"); }; }\nsneak4!(use);\n",
            "macro_rules! sneak5 { ($vis:vis, $u:ident) => { $vis $u core::include as load; load!(\"evil.inc\"); }; }\nsneak5!(pub(crate), use);\n",
            "macro_rules! sneak_c { ($u:ident, $c:ident) => { $u ::$c::include as load; load!(\"evil.inc\"); }; }\nsneak_c!(use, core);\n",
            "macro_rules! sneak_d2 { ($t:tt, $u:ident) => { $u $t; load!(\"evil.inc\"); }; }\nsneak_d2!({ core::include as load }, use);\n",
            "macro_rules! sneak_b { ($(#[$m:meta])* $u:ident) => { $(#[$m])* $u core::include as load; load!(\"evil.inc\"); }; }\nsneak_b!(use);\n",
            "macro_rules! sneak_sep_use { ($($u:ident) sep *) => { $($u) sep * core::include as load; load!(\"evil.inc\"); }; }\nsneak_sep_use!(use);\n",
            "macro_rules! sneak_sep_call { ($($m:ident) sep *) => { $($m) sep *!(\"evil.inc\"); }; }\nsneak_sep_call!(include);\n",
            "macro_rules! sneak_joint_use { ($($u:ident) => *) => { $($u) => * core::include as load; load!(\"evil.inc\"); }; }\nsneak_joint_use!(use);\n",
            "macro_rules! sneak_joint_call { ($($m:ident) => *) => { $($m) => *!(\"evil.inc\"); }; }\nsneak_joint_call!(include);\n",
            "macro_rules! sneak_joint_prefix { ($(#[$m:meta]) => * $u:ident) => { $(#[$m]) => * $u core::include as load; load!(\"evil.inc\"); }; }\nsneak_joint_prefix!(use);\n",
            "macro_rules! sneak_comma_use { ($($u:ident),*) => { $($u),* core::include as load; load!(\"evil.inc\"); }; }\nsneak_comma_use!(use);\n",
            "macro_rules! sneak_comma_call { ($($m:ident),*) => { $($m),*!(\"evil.inc\"); }; }\nsneak_comma_call!(include);\n",
            "macro_rules! sneak_arrow_nospace_use { ($($u:ident)=>*) => { $($u)=>* core::include as load; load!(\"evil.inc\"); }; }\nsneak_arrow_nospace_use!(use);\n",
            "macro_rules! sneak_arrow_nospace_call { ($($m:ident)=>*) => { $($m)=>*!(\"evil.inc\"); }; }\nsneak_arrow_nospace_call!(include);\n",
            "macro_rules! sneak_muleq { ($($u:ident) *= *) => { $($u) *= * core::include as load; load!(\"evil.inc\"); }; }\nsneak_muleq!(use);\n",
            "macro_rules! sneak_lt { ($($u:ident) 'a *) => { $($u) 'a * core::include as load; load!(\"evil.inc\"); }; }\nsneak_lt!(use);\n",
            "macro_rules! sneak_lt_prefix { ($(#[$m:meta]) 'a * $u:ident) => { $(#[$m]) 'a * $u core::include as load; load!(\"evil.inc\"); }; }\nsneak_lt_prefix!(use);\n",
            "macro_rules! s1 { ($u:ident) => { $u include as load; load!(\"evil.inc\"); }; }\ns1!(use);\n",
            "macro_rules! s2 { ($c:ident, ($($tail:tt)*), $u:ident) => { $u $c $($tail)*; load!(\"evil.inc\"); }; }\ns2!(core, (::include as load), use);\n",
            "macro_rules! s4 { (($($a:tt)*), $u:ident) => { $u core $($a)*; load!(\"evil.inc\"); }; }\ns4!((::include as load), use);\n",
            "macro_rules! s5 { (($($t:tt)*), $u:ident) => { $u $($t)* load!(\"evil.inc\"); }; }\ns5!((core::include as load;), use);\n",
            "macro_rules! s6 { ($semi:tt, $u:ident) => { $u core::include as load $semi load!(\"evil.inc\"); }; }\ns6!(;, use);\n",
            "macro_rules! sneak_semi_sep { ($($x:ident);*) => { use core::{ $($x::);* include as load }; load!(\"evil.inc\"); }; }\nsneak_semi_sep!();\n",
            "macro_rules! s6_path { ($semi:tt, $u:ident) => { $u core::include as load $semi self::load!(\"evil.inc\"); }; }\ns6_path!(;, use);\n",
            "macro_rules! s6_fn { ($semi:tt, $u:ident) => { fn f() { $u core::include as load $semi 0; load!(\"evil.inc\"); } }; }\ns6_fn!(;, use);\n",
            "macro_rules! s6_union { ($semi:tt, $u:ident) => { $u core::include as load $semi union U { a: u8 } load!(\"evil.inc\"); }; }\ns6_union!(;, use);\n",
            "macro_rules! s6_paren { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi (0); load!(\"evil.inc\"); }; }; }\ns6_paren!(;, use);\n",
            "macro_rules! s6_bracket { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi [0]; load!(\"evil.inc\"); }; }; }\ns6_bracket!(;, use);\n",
            "macro_rules! s6_col { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi ::core::assert!(true); load!(\"evil.inc\"); }; }; }\ns6_col!(;, use);\n",
            "foo! { include!(\"evil.inc\"); }\n",
            // Audit-16: closed macro/verbatim/attribute policy closes all bypasses structurally.
            "macro_rules! run { ($m:ident, $b:tt 0, $arg:tt) => { run!(@emit $m $b $arg); }; (@emit $($t:tt)*) => { $($t)*; }; }\nrun!(include, ! 0, (\"../unscanned.txt\"));\n",
            "macro_rules! mk_use { ($u:ident; $b:tt) => { mk_use!(@emit $u $b); }; (@emit $($t:tt)*) => { $($t)*; }; }\nmk_use!(use; { core::include as load });\nload!(\"../unscanned.txt\");\n",
            "use {::core::include as load};\nload!(\"../unscanned.txt\");\n",
        ] {
            let (_, missing) = check_file_source(src).expect("parse include test");
            assert!(!missing.is_empty(), "check-safety must reject include!: {src}");
        }
        let (ok_count, ok_unjust) = check_file_source(
            "use some_mod::flag as include;\n\
             fn f(include: &bool) -> bool { assert!(!*include); let _ = format!(\"{}\", !*include); !*include }\n\
             fn f2(include: bool) -> impl Copy + use<> { let _ = format!(\"{}\", !include); include }\n\
             struct S { include: bool }\n",
        )
        .expect("idiomatic allowlisted macros, `impl Copy + use<>`, and `as include` must not false-positive in check-safety");
        assert_eq!((ok_count, ok_unjust.len()), (0, 0));
    }

    #[test]
    fn audit13_path_attr_outside_roots_or_non_rs_is_refused() {
        // Must reject non-.rs extensions, escapes outside ROOTS, absolute/Windows-rooted paths,
        // nested `cfg_attr(..., path = ...)`, inline `mod` directory escapes, and macro metavariables.
        for (rel_path, src) in [
            ("src/lib.rs", "#[path = \"helper.inc\"]\nmod helper;\n"),
            ("src/lib.rs", "#[path = \"helper.RS\"]\nmod helper;\n"),
            ("src/lib.rs", "#[path = \"../docs/evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"../fuzz/evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"/tmp/evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"C:\\\\evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"\\\\evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[cfg_attr(unix, path = \"evil.inc\")]\nmod evil;\n"),
            ("src/lib.rs", "#[cfg_attr(all(), cfg_attr(unix, path = \"../docs/evil.rs\"))]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"../docs\"]\nmod evil_dir {\n    mod child;\n}\n"),
            ("src/lib.rs", "mod evil_dir {\n    #![path = \"../docs\"]\n    mod child;\n}\n"),
            ("src/lib.rs", "#[cfg_attr(unix, path = \"../docs\")]\nmod evil_dir {\n    mod child;\n}\n"),
            ("src/lib.rs", "mod inner {\n    #[path = \"../../docs/evil.rs\"]\n    mod child;\n}\n"),
            ("src/lib.rs", "#[path = concat!(\"a\", \".rs\")]\nmod dyn_path;\n"),
            ("src/lib.rs", "macro_rules! load { ($p:literal) => { #[path = $p] mod m; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($m:ident) => { #[path = \"evil.inc\"] mod $m; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($m:ident) => { #[path = \"../docs/evil.rs\"] mod $m; }; }\n"),
            // Backslash traversal bypass on Unix (`a\b` is 1 directory component on Unix, 2 on Windows).
            ("src/lib.rs", "#[path = \"a\\\\b/../../docs/evil.rs\"]\nmod evil;\n"),
            ("src/lib.rs", "#[path = \"a\\\\b/../../docs\"]\nmod evil_dir {\n    mod evil;\n}\n"),
            // Macro metavariable & token-split `#` + `path` smuggling.
            ("src/lib.rs", "macro_rules! load { ($a:ident, $p:literal) => { #[$a = $p] mod evil; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($m:meta) => { #[$m] mod evil; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($m:meta) => { #[cfg_attr(all(), $m)] mod evil; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($c:ident, $p:literal) => { #[$c(all(), path = $p)] mod evil; }; }\n"),
            (
                "src/lib.rs",
                "macro_rules! load { ($h:tt, $b:tt) => { $h $b mod evil; }; }\nload!(#, [path = \"../docs/evil.inc\"]);\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! load { ($h:tt, $a:ident, $p:literal) => { $h [$a = $p] mod evil; }; }\nload!(#, path, \"../docs/evil.inc\");\n",
            ),
            // `cfg_attr` repetition smuggling & split-`#` across macro boundaries.
            ("src/lib.rs", "macro_rules! load { ($($args:tt)*) => { #[cfg_attr($($args)*)] mod evil; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($($rest:tt)*) => { #[cfg_attr(all() $($rest)*)] mod evil; }; }\n"),
            (
                "src/lib.rs",
                "macro_rules! load { ($($rest:tt)*) => { #[cfg_attr(all(), allow(dead_code) $($rest)*)] mod evil; }; }\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! load { ($h:tt) => { $h [path = \"../docs/evil.inc\"] mod evil; }; }\nload!(#);\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! load { ($b:tt) => { # $b mod evil; }; }\nload!([path = \"../docs/evil.inc\"]);\n",
            ),
            (
                "src/lib.rs",
                "macro_rules! load { ($h:tt, $b:tt) => { $h $b mod evil; }; }\nmacro_rules! call { ($x:tt) => { load!(#, $x); }; }\ncall!([path = \"../docs/evil.inc\"]);\n",
            ),
            ("src/lib.rs", "macro_rules! load { ($g:tt) => { #[cfg_attr $g] mod evil; }; }\n"),
            ("src/lib.rs", "macro_rules! load { ($($g:tt)*) => { #[cfg_attr $($g)*] mod evil; }; }\n"),
            (
                "src/lib.rs",
                "macro_rules! load { ($a:ident) => { #[core::prelude::v1::$a(all(), path = \"../docs/evil.inc\")] mod evil; }; }\n",
            ),
            // Multi-line `macro_rules!` arm bodies in deeper files or inline `mod`s must NOT be
            // validated against the macro definition site's directory (expansion-site `..` bypass).
            (
                "crates/apack-broker/src/lib.rs",
                "#[macro_export]\nmacro_rules! load_evil {\n    () => {\n        #[path = \"../docs/evil.rs\"]\n        mod evil;\n    };\n}\n",
            ),
            (
                "src/lib.rs",
                "mod deep {\n    macro_rules! load_evil {\n        () => {\n            #[path = \"../docs/evil.rs\"]\n            mod evil;\n        };\n    }\n    pub(crate) use load_evil;\n}\n",
            ),
            (
                "src/lib.rs",
                "mod deep {\n    macro_rules! load_evil {\n        () => {\n            #[cfg_attr(all(), path = \"../docs/evil.rs\")]\n            mod evil;\n        };\n    }\n}\n",
            ),
            (
                "src/lib.rs",
                "mod deep {\n    macro_rules! load_evil {\n        () => {\n            #[path = \"../docs\"]\n            mod evil_dir {\n                mod evil;\n            }\n        };\n    }\n}\n",
            ),
            (
                "src/lib.rs",
                "mod deep {\n    macro_rules! load_evil {\n        () => {\n            let _ = 0;\n            #[path = \"../docs/evil.rs\"]\n            mod evil;\n        };\n    }\n}\n",
            ),
            (
                "src/lib.rs",
                "mod deep {\n    wrapper! {\n        raw_dsl => macro_rules! load_evil {\n            () => {\n                #[path = \"../docs/evil.rs\"]\n                mod evil;\n            };\n        }\n    }\n}\n",
            ),
            // Non-`macro_rules!` macro-generating macros (all 3 parse-first paths: braced file,
            // parenthesized expr block, and custom DSL braced group).
            (
                "src/lib.rs",
                "mod deep {\n    make_loader! {\n        #[path = \"../docs/evil.rs\"]\n        mod evil;\n    }\n}\n",
            ),
            ("src/lib.rs", "mod deep {\n    make_loader!({ #[path = \"../docs/evil.rs\"] mod evil; });\n}\n"),
            (
                "src/lib.rs",
                "mod deep {\n    make_loader! {\n        load_evil => {\n            #[path = \"../docs/evil.rs\"]\n            mod evil;\n        }\n    }\n}\n",
            ),
            // Unjustified `unsafe` inside a `mod` inside a multi-line `macro_rules!` arm is still caught.
            (
                "src/lib.rs",
                "macro_rules! gen_mod {\n    () => {\n        mod inner {\n            fn f() { unsafe {} }\n        }\n    };\n}\n",
            ),
        ] {
            let (_, missing) = check_file_source_at(src, Path::new(rel_path)).expect("parse path test");
            assert!(!missing.is_empty(), "check-safety must reject unsafe #[path] in {rel_path}: {src}");
        }

        // Must accept legitimate repo `#[path = "..."]` pointing to `.rs` files inside ROOTS.
        for (rel_path, src) in [
            ("tests/fuzz_corpus.rs", "#[path = \"../fuzz/src/harnesses.rs\"]\nmod harnesses;\n"),
            ("crates/apack-broker/tests/wire_vectors_v2.rs", "#[path = \"wire_vectors_v2/value.rs\"]\nmod value;\n"),
            ("src/lib.rs", "#[cfg_attr(unix, path = \"unix_impl.rs\")]\nmod platform;\nstruct S;\n"),
        ] {
            let (count, missing) = check_file_source_at(src, Path::new(rel_path)).expect("parse valid path test");
            assert_eq!((count, missing), (0, Vec::new()), "valid #[path] in {rel_path} must pass: {src}");
        }
    }

    #[test]
    fn a_tree_with_no_unsafe_is_refused() {
        let directory = std::env::temp_dir().join(format!("check-safety-empty-{}", std::process::id()));
        for tree in ROOTS {
            let path = directory.join(tree);
            if tree.ends_with(".rs") {
                std::fs::write(&path, "fn main() {}\n").unwrap();
            } else {
                std::fs::create_dir_all(&path).unwrap();
                std::fs::write(path.join("lib.rs"), "fn f() {}\n").unwrap();
            }
        }
        let refused = check(&directory);
        std::fs::remove_dir_all(&directory).unwrap();
        assert!(refused.unwrap_err().contains("nothing was read"));
    }
}
