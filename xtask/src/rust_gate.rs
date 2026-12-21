//! Shared fail-closed structural Rust policy enforced by both `check-safety` and `check-cfg-hygiene`.
//!
//! Rather than trying to statically interpret arbitrary Turing-complete `macro_rules!` token-tree
//! manipulations (which is undecidable in general and produces endless heuristic drift between
//! `check-safety` and `check-cfg-hygiene`), both gates enforce one closed structural policy:
//!
//! 1. **No `macro_rules!` / `macro` definitions** in checked code.
//! 2. **No `Verbatim` AST nodes** (`Item::Verbatim`, `ImplItem::Verbatim`, `TraitItem::Verbatim`,
//!    `ForeignItem::Verbatim`, `Type::Verbatim`, `Pat::Verbatim`, `Expr::Verbatim`), which catches
//!    edge syntax such as `use {::core::include as load};` and Rust 2.0 `macro` declarations.
//! 3. **Closed macro invocation allowlist** (`ALLOWED_MACROS`): only fixed-semantics standard/core/
//!    alloc/workspace-harness macros are permitted — `include!`, `cfg_if!`, and arbitrary custom
//!    macros fail closed. Allowlisted macro bodies are still recursively scanned for nested
//!    disallowed macros, `macro_rules!`, `use ...::include`, standalone `#`, and unparseable attrs.
//! 4. **No `use` smuggling or macro shadowing**: `use ...::include`, aliasing onto any allowlisted
//!    macro name or `macro_rules`, and untrusted external glob imports (`use core::*;`, `use evil::*;`)
//!    are rejected.

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::parse::Parser;
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ForeignItem, ImplItem, Item, Meta, MetaList, Pat, Stmt, TraitItem, Type, TypeParamBound, UseTree,
};

/// A single closed-policy violation with 1-based line number and human-readable reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyViolation {
    pub line: usize,
    pub reason: String,
}

/// Configuration tailoring [`check_closed_policy`] to `check-safety` vs `check-cfg-hygiene`.
#[derive(Debug, Clone, Copy)]
pub struct GatePolicy {
    /// When `true` (`check-cfg-hygiene`), items/files unambiguously gated by `#[cfg(test)]`
    /// (`cfg(test)` or `cfg(all(..., test, ...))` with no unparseable attrs) are skipped.
    /// When `false` (`check-safety`), tests are checked under the same closed policy as production.
    pub skip_cfg_test: bool,
}

/// Fixed-semantics standard / core / alloc / fuzz-harness macros permitted in checked code.
///
/// `include` and `cfg_if` are intentionally excluded.
pub const ALLOWED_MACROS: &[&str] = &[
    "addr_of",
    "addr_of_mut",
    "assert",
    "assert_eq",
    "assert_ne",
    "cfg",
    "column",
    "compile_error",
    "concat",
    "dbg",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "env",
    "eprint",
    "eprintln",
    "file",
    "format",
    "format_args",
    "fuzz_target",
    "include_bytes",
    "include_str",
    "line",
    "matches",
    "module_path",
    "offset_of",
    "option_env",
    "panic",
    "pin",
    "print",
    "println",
    "stringify",
    "thread_local",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// Built-in / lint / workspace attributes permitted in checked code (blocks arbitrary proc-macro
/// attributes that could expand to `unsafe` or unhygienic `#[cfg]` out of sight of static gates).
pub const ALLOWED_ATTRS: &[&str] = &[
    "allow",
    "automatically_derived",
    "cfg",
    "cfg_attr",
    "cold",
    "default",
    "deny",
    "deprecated",
    "derive",
    "doc",
    "expect",
    "forbid",
    "ignore",
    "inline",
    "link",
    "link_name",
    "must_use",
    "no_implicit_prelude",
    "no_main",
    "no_std",
    "non_exhaustive",
    "path",
    "repr",
    "serde",
    "should_panic",
    "test",
    "track_caller",
    "unsafe",
    "warn",
];

/// Fixed-semantics standard / serde derive traits permitted inside `#[derive(...)]`.
pub const ALLOWED_DERIVES: &[&str] =
    &["Clone", "Copy", "Debug", "Default", "Deserialize", "Eq", "Hash", "Ord", "PartialEq", "PartialOrd", "Serialize"];

pub fn is_allowed_attr_segs(segs: &[String]) -> bool {
    match segs {
        [leaf] => ALLOWED_ATTRS.contains(&leaf.as_str()),
        [root, leaf] if matches!(root.as_str(), "core" | "std") => ALLOWED_ATTRS.contains(&leaf.as_str()),
        [root, _] if matches!(root.as_str(), "clippy" | "rustfmt") => true,
        [root, mid, ver, leaf]
            if matches!(root.as_str(), "core" | "std")
                && mid == "prelude"
                && matches!(ver.as_str(), "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024") =>
        {
            ALLOWED_ATTRS.contains(&leaf.as_str())
        }
        _ => false,
    }
}

pub fn is_allowed_derive_segs(segs: &[String]) -> bool {
    match segs {
        [leaf] => ALLOWED_DERIVES.contains(&leaf.as_str()),
        [root, leaf] if matches!(root.as_str(), "core" | "std" | "serde") => ALLOWED_DERIVES.contains(&leaf.as_str()),
        [root, _mid, leaf] if matches!(root.as_str(), "core" | "std") => ALLOWED_DERIVES.contains(&leaf.as_str()),
        _ => false,
    }
}

/// Returns `id` without any `r#` raw-identifier prefix.
pub fn ident_unraw_str(id: &syn::Ident) -> String {
    let s = id.to_string();
    s.strip_prefix("r#").unwrap_or(&s).to_owned()
}

/// Returns `true` if `name` (unraw) is in [`ALLOWED_MACROS`].
pub fn is_allowed_macro_name(name: &str) -> bool {
    ALLOWED_MACROS.contains(&name)
}

/// Returns `true` if `segs` (unraw path segments of a macro invocation) names an allowlisted macro.
pub fn is_allowed_macro_segs(segs: &[String]) -> bool {
    match segs {
        [leaf] => is_allowed_macro_name(leaf) || leaf == "Token",
        [root, leaf] if matches!(root.as_str(), "core" | "std" | "alloc") => is_allowed_macro_name(leaf),
        [root, leaf] if root == "libfuzzer_sys" && leaf == "fuzz_target" => true,
        [root, leaf] if root == "anyhow" && matches!(leaf.as_str(), "anyhow" | "bail" | "ensure") => true,
        [root, leaf]
            if root == "syn" && matches!(leaf.as_str(), "Token" | "parenthesized" | "bracketed" | "braced") =>
        {
            true
        }
        [root, mid, leaf]
            if matches!(root.as_str(), "core" | "std")
                && matches!(
                    (mid.as_str(), leaf.as_str()),
                    ("ptr", "addr_of" | "addr_of_mut") | ("mem", "offset_of") | ("pin", "pin") | ("prelude", _)
                ) =>
        {
            is_allowed_macro_name(leaf)
        }
        [root, p, v, leaf]
            if matches!(root.as_str(), "core" | "std")
                && p == "prelude"
                && matches!(v.as_str(), "v1" | "rust_2015" | "rust_2018" | "rust_2021" | "rust_2024") =>
        {
            is_allowed_macro_name(leaf)
        }
        _ => false,
    }
}

/// Returns `true` if `path` names an allowlisted macro invocation.
pub fn is_allowed_macro_path(path: &syn::Path) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
    is_allowed_macro_segs(&segs)
}

/// Returns `true` if `path` names `macro_rules` (bare or `core::`/`std::`-qualified).
pub fn is_macro_rules_path(path: &syn::Path) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
    matches!(
        segs.as_slice(),
        [s] if s == "macro_rules"
    ) || matches!(
        segs.as_slice(),
        [r, s] if matches!(r.as_str(), "core" | "std") && s == "macro_rules"
    )
}

/// Runs the shared closed structural policy over a parsed `syn::File`.
pub fn check_closed_policy(file: &syn::File, policy: GatePolicy) -> Vec<PolicyViolation> {
    if policy.skip_cfg_test && has_pure_cfg_test_attr(&file.attrs, true) {
        return Vec::new();
    }
    let shadowed_roots = collect_shadowed_roots(file, policy);
    let mut visitor = ClosedPolicyVisitor { policy, shadowed_roots, violations: Vec::new() };
    visitor.visit_file(file);
    visitor.violations
}

/// Collects any allowlisted macro root (`core`, `std`, `alloc`, `syn`, `anyhow`, `libfuzzer_sys`)
/// shadowed in this file by a local `mod <root>`, `use ... as <root>`, or `extern crate ... as <root>`.
fn collect_shadowed_roots(file: &syn::File, policy: GatePolicy) -> std::collections::HashSet<String> {
    struct RootCollector {
        policy: GatePolicy,
        roots: std::collections::HashSet<String>,
    }
    impl RootCollector {
        fn record_use(&mut self, tree: &UseTree, parent: Option<&str>) {
            match tree {
                UseTree::Path(p) => {
                    let seg = ident_unraw_str(&p.ident);
                    self.record_use(&p.tree, Some(&seg));
                }
                UseTree::Name(n) => {
                    let s = ident_unraw_str(&n.ident);
                    let bound = if s == "self" { parent } else { Some(s.as_str()) };
                    if let Some(name) = bound
                        && is_reserved_macro_root(name)
                    {
                        self.roots.insert(name.to_owned());
                    }
                }
                UseTree::Rename(r) => {
                    let s = ident_unraw_str(&r.rename);
                    if is_reserved_macro_root(&s) {
                        self.roots.insert(s);
                    }
                }
                UseTree::Group(g) => {
                    for item in &g.items {
                        self.record_use(item, parent);
                    }
                }
                UseTree::Glob(_) => {}
            }
        }
    }
    impl<'ast> Visit<'ast> for RootCollector {
        fn visit_item(&mut self, item: &'ast Item) {
            match item {
                Item::Mod(m) => {
                    if self.policy.skip_cfg_test
                        && (has_pure_cfg_test_attr(&m.attrs, false) || has_pure_cfg_test_attr(&m.attrs, true))
                    {
                        return;
                    }
                    let s = ident_unraw_str(&m.ident);
                    if is_reserved_macro_root(&s) {
                        self.roots.insert(s);
                    }
                }
                Item::Use(u) => {
                    if self.policy.skip_cfg_test && has_pure_cfg_test_attr(&u.attrs, false) {
                        return;
                    }
                    self.record_use(&u.tree, None);
                }
                Item::ExternCrate(ec) => {
                    if self.policy.skip_cfg_test && has_pure_cfg_test_attr(&ec.attrs, false) {
                        return;
                    }
                    if let Some((_, rename)) = &ec.rename {
                        let s = ident_unraw_str(rename);
                        if is_reserved_macro_root(&s) {
                            self.roots.insert(s);
                        }
                    }
                }
                _ => {}
            }
            visit::visit_item(self, item);
        }
    }
    let mut c = RootCollector { policy, roots: std::collections::HashSet::new() };
    c.visit_file(file);
    c.roots
}

/// Returns `true` if `attrs` contain an unambiguous built-in `#[cfg(test)]` / `#![cfg(test)]`
/// (single-segment `cfg` only — `#[core::cfg(test)]` is not a built-in `cfg` attribute in `rustc`),
/// with no unallowlisted or `cfg_attr` attribute preceding it in expansion order.
fn has_pure_cfg_test_attr(attrs: &[Attribute], inner_only: bool) -> bool {
    for attr in attrs {
        let is_inner = matches!(attr.style, syn::AttrStyle::Inner(_));
        if is_inner != inner_only {
            continue;
        }
        let segs: Vec<String> = attr.path().segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
        if attr.path().leading_colon.is_none()
            && matches!(segs.as_slice(), [s] if s == "cfg")
            && let syn::Meta::List(list) = &attr.meta
            && meta_tokens_are_pure_test(list.tokens.clone())
        {
            return true;
        }
        // Outer attributes expand top-to-bottom in `rustc`: a proc-macro attribute (or `cfg_attr`
        // that could expand to one) placed *before* `#[cfg(test)]` runs even in non-test builds.
        let is_cfg_attr = matches!(segs.as_slice(), [s] if s == "cfg_attr")
            || matches!(segs.as_slice(), [r, s] if matches!(r.as_str(), "core" | "std") && s == "cfg_attr");
        if is_cfg_attr || !is_allowed_attr_segs(&segs) {
            return false;
        }
    }
    false
}

fn meta_tokens_are_pure_test(tokens: TokenStream) -> bool {
    syn::parse::Parser::parse2(
        |input: syn::parse::ParseStream<'_>| {
            let ident: syn::Ident = input.parse()?;
            let name = ident_unraw_str(&ident);
            if name == "test" && input.is_empty() {
                return Ok(true);
            }
            if name == "all" && input.peek(syn::token::Paren) {
                let inner;
                syn::parenthesized!(inner in input);
                if !input.is_empty() {
                    return Ok(false);
                }
                let mut found_test = false;
                while !inner.is_empty() {
                    let sub_tokens = parse_comma_item(&inner)?;
                    if meta_tokens_are_pure_test(sub_tokens) {
                        found_test = true;
                    }
                    if inner.peek(syn::Token![,]) {
                        let _: syn::Token![,] = inner.parse()?;
                    }
                }
                return Ok(found_test);
            }
            Ok(false)
        },
        tokens,
    )
    .unwrap_or(false)
}

fn parse_comma_item(input: syn::parse::ParseStream<'_>) -> syn::Result<TokenStream> {
    let mut out = Vec::new();
    while !input.is_empty() && !input.peek(syn::Token![,]) {
        let tt: TokenTree = input.parse()?;
        out.push(tt);
    }
    Ok(out.into_iter().collect())
}

struct ClosedPolicyVisitor {
    policy: GatePolicy,
    shadowed_roots: std::collections::HashSet<String>,
    violations: Vec<PolicyViolation>,
}

impl ClosedPolicyVisitor {
    fn push(&mut self, line: usize, reason: impl Into<String>) {
        self.violations.push(PolicyViolation { line: line.max(1), reason: reason.into() });
    }

    fn path_uses_shadowed_root(&self, segs: &[String], has_leading_colon: bool) -> bool {
        !has_leading_colon && segs.len() >= 2 && self.shadowed_roots.contains(&segs[0])
    }

    fn check_macro(&mut self, mac: &syn::Macro, is_macro_def: bool) {
        let line = mac.path.span().start().line;
        if is_macro_def || is_macro_rules_path(&mac.path) {
            self.push(line, "`macro_rules!` definitions are forbidden in checked code (closed macro policy)");
            return;
        }
        let segs: Vec<String> = mac.path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
        if !is_allowed_macro_segs(&segs) || self.path_uses_shadowed_root(&segs, mac.path.leading_colon.is_some()) {
            let name = segs.join("::");
            self.push(line, format!("macro `{name}!` is not in the closed allowlist (cannot be statically verified)"));
            return;
        }
        // `stringify!` produces a `&'static str` literal and never expands tokens into Rust code.
        let is_stringify = matches!(segs.as_slice(), [leaf] if leaf == "stringify")
            || matches!(segs.as_slice(), [root, leaf] if matches!(root.as_str(), "core" | "std") && leaf == "stringify");
        if !is_stringify {
            self.scan_allowed_macro_tokens(mac.tokens.clone());
        }
    }

    /// Scans the token stream inside an allowlisted macro invocation (`vec!`, `matches!`,
    /// `thread_local!`, `fuzz_target!`, `assert!`, etc.) to reject nested `macro_rules!`, nested
    /// non-allowlisted macro invocations, standalone `#`, unparseable attributes, and `use ...::include`.
    fn scan_allowed_macro_tokens(&mut self, stream: TokenStream) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        let mut i = 0usize;
        while i < tts.len() {
            match &tts[i] {
                TokenTree::Punct(p) if p.as_char() == '#' => {
                    if let Some(TokenTree::Group(bracket)) = tts.get(i + 1)
                        && bracket.delimiter() == Delimiter::Bracket
                    {
                        let snippet: TokenStream = [tts[i].clone(), tts[i + 1].clone()].into_iter().collect();
                        match Attribute::parse_outer.parse2(snippet) {
                            Ok(parsed) => {
                                self.check_no_macro_use_attr(&parsed);
                                self.scan_allowed_macro_tokens(bracket.stream());
                            }
                            Err(_) => {
                                self.push(
                                    p.span().start().line,
                                    "unparseable outer attribute inside macro invocation (closed policy)",
                                );
                            }
                        }
                        i += 2;
                        continue;
                    }
                    if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(bracket))) =
                        (tts.get(i + 1), tts.get(i + 2))
                        && bang.as_char() == '!'
                        && bracket.delimiter() == Delimiter::Bracket
                    {
                        let snippet: TokenStream =
                            [tts[i].clone(), tts[i + 1].clone(), tts[i + 2].clone()].into_iter().collect();
                        match Attribute::parse_inner.parse2(snippet) {
                            Ok(parsed) => {
                                self.check_no_macro_use_attr(&parsed);
                                self.scan_allowed_macro_tokens(bracket.stream());
                            }
                            Err(_) => {
                                self.push(
                                    p.span().start().line,
                                    "unparseable inner attribute inside macro invocation (closed policy)",
                                );
                            }
                        }
                        i += 3;
                        continue;
                    }
                    self.push(p.span().start().line, "standalone `#` token inside macro invocation (closed policy)");
                    i += 1;
                }
                TokenTree::Ident(id) => {
                    let raw_name = id.to_string();
                    let name = ident_unraw_str(id);
                    if name == "macro_rules"
                        && matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                    {
                        self.push(
                            id.span().start().line,
                            "`macro_rules!` definition inside macro invocation is forbidden (closed macro policy)",
                        );
                        i += 2;
                        continue;
                    }
                    if raw_name == "use" && !matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
                        self.check_raw_use_in_macro(&tts, i);
                    }
                    if raw_name == "mod"
                        && let Some(TokenTree::Ident(mod_id)) = tts.get(i + 1)
                        && is_reserved_macro_root(&ident_unraw_str(mod_id))
                    {
                        self.push(
                            mod_id.span().start().line,
                            format!(
                                "`mod {}` inside macro invocation shadows allowlisted macro root",
                                ident_unraw_str(mod_id)
                            ),
                        );
                    }
                    if raw_name == "extern"
                        && matches!(tts.get(i + 1), Some(TokenTree::Ident(c)) if c == "crate")
                        && matches!(tts.get(i + 3), Some(TokenTree::Ident(a)) if a == "as")
                        && let Some(TokenTree::Ident(alias_id)) = tts.get(i + 4)
                        && is_reserved_macro_root(&ident_unraw_str(alias_id))
                    {
                        self.push(
                            alias_id.span().start().line,
                            format!(
                                "`extern crate ... as {}` inside macro invocation shadows allowlisted macro root",
                                ident_unraw_str(alias_id)
                            ),
                        );
                    }
                    if matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                        && matches!(tts.get(i + 2), Some(TokenTree::Group(_)))
                        && !is_unary_bang_keyword(&raw_name)
                    {
                        let (segs, leading_colon) = extract_preceding_path_segs(&tts, i);
                        if !is_allowed_macro_segs(&segs) || self.path_uses_shadowed_root(&segs, leading_colon) {
                            let joined = segs.join("::");
                            self.push(
                                id.span().start().line,
                                format!(
                                    "nested macro `{joined}!` inside macro invocation is not in the closed allowlist"
                                ),
                            );
                        }
                    }
                    i += 1;
                }
                TokenTree::Group(g) => {
                    self.scan_allowed_macro_tokens(g.stream());
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
        }
    }

    /// Parses a `use ...;` statement starting at `tts[use_idx]` inside an allowlisted macro body
    /// (e.g., `thread_local!` or `fuzz_target!`) and validates it with [`Self::check_use_tree`].
    fn check_raw_use_in_macro(&mut self, tts: &[TokenTree], use_idx: usize) {
        let mut end = use_idx + 1;
        while end < tts.len() {
            if matches!(&tts[end], TokenTree::Punct(p) if p.as_char() == ';') {
                let slice: TokenStream = tts[use_idx..=end].iter().cloned().collect();
                if let Ok(item_use) = syn::parse2::<syn::ItemUse>(slice) {
                    self.check_use_tree(&item_use.tree, &mut Vec::new());
                } else {
                    self.push(
                        tts[use_idx].span().start().line,
                        "unparseable `use` item inside macro invocation (closed policy)",
                    );
                }
                return;
            }
            end += 1;
        }
        self.push(tts[use_idx].span().start().line, "unterminated `use` inside macro invocation (closed policy)");
    }

    fn check_use_tree(&mut self, tree: &UseTree, prefix: &mut Vec<String>) {
        match tree {
            UseTree::Path(p) => {
                prefix.push(ident_unraw_str(&p.ident));
                self.check_use_tree(&p.tree, prefix);
                prefix.pop();
            }
            UseTree::Name(n) => {
                let leaf = ident_unraw_str(&n.ident);
                let line = n.ident.span().start().line;
                self.check_imported_binding(prefix, &leaf, &leaf, line);
            }
            UseTree::Rename(r) => {
                let orig = ident_unraw_str(&r.ident);
                let alias = ident_unraw_str(&r.rename);
                let line = r.ident.span().start().line;
                self.check_imported_binding(prefix, &orig, &alias, line);
            }
            UseTree::Glob(g) => {
                let line = g.star_token.span().start().line;
                if !is_allowed_glob_prefix(prefix) {
                    let path = prefix.join("::");
                    self.push(
                        line,
                        format!("glob import `use {path}::*;` is forbidden in checked code (could shadow macros)"),
                    );
                }
            }
            UseTree::Group(g) => {
                for item in &g.items {
                    self.check_use_tree(item, prefix);
                }
            }
        }
    }

    fn check_imported_binding(&mut self, prefix: &[String], orig: &str, alias: &str, line: usize) {
        if orig == "include" || orig == "macro_rules" {
            self.push(line, format!("importing `{orig}` via `use` is forbidden in checked code (closed macro policy)"));
            return;
        }
        let effective_alias =
            if orig == "self" && alias == "self" { prefix.last().map(String::as_str).unwrap_or(alias) } else { alias };
        if is_reserved_macro_root(effective_alias) {
            self.push(
                line,
                format!(
                    "binding `{effective_alias}` via `use` is forbidden (could shadow allowlisted macro root `{effective_alias}::*`)"
                ),
            );
            return;
        }
        if is_protected_macro_leaf(alias) {
            // Allow benign re-exports/imports of the exact same std/core/alloc/syn/anyhow/libfuzzer_sys
            // macro (e.g. `use std::assert;`, `use syn::Token;`), provided the root is not shadowed in this file.
            let mut full = prefix.to_vec();
            full.push(orig.to_owned());
            let root_shadowed = prefix.first().is_some_and(|r| self.shadowed_roots.contains(r));
            if !(orig == alias && is_allowed_macro_segs(&full) && !prefix.is_empty() && !root_shadowed) {
                self.push(
                    line,
                    format!(
                        "aliasing or importing `{alias}` via `use` is forbidden (could shadow allowlisted macro `{alias}!`)"
                    ),
                );
            }
        }
    }

    fn check_attr_meta(&mut self, meta: &Meta, fallback_line: usize) {
        let path = meta.path();
        let line = if path.span().start().line > 0 { path.span().start().line } else { fallback_line };
        let segs: Vec<String> = path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
        let is_macro_use = matches!(segs.as_slice(), [s] if s == "macro_use")
            || matches!(segs.as_slice(), [r, s] if matches!(r.as_str(), "core" | "std") && s == "macro_use");
        if is_macro_use {
            self.push(line, "`#[macro_use]` / `#![macro_use]` is forbidden in checked code (closed macro policy)");
            return;
        }
        if !is_allowed_attr_segs(&segs) || self.path_uses_shadowed_root(&segs, path.leading_colon.is_some()) {
            let name = segs.join("::");
            self.push(
                line,
                format!("attribute `#[{name}]` is not in the closed allowlist (could invoke an unverified proc-macro)"),
            );
            return;
        }
        let is_derive = matches!(segs.as_slice(), [s] if s == "derive")
            || matches!(segs.as_slice(), [r, s] if matches!(r.as_str(), "core" | "std") && s == "derive");
        if is_derive {
            if let Meta::List(list) = meta {
                let parser = syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated;
                match parser.parse2(list.tokens.clone()) {
                    Ok(paths) => {
                        for dp in paths {
                            let dsegs: Vec<String> = dp.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
                            if !is_allowed_derive_segs(&dsegs)
                                || self.path_uses_shadowed_root(&dsegs, dp.leading_colon.is_some())
                            {
                                let dname = dsegs.join("::");
                                self.push(
                                    dp.span().start().line,
                                    format!("derive `{dname}` is not in the closed allowlist"),
                                );
                            }
                        }
                    }
                    Err(_) => {
                        self.push(line, "unparseable `#[derive(...)]` argument list is forbidden in checked code");
                    }
                }
            } else {
                self.push(line, "malformed `#[derive]` attribute is forbidden in checked code");
            }
            return;
        }
        let is_cfg_attr = matches!(segs.as_slice(), [s] if s == "cfg_attr")
            || matches!(segs.as_slice(), [r, s] if matches!(r.as_str(), "core" | "std") && s == "cfg_attr");
        if is_cfg_attr && let Meta::List(list) = meta {
            if slice_mentions_ident(&list.tokens.clone().into_iter().collect::<Vec<_>>(), "macro_use") {
                self.push(line, "`#[cfg_attr(..., macro_use)]` is forbidden in checked code (closed macro policy)");
            }
            let parsed = syn::parse::Parser::parse2(
                |input: syn::parse::ParseStream<'_>| {
                    if input.peek(syn::LitBool) {
                        let _: syn::LitBool = input.parse()?;
                    } else {
                        let _cond: Meta = input.parse()?;
                    }
                    let mut nested = Vec::new();
                    while input.peek(syn::Token![,]) {
                        let _comma: syn::Token![,] = input.parse()?;
                        if input.is_empty() {
                            break;
                        }
                        nested.push(input.parse::<Meta>()?);
                    }
                    if !input.is_empty() {
                        return Err(input.error("unexpected trailing tokens in cfg_attr"));
                    }
                    Ok(nested)
                },
                list.tokens.clone(),
            );
            match parsed {
                Ok(nested) => {
                    for inner in nested {
                        self.check_attr_meta(&inner, line);
                    }
                }
                Err(_) => {
                    self.push(line, "unparseable `#[cfg_attr(...)]` attribute is forbidden in checked code");
                }
            }
        }
    }

    fn check_no_macro_use_attr(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            self.check_attr_meta(&attr.meta, attr.span().start().line);
        }
    }

    fn skip_attrs(&self, attrs: &[Attribute]) -> bool {
        self.policy.skip_cfg_test && has_pure_cfg_test_attr(attrs, false)
    }
}

fn is_reserved_macro_root(name: &str) -> bool {
    matches!(name, "core" | "std" | "alloc" | "syn" | "anyhow" | "libfuzzer_sys")
}

/// Every leaf name permitted by [`is_allowed_macro_segs`] (bare or qualified) plus `macro_rules`.
fn is_protected_macro_leaf(name: &str) -> bool {
    matches!(name, "macro_rules" | "Token" | "anyhow" | "bail" | "ensure" | "parenthesized" | "bracketed" | "braced")
        || is_allowed_macro_name(name)
}

/// Parses Rust 2024 `unsafe extern "C" { [attrs] [vis] (safe|unsafe) (fn|static) ...; }` items
/// that `syn 2.0` emits as `ForeignItem::Verbatim`. Every other `ForeignItem::Verbatim` returns `None`.
fn parse_rust2024_safe_foreign_item(tokens: TokenStream) -> Option<(Vec<Attribute>, ForeignItem)> {
    Parser::parse2(
        |input: syn::parse::ParseStream<'_>| {
            let attrs = input.call(Attribute::parse_outer)?;
            let vis: syn::Visibility = input.parse()?;
            let safety_ident: syn::Ident = input.call(syn::Ident::parse_any)?;
            if safety_ident != "safe" && safety_ident != "unsafe" {
                return Err(syn::Error::new(safety_ident.span(), "expected `safe` or `unsafe`"));
            }
            let rest: TokenStream = input.parse()?;
            let reconstructed: TokenStream = quote_vis_and_rest(&vis, rest);
            let parsed: ForeignItem = syn::parse2(reconstructed)?;
            if matches!(parsed, ForeignItem::Fn(_) | ForeignItem::Static(_)) {
                Ok((attrs, parsed))
            } else {
                Err(syn::Error::new(safety_ident.span(), "expected foreign fn or static"))
            }
        },
        tokens,
    )
    .ok()
}

fn quote_vis_and_rest(vis: &syn::Visibility, rest: TokenStream) -> TokenStream {
    let mut out = TokenStream::new();
    match vis {
        syn::Visibility::Inherited => {}
        syn::Visibility::Public(_) | syn::Visibility::Restricted(_) => {
            // Re-emit visibility tokens cleanly via `syn::spanned` / `Display` not needed — visibility
            // doesn't affect macro/verbatim checks inside the foreign item signature.
        }
    }
    out.extend(rest);
    out
}

fn is_allowed_glob_prefix(prefix: &[String]) -> bool {
    match prefix.first().map(String::as_str) {
        Some("super" | "self" | "crate") => true,
        Some(root) if root.starts_with("apack_") => true,
        Some("interprocess") if prefix.len() == 3 && prefix[1] == "local_socket" && prefix[2] == "prelude" => true,
        _ => false,
    }
}

fn is_unary_bang_keyword(name: &str) -> bool {
    matches!(name, "if" | "while" | "match" | "return" | "break" | "in" | "yield")
}

fn slice_mentions_ident(tts: &[TokenTree], target: &str) -> bool {
    for tt in tts {
        match tt {
            TokenTree::Ident(id) if ident_unraw_str(id) == target => return true,
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                if slice_mentions_ident(&inner, target) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn extract_preceding_path_segs(tts: &[TokenTree], ident_idx: usize) -> (Vec<String>, bool) {
    let mut rev = Vec::new();
    let TokenTree::Ident(id) = &tts[ident_idx] else {
        return (rev, false);
    };
    rev.push(ident_unraw_str(id));
    let mut pos = ident_idx;
    while pos >= 3 {
        let (TokenTree::Ident(prev_id), TokenTree::Punct(c1), TokenTree::Punct(c2)) =
            (&tts[pos - 3], &tts[pos - 2], &tts[pos - 1])
        else {
            break;
        };
        if c1.as_char() == ':' && c2.as_char() == ':' {
            rev.push(ident_unraw_str(prev_id));
            pos -= 3;
        } else {
            break;
        }
    }
    let leading_colon = pos >= 2
        && matches!((&tts[pos - 2], &tts[pos - 1]), (TokenTree::Punct(c1), TokenTree::Punct(c2)) if c1.as_char() == ':' && c2.as_char() == ':');
    rev.reverse();
    (rev, leading_colon)
}

impl ClosedPolicyVisitor {
    fn visit_attrs(&mut self, attrs: &[Attribute]) {
        for attr in attrs {
            self.visit_attribute(attr);
        }
    }
}

impl<'ast> Visit<'ast> for ClosedPolicyVisitor {
    fn visit_file(&mut self, file: &'ast syn::File) {
        self.check_no_macro_use_attr(&file.attrs);
        visit::visit_file(self, file);
    }

    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        self.check_no_macro_use_attr(std::slice::from_ref(attr));
        visit::visit_attribute(self, attr);
    }

    fn visit_meta_list(&mut self, ml: &'ast MetaList) {
        self.scan_allowed_macro_tokens(ml.tokens.clone());
        visit::visit_meta_list(self, ml);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        match item {
            Item::Verbatim(ts) => {
                let line = ts.span().start().line;
                self.push(line, "unrecognized verbatim item (`Item::Verbatim`) is forbidden in checked code");
                return;
            }
            Item::Macro(m) => {
                if self.skip_attrs(&m.attrs) {
                    return;
                }
                self.visit_attrs(&m.attrs);
                self.check_macro(&m.mac, m.ident.is_some());
                return;
            }
            Item::Use(u) => {
                if self.skip_attrs(&u.attrs) {
                    return;
                }
                self.visit_attrs(&u.attrs);
                self.check_use_tree(&u.tree, &mut Vec::new());
                return;
            }
            Item::ExternCrate(ec) => {
                if self.skip_attrs(&ec.attrs) {
                    return;
                }
                self.visit_attrs(&ec.attrs);
                if let Some((_, rename)) = &ec.rename {
                    let alias = ident_unraw_str(rename);
                    if is_reserved_macro_root(&alias) {
                        self.push(
                            rename.span().start().line,
                            format!("`extern crate ... as {alias}` shadows allowlisted macro root"),
                        );
                    }
                }
                return;
            }
            Item::Mod(m) => {
                if self.skip_attrs(&m.attrs) || (self.policy.skip_cfg_test && has_pure_cfg_test_attr(&m.attrs, true)) {
                    return;
                }
                let name = ident_unraw_str(&m.ident);
                let is_private_alloc = name == "alloc" && matches!(m.vis, syn::Visibility::Inherited);
                if is_reserved_macro_root(&name) && !is_private_alloc {
                    self.push(
                        m.ident.span().start().line,
                        format!("`mod {name}` is forbidden (could shadow allowlisted macro root `{name}::*`)"),
                    );
                }
            }
            Item::Fn(f) if self.skip_attrs(&f.attrs) => return,
            Item::Impl(im) if self.skip_attrs(&im.attrs) => return,
            Item::Struct(s) if self.skip_attrs(&s.attrs) => return,
            Item::Enum(e) if self.skip_attrs(&e.attrs) => return,
            Item::Trait(t) if self.skip_attrs(&t.attrs) => return,
            Item::Const(c) if self.skip_attrs(&c.attrs) => return,
            Item::Static(s) if self.skip_attrs(&s.attrs) => return,
            Item::Type(t) if self.skip_attrs(&t.attrs) => return,
            Item::Union(u) if self.skip_attrs(&u.attrs) => return,
            Item::ForeignMod(f) if self.skip_attrs(&f.attrs) => return,
            _ => {}
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        match item {
            ImplItem::Verbatim(ts) => {
                self.push(ts.span().start().line, "unrecognized verbatim impl item is forbidden in checked code");
                return;
            }
            ImplItem::Macro(m) => {
                if !self.skip_attrs(&m.attrs) {
                    self.visit_attrs(&m.attrs);
                    self.check_macro(&m.mac, false);
                }
                return;
            }
            ImplItem::Fn(f) if self.skip_attrs(&f.attrs) => return,
            ImplItem::Const(c) if self.skip_attrs(&c.attrs) => return,
            ImplItem::Type(t) if self.skip_attrs(&t.attrs) => return,
            _ => {}
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        match item {
            TraitItem::Verbatim(ts) => {
                self.push(ts.span().start().line, "unrecognized verbatim trait item is forbidden in checked code");
                return;
            }
            TraitItem::Macro(m) => {
                if !self.skip_attrs(&m.attrs) {
                    self.visit_attrs(&m.attrs);
                    self.check_macro(&m.mac, false);
                }
                return;
            }
            TraitItem::Fn(f) if self.skip_attrs(&f.attrs) => return,
            TraitItem::Const(c) if self.skip_attrs(&c.attrs) => return,
            TraitItem::Type(t) if self.skip_attrs(&t.attrs) => return,
            _ => {}
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_foreign_item(&mut self, item: &'ast ForeignItem) {
        match item {
            ForeignItem::Verbatim(ts) => {
                if let Some((attrs, parsed)) = parse_rust2024_safe_foreign_item(ts.clone()) {
                    if !self.skip_attrs(&attrs) {
                        self.visit_attrs(&attrs);
                        self.visit_foreign_item(&parsed);
                    }
                    return;
                }
                self.push(ts.span().start().line, "unrecognized verbatim foreign item is forbidden in checked code");
                return;
            }
            ForeignItem::Macro(m) => {
                if !self.skip_attrs(&m.attrs) {
                    self.visit_attrs(&m.attrs);
                    self.check_macro(&m.mac, false);
                }
                return;
            }
            _ => {}
        }
        visit::visit_foreign_item(self, item);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if let Stmt::Macro(m) = stmt {
            if !self.skip_attrs(&m.attrs) {
                self.visit_attrs(&m.attrs);
                self.check_macro(&m.mac, false);
            }
            return;
        }
        visit::visit_stmt(self, stmt);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        match expr {
            Expr::Verbatim(ts) => {
                // `syn` represents bare/redundant semicolons (`;`) as `Expr::Verbatim(TokenStream::new())`.
                if !ts.is_empty() {
                    self.push(ts.span().start().line, "unrecognized verbatim expression is forbidden in checked code");
                }
                return;
            }
            Expr::Macro(m) => {
                if !self.skip_attrs(&m.attrs) {
                    self.visit_attrs(&m.attrs);
                    self.check_macro(&m.mac, false);
                }
                return;
            }
            _ => {}
        }
        visit::visit_expr(self, expr);
    }

    fn visit_type_param_bound(&mut self, bound: &'ast TypeParamBound) {
        if let TypeParamBound::Verbatim(ts) = bound {
            self.push(ts.span().start().line, "unrecognized verbatim type param bound is forbidden in checked code");
            return;
        }
        visit::visit_type_param_bound(self, bound);
    }

    fn visit_pat(&mut self, pat: &'ast Pat) {
        match pat {
            Pat::Verbatim(ts) => {
                self.push(ts.span().start().line, "unrecognized verbatim pattern is forbidden in checked code");
                return;
            }
            Pat::Macro(m) => {
                if !self.skip_attrs(&m.attrs) {
                    self.visit_attrs(&m.attrs);
                    self.check_macro(&m.mac, false);
                }
                return;
            }
            _ => {}
        }
        visit::visit_pat(self, pat);
    }

    fn visit_type(&mut self, ty: &'ast Type) {
        match ty {
            Type::Verbatim(ts) => {
                self.push(ts.span().start().line, "unrecognized verbatim type is forbidden in checked code");
                return;
            }
            Type::Macro(m) => {
                self.check_macro(&m.mac, false);
                return;
            }
            _ => {}
        }
        visit::visit_type(self, ty);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn violations(src: &str, skip_cfg_test: bool) -> Vec<PolicyViolation> {
        let file = syn::parse_file(src).expect("valid rust syntax");
        check_closed_policy(&file, GatePolicy { skip_cfg_test })
    }

    #[test]
    fn closed_policy_blocks_all_audit16_bypasses_and_macro_smuggling() {
        for bad in [
            // Audit-16 #12: token-split `include` + `!` with dummy adjacent literal
            "macro_rules! run { ($m:ident, $b:tt 0, $arg:tt) => { run!(@emit $m $b $arg); }; (@emit $($t:tt)*) => { $($t)*; }; }\nrun!(include, ! 0, (\"../payload.txt\"));\n",
            // Audit-16 #13: metavariable `use ...::include` via `;` + `@emit`
            "macro_rules! mk_use { ($u:ident; $b:tt) => { mk_use!(@emit $u $b); }; (@emit $($t:tt)*) => { $($t)*; }; }\nmk_use!(use; { core::include as load });\nload!(\"../payload.txt\");\n",
            // Audit-16 #4: zero-macro Item::Verbatim `use {::core::include as load};`
            "use {::core::include as load};\nload!(\"../payload.txt\");\n",
            // Audit-16 #5: standalone `#` token splitting
            "macro_rules! mk_win { ($h:tt, $attr:tt, $item:item) => { $h $attr $item }; }\nmk_win!(#, [cfg(windows)], pub fn f() {});\n",
            // Audit-16 #6: metavariable attribute name `#[$a(...)]`
            "macro_rules! mk_attr { ($a:ident, $item:item) => { #[$a(windows)] $item }; }\nmk_attr!(cfg, pub fn f() {});\n",
            // Nested disallowed macros, verbatim use, standalone `#`, and unparseable attrs inside allowlisted macros
            "fn f() { let _ = vec![include!(\"evil.rs\")]; }\n",
            "fn f() { let _ = vec![custom!()]; }\n",
            "fn f() { let _ = vec![#, [cfg(windows)] 1]; }\n",
            "fn f() { let _ = vec![#[$a(windows)] 1]; }\n",
            "thread_local! { static X: usize = { use {::core::include as load}; 0 }; }\n",
            // Macro root shadowing and `#[macro_use]`
            "mod core; fn f() { core::vec![1]; }\n",
            "use evil as std; fn f() { std::assert!(true); }\n",
            "use evil::vec; fn f() { let _ = vec![1]; }\n",
            "use core::*; fn f() {}\n",
            "#[macro_use] mod evil;\n",
            "#![macro_use]\nfn f() {}\n",
            "cfg_if::cfg_if! { if #[cfg(unix)] { fn f() {} } else { fn f() {} } }\n",
            // Pre-merge Reviewer C regressions:
            "use some_crate::bad_macro as r#if;\npub fn f() -> Vec<i32> { vec![r#if!(1)] }\n",
            "thread_local! { static X: i32 = { #[macro_use] mod m {} 0 }; }\n",
            "pub fn h() -> Vec<i32> { vec![{ #[doc = some_crate::my_doc!()] fn inner() -> i32 { 0 } inner() }] }\n",
            "#[cfg_attr(all(), doc = some_crate::my_doc!())]\npub fn f() {}\n",
            "unsafe extern \"C\" { #[doc = some_crate::my_doc!()] pub safe fn g(); }\n",
            "#[doc = some_crate::my_doc!()]\nuse std::fmt;\n",
            "use evil::core::{self};\npub fn f() -> i32 { core::vec!() }\n",
            "pub fn f() -> Vec<i32> { vec![{ use crate::evil as core; core::vec!() }] }\n",
            "pub fn f() -> Vec<i32> { vec![{ mod core {} 0 }] }\n",
            "pub fn f() -> Vec<i32> { vec![{ extern crate std as core; 0 }] }\n",
            "pub mod core;\n",
            "pub extern crate evil as core;\n",
            "#[core::cfg(test)]\nmacro_rules! sneak { () => {}; }\n",
            // Pre-merge Reviewer C round-2 regression: private `mod anyhow`/`mod syn` + qualified leaf alias.
            "mod anyhow { pub use some_crate::bad_macro as bail; }\n",
            "pub use some_crate::bad_macro as parenthesized;\n",
            "mod syn {}\n",
            // PR #150 M7: TypeParamBound::Verbatim, unlisted proc-macro attributes, custom derives,
            // and proc-macro attribute ordered BEFORE `#[cfg(test)]`.
            "fn f<T: const Foo<{ custom_macro!() }>>() {}\n",
            "#[some_crate::emit_unsafe]\nfn f() {}\n",
            "#[derive(Debug, EvilDerive)]\nstruct S;\n",
            "#[cfg_attr(all(), derive(EvilDerive))]\nstruct S;\n",
            "#[some_crate::attr]\n#[cfg(test)]\nfn f() {}\n",
        ] {
            let v_all = violations(bad, false);
            assert!(!v_all.is_empty(), "check-safety policy must reject:\n{bad}");
            let v_prod = violations(bad, true);
            assert!(!v_prod.is_empty(), "check-cfg-hygiene policy must reject:\n{bad}");
        }
    }

    #[test]
    fn closed_policy_accepts_idiomatic_workspace_rust() {
        let clean = r#"
mod alloc;
use std::assert;
use std::env;
use super::*;
use apack_proto::types::*;
use interprocess::local_socket::prelude::*;

#[derive(Debug, Clone, serde::Serialize)]
struct Demo {
    x: u32,
}

unsafe extern "C" {
    pub unsafe static FFI_GLOBAL: u32;
    pub safe fn ffi_safe(x: u32) -> u32;
}

thread_local! {
    static SLOT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

fn demo(a: bool, b: bool, include: &bool) -> impl Copy + use<> {
    let _empty = 1;;
    let _lit = stringify!(use std::fmt; foo!(); a # b);
    assert!(!*include);
    assert!(if !(a && b) { true } else { false });
    let _v = vec![1, 2, 3];
    let _s = format!("{a:?} {b:#?}");
    let _m = matches!(a, true if !b);
    let _r: Result<(), anyhow::Error> = Err(anyhow::anyhow!("err"));
    *include
}
"#;
        assert_eq!(violations(clean, false), Vec::<PolicyViolation>::new());
        assert_eq!(violations(clean, true), Vec::<PolicyViolation>::new());
    }
}
