//! `check-cfg-hygiene`: verifies via `syn`'s full Rust AST that mutable `#[cfg(windows)]` /
//! `#[cfg(not(unix))]` logic lives inside `.cargo/windows-only` files rather than hidden in mixed
//! cross-platform files.
//!
//! **Why this matters for mutation testing:**
//! - `cargo mutants` does not evaluate `cfg`: on a Linux shard it mutates a `#[cfg(windows)]` region too, which Linux
//!   never compiles, so every such mutant passes the suite and is reported missed whatever the tests are.
//! - Windows mutation CI (`.github/workflows/mutants.yml`) only mutates files listed in
//!   `.cargo/windows-only` (because mixed files contain `#[cfg(unix)]` arms that Windows does not compile).
//! - Consequently, a Windows-only function, `impl`, inline `mod`, trait default method, or mutable
//!   branch/operator placed outside `.cargo/windows-only` has mutants that no test on any runner can kill.
//!
//! Thin wiring (such as `mod foo_windows;`, `use`, struct/enum/union fields & variants, match-arm
//! delegation, or single-call delegation into `*_windows.rs`) is permitted in mixed files; real
//! Windows-only logic must live in `.cargo/windows-only` or be extracted into a cross-platform helper
//! tested everywhere.

#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use proc_macro2::{Delimiter, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::parse::{Parse, ParseStream, Parser};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};
use syn::{AttrStyle, Attribute, Expr, Item, Stmt, Token};

/// Production source trees scanned relative to the repository root.
pub const ROOTS: [&str; 2] = ["src", "crates"];

/// A single `#[cfg(windows)]` / `#[cfg(not(unix))]` hygiene violation outside `.cargo/windows-only`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Violation {
    /// Repository-relative file path (normalized with `/`).
    pub path: String,
    /// 1-based line number of the offending `#[cfg(...)]` attribute.
    pub line: usize,
    /// Human-readable reason explaining what was flagged.
    pub reason: String,
}

/// An external (non-inline) Windows-only `mod <name>;` declaration whose resolved target file must
/// be listed in `.cargo/windows-only` so Windows mutation CI covers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalWindowsMod {
    /// 1-based line number of the `#[cfg(...)]` / `#[cfg_attr(...)]` attribute or `mod` declaration.
    pub line: usize,
    /// Unraw module identifier name.
    pub name: String,
    /// Candidate repository-relative paths in `rustc` resolution order (`foo.rs`, `foo/mod.rs`, or explicit `#[path]`).
    pub candidates: Vec<PathBuf>,
}

/// Summary of scanning one Rust source file.
#[derive(Debug, Default)]
pub struct ScanResult {
    /// Total `#[cfg(...)]` / `#![cfg(...)]` / `#[cfg_attr(...)]` attributes seen in this file.
    pub cfg_attrs_seen: usize,
    /// Violations discovered in this file.
    pub violations: Vec<Violation>,
    /// External Windows-only `mod <name>;` declarations to validate against `.cargo/windows-only`.
    pub external_windows_mods: Vec<ExternalWindowsMod>,
}

/// Checks every production `.rs` file outside `.cargo/windows-only` for mutable Windows-only logic.
pub fn check(root: &Path) -> Result<(), String> {
    let windows_only: HashSet<String> =
        crate::mutants::windows_only_files(root)?.into_iter().map(|p| normalize_rel_path(Path::new(&p))).collect();

    let mut files = Vec::new();
    for tree in ROOTS {
        let dir = root.join(tree);
        collect_prod_rs_files(root, &dir, &mut files)?;
    }
    files.sort();

    let mut scanned_files = 0usize;
    let mut cfg_attrs_seen = 0usize;
    let mut violations = Vec::new();

    for file in &files {
        let rel = normalize_rel_path(file.strip_prefix(root).unwrap_or(file));
        let source = std::fs::read_to_string(file).map_err(|e| format!("{rel}: {e}"))?;
        if windows_only.contains(&rel) {
            // Even inside an allowlisted `.cargo/windows-only` file, any non-test external
            // `mod <child>;` compiled on Windows must also be allowlisted (and parse errors fail closed).
            let res = scan_source_inner(&rel, &source, true);
            violations.extend(res.violations);
            for ext_mod in res.external_windows_mods {
                validate_external_windows_mod(root, &rel, &ext_mod, &windows_only, &mut violations);
            }
            continue;
        }
        let res = scan_source(&rel, &source);
        scanned_files += 1;
        cfg_attrs_seen += res.cfg_attrs_seen;
        violations.extend(res.violations);
        for ext_mod in res.external_windows_mods {
            validate_external_windows_mod(root, &rel, &ext_mod, &windows_only, &mut violations);
        }
    }

    if scanned_files == 0 || cfg_attrs_seen == 0 {
        return Err(format!(
            "check-cfg-hygiene scanned {scanned_files} file(s) and found {cfg_attrs_seen} #[cfg(...)] attribute(s): nothing was read"
        ));
    }

    if violations.is_empty() {
        println!(
            "check-cfg-hygiene: {scanned_files} production files clean ({} allowlisted in .cargo/windows-only)",
            windows_only.len()
        );
        return Ok(());
    }

    let rendered =
        violations.iter().map(|v| format!("  {}:{}: {}", v.path, v.line, v.reason)).collect::<Vec<_>>().join("\n");
    Err(format!(
        "check-cfg-hygiene: found {} mutable #[cfg(windows)] / #[cfg(not(unix))] site(s) outside .cargo/windows-only:\n\
         {rendered}\n\
         Move Windows-only logic into a file listed in .cargo/windows-only (so Windows mutation CI covers it),\n\
         or extract pure logic into a cross-platform helper tested on Linux/macOS/Windows.",
        violations.len()
    ))
}

fn validate_external_windows_mod(
    root: &Path,
    parent_rel: &str,
    ext_mod: &ExternalWindowsMod,
    windows_only: &HashSet<String>,
    violations: &mut Vec<Violation>,
) {
    let Some(first) = ext_mod.candidates.first() else {
        return;
    };
    let resolved = ext_mod.candidates.iter().find(|c| root.join(c).is_file()).unwrap_or(first);
    let target_rel = normalize_rel_path(resolved);
    if !windows_only.contains(&target_rel) {
        violations.push(Violation {
            path: parent_rel.to_owned(),
            line: ext_mod.line,
            reason: format!(
                "external Windows-only module `mod {};` resolves to `{target_rel}`, which is not listed in .cargo/windows-only",
                ext_mod.name
            ),
        });
    }
}

fn collect_prod_rs_files(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if !dir.exists() {
        return Err(format!("check-cfg-hygiene: expected directory {} does not exist", dir.display()));
    }
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| format!("{}: {e}", dir.display()))?.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if matches!(name, "tests" | "benches" | "target") {
                continue;
            }
            collect_prod_rs_files(root, &path, out)?;
        } else {
            let rel = normalize_rel_path(path.strip_prefix(root).unwrap_or(&path));
            if is_scanned_prod_rs_rel_path(&rel) {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn is_test_only_filename(name: &str) -> bool {
    name == "tests.rs" || name.ends_with("_tests.rs")
}

/// Returns `true` when `rel` has a skipped test filename (`tests.rs`, `*_tests.rs`) or traverses
/// any directory skipped by `collect_prod_rs_files` (`tests/`, `benches/`, `target/`).
fn is_skipped_filename_or_dir(rel: &str) -> bool {
    let file_name = rel.rsplit('/').next().unwrap_or(rel);
    is_test_only_filename(file_name) || rel.split('/').any(|seg| matches!(seg, "tests" | "benches" | "target"))
}

/// Single source of truth for whether a normalized repo-relative path is scanned by
/// `collect_prod_rs_files`: must live under `ROOTS` (`src/` or `crates/`), carry an exact
/// lowercase `.rs` extension, and avoid every skipped test/bench/target file or directory.
fn is_scanned_prod_rs_rel_path(rel: &str) -> bool {
    (rel.starts_with("src/") || rel.starts_with("crates/"))
        && Path::new(rel).extension().and_then(|e| e.to_str()) == Some("rs")
        && !is_skipped_filename_or_dir(rel)
}

/// Returns `true` when a resolved external-module relative path `rel` would NOT be scanned by
/// `collect_prod_rs_files` (exact complement of [`is_scanned_prod_rs_rel_path`]).
fn is_skipped_prod_rel_path(rel: &str) -> bool {
    !is_scanned_prod_rs_rel_path(rel)
}

/// Returns `true` when `raw` is absolute or drive-prefixed on ANY host OS (Unix `/...`, Windows
/// drive-rooted `\...`, UNC `\\...`, or Windows drive letter `C:...`), preventing Linux CI from
/// mis-joining Windows-rooted `#[path = "..."]` attributes onto a relative `crates/...` base.
fn is_cross_platform_abs_path(raw: &str) -> bool {
    raw.starts_with('/') || raw.starts_with('\\') || raw.as_bytes().get(1) == Some(&b':')
}

/// Lexically normalizes `/` and `\` separators as well as `.` and `..` segments without touching the filesystem.
fn normalize_rel_path(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let is_abs = raw.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in raw.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.last().is_some_and(|&last| last != "..") {
                    parts.pop();
                } else if !is_abs {
                    parts.push("..");
                }
            }
            normal => parts.push(normal),
        }
    }
    if is_abs { format!("/{}", parts.join("/")) } else { parts.join("/") }
}

fn ident_unraw_str(id: &syn::Ident) -> String {
    id.unraw().to_string()
}

fn is_builtin_attr_path(path: &syn::Path, target: &str) -> bool {
    let segs: Vec<String> = path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
    match segs.as_slice() {
        [single] => single == target,
        [root, .., last] if matches!(root.as_str(), "core" | "std") => last == target,
        _ => false,
    }
}

fn is_test_attr_path(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|s| ident_unraw_str(&s.ident) == "test")
}

// ============================================================================
// Exact Boolean SAT/valuation `cfg(...)` / `cfg_attr(...)` evaluator
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tri {
    False,
    Unknown,
    True,
}

#[derive(Debug, Clone, Copy)]
struct TargetEnv {
    windows: bool,
    unix: bool,
    linux: bool,
    test: bool,
    vendor: &'static str,
    env: &'static str,
    arch: &'static str,
}

struct ArchProfiles {
    win_prod: &'static [TargetEnv],
    linux_prod: &'static [TargetEnv],
    linux_test: &'static [TargetEnv],
}

/// Concrete Windows production targets (`x86_64`/`aarch64` MSVC + GNU).
const WIN_PROD_PROFILES: [TargetEnv; 3] = [
    TargetEnv { windows: true, unix: false, linux: false, test: false, vendor: "pc", env: "msvc", arch: "x86_64" },
    TargetEnv { windows: true, unix: false, linux: false, test: false, vendor: "pc", env: "msvc", arch: "aarch64" },
    TargetEnv { windows: true, unix: false, linux: false, test: false, vendor: "pc", env: "gnu", arch: "x86_64" },
];

/// Concrete Linux CI production targets (`x86_64` + `aarch64` GNU).
const LINUX_PROD_PROFILES: [TargetEnv; 2] = [
    TargetEnv { windows: false, unix: true, linux: true, test: false, vendor: "unknown", env: "gnu", arch: "x86_64" },
    TargetEnv { windows: false, unix: true, linux: true, test: false, vendor: "unknown", env: "gnu", arch: "aarch64" },
];

/// Concrete Linux CI `cargo-mutants` test targets (`x86_64` + `aarch64` GNU, `cfg(test)`).
const LINUX_TEST_PROFILES: [TargetEnv; 2] = [
    TargetEnv { windows: false, unix: true, linux: true, test: true, vendor: "unknown", env: "gnu", arch: "x86_64" },
    TargetEnv { windows: false, unix: true, linux: true, test: true, vendor: "unknown", env: "gnu", arch: "aarch64" },
];

/// Per-architecture Windows vs Linux CI profile partitions so Linux `aarch64` can never excuse
/// Windows `x86_64`-only predicates (e.g. `target_has_atomic = "128"`, `any(windows, target_arch = "aarch64")`).
const ARCH_PROFILES: [ArchProfiles; 2] = [
    ArchProfiles {
        win_prod: &[WIN_PROD_PROFILES[0], WIN_PROD_PROFILES[2]],
        linux_prod: &[LINUX_PROD_PROFILES[0]],
        linux_test: &[LINUX_TEST_PROFILES[0]],
    },
    ArchProfiles {
        win_prod: &[WIN_PROD_PROFILES[1]],
        linux_prod: &[LINUX_PROD_PROFILES[1]],
        linux_test: &[LINUX_TEST_PROFILES[1]],
    },
];

/// Hard upper bound on distinct unknown atoms in a `#[cfg]` formula (`2^16 = 65_536` truth-table
/// rows max; formulas exceeding this cap fail closed rather than approximating).
const MAX_EXACT_UNKNOWN_ATOMS: usize = 16;

#[derive(Debug, Clone)]
enum CfgPred {
    /// Rust 1.88+ boolean literal `cfg(true)` / `cfg(false)` (distinct from raw `r#true` / `r#false`).
    Bool(bool),
    /// `windows`, `unix`, `test`, `doctest`, `debug_assertions`, or bare/raw ident.
    Ident(String),
    /// `key = "val"` (e.g. `target_os = "windows"`).
    KeyVal(String, String),
    /// `all(...)`
    All(Vec<CfgPred>),
    /// `any(...)`
    Any(Vec<CfgPred>),
    /// `not(...)`
    Not(Box<CfgPred>),
    /// Unrecognized cfg predicate keyed by normalized token representation.
    Unknown(String),
}

impl Parse for CfgPred {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        if input.peek(syn::LitBool) {
            let lit: syn::LitBool = input.parse()?;
            if input.peek(syn::token::Paren) || input.peek(Token![=]) {
                return Err(input.error("unexpected arguments after boolean cfg literal"));
            }
            return Ok(CfgPred::Bool(lit.value));
        }
        let path: syn::Path = input.call(syn::Path::parse_mod_style)?;
        let name = if path.leading_colon.is_none() && path.segments.len() == 1 {
            ident_unraw_str(&path.segments[0].ident)
        } else {
            path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect::<Vec<_>>().join("::")
        };
        if input.peek(syn::token::Paren) {
            let content;
            syn::parenthesized!(content in input);
            match name.as_str() {
                "all" => {
                    let items = content.parse_terminated(CfgPred::parse, Token![,])?;
                    Ok(CfgPred::All(items.into_iter().collect()))
                }
                "any" => {
                    let items = content.parse_terminated(CfgPred::parse, Token![,])?;
                    Ok(CfgPred::Any(items.into_iter().collect()))
                }
                "not" => {
                    let inner: CfgPred = content.parse()?;
                    let _ = content.parse::<Option<Token![,]>>()?;
                    if !content.is_empty() {
                        return Err(content.error("unexpected extra tokens in cfg(not(...))"));
                    }
                    Ok(CfgPred::Not(Box::new(inner)))
                }
                _ => {
                    let inner: TokenStream = content.parse()?;
                    Ok(CfgPred::Unknown(format!("{name}({inner})")))
                }
            }
        } else if input.peek(Token![=]) {
            let _: Token![=] = input.parse()?;
            let lit: syn::LitStr = input.parse()?;
            Ok(CfgPred::KeyVal(name, lit.value()))
        } else {
            Ok(CfgPred::Ident(name))
        }
    }
}

impl CfgPred {
    fn eval_atom(&self, env: TargetEnv) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            Self::Ident(name) => match name.as_str() {
                "windows" => Ok(env.windows),
                "unix" => Ok(env.unix),
                "test" => Ok(env.test),
                "target_thread_local" => Ok(true),
                "debug_assertions" => Err("id:debug_assertions".to_owned()),
                // Closed-world for Cargo builds without custom `rustc-cfg` flags: all other
                // bare/raw idents (`r#true`, `r#false`, `doctest`, `miri`, `proc_macro`, `linux`,
                // `macos`, etc.) evaluate to `false`.
                _ => Ok(false),
            },
            Self::KeyVal(key, val) => match key.as_str() {
                "target_os" => Ok(match val.as_str() {
                    "windows" => env.windows,
                    "linux" => env.linux,
                    _ => false,
                }),
                "target_family" => Ok(match val.as_str() {
                    "windows" => env.windows,
                    "unix" => env.unix,
                    _ => false,
                }),
                "target_vendor" => Ok(val == env.vendor),
                "target_env" => Ok(val == env.env),
                "target_abi" => Ok(val.is_empty()),
                "target_arch" => Ok(val == env.arch),
                "target_pointer_width" => Ok(val == "64"),
                "target_endian" => Ok(val == "little"),
                "panic" => Ok(val == "unwind"),
                "target_feature" => Ok(match env.arch {
                    "x86_64" => {
                        matches!(val.as_str(), "fxsr" | "sse" | "sse2")
                            || (env.windows && matches!(val.as_str(), "cmpxchg16b" | "sse3"))
                    }
                    "aarch64" => val == "neon",
                    _ => false,
                }),
                "target_has_atomic"
                | "target_has_atomic_load_store"
                | "target_has_atomic_equal_alignment"
                | "target_has_atomic_primitive_alignment" => {
                    Ok(matches!(val.as_str(), "8" | "16" | "32" | "64" | "ptr")
                        || ((env.arch == "aarch64" || (env.arch == "x86_64" && env.windows)) && val == "128"))
                }
                // Only Cargo features are dynamic across CI builds; all other deterministic or
                // non-default target keys (`target_feature = "crt-static"`, unknown `k = "v"`,
                // etc.) evaluate closed-world to `false` on our CI profiles.
                "feature" => Err(format!("kv:feature={val}")),
                _ => Ok(false),
            },
            Self::Unknown(raw) => Err(format!("raw:{raw}")),
            Self::All(_) | Self::Any(_) | Self::Not(_) => unreachable!("compound predicate"),
        }
    }

    fn collect_unknown_atoms(&self, env: TargetEnv, out: &mut BTreeSet<String>) {
        match self {
            Self::All(items) | Self::Any(items) => {
                for p in items {
                    p.collect_unknown_atoms(env, out);
                }
            }
            Self::Not(inner) => inner.collect_unknown_atoms(env, out),
            leaf => {
                if let Err(atom) = leaf.eval_atom(env) {
                    out.insert(atom);
                }
            }
        }
    }

    fn eval_exact(&self, env: TargetEnv, atoms: &[String], mask: usize) -> bool {
        match self {
            Self::All(items) => items.iter().all(|p| p.eval_exact(env, atoms, mask)),
            Self::Any(items) => items.iter().any(|p| p.eval_exact(env, atoms, mask)),
            Self::Not(inner) => !inner.eval_exact(env, atoms, mask),
            leaf => match leaf.eval_atom(env) {
                Ok(b) => b,
                Err(atom) => {
                    let idx = atoms.binary_search(&atom).expect("atom collected");
                    ((mask >> idx) & 1) != 0
                }
            },
        }
    }
}

#[derive(Debug, Clone)]
enum CfgClause {
    /// Direct `#[cfg(P)]`: holds iff `P`.
    Direct(CfgPred),
    /// Conditional `#[cfg_attr(C, nested)]`: holds iff `¬C ∨ nested`.
    Implies { cond: CfgPred, nested: Box<CfgClause> },
}

impl CfgClause {
    fn collect_unknown_atoms(&self, env: TargetEnv, out: &mut BTreeSet<String>) {
        match self {
            Self::Direct(p) => p.collect_unknown_atoms(env, out),
            Self::Implies { cond, nested } => {
                cond.collect_unknown_atoms(env, out);
                nested.collect_unknown_atoms(env, out);
            }
        }
    }

    fn eval_exact(&self, env: TargetEnv, atoms: &[String], mask: usize) -> bool {
        match self {
            Self::Direct(p) => p.eval_exact(env, atoms, mask),
            Self::Implies { cond, nested } => !cond.eval_exact(env, atoms, mask) || nested.eval_exact(env, atoms, mask),
        }
    }
}

fn clauses_exceed_atom_cap(clauses: &[CfgClause]) -> bool {
    let mut atom_set = BTreeSet::new();
    for c in clauses {
        c.collect_unknown_atoms(WIN_PROD_PROFILES[0], &mut atom_set);
        if atom_set.len() > MAX_EXACT_UNKNOWN_ATOMS {
            return true;
        }
    }
    false
}

/// Exact truth-table valuation over `<= MAX_EXACT_UNKNOWN_ATOMS` unknown atoms (returns `None` on cap overflow).
fn eval_clauses_exact(clauses: &[CfgClause], env: TargetEnv) -> Option<Tri> {
    if clauses.is_empty() {
        return Some(Tri::True);
    }
    let mut atom_set = BTreeSet::new();
    for c in clauses {
        c.collect_unknown_atoms(env, &mut atom_set);
        if atom_set.len() > MAX_EXACT_UNKNOWN_ATOMS {
            return None;
        }
    }
    let atoms: Vec<String> = atom_set.into_iter().collect();
    let total = 1usize << atoms.len();
    let mut saw_true = false;
    let mut saw_false = false;
    for mask in 0..total {
        if clauses.iter().all(|c| c.eval_exact(env, &atoms, mask)) {
            saw_true = true;
        } else {
            saw_false = true;
        }
        if saw_true && saw_false {
            return Some(Tri::Unknown);
        }
    }
    Some(if saw_true { Tri::True } else { Tri::False })
}

fn possible_on_win_prod(clauses: &[CfgClause]) -> bool {
    WIN_PROD_PROFILES.iter().any(|&env| eval_clauses_exact(clauses, env).is_none_or(|t| t != Tri::False))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CfgKind {
    NotCfg,
    Test,
    WindowsOnly,
    Other,
}

fn classify_cfg_group(clauses: &[CfgClause], has_test_attr: bool) -> CfgKind {
    if has_test_attr {
        return CfgKind::Test;
    }
    if clauses.is_empty() {
        return CfgKind::NotCfg;
    }
    // Joint quantification over unknown atoms (`debug_assertions`, `feature = "..."`):
    // classify as `WindowsOnly` iff there exists a single concrete build assignment `mask` where
    // Windows compiles the item while Linux CI neither compiles nor tests it.
    let mut atom_set = BTreeSet::new();
    for c in clauses {
        c.collect_unknown_atoms(WIN_PROD_PROFILES[0], &mut atom_set);
        if atom_set.len() > MAX_EXACT_UNKNOWN_ATOMS {
            return CfgKind::WindowsOnly;
        }
    }
    let atoms: Vec<String> = atom_set.into_iter().collect();
    let total = 1usize << atoms.len();
    let mut any_win_prod = false;
    let mut any_linux_prod = false;
    let mut any_win_only_config = false;
    for mask in 0..total {
        for arch in &ARCH_PROFILES {
            let w = arch.win_prod.iter().any(|&env| clauses.iter().all(|c| c.eval_exact(env, &atoms, mask)));
            let lp = arch.linux_prod.iter().any(|&env| clauses.iter().all(|c| c.eval_exact(env, &atoms, mask)));
            let lt = arch.linux_test.iter().any(|&env| clauses.iter().all(|c| c.eval_exact(env, &atoms, mask)));
            any_win_prod |= w;
            any_linux_prod |= lp;
            if w && !lp && !lt {
                any_win_only_config = true;
            }
        }
    }
    if !any_win_prod && !any_linux_prod {
        return CfgKind::Test;
    }
    if any_win_only_config {
        return CfgKind::WindowsOnly;
    }
    CfgKind::Other
}

fn wrap_cond_prefix(mut clause: CfgClause, cond_prefix: &[CfgPred]) -> CfgClause {
    for cond in cond_prefix.iter().rev() {
        clause = CfgClause::Implies { cond: cond.clone(), nested: Box::new(clause) };
    }
    clause
}

/// Parses the comma-separated items inside a `cfg_attr(cond, item1, item2, ...)` argument list,
/// extracting nested `cfg(...)`, `test`, `cfg_attr(...)`, and `path = "..."` overrides recursively.
fn parse_cfg_attr_tokens(
    tokens: TokenStream,
    cond_prefix: &mut Vec<CfgPred>,
    clauses_out: &mut Vec<CfgClause>,
    paths_out: &mut Vec<(Vec<CfgPred>, String)>,
) -> syn::Result<()> {
    let parser = |input: ParseStream<'_>| -> syn::Result<()> {
        let cond: CfgPred = input.parse()?;
        let _: Token![,] = input.parse()?;
        cond_prefix.push(cond);
        let mut inner_err: Option<syn::Error> = None;
        while !input.is_empty() {
            let mut item_tts = Vec::new();
            while !input.is_empty() && !input.peek(Token![,]) {
                item_tts.push(input.parse::<TokenTree>()?);
            }
            let _ = input.parse::<Option<Token![,]>>()?;
            if !item_tts.is_empty()
                && let Err(e) =
                    inspect_nested_attr_tokens(item_tts.into_iter().collect(), cond_prefix, clauses_out, paths_out)
            {
                inner_err.get_or_insert(e);
            }
        }
        cond_prefix.pop();
        if let Some(e) = inner_err {
            return Err(e);
        }
        Ok(())
    };
    parser.parse2(tokens)
}

fn inspect_nested_attr_tokens(
    tokens: TokenStream,
    cond_prefix: &mut Vec<CfgPred>,
    clauses_out: &mut Vec<CfgClause>,
    paths_out: &mut Vec<(Vec<CfgPred>, String)>,
) -> syn::Result<()> {
    let parser = |input: ParseStream<'_>| -> syn::Result<()> {
        if input.peek(syn::token::Unsafe) {
            let _: syn::token::Unsafe = input.parse()?;
            let content;
            syn::parenthesized!(content in input);
            let _: TokenStream = content.parse()?;
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens after nested unsafe(...) attribute"));
            }
            return Ok(());
        }
        let path: syn::Path = input.call(syn::Path::parse_mod_style)?;
        if is_builtin_attr_path(&path, "cfg") {
            let content;
            syn::parenthesized!(content in input);
            let pred: CfgPred = content.parse()?;
            let _ = content.parse::<Option<Token![,]>>()?;
            if !content.is_empty() {
                return Err(content.error("unexpected extra tokens in nested cfg(...)"));
            }
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens after nested cfg(...)"));
            }
            clauses_out.push(wrap_cond_prefix(CfgClause::Direct(pred), cond_prefix));
        } else if is_builtin_attr_path(&path, "cfg_attr") {
            let content;
            syn::parenthesized!(content in input);
            let inner: TokenStream = content.parse()?;
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens after nested cfg_attr(...)"));
            }
            parse_cfg_attr_tokens(inner, cond_prefix, clauses_out, paths_out)?;
        } else if is_builtin_attr_path(&path, "path") {
            let _: Token![=] = input.parse()?;
            let lit: syn::LitStr = input.parse()?;
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens after nested path = ..."));
            }
            paths_out.push((cond_prefix.clone(), lit.value()));
        } else if is_test_attr_path(&path) {
            if input.peek(syn::token::Paren) {
                let content;
                syn::parenthesized!(content in input);
                let _: TokenStream = content.parse()?;
            }
            if !input.is_empty() {
                return Err(input.error("unexpected trailing tokens after nested test attribute"));
            }
            // `#[cfg_attr(cond, test)]` (including parameterized forms like `tokio::test(...)`)
            // strips the item in `cond` prod builds and skips it in `cargo-mutants` when `cond`
            // holds, while leaving it as production code when `¬cond`!
            clauses_out.push(wrap_cond_prefix(CfgClause::Direct(CfgPred::Ident("false".to_owned())), cond_prefix));
        } else {
            // Consume arbitrary arguments on unrelated nested attributes (`allow(...)`, `inline`, etc.).
            let _: TokenStream = input.parse()?;
        }
        Ok(())
    };
    parser.parse2(tokens)
}

#[derive(Clone)]
struct ParsedAttrs {
    kind: CfgKind,
    has_test: bool,
    cfg_line: Option<usize>,
    cfg_attrs_seen: usize,
    clauses: Vec<CfgClause>,
    explicit_paths: Vec<String>,
    cfg_attr_paths: Vec<(usize, Vec<CfgPred>, String)>,
    errors: Vec<(usize, String)>,
}

fn parse_single_cfg_pred(tokens: TokenStream) -> syn::Result<CfgPred> {
    let parser = |input: ParseStream<'_>| -> syn::Result<CfgPred> {
        let pred: CfgPred = input.parse()?;
        let _ = input.parse::<Option<Token![,]>>()?;
        if !input.is_empty() {
            return Err(input.error("unexpected extra tokens in #[cfg(...)]"));
        }
        Ok(pred)
    };
    parser.parse2(tokens)
}

fn parse_attr_group(attrs: &[Attribute], inner_only: bool) -> ParsedAttrs {
    let mut clauses = Vec::new();
    let mut cfg_line = None;
    let mut cfg_attrs_seen = 0usize;
    let mut has_test = false;
    let mut explicit_paths = Vec::new();
    let mut cfg_attr_paths = Vec::new();
    let mut errors = Vec::new();

    for attr in attrs {
        let is_inner = matches!(attr.style, AttrStyle::Inner(_));
        if is_inner != inner_only {
            continue;
        }
        let line = attr.span().start().line;
        if is_test_attr_path(attr.path()) {
            has_test = true;
            continue;
        }
        if is_builtin_attr_path(attr.path(), "cfg") {
            cfg_attrs_seen += 1;
            cfg_line.get_or_insert(line);
            match &attr.meta {
                syn::Meta::List(ml) => match parse_single_cfg_pred(ml.tokens.clone()) {
                    Ok(pred) => clauses.push(CfgClause::Direct(pred)),
                    Err(err) => errors.push((line, format!("malformed #[cfg(...)] attribute: {err}"))),
                },
                _ => errors.push((line, "malformed #[cfg] attribute: expected parenthesized predicate".to_owned())),
            }
            continue;
        }
        if is_builtin_attr_path(attr.path(), "cfg_attr") {
            match &attr.meta {
                syn::Meta::List(ml) => {
                    let before_clauses = clauses.len();
                    let mut found_paths = Vec::new();
                    match parse_cfg_attr_tokens(ml.tokens.clone(), &mut Vec::new(), &mut clauses, &mut found_paths) {
                        Ok(()) => {
                            if clauses.len() > before_clauses {
                                cfg_attrs_seen += 1;
                                cfg_line.get_or_insert(line);
                            }
                            if !found_paths.is_empty() {
                                cfg_attrs_seen += 1;
                                cfg_attr_paths.extend(found_paths.into_iter().map(|(preds, p)| (line, preds, p)));
                            }
                        }
                        Err(err) => {
                            cfg_attrs_seen += 1;
                            errors.push((line, format!("malformed #[cfg_attr(...)] attribute: {err}")));
                        }
                    }
                }
                _ => {
                    cfg_attrs_seen += 1;
                    errors.push((line, "malformed #[cfg_attr] attribute: expected argument list".to_owned()));
                }
            }
            continue;
        }
        if is_builtin_attr_path(attr.path(), "path") {
            match &attr.meta {
                syn::Meta::NameValue(nv) => {
                    if let Expr::Lit(syn::ExprLit { lit: syn::Lit::Str(s), .. }) = &nv.value {
                        explicit_paths.push(s.value());
                    } else {
                        errors.push((line, "unsupported non-literal #[path = ...] attribute".to_owned()));
                    }
                }
                _ => errors.push((line, "malformed #[path] attribute: expected `#[path = \"...\"]`".to_owned())),
            }
        }
    }

    if clauses_exceed_atom_cap(&clauses) {
        errors.push((
            cfg_line.unwrap_or(1),
            format!("#[cfg] predicate exceeds maximum unknown-atom complexity ({MAX_EXACT_UNKNOWN_ATOMS})"),
        ));
    }

    ParsedAttrs {
        kind: classify_cfg_group(&clauses, has_test),
        has_test,
        cfg_line,
        cfg_attrs_seen,
        clauses,
        explicit_paths,
        cfg_attr_paths,
        errors,
    }
}

fn is_test_only_attrs(attrs: &[Attribute]) -> bool {
    parse_attr_group(attrs, false).kind == CfgKind::Test || parse_attr_group(attrs, true).kind == CfgKind::Test
}

/// Parses Rust 2024 `unsafe extern "C"` items (`safe fn ...;`, `unsafe static ...;`,
/// `safe static ...;`) that `syn` emits as `ForeignItem::Verbatim` into their outer attributes
/// plus a standard `syn::ForeignItem` by stripping the `safe`/`unsafe` item safety qualifier.
fn parse_verbatim_foreign_item(tokens: TokenStream) -> Option<(Vec<Attribute>, syn::ForeignItem)> {
    let tts: Vec<TokenTree> = tokens.into_iter().collect();
    let mut attrs = Vec::new();
    let mut i = 0usize;
    while i + 1 < tts.len() {
        if let TokenTree::Punct(hash) = &tts[i]
            && hash.as_char() == '#'
            && let TokenTree::Group(bracket) = &tts[i + 1]
            && bracket.delimiter() == Delimiter::Bracket
        {
            let snippet: TokenStream = [tts[i].clone(), tts[i + 1].clone()].into_iter().collect();
            if let Ok(parsed) = Attribute::parse_outer.parse2(snippet) {
                attrs.extend(parsed);
                i += 2;
                continue;
            }
        }
        break;
    }
    let mut reconstructed = Vec::with_capacity(tts.len().saturating_sub(i));
    // Preserve optional `pub` / `pub(...)` visibility prefix.
    if matches!(tts.get(i), Some(TokenTree::Ident(id)) if ident_unraw_str(id) == "pub") {
        reconstructed.push(tts[i].clone());
        i += 1;
        if matches!(tts.get(i), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis) {
            reconstructed.push(tts[i].clone());
            i += 1;
        }
    }
    // Strip Rust 2024 `safe` / `unsafe` qualifier immediately preceding `fn` or `static`.
    if matches!(tts.get(i), Some(TokenTree::Ident(id)) if matches!(ident_unraw_str(id).as_str(), "safe" | "unsafe"))
        && matches!(tts.get(i + 1), Some(TokenTree::Ident(id)) if matches!(ident_unraw_str(id).as_str(), "fn" | "static"))
    {
        i += 1;
    }
    reconstructed.extend(tts[i..].iter().cloned());
    let stream: TokenStream = reconstructed.into_iter().collect();
    let item = syn::parse2::<syn::ForeignItem>(stream).ok()?;
    if matches!(item, syn::ForeignItem::Verbatim(_)) {
        return None;
    }
    Some((attrs, item))
}

// ============================================================================
// Mutable Windows-only logic inspector (`syn::visit::Visit` over AST + macro tokens)
// ============================================================================

#[derive(Default)]
struct MutableLogicFinder {
    reason: Option<String>,
    in_macro: bool,
}

impl MutableLogicFinder {
    fn flag(&mut self, msg: impl Into<String>) {
        if self.reason.is_none() {
            self.reason = Some(msg.into());
        }
    }

    /// Scans a macro invocation's argument tokens (`foo!(...)`). Only tries expression/statement
    /// parses before falling back to `scan_raw_tokens` so DSLs like `win_add!(res: a + b)` or
    /// `win_not!(flag: !)` can never be misparsed as `syn::Field` / `syn::Variant` types.
    fn scan_macro_body_tokens(&mut self, tokens: TokenStream) {
        self.scan_macro_body_tokens_with_type_pos(tokens, false);
    }

    fn scan_macro_body_tokens_with_type_pos(&mut self, tokens: TokenStream, initial_type_pos: bool) {
        if self.reason.is_some() {
            return;
        }
        let prev_in_macro = self.in_macro;
        self.in_macro = true;
        // First try parsing comma-separated expressions (`vec![...]`, `assert!(...)`, `format!(...)`).
        if !initial_type_pos
            && let Ok(exprs) = syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone())
        {
            for e in &exprs {
                self.visit_expr(e);
                if self.reason.is_some() {
                    self.in_macro = prev_in_macro;
                    return;
                }
            }
            self.in_macro = prev_in_macro;
            return;
        }
        // Next try parsing as block statements.
        if !initial_type_pos && let Ok(stmts) = syn::Block::parse_within.parse2(tokens.clone()) {
            for s in &stmts {
                self.visit_stmt(s);
                if self.reason.is_some() {
                    self.in_macro = prev_in_macro;
                    return;
                }
            }
            self.in_macro = prev_in_macro;
            return;
        }
        // Fallback token-level scan for custom macro DSLs (`matches!(x, Some(n) if n > 0)`, metavariable bodies).
        self.scan_raw_tokens(tokens, initial_type_pos);
        self.in_macro = prev_in_macro;
    }

    /// Scans an attributed `#[cfg(windows)]` unit inside a `macro_rules!` body, permitting valid
    /// Rust item/member declarations (`Item`, `ForeignItem` including Rust 2024 `safe fn`,
    /// `TraitItem`, `Field`, `Variant`) while rejecting bare `Type::TraitObject` (without `dyn`).
    fn scan_attributed_macro_unit(&mut self, tokens: TokenStream) {
        if self.reason.is_some() {
            return;
        }
        let prev_in_macro = self.in_macro;
        self.in_macro = true;
        if let Ok(exprs) = syn::punctuated::Punctuated::<Expr, Token![,]>::parse_terminated.parse2(tokens.clone()) {
            for e in &exprs {
                self.visit_expr(e);
                if self.reason.is_some() {
                    self.in_macro = prev_in_macro;
                    return;
                }
            }
            self.in_macro = prev_in_macro;
            return;
        }
        if let Ok(stmts) = syn::Block::parse_within.parse2(tokens.clone()) {
            for s in &stmts {
                self.visit_stmt(s);
                if self.reason.is_some() {
                    self.in_macro = prev_in_macro;
                    return;
                }
            }
            self.in_macro = prev_in_macro;
            return;
        }
        if let Ok(item) = syn::parse2::<Item>(tokens.clone())
            && !matches!(item, Item::Verbatim(_))
        {
            self.visit_item(&item);
            self.in_macro = prev_in_macro;
            return;
        }
        if let Ok(fi) = syn::parse2::<syn::ForeignItem>(tokens.clone()) {
            match &fi {
                syn::ForeignItem::Verbatim(ts) => {
                    if let Some((_, parsed)) = parse_verbatim_foreign_item(ts.clone()) {
                        self.visit_foreign_item(&parsed);
                        self.in_macro = prev_in_macro;
                        return;
                    }
                }
                _ => {
                    self.visit_foreign_item(&fi);
                    self.in_macro = prev_in_macro;
                    return;
                }
            }
        }
        if let Ok(ti) = syn::parse2::<syn::TraitItem>(tokens.clone())
            && !matches!(ti, syn::TraitItem::Verbatim(_))
        {
            self.visit_trait_item(&ti);
            self.in_macro = prev_in_macro;
            return;
        }
        let parse_named_field = |input: ParseStream<'_>| -> syn::Result<syn::Field> {
            let f = syn::Field::parse_named(input)?;
            let _ = input.parse::<Option<Token![,]>>()?;
            if !input.is_empty() {
                return Err(input.error("trailing tokens after named field"));
            }
            Ok(f)
        };
        if let Ok(field) = parse_named_field.parse2(tokens.clone())
            && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
        {
            self.visit_field(&field);
            self.in_macro = prev_in_macro;
            return;
        }
        let parse_unnamed_field = |input: ParseStream<'_>| -> syn::Result<syn::Field> {
            let f = syn::Field::parse_unnamed(input)?;
            let _ = input.parse::<Option<Token![,]>>()?;
            if !input.is_empty() {
                return Err(input.error("trailing tokens after unnamed field"));
            }
            Ok(f)
        };
        if let Ok(field) = parse_unnamed_field.parse2(tokens.clone())
            && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
        {
            self.visit_field(&field);
            self.in_macro = prev_in_macro;
            return;
        }
        let parse_variant = |input: ParseStream<'_>| -> syn::Result<syn::Variant> {
            let v: syn::Variant = input.parse()?;
            let _ = input.parse::<Option<Token![,]>>()?;
            if !input.is_empty() {
                return Err(input.error("trailing tokens after variant"));
            }
            Ok(v)
        };
        if let Ok(variant) = parse_variant.parse2(tokens.clone())
            && !variant_has_bare_trait_object(&variant)
        {
            self.visit_variant(&variant);
            self.in_macro = prev_in_macro;
            return;
        }
        self.scan_raw_tokens(tokens, false);
        self.in_macro = prev_in_macro;
    }

    fn scan_raw_tokens(&mut self, tokens: TokenStream, initial_type_pos: bool) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0usize;
        let mut in_closure_params = false;
        let mut type_pos = initial_type_pos;
        while i < tts.len() && self.reason.is_none() {
            match &tts[i] {
                TokenTree::Ident(id) => {
                    // Use raw spelling for Rust keywords (`r#match`, `r#if`, `r#fn` are idents, never keywords),
                    // while checking unraw spelling for the built-in `include!` macro (`r#include!` invokes it).
                    let raw = id.to_string();
                    if ident_unraw_str(id) == "include"
                        && ((matches!(tts.get(i + 1), Some(TokenTree::Punct(p)) if p.as_char() == '!')
                            && !matches!(tts.get(i + 2), Some(TokenTree::Punct(p)) if p.as_char() == '='))
                            || (matches!(tts.get(i + 1), Some(TokenTree::Punct(d)) if d.as_char() == '$')
                                && (matches!(
                                    (tts.get(i + 2), tts.get(i + 3)),
                                    (Some(TokenTree::Ident(_)), Some(TokenTree::Group(_) | TokenTree::Punct(_)))
                                ) || matches!(
                                    tts.get(i + 2),
                                    Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                                ))))
                    {
                        self.flag("`include!` macro");
                        break;
                    }
                    if raw == "use" && raw_use_imports_include(&tts[i..]).is_some() {
                        self.flag("`use ...::include` import");
                        break;
                    }
                    let after_lifetime_tick =
                        i > 0 && matches!(&tts[i - 1], TokenTree::Punct(p) if p.as_char() == '\'');
                    match raw.as_str() {
                        "if" => self.flag("conditional `if` branch"),
                        "else" => self.flag("`else` branch"),
                        "match" => self.flag("`match` dispatch"),
                        "for" => self.flag("`for` loop"),
                        "while" => self.flag("`while` loop"),
                        "loop" => self.flag("`loop`"),
                        "fn" => self.flag("nested function"),
                        "as" => {
                            type_pos = true;
                        }
                        "mut" | "const" if type_pos => {}
                        _ if type_pos && after_lifetime_tick => {
                            // Preserve `type_pos` across lifetime idents in `x as &'static (dyn Debug + Send)`.
                        }
                        "impl" => self.flag("nested `impl` block"),
                        "dyn" => {
                            // `as &(dyn Debug + Send)` / `as &'static (dyn Debug + Send)` must not
                            // flag `+` as arithmetic, whereas non-cast DSLs (`tag: dyn a + b`) still flag `+`.
                            if type_pos {
                                let parse_ty_prefix = |input: ParseStream<'_>| -> syn::Result<(syn::Type, usize)> {
                                    let ty: syn::Type = input.parse()?;
                                    let rest: TokenStream = input.parse()?;
                                    Ok((ty, rest.into_iter().count()))
                                };
                                let rem: TokenStream = tts[i..].iter().cloned().collect();
                                if let Ok((ty, rest_len)) = parse_ty_prefix.parse2(rem)
                                    && matches!(ty, syn::Type::TraitObject(_))
                                {
                                    let consumed = (tts.len() - i).saturating_sub(rest_len);
                                    if consumed > 0 {
                                        self.visit_type(&ty);
                                        i += consumed;
                                        type_pos = false;
                                        continue;
                                    }
                                }
                            }
                        }
                        "mod" => self.flag("nested module"),
                        _ => {
                            type_pos = false;
                        }
                    }
                }
                TokenTree::Punct(p) => {
                    let prev = i.checked_sub(1).and_then(|idx| tts.get(idx));
                    let next = tts.get(i + 1);
                    let prev_is_value = match prev {
                        Some(TokenTree::Literal(_) | TokenTree::Group(_)) => true,
                        Some(TokenTree::Punct(pp)) if pp.as_char() == '?' => true,
                        Some(TokenTree::Ident(id)) => {
                            let raw = id.to_string();
                            raw.starts_with("r#")
                                || !matches!(
                                    raw.as_str(),
                                    "move"
                                        | "async"
                                        | "static"
                                        | "const"
                                        | "let"
                                        | "return"
                                        | "as"
                                        | "mut"
                                        | "ref"
                                        | "in"
                                        | "where"
                                )
                        }
                        _ => false,
                    };
                    match p.as_char() {
                        '$' => {
                            let meta_item_start = is_raw_meta_item_start(&tts, i);
                            if let Some(TokenTree::Group(g)) = tts.get(i + 1)
                                && g.delimiter() == Delimiter::Parenthesis
                            {
                                let rep_end = macro_rep_end(&tts, i);
                                if matches!(tts.get(rep_end), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                                    && matches!(
                                        tts.get(rep_end + 1),
                                        Some(TokenTree::Group(_)) | Some(TokenTree::Punct(_))
                                    )
                                    && !matches!(tts.get(rep_end + 1), Some(TokenTree::Punct(eq)) if eq.as_char() == '=')
                                {
                                    self.flag("metavariable macro invocation `$($m)*!(...)`");
                                } else if meta_item_start
                                    && let Some(rest) = tts.get(rep_end..)
                                    && is_meta_use_tree_start(rest)
                                    && raw_use_imports_include_rest(rest, true).is_some()
                                {
                                    self.flag("metavariable repetition `use ...::include` import");
                                }
                            } else if let Some(TokenTree::Ident(meta_id)) = tts.get(i + 1) {
                                let is_meta_bang_call = matches!(tts.get(i + 2), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
                                    && (matches!(tts.get(i + 3), Some(TokenTree::Group(_)))
                                        || matches!(tts.get(i + 3), Some(TokenTree::Punct(d)) if d.as_char() == '$'));
                                if is_meta_bang_call {
                                    self.flag("metavariable macro invocation `$m!(...)`");
                                } else if meta_id != "crate"
                                    && meta_item_start
                                    && let Some(rest) = tts.get(i + 2..)
                                    && is_meta_use_tree_start(rest)
                                    && raw_use_imports_include_rest(rest, true).is_some()
                                {
                                    self.flag("metavariable `use ...::include` import");
                                }
                            }
                        }
                        ';' => {
                            in_closure_params = false;
                            type_pos = false;
                        }
                        '+' => self.flag("arithmetic/bitwise operator"),
                        '*' | '/' | '%' | '^' => {
                            let is_assign = matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '=');
                            if is_assign || prev_is_value {
                                self.flag("arithmetic/bitwise operator");
                            }
                        }
                        '-' => {
                            let is_arrow = matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '>');
                            let is_neg_lit = !prev_is_value && matches!(next, Some(TokenTree::Literal(_)));
                            if !is_arrow && !is_neg_lit {
                                self.flag("subtraction/negation operator `-`");
                            }
                        }
                        '=' if matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '=') => {
                            self.flag("comparison operator `==`");
                        }
                        '<' => {
                            let is_turbofish = i >= 2
                                && matches!(
                                    (tts.get(i - 2), prev),
                                    (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)))
                                        if a.as_char() == ':' && b.as_char() == ':'
                                );
                            if is_turbofish {
                                // Find matching `>` and validate with `syn::AngleBracketedGenericArguments`
                                // so valid turbofish (`::<Option<Vec<u32>>>`) is parsed via AST (catching
                                // const-generic logic) while non-generic macro DSLs (`::< a + b >`) fall through.
                                let mut depth = 1usize;
                                let mut j = i + 1;
                                while j < tts.len() && depth > 0 {
                                    match &tts[j] {
                                        TokenTree::Punct(tp) if tp.as_char() == '<' => depth += 1,
                                        TokenTree::Punct(tp)
                                            if tp.as_char() == '>'
                                                && !matches!(
                                                    tts.get(j.saturating_sub(1)),
                                                    Some(TokenTree::Punct(pp)) if matches!(pp.as_char(), '-' | '=')
                                                ) =>
                                        {
                                            depth -= 1;
                                        }
                                        _ => {}
                                    }
                                    j += 1;
                                }
                                if depth == 0 {
                                    let turbo_stream: TokenStream = tts[i - 2..j].iter().cloned().collect();
                                    if let Ok(args) = syn::parse2::<syn::AngleBracketedGenericArguments>(turbo_stream) {
                                        self.visit_angle_bracketed_generic_arguments(&args);
                                        i = j;
                                        continue;
                                    }
                                }
                            }
                            self.flag("comparison operator `<`");
                        }
                        '>' if !matches!(prev, Some(TokenTree::Punct(pp)) if matches!(pp.as_char(), '=' | '-')) => {
                            self.flag("comparison operator `>`");
                        }
                        '!' => {
                            if matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '=') {
                                self.flag("comparison operator `!=`");
                            } else {
                                let is_macro_bang = match (prev, next) {
                                    (Some(TokenTree::Ident(id)), Some(TokenTree::Ident(_))) => id == "macro_rules",
                                    (Some(TokenTree::Ident(id)), Some(TokenTree::Group(_))) => {
                                        let raw = id.to_string();
                                        raw.starts_with("r#")
                                            || !matches!(
                                                raw.as_str(),
                                                "return"
                                                    | "break"
                                                    | "yield"
                                                    | "else"
                                                    | "in"
                                                    | "if"
                                                    | "while"
                                                    | "match"
                                                    | "let"
                                                    | "const"
                                                    | "static"
                                                    | "where"
                                            )
                                    }
                                    _ => false,
                                };
                                let is_inner_attr = matches!(prev, Some(TokenTree::Punct(pp)) if pp.as_char() == '#');
                                let is_never_ret = i >= 2
                                    && matches!(
                                        (tts.get(i - 2), prev),
                                        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)))
                                            if a.as_char() == '-' && b.as_char() == '>'
                                    );
                                if !is_macro_bang && !is_inner_attr && !is_never_ret {
                                    self.flag("boolean negation `!`");
                                }
                            }
                        }
                        '&' => {
                            let is_and_or_assign =
                                matches!(next, Some(TokenTree::Punct(np)) if matches!(np.as_char(), '&' | '='));
                            if is_and_or_assign || prev_is_value {
                                self.flag("boolean/bitwise `&` operator");
                            } else if type_pos {
                                // Keep `type_pos = true` across `&` in `as &(dyn Debug + Send)`.
                            }
                        }
                        '|' => {
                            let is_or_or = matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '|')
                                || matches!(prev, Some(TokenTree::Punct(pp)) if pp.as_char() == '|');
                            let is_assign = matches!(next, Some(TokenTree::Punct(np)) if np.as_char() == '=');
                            if !is_or_or && !is_assign {
                                if !in_closure_params && !prev_is_value && looks_like_closure_param_pipes(&tts, i) {
                                    in_closure_params = true;
                                } else if in_closure_params {
                                    in_closure_params = false;
                                } else if prev_is_value {
                                    self.flag("boolean/bitwise `|` operator");
                                }
                            } else if is_assign || prev_is_value {
                                self.flag("boolean/bitwise `|` operator");
                            }
                            type_pos = false;
                        }
                        '\'' if type_pos => {
                            // Preserve `type_pos` across lifetime ticks in `x as &'static (dyn ...)`.
                        }
                        ',' | '=' => {
                            type_pos = false;
                        }
                        _ => {
                            if !matches!(p.as_char(), '*' | '&') {
                                type_pos = false;
                            }
                        }
                    }
                }
                TokenTree::Group(g) => {
                    if g.delimiter() == Delimiter::Brace {
                        in_closure_params = false;
                    }
                    let pass_type_pos = type_pos && g.delimiter() == Delimiter::Parenthesis;
                    self.scan_macro_body_tokens_with_type_pos(g.stream(), pass_type_pos);
                    type_pos = false;
                }
                TokenTree::Literal(_) => {
                    type_pos = false;
                }
            }
            i += 1;
        }
    }

    fn scan_macro_rules_rhs(&mut self, tokens: TokenStream) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut i = 0usize;
        while i + 2 < tts.len() && self.reason.is_none() {
            if let (TokenTree::Punct(eq), TokenTree::Punct(gt), TokenTree::Group(rhs)) =
                (&tts[i], &tts[i + 1], &tts[i + 2])
                && eq.as_char() == '='
                && gt.as_char() == '>'
            {
                let rhs_tts: Vec<TokenTree> = rhs.stream().into_iter().collect();
                if contains_opaque_metavariable(&rhs_tts) {
                    self.flag("opaque Windows-only macro metavariable");
                    return;
                }
                self.scan_macro_body_tokens(rhs.stream());
                i += 3;
                continue;
            }
            i += 1;
        }
    }
}

/// Checks whether a single `|` at `tts[open_idx]` (with `!prev_is_value`) opens an unambiguous
/// closure parameter list (`|x|`, `|a: u32, b: &mut u32|`) rather than a macro DSL leading
/// or-pattern + bitwise OR (`| None, a | b`, `| core::option::Option::None, a | b`).
fn looks_like_closure_param_pipes(tts: &[TokenTree], open_idx: usize) -> bool {
    let mut k = open_idx + 1;
    let mut angle_depth = 0usize;
    let mut saw_comma = false;
    let mut in_param_type = false;
    let mut saw_type_colon = false;
    let mut first_ident_checked = false;
    while k < tts.len() {
        match &tts[k] {
            TokenTree::Punct(p) if p.as_char() == '|' && angle_depth == 0 => {
                if matches!(tts.get(k + 1), Some(TokenTree::Punct(np)) if np.as_char() == '|') {
                    return false;
                }
                // Multi-param unannotated `| None, a | b` in a macro can split two macro arguments;
                // require `: Type` annotation whenever a comma appears inside `|...|`.
                return !saw_comma || saw_type_colon;
            }
            TokenTree::Punct(p) if p.as_char() == '<' => angle_depth += 1,
            TokenTree::Punct(p) if p.as_char() == '>' => angle_depth = angle_depth.saturating_sub(1),
            TokenTree::Punct(p) if p.as_char() == ',' && angle_depth == 0 => {
                saw_comma = true;
                in_param_type = false;
            }
            TokenTree::Punct(p) if p.as_char() == ':' && angle_depth == 0 => {
                let is_double_colon = matches!(tts.get(k + 1), Some(TokenTree::Punct(np)) if np.as_char() == ':')
                    || matches!(
                        k.checked_sub(1).and_then(|idx| tts.get(idx)),
                        Some(TokenTree::Punct(pp)) if pp.as_char() == ':'
                    );
                if is_double_colon {
                    // Path separator `::` is only valid inside a `: Type` annotation, never in a
                    // closure param name (`| core::option::Option::None, a | b` is a pattern!).
                    if !in_param_type {
                        return false;
                    }
                } else {
                    in_param_type = true;
                    saw_type_colon = true;
                }
            }
            TokenTree::Punct(p) if matches!(p.as_char(), ',' | ':' | '&' | '\'' | '*' | '_' | '.') => {}
            TokenTree::Ident(id) => {
                if !first_ident_checked {
                    first_ident_checked = true;
                    let s = ident_unraw_str(id);
                    if !matches!(s.as_str(), "mut" | "ref") && s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    {
                        return false;
                    }
                }
            }
            TokenTree::Group(_) => {}
            _ => return false,
        }
        k += 1;
    }
    false
}

fn is_unambiguous_macro_closure(c: &syn::ExprClosure) -> bool {
    if c.inputs.is_empty() {
        return true;
    }
    if c.inputs.iter().all(|p| matches!(p, syn::Pat::Type(_))) {
        return true;
    }
    if c.inputs.len() == 1 {
        return match &c.inputs[0] {
            syn::Pat::Wild(_) | syn::Pat::Type(_) => true,
            syn::Pat::Ident(pi) if pi.subpat.is_none() => {
                let s = ident_unraw_str(&pi.ident);
                !s.chars().next().is_some_and(|ch| ch.is_ascii_uppercase())
            }
            _ => false,
        };
    }
    false
}

fn is_let_chain(expr: &Expr) -> bool {
    match expr {
        Expr::Let(_) => true,
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => is_let_chain(&b.left) && is_let_chain(&b.right),
        _ => false,
    }
}

fn visit_let_chain_exprs(finder: &mut MutableLogicFinder, expr: &Expr) {
    match expr {
        Expr::Let(l) => {
            finder.visit_pat(&l.pat);
            finder.visit_expr(&l.expr);
        }
        Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
            visit_let_chain_exprs(finder, &b.left);
            visit_let_chain_exprs(finder, &b.right);
        }
        other => finder.visit_expr(other),
    }
}

fn is_include_macro(mac: &syn::Macro) -> bool {
    mac.path.segments.last().is_some_and(|s| ident_unraw_str(&s.ident) == "include")
}

fn is_macro_rules_path(path: &syn::Path) -> bool {
    path.segments.last().is_some_and(|s| ident_unraw_str(&s.ident) == "macro_rules")
}

impl<'ast> Visit<'ast> for MutableLogicFinder {
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        if self.reason.is_some() {
            return;
        }
        if is_include_macro(mac) {
            self.flag("`include!` macro");
        } else if is_macro_rules_path(&mac.path) {
            self.scan_macro_rules_rhs(mac.tokens.clone());
        } else {
            self.scan_macro_body_tokens(mac.tokens.clone());
        }
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if self.reason.is_some() || is_test_only_attrs(item_attrs(item)) {
            return;
        }
        match item {
            Item::Fn(f) => self.flag(format!("nested function `{}`", ident_unraw_str(&f.sig.ident))),
            Item::Impl(_) => self.flag("nested `impl` block"),
            Item::Mod(m) => self.flag(format!("nested module `mod {}`", ident_unraw_str(&m.ident))),
            Item::Trait(t) => {
                self.visit_generics(&t.generics);
                for sb in &t.supertraits {
                    self.visit_type_param_bound(sb);
                }
                for ti in &t.items {
                    if self.reason.is_some() {
                        break;
                    }
                    let ti_attrs = trait_item_attrs(ti);
                    if is_test_only_attrs(ti_attrs) {
                        continue;
                    }
                    if let syn::TraitItem::Fn(f) = ti
                        && f.default.is_some()
                    {
                        self.flag("trait default method body");
                        break;
                    }
                    visit::visit_trait_item(self, ti);
                }
            }
            Item::Const(c) => {
                self.visit_generics(&c.generics);
                self.visit_type(&c.ty);
                self.visit_expr(&c.expr);
            }
            Item::Static(s) => {
                self.visit_type(&s.ty);
                self.visit_expr(&s.expr);
            }
            Item::Struct(s) => {
                self.visit_generics(&s.generics);
                self.visit_fields(&s.fields);
            }
            Item::Union(u) => {
                self.visit_generics(&u.generics);
                self.visit_fields_named(&u.fields);
            }
            Item::Enum(e) => {
                self.visit_generics(&e.generics);
                for v in &e.variants {
                    self.visit_variant(v);
                }
            }
            Item::Type(t) => {
                self.visit_generics(&t.generics);
                self.visit_type(&t.ty);
            }
            Item::TraitAlias(ta) => {
                self.visit_generics(&ta.generics);
                for b in &ta.bounds {
                    self.visit_type_param_bound(b);
                }
            }
            Item::ForeignMod(fm) => visit::visit_item_foreign_mod(self, fm),
            Item::Use(u) => {
                if use_tree_imports_include(&u.tree).is_some() {
                    self.flag("`use ...::include` import");
                }
            }
            Item::Macro(m) => {
                if m.ident.is_some() {
                    self.scan_macro_rules_rhs(m.mac.tokens.clone());
                } else {
                    self.visit_macro(&m.mac);
                }
            }
            _ => {}
        }
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        if self.reason.is_some() || is_test_only_attrs(&field.attrs) {
            return;
        }
        visit::visit_field(self, field);
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        if self.reason.is_some() || is_test_only_attrs(&variant.attrs) {
            return;
        }
        visit::visit_variant(self, variant);
    }

    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        if self.reason.is_some() || is_test_only_attrs(pat_attrs(pat)) {
            return;
        }
        visit::visit_pat(self, pat);
    }

    fn visit_field_pat(&mut self, fp: &'ast syn::FieldPat) {
        if self.reason.is_some() || is_test_only_attrs(&fp.attrs) {
            return;
        }
        visit::visit_field_pat(self, fp);
    }

    fn visit_bare_fn_arg(&mut self, arg: &'ast syn::BareFnArg) {
        if self.reason.is_some() || is_test_only_attrs(&arg.attrs) {
            return;
        }
        visit::visit_bare_fn_arg(self, arg);
    }

    fn visit_field_value(&mut self, fv: &'ast syn::FieldValue) {
        if self.reason.is_some() || is_test_only_attrs(&fv.attrs) {
            return;
        }
        visit::visit_field_value(self, fv);
    }

    fn visit_generic_param(&mut self, gp: &'ast syn::GenericParam) {
        let attrs = match gp {
            syn::GenericParam::Lifetime(l) => &l.attrs,
            syn::GenericParam::Type(t) => &t.attrs,
            syn::GenericParam::Const(c) => &c.attrs,
        };
        if self.reason.is_some() || is_test_only_attrs(attrs) {
            return;
        }
        visit::visit_generic_param(self, gp);
    }

    fn visit_fn_arg(&mut self, arg: &'ast syn::FnArg) {
        let attrs = match arg {
            syn::FnArg::Receiver(r) => &r.attrs,
            syn::FnArg::Typed(t) => &t.attrs,
        };
        if self.reason.is_some() || is_test_only_attrs(attrs) {
            return;
        }
        visit::visit_fn_arg(self, arg);
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        if self.reason.is_some() {
            return;
        }
        if let syn::ForeignItem::Verbatim(ts) = item {
            if let Some((attrs, parsed)) = parse_verbatim_foreign_item(ts.clone()) {
                if !is_test_only_attrs(&attrs) {
                    self.visit_foreign_item(&parsed);
                }
            } else {
                self.scan_raw_tokens(ts.clone(), false);
            }
            return;
        }
        let attrs: &[Attribute] = match item {
            syn::ForeignItem::Fn(f) => &f.attrs,
            syn::ForeignItem::Static(s) => &s.attrs,
            syn::ForeignItem::Type(t) => &t.attrs,
            syn::ForeignItem::Macro(m) => &m.attrs,
            _ => &[],
        };
        if is_test_only_attrs(attrs) {
            return;
        }
        visit::visit_foreign_item(self, item);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        if self.reason.is_some() {
            return;
        }
        match stmt {
            Stmt::Local(local) => {
                if is_test_only_attrs(&local.attrs) {
                    return;
                }
                self.visit_pat(&local.pat);
                if let Some(init) = &local.init {
                    self.visit_expr(&init.expr);
                    if init.diverge.is_some() {
                        self.flag("`else` branch");
                    }
                }
            }
            Stmt::Item(item) => self.visit_item(item),
            Stmt::Expr(expr, _) => self.visit_expr(expr),
            Stmt::Macro(m) => {
                if !is_test_only_attrs(&m.attrs) {
                    self.visit_macro(&m.mac);
                }
            }
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if self.reason.is_some() || is_test_only_attrs(expr_attrs(expr)) {
            return;
        }
        match expr {
            Expr::If(e) => {
                if e.else_branch.is_some() {
                    self.flag("`else` branch");
                } else if is_let_chain(&e.cond) {
                    visit_let_chain_exprs(self, &e.cond);
                    self.visit_block(&e.then_branch);
                } else {
                    self.flag("conditional `if` branch");
                }
            }
            Expr::Match(_) => self.flag("`match` dispatch"),
            Expr::ForLoop(_) => self.flag("`for` loop"),
            Expr::While(_) => self.flag("`while` loop"),
            Expr::Loop(_) => self.flag("`loop`"),
            Expr::Binary(b) => {
                let reason = match b.op {
                    syn::BinOp::Sub(_) => "subtraction operator `-`",
                    syn::BinOp::BitOr(_) => "bitwise OR `|`",
                    syn::BinOp::BitAnd(_) => "bitwise AND `&`",
                    syn::BinOp::And(_) | syn::BinOp::Or(_) => "boolean logic operator",
                    syn::BinOp::Lt(_) => "comparison operator `<`",
                    syn::BinOp::Gt(_) => "comparison operator `>`",
                    syn::BinOp::Eq(_) | syn::BinOp::Ne(_) | syn::BinOp::Le(_) | syn::BinOp::Ge(_) => {
                        "comparison operator"
                    }
                    _ => "arithmetic/bitwise operator",
                };
                self.flag(reason);
            }
            Expr::Unary(u) => match u.op {
                syn::UnOp::Not(_) => self.flag("boolean negation `!`"),
                syn::UnOp::Neg(_) if !matches!(&*u.expr, Expr::Lit(_)) => self.flag("unary negation `-`"),
                _ => self.visit_expr(&u.expr),
            },
            // `cargo mutants` deletes a field that a base would fill in
            Expr::Struct(s) if s.rest.is_some() => self.flag("struct literal with a `..base`"),
            Expr::Macro(m) => self.visit_macro(&m.mac),
            Expr::Closure(c) => {
                // Inside macro invocations, `syn` can parse a leading or-pattern + bitwise OR
                // (`eval!(x, | None, a | b)` or `eval!(x, | 1, a | b)`) as a synthetic `Expr::Closure`.
                // Require closures parsed out of macro arguments to be unambiguous (`||`, `move |...|`,
                // `: Type`-annotated params, or a single lowercase/`_` binding).
                if self.in_macro && !is_unambiguous_macro_closure(c) {
                    self.flag("boolean/bitwise `|` operator");
                } else {
                    visit::visit_expr_closure(self, c);
                }
            }
            _ => visit::visit_expr(self, expr),
        }
    }
}

fn find_mutable_logic_with(f: impl FnOnce(&mut MutableLogicFinder)) -> Option<String> {
    let mut finder = MutableLogicFinder::default();
    f(&mut finder);
    finder.reason.map(|r| format!("mutable Windows-only logic ({r}) outside .cargo/windows-only"))
}

fn find_mutable_logic_expr(expr: &Expr) -> Option<String> {
    find_mutable_logic_with(|finder| finder.visit_expr(expr))
}

fn find_mutable_logic_stmt(stmt: &Stmt) -> Option<String> {
    find_mutable_logic_with(|finder| finder.visit_stmt(stmt))
}

// ============================================================================
// Top-level AST visitor (`HygieneVisitor`)
// ============================================================================

struct HygieneVisitor<'a> {
    rel_path: &'a str,
    file_is_windows_only: bool,
    /// Directory containing `rel_path` (used for `#[path = "..."]` at `inline_mod_dirs.is_empty()`).
    file_dir: PathBuf,
    /// Default submodule search directory at the root of `rel_path` (`file_dir` for `lib`/`main`/`mod`,
    /// else `file_dir/<stem>`).
    root_mod_dir: PathBuf,
    /// Stack of active inline `mod` `(search_dir, path_selection_clauses)` entries (`None` when
    /// inside an unresolvable metavariable inline module `mod $m { ... }` without explicit `#[path]`).
    inline_mod_dirs: Vec<(Option<PathBuf>, Vec<CfgClause>)>,
    active_clauses: Vec<CfgClause>,
    local_macros: HashSet<String>,
    local_mods: HashSet<String>,
    shadowed_names: HashSet<String>,
    cfg_if_aliases: HashSet<String>,
    has_untrusted_macro_glob: bool,
    macro_depth: usize,
    seen_violations: HashSet<(usize, String)>,
    result: ScanResult,
}

enum RawModShape {
    ExternalConcrete(String),
    ExternalMetavar,
    InlineConcrete(String),
    InlineMetavar,
    NotMod,
}

/// Returns `true` iff `tt` is an un-raw Rust keyword (`id.to_string() == kw`).
/// Raw identifiers (`r#if`, `r#let`, `r#match`, `r#mod`, `r#pub`, etc.) are NEVER keywords in Rust.
fn is_raw_kw(tt: Option<&TokenTree>, kw: &str) -> bool {
    matches!(tt, Some(TokenTree::Ident(id)) if id == kw)
}

/// Scans a balanced `<...>` generic/turbofish span starting at `lt_idx` (which must be `'<'`),
/// returning the index of its matching `'>'` (ignoring `->` / `=>` and aborting on `;`).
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

/// Matches a scoped generic parameter list `<...>` directly attached to a Rust item header
/// (`impl<...>` or `(struct|enum|union|trait|fn|type) <Ident|$metavar><...>`), returning
/// `(lt_idx, gt_idx)`. Never leaks ambient angle-bracket state across statements (so contextual
/// `let _ = union < x;` cannot poison subsequent `#[cfg(windows)]` statements).
fn try_match_generic_params_span(tts: &[TokenTree], i: usize) -> Option<(usize, usize)> {
    let TokenTree::Ident(id) = tts.get(i)? else {
        return None;
    };
    let raw = id.to_string();
    let lt_idx = if raw == "impl" {
        i + 1
    } else if matches!(raw.as_str(), "struct" | "enum" | "union" | "trait" | "fn" | "type") {
        match tts.get(i + 1) {
            Some(TokenTree::Ident(_)) => i + 2,
            Some(TokenTree::Punct(d)) if d.as_char() == '$' && matches!(tts.get(i + 2), Some(TokenTree::Ident(_))) => {
                i + 3
            }
            _ => return None,
        }
    } else {
        return None;
    };
    find_matching_angle_end(tts, lt_idx).map(|gt| (lt_idx, gt))
}

/// Skips leading visibility / macro-metavariable / repetition prefixes (`pub`, `pub(...)`,
/// `$vis`, `$($vis)?`, `$($vis:vis)*`, etc.) and returns the index of the next token.
fn skip_macro_vis_prefix(tts: &[TokenTree], mut k: usize) -> usize {
    loop {
        if is_raw_kw(tts.get(k), "pub") {
            k += 1;
            if matches!(tts.get(k), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis) {
                k += 1;
            }
            continue;
        }
        if matches!(tts.get(k), Some(TokenTree::Punct(d)) if d.as_char() == '$') {
            match tts.get(k + 1) {
                Some(TokenTree::Ident(_)) => {
                    k += 2;
                    continue;
                }
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    k += 2;
                    // Optional repetition separator token followed by `*` / `+` / `?`:
                    if matches!(tts.get(k), Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?')) {
                        k += 1;
                    } else if matches!(
                        tts.get(k + 1),
                        Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?')
                    ) {
                        k += 2;
                    }
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    k
}

fn classify_raw_mod_unit(unit: &[TokenTree]) -> RawModShape {
    let mut k = skip_macro_vis_prefix(unit, 0);
    if !is_raw_kw(unit.get(k), "mod") {
        return RawModShape::NotMod;
    }
    k += 1;
    match (unit.get(k), unit.get(k + 1), unit.get(k + 2)) {
        (Some(TokenTree::Ident(name)), Some(TokenTree::Punct(semi)), _) if semi.as_char() == ';' => {
            RawModShape::ExternalConcrete(ident_unraw_str(name))
        }
        (Some(TokenTree::Ident(name)), Some(TokenTree::Group(g)), _) if g.delimiter() == Delimiter::Brace => {
            RawModShape::InlineConcrete(ident_unraw_str(name))
        }
        (Some(TokenTree::Punct(dollar)), Some(TokenTree::Ident(_)), Some(TokenTree::Punct(semi)))
            if dollar.as_char() == '$' && semi.as_char() == ';' =>
        {
            RawModShape::ExternalMetavar
        }
        (Some(TokenTree::Punct(dollar)), Some(TokenTree::Ident(_)), Some(TokenTree::Group(g)))
            if dollar.as_char() == '$' && g.delimiter() == Delimiter::Brace =>
        {
            RawModShape::InlineMetavar
        }
        _ => RawModShape::NotMod,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnitForm {
    /// Always terminated by top-level `;` (`let`, `static`, `type`, `use`, `extern crate`, non-block `const <ident>`).
    SemicolonOnly,
    /// Item with optional generic header `<...>` terminated by `;` or body `{ ... }` at `angle_depth == 0`.
    HeaderItem,
    /// Expression, match arm, or struct field: stops at `;`, `,`, or `{ ... }` when not followed by a continuation token.
    ExprOrArm,
}

fn classify_unit_form(tts: &[TokenTree], start: usize) -> UnitForm {
    let mut k = skip_macro_vis_prefix(tts, start);
    while k < tts.len() {
        match &tts[k] {
            TokenTree::Ident(id) => match id.to_string().as_str() {
                "unsafe" | "async" | "default" | "auto" => k += 1,
                "let" | "static" | "type" | "use" => return UnitForm::SemicolonOnly,
                "extern" => {
                    k += 1;
                    if is_raw_kw(tts.get(k), "crate") {
                        return UnitForm::SemicolonOnly;
                    }
                    if matches!(tts.get(k), Some(TokenTree::Literal(_))) {
                        k += 1;
                    }
                    if matches!(tts.get(k), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace) {
                        return UnitForm::HeaderItem;
                    }
                }
                "const" => {
                    // `const { ... }` is an expression block; `const [unsafe] [extern] fn` is a `HeaderItem`;
                    // `const NAME: T = ...;` is `SemicolonOnly`.
                    match tts.get(k + 1) {
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => return UnitForm::ExprOrArm,
                        Some(TokenTree::Ident(next_id))
                            if matches!(next_id.to_string().as_str(), "fn" | "unsafe" | "extern") =>
                        {
                            k += 1;
                        }
                        _ => return UnitForm::SemicolonOnly,
                    }
                }
                "union" => {
                    // `union` is a contextual keyword in Rust; only treat it as a `HeaderItem`
                    // when followed by a union name (`Ident` or `$ident`), never in `union => 0,`.
                    if matches!(tts.get(k + 1), Some(TokenTree::Ident(_)))
                        || (matches!(tts.get(k + 1), Some(TokenTree::Punct(d)) if d.as_char() == '$')
                            && matches!(tts.get(k + 2), Some(TokenTree::Ident(_))))
                    {
                        return UnitForm::HeaderItem;
                    }
                    return UnitForm::ExprOrArm;
                }
                "fn" | "struct" | "enum" | "trait" | "impl" | "mod" => {
                    return UnitForm::HeaderItem;
                }
                _ => return UnitForm::ExprOrArm,
            },
            _ => return UnitForm::ExprOrArm,
        }
    }
    UnitForm::ExprOrArm
}

/// Returns `true` if `tts[lt_idx..]` begins a qualified path (`<Type>::...` or
/// `<Type as Trait>::...`), which is the only valid way `<` can start a brand-new statement after
/// a `{ ...; }` block.
fn looks_like_ufcs_start(tts: &[TokenTree], lt_idx: usize) -> bool {
    let Some(gt_idx) = find_matching_angle_end(tts, lt_idx) else {
        return false;
    };
    matches!(
        (tts.get(gt_idx + 1), tts.get(gt_idx + 2)),
        (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b))) if a.as_char() == ':' && b.as_char() == ':'
    )
}

fn is_expr_continuation_token(
    tts: &[TokenTree],
    next_idx: usize,
    allow_postfix_group: bool,
    allow_prefix_ambiguous: bool,
    allow_non_ufcs_lt: bool,
) -> bool {
    match tts.get(next_idx) {
        Some(TokenTree::Punct(p)) => match p.as_char() {
            // Single `.` (method call / field access) continues an expression, whereas `..`
            // (range expression `..{ ... }`) can start a brand-new statement after `{ (); }`.
            '.' => {
                !matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '.')
                    || allow_prefix_ambiguous
            }
            '?' | '+' | '/' | '%' | '^' | '>' | '=' => true,
            // Two-token comparison operators (`!=`, `<=`) can NEVER start a new statement,
            // even after a unit-typed `{ ...; }` block (`{ (); } != { ... }`, `{ (); } <= { ... }`).
            // Conversely, `&&expr` (double ref) and `|| expr` (zero-arg closure) CAN start a new
            // statement, so they remain gated on `allow_prefix_ambiguous`.
            '!' => {
                matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '=')
                    || allow_prefix_ambiguous
            }
            '<' => {
                if matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '=') {
                    true
                } else if allow_non_ufcs_lt && !looks_like_ufcs_start(tts, next_idx) {
                    // `{ (); } < { ... }` is valid Rust (`()` implements `PartialOrd`), while
                    // `<Type>::f()` / `<T as Trait>::f()` are statement-starting qualified paths.
                    true
                } else {
                    allow_prefix_ambiguous
                }
            }
            '&' | '|' | '*' | '-' => allow_prefix_ambiguous,
            _ => false,
        },
        Some(TokenTree::Ident(id)) => id == "as",
        Some(TokenTree::Group(g)) if allow_postfix_group => {
            matches!(g.delimiter(), Delimiter::Bracket | Delimiter::Parenthesis)
        }
        _ => false,
    }
}

/// Returns `true` if `tts[next_idx..]` begins an unambiguous binary/comparison/postfix continuation
/// that can extend a statement-parsed `{ ... }` expression in expression-list position (e.g.
/// `&[ #[cfg(windows)] { (); } < { ... } ]`) without swallowing a subsequent statement (`*out = ...`,
/// `&&{ ... }`, `|| { ... }`, `..{ ... }`, `<usize>::from(...)`).
fn is_pure_binary_expr_cont(tts: &[TokenTree], next_idx: usize) -> bool {
    match tts.get(next_idx) {
        Some(TokenTree::Punct(p)) => match p.as_char() {
            '.' => !matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '.'),
            '?' | '+' | '/' | '%' | '^' | '>' | '=' => true,
            '!' => matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '='),
            '<' => {
                matches!(tts.get(next_idx + 1), Some(TokenTree::Punct(np)) if np.as_char() == '=')
                    || !looks_like_ufcs_start(tts, next_idx)
            }
            _ => false,
        },
        Some(TokenTree::Ident(id)) => id == "as",
        _ => false,
    }
}

/// Returns `true` if any field of `variant` uses a bare (no-`dyn`) `Type::TraitObject`, which
/// prevents macro DSLs like `Op { pub r: a + b }` from masquerading as an enum variant.
fn variant_has_bare_trait_object(variant: &syn::Variant) -> bool {
    variant.fields.iter().any(|f| matches!(f.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none()))
}

/// Sanitizes macro metavariables (`$ident`) and repetitions (`$(body)[sep]?(*|+|?)`) inside
/// delimited groups so `try_syn_attributed_unit_end` can parse `if`/`while`/`for`/`match`
/// expressions whose bodies contain `$v` or `$(...)*`.
fn sanitize_metavars_in_stream(stream: TokenStream) -> TokenStream {
    let tts: Vec<TokenTree> = stream.into_iter().collect();
    let mut out = Vec::with_capacity(tts.len());
    let mut i = 0usize;
    while i < tts.len() {
        match &tts[i] {
            TokenTree::Punct(p) if p.as_char() == '$' => match tts.get(i + 1) {
                Some(TokenTree::Ident(id)) => {
                    out.push(TokenTree::Ident(proc_macro2::Ident::new("__apack_mv", id.span())));
                    i += 2;
                    continue;
                }
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    // Expand `$(body)[sep]?(*|+|?)` once using its sanitized interior tokens.
                    out.extend(sanitize_metavars_in_stream(g.stream()));
                    i += 2;
                    if matches!(tts.get(i), Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?')) {
                        i += 1;
                    } else if matches!(
                        tts.get(i + 1),
                        Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?')
                    ) {
                        i += 2;
                    }
                    continue;
                }
                _ => out.push(tts[i].clone()),
            },
            TokenTree::Group(g) => {
                let mut ng = proc_macro2::Group::new(g.delimiter(), sanitize_metavars_in_stream(g.stream()));
                ng.set_span(g.span());
                out.push(TokenTree::Group(ng));
            }
            other => out.push(other.clone()),
        }
        i += 1;
    }
    out.into_iter().collect()
}

/// Sanitizes top-level `$ident` metavariables, top-level `$(body)[sep]?(*|+|?)` repetitions,
/// and group interiors while returning an exact `orig_ends` map (`orig_ends[sanitized_len - 1]`
/// = exact end offset in the original `slice`).
fn sanitize_slice_with_offsets(slice: &[TokenTree]) -> (Vec<TokenTree>, Vec<usize>) {
    let mut out = Vec::with_capacity(slice.len());
    let mut orig_ends = Vec::with_capacity(slice.len());
    let mut i = 0usize;
    while i < slice.len() {
        match &slice[i] {
            TokenTree::Punct(p) if p.as_char() == '$' => match slice.get(i + 1) {
                Some(TokenTree::Ident(id)) => {
                    out.push(TokenTree::Ident(proc_macro2::Ident::new("__apack_mv", id.span())));
                    orig_ends.push(i + 2);
                    i += 2;
                    continue;
                }
                Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis => {
                    let mut next_i = i + 2;
                    if matches!(slice.get(next_i), Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?'))
                    {
                        next_i += 1;
                    } else if matches!(
                        slice.get(next_i + 1),
                        Some(TokenTree::Punct(q)) if matches!(q.as_char(), '*' | '+' | '?')
                    ) {
                        next_i += 2;
                    }
                    for tt in sanitize_metavars_in_stream(g.stream()) {
                        out.push(tt);
                        orig_ends.push(next_i);
                    }
                    i = next_i;
                    continue;
                }
                _ => {
                    out.push(slice[i].clone());
                    orig_ends.push(i + 1);
                }
            },
            TokenTree::Group(g) => {
                let mut ng = proc_macro2::Group::new(g.delimiter(), sanitize_metavars_in_stream(g.stream()));
                ng.set_span(g.span());
                out.push(TokenTree::Group(ng));
                orig_ends.push(i + 1);
            }
            other => {
                out.push(other.clone());
                orig_ends.push(i + 1);
            }
        }
        i += 1;
    }
    (out, orig_ends)
}

/// Parses a single prefix AST node from `slice`, returning `(val, consumed_token_count)` when
/// `parser` succeeds and consumes at least 1 token.
fn parse_prefix_len<T>(slice: &[TokenTree], f: impl FnOnce(ParseStream<'_>) -> syn::Result<T>) -> Option<(T, usize)> {
    let stream: TokenStream = slice.iter().cloned().collect();
    let parser = |input: ParseStream<'_>| -> syn::Result<(T, usize)> {
        let val = f(input)?;
        let rest: TokenStream = input.parse()?;
        Ok((val, rest.into_iter().count()))
    };
    let (val, rest_len) = parser.parse2(stream).ok()?;
    let consumed = slice.len().checked_sub(rest_len)?;
    (consumed > 0).then_some((val, consumed))
}

/// Parse-first unit boundary resolver using `syn`'s exact Rust grammar (with metavariables and
/// group repetitions sanitized via exact offset mapping) before falling back to token heuristics.
fn try_syn_attributed_unit_end(
    tts: &[TokenTree],
    start: usize,
    allow_speculative_cont: bool,
    in_generic_params: bool,
) -> Option<usize> {
    let orig_slice = &tts[start..];
    if orig_slice.is_empty() {
        return Some(start);
    }
    let (sanitized, orig_ends) = sanitize_slice_with_offsets(orig_slice);
    let slice: &[TokenTree] = &sanitized;
    let map_end = |san_len: usize| -> usize { start + orig_ends[san_len - 1] };
    let ends_at_comma_or_eof = |san_len: usize| -> bool {
        slice.get(san_len).is_none()
            || matches!(slice.get(san_len - 1), Some(TokenTree::Punct(p)) if p.as_char() == ',')
    };
    if in_generic_params {
        if let Some((_, len)) = parse_prefix_len(slice, |input| {
            let gp: syn::GenericParam = input.parse()?;
            let _ = input.parse::<Option<Token![,]>>()?;
            Ok(gp)
        }) {
            return Some(map_end(len));
        }
        return None;
    }

    // 1. Match arm (`union => 0,`, `r#let => { ... },`, `Pat if guard => expr,`).
    if let Some((_, len)) = parse_prefix_len(slice, |input| {
        let arm: syn::Arm = input.parse()?;
        let _ = input.parse::<Option<Token![,]>>()?;
        Ok(arm)
    }) {
        return Some(map_end(len));
    }

    // 2. Struct-literal field initializer (`a: x < 1,`) — requires explicit `:` so bare idents
    //    in expressions are not misparsed as field shorthand. When `fv.expr` is `Binary(Lt)`,
    //    prefer a strictly longer `Field::parse_named` ONLY when it terminates at `,` or EOF
    //    (so private multi-arg generic fields parse whole without swallowing `x < y, { ... } > 1`).
    if let Some((fv, len)) = parse_prefix_len(slice, |input| {
        let fv: syn::FieldValue = input.parse()?;
        if fv.colon_token.is_none() {
            return Err(input.error("require explicit colon for FieldValue prefix"));
        }
        let _ = input.parse::<Option<Token![,]>>()?;
        Ok(fv)
    }) {
        let next_ok = match slice.get(len) {
            None => true,
            Some(TokenTree::Punct(p)) => matches!(p.as_char(), '#' | '.'),
            Some(TokenTree::Ident(_)) => true,
            _ => false,
        };
        if next_ok && fv.colon_token.is_some() {
            if matches!(fv.expr, Expr::Binary(ref b) if matches!(b.op, syn::BinOp::Lt(_)))
                && let Some((field, flen)) = parse_prefix_len(slice, |input| {
                    let f = syn::Field::parse_named(input)?;
                    let _ = input.parse::<Option<Token![,]>>()?;
                    Ok(f)
                })
                && flen > len
                && ends_at_comma_or_eof(flen)
                && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
            {
                return Some(map_end(flen));
            }
            return Some(map_end(len));
        }
    }

    // 3. Statement (`Item`, `let`, `if`/`while`/`for`/`match`, labeled loops, UFCS calls, blocks).
    if let Some((stmt, stmt_len)) = parse_prefix_len(slice, syn::Stmt::parse) {
        // Private multi-arg generic tuple struct fields (`HashMap<String, usize>,`, `Triple<u8, u8, { ... }>,`):
        // prefer a strictly longer `Field::parse_unnamed` ONLY when it terminates cleanly at `,` or EOF
        // (preventing `#[cfg(test)] x < y, { #[cfg(windows)] ... } > 1usize,` from matching as a generic type).
        if matches!(stmt, Stmt::Expr(Expr::Binary(ref b), None) if matches!(b.op, syn::BinOp::Lt(_)))
            && matches!(slice.get(stmt_len), Some(TokenTree::Punct(p)) if p.as_char() == ',')
            && let Some((field, flen)) = parse_prefix_len(slice, |input| {
                let f = syn::Field::parse_unnamed(input)?;
                let _ = input.parse::<Option<Token![,]>>()?;
                Ok(f)
            })
            && flen > stmt_len + 1
            && ends_at_comma_or_eof(flen)
            && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
        {
            return Some(map_end(flen));
        }
        let orig_stmt_end = map_end(stmt_len);
        if let Stmt::Expr(ref expr, None) = stmt {
            let allow_prefix = allow_speculative_cont
                && match orig_slice.first() {
                    Some(TokenTree::Group(g)) if orig_stmt_end == start + 1 && g.delimiter() == Delimiter::Brace => {
                        !block_ends_with_semicolon(g.stream())
                    }
                    _ => true,
                };
            let pure_binary = is_pure_binary_expr_cont(tts, orig_stmt_end);
            let spec_cont = allow_speculative_cont
                && is_expr_continuation_token(tts, orig_stmt_end, allow_prefix, allow_prefix, true);
            if pure_binary || spec_cont {
                if let Some((_, expr_len)) = parse_prefix_len(slice, |input| {
                    let e: Expr = input.parse()?;
                    let _ = input.parse::<Option<Token![,]>>()?;
                    Ok(e)
                }) && expr_len > stmt_len
                {
                    let rest_ok = match slice.get(expr_len) {
                        None => true,
                        Some(TokenTree::Punct(p)) => matches!(p.as_char(), ',' | ';' | '#'),
                        _ => false,
                    };
                    if rest_ok {
                        return Some(map_end(expr_len));
                    }
                }
                return None;
            }
            if matches!(slice.get(stmt_len), Some(TokenTree::Punct(p)) if p.as_char() == ',') {
                return Some(map_end(stmt_len + 1));
            }
            // A semicolon-less non-block expression (`__apack_mv` from `$vis mod $m;`) can only
            // terminate at EOF (or `,` handled above); reject invalid trailing tokens like `mod`.
            let is_block_expr = matches!(
                expr,
                Expr::Block(_)
                    | Expr::If(_)
                    | Expr::While(_)
                    | Expr::ForLoop(_)
                    | Expr::Loop(_)
                    | Expr::Match(_)
                    | Expr::Const(_)
                    | Expr::Unsafe(_)
                    | Expr::TryBlock(_)
            );
            if !is_block_expr && slice.get(stmt_len).is_some() {
                // Fall through to Step 4 / token fallback (e.g. `$vis mod $m;`).
            } else {
                return Some(orig_stmt_end);
            }
        } else {
            return Some(orig_stmt_end);
        }
    }

    // 4. FFI / trait items, struct/tuple fields (with generic types like `HashMap<String, usize>`),
    //    and enum variants.
    if let Some((fi, len)) = parse_prefix_len(slice, syn::ForeignItem::parse) {
        let valid_fi = match &fi {
            syn::ForeignItem::Verbatim(ts) => parse_verbatim_foreign_item(ts.clone()).is_some(),
            _ => true,
        };
        if valid_fi {
            return Some(map_end(len));
        }
    }
    if let Some((ti, len)) = parse_prefix_len(slice, syn::TraitItem::parse)
        && !matches!(ti, syn::TraitItem::Verbatim(_))
    {
        return Some(map_end(len));
    }
    if let Some((field, len)) = parse_prefix_len(slice, |input| {
        let f = syn::Field::parse_named(input)?;
        let _ = input.parse::<Option<Token![,]>>()?;
        Ok(f)
    }) && ends_at_comma_or_eof(len)
        && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
    {
        return Some(map_end(len));
    }
    if let Some((field, len)) = parse_prefix_len(slice, |input| {
        let f = syn::Field::parse_unnamed(input)?;
        let _ = input.parse::<Option<Token![,]>>()?;
        Ok(f)
    }) && !matches!(field.ty, syn::Type::TraitObject(ref to) if to.dyn_token.is_none())
        && ends_at_comma_or_eof(len)
    {
        return Some(map_end(len));
    }
    if let Some((v, len)) = parse_prefix_len(slice, |input| {
        let v: syn::Variant = input.parse()?;
        let _ = input.parse::<Option<Token![,]>>()?;
        Ok(v)
    }) && ends_at_comma_or_eof(len)
        && !variant_has_bare_trait_object(&v)
    {
        return Some(map_end(len));
    }
    None
}

/// Returns `true` if a `{ ... }` block's last token is `;`, meaning it evaluates to `()` (unit)
/// and therefore cannot be the left-hand operand of a unary-ambiguous operator (`*`, `&`, `-`)
/// starting the next statement.
fn block_ends_with_semicolon(stream: TokenStream) -> bool {
    matches!(stream.into_iter().last(), Some(TokenTree::Punct(p)) if p.as_char() == ';')
}

/// Skips a nested `if <cond> { ... } [else if <cond> { ... }]* [else { ... }]` expression inside
/// another condition/scrutinee, returning the index of the last `{ ... }` of the nested `if` chain.
fn skip_nested_if_chain(tts: &[TokenTree], if_idx: usize, allow_speculative_cont: bool) -> usize {
    let mut k = find_cond_body_brace(tts, if_idx + 1, allow_speculative_cont);
    while k < tts.len() && is_raw_kw(tts.get(k + 1), "else") {
        if is_raw_kw(tts.get(k + 2), "if") {
            k = find_cond_body_brace(tts, k + 3, allow_speculative_cont);
        } else {
            k += 2;
            while k < tts.len() {
                if matches!(&tts[k], TokenTree::Group(bg) if bg.delimiter() == Delimiter::Brace) {
                    break;
                }
                k += 1;
            }
        }
    }
    k
}

/// Fallback condition/scrutinee body-brace finder for metavariable-containing `if`/`while`/`for`/`match`
/// expressions where `syn::Stmt::parse` cannot run (e.g. `'a: while true $op { true } { ... }`).
fn find_cond_body_brace(tts: &[TokenTree], cond_start: usize, allow_speculative_cont: bool) -> usize {
    let mut k = cond_start;
    let mut match_arms_pending = 0usize;
    while k < tts.len() {
        match &tts[k] {
            TokenTree::Punct(p) if p.as_char() == ';' => return k,
            TokenTree::Ident(id) if id == "match" => {
                match_arms_pending += 1;
            }
            TokenTree::Ident(id) if id == "if" => {
                // Nested `if ... { ... } else { ... }` inside a condition (including right at
                // `cond_start` for `if if ...`): skip the entire inner chain.
                let end = skip_nested_if_chain(tts, k, allow_speculative_cont);
                if end >= tts.len() {
                    return tts.len();
                }
                k = end + 1;
                continue;
            }
            TokenTree::Group(bg) if bg.delimiter() == Delimiter::Brace => {
                let prev_is_return = k > cond_start && is_raw_kw(tts.get(k - 1), "return");
                // Only treat `$ident` before `{ ... }` as a speculative operator metavariable when
                // `allow_speculative_cont` is true (never under `#[cfg(test)]`, where `$cond {}`
                // followed by a standalone `{ #[cfg(windows)] ... }` block must stop at `{}`).
                let prev_is_metavar = allow_speculative_cont
                    && k >= cond_start + 2
                    && matches!(
                        (&tts[k - 2], &tts[k - 1]),
                        (TokenTree::Punct(d), TokenTree::Ident(_)) if d.as_char() == '$'
                    );
                let preceded_by_block_starter = k == cond_start
                    || prev_is_metavar
                    || match &tts[k - 1] {
                        TokenTree::Punct(p) => matches!(
                            p.as_char(),
                            '=' | '!' | '&' | '|' | '+' | '-' | '*' | '/' | '%' | '^' | '<' | '>' | ':'
                        ),
                        TokenTree::Ident(id) => matches!(
                            id.to_string().as_str(),
                            "if" | "while" | "let" | "in" | "return" | "unsafe" | "const" | "async" | "loop" | "match"
                        ),
                        _ => false,
                    };
                let preceded_by_cond_subexpr = preceded_by_block_starter || match_arms_pending > 0;
                let non_empty_val_block = !bg.stream().is_empty() && !block_ends_with_semicolon(bg.stream());
                let next_is_body_or_cond_cont = match tts.get(k + 1) {
                    Some(TokenTree::Group(ng)) if ng.delimiter() == Delimiter::Brace => true,
                    Some(_) => is_expr_continuation_token(
                        tts,
                        k + 1,
                        non_empty_val_block,
                        !prev_is_return && non_empty_val_block,
                        non_empty_val_block,
                    ),
                    None => false,
                };
                if preceded_by_cond_subexpr && next_is_body_or_cond_cont {
                    // Only decrement `match_arms_pending` when consuming the arms `{ ... }` brace,
                    // NOT when skipping a block-starter scrutinee (`match { 0 } { _ => true }`).
                    if !preceded_by_block_starter && match_arms_pending > 0 {
                        match_arms_pending -= 1;
                    }
                    k += 1;
                    continue;
                }
                return k;
            }
            _ => {}
        }
        k += 1;
    }
    tts.len()
}

/// Skips an optional leading loop/block label (`'label :`) and returns the index of the head token.
fn skip_optional_label(tts: &[TokenTree], start: usize) -> usize {
    if matches!(
        (tts.get(start), tts.get(start + 1), tts.get(start + 2)),
        (Some(TokenTree::Punct(tick)), Some(TokenTree::Ident(_)), Some(TokenTree::Punct(colon)))
            if tick.as_char() == '\'' && colon.as_char() == ':'
    ) && !matches!(tts.get(start + 3), Some(TokenTree::Punct(c)) if c.as_char() == ':')
    {
        return start + 3;
    }
    start
}

fn find_attributed_unit_end(
    tts: &[TokenTree],
    start: usize,
    allow_speculative_cont: bool,
    in_generic_params: bool,
) -> usize {
    if let Some(end) = try_syn_attributed_unit_end(tts, start, allow_speculative_cont, in_generic_params) {
        return end;
    }
    let form = classify_unit_form(tts, start);
    let head = skip_optional_label(tts, start);
    let starts_with_if = is_raw_kw(tts.get(head), "if");
    let starts_with_cond_head = starts_with_if
        || is_raw_kw(tts.get(head), "while")
        || is_raw_kw(tts.get(head), "for")
        || is_raw_kw(tts.get(head), "match");
    let starts_with_const_generic = in_generic_params && is_raw_kw(tts.get(start), "const");
    let stop_on_closing_angle = in_generic_params;
    let track_angles = form == UnitForm::HeaderItem || stop_on_closing_angle;
    let mut angle_depth = 0usize;
    let mut k = if starts_with_cond_head { find_cond_body_brace(tts, head + 1, allow_speculative_cont) } else { start };
    while k < tts.len() {
        // For general expressions (`ExprOrArm`), skip balanced turbofish `::<A, B>` and qualified
        // path `<Type>::` / `<Type as Trait<A, B>>::` spans so commas inside generic arguments
        // never prematurely truncate `#[cfg(not(test))]` / `#[cfg(test)]`.
        if !track_angles {
            if matches!(
                (tts.get(k), tts.get(k + 1), tts.get(k + 2)),
                (Some(TokenTree::Punct(a)), Some(TokenTree::Punct(b)), Some(TokenTree::Punct(c)))
                    if a.as_char() == ':' && b.as_char() == ':' && c.as_char() == '<'
            ) && let Some(gt_idx) = find_matching_angle_end(tts, k + 2)
            {
                k = gt_idx + 1;
                continue;
            }
            if matches!(&tts[k], TokenTree::Punct(p) if p.as_char() == '<')
                && looks_like_ufcs_start(tts, k)
                && let Some(gt_idx) = find_matching_angle_end(tts, k)
            {
                k = gt_idx + 1;
                continue;
            }
        }
        match &tts[k] {
            TokenTree::Punct(p) if p.as_char() == ';' => return k + 1,
            TokenTree::Punct(p)
                if p.as_char() == ','
                    && (form == UnitForm::ExprOrArm || starts_with_const_generic)
                    && angle_depth == 0 =>
            {
                return k + 1;
            }
            TokenTree::Punct(p) if p.as_char() == '<' && track_angles => {
                angle_depth += 1;
                k += 1;
            }
            TokenTree::Punct(p)
                if p.as_char() == '>'
                    && track_angles
                    && !matches!(
                        k.checked_sub(1).and_then(|idx| tts.get(idx)),
                        Some(TokenTree::Punct(prev)) if matches!(prev.as_char(), '-' | '=')
                    ) =>
            {
                if angle_depth == 0 && stop_on_closing_angle {
                    return k;
                }
                angle_depth = angle_depth.saturating_sub(1);
                k += 1;
            }
            TokenTree::Group(g)
                if g.delimiter() == Delimiter::Brace && form != UnitForm::SemicolonOnly && angle_depth == 0 =>
            {
                if form == UnitForm::HeaderItem {
                    return (k + 1).min(tts.len());
                }
                // `ExprOrArm`: only consume `else { ... }` / `else if <cond> { ... }` chains when
                // the attributed unit actually begins with raw `if` (never attach `cfg_if!`'s `else`
                // branch to `if #[cfg(...)] { ... }`).
                if starts_with_if {
                    while is_raw_kw(tts.get(k + 1), "else") {
                        if is_raw_kw(tts.get(k + 2), "if") {
                            k = find_cond_body_brace(tts, k + 3, allow_speculative_cont);
                        } else {
                            k += 2;
                            while k < tts.len() {
                                if matches!(&tts[k], TokenTree::Group(bg) if bg.delimiter() == Delimiter::Brace) {
                                    break;
                                }
                                k += 1;
                            }
                        }
                        if k >= tts.len() {
                            return tts.len();
                        }
                    }
                }
                // A standalone `{ ...; }` unit-typed statement block cannot be the LHS of a
                // unary-ambiguous operator (`*out = a + b;`), whereas binary `!=` / `<=` / `<`
                // and value blocks `{ 10usize } - ...` continue cleanly.
                let allow_prefix = allow_speculative_cont
                    && !(k == start && form == UnitForm::ExprOrArm && block_ends_with_semicolon(g.stream()));
                if is_expr_continuation_token(tts, k + 1, allow_prefix, allow_prefix, allow_speculative_cont) {
                    k += 1;
                    continue;
                }
                return (k + 1).min(tts.len());
            }
            _ => k += 1,
        }
    }
    tts.len()
}

/// If an unparseable macro attribute `[...]` begins with built-in `path`, `cfg`, or `cfg_attr`
/// (bare or qualified with `core::`/`std::`, matching `is_builtin_attr_path`), returns that
/// attribute name so callers fail closed instead of silently dropping `#[path = $p]` / `#[cfg($p)]`.
fn unparseable_security_attr_name(bracket_stream: TokenStream) -> Option<&'static str> {
    let tts: Vec<TokenTree> = bracket_stream.into_iter().collect();
    let mut i = 0usize;
    let mut segments: Vec<String> = Vec::new();
    while i < tts.len() {
        match &tts[i] {
            TokenTree::Punct(p) if p.as_char() == ':' => i += 1,
            TokenTree::Ident(id) => {
                segments.push(ident_unraw_str(id));
                i += 1;
            }
            _ => break,
        }
    }
    let name = match segments.as_slice() {
        [single] => single.as_str(),
        [root, leaf] if matches!(root.as_str(), "core" | "std") => leaf.as_str(),
        _ => return None,
    };
    match name {
        "path" => Some("path"),
        "cfg" => Some("cfg"),
        "cfg_attr" => Some("cfg_attr"),
        _ => None,
    }
}

/// Returns `true` if `tokens` under a Windows-only context expands any opaque macro metavariable
/// (`$item`, `$e`, `$(...)*`, etc.) other than concrete `$crate`.
fn contains_opaque_metavariable(tokens: &[TokenTree]) -> bool {
    let mut i = 0usize;
    while i < tokens.len() {
        match &tokens[i] {
            TokenTree::Punct(p) if p.as_char() == '$' => match tokens.get(i + 1) {
                Some(TokenTree::Ident(id)) if ident_unraw_str(id) == "crate" => i += 2,
                Some(TokenTree::Ident(_) | TokenTree::Group(_)) => return true,
                _ => i += 1,
            },
            TokenTree::Group(g) => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                if contains_opaque_metavariable(&inner) {
                    return true;
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    false
}

impl<'a> HygieneVisitor<'a> {
    fn new(rel_path: &'a str, file_is_windows_only: bool) -> Self {
        let parent_path = Path::new(rel_path);
        let file_dir = parent_path.parent().unwrap_or_else(|| Path::new("")).to_path_buf();
        let stem = parent_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let root_mod_dir = if matches!(stem, "lib" | "main" | "mod") { file_dir.clone() } else { file_dir.join(stem) };
        Self {
            rel_path,
            file_is_windows_only,
            file_dir,
            root_mod_dir,
            inline_mod_dirs: Vec::new(),
            active_clauses: Vec::new(),
            local_macros: HashSet::new(),
            local_mods: HashSet::new(),
            shadowed_names: HashSet::new(),
            cfg_if_aliases: HashSet::new(),
            has_untrusted_macro_glob: false,
            macro_depth: 0,
            seen_violations: HashSet::new(),
            result: ScanResult::default(),
        }
    }

    fn push_raw_violation(&mut self, line: usize, reason: String) {
        if self.seen_violations.insert((line, reason.clone())) {
            self.result.violations.push(Violation { path: self.rel_path.to_owned(), line, reason });
        }
    }

    fn push_violation(&mut self, line: usize, reason: impl Into<String>) {
        if !self.file_is_windows_only {
            self.push_raw_violation(line, reason.into());
        }
    }

    fn report_parse_errors(&mut self, parsed: &ParsedAttrs) {
        for (line, msg) in &parsed.errors {
            // Malformed `#[cfg]` / `#[cfg_attr]` / `#[path]` fails closed even in `.cargo/windows-only`!
            self.push_raw_violation(*line, msg.clone());
        }
    }

    fn classify_with_active(&self, parsed: &ParsedAttrs) -> CfgKind {
        if parsed.has_test {
            return CfgKind::Test;
        }
        if self.active_clauses.is_empty() {
            return parsed.kind;
        }
        if parsed.clauses.is_empty() {
            return CfgKind::NotCfg;
        }
        let mut combined = Vec::with_capacity(self.active_clauses.len() + parsed.clauses.len());
        combined.extend(self.active_clauses.iter().cloned());
        combined.extend(parsed.clauses.iter().cloned());
        classify_cfg_group(&combined, false)
    }

    fn current_default_mod_dir(&self) -> Option<&Path> {
        match self.inline_mod_dirs.last() {
            None => Some(&self.root_mod_dir),
            Some((dir, _)) => dir.as_deref(),
        }
    }

    fn current_dir_path_clauses(&self) -> &[CfgClause] {
        self.inline_mod_dirs.last().map_or(&[], |(_, c)| c.as_slice())
    }

    /// Per the Rust Reference ("Module source filenames"), an explicit `#[path = "..."]` at the top
    /// level of a file resolves relative to `self.file_dir`, whereas inside an inline `mod` it
    /// resolves relative to the enclosing inline module's directory.
    fn current_explicit_path_base(&self) -> Option<&Path> {
        match self.inline_mod_dirs.last() {
            None => Some(&self.file_dir),
            Some((dir, _)) => dir.as_deref(),
        }
    }

    fn external_mod_candidates(&self, mod_name: &str, explicit_path: Option<&str>) -> Option<Vec<PathBuf>> {
        if let Some(explicit) = explicit_path {
            if is_cross_platform_abs_path(explicit) {
                return Some(vec![PathBuf::from(format!("/{explicit}"))]);
            }
            self.current_explicit_path_base().map(|base| vec![base.join(explicit)])
        } else {
            self.current_default_mod_dir()
                .map(|base| vec![base.join(format!("{mod_name}.rs")), base.join(mod_name).join("mod.rs")])
        }
    }

    fn inline_mod_dir_for(&self, mod_name: Option<&str>, explicit_path: Option<&str>) -> Option<PathBuf> {
        if let Some(explicit) = explicit_path {
            if is_cross_platform_abs_path(explicit) {
                return Some(PathBuf::from(format!("/{explicit}")));
            }
            self.current_explicit_path_base().map(|base| base.join(explicit))
        } else {
            let name = mod_name?;
            self.current_default_mod_dir().map(|base| base.join(name))
        }
    }

    fn check_prod_mod_skipped_path(&mut self, line: usize, mod_name: &str, explicit_path: Option<&str>) {
        if let Some(candidates) = self.external_mod_candidates(mod_name, explicit_path) {
            if let Some(skipped) =
                candidates.iter().map(|c| normalize_rel_path(c)).find(|c| is_skipped_prod_rel_path(c))
            {
                self.push_raw_violation(
                    line,
                    format!(
                        "production module `mod {mod_name};` resolves to skipped path `{skipped}` without #[cfg(test)]"
                    ),
                );
            }
        } else {
            // Inside a metavariable inline module (`mod $outer { mod ...; }`): `$outer`'s directory
            // is statically unknown (e.g. `wrap!(tests)` would load `tests/sneaky.rs`), so any
            // non-`#[cfg(test)]` external `mod` inside it must fail closed unconditionally.
            self.push_raw_violation(
                line,
                format!(
                    "production module `mod {mod_name};` inside metavariable inline module cannot be statically verified as a scanned production file without #[cfg(test)]"
                ),
            );
        }
    }

    fn record_external_mod(&mut self, parsed: &ParsedAttrs, fallback_line: usize, mod_name: &str) {
        let dir_clauses = self.current_dir_path_clauses();
        let mut base_clauses = Vec::with_capacity(self.active_clauses.len() + dir_clauses.len() + parsed.clauses.len());
        base_clauses.extend(self.active_clauses.iter().cloned());
        base_clauses.extend(dir_clauses.iter().cloned());
        base_clauses.extend(parsed.clauses.iter().cloned());
        if !possible_on_win_prod(&base_clauses) {
            return;
        }

        for (line, preds, p) in &parsed.cfg_attr_paths {
            let mut override_clauses = base_clauses.clone();
            override_clauses.extend(preds.iter().cloned().map(CfgClause::Direct));
            let win_prod = possible_on_win_prod(&override_clauses);
            if win_prod {
                self.check_prod_mod_skipped_path(*line, mod_name, Some(p));
            }
            if (self.file_is_windows_only && win_prod)
                || classify_cfg_group(&override_clauses, false) == CfgKind::WindowsOnly
            {
                if let Some(candidates) = self.external_mod_candidates(mod_name, Some(p)) {
                    self.result.external_windows_mods.push(ExternalWindowsMod {
                        line: *line,
                        name: mod_name.to_owned(),
                        candidates,
                    });
                } else {
                    self.push_raw_violation(
                        *line,
                        format!(
                            "Windows-only external module `mod {mod_name};` inside metavariable module cannot be statically verified against .cargo/windows-only"
                        ),
                    );
                }
            }
        }

        if !parsed.explicit_paths.is_empty() {
            // Check every unconditional `#[path = "..."]` under `base_clauses` (never masked by a
            // later `#[cfg_attr(all(), path = "...")]` because `rustc` uses first-wins semantics).
            let explicit_win_prod = possible_on_win_prod(&base_clauses);
            let explicit_win_only = (self.file_is_windows_only && explicit_win_prod)
                || classify_cfg_group(&base_clauses, false) == CfgKind::WindowsOnly;
            for explicit in &parsed.explicit_paths {
                if explicit_win_prod {
                    self.check_prod_mod_skipped_path(fallback_line, mod_name, Some(explicit));
                }
                if explicit_win_only {
                    if let Some(candidates) = self.external_mod_candidates(mod_name, Some(explicit)) {
                        self.result.external_windows_mods.push(ExternalWindowsMod {
                            line: fallback_line,
                            name: mod_name.to_owned(),
                            candidates,
                        });
                    } else {
                        self.push_raw_violation(
                            fallback_line,
                            format!(
                                "Windows-only external module `mod {mod_name};` inside metavariable module cannot be statically verified against .cargo/windows-only"
                            ),
                        );
                    }
                }
            }
            return;
        }

        let mut default_clauses = base_clauses;
        for (_, preds, _) in &parsed.cfg_attr_paths {
            default_clauses.push(CfgClause::Direct(CfgPred::Not(Box::new(CfgPred::All(preds.clone())))));
        }
        let default_win_prod = possible_on_win_prod(&default_clauses);
        if default_win_prod {
            self.check_prod_mod_skipped_path(fallback_line, mod_name, None);
        }
        if (self.file_is_windows_only && default_win_prod)
            || classify_cfg_group(&default_clauses, false) == CfgKind::WindowsOnly
        {
            if let Some(candidates) = self.external_mod_candidates(mod_name, None) {
                self.result.external_windows_mods.push(ExternalWindowsMod {
                    line: fallback_line,
                    name: mod_name.to_owned(),
                    candidates,
                });
            } else {
                self.push_raw_violation(
                    fallback_line,
                    format!(
                        "Windows-only external module `mod {mod_name};` inside metavariable module cannot be statically verified against .cargo/windows-only"
                    ),
                );
            }
        }
    }

    fn record_metavar_external_mod(&mut self, parsed: &ParsedAttrs, fallback_line: usize) {
        let dir_clauses = self.current_dir_path_clauses();
        let mut base_clauses = Vec::with_capacity(self.active_clauses.len() + dir_clauses.len() + parsed.clauses.len());
        base_clauses.extend(self.active_clauses.iter().cloned());
        base_clauses.extend(dir_clauses.iter().cloned());
        base_clauses.extend(parsed.clauses.iter().cloned());
        if !possible_on_win_prod(&base_clauses) {
            return;
        }

        for (line, preds, p) in &parsed.cfg_attr_paths {
            let mut override_clauses = base_clauses.clone();
            override_clauses.extend(preds.iter().cloned().map(CfgClause::Direct));
            let win_prod = possible_on_win_prod(&override_clauses);
            if win_prod {
                self.check_prod_mod_skipped_path(*line, "$metavar", Some(p));
            }
            if (self.file_is_windows_only && win_prod)
                || classify_cfg_group(&override_clauses, false) == CfgKind::WindowsOnly
            {
                if let Some(candidates) = self.external_mod_candidates("$metavar", Some(p)) {
                    self.result.external_windows_mods.push(ExternalWindowsMod {
                        line: *line,
                        name: "$metavar".to_owned(),
                        candidates,
                    });
                } else {
                    self.push_raw_violation(
                        *line,
                        "Windows-only macro external `mod $...;` cannot be statically verified against .cargo/windows-only"
                            .to_owned(),
                    );
                }
            }
        }

        if !parsed.explicit_paths.is_empty() {
            let explicit_win_prod = possible_on_win_prod(&base_clauses);
            let explicit_win_only = (self.file_is_windows_only && explicit_win_prod)
                || classify_cfg_group(&base_clauses, false) == CfgKind::WindowsOnly;
            for explicit in &parsed.explicit_paths {
                if explicit_win_prod {
                    self.check_prod_mod_skipped_path(fallback_line, "$metavar", Some(explicit));
                }
                if explicit_win_only {
                    if let Some(candidates) = self.external_mod_candidates("$metavar", Some(explicit)) {
                        self.result.external_windows_mods.push(ExternalWindowsMod {
                            line: fallback_line,
                            name: "$metavar".to_owned(),
                            candidates,
                        });
                    } else {
                        self.push_raw_violation(
                            fallback_line,
                            "Windows-only macro external `mod $...;` cannot be statically verified against .cargo/windows-only"
                                .to_owned(),
                        );
                    }
                }
            }
            return;
        }

        let mut default_clauses = base_clauses;
        for (_, preds, _) in &parsed.cfg_attr_paths {
            default_clauses.push(CfgClause::Direct(CfgPred::Not(Box::new(CfgPred::All(preds.clone())))));
        }
        let default_win_prod = possible_on_win_prod(&default_clauses);
        if default_win_prod {
            // Bare `mod $m;` in production code (without `#[cfg(test)]`) could expand to a
            // skipped test/bench/target module name and cannot be statically verified.
            self.push_raw_violation(
                fallback_line,
                "production macro external `mod $...;` cannot be statically verified against skipped test/bench paths"
                    .to_owned(),
            );
        }
        if (self.file_is_windows_only && default_win_prod)
            || classify_cfg_group(&default_clauses, false) == CfgKind::WindowsOnly
        {
            // Fail closed even in `.cargo/windows-only`: `mod $m;` without an explicit resolvable
            // `#[path]` cannot be statically verified against `.cargo/windows-only`.
            self.push_raw_violation(
                fallback_line,
                "Windows-only macro external `mod $...;` cannot be statically verified against .cargo/windows-only"
                    .to_owned(),
            );
        }
    }

    /// Computes all inline-module `(base_dir, path_selection_clauses)` entries reachable on `WIN_PROD`.
    fn reachable_inline_mod_dirs(
        &self,
        parsed: &ParsedAttrs,
        mod_name: Option<&str>,
    ) -> Vec<(Option<PathBuf>, Vec<CfgClause>)> {
        self.reachable_mod_dirs(parsed, mod_name, false)
    }

    fn reachable_mod_dirs(
        &self,
        parsed: &ParsedAttrs,
        mod_name: Option<&str>,
        preserve_current_on_none: bool,
    ) -> Vec<(Option<PathBuf>, Vec<CfgClause>)> {
        let parent_path_clauses = self.current_dir_path_clauses();
        let mut active_and_item = Vec::with_capacity(self.active_clauses.len() + parsed.clauses.len());
        active_and_item.extend(self.active_clauses.iter().cloned());
        active_and_item.extend(parsed.clauses.iter().cloned());

        let mut dirs = Vec::new();
        for (_, preds, p) in &parsed.cfg_attr_paths {
            let mut path_clauses = parent_path_clauses.to_vec();
            path_clauses.extend(preds.iter().cloned().map(CfgClause::Direct));
            let mut check = active_and_item.clone();
            check.extend(path_clauses.iter().cloned());
            if possible_on_win_prod(&check) {
                dirs.push((self.inline_mod_dir_for(mod_name, Some(p)), path_clauses));
            }
        }
        if !parsed.explicit_paths.is_empty() {
            // Check every unconditional `#[path]` / `#![path]` under `parent_path_clauses` without
            // letting a later `cfg_attr(all(), path = ...)` mask an earlier `rustc` first-wins path.
            let mut check = active_and_item;
            check.extend(parent_path_clauses.iter().cloned());
            if possible_on_win_prod(&check) || dirs.is_empty() {
                for explicit in &parsed.explicit_paths {
                    dirs.push((self.inline_mod_dir_for(mod_name, Some(explicit)), parent_path_clauses.to_vec()));
                }
            }
            return dirs;
        }
        let mut default_path_clauses = parent_path_clauses.to_vec();
        for (_, preds, _) in &parsed.cfg_attr_paths {
            default_path_clauses.push(CfgClause::Direct(CfgPred::Not(Box::new(CfgPred::All(preds.clone())))));
        }
        let mut default_check = active_and_item;
        default_check.extend(default_path_clauses.iter().cloned());
        if possible_on_win_prod(&default_check) || dirs.is_empty() {
            let default_dir = if mod_name.is_none() && preserve_current_on_none {
                self.current_default_mod_dir().map(Path::to_path_buf)
            } else {
                self.inline_mod_dir_for(mod_name, None)
            };
            dirs.push((default_dir, default_path_clauses));
        }
        dirs
    }

    /// Checks inner `#![...]` attributes on a file/module/impl/trait/fn/extern/block.
    /// Returns `None` if the container should be skipped (either test-only or flagged Windows-only),
    /// or `Some(parsed)` (including any inner `#![path]` / `#![cfg_attr(..., path = ...)]`) to inherit.
    fn check_inner_attrs_parsed(&mut self, attrs: &[Attribute], fallback_line: usize) -> Option<ParsedAttrs> {
        let parsed = parse_attr_group(attrs, true);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let result = match self.classify_with_active(&parsed) {
            CfgKind::Test => return None,
            CfgKind::WindowsOnly => {
                if !self.file_is_windows_only {
                    self.push_violation(
                        parsed.cfg_line.unwrap_or(fallback_line),
                        "Windows-only inner attribute `#![cfg(...)]` outside .cargo/windows-only",
                    );
                    return None;
                }
                parsed
            }
            CfgKind::NotCfg | CfgKind::Other => parsed,
        };
        if (!result.explicit_paths.is_empty() || !result.cfg_attr_paths.is_empty())
            && self.macro_depth > 0
            && possible_on_win_prod(&self.active_clauses)
        {
            let line = result
                .cfg_line
                .or_else(|| {
                    attrs.iter().find(|a| matches!(a.style, AttrStyle::Inner(_))).map(|a| a.span().start().line)
                })
                .unwrap_or(fallback_line);
            self.push_raw_violation(
                line,
                "inner `#![path]` / `#![cfg_attr(..., path = ...)]` inside macro tokens cannot be statically verified without #[cfg(test)]"
                    .to_string(),
            );
        }
        Some(result)
    }

    fn check_inner_attrs(&mut self, attrs: &[Attribute], fallback_line: usize) -> Option<Vec<CfgClause>> {
        let parsed = self.check_inner_attrs_parsed(attrs, fallback_line)?;
        if (!parsed.explicit_paths.is_empty() || !parsed.cfg_attr_paths.is_empty())
            && possible_on_win_prod(&self.active_clauses)
        {
            self.push_raw_violation(
                parsed.cfg_line.unwrap_or(fallback_line),
                "inner `#![path]` / `#![cfg_attr(..., path = ...)]` on non-module container cannot be statically verified without #[cfg(test)]"
                    .to_string(),
            );
        }
        Some(parsed.clauses)
    }

    /// Scans raw macro body tokens (including `macro_rules!` expansion arms) for nested `#[cfg(...)]`
    /// / `#[cfg_attr(...)]` attributes so macros can never hide Windows-only items or logic.
    fn scan_macro_tokens_for_cfg(&mut self, tokens: TokenStream) {
        self.macro_depth += 1;
        if let Ok(file) = syn::parse2::<syn::File>(tokens.clone()) {
            self.visit_file(&file);
            self.macro_depth -= 1;
            return;
        }
        if let Ok(stmts) = syn::Block::parse_within.parse2(tokens.clone()) {
            for stmt in &stmts {
                self.visit_stmt(stmt);
            }
            self.macro_depth -= 1;
            return;
        }
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        self.scan_token_slice_for_cfg_inner(&tts, false);
        self.macro_depth -= 1;
    }

    fn scan_token_slice_for_cfg_inner(&mut self, tts: &[TokenTree], in_generic_params: bool) {
        let entry_saved = self.active_clauses.len();
        let mut bare_include_line = None;
        let mut has_standalone_bang = false;
        let mut i = 0usize;
        while i < tts.len() {
            if let TokenTree::Punct(p) = &tts[i]
                && p.as_char() == '#'
            {
                let mut syn_attrs = Vec::new();
                let mut unparseable_outer_sec_attrs: Vec<(usize, String)> = Vec::new();
                let mut unparseable_inner_sec_attrs: Vec<(usize, String)> = Vec::new();
                let mut cursor = i;
                while cursor < tts.len() {
                    if let TokenTree::Punct(hash) = &tts[cursor]
                        && hash.as_char() == '#'
                    {
                        if let Some(TokenTree::Group(bracket)) = tts.get(cursor + 1)
                            && bracket.delimiter() == Delimiter::Bracket
                        {
                            let snippet: TokenStream =
                                [tts[cursor].clone(), tts[cursor + 1].clone()].into_iter().collect();
                            if let Ok(parsed_attrs) = Attribute::parse_outer.parse2(snippet) {
                                syn_attrs.extend(parsed_attrs);
                                cursor += 2;
                                continue;
                            }
                            if let Some(sec_attr) = unparseable_security_attr_name(bracket.stream()) {
                                unparseable_outer_sec_attrs.push((
                                    hash.span().start().line,
                                    format!(
                                        "unparseable macro attribute `#[{sec_attr} ...]` cannot be statically verified"
                                    ),
                                ));
                                cursor += 2;
                                continue;
                            }
                        } else if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(bracket))) =
                            (tts.get(cursor + 1), tts.get(cursor + 2))
                            && bang.as_char() == '!'
                            && bracket.delimiter() == Delimiter::Bracket
                        {
                            let snippet: TokenStream =
                                [tts[cursor].clone(), tts[cursor + 1].clone(), tts[cursor + 2].clone()]
                                    .into_iter()
                                    .collect();
                            if let Ok(parsed_attrs) = Attribute::parse_inner.parse2(snippet) {
                                syn_attrs.extend(parsed_attrs);
                                cursor += 3;
                                continue;
                            }
                            if let Some(sec_attr) = unparseable_security_attr_name(bracket.stream()) {
                                unparseable_inner_sec_attrs.push((
                                    hash.span().start().line,
                                    format!(
                                        "unparseable macro inner attribute `#![{sec_attr} ...]` cannot be statically verified"
                                    ),
                                ));
                                cursor += 3;
                                continue;
                            }
                        }
                    }
                    break;
                }
                if !syn_attrs.is_empty()
                    || !unparseable_outer_sec_attrs.is_empty()
                    || !unparseable_inner_sec_attrs.is_empty()
                {
                    let outer = parse_attr_group(&syn_attrs, false);
                    let inner = parse_attr_group(&syn_attrs, true);
                    self.result.cfg_attrs_seen += outer.cfg_attrs_seen + inner.cfg_attrs_seen;
                    self.report_parse_errors(&outer);
                    self.report_parse_errors(&inner);
                    let line = outer.cfg_line.or(inner.cfg_line).unwrap_or_else(|| p.span().start().line);
                    let inner_kind = self.classify_with_active(&inner);
                    if inner_kind == CfgKind::WindowsOnly && !self.file_is_windows_only {
                        self.push_violation(
                            line,
                            "Windows-only inner attribute `#![cfg(...)]` outside .cargo/windows-only",
                        );
                        self.active_clauses.truncate(entry_saved);
                        return;
                    }
                    if inner_kind == CfgKind::Test {
                        self.active_clauses.truncate(entry_saved);
                        return;
                    }
                    for (u_line, u_msg) in unparseable_inner_sec_attrs {
                        self.push_raw_violation(u_line, u_msg);
                    }
                    self.active_clauses.extend(inner.clauses);
                    if (!inner.explicit_paths.is_empty() || !inner.cfg_attr_paths.is_empty())
                        && possible_on_win_prod(&self.active_clauses)
                    {
                        self.push_raw_violation(
                            line,
                            "inner `#![path]` / `#![cfg_attr(..., path = ...)]` inside macro tokens cannot be statically verified without #[cfg(test)]"
                                .to_string(),
                        );
                    }

                    let outer_kind = self.classify_with_active(&outer);
                    let item_end =
                        find_attributed_unit_end(tts, cursor, outer_kind != CfgKind::Test, in_generic_params);
                    if outer_kind == CfgKind::Test {
                        i = item_end;
                        continue;
                    }
                    for (u_line, u_msg) in unparseable_outer_sec_attrs {
                        self.push_raw_violation(u_line, u_msg);
                    }

                    let unit_slice = &tts[cursor..item_end];
                    let mod_prefix_end = skip_macro_vis_prefix(unit_slice, 0);
                    let mod_has_opaque_prefix = outer_kind == CfgKind::WindowsOnly
                        && !self.file_is_windows_only
                        && contains_opaque_metavariable(&unit_slice[..mod_prefix_end]);
                    if !mod_has_opaque_prefix {
                        match classify_raw_mod_unit(unit_slice) {
                            RawModShape::ExternalConcrete(mod_name) => {
                                self.record_external_mod(&outer, line, &mod_name);
                                i = item_end;
                                continue;
                            }
                            RawModShape::ExternalMetavar => {
                                self.record_metavar_external_mod(&outer, line);
                                i = item_end;
                                continue;
                            }
                            RawModShape::InlineConcrete(mod_name) => {
                                if outer_kind == CfgKind::WindowsOnly && !self.file_is_windows_only {
                                    self.push_violation(
                                        line,
                                        format!("inline Windows-only module `mod {mod_name} {{ ... }}` outside .cargo/windows-only"),
                                    );
                                    i = item_end;
                                    continue;
                                }
                                let outer_saved = self.active_clauses.len();
                                self.active_clauses.extend(outer.clauses.iter().cloned());
                                let dirs = self.reachable_inline_mod_dirs(&outer, Some(&mod_name));
                                for (idx, dir) in dirs.into_iter().enumerate() {
                                    self.inline_mod_dirs.push(dir);
                                    let before_c = self.result.cfg_attrs_seen;
                                    for tt in unit_slice {
                                        if let TokenTree::Group(g) = tt {
                                            self.scan_macro_tokens_for_cfg(g.stream());
                                        }
                                    }
                                    if idx > 0 {
                                        self.result.cfg_attrs_seen = before_c;
                                    }
                                    self.inline_mod_dirs.pop();
                                }
                                self.active_clauses.truncate(outer_saved);
                                i = item_end;
                                continue;
                            }
                            RawModShape::InlineMetavar => {
                                if outer_kind == CfgKind::WindowsOnly && !self.file_is_windows_only {
                                    self.push_violation(
                                        line,
                                        "inline Windows-only module `mod $... { ... }` outside .cargo/windows-only",
                                    );
                                    i = item_end;
                                    continue;
                                }
                                let outer_saved = self.active_clauses.len();
                                self.active_clauses.extend(outer.clauses.iter().cloned());
                                let dirs = self.reachable_inline_mod_dirs(&outer, None);
                                for (idx, dir) in dirs.into_iter().enumerate() {
                                    self.inline_mod_dirs.push(dir);
                                    let before_c = self.result.cfg_attrs_seen;
                                    for tt in unit_slice {
                                        if let TokenTree::Group(g) = tt {
                                            self.scan_macro_tokens_for_cfg(g.stream());
                                        }
                                    }
                                    if idx > 0 {
                                        self.result.cfg_attrs_seen = before_c;
                                    }
                                    self.inline_mod_dirs.pop();
                                }
                                self.active_clauses.truncate(outer_saved);
                                i = item_end;
                                continue;
                            }
                            RawModShape::NotMod => {}
                        }
                    }

                    if outer_kind == CfgKind::WindowsOnly && !self.file_is_windows_only {
                        let is_dangling = unit_slice.iter().all(|tt| matches!(tt, TokenTree::Punct(_)));
                        if is_dangling {
                            self.push_violation(
                                line,
                                "dangling Windows-only attribute with no target unit outside .cargo/windows-only",
                            );
                            i = item_end;
                            continue;
                        }
                        if contains_opaque_metavariable(unit_slice) {
                            self.push_violation(
                                line,
                                "opaque Windows-only macro metavariable outside .cargo/windows-only",
                            );
                            i = item_end;
                            continue;
                        }
                        let unit_stream: TokenStream = unit_slice.iter().cloned().collect();
                        let mut finder = MutableLogicFinder::default();
                        finder.scan_attributed_macro_unit(unit_stream);
                        if let Some(r) = finder.reason {
                            self.push_violation(
                                line,
                                format!("mutable Windows-only logic ({r}) outside .cargo/windows-only"),
                            );
                        }
                        i = item_end;
                        continue;
                    }

                    let outer_saved = self.active_clauses.len();
                    self.active_clauses.extend(outer.clauses);
                    // Fail closed if `#[path = ...]` / `#[cfg_attr(..., path = ...)]` appeared
                    // before a non-module or macro-interleaved token sequence (e.g.
                    // `#[path = "tests/x.rs"] $(#[$meta])* #[allow(...)] mod secret;`) so path
                    // overrides can never be silently dropped on recursion.
                    if (!outer.explicit_paths.is_empty() || !outer.cfg_attr_paths.is_empty())
                        && possible_on_win_prod(&self.active_clauses)
                    {
                        self.push_raw_violation(
                            line,
                            "#[path] / #[cfg_attr(..., path = ...)] separated from its `mod` by macro/attribute tokens cannot be statically verified without #[cfg(test)]"
                                .to_string(),
                        );
                    }
                    // Recurse across the full `unit_slice` (strictly smaller since `cursor > i`)
                    // so top-level `#[cfg(...)]` after `$(#[$meta])*` or inside `<...>` generics is never dropped.
                    self.scan_token_slice_for_cfg_inner(unit_slice, in_generic_params);
                    self.active_clauses.truncate(outer_saved);
                    i = item_end;
                    continue;
                }
            }
            // Also detect unattributed `mod` / `$vis mod` / `$($vis)? mod` inside macros:
            let maybe_mod_start = is_raw_kw(tts.get(i), "mod")
                || is_raw_kw(tts.get(i), "pub")
                || matches!(&tts[i], TokenTree::Punct(d) if d.as_char() == '$');
            if maybe_mod_start {
                let item_end = find_attributed_unit_end(tts, i, false, false);
                let unit_slice = &tts[i..item_end];
                let empty_parsed = parse_attr_group(&[], false);
                let line = tts[i].span().start().line;
                match classify_raw_mod_unit(unit_slice) {
                    RawModShape::ExternalConcrete(mod_name) => {
                        self.record_external_mod(&empty_parsed, line, &mod_name);
                        i = item_end;
                        continue;
                    }
                    RawModShape::ExternalMetavar => {
                        self.record_metavar_external_mod(&empty_parsed, line);
                        i = item_end;
                        continue;
                    }
                    RawModShape::InlineConcrete(mod_name) => {
                        if classify_cfg_group(&self.active_clauses, false) == CfgKind::WindowsOnly
                            && !self.file_is_windows_only
                        {
                            self.push_violation(
                                line,
                                format!(
                                    "inline Windows-only module `mod {mod_name} {{ ... }}` outside .cargo/windows-only"
                                ),
                            );
                            i = item_end;
                            continue;
                        }
                        let dirs = self.reachable_inline_mod_dirs(&empty_parsed, Some(&mod_name));
                        for (idx, dir) in dirs.into_iter().enumerate() {
                            self.inline_mod_dirs.push(dir);
                            let before_c = self.result.cfg_attrs_seen;
                            for tt in unit_slice {
                                if let TokenTree::Group(g) = tt {
                                    self.scan_macro_tokens_for_cfg(g.stream());
                                }
                            }
                            if idx > 0 {
                                self.result.cfg_attrs_seen = before_c;
                            }
                            self.inline_mod_dirs.pop();
                        }
                        i = item_end;
                        continue;
                    }
                    RawModShape::InlineMetavar => {
                        if classify_cfg_group(&self.active_clauses, false) == CfgKind::WindowsOnly
                            && !self.file_is_windows_only
                        {
                            self.push_violation(
                                line,
                                "inline Windows-only module `mod $... { ... }` outside .cargo/windows-only",
                            );
                            i = item_end;
                            continue;
                        }
                        let dirs = self.reachable_inline_mod_dirs(&empty_parsed, None);
                        for (idx, dir) in dirs.into_iter().enumerate() {
                            self.inline_mod_dirs.push(dir);
                            let before_c = self.result.cfg_attrs_seen;
                            for tt in unit_slice {
                                if let TokenTree::Group(g) = tt {
                                    self.scan_macro_tokens_for_cfg(g.stream());
                                }
                            }
                            if idx > 0 {
                                self.result.cfg_attrs_seen = before_c;
                            }
                            self.inline_mod_dirs.pop();
                        }
                        i = item_end;
                        continue;
                    }
                    RawModShape::NotMod => {}
                }
            }
            if !self.file_is_windows_only && possible_on_win_prod(&self.active_clauses) {
                if let TokenTree::Ident(id) = &tts[i]
                    && ident_unraw_str(id) == "include"
                {
                    let preceded_by_as = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(prev) if prev == "as");
                    if !preceded_by_as && bare_include_line.is_none() {
                        bare_include_line = Some(id.span().start().line);
                    }
                    let bang_not_neq = matches!(tts.get(i + 1), Some(TokenTree::Punct(bang)) if bang.as_char() == '!')
                        && !matches!(tts.get(i + 2), Some(TokenTree::Punct(eq)) if eq.as_char() == '=');
                    let meta_bang = matches!(tts.get(i + 1), Some(TokenTree::Punct(d)) if d.as_char() == '$')
                        && (matches!(
                            (tts.get(i + 2), tts.get(i + 3)),
                            (Some(TokenTree::Ident(_)), Some(TokenTree::Group(_) | TokenTree::Punct(_)))
                        ) || matches!(
                            tts.get(i + 2),
                            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                        ));
                    if bang_not_neq || meta_bang {
                        self.push_violation(
                            id.span().start().line,
                            "production `include!` macro outside .cargo/windows-only (cannot be statically cfg-verified)",
                        );
                    }
                } else if let TokenTree::Punct(p) = &tts[i]
                    && p.as_char() == '!'
                    && is_standalone_bang_token(tts, i)
                {
                    has_standalone_bang = true;
                } else if let TokenTree::Punct(p) = &tts[i]
                    && p.as_char() == '$'
                {
                    let meta_item_start = is_raw_meta_item_start(tts, i);
                    if let Some(TokenTree::Group(g)) = tts.get(i + 1)
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let rep_end = macro_rep_end(tts, i);
                        if matches!(tts.get(rep_end), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                            && matches!(tts.get(rep_end + 1), Some(TokenTree::Group(_)) | Some(TokenTree::Punct(_)))
                            && !matches!(tts.get(rep_end + 1), Some(TokenTree::Punct(eq)) if eq.as_char() == '=')
                        {
                            self.push_violation(
                                p.span().start().line,
                                "production metavariable macro invocation `$($m)*!(...)` outside .cargo/windows-only (cannot be statically cfg-verified)",
                            );
                        } else if meta_item_start
                            && let Some(rest) = tts.get(rep_end..)
                            && is_meta_use_tree_start(rest)
                            && let Some(inc_line) = raw_use_imports_include_rest(rest, true)
                        {
                            self.push_violation(
                                inc_line,
                                "production metavariable repetition `use ...::include` import outside .cargo/windows-only (cannot be statically cfg-verified)",
                            );
                        }
                    } else if let Some(TokenTree::Ident(meta_id)) = tts.get(i + 1) {
                        let is_meta_bang_call = matches!(tts.get(i + 2), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                            && (matches!(tts.get(i + 3), Some(TokenTree::Group(_)))
                                || matches!(tts.get(i + 3), Some(TokenTree::Punct(d)) if d.as_char() == '$'));
                        if is_meta_bang_call {
                            self.push_violation(
                                p.span().start().line,
                                "production metavariable macro invocation `$m!(...)` outside .cargo/windows-only (cannot be statically cfg-verified)",
                            );
                        } else if meta_id != "crate"
                            && meta_item_start
                            && let Some(rest) = tts.get(i + 2..)
                            && is_meta_use_tree_start(rest)
                            && let Some(inc_line) = raw_use_imports_include_rest(rest, true)
                        {
                            self.push_violation(
                                inc_line,
                                "production metavariable `use ...::include` import outside .cargo/windows-only (cannot be statically cfg-verified)",
                            );
                        }
                    }
                } else if is_raw_kw(tts.get(i), "use")
                    && let Some(inc_line) = raw_use_imports_include(&tts[i..])
                {
                    self.push_violation(
                        inc_line,
                        "production `use ...::include` import outside .cargo/windows-only (cannot be statically cfg-verified)",
                    );
                }
            }
            // Catch custom macro invocations nested inside metavariable `macro_rules!` bodies
            // (e.g. `macro_rules! wrap { ($v:ident) => { const $v: usize = 0; apply_tagged!(...); }; }`),
            // and track negated conditions across nested `cfg_if!` arms.
            if let TokenTree::Ident(mac_ident) = &tts[i]
                && ident_unraw_str(mac_ident) != "macro_rules"
                && matches!(tts.get(i + 1), Some(TokenTree::Punct(b)) if b.as_char() == '!')
                && let Some(TokenTree::Group(g)) = tts.get(i + 2)
            {
                let segs = extract_raw_macro_path_segs(tts, i);
                if !self.file_is_windows_only && !self.is_known_safe_attr_scoping_macro_segs(&segs) {
                    self.check_custom_macro_tokens_for_windows_logic(g.stream());
                }
                let is_cfg_if = self.is_cfg_if_invocation(&segs);
                if is_cfg_if || looks_like_cfg_if_tokens(g.stream()) {
                    self.scan_cfg_if_tokens(g.stream(), is_cfg_if, mac_ident.span().start().line);
                    i += 3;
                    continue;
                }
            }
            if !in_generic_params && let Some((lt_idx, gt_idx)) = try_match_generic_params_span(tts, i) {
                self.scan_token_slice_for_cfg_inner(&tts[lt_idx + 1..gt_idx], true);
                i = gt_idx + 1;
                continue;
            }
            if let TokenTree::Group(g) = &tts[i] {
                self.scan_macro_tokens_for_cfg(g.stream());
            }
            i += 1;
        }
        if !self.file_is_windows_only
            && possible_on_win_prod(&self.active_clauses)
            && has_standalone_bang
            && let Some(line) = bare_include_line
        {
            self.push_violation(
                line,
                "production token-split `include` + `!` macro invocation outside .cargo/windows-only (cannot be statically cfg-verified)",
            );
        }
        self.active_clauses.truncate(entry_saved);
    }

    /// Returns `Some(line)` if a custom (non-stdlib) macro invocation's raw token stream contains
    /// ANY `#[cfg(...)]` / `#[cfg_attr(...)]` attribute(s) that evaluate to `CfgKind::WindowsOnly`
    /// individually, pairwise (catching non-adjacent `apply_pair!(#[cfg(not(test))], #[cfg(any(test, windows))], ...)`
    /// even when a dummy `#[cfg(unix)]` is also present), or in full conjunction.
    fn tokens_have_custom_macro_windows_cfg(&self, stream: TokenStream) -> Option<usize> {
        fn collect_clauses(stream: TokenStream, out: &mut Vec<(usize, CfgClause)>) {
            let tts: Vec<TokenTree> = stream.into_iter().collect();
            let mut i = 0usize;
            while i < tts.len() {
                if let TokenTree::Punct(p) = &tts[i]
                    && p.as_char() == '#'
                {
                    let parsed_one = if let Some(TokenTree::Group(bracket)) = tts.get(i + 1)
                        && bracket.delimiter() == Delimiter::Bracket
                    {
                        let snippet: TokenStream = [tts[i].clone(), tts[i + 1].clone()].into_iter().collect();
                        Attribute::parse_outer.parse2(snippet).ok().map(|a| (a, 2usize, false))
                    } else if let (Some(TokenTree::Punct(bang)), Some(TokenTree::Group(bracket))) =
                        (tts.get(i + 1), tts.get(i + 2))
                        && bang.as_char() == '!'
                        && bracket.delimiter() == Delimiter::Bracket
                    {
                        let snippet: TokenStream =
                            [tts[i].clone(), tts[i + 1].clone(), tts[i + 2].clone()].into_iter().collect();
                        Attribute::parse_inner.parse2(snippet).ok().map(|a| (a, 3usize, true))
                    } else {
                        None
                    };
                    if let Some((attrs, step, is_inner)) = parsed_one {
                        let one = parse_attr_group(&attrs, is_inner);
                        let line = one.cfg_line.unwrap_or_else(|| p.span().start().line);
                        for clause in one.clauses {
                            out.push((line, clause));
                        }
                        i += step;
                        continue;
                    }
                }
                if let TokenTree::Group(g) = &tts[i] {
                    collect_clauses(g.stream(), out);
                }
                i += 1;
            }
        }

        let mut clauses: Vec<(usize, CfgClause)> = Vec::new();
        collect_clauses(stream, &mut clauses);
        if clauses.is_empty() {
            return None;
        }
        // 1. Check each clause individually against `self.active_clauses`.
        for (line, clause) in &clauses {
            let mut stacked = self.active_clauses.clone();
            stacked.push(clause.clone());
            if classify_cfg_group(&stacked, false) == CfgKind::WindowsOnly {
                return Some(*line);
            }
        }
        // 2. Check every pair of clauses (capped at 32 clauses so worst-case is <= 496 pairs).
        let cap = clauses.len().min(32);
        for a in 0..cap {
            for b in (a + 1)..cap {
                let mut stacked = self.active_clauses.clone();
                stacked.push(clauses[a].1.clone());
                stacked.push(clauses[b].1.clone());
                if classify_cfg_group(&stacked, false) == CfgKind::WindowsOnly {
                    return Some(clauses[a].0);
                }
            }
        }
        // 3. Check full conjunction across the entire invocation.
        let mut all = self.active_clauses.clone();
        all.extend(clauses.iter().map(|(_, c)| c.clone()));
        if classify_cfg_group(&all, false) == CfgKind::WindowsOnly {
            return Some(clauses[0].0);
        }
        None
    }

    fn check_custom_macro_tokens_for_windows_logic(&mut self, tokens: TokenStream) {
        if let Some(win_line) = self.tokens_have_custom_macro_windows_cfg(tokens.clone()) {
            let mut finder = MutableLogicFinder::default();
            finder.scan_attributed_macro_unit(tokens);
            if let Some(r) = finder.reason {
                self.push_violation(
                    win_line,
                    format!(
                        "Windows-only attribute inside custom macro invocation alongside mutable logic ({r}) outside .cargo/windows-only"
                    ),
                );
            }
        }
    }

    fn is_known_safe_attr_scoping_macro_segs(&self, segs: &[String]) -> bool {
        fn is_std_safe_name(name: &str) -> bool {
            matches!(
                name,
                "vec"
                    | "format"
                    | "format_args"
                    | "print"
                    | "println"
                    | "eprint"
                    | "eprintln"
                    | "write"
                    | "writeln"
                    | "assert"
                    | "assert_eq"
                    | "assert_ne"
                    | "debug_assert"
                    | "debug_assert_eq"
                    | "debug_assert_ne"
                    | "panic"
                    | "todo"
                    | "unimplemented"
                    | "unreachable"
                    | "matches"
                    | "concat"
                    | "stringify"
                    | "cfg"
                    | "option_env"
                    | "env"
                    | "thread_local"
            )
        }
        if self.has_untrusted_macro_glob {
            return false;
        }
        match segs {
            [name] if !self.local_macros.contains(name) && !self.shadowed_names.contains(name) => {
                name == "cfg_if" || is_std_safe_name(name)
            }
            [pkg, name]
                if pkg == "cfg_if"
                    && name == "cfg_if"
                    && !self.local_mods.contains("cfg_if")
                    && !self.shadowed_names.contains("cfg_if") =>
            {
                true
            }
            [pkg, name]
                if matches!(pkg.as_str(), "std" | "core" | "alloc")
                    && !self.local_mods.contains(pkg)
                    && !self.shadowed_names.contains(pkg) =>
            {
                is_std_safe_name(name)
            }
            _ => false,
        }
    }

    fn is_cfg_if_invocation(&self, segs: &[String]) -> bool {
        segs.last().is_some_and(|last| last == "cfg_if" || self.cfg_if_aliases.contains(last))
    }

    /// Scans a `cfg_if!` / `cfg_if::cfg_if!` invocation tracking negated predicates across
    /// `if #[cfg(P1)] { ... } else if #[cfg(P2)] { ... } else { ... }` arms so an `else` or
    /// `else if` branch after `if #[cfg(unix)]` inherits `not(unix)`.
    fn scan_cfg_if_tokens(&mut self, tokens: TokenStream, is_named_cfg_if: bool, fallback_line: usize) {
        self.macro_depth += 1;
        self.scan_cfg_if_tokens_inner(tokens, is_named_cfg_if, fallback_line);
        self.macro_depth -= 1;
    }

    fn scan_cfg_if_tokens_inner(&mut self, tokens: TokenStream, is_named_cfg_if: bool, fallback_line: usize) {
        let tts: Vec<TokenTree> = tokens.into_iter().collect();
        let mut pos = 0usize;
        let mut negated_clauses: Vec<CfgClause> = Vec::new();
        let mut parsed_any_arm = false;

        loop {
            if pos >= tts.len() {
                return;
            }
            let is_else = if parsed_any_arm {
                if !is_raw_kw(tts.get(pos), "else") {
                    break;
                }
                pos += 1;
                true
            } else {
                false
            };

            if is_else
                && let Some(TokenTree::Group(body)) = tts.get(pos)
                && body.delimiter() == Delimiter::Brace
            {
                let line = body.span_open().start().line;
                self.scan_cfg_if_arm_body(body.stream(), &negated_clauses, line);
                pos += 1;
                if pos < tts.len() {
                    break;
                }
                return;
            }

            if !is_raw_kw(tts.get(pos), "if") {
                break;
            }
            pos += 1;

            let attr_start = pos;
            let mut syn_attrs = Vec::new();
            let mut unparseable_sec = Vec::new();
            while pos + 1 < tts.len()
                && matches!(&tts[pos], TokenTree::Punct(p) if p.as_char() == '#')
                && matches!(&tts[pos + 1], TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket)
            {
                let hash = &tts[pos];
                let bracket = &tts[pos + 1];
                let attr_stream: TokenStream = [hash.clone(), bracket.clone()].into_iter().collect();
                if let Ok(parsed_attrs) = Attribute::parse_outer.parse2(attr_stream) {
                    syn_attrs.extend(parsed_attrs);
                } else if let TokenTree::Group(bg) = bracket
                    && let Some(sec_attr) = unparseable_security_attr_name(bg.stream())
                {
                    unparseable_sec.push((
                        hash.span().start().line,
                        format!("unparseable `cfg_if!` attribute `#[{sec_attr} ...]` cannot be statically verified"),
                    ));
                }
                pos += 2;
            }
            let Some(TokenTree::Group(body)) = tts.get(pos) else {
                pos = attr_start;
                break;
            };
            if body.delimiter() != Delimiter::Brace || (syn_attrs.is_empty() && unparseable_sec.is_empty()) {
                pos = attr_start;
                break;
            }

            let arm_parsed = parse_attr_group(&syn_attrs, false);
            self.result.cfg_attrs_seen += arm_parsed.cfg_attrs_seen;
            self.report_parse_errors(&arm_parsed);
            for (u_line, u_msg) in unparseable_sec {
                self.push_raw_violation(u_line, u_msg);
            }

            let arm_line = arm_parsed.cfg_line.unwrap_or_else(|| body.span_open().start().line);
            let mut arm_clauses = negated_clauses.clone();
            arm_clauses.extend(arm_parsed.clauses.iter().cloned());
            self.scan_cfg_if_arm_body(body.stream(), &arm_clauses, arm_line);

            let direct_preds: Vec<CfgPred> = arm_parsed
                .clauses
                .iter()
                .filter_map(|c| match c {
                    CfgClause::Direct(p) => Some(p.clone()),
                    CfgClause::Implies { .. } => None,
                })
                .collect();
            if !direct_preds.is_empty() {
                let pred = if direct_preds.len() == 1 {
                    direct_preds.into_iter().next().expect("len == 1")
                } else {
                    CfgPred::All(direct_preds)
                };
                negated_clauses.push(CfgClause::Direct(CfgPred::Not(Box::new(pred))));
            }
            pos += 1;
            parsed_any_arm = true;
        }

        let rest: TokenStream = tts[pos..].iter().cloned().collect();
        let saved = self.active_clauses.len();
        self.active_clauses.extend(negated_clauses);
        let is_internal_items_arm = matches!(tts.get(pos), Some(TokenTree::Punct(p)) if p.as_char() == '@')
            && matches!(tts.get(pos + 1), Some(TokenTree::Ident(id)) if ident_unraw_str(id) == "__items");
        if (is_named_cfg_if || is_internal_items_arm)
            && !self.file_is_windows_only
            && possible_on_win_prod(&self.active_clauses)
        {
            let err_line = tts.get(pos).map_or(fallback_line, |t| t.span().start().line);
            self.push_violation(
                err_line,
                "unrecognized `cfg_if!` syntax (e.g. `@__items`) outside .cargo/windows-only cannot be statically cfg-verified",
            );
        }
        if !self.file_is_windows_only {
            self.check_custom_macro_tokens_for_windows_logic(rest);
        }
        self.scan_token_slice_for_cfg_inner(&tts[pos..], false);
        self.active_clauses.truncate(saved);
    }

    fn check_windows_only_item(&mut self, item: &Item, fallback_line: usize) {
        let attrs = item_attrs(item);
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or(fallback_line);
        if self.classify_with_active(&parsed) == CfgKind::Test || parse_attr_group(attrs, true).kind == CfgKind::Test {
            return;
        }
        match item {
            Item::Mod(m) if m.content.is_none() => {
                self.record_external_mod(&parsed, line, &ident_unraw_str(&m.ident));
            }
            Item::Mod(m) => {
                self.push_violation(
                    line,
                    format!(
                        "inline Windows-only module `mod {} {{ ... }}` outside .cargo/windows-only",
                        ident_unraw_str(&m.ident)
                    ),
                );
            }
            Item::Fn(f) => {
                self.push_violation(
                    line,
                    format!("Windows-only function `{}` outside .cargo/windows-only", ident_unraw_str(&f.sig.ident)),
                );
            }
            Item::Impl(_) => {
                self.push_violation(line, "Windows-only `impl` block outside .cargo/windows-only");
            }
            other => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_item(other)) {
                    self.push_violation(line, reason);
                }
            }
        }
    }

    fn scan_cfg_if_arm_body(&mut self, body: TokenStream, arm_clauses: &[CfgClause], line: usize) {
        let saved = self.active_clauses.len();
        self.active_clauses.extend(arm_clauses.iter().cloned());
        let kind = classify_cfg_group(&self.active_clauses, false);
        if kind == CfgKind::Test {
            self.active_clauses.truncate(saved);
            return;
        }
        if kind == CfgKind::WindowsOnly && !self.file_is_windows_only {
            if let Ok(file) = syn::parse2::<syn::File>(body.clone()) {
                if parse_attr_group(&file.attrs, true).kind != CfgKind::Test {
                    for item in &file.items {
                        self.check_windows_only_item(item, line);
                    }
                }
            } else if let Ok(stmts) = syn::Block::parse_within.parse2(body.clone()) {
                for stmt in &stmts {
                    match stmt {
                        Stmt::Item(item) => self.check_windows_only_item(item, line),
                        other => {
                            let attrs = match other {
                                Stmt::Local(l) => l.attrs.as_slice(),
                                Stmt::Expr(e, _) => expr_attrs(e),
                                Stmt::Macro(m) => m.attrs.as_slice(),
                                Stmt::Item(_) => &[],
                            };
                            if parse_attr_group(attrs, false).kind != CfgKind::Test
                                && let Some(reason) = find_mutable_logic_stmt(other)
                            {
                                self.push_violation(line, reason);
                            }
                        }
                    }
                }
            } else {
                let body_tts: Vec<TokenTree> = body.clone().into_iter().collect();
                if contains_opaque_metavariable(&body_tts) {
                    self.push_violation(line, "opaque Windows-only macro metavariable outside .cargo/windows-only");
                } else {
                    let mut finder = MutableLogicFinder::default();
                    finder.scan_attributed_macro_unit(body);
                    if let Some(r) = finder.reason {
                        self.push_violation(
                            line,
                            format!("mutable Windows-only logic ({r}) outside .cargo/windows-only"),
                        );
                    }
                }
            }
            self.active_clauses.truncate(saved);
            return;
        }
        self.scan_macro_tokens_for_cfg(body);
        self.active_clauses.truncate(saved);
    }

    fn check_macro_invocation(&mut self, mac: &syn::Macro, is_macro_rules_def: bool) {
        if !self.file_is_windows_only && is_include_macro(mac) && possible_on_win_prod(&self.active_clauses) {
            self.push_violation(
                mac.path.span().start().line,
                "production `include!` macro outside .cargo/windows-only (cannot be statically cfg-verified)",
            );
        }
        if !self.file_is_windows_only
            && !is_macro_rules_def
            && possible_on_win_prod(&self.active_clauses)
            && let Some(line) = find_token_split_include_bang(mac.tokens.clone())
        {
            self.push_violation(
                line,
                "production token-split `include` + `!` macro invocation outside .cargo/windows-only (cannot be statically cfg-verified)",
            );
        }
        let segs: Vec<String> = mac.path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
        if !self.file_is_windows_only && !is_macro_rules_def && !self.is_known_safe_attr_scoping_macro_segs(&segs) {
            self.check_custom_macro_tokens_for_windows_logic(mac.tokens.clone());
        }
        let is_cfg_if = self.is_cfg_if_invocation(&segs);
        if !is_macro_rules_def && (is_cfg_if || looks_like_cfg_if_tokens(mac.tokens.clone())) {
            self.scan_cfg_if_tokens(mac.tokens.clone(), is_cfg_if, mac.path.span().start().line);
        } else {
            self.scan_macro_tokens_for_cfg(mac.tokens.clone());
        }
    }

    fn record_local_shadowing_file(&mut self, file: &syn::File) {
        fn record_use_renames(
            tree: &syn::UseTree,
            shadowed: &mut HashSet<String>,
            cfg_if_aliases: &mut HashSet<String>,
        ) {
            match tree {
                syn::UseTree::Path(p) => record_use_renames(&p.tree, shadowed, cfg_if_aliases),
                syn::UseTree::Rename(r) => {
                    let orig = ident_unraw_str(&r.ident);
                    let alias = ident_unraw_str(&r.rename);
                    if orig == "cfg_if" || cfg_if_aliases.contains(&orig) {
                        cfg_if_aliases.insert(alias.clone());
                    }
                    shadowed.insert(alias);
                }
                syn::UseTree::Group(g) => {
                    for sub in &g.items {
                        record_use_renames(sub, shadowed, cfg_if_aliases);
                    }
                }
                syn::UseTree::Name(_) | syn::UseTree::Glob(_) => {}
            }
        }
        fn record_use_leaves(
            tree: &syn::UseTree,
            depth: usize,
            leading_colon: bool,
            trusted_root: bool,
            local_mods: &HashSet<String>,
            shadowed: &mut HashSet<String>,
            has_untrusted_macro_glob: &mut bool,
        ) {
            match tree {
                syn::UseTree::Path(p) => {
                    let root = ident_unraw_str(&p.ident);
                    let next_trusted = if depth == 0 {
                        matches!(root.as_str(), "std" | "core" | "alloc" | "cfg_if")
                            && !shadowed.contains(&root)
                            && (leading_colon || !local_mods.contains(&root))
                    } else {
                        trusted_root
                    };
                    record_use_leaves(
                        &p.tree,
                        depth + 1,
                        leading_colon,
                        next_trusted,
                        local_mods,
                        shadowed,
                        has_untrusted_macro_glob,
                    );
                }
                syn::UseTree::Name(n) => {
                    if !trusted_root {
                        shadowed.insert(ident_unraw_str(&n.ident));
                    }
                }
                syn::UseTree::Rename(r) => {
                    shadowed.insert(ident_unraw_str(&r.rename));
                }
                syn::UseTree::Group(g) => {
                    for sub in &g.items {
                        record_use_leaves(
                            sub,
                            depth,
                            leading_colon,
                            trusted_root,
                            local_mods,
                            shadowed,
                            has_untrusted_macro_glob,
                        );
                    }
                }
                syn::UseTree::Glob(_) => {
                    if !trusted_root {
                        *has_untrusted_macro_glob = true;
                    }
                }
            }
        }
        fn is_test_only_item(item: &Item) -> bool {
            let attrs = item_attrs(item);
            parse_attr_group(attrs, false).kind == CfgKind::Test || parse_attr_group(attrs, true).kind == CfgKind::Test
        }
        fn is_trusted_item_macro_path(path: &syn::Path) -> bool {
            let segs: Vec<String> = path.segments.iter().map(|s| ident_unraw_str(&s.ident)).collect();
            let is_std_macro = |name: &str| {
                matches!(
                    name,
                    "thread_local"
                        | "cfg_if"
                        | "assert"
                        | "assert_eq"
                        | "assert_ne"
                        | "debug_assert"
                        | "debug_assert_eq"
                        | "debug_assert_ne"
                        | "println"
                        | "eprintln"
                        | "print"
                        | "eprint"
                        | "write"
                        | "writeln"
                        | "format"
                        | "format_args"
                        | "panic"
                        | "todo"
                        | "unimplemented"
                        | "unreachable"
                        | "vec"
                        | "matches"
                        | "dbg"
                        | "compile_error"
                        | "concat"
                        | "stringify"
                        | "env"
                        | "option_env"
                        | "include_str"
                        | "include_bytes"
                        | "cfg"
                )
            };
            match segs.as_slice() {
                [name] => is_std_macro(name),
                [pkg, name] if matches!(pkg.as_str(), "std" | "core" | "alloc") => is_std_macro(name),
                [pkg, name] if pkg == "cfg_if" && name == "cfg_if" => true,
                _ => false,
            }
        }
        fn collect_cfg_if_arm_files(tokens: TokenStream, out: &mut Vec<syn::File>, has_unparsed: &mut bool) {
            let tts: Vec<TokenTree> = tokens.into_iter().collect();
            let mut pos = 0usize;
            let mut parsed_any = false;
            while pos < tts.len() {
                let is_else = if parsed_any {
                    if !is_raw_kw(tts.get(pos), "else") {
                        *has_unparsed = true;
                        return;
                    }
                    pos += 1;
                    true
                } else {
                    false
                };
                if is_else
                    && let Some(TokenTree::Group(body)) = tts.get(pos)
                    && body.delimiter() == Delimiter::Brace
                {
                    if let Ok(f) = syn::parse2::<syn::File>(body.stream()) {
                        out.push(f);
                    } else {
                        *has_unparsed = true;
                    }
                    pos += 1;
                    if pos < tts.len() {
                        *has_unparsed = true;
                    }
                    return;
                }
                if !is_raw_kw(tts.get(pos), "if") {
                    *has_unparsed = true;
                    return;
                }
                pos += 1;
                while pos + 1 < tts.len()
                    && matches!(&tts[pos], TokenTree::Punct(p) if p.as_char() == '#')
                    && matches!(&tts[pos + 1], TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket)
                {
                    pos += 2;
                }
                let Some(TokenTree::Group(body)) = tts.get(pos) else {
                    *has_unparsed = true;
                    return;
                };
                if body.delimiter() != Delimiter::Brace {
                    *has_unparsed = true;
                    return;
                }
                if let Ok(f) = syn::parse2::<syn::File>(body.stream()) {
                    out.push(f);
                } else {
                    *has_unparsed = true;
                }
                pos += 1;
                parsed_any = true;
            }
        }
        struct Pass1<'a, 'ast> {
            local_macros: &'a mut HashSet<String>,
            local_mods: &'a mut HashSet<String>,
            shadowed_names: &'a mut HashSet<String>,
            cfg_if_aliases: &'a mut HashSet<String>,
            has_untrusted_macro_glob: &'a mut bool,
            uses: Vec<(bool, &'ast syn::UseTree)>,
            extra_files: Vec<syn::File>,
        }
        impl<'ast> Visit<'ast> for Pass1<'_, 'ast> {
            fn visit_item(&mut self, item: &'ast Item) {
                if is_test_only_item(item) {
                    return;
                }
                match item {
                    Item::Macro(m) => {
                        if let Some(ident) = &m.ident {
                            self.local_macros.insert(ident_unraw_str(ident));
                        } else if looks_like_cfg_if_tokens(m.mac.tokens.clone()) {
                            collect_cfg_if_arm_files(
                                m.mac.tokens.clone(),
                                &mut self.extra_files,
                                self.has_untrusted_macro_glob,
                            );
                            if !is_trusted_item_macro_path(&m.mac.path) {
                                *self.has_untrusted_macro_glob = true;
                            }
                        } else if !is_trusted_item_macro_path(&m.mac.path) {
                            // A custom item-level macro invocation (e.g. `imp!(evil);`) can expand
                            // arbitrary `use` / `mod` / `macro_rules!` shadowing items.
                            *self.has_untrusted_macro_glob = true;
                        }
                    }
                    Item::Mod(m) => {
                        self.local_mods.insert(ident_unraw_str(&m.ident));
                        if attrs_have_macro_use(&m.attrs, false) || attrs_have_macro_use(&m.attrs, true) {
                            *self.has_untrusted_macro_glob = true;
                        }
                    }
                    Item::Use(u) => {
                        record_use_renames(&u.tree, self.shadowed_names, self.cfg_if_aliases);
                        self.uses.push((u.leading_colon.is_some(), &u.tree));
                    }
                    Item::ExternCrate(ec) => {
                        let orig = ident_unraw_str(&ec.ident);
                        let bound =
                            ec.rename.as_ref().map(|(_, id)| ident_unraw_str(id)).unwrap_or_else(|| orig.clone());
                        if bound != orig || !matches!(orig.as_str(), "std" | "core" | "alloc" | "cfg_if") {
                            self.shadowed_names.insert(bound);
                            if attrs_have_macro_use(&ec.attrs, false) {
                                *self.has_untrusted_macro_glob = true;
                            }
                        }
                    }
                    _ => {}
                }
                visit::visit_item(self, item);
            }
            fn visit_stmt(&mut self, stmt: &'ast Stmt) {
                if let Stmt::Macro(sm) = stmt {
                    if parse_attr_group(&sm.attrs, false).kind == CfgKind::Test {
                        return;
                    }
                    if looks_like_cfg_if_tokens(sm.mac.tokens.clone()) {
                        collect_cfg_if_arm_files(
                            sm.mac.tokens.clone(),
                            &mut self.extra_files,
                            self.has_untrusted_macro_glob,
                        );
                        if !is_trusted_item_macro_path(&sm.mac.path) {
                            *self.has_untrusted_macro_glob = true;
                        }
                    } else if !is_trusted_item_macro_path(&sm.mac.path) {
                        *self.has_untrusted_macro_glob = true;
                    }
                }
                visit::visit_stmt(self, stmt);
            }
        }
        let (uses, extra_files) = {
            let mut pass1 = Pass1 {
                local_macros: &mut self.local_macros,
                local_mods: &mut self.local_mods,
                shadowed_names: &mut self.shadowed_names,
                cfg_if_aliases: &mut self.cfg_if_aliases,
                has_untrusted_macro_glob: &mut self.has_untrusted_macro_glob,
                uses: Vec::new(),
                extra_files: Vec::new(),
            };
            pass1.visit_file(file);
            (pass1.uses, pass1.extra_files)
        };
        loop {
            let before = (
                self.local_macros.len(),
                self.local_mods.len(),
                self.shadowed_names.len(),
                self.cfg_if_aliases.len(),
                self.has_untrusted_macro_glob,
            );
            for &(leading_colon, tree) in &uses {
                record_use_renames(tree, &mut self.shadowed_names, &mut self.cfg_if_aliases);
                record_use_leaves(
                    tree,
                    0,
                    leading_colon,
                    false,
                    &self.local_mods,
                    &mut self.shadowed_names,
                    &mut self.has_untrusted_macro_glob,
                );
            }
            for extra in &extra_files {
                self.record_local_shadowing_file(extra);
            }
            if (
                self.local_macros.len(),
                self.local_mods.len(),
                self.shadowed_names.len(),
                self.cfg_if_aliases.len(),
                self.has_untrusted_macro_glob,
            ) == before
            {
                break;
            }
        }
    }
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

/// Returns `Some(line)` if `stream` (across any nested group depth) contains BOTH an unaliased
/// `include` / `r#include` identifier AND a standalone `!` token (catching `invoke_both!(include, !)`,
/// `invoke_arrow!(include => !)`, and `invoke_wrap!(include, (!))`).
fn find_token_split_include_bang(stream: TokenStream) -> Option<usize> {
    fn walk(stream: TokenStream, bare_include_line: &mut Option<usize>, has_standalone_bang: &mut bool) {
        let tts: Vec<TokenTree> = stream.into_iter().collect();
        for (i, tt) in tts.iter().enumerate() {
            match tt {
                TokenTree::Ident(id) if ident_unraw_str(id) == "include" => {
                    let preceded_by_as = i > 0 && matches!(&tts[i - 1], TokenTree::Ident(prev) if prev == "as");
                    if !preceded_by_as && bare_include_line.is_none() {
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

/// Extracts path segments ending at `tts[ident_idx]` (e.g. `cfg_if::cfg_if` -> `["cfg_if", "cfg_if"]`).
fn extract_raw_macro_path_segs(tts: &[TokenTree], ident_idx: usize) -> Vec<String> {
    let mut rev_segs = Vec::new();
    let TokenTree::Ident(last) = &tts[ident_idx] else {
        return rev_segs;
    };
    rev_segs.push(ident_unraw_str(last));
    let mut cur = ident_idx;
    while cur >= 3
        && matches!(
            (&tts[cur - 2], &tts[cur - 1]),
            (TokenTree::Punct(p1), TokenTree::Punct(p2)) if p1.as_char() == ':' && p2.as_char() == ':'
        )
        && let TokenTree::Ident(prev_id) = &tts[cur - 3]
    {
        rev_segs.push(ident_unraw_str(prev_id));
        cur -= 3;
    }
    rev_segs.reverse();
    rev_segs
}

/// Returns `true` when `tts[i]` sits at a statement/item start position (index 0, or immediately
/// preceded by `;`, `,`, `}`, `#[attr]`, `pub`, or `pub(...)`).
fn is_raw_item_start(tts: &[TokenTree], i: usize) -> bool {
    if i == 0 {
        return true;
    }
    match &tts[i - 1] {
        TokenTree::Punct(p) => matches!(p.as_char(), ';' | ','),
        TokenTree::Group(g) => {
            matches!(g.delimiter(), Delimiter::Brace | Delimiter::Bracket)
                || (g.delimiter() == Delimiter::Parenthesis
                    && i >= 2
                    && matches!(&tts[i - 2], TokenTree::Ident(kw) if kw == "pub"))
        }
        TokenTree::Ident(kw) => kw == "pub",
        _ => false,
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
        Some(TokenTree::Punct(q))
            if q.as_char() == '\''
                && q.spacing() == proc_macro2::Spacing::Joint
                && matches!(tts.get(dollar_idx + 3), Some(TokenTree::Ident(_)))
                && matches!(tts.get(dollar_idx + 4), Some(TokenTree::Punct(op)) if matches!(op.as_char(), '*' | '+')) =>
        {
            dollar_idx + 5
        }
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

fn tokens_mention_macro_use(stream: TokenStream) -> bool {
    for tt in stream {
        match tt {
            TokenTree::Ident(id) if ident_unraw_str(&id) == "macro_use" => return true,
            TokenTree::Group(g) if tokens_mention_macro_use(g.stream()) => return true,
            _ => {}
        }
    }
    false
}

fn attrs_have_macro_use(attrs: &[Attribute], inner_only: bool) -> bool {
    attrs.iter().any(|attr| {
        matches!(attr.style, AttrStyle::Inner(_)) == inner_only
            && (is_builtin_attr_path(attr.path(), "macro_use")
                || (is_builtin_attr_path(attr.path(), "cfg_attr")
                    && matches!(&attr.meta, syn::Meta::List(ml) if tokens_mention_macro_use(ml.tokens.clone()))))
    })
}

/// Returns `true` when `tokens` starts with `if #[...] { ... }` or `@__items` (the `cfg_if!` arm
/// shapes), so aliased/re-exported `cfg_if!` invocations also propagate negated predicates and
/// reject `@__items` internal arms.
fn looks_like_cfg_if_tokens(tokens: TokenStream) -> bool {
    let tts: Vec<TokenTree> = tokens.into_iter().collect();
    if matches!(tts.first(), Some(TokenTree::Punct(p)) if p.as_char() == '@')
        && matches!(tts.get(1), Some(TokenTree::Ident(id)) if ident_unraw_str(id) == "__items")
    {
        return true;
    }
    if !is_raw_kw(tts.first(), "if") {
        return false;
    }
    let mut pos = 1usize;
    let mut saw_attr = false;
    while pos + 1 < tts.len()
        && matches!(&tts[pos], TokenTree::Punct(p) if p.as_char() == '#')
        && matches!(&tts[pos + 1], TokenTree::Group(g) if g.delimiter() == Delimiter::Bracket)
    {
        saw_attr = true;
        pos += 2;
    }
    saw_attr && matches!(tts.get(pos), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace)
}

fn is_raw_meta_item_start(tts: &[TokenTree], mut pos: usize) -> bool {
    loop {
        if is_raw_item_start(tts, pos) {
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
                && matches!(&tts[pos - 2], TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis)
            {
                pos -= 3;
                continue;
            }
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
                    && matches!(&tts[sep_start - 1], TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis)
                {
                    pos = sep_start - 2;
                    continue;
                }
            }
        }
        return false;
    }
}

/// Returns `true` when `rest` (immediately following `$u` or `$($u)*`) starts a `use`-like tree
/// (`core::...`, `include as ...`, `::core::...`, `::$c::...`, `{ ... }`, `::{ ... }`,
/// `$c::$m ...`, `$p as ...`, `$t;`, `$($p)* ...`) that could expand a metavariable `use` import.
fn is_meta_use_tree_start(rest: &[TokenTree]) -> bool {
    let is_dc = |idx: usize| {
        matches!(
            (rest.get(idx), rest.get(idx + 1)),
            (Some(TokenTree::Punct(c1)), Some(TokenTree::Punct(c2))) if c1.as_char() == ':' && c2.as_char() == ':'
        )
    };
    let is_brace = |idx: usize| matches!(rest.get(idx), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace);
    let ident_starts_use = |idx: usize| {
        matches!(rest.get(idx), Some(TokenTree::Ident(_)))
            && (is_dc(idx + 1)
                || matches!(rest.get(idx + 1), Some(TokenTree::Ident(kw)) if kw == "as")
                || matches!(rest.get(idx + 1), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ';' | '$')))
    };
    ident_starts_use(0)
        || (is_dc(0)
            && (is_brace(2)
                || ident_starts_use(2)
                || matches!(rest.get(2), Some(TokenTree::Punct(d)) if d.as_char() == '$')))
        || is_brace(0)
        || (matches!(rest.first(), Some(TokenTree::Punct(d)) if d.as_char() == '$')
            && (matches!(rest.get(1), Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis)
                || (matches!(rest.get(1), Some(TokenTree::Ident(_)))
                    && (is_dc(2)
                        || matches!(rest.get(2), Some(TokenTree::Ident(kw)) if kw == "as")
                        || matches!(rest.get(2), Some(TokenTree::Punct(p)) if matches!(p.as_char(), ';' | '$'))))))
}

/// Returns the line of an imported `include` / `r#include` leaf in a `syn::UseTree`
/// (blocking `use core::include as load;` / `use std::{include as f};` aliasing).
fn use_tree_imports_include(tree: &syn::UseTree) -> Option<usize> {
    match tree {
        syn::UseTree::Path(p) => use_tree_imports_include(&p.tree),
        syn::UseTree::Name(n) => (ident_unraw_str(&n.ident) == "include").then(|| n.ident.span().start().line),
        syn::UseTree::Rename(r) => (ident_unraw_str(&r.ident) == "include").then(|| r.ident.span().start().line),
        syn::UseTree::Group(g) => g.items.iter().find_map(use_tree_imports_include),
        syn::UseTree::Glob(_) => None,
    }
}

/// Scans a raw token slice starting *after* `use` (or `$u`) up to `;` for any leaf `include` /
/// `r#include` or metavariable import (including `$(...)` repetitions inside `use` groups, while
/// skipping `macro_rules!` matcher bindings like `use $x:ident` and rejecting non-`use` statements
/// like `$m::sub::$item.run();` when `require_semi == true`).
fn raw_use_imports_include_rest(rest: &[TokenTree], require_semi: bool) -> Option<usize> {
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
            Some(TokenTree::Group(g)) => g.delimiter() == Delimiter::Brace,
            Some(TokenTree::Ident(id)) => id != "as",
            Some(TokenTree::Literal(_)) => true,
        }
    }
    fn is_valid_use_tree_tokens_until_semi(slice: &[TokenTree], need_semi: bool) -> bool {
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
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                        if !is_valid_use_tree_tokens_until_semi(&inner, false) {
                            return false;
                        }
                        let was_after_leaf = after_leaf;
                        after_leaf = true;
                        i = macro_rep_end(slice, i);
                        if need_semi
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
                        if need_semi
                            && ((was_after_leaf && !matches!(slice.get(i), Some(TokenTree::Ident(kw)) if kw == "as"))
                                || starts_next_item_after_meta_semi(slice, i))
                        {
                            return true;
                        }
                        continue;
                    }
                    return false;
                }
                TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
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
        !need_semi || saw_semi
    }
    fn scan_use_tokens(slice: &[TokenTree], top_level: bool, require_semi: bool) -> Option<usize> {
        let mut i = 0usize;
        let mut after_leaf = false;
        while i < slice.len() {
            match &slice[i] {
                TokenTree::Punct(p) if p.as_char() == ';' => break,
                TokenTree::Group(g) if g.delimiter() == Delimiter::Brace => {
                    let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                    if let Some(line) = scan_use_tokens(&inner, false, false) {
                        return Some(line);
                    }
                    after_leaf = true;
                    if top_level {
                        break;
                    }
                }
                TokenTree::Punct(p) if p.as_char() == '$' => {
                    if let Some(TokenTree::Group(g)) = slice.get(i + 1)
                        && g.delimiter() == Delimiter::Parenthesis
                    {
                        let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                        if let Some(line) = scan_use_tokens(&inner, false, false) {
                            return Some(line);
                        }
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
                            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                        );
                        if !preceded_by_as && !followed_by_path && !followed_by_call {
                            return Some(p.span().start().line);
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
                TokenTree::Ident(id) if ident_unraw_str(id) == "include" => {
                    let preceded_by_as = i > 0 && matches!(&slice[i - 1], TokenTree::Ident(prev) if prev == "as");
                    let followed_by_path = is_double_colon(slice, i + 1);
                    let followed_by_call = matches!(
                        slice.get(i + 1),
                        Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Parenthesis
                    );
                    if !preceded_by_as && !followed_by_path && !followed_by_call {
                        return Some(id.span().start().line);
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
        None
    }
    if matches!(rest.first(), Some(TokenTree::Punct(p)) if p.as_char() == '<') {
        return None;
    }
    if require_semi && !is_valid_use_tree_tokens_until_semi(rest, true) {
        return None;
    }
    scan_use_tokens(rest, true, require_semi)
}

/// Scans a raw token slice starting at a `use` keyword up to `;` for any leaf `include` /
/// `r#include` import (catches `use core::include as load;` inside macro bodies while ignoring
/// Rust 2024 `impl Trait + use<...>` precise-capturing bounds).
fn raw_use_imports_include(tts: &[TokenTree]) -> Option<usize> {
    let rest = tts.get(1..)?;
    raw_use_imports_include_rest(rest, false)
}

impl<'ast> Visit<'ast> for HygieneVisitor<'_> {
    fn visit_file(&mut self, file: &'ast syn::File) {
        let Some(inner) = self.check_inner_attrs_parsed(&file.attrs, 1) else {
            return;
        };
        if attrs_have_macro_use(&file.attrs, true)
            && !self.file_is_windows_only
            && possible_on_win_prod(&self.active_clauses)
        {
            let line =
                file.attrs.iter().find(|a| matches!(a.style, AttrStyle::Inner(_))).map_or(1, |a| a.span().start().line);
            self.push_violation(
                line,
                "inner `#![macro_use]` outside .cargo/windows-only can shadow stdlib macros across parent modules",
            );
        }
        self.record_local_shadowing_file(file);
        let saved = self.active_clauses.len();
        self.active_clauses.extend(inner.clauses.iter().cloned());
        if !inner.explicit_paths.is_empty() || !inner.cfg_attr_paths.is_empty() {
            let dirs = self.reachable_mod_dirs(&inner, None, true);
            for (idx, dir) in dirs.into_iter().enumerate() {
                self.inline_mod_dirs.push(dir);
                let before_c = self.result.cfg_attrs_seen;
                visit::visit_file(self, file);
                if idx > 0 {
                    self.result.cfg_attrs_seen = before_c;
                }
                self.inline_mod_dirs.pop();
            }
        } else {
            visit::visit_file(self, file);
        }
        self.active_clauses.truncate(saved);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.check_macro_invocation(mac, false);
        visit::visit_macro(self, mac);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        let attrs = item_attrs(item);
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| item.span().start().line);
        let kind = self.classify_with_active(&parsed);

        match kind {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if parse_attr_group(attrs, true).kind == CfgKind::Test {
                    return;
                }
                match item {
                    Item::Mod(m) if m.content.is_none() => {
                        self.record_external_mod(&parsed, line, &ident_unraw_str(&m.ident));
                    }
                    Item::Mod(m) => {
                        self.push_violation(
                            line,
                            format!(
                                "inline Windows-only module `mod {} {{ ... }}` outside .cargo/windows-only",
                                ident_unraw_str(&m.ident)
                            ),
                        );
                    }
                    Item::Fn(f) => {
                        self.push_violation(
                            line,
                            format!(
                                "Windows-only function `{}` outside .cargo/windows-only",
                                ident_unraw_str(&f.sig.ident)
                            ),
                        );
                    }
                    Item::Impl(_) => {
                        self.push_violation(line, "Windows-only `impl` block outside .cargo/windows-only");
                    }
                    other => {
                        if let Some(reason) = find_mutable_logic_with(|f| f.visit_item(other)) {
                            self.push_violation(line, reason);
                        }
                    }
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }

        if let Item::Mod(m) = item
            && m.content.is_none()
        {
            self.record_external_mod(&parsed, line, &ident_unraw_str(&m.ident));
            return;
        }

        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses.iter().cloned());
        match item {
            Item::Mod(m) => {
                if let Some(inner) = self.check_inner_attrs_parsed(&m.attrs, m.span().start().line) {
                    self.active_clauses.extend(inner.clauses.iter().cloned());
                    let mut merged = parsed.clone();
                    merged.clauses.extend(inner.clauses);
                    merged.cfg_attr_paths.extend(inner.cfg_attr_paths);
                    merged.explicit_paths.extend(inner.explicit_paths);
                    let mod_name = ident_unraw_str(&m.ident);
                    let dirs = self.reachable_inline_mod_dirs(&merged, Some(&mod_name));
                    for (idx, dir) in dirs.into_iter().enumerate() {
                        self.inline_mod_dirs.push(dir);
                        let before_c = self.result.cfg_attrs_seen;
                        visit::visit_item_mod(self, m);
                        if idx > 0 {
                            self.result.cfg_attrs_seen = before_c;
                        }
                        self.inline_mod_dirs.pop();
                    }
                }
            }
            Item::Impl(imp) => {
                if let Some(inner) = self.check_inner_attrs(&imp.attrs, imp.span().start().line) {
                    self.active_clauses.extend(inner);
                    visit::visit_item_impl(self, imp);
                }
            }
            Item::Trait(tr) => {
                if let Some(inner) = self.check_inner_attrs(&tr.attrs, tr.span().start().line) {
                    self.active_clauses.extend(inner);
                    visit::visit_item_trait(self, tr);
                }
            }
            Item::Fn(f) => {
                if let Some(inner) = self.check_inner_attrs(&f.attrs, f.span().start().line) {
                    self.active_clauses.extend(inner);
                    visit::visit_item_fn(self, f);
                }
            }
            Item::ForeignMod(fm) => {
                if let Some(inner) = self.check_inner_attrs(&fm.attrs, fm.span().start().line) {
                    self.active_clauses.extend(inner);
                    visit::visit_item_foreign_mod(self, fm);
                }
            }
            Item::Use(u) => {
                if !self.file_is_windows_only
                    && possible_on_win_prod(&self.active_clauses)
                    && let Some(inc_line) = use_tree_imports_include(&u.tree)
                {
                    self.push_violation(
                        inc_line,
                        "production `use ...::include` import outside .cargo/windows-only (cannot be statically cfg-verified)",
                    );
                }
                visit::visit_item_use(self, u);
            }
            Item::Macro(m) => {
                if let Some(ident) = &m.ident {
                    self.local_macros.insert(ident_unraw_str(ident));
                }
                self.check_macro_invocation(&m.mac, m.ident.is_some());
            }
            _ => visit::visit_item(self, item),
        }
        self.active_clauses.truncate(saved);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        let attrs: &[Attribute] = match item {
            syn::ImplItem::Const(c) => &c.attrs,
            syn::ImplItem::Fn(f) => &f.attrs,
            syn::ImplItem::Type(t) => &t.attrs,
            syn::ImplItem::Macro(m) => &m.attrs,
            _ => &[],
        };
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| item.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if parse_attr_group(attrs, true).kind == CfgKind::Test {
                    return;
                }
                match item {
                    syn::ImplItem::Fn(f) => self.push_violation(
                        line,
                        format!(
                            "Windows-only function `{}` outside .cargo/windows-only",
                            ident_unraw_str(&f.sig.ident)
                        ),
                    ),
                    other => {
                        if let Some(reason) = find_mutable_logic_with(|f| f.visit_impl_item(other)) {
                            self.push_violation(line, reason);
                        }
                    }
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        if let Some(inner) = self.check_inner_attrs(attrs, item.span().start().line) {
            self.active_clauses.extend(inner);
            visit::visit_impl_item(self, item);
        }
        self.active_clauses.truncate(saved);
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        let attrs = trait_item_attrs(item);
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| item.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if parse_attr_group(attrs, true).kind == CfgKind::Test {
                    return;
                }
                match item {
                    syn::TraitItem::Fn(f) if f.default.is_some() => {
                        self.push_violation(line, "Windows-only trait default method body outside .cargo/windows-only");
                    }
                    other => {
                        if let Some(reason) = find_mutable_logic_with(|f| f.visit_trait_item(other)) {
                            self.push_violation(line, reason);
                        }
                    }
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        if let Some(inner) = self.check_inner_attrs(attrs, item.span().start().line) {
            self.active_clauses.extend(inner);
            visit::visit_trait_item(self, item);
        }
        self.active_clauses.truncate(saved);
    }

    fn visit_foreign_item(&mut self, item: &'ast syn::ForeignItem) {
        if let syn::ForeignItem::Verbatim(ts) = item {
            if let Some((attrs, parsed_item)) = parse_verbatim_foreign_item(ts.clone()) {
                let parsed = parse_attr_group(&attrs, false);
                self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
                self.report_parse_errors(&parsed);
                let line = parsed.cfg_line.unwrap_or_else(|| item.span().start().line);
                match self.classify_with_active(&parsed) {
                    CfgKind::Test => return,
                    CfgKind::WindowsOnly if !self.file_is_windows_only => {
                        if let Some(reason) = find_mutable_logic_with(|f| f.visit_foreign_item(&parsed_item)) {
                            self.push_violation(line, reason);
                        }
                        return;
                    }
                    CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
                }
                let saved = self.active_clauses.len();
                self.active_clauses.extend(parsed.clauses);
                visit::visit_foreign_item(self, &parsed_item);
                self.active_clauses.truncate(saved);
            } else {
                self.scan_macro_tokens_for_cfg(ts.clone());
            }
            return;
        }
        let attrs: &[Attribute] = match item {
            syn::ForeignItem::Fn(f) => &f.attrs,
            syn::ForeignItem::Static(s) => &s.attrs,
            syn::ForeignItem::Type(t) => &t.attrs,
            syn::ForeignItem::Macro(m) => &m.attrs,
            _ => &[],
        };
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| item.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_foreign_item(item)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_foreign_item(self, item);
        self.active_clauses.truncate(saved);
    }

    fn visit_generic_param(&mut self, param: &'ast syn::GenericParam) {
        let attrs: &[Attribute] = match param {
            syn::GenericParam::Lifetime(l) => &l.attrs,
            syn::GenericParam::Type(t) => &t.attrs,
            syn::GenericParam::Const(c) => &c.attrs,
        };
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| param.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_generic_param(param)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_generic_param(self, param);
        self.active_clauses.truncate(saved);
    }

    fn visit_fn_arg(&mut self, arg: &'ast syn::FnArg) {
        let attrs: &[Attribute] = match arg {
            syn::FnArg::Receiver(r) => &r.attrs,
            syn::FnArg::Typed(t) => &t.attrs,
        };
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| arg.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_fn_arg(arg)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_fn_arg(self, arg);
        self.active_clauses.truncate(saved);
    }

    fn visit_field(&mut self, field: &'ast syn::Field) {
        let parsed = parse_attr_group(&field.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| field.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_type(&field.ty)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_field(self, field);
        self.active_clauses.truncate(saved);
    }

    fn visit_variant(&mut self, variant: &'ast syn::Variant) {
        let parsed = parse_attr_group(&variant.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| variant.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_variant(variant)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_variant(self, variant);
        self.active_clauses.truncate(saved);
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let attrs = match stmt {
            Stmt::Local(l) => &l.attrs,
            Stmt::Item(_) => {
                visit::visit_stmt(self, stmt);
                return;
            }
            Stmt::Expr(e, _) => expr_attrs(e),
            Stmt::Macro(m) => &m.attrs,
        };
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| stmt.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_stmt(stmt) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        if let Stmt::Expr(e, _) = stmt {
            self.visit_expr_body(e);
        } else {
            visit::visit_stmt(self, stmt);
        }
        self.active_clauses.truncate(saved);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        let attrs = expr_attrs(expr);
        let parsed = parse_attr_group(attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| expr.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_expr(expr) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        self.visit_expr_body(expr);
        self.active_clauses.truncate(saved);
    }

    fn visit_field_value(&mut self, fv: &'ast syn::FieldValue) {
        let parsed = parse_attr_group(&fv.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| fv.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_expr(&fv.expr) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_field_value(self, fv);
        self.active_clauses.truncate(saved);
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        let parsed = parse_attr_group(&arm.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| arm.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if arm.guard.is_some() {
                    self.push_violation(
                        line,
                        "mutable Windows-only logic (conditional `if` branch) outside .cargo/windows-only",
                    );
                } else if let Some(reason) = find_mutable_logic_with(|f| {
                    f.visit_pat(&arm.pat);
                    f.visit_expr(&arm.body);
                }) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_arm(self, arm);
        self.active_clauses.truncate(saved);
    }

    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        let parsed = parse_attr_group(pat_attrs(pat), false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| pat.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_pat(pat)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_pat(self, pat);
        self.active_clauses.truncate(saved);
    }

    fn visit_field_pat(&mut self, fp: &'ast syn::FieldPat) {
        let parsed = parse_attr_group(&fp.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| fp.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_field_pat(fp)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_field_pat(self, fp);
        self.active_clauses.truncate(saved);
    }

    fn visit_bare_fn_arg(&mut self, arg: &'ast syn::BareFnArg) {
        let parsed = parse_attr_group(&arg.attrs, false);
        self.result.cfg_attrs_seen += parsed.cfg_attrs_seen;
        self.report_parse_errors(&parsed);
        let line = parsed.cfg_line.unwrap_or_else(|| arg.span().start().line);
        match self.classify_with_active(&parsed) {
            CfgKind::Test => return,
            CfgKind::WindowsOnly if !self.file_is_windows_only => {
                if let Some(reason) = find_mutable_logic_with(|f| f.visit_bare_fn_arg(arg)) {
                    self.push_violation(line, reason);
                }
                return;
            }
            CfgKind::WindowsOnly | CfgKind::NotCfg | CfgKind::Other => {}
        }
        let saved = self.active_clauses.len();
        self.active_clauses.extend(parsed.clauses);
        visit::visit_bare_fn_arg(self, arg);
        self.active_clauses.truncate(saved);
    }
}

fn pat_attrs(pat: &syn::Pat) -> &[Attribute] {
    match pat {
        syn::Pat::Const(p) => &p.attrs,
        syn::Pat::Ident(p) => &p.attrs,
        syn::Pat::Lit(p) => &p.attrs,
        syn::Pat::Macro(p) => &p.attrs,
        syn::Pat::Or(p) => &p.attrs,
        syn::Pat::Paren(p) => &p.attrs,
        syn::Pat::Path(p) => &p.attrs,
        syn::Pat::Range(p) => &p.attrs,
        syn::Pat::Reference(p) => &p.attrs,
        syn::Pat::Rest(p) => &p.attrs,
        syn::Pat::Slice(p) => &p.attrs,
        syn::Pat::Struct(p) => &p.attrs,
        syn::Pat::Tuple(p) => &p.attrs,
        syn::Pat::TupleStruct(p) => &p.attrs,
        syn::Pat::Type(p) => &p.attrs,
        syn::Pat::Wild(p) => &p.attrs,
        _ => &[],
    }
}

impl HygieneVisitor<'_> {
    fn visit_expr_body(&mut self, expr: &Expr) {
        let attrs = expr_attrs(expr);
        let Some(inner) = self.check_inner_attrs(attrs, expr.span().start().line) else {
            return;
        };
        let saved = self.active_clauses.len();
        self.active_clauses.extend(inner);
        visit::visit_expr(self, expr);
        self.active_clauses.truncate(saved);
    }
}

fn trait_item_attrs(item: &syn::TraitItem) -> &[Attribute] {
    match item {
        syn::TraitItem::Const(c) => &c.attrs,
        syn::TraitItem::Fn(f) => &f.attrs,
        syn::TraitItem::Type(t) => &t.attrs,
        syn::TraitItem::Macro(m) => &m.attrs,
        _ => &[],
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

/// Scans a single Rust source string for mutable Windows-only `#[cfg(...)]` violations.
pub fn scan_source(rel_path: &str, source: &str) -> ScanResult {
    scan_source_inner(rel_path, source, false)
}

fn scan_source_inner(rel_path: &str, source: &str, file_is_windows_only: bool) -> ScanResult {
    let parsed = match syn::parse_file(source) {
        Ok(file) => file,
        Err(err) => {
            let mut result = ScanResult::default();
            result.violations.push(Violation {
                path: rel_path.to_owned(),
                line: err.span().start().line,
                reason: format!("failed to parse Rust source in check-cfg-hygiene: {err}"),
            });
            return result;
        }
    };
    let mut visitor = HygieneVisitor::new(rel_path, file_is_windows_only);
    for pv in crate::rust_gate::check_closed_policy(&parsed, crate::rust_gate::GatePolicy { skip_cfg_test: true }) {
        visitor.push_violation(pv.line, pv.reason);
    }
    visitor.visit_file(&parsed);
    visitor.result
}
