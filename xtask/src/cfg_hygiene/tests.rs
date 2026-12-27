use super::*;

#[test]
fn allows_thin_windows_wiring_extern_blocks_typed_closures_and_test_only_cfg() {
    let src = r#"
#[cfg(windows)]
mod win_impl;
#[cfg(windows)]
use crate::win_impl::helper;
#[cfg(windows)]
extern "C" {
    fn win_ffi_decl(x: i32) -> i32;
}
#[cfg(windows)]
trait WinHook {
    fn on_event(&self);
}

pub struct State {
    #[cfg(windows)]
    pub handle: Arc<dyn Fn() + Send + Sync>,
    #[cfg(windows)]
    count: usize,
}

pub enum Pty {
    #[cfg(windows)]
    Windows { bridge: Vec<u8>, eof: bool },
}

#[cfg(any(unix, windows))]
pub fn compiled_on_both(a: usize, b: usize) -> usize {
    a + b
}

pub fn run(state: &mut State, pty: &Pty) -> Option<usize> {
    #[cfg(windows)]
    let _x: Result<usize, String> = helper(state, move || state.count);

    #[cfg(windows)]
    let _cb = |buf: Vec<u8>| handle(buf);

    #[cfg(windows)]
    let _cb2 = || -> Option<()> { win_fn() };

    #[cfg(windows)]
    let _cb3 = |Foo { x }: Foo| handle(x);

    #[cfg(windows)]
    let _cb4 = |buf: [u8; 4]| handle(buf);

    #[cfg(windows)]
    let _arr = Option::<[u8; 4]>::None;

    #[cfg(windows)]
    let _timeout = 1e-5;

    #[cfg(windows)]
    {
        let mut flag = false;
        *(&mut flag) = true;
        if let Pty::Windows { bridge, .. } = pty
            && let Some(first) = bridge.first()
        {
            let _ = format!("{first}");
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (state, pty);
        None
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    fn test_only_helper(a: usize, b: usize) -> bool {
        if a > b { a + b == 10 } else { false }
    }
}

#[cfg(all(test, windows))]
fn another_test_helper(x: bool) -> bool {
    !x
}
"#;
    let res = scan_source("crates/demo/src/lib.rs", src);
    assert!(res.cfg_attrs_seen >= 10);
    assert!(res.violations.is_empty(), "unexpected violations: {:?}", res.violations);
}

#[test]
fn rejects_windows_functions_methods_impls_inline_mods_trait_defaults_and_inner_cfg() {
    let fn_src = "#[cfg(windows)]\npub(crate) fn win_only() -> bool { true }\n";
    let res = scan_source("crates/demo/src/a.rs", fn_src);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("Windows-only function `win_only`"));

    let method_src =
        "impl Foo {\n    #[cfg(all(not(test), windows))]\n    fn hidden_method(&self) -> bool { true }\n}\n";
    let res = scan_source("crates/demo/src/method.rs", method_src);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("Windows-only function `hidden_method`"));

    let not_unix_fn = "#[cfg(not(unix))]\nasync fn fallback() {}\n";
    let res = scan_source("crates/demo/src/b.rs", not_unix_fn);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("Windows-only function `fallback`"));

    let not_any_unix = "#[cfg(not(any(unix, target_os = \"wasi\")))]\npub fn only_non_unix() {}\n";
    let res = scan_source("crates/demo/src/b2.rs", not_any_unix);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("Windows-only function `only_non_unix`"));

    let target_family_win = "#[cfg(target_family = \"windows\")]\nconst fn win_const() -> u32 { 1 }\n";
    let res = scan_source("crates/demo/src/b3.rs", target_family_win);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("Windows-only function `win_const`"));

    let impl_src = "#[cfg(windows)]\nimpl Foo { fn bar(&self) {} }\n";
    let res = scan_source("crates/demo/src/c.rs", impl_src);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("`impl` block"));

    let trait_default = "#[cfg(windows)]\ntrait WinTrait {\n    fn compute(&self, a: usize) -> usize { a + 1 }\n}\n";
    let res = scan_source("crates/demo/src/trait_default.rs", trait_default);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("default method body"));

    let inline_mod = "#[cfg(target_os = \"windows\")]\nmod inner { fn x() {} }\n";
    let res = scan_source("crates/demo/src/d.rs", inline_mod);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("inline Windows-only module `mod inner"));

    let inner_attr = "#![cfg(windows)]\npub fn f() {}\n";
    let res = scan_source("crates/demo/src/e.rs", inner_attr);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("inner attribute"));
}

#[test]
fn inline_cfg_test_and_macro_rules_do_not_hide_subsequent_windows_items() {
    let inline_test_then_win = r#"
mod tests {
    #![cfg(test)]
    #[cfg(windows)]
    fn ok_in_test(a: usize, b: usize) -> usize { a + b }
}

#[cfg(windows)]
pub fn leaked_after_test_mod(x: usize) -> usize { x + 1 }
"#;
    let res = scan_source("crates/demo/src/inline_test.rs", inline_test_then_win);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("leaked_after_test_mod"));

    let macro_then_win = r#"
#[cfg(windows)]
macro_rules! win_noop {
    () => {};
}

#[cfg(windows)]
pub fn leaked_after_macro(x: usize) -> usize { x + 1 }
"#;
    let res = scan_source("crates/demo/src/macro_then_win.rs", macro_then_win);
    assert!(
        res.violations.iter().any(|v| v.reason.contains("leaked_after_macro")),
        "subsequent Windows item must still be flagged alongside macro_rules!: {:?}",
        res.violations
    );
    assert!(
        res.violations.iter().any(|v| v.reason.contains("macro_rules!")),
        "macro_rules! itself must be rejected by closed policy: {:?}",
        res.violations
    );
}

#[test]
fn rejects_mutable_logic_inside_windows_blocks_bitwise_ops_and_match_guards() {
    let cases = [
        ("fn f(x: bool) {\n    #[cfg(windows)]\n    if x { do_it(); }\n}\n", "conditional `if` branch"),
        (
            "fn f(x: Option<u32>) {\n    #[cfg(not(unix))]\n    match x { Some(_) => {}, None => {} }\n}\n",
            "`match` dispatch",
        ),
        ("fn f(a: u32, b: u32) -> bool {\n    #[cfg(windows)]\n    { a == b }\n}\n", "comparison operator"),
        (
            "fn f() {\n    #[cfg(windows)]\n    let _s = S { a: 1, ..Default::default() };\n}\n",
            "struct literal with a `..base`",
        ),
        (
            "fn f(a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    let n = a + b;\n    n\n}\n",
            "arithmetic/bitwise operator",
        ),
        ("fn f(a: bool, b: bool) -> bool {\n    #[cfg(windows)]\n    { a || b }\n}\n", "boolean logic operator"),
        ("fn f(a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    let flags = a | b;\n    flags\n}\n", "bitwise OR"),
        ("fn f(a: u32, m: u32) -> u32 {\n    #[cfg(windows)]\n    let masked = a & m;\n    masked\n}\n", "bitwise AND"),
        (
            "fn f(flag: bool) -> bool {\n    #[cfg(all(windows, not(feature = \"x\")))]\n    { !flag }\n}\n",
            "boolean negation",
        ),
        ("fn f(a: u32, b: u32) -> bool {\n    #[cfg(windows)]\n    { a < b }\n}\n", "comparison operator `<`"),
        ("fn f(x: i32, y: u32) -> u32 {\n    #[cfg(windows)]\n    let n = x as u32 + y;\n    n\n}\n", "arithmetic"),
        ("fn f(x: i32, m: u32) -> u32 {\n    #[cfg(windows)]\n    let n = x as u32 & m;\n    n\n}\n", "bitwise AND"),
        (
            "fn f(x: i32, limit: usize) {\n    #[cfg(windows)]\n    { let _ = (x as usize) < limit; }\n}\n",
            "comparison operator `<`",
        ),
        ("fn f(n: usize) -> bool {\n    #[cfg(windows)]\n    { MAX_LEN < n }\n}\n", "comparison operator `<`"),
        ("fn f(n: usize) -> bool {\n    #[cfg(windows)]\n    { MAX_LEN > n }\n}\n", "comparison operator `>`"),
        (
            "fn f(x: i32, a: usize) -> bool {\n    #[cfg(windows)]\n    { (x as usize) < (a >> 1) }\n}\n",
            "comparison operator `<`",
        ),
        (
            "fn f(x: i32, a: usize, b: usize) -> (bool, bool) {\n    #[cfg(windows)]\n    { ((x as usize) < a, b > 0) }\n}\n",
            "comparison operator `<`",
        ),
        ("fn f() {\n    #[cfg(windows)]\n    foo(|Foo { x }| bar(x + 1), |y| y);\n}\n", "arithmetic/bitwise operator"),
        ("fn f() -> u32 {\n    #[cfg(windows)]\n    { 0xfe-1 }\n}\n", "subtraction operator"),
        ("fn f() -> usize {\n    #[cfg(windows)]\n    { 1usize-1 }\n}\n", "subtraction operator"),
        ("fn f() -> isize {\n    #[cfg(windows)]\n    { 1isize+1 }\n}\n", "arithmetic/bitwise operator"),
        (
            "fn f(x: Option<u32>) {\n    match x {\n        #[cfg(windows)]\n        Some(n) if n > 0 => drop(n),\n        _ => {}\n    }\n}\n",
            "conditional `if` branch",
        ),
    ];

    for (src, expected) in cases {
        let res = scan_source("crates/demo/src/mixed.rs", src);
        assert_eq!(res.violations.len(), 1, "expected 1 violation for:\n{src}");
        assert!(res.violations[0].reason.contains(expected), "expected `{expected}` in `{}`", res.violations[0].reason);
    }
}

#[test]
fn check_fails_on_synthetic_violation_and_passes_when_allowlisted() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("crates/demo/src")).unwrap();

    std::fs::write(tmp.path().join("src/main.rs"), "#[cfg(unix)]\nfn main() {}\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\npub fn f(x: bool) -> bool { !x }\n")
        .unwrap();
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();

    check(tmp.path()).expect("allowlisted windows-only file must pass");

    std::fs::write(
        tmp.path().join("crates/demo/src/mixed.rs"),
        "#[cfg(windows)]\npub fn hidden_win_logic(x: usize) -> usize { x + 1 }\n",
    )
    .unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("crates/demo/src/mixed.rs:1"), "got: {err}");
    assert!(err.contains("hidden_win_logic"), "got: {err}");
}

#[test]
fn audit8_m16_external_mod_allowlist_any_test_and_for_else_blocks() {
    // 1. `any(...)` is test-only ONLY when every branch is test-only:
    //    `any(all(test, windows), windows)` compiles in Windows production and must be flagged.
    let mixed_any = "#[cfg(any(all(test, windows), windows))]\npub fn sneaky(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", mixed_any);
    assert_eq!(res.violations.len(), 1, "got: {:?}", res.violations);
    assert!(res.violations[0].reason.contains("sneaky"));

    let pure_test_any = "#[cfg(any(test, all(test, windows)))]\nfn ok_test(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", pure_test_any);
    assert!(res.violations.is_empty(), "all-test any() must be allowed: {:?}", res.violations);

    // Stacked `#[cfg(not(test))]` + `#[cfg(any(test, windows))]` and `any(windows, target_os = "freebsd")`
    // compile in Windows production without compiling on Linux CI, so both must be flagged.
    let stacked_bypass = "#[cfg(not(test))]\n#[cfg(any(test, windows))]\npub fn sneaky1(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", stacked_bypass);
    assert_eq!(res.violations.len(), 1, "stacked bypass must be caught: {:?}", res.violations);
    assert!(res.violations[0].reason.contains("sneaky1"));

    let freebsd_any_bypass =
        "#[cfg(any(windows, target_os = \"freebsd\"))]\npub fn sneaky2(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", freebsd_any_bypass);
    assert_eq!(res.violations.len(), 1, "any(windows, freebsd) must be caught: {:?}", res.violations);
    assert!(res.violations[0].reason.contains("sneaky2"));

    let stacked_inner_bypass = "#![cfg(not(test))]\n#![cfg(any(test, windows))]\npub fn inner_sneaky() {}\n";
    let res = scan_source("crates/demo/src/lib.rs", stacked_inner_bypass);
    assert_eq!(res.violations.len(), 1, "stacked inner bypass must be caught: {:?}", res.violations);

    // 2. `for` loops and `else` branches inside Windows-gated blocks must be flagged.
    let for_src = "fn f(items: &[u32]) {\n    #[cfg(windows)]\n    for x in items { drop(x); }\n}\n";
    let res = scan_source("crates/demo/src/lib.rs", for_src);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("`for` loop"));

    let else_src = "fn f(opt: Option<u32>) {\n    #[cfg(windows)]\n    if let Some(x) = opt { drop(x); } else { drop(0u32); }\n}\n";
    let res = scan_source("crates/demo/src/lib.rs", else_src);
    assert_eq!(res.violations.len(), 1);
    assert!(res.violations[0].reason.contains("`else` branch"));

    // 3. External `#[cfg(windows)] mod <name>;` whose target file is NOT in `.cargo/windows-only` must fail `check()`.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("crates/demo/src")).unwrap();

    std::fs::write(tmp.path().join("src/main.rs"), "#[cfg(unix)]\nfn main() {}\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\npub fn ok() {}\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/lib.rs"), "#[cfg(windows)]\nmod unallowlisted_win;\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/unallowlisted_win.rs"), "pub fn secret(x: u32) -> u32 { x + 1 }\n")
        .unwrap();
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();

    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("unallowlisted_win"), "must reject external mod not in .cargo/windows-only: {err}");

    // Allowlisting the resolved module file makes `check()` pass.
    std::fs::write(
        tmp.path().join(".cargo/windows-only"),
        "crates/demo/src/win.rs\ncrates/demo/src/unallowlisted_win.rs\n",
    )
    .unwrap();
    check(tmp.path()).expect("allowlisted external Windows mod must pass");

    // 4. PR #143 review #5, #6, #7:
    // - `target_env = "msvc"` and `any(windows, target_arch = "wasm32")` must be flagged.
    let msvc_bypass = "#[cfg(target_env = \"msvc\")]\npub fn msvc_only(x: usize) -> usize { x + 1 }\n";
    assert_eq!(scan_source("crates/demo/src/lib.rs", msvc_bypass).violations.len(), 1);
    let wasm_any_bypass =
        "#[cfg(any(windows, target_arch = \"wasm32\"))]\npub fn win_or_wasm(x: usize) -> usize { x + 1 }\n";
    assert_eq!(scan_source("crates/demo/src/lib.rs", wasm_any_bypass).violations.len(), 1);
    // - `#[cfg(windows)] const` / `static` with mutable initializer logic must be flagged (plain constants allowed).
    let const_fn_ptr =
        "#[cfg(windows)]\npub const WIN_OP: fn(usize) -> usize = |x| if x > 10 { x + 1 } else { x * 2 };\n";
    assert_eq!(scan_source("crates/demo/src/lib.rs", const_fn_ptr).violations.len(), 1);
    let plain_const = "#[cfg(windows)]\npub const WIN_PLAIN: usize = 42;\n";
    assert!(scan_source("crates/demo/src/lib.rs", plain_const).violations.is_empty());

    // - `#[cfg_attr(windows, path = "win_secret.rs")] mod platform;` must require allowlisting `win_secret.rs`.
    std::fs::write(
        tmp.path().join("crates/demo/src/lib.rs"),
        "#[cfg_attr(windows, path = \"win_secret.rs\")]\n#[cfg_attr(unix, path = \"unix_impl.rs\")]\nmod platform;\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win_secret.rs"), "pub fn s(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/unix_impl.rs"), "pub fn s(x: u32) -> u32 { x }\n").unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("win_secret.rs"), "cfg_attr windows path must require allowlist: {err}");

    // - Un-allowlisted submodule `mod child;` inside an allowlisted `.cargo/windows-only` file must fail `check()`.
    std::fs::write(tmp.path().join("crates/demo/src/lib.rs"), "#[cfg(windows)]\nmod win;\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\nmod child;\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("crates/demo/src/win")).unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win/child.rs"), "pub fn c(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("win/child.rs"), "submodule of allowlisted file must also be allowlisted: {err}");

    // - Inline `mod sub { #[cfg(windows)] mod nested; }` must resolve to `crates/demo/src/sub/nested.rs`.
    std::fs::write(tmp.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\npub fn ok() {}\n").unwrap();
    std::fs::create_dir_all(tmp.path().join("crates/demo/src/sub")).unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/sub/nested.rs"), "pub fn n(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/lib.rs"), "mod sub {\n    #[cfg(windows)]\n    mod nested;\n}\n")
        .unwrap();
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("sub/nested.rs"), "inline mod scope must resolve sub/nested.rs: {err}");
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\ncrates/demo/src/sub/nested.rs\n")
        .unwrap();
    check(tmp.path()).expect("allowlisted inline-scoped nested Windows mod must pass");
}

#[test]
fn audit10_cfg_attr_struct_lit_constructor_include_and_labeled_test_block() {
    // 1. Audit-10 #4: `#[cfg_attr(not(windows), cfg(any()))]` (outer, inner, nested, and external
    //    `mod`) is semantically equivalent to `#[cfg(windows)]` and must be enforced identically.
    let cfg_attr_fn = "#[cfg_attr(not(windows), cfg(any()))]\npub fn hidden(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", cfg_attr_fn);
    assert_eq!(res.violations.len(), 1, "outer cfg_attr(not(windows), cfg(any())) must fail: {:?}", res.violations);
    assert!(res.violations[0].reason.contains("hidden"));

    let nested_cfg_attr =
        "#[cfg_attr(not(windows), cfg_attr(unix, cfg(any())))]\npub fn nested_hidden(x: usize) -> usize { x + 1 }\n";
    let res = scan_source("crates/demo/src/lib.rs", nested_cfg_attr);
    assert_eq!(res.violations.len(), 1, "nested cfg_attr must fail: {:?}", res.violations);
    assert!(res.violations[0].reason.contains("nested_hidden"));

    let inner_cfg_attr = "#![cfg_attr(not(windows), cfg(any()))]\npub fn inner_hidden() {}\n";
    let res = scan_source("crates/demo/src/lib.rs", inner_cfg_attr);
    assert_eq!(res.violations.len(), 1, "inner #![cfg_attr(..., cfg(any()))] must fail: {:?}", res.violations);

    // Non-Windows-only cfg_attr (e.g. `#[cfg_attr(test, cfg(any()))]` — disabled in tests, active on Linux+Windows)
    // must NOT false-positive.
    let benign_cfg_attr = "#[cfg_attr(test, cfg(any()))]\npub fn non_test_fn(x: usize) -> usize { x + 1 }\n";
    assert!(scan_source("crates/demo/src/lib.rs", benign_cfg_attr).violations.is_empty());

    // `#[cfg_attr(not(windows), cfg(any()))] mod unallowlisted;` must require allowlisting in `.cargo/windows-only`.
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp.path().join("crates/demo/src")).unwrap();
    std::fs::write(tmp.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\npub fn ok() {}\n").unwrap();
    std::fs::write(tmp.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    std::fs::write(
        tmp.path().join("crates/demo/src/lib.rs"),
        "#[cfg_attr(not(windows), cfg(any()))]\nmod hidden_mod;\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/hidden_mod.rs"), "pub fn f(x: u32) -> u32 { x + 1 }\n").unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("hidden_mod"), "cfg_attr Windows external mod must require allowlist: {err}");

    // Stacked `#[cfg(windows)] #[cfg_attr(windows, path = "win_secret.rs")] mod win;` and nested
    // `#[cfg_attr(all(), cfg_attr(windows, path = "win_secret.rs"))] mod backend;` must validate `win_secret.rs`.
    std::fs::write(tmp.path().join("crates/demo/src/win_secret.rs"), "pub fn s(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(
        tmp.path().join("crates/demo/src/lib.rs"),
        "#[cfg(windows)]\n#[cfg_attr(windows, path = \"win_secret.rs\")]\nmod win;\n",
    )
    .unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("win_secret.rs"), "cfg(windows)+cfg_attr(windows, path) must validate target: {err}");

    std::fs::write(
        tmp.path().join("crates/demo/src/lib.rs"),
        "#[cfg_attr(all(), cfg_attr(windows, path = \"win_secret.rs\"))]\nmod backend;\n",
    )
    .unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(err.contains("win_secret.rs"), "nested cfg_attr path must validate target: {err}");

    // `Tri::Unknown` `cfg_attr(feature = ..., path = "allowlisted")` must NOT suppress validating
    // the default module (`unlisted_win_secret.rs`) compiled when that feature is off!
    std::fs::write(
        tmp.path().join("crates/demo/src/lib.rs"),
        "#[cfg(windows)]\n#[cfg_attr(feature = \"never_enabled\", path = \"win.rs\")]\nmod unlisted_win_secret;\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/unlisted_win_secret.rs"), "pub fn s(x: u32) -> u32 { x + 1 }\n")
        .unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(
        err.contains("unlisted_win_secret"),
        "Tri::Unknown cfg_attr path must NOT suppress default fallback mod check: {err}"
    );

    // Inside an allowlisted `.cargo/windows-only` file, `#[cfg_attr(all(), path = "unlisted_child.rs")]`
    // must STILL validate `unlisted_child.rs`!
    std::fs::write(tmp.path().join("crates/demo/src/lib.rs"), "#[cfg(windows)]\nmod win;\n").unwrap();
    std::fs::write(
        tmp.path().join("crates/demo/src/win.rs"),
        "#![cfg(windows)]\n#[cfg_attr(all(), path = \"unlisted_child.rs\")]\nmod child;\n",
    )
    .unwrap();
    std::fs::write(tmp.path().join("crates/demo/src/unlisted_child.rs"), "pub fn c(x: u32) -> u32 { x + 1 }\n")
        .unwrap();
    let err = check(tmp.path()).unwrap_err();
    assert!(
        err.contains("crates/demo/src/unlisted_child.rs"),
        "cfg_attr(all(), path = ...) inside non-mod.rs file must resolve against file_dir: {err}"
    );

    // 2. Audit-10 #5a: struct-literal fields & tuple-variant constructors with `#[cfg(windows)]`
    //    must NOT be exempted as struct field declarations or enum variant declarations — even when
    //    contextual keyword `union` is used as a local variable or function name earlier!
    let union_var_bypass = concat!(
        "fn f(union: u32) -> Pair {\n",
        "    (union, Pair {\n",
        "        #[cfg(windows)]\n",
        "        val: if union > 0 { 1 } else { 2 },\n",
        "    }).1\n",
        "}\n",
    );
    let res = scan_source("crates/demo/src/lib.rs", union_var_bypass);
    assert_eq!(res.violations.len(), 1, "contextual `union` var must not exempt struct literal: {:?}", res.violations);

    let union_as_bypass = concat!(
        "fn f(union: u32) -> Pair {\n",
        "    let _ = { union as usize };\n",
        "    Pair {\n",
        "        #[cfg(windows)]\n",
        "        val: if union > 0 { 1 } else { 2 },\n",
        "    }\n",
        "}\n",
    );
    let res = scan_source("crates/demo/src/lib.rs", union_as_bypass);
    assert_eq!(res.violations.len(), 1, "`union as ...` must not exempt struct literal: {:?}", res.violations);
    let struct_lit = "fn f(a: u32, b: u32) -> S {\n    S {\n        #[cfg(windows)]\n        value: if a > b { a + 1 } else { b },\n    }\n}\n";
    let res = scan_source("crates/demo/src/lib.rs", struct_lit);
    assert_eq!(res.violations.len(), 1, "struct literal field logic must be rejected: {:?}", res.violations);

    let tuple_ctor = "fn f(a: u32, b: u32) -> Option<u32> {\n    #[cfg(windows)]\n    return Some(if a > b { a + 1 } else { b });\n    #[cfg(not(windows))]\n    None\n}\n";
    let res = scan_source("crates/demo/src/lib.rs", tuple_ctor);
    assert_eq!(res.violations.len(), 1, "tuple constructor expression must be rejected: {:?}", res.violations);

    let bare_tuple_ctor =
        "fn f(a: u32, b: u32) -> Option<u32> {\n    #[cfg(windows)]\n    Some(if a > b { a + 1 } else { b })\n}\n";
    let res = scan_source("crates/demo/src/lib.rs", bare_tuple_ctor);
    assert_eq!(res.violations.len(), 1, "bare Some(...) expression must be rejected: {:?}", res.violations);

    // Genuine `struct`, `union`, `enum` variant, and struct-variant field declarations remain allowed!
    let real_defs = concat!(
        "pub struct RealStruct {\n",
        "    #[cfg(windows)]\n",
        "    pub field: u32,\n",
        "}\n",
        "pub union RealUnion {\n",
        "    #[cfg(windows)]\n",
        "    pub raw: u32,\n",
        "    pub other: u32,\n",
        "}\n",
        "pub enum RealEnum {\n",
        "    #[cfg(windows)]\n",
        "    TupleVar(u32),\n",
        "    StructVar {\n",
        "        #[cfg(windows)]\n",
        "        inner: u32,\n",
        "    },\n",
        "}\n",
    );
    let res = scan_source("crates/demo/src/lib.rs", real_defs);
    assert!(res.violations.is_empty(), "real struct/union/enum declarations must pass: {:?}", res.violations);

    // 3. Audit-10 #5b: `#[cfg(windows)] include!(...)` and `core::include!(...)` must be rejected.
    let inc_src = "#[cfg(windows)]\ninclude!(\"win_secret.rs\");\n";
    let res = scan_source("crates/demo/src/lib.rs", inc_src);
    assert!(!res.violations.is_empty(), "include! must be rejected: {:?}", res.violations);
    assert!(res.violations.iter().any(|v| v.reason.contains("include!")), "reason: {:?}", res.violations);

    let qual_inc = "#[cfg(windows)]\ncore::include!(\"win_secret.rs\");\n";
    let res = scan_source("crates/demo/src/lib.rs", qual_inc);
    assert!(!res.violations.is_empty(), "core::include! must be rejected: {:?}", res.violations);

    // 4. Audit-10 #5c: labeled `#[cfg(test)] 'blk: { ... }` must skip ONLY the labeled block and
    //    NOT swallow a following `#[cfg(windows)]` violation.
    let labeled_test = concat!(
        "fn f(x: u32) {\n",
        "    #[cfg(test)]\n",
        "    'blk: { let _ = x; }\n",
        "    #[cfg(windows)]\n",
        "    if x > 0 { drop(x); }\n",
        "}\n",
    );
    let res = scan_source("crates/demo/src/lib.rs", labeled_test);
    assert_eq!(
        res.violations.len(),
        1,
        "labeled #[cfg(test)] block must not mask next cfg(windows): {:?}",
        res.violations
    );

    // 5. Pit-of-success `syn` AST regression suite (PR #145 Review #4):
    // (a) Rust 1.88+ `cfg(false)` / `cfg(true)` boolean predicates:
    for cfg_bool_bypass in [
        "#[cfg_attr(not(windows), cfg(false))]\npub fn hidden_win_fn(x: usize) -> usize { x + 1 }\n",
        "#![cfg_attr(not(windows), cfg(false))]\npub fn hidden_inner_win_fn(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, false))]\npub fn hidden_any_false(x: usize) -> usize { x + 1 }\n",
        "#[cfg(not(all(unix, true)))]\npub fn hidden_not_all_true(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", cfg_bool_bypass);
        assert_eq!(r.violations.len(), 1, "cfg(true/false) bypass must be rejected:\n{cfg_bool_bypass}");
        assert!(
            !r.violations[0].reason.contains("malformed"),
            "cfg(true/false) must parse cleanly, not as malformed: {:?}",
            r.violations
        );
    }
    for cfg_bool_ok in [
        "#[cfg(false)]\npub fn disabled(x: usize) -> usize { x + 1 }\n",
        "#[cfg(true)]\npub fn enabled(x: usize) -> usize { x + 1 }\n",
        "#[cfg_attr(false, allow(dead_code))]\npub fn attr_false(x: usize) -> usize { x + 1 }\n",
        "fn f(x: usize) {\n    #[cfg(windows)]\n    {\n        #[cfg(false)]\n        if x > 0 { drop(x); }\n    }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", cfg_bool_ok);
        assert!(r.violations.is_empty(), "valid cfg(true/false) must not false-positive: {:?}", r.violations);
    }
    // (b) Inline `const { ... }` blocks and nested `const` items:
    for const_bypass in [
        "fn f() -> u32 {\n    #[cfg(windows)]\n    const { if 1 > 0 { 1 + 2 } else { 3 } }\n}\n",
        "fn g(a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    {\n        const { () }\n        {\n            let mut x = a;\n            if x > b { x += 1; }\n            x\n        }\n    }\n}\n",
        "fn h(x: usize) -> usize {\n    #[cfg(windows)]\n    {\n        const WIN_OP: fn(usize) -> usize = |n| if n > 0 { n + 1 } else { 0 };\n        WIN_OP(x)\n    }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", const_bypass);
        assert_eq!(r.violations.len(), 1, "const block/item bypass must be rejected:\n{const_bypass}");
    }
    // (c) `#[cfg(test)]` on `unsafe { ... }`, `async { ... }`, `const { ... }`, or braced macro
    //     invocations (`thread_local! { ... }`) must NEVER swallow following `#[cfg(windows)]` code:
    for test_skip_case in [
        "#[cfg(test)]\nthread_local! {\n    static X: u32 = 0;\n}\n#[cfg(windows)]\npub fn hidden_win_logic(x: usize) -> usize { x + 1 }\n",
        "fn f(x: u32) {\n    #[cfg(test)]\n    unsafe { let _ = x; }\n    #[cfg(windows)]\n    if x > 0 { drop(x); }\n}\n",
        "fn f(x: u32) {\n    #[cfg(test)]\n    const { let _ = 1; }\n    #[cfg(windows)]\n    if x > 0 { drop(x); }\n}\n",
        "fn f(x: u32) {\n    #[cfg(test)]\n    let _ = async move { let _ = x; };\n    #[cfg(windows)]\n    if x > 0 { drop(x); }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", test_skip_case);
        assert_eq!(
            r.violations.len(),
            1,
            "#[cfg(test)] construct must not swallow next cfg(windows):\n{test_skip_case}"
        );
    }
    // (d) Enum discriminant struct literal, const-generic default, and macro token poisoning:
    for type_def_bypass in [
        "#[repr(u32)]\nenum E {\n    A = S {\n        #[cfg(windows)]\n        val: if 1 > 0 { 1 + 2 } else { 3 },\n    }.val,\n}\n",
        "struct S<const N: usize = S2 { #[cfg(windows)] val: if 1 > 0 { 1 + 2 } else { 3 } }.val>;\n",
        "fn f(a: u32, b: u32) -> Pair {\n    let (_, p) = (stringify!(struct X), Pair {\n        #[cfg(windows)]\n        val: if a > b { a + 1 } else { b },\n    });\n    p\n}\n",
        "fn g(a: u32, b: u32) -> Option<u32> {\n    let (_, r) = (stringify!(enum X), {\n        #[cfg(windows)]\n        Some(if a > b { a + 1 } else { b })\n    });\n    r\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", type_def_bypass);
        assert_eq!(r.violations.len(), 1, "type-def confusion bypass must be rejected:\n{type_def_bypass}");
    }
    // (e) Lifetime-annotated return/cast types (`impl Send + 'static + Sync`, `&'static (dyn Send + Sync)`) must NOT false-positive:
    let lifetime_types = concat!(
        "fn f() {\n",
        "    #[cfg(windows)]\n",
        "    let _cb = || -> impl Send + 'static + Sync { win_fn() };\n",
        "    #[cfg(windows)]\n",
        "    let _cb2 = || -> &'static (dyn Send + Sync) { win_fn() };\n",
        "}\n",
    );
    let r = scan_source("crates/demo/src/lib.rs", lifetime_types);
    assert!(r.violations.is_empty(), "lifetime-annotated types must pass: {:?}", r.violations);

    // 6. Pit-of-success verifier regression suite (Findings 4–7):
    // (a) Inner `#![cfg(windows)]` inside `impl` methods and `trait` default methods:
    for inner_method_bypass in [
        "struct Foo;\nimpl Foo {\n    fn sneaky(x: usize) -> usize {\n        #![cfg(windows)]\n        x + 1\n    }\n}\n",
        "trait Bar {\n    fn sneaky(x: usize) -> usize {\n        #![cfg(windows)]\n        x + 1\n    }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", inner_method_bypass);
        assert_eq!(r.violations.len(), 1, "inner #![cfg(windows)] in method must be rejected:\n{inner_method_bypass}");
    }
    // (b) `#[cfg(windows)]` on `Struct`/`Union`/`Enum`/`Trait`/`Type`/`Field` with const-generic
    //     defaults, `Type::Array` lengths, or `TraitItem::Macro(include!)`:
    for decl_logic_bypass in [
        "#[cfg(windows)]\nstruct S<const N: usize = { if 1 > 0 { 1 + 2 } else { 3 } }>;\n",
        "#[cfg(windows)]\nstruct Buf([u8; if 1 > 0 { 1 + 2 } else { 3 }]);\n",
        "#[cfg(windows)]\ntype WinBuf = [u8; if 1 > 0 { 1 + 2 } else { 3 }];\n",
        "#[cfg(windows)]\ntrait WinTrait {\n    include!(\"win_secret.rs\");\n}\n",
        "#[cfg(windows)]\ntrait WinTrait2<const N: usize = { if 1 > 0 { 1 + 2 } else { 3 } }> {}\n",
        "struct S {\n    #[cfg(windows)]\n    buf: [u8; if 1 > 0 { 1 + 2 } else { 3 }],\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", decl_logic_bypass);
        assert!(!r.violations.is_empty(), "decl-level mutable logic must be rejected:\n{decl_logic_bypass}");
    }
    // (c) External `mod` inside `#[cfg(windows)] { ... }` block:
    let block_ext_mod =
        "fn f() {\n    #[cfg(windows)]\n    {\n        #[path = \"win_secret.rs\"]\n        mod secret;\n    }\n}\n";
    let r = scan_source("crates/demo/src/lib.rs", block_ext_mod);
    assert_eq!(r.violations.len(), 1, "external mod in cfg(windows) block must be rejected: {:?}", r.violations);

    // (d) Inline `#[cfg(windows)] mod sub { mod unlisted; }` inside an allowlisted `.cargo/windows-only` file:
    let tmp2 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp2.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp2.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp2.path().join("crates/demo/src/win/sub")).unwrap();
    std::fs::write(tmp2.path().join("src/main.rs"), "fn main() {}\n").unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/lib.rs"), "#[cfg(windows)]\nmod win;\n").unwrap();
    std::fs::write(
        tmp2.path().join("crates/demo/src/win.rs"),
        "#![cfg(windows)]\n#[cfg(windows)]\nmod sub {\n    mod unlisted;\n}\n",
    )
    .unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/win/sub/unlisted.rs"), "pub fn f(x: u32) -> u32 { x + 1 }\n")
        .unwrap();
    std::fs::write(tmp2.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    let err = check(tmp2.path()).unwrap_err();
    assert!(err.contains("win/sub/unlisted.rs"), "nested mod inside allowlisted file must fail: {err}");

    // (e) Inherited enclosing `#[cfg(...)]` clauses into nested scopes:
    for inherited_bypass in [
        "#[cfg(not(test))]\nmod prod {\n    #[cfg(any(test, windows))]\n    pub fn sneaky(x: usize) -> usize { x + 1 }\n}\n",
        "#![cfg(not(test))]\n#[cfg(any(test, windows))]\npub fn sneaky(x: usize) -> usize { x + 1 }\n",
        "#[cfg(not(test))]\nimpl Foo {\n    #[cfg(any(test, windows))]\n    pub fn sneaky(x: usize) -> usize { x + 1 }\n}\n",
        "#[cfg(any(test, windows))]\nmod m {\n    #![cfg(not(test))]\n    pub fn sneaky(x: usize) -> usize { x + 1 }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", inherited_bypass);
        assert_eq!(r.violations.len(), 1, "inherited cfg bypass must be rejected:\n{inherited_bypass}");
    }
    // Enclosing `#[cfg(unix)]` makes nested `#[cfg(windows)]` dead on all platforms (not Windows-only):
    let unix_then_win =
        "#[cfg(unix)]\nmod u {\n    #[cfg(windows)]\n    pub fn unreachable(x: usize) -> usize { x + 1 }\n}\n";
    assert!(scan_source("crates/demo/src/lib.rs", unix_then_win).violations.is_empty());

    // 7. PR #145 Round-2 adversarial regression suite (B1, H4–H9, M8, M9, L4):
    // B1: `#[cfg_attr(not(windows), path = "unix_impl.rs")] mod win_secret;` compiles `win_secret.rs`
    //     exclusively on Windows prod and MUST require allowlisting `win_secret.rs`:
    std::fs::write(tmp2.path().join("src/main.rs"), "#[cfg(unix)]\nfn main() {}\n").unwrap();
    std::fs::write(
        tmp2.path().join("crates/demo/src/lib.rs"),
        "#[cfg_attr(not(windows), path = \"unix_impl.rs\")]\nmod win_secret;\n",
    )
    .unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/unix_impl.rs"), "pub fn f() {}\n").unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/win_secret.rs"), "pub fn f(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(tmp2.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    let err = check(tmp2.path()).unwrap_err();
    assert!(err.contains("crates/demo/src/win_secret.rs"), "B1 default cfg_attr target must be checked: {err}");

    // H4, H5, M9 & L4: non-`mod.rs` `#[path]`, inline `#[path = "evil"] mod`, `./` & `../` lexical
    // normalization, and `#[cfg(unix)] mod` inside `.cargo/windows-only`:
    std::fs::create_dir_all(tmp2.path().join("crates/demo/src/evil")).unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/evil/windows.rs"), "pub fn f(x: u32) -> u32 { x + 1 }\n").unwrap();
    std::fs::write(
        tmp2.path().join("crates/demo/src/lib.rs"),
        "#[path = \"evil\"]\nmod win {\n    #[cfg(windows)]\n    mod windows;\n}\n",
    )
    .unwrap();
    std::fs::create_dir_all(tmp2.path().join("crates/demo/src/win")).unwrap();
    std::fs::write(tmp2.path().join("crates/demo/src/win/windows.rs"), "#![cfg(windows)]\npub fn ok() {}\n").unwrap();
    std::fs::write(tmp2.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\ncrates/demo/src/win/windows.rs\n")
        .unwrap();
    let err = check(tmp2.path()).unwrap_err();
    assert!(err.contains("crates/demo/src/evil/windows.rs"), "H5 inline mod #[path] must resolve evil/: {err}");

    // Allowlisted relative `./` and `../` paths + `#[cfg(unix)] mod` inside `.cargo/windows-only` must pass:
    let tmp3 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp3.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp3.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp3.path().join("crates/demo/src")).unwrap();
    std::fs::write(tmp3.path().join("src/main.rs"), "#[cfg(unix)]\nfn main() {}\n").unwrap();
    std::fs::write(
        tmp3.path().join("crates/demo/src/lib.rs"),
        "mod sub {\n    #[cfg(windows)]\n    #[path = \".././win.rs\"]\n    mod w;\n}\n",
    )
    .unwrap();
    std::fs::write(tmp3.path().join("crates/demo/src/win.rs"), "#![cfg(windows)]\n#[cfg(unix)]\nmod unix_impl;\n")
        .unwrap();
    std::fs::write(tmp3.path().join(".cargo/windows-only"), "crates/demo/src/win.rs\n").unwrap();
    check(tmp3.path()).expect("M9 normalized .././ path and L4 #[cfg(unix)] mod in windows-only file must pass");

    // H6: `#[cfg_attr(not(windows), test)]` and `::core::prelude::v1::test`:
    for cfg_attr_test in [
        "#[cfg_attr(not(windows), test)]\npub fn sneaky(x: usize) -> usize { x + 1 }\n",
        "#[cfg_attr(unix, ::core::prelude::v1::test)]\npub fn sneaky2(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", cfg_attr_test);
        assert_eq!(r.violations.len(), 1, "H6 cfg_attr(..., test) bypass must fail:\n{cfg_attr_test}");
    }

    // H7: Raw identifiers (`r#cfg`, `r#windows`, `r#not`, `r#cfg_attr`, `r#include`, `r#path`):
    for raw_bypass in [
        "#[r#cfg(windows)]\npub fn a(x: usize) -> usize { x + 1 }\n",
        "#[cfg(r#windows)]\npub fn b(x: usize) -> usize { x + 1 }\n",
        "#[cfg(r#not(r#unix))]\npub fn c(x: usize) -> usize { x + 1 }\n",
        "#[cfg(r#target_os = \"windows\")]\npub fn d(x: usize) -> usize { x + 1 }\n",
        "#[r#cfg_attr(r#not(r#windows), r#cfg(r#any()))]\npub fn e(x: usize) -> usize { x + 1 }\n",
        "#[cfg(windows)]\nr#include!(\"win_secret.rs\");\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", raw_bypass);
        assert!(!r.violations.is_empty(), "H7 raw ident bypass must fail:\n{raw_bypass}");
    }

    // H8: Exact CI target constants & Boolean contradiction solver:
    for sat_bypass in [
        "#[cfg(target_vendor = \"pc\")]\npub fn a(x: usize) -> usize { x + 1 }\n",
        "#[cfg(not(target_vendor = \"unknown\"))]\npub fn b(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_vendor = \"apple\"))]\npub fn c(x: usize) -> usize { x + 1 }\n",
        "#[cfg(not(target_env = \"gnu\"))]\npub fn d(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_env = \"musl\"))]\npub fn e(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, doctest))]\npub fn f(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_endian = \"big\"))]\npub fn g(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_pointer_width = \"32\"))]\npub fn h(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, all(feature = \"x\", not(feature = \"x\"))))]\npub fn i(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", sat_bypass);
        assert_eq!(r.violations.len(), 1, "H8 target/SAT bypass must fail:\n{sat_bypass}");
    }

    // H9: Macro opacity (`macro_rules!`, `vec!`, `matches!`):
    for macro_bypass in [
        "macro_rules! hide_win {\n    () => {\n        #[cfg(windows)]\n        pub fn secret(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n    };\n}\nhide_win!();\n",
        "macro_rules! hide_meta {\n    ($f:ident) => {\n        #[cfg(windows)]\n        pub fn $f(x: usize) -> usize { x + 1 }\n    };\n}\n",
        "#[cfg(windows)]\nmacro_rules! win_logic { ($x:expr) => { if $x > 0 { $x + 1 } else { 0 } }; }\n",
        "pub fn f(a: usize, b: usize) -> Vec<usize> {\n    #[cfg(windows)]\n    { return vec![if a > b { a + 1 } else { b }]; }\n    #[cfg(not(windows))]\n    { Vec::new() }\n}\n",
        "pub fn g(x: Option<usize>) -> bool {\n    #[cfg(windows)]\n    { return matches!(x, Some(n) if n > 0); }\n    #[cfg(not(windows))]\n    { false }\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", macro_bypass);
        assert!(!r.violations.is_empty(), "H9 macro bypass must fail:\n{macro_bypass}");
    }

    // M8 & L4: `GenericParam`, `FnArg`, `ForeignMod`/`ForeignItem`, `Trait` supertraits/bounds,
    // `Closure`/`Cast` types, fail-closed malformed `#[cfg]`, and nested `#[cfg(test)]` exemption:
    for ast_gap in [
        "pub struct GenS<#[cfg(windows)] const N: usize = { if 1 > 0 { 1 + 2 } else { 3 } }>;\n",
        "#[cfg(windows)]\npub trait WinTr: Tr<{ if 1 > 0 { 1 + 2 } else { 3 } }> {}\n",
        "#[cfg(windows)]\npub trait WinTr2 { type Out: Tr<{ if 1 > 0 { 1 + 2 } else { 3 } }>; }\n",
        "pub fn fn_arg_cfg(#[cfg(windows)] _x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]) {}\n",
        "#[cfg(windows)]\nunsafe extern \"C\" { fn f(x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]); }\n",
        "unsafe extern \"C\" { #[cfg(windows)] fn f(x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]); }\n",
        "fn f() {\n    #[cfg(windows)]\n    let _c = |x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]| x;\n}\n",
        "fn f(p: *const u8) {\n    #[cfg(windows)]\n    let _p = p as *const [u8; if 1 > 0 { 1 + 2 } else { 3 }];\n}\n",
        "#[cfg(windows, unix)]\npub fn malformed_cfg() {}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", ast_gap);
        assert_eq!(r.violations.len(), 1, "M8/L4 AST/parse gap must fail:\n{ast_gap}");
    }
    let nested_test_in_win =
        "fn f(x: usize) {\n    #[cfg(windows)]\n    {\n        #[cfg(test)]\n        if x > 0 { drop(x); }\n    }\n}\n";
    assert!(scan_source("crates/demo/src/lib.rs", nested_test_in_win).violations.is_empty());

    // 8. Re-verification regression suite (Defects 1–8):
    // Defect 1: Inline `mod` with `#[cfg_attr(..., path = "...")]` must propagate path-selection clauses to child `mod leaf;`:
    let tmp4 = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp4.path().join(".cargo")).unwrap();
    std::fs::create_dir_all(tmp4.path().join("src")).unwrap();
    std::fs::create_dir_all(tmp4.path().join("crates/demo/src/win_dir")).unwrap();
    std::fs::create_dir_all(tmp4.path().join("crates/demo/src/unix_dir")).unwrap();
    std::fs::write(tmp4.path().join("src/main.rs"), "#[cfg(unix)]\nfn main() {}\n").unwrap();
    std::fs::write(
        tmp4.path().join("crates/demo/src/lib.rs"),
        "#[cfg_attr(not(windows), path = \"unix_dir\")]\nmod win_dir {\n    mod leaf;\n}\n",
    )
    .unwrap();
    std::fs::write(tmp4.path().join("crates/demo/src/unix_dir/leaf.rs"), "pub fn ok() {}\n").unwrap();
    std::fs::write(tmp4.path().join("crates/demo/src/win_dir/leaf.rs"), "pub fn bad(x: u32) -> u32 { x + 1 }\n")
        .unwrap();
    std::fs::write(tmp4.path().join("crates/demo/src/other_win.rs"), "#![cfg(windows)]\n").unwrap();
    std::fs::write(tmp4.path().join(".cargo/windows-only"), "crates/demo/src/other_win.rs\n").unwrap();
    let err = check(tmp4.path()).unwrap_err();
    assert!(err.contains("crates/demo/src/win_dir/leaf.rs"), "inline mod cfg_attr path leaf must fail: {err}");

    // Defect 3, 4, 5, 6a, 6b, 7:
    for r2_reverify_bypass in [
        "#[cfg(any(windows, linux))]\npub fn bare_linux(x: usize) -> usize { x + 1 }\n",
        concat!(
            "#[cfg(any(windows, all(feature = \"f0\", not(feature = \"f0\"), ",
            "feature = \"f1\", feature = \"f2\", feature = \"f3\", feature = \"f4\", ",
            "feature = \"f5\", feature = \"f6\", feature = \"f7\", feature = \"f8\", ",
            "feature = \"f9\", feature = \"f10\", feature = \"f11\", feature = \"f12\", ",
            "feature = \"f13\", feature = \"f14\", feature = \"f15\", feature = \"f16\", feature = \"f17\")))]\n",
            "pub fn atom_overflow(x: usize) -> usize { x + 1 }\n",
        ),
        "#[cfg(windows)]\nmacro_rules! m_sub { ($a:expr, $b:expr) => { $a - $b }; }\n",
        "#[cfg(windows)]\nmacro_rules! m_eq { ($a:expr, $b:expr) => { $a == $b }; }\n",
        "#[cfg(windows)]\nmacro_rules! m_ne { ($a:expr, $b:expr) => { $a != $b }; }\n",
        "#[cfg(windows)]\nmacro_rules! m_not { ($x:expr) => { !$x }; }\n",
        "#[cfg(windows)]\nmacro_rules! m_and { ($a:expr, $b:expr) => { $a && $b }; }\n",
        "#[cfg(windows)]\nmacro_rules! m_or { ($a:expr, $b:expr) => { $a | $b }; }\n",
        "macro_rules! sneaky_inherit {\n    ($f:ident) => {\n        #[cfg(not(test))]\n        mod inner {\n            #[cfg(any(test, windows))]\n            pub fn $f(x: usize) -> usize { x + 1 }\n        }\n    };\n}\n",
        "macro_rules! wire_win {\n    ($m:ident) => {\n        #[cfg_attr(not(windows), path = \"unix_impl.rs\")]\n        mod $m;\n    };\n}\n",
        "#[cfg_attr(not(windows), tokio::test(flavor = \"current_thread\"))]\npub fn sneaky_tokio(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r2_reverify_bypass);
        assert!(!r.violations.is_empty(), "re-verify bypass must be rejected:\n{r2_reverify_bypass}");
    }

    // Defect 6c & 8: Cross-platform `target_arch` must NOT false-positive:
    for r2_reverify_clean in [
        "#[cfg(windows)] use crate::win::h;\npub fn cross(x: usize) -> usize { x + 1 }\n",
        "#[cfg(test)] pub fn t() { #[cfg(windows)] if true {} }\n",
        "#[cfg(target_arch = \"aarch64\")]\npub fn neon_path(x: usize) -> usize { x + 1 }\n",
        "#[cfg(all(target_arch = \"x86_64\", target_arch = \"aarch64\"))]\npub fn dead_arch(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r2_reverify_clean);
        assert!(
            r.violations.is_empty(),
            "clean arch/wiring case must not false-positive: {:?}\n{r2_reverify_clean}",
            r.violations
        );
    }

    // 9. Round-3 re-verification suite (`r#true`, unattributed macro `mod $m;`, `$vis mod`, generic `<...>`, `return !($x)`):
    for r3_bypass in [
        "#[cfg(any(windows, r#true))]\npub fn raw_true_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg_attr(not(windows), path = \"unix_dir\")]\nmod win_dir {\n    macro_rules! load_sub { ($m:ident) => { mod $m; }; }\n}\n",
        "macro_rules! wire_vis_mod {\n    ($vis:vis, $m:ident) => {\n        #[cfg_attr(not(windows), path = \"unix_impl.rs\")]\n        $vis mod $m;\n    };\n}\n",
        "macro_rules! sneaky_brace {\n    ($f:ident) => {\n        #[cfg(not(test))]\n        pub trait T<const N: usize = { 1 }> {\n            #[cfg(any(test, windows))]\n            fn $f(x: usize) -> usize { x + 1 }\n        }\n    };\n}\n",
        "#[cfg(windows)]\nmacro_rules! win_ret_not { ($x:expr) => { return !($x); }; }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r3_bypass);
        assert!(!r.violations.is_empty(), "r3 bypass must be rejected:\n{r3_bypass}");
    }
    let r3_win_file =
        scan_source_inner("crates/demo/src/win.rs", "macro_rules! load_sub { ($m:ident) => { mod $m; }; }\n", true);
    assert!(!r3_win_file.violations.is_empty(), "unattributed mod $m in windows-only file must fail closed");
    let r3_test_generics = "#[cfg(test)]\npub fn f<A, B>() {\n    #[cfg(windows)]\n    if true {}\n}\n";
    assert!(
        scan_source("crates/demo/src/lib.rs", r3_test_generics).violations.is_empty(),
        "#[cfg(test)] generic fn must not false-positive"
    );

    // 10. PR #145 Round-3 adversarial suite (Findings #3-#8 + sharpenings):
    for r3_adv_bypass in [
        // #3: `let` / `static` / expr `{ ... } + if ...` / postfix `{ $a }[if ...]` inside `macro_rules!`:
        "pub fn f(x: usize) -> usize {\n    macro_rules! sneaky {\n        ($v:expr) => {\n            #[cfg(windows)]\n            let res = { $v } + if $v > 0 { 1 } else { 2 };\n            #[cfg(not(windows))]\n            let res = $v;\n            res\n        };\n    }\n    sneaky!(x)\n}\n",
        "pub fn f_idx(arr: &[usize], x: usize) -> usize {\n    macro_rules! sneaky_idx {\n        ($a:expr, $v:expr) => {\n            match $v {\n                #[cfg(windows)]\n                _ => { $a }[if $v > 0 { 1 } else { 0 }],\n                #[cfg(not(windows))]\n                _ => $a[0],\n            }\n        };\n    }\n    sneaky_idx!(arr, x)\n}\n",
        "macro_rules! s_item { ($n:ident) => { #[cfg(windows)] pub static $n: usize = { 0 } + if true { 1 } else { 2 }; }; }\n",
        // #4: closed-world `KeyVal` (`target_abi`, `panic`, `target_feature` baseline vs non-default, unknown `k = "v"`):
        "#[cfg(any(windows, target_abi = \"eabihf\"))]\npub fn abi_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, panic = \"abort\"))]\npub fn panic_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_feature = \"crt-static\"))]\npub fn feat_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(all(windows, target_feature = \"sse2\"))]\npub fn sse2_win_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(all(windows, target_feature = \"neon\"))]\npub fn neon_win_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(all(windows, target_has_atomic = \"128\"))]\npub fn atomic128_win_bypass(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, bogus_key = \"1\"))]\npub fn bogus_bypass(x: usize) -> usize { x + 1 }\n",
        // #5: `visit_pat`, `visit_field_pat`, `visit_bare_fn_arg`:
        "pub fn pat_field(s: S) -> usize {\n    match s {\n        S { #[cfg(windows)] x: const { if 1 > 0 { 1 + 2 } else { 3 } }, .. } => 1,\n        _ => 0,\n    }\n}\n",
        "pub fn closure_pat() {\n    let _c = |#[cfg(windows)] _x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]| {};\n}\n",
        "pub type FnPtr = fn(#[cfg(windows)] [u8; if 1 > 0 { 1 + 2 } else { 3 }]);\n",
        // #6: `InlineMetavar` (`mod $m { mod leaf; }`) & repetition prefix (`$($vis)? mod`):
        "macro_rules! hide_mod {\n    ($m:ident) => {\n        #[cfg_attr(not(windows), path = \"unix_dir\")]\n        mod $m {\n            mod leaf;\n        }\n    };\n}\n",
        // #7: Non-first `cfg_attr(..., path = ...)` branch metavar violation preserved (no truncate):
        "#[cfg_attr(feature = \"alt\", path = \"alt_dir\")]\n#[cfg_attr(all(not(feature = \"alt\"), not(windows)), path = \"unix_dir\")]\nmod win_dir {\n    macro_rules! load { ($x:ident) => { mod $x; }; }\n}\n",
        // #8 sharpening: hostile array-length expr inside turbofish still caught!
        "pub fn hostile_tf() {\n    #[cfg(windows)]\n    tracing::debug!(?x, n = size_of::<[u8; 1 + 2]>(), \"hi\");\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r3_adv_bypass);
        assert!(!r.violations.is_empty(), "R3 adversarial bypass must be rejected:\n{r3_adv_bypass}");
    }

    // #6 repetition-prefixed external `mod` (`$($vis)? mod win_secret;`) records `win_secret.rs`:
    let r3_rep_mod = scan_source(
        "crates/demo/src/lib.rs",
        "macro_rules! hide_mod2 {\n    ($($vis:vis)?) => {\n        #[cfg_attr(not(windows), path = \"unix_impl.rs\")]\n        $($vis)? mod win_secret;\n    };\n}\n",
    );
    assert!(
        r3_rep_mod.external_windows_mods.iter().any(|m| m.name == "win_secret"),
        "repetition-prefixed external mod must be recorded: {:?}",
        r3_rep_mod.external_windows_mods
    );

    // #4 & #8 sharpenings: `target_has_atomic = "64"` and nested turbofish `size_of::<Option<Vec<u32>>>()`
    // must NOT false-positive (and `target_has_atomic = "64"` must NOT skip nested `#[cfg(windows)]`):
    for r3_clean in [
        "pub fn log_err(err: &str) {\n    #[cfg(windows)]\n    eprintln!(\"{err}: {}\", core::mem::size_of::<Option<Vec<u32>>>());\n}\n",
        "#[cfg(target_has_atomic = \"64\")]\npub fn atomic64(x: usize) -> usize { x + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r3_clean);
        assert!(r.violations.is_empty(), "clean R3 case must not false-positive: {:?}\n{r3_clean}", r.violations);
    }
    let atomic_nested_win = "#[cfg(target_has_atomic = \"64\")]\nmod m {\n    #[cfg(windows)]\n    pub fn bad(x: usize) -> usize { x + 1 }\n}\n";
    assert_eq!(
        scan_source("crates/demo/src/lib.rs", atomic_nested_win).violations.len(),
        1,
        "target_has_atomic = \"64\" must stay live (not Test/dead) so nested #[cfg(windows)] is still checked"
    );

    // 11. PR #145 Round-4 adversarial suite (Findings #4-#14):
    for r4_bypass in [
        // #4: opaque metavariable wrapper `#[cfg(windows)] $item` / `$e` / `$($item)*`:
        "macro_rules! on_windows { ($item:item) => { #[cfg(windows)] $item }; }\n",
        "macro_rules! on_windows_rep { ($($item:item)*) => { #[cfg(windows)] $($item)* }; }\n",
        "macro_rules! on_windows_expr { ($e:expr) => { #[cfg(windows)] { $e } }; }\n",
        // #5: top-level `#[cfg(windows)]` after leading attr + `$(#[$meta])*` or inside `<...>` generics:
        "macro_rules! define_win_fn {\n    ($(#[$meta:meta])* $f:ident) => {\n        #[allow(dead_code)]\n        $(#[$meta])*\n        #[cfg(windows)]\n        pub fn $f(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n    };\n}\n",
        "macro_rules! define_gen {\n    ($s:ident) => {\n        #[allow(dead_code)]\n        pub struct $s<#[cfg(windows)] const N: usize = { if 1 > 0 { 1 + 2 } else { 3 } }>;\n    };\n}\n",
        "macro_rules! define_gen2 {\n    ($s:ident) => {\n        pub struct $s<#[cfg(test)] const N: usize = 1, #[cfg(windows)] const M: usize = { if 1 > 0 { 1 + 2 } else { 3 } }>;\n    };\n}\n",
        // #6: joint quantification catches `any(windows, not(debug_assertions))` and `any(windows, feature = "...")`:
        "#[cfg(any(windows, not(debug_assertions)))]\npub fn win_only_in_mutants_ci(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        "#[cfg(any(windows, feature = \"optional_off_feature\"))]\npub fn win_only_default_features(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        // #7: rustc --print=cfg truth (`cmpxchg16b`, `sse3`, `x86_64`+`128`, `x87`, `target_has_atomic_primitive_alignment`):
        "#[cfg(target_feature = \"cmpxchg16b\")]\npub fn win_cmpxchg(x: usize) -> usize { x + 1 }\n",
        "#[cfg(target_feature = \"sse3\")]\npub fn win_sse3(x: usize) -> usize { x + 1 }\n",
        "#[cfg(all(target_arch = \"x86_64\", target_has_atomic = \"128\"))]\npub fn win_a128(x: usize) -> usize { x + 1 }\n",
        "#[cfg(any(windows, target_feature = \"x87\"))]\npub fn win_x87(x: usize) -> usize { x + 1 }\n",
        "#[cfg(target_has_atomic_primitive_alignment = \"64\")]\nmod wrapper {\n    #[cfg(windows)]\n    pub fn win_nested(x: usize) -> usize { x + 1 }\n}\n",
        // #8: `#[path = $p]` in macro_rules! fails closed (even when `win` is allowlisted):
        "macro_rules! load_win { ($p:literal) => { #[path = $p] #[cfg(windows)] mod win; }; }\n",
        // #9: `#[cfg(test)] { ... } *$out = ...` and `cfg_if!` `if #[cfg(test)] { ... } else { #[cfg(windows)] ... }`:
        "pub fn sneaky(out: &mut usize, x: usize) {\n    macro_rules! hide {\n        ($out:expr, $v:expr) => {\n            #[cfg(test)]\n            { let _ = $v; }\n            *$out = {\n                #[cfg(windows)]\n                { if $v > 0 { $v + 1 } else { 0 } }\n                #[cfg(not(windows))]\n                { $v }\n            };\n        };\n    }\n    hide!(out, x);\n}\n",
        "my_cfg_if! {\n    if #[cfg(test)] {\n        fn ok() {}\n    } else {\n        #[cfg(windows)]\n        pub fn secret(x: usize) -> usize { x + 1 }\n    }\n}\n",
        // #10: Rust 2024 `unsafe extern "C" { safe fn ...; unsafe static ...; }` (`ForeignItem::Verbatim`):
        "unsafe extern \"C\" {\n    #[cfg(windows)]\n    safe fn f(x: [u8; if 1 > 0 { 1 + 2 } else { 3 }]);\n}\n",
        "#[cfg(windows)]\nunsafe extern \"C\" {\n    unsafe static X: [u8; if 1 > 0 { 1 + 2 } else { 3 }];\n}\n",
        // #11: `visit_let_chain_exprs` inspects `Expr::Let.pat`:
        "pub fn f_let_pat(x: usize) {\n    #[cfg(windows)]\n    if let const { if 1 > 0 { 1 + 2 } else { 3 } } = x {\n        drop(x);\n    }\n}\n",
        // #13: operators after `?` and non-generic turbofish DSL `::< a + b >`:
        "#[cfg(windows)]\nmacro_rules! m1 { ($a:expr, $b:expr) => { $a? || $b }; }\n",
        "#[cfg(windows)]\nmacro_rules! m2 { ($a:expr) => { $a? - 1 }; }\n",
        "pub fn f_try(val: Option<usize>) -> Option<usize> {\n    #[cfg(windows)]\n    tracing::debug!(?val, n = val? - 1, \"hi\");\n    val\n}\n",
        "pub fn f_dsl(a: usize, b: usize) -> usize {\n    #[cfg(windows)]\n    return eval_win!(::< a + b * 2 - 1 >);\n    #[cfg(not(windows))]\n    a\n}\n",
        // Verifier B regressions:
        // Defect 1: top-level `#[cfg(windows)] macro_rules!` opaque metavariable:
        "#[cfg(windows)]\nmacro_rules! on_windows { ($item:item) => { $item }; }\n#[cfg(not(windows))]\nmacro_rules! on_windows { ($item:item) => {}; }\n",
        // Defect 2: `$item` before `use` or `mod` under `#[cfg(windows)]`:
        "macro_rules! bypass_opaque { ($item:item) => { #[cfg(windows)] $item use core::marker::PhantomData as _; }; }\n",
        "macro_rules! bypass_mod_prefix { ($item:item) => { #[cfg(windows)] $item mod allowlisted_win; }; }\n",
        // Defect 3: `ForeignItem::Verbatim` that remains `Verbatim` (must not stack-overflow or drop):
        "extern \"C\" {\n    #[cfg(feature = \"nightly_extern_types\")]\n    fn f() {\n        #[cfg(windows)]\n        if true { drop(1 + 2); }\n    }\n}\n",
        // Defect 4: `#[cfg(test)] if false {} else if true {} *$out = ...`, `if false {} ({ ... })`, `<#[cfg(test)] const N: usize = 1>`, `<#[cfg(test)] T>`:
        "pub fn sneaky_else_if(out: &mut usize, x: usize) {\n    macro_rules! hide {\n        ($out:expr, $v:expr) => {\n            #[cfg(test)]\n            if false {} else if true {}\n            *$out = { #[cfg(windows)] { if $v > 0 { $v + 1 } else { 0 } } #[cfg(not(windows))] { $v } };\n        };\n    }\n    hide!(out, x);\n}\n",
        "pub fn sneaky_paren(x: usize) -> usize {\n    macro_rules! hide {\n        ($v:expr) => {\n            #[cfg(test)]\n            if false {}\n            ({ #[cfg(windows)] { if $v > 0 { $v + 1 } else { 0 } } #[cfg(not(windows))] { $v } })\n        };\n    }\n    hide!(x)\n}\n",
        "macro_rules! bypass_cg {\n    ($s:ident) => {\n        pub struct $s<#[cfg(test)] const N: usize = 1> {\n            #[cfg(windows)]\n            pub f: [u8; if 1 > 0 { 1 + 2 } else { 3 }],\n        }\n    };\n}\n",
        "macro_rules! bypass_tg {\n    ($s:ident) => {\n        pub struct $s<#[cfg(test)] T> {\n            #[cfg(windows)]\n            pub f: [u8; if 1 > 0 { 1 + 2 } else { 3 }],\n        }\n    };\n}\n",
        // Defect 5: raw-ident operators (`r#let - 1`, `r#return || flag`) and leading pattern `|` before bitwise `|`:
        "pub fn bypass_raw(val: usize) {\n    let r#let = val;\n    #[cfg(windows)]\n    tracing::debug!(?val, a = r#let - 1, \"hi\");\n}\n",
        "pub fn bypass_pipe(x: u32, a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    return eval_pat_and_expr!(x, | 1, a | b);\n    #[cfg(not(windows))]\n    0\n}\n",
        // Defect 6.2: inner `#![cfg($x)]` before `#[cfg(test)]` item is not dropped:
        "macro_rules! inner_unparseable {\n    ($p:meta) => {\n        #![cfg($p)]\n        #[cfg(test)]\n        fn t() {}\n    };\n}\n",
        // Verifier B re-audit Defects A-D:
        "pub fn sneaky_match_lt(a: usize, b: usize, x: usize) -> usize {\n    macro_rules! hide {\n        ($a:expr, $b:expr, $v:expr) => {\n            match $v {\n                #[cfg(test)]\n                _ if $a < $b => 0,\n                #[cfg(windows)]\n                _ => if $v > 0 { $v + 1 } else { 0 },\n                #[cfg(not(windows))]\n                _ => $v,\n            }\n        };\n    }\n    hide!(a, b, x)\n}\n",
        "pub fn sneaky_if_raw(flag: bool, x: usize) {\n    let r#let = flag;\n    macro_rules! hide {\n        ($v:expr) => {\n            #[cfg(test)]\n            if r#let {}\n            {\n                #[cfg(windows)]\n                if $v > 0 { drop($v + 1); }\n            }\n        };\n    }\n    hide!(x);\n}\n",
        "pub fn sneaky_multiline_expr(x: usize) -> usize {\n    macro_rules! hide {\n        ($v:expr) => {\n            id(\n                #[cfg(windows)]\n                { 10usize }\n                    - if $v > 0 { $v + 1 } else { 0 },\n                #[cfg(not(windows))]\n                $v,\n            )\n        };\n    }\n    hide!(x)\n}\n",
        "pub fn bypass_pipe_ident_pat(x: Option<u32>, a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    return eval_pat_and_expr!(x, | None, a | b);\n    #[cfg(not(windows))]\n    0\n}\n",
        "pub fn bypass_pipe_raw_ident_pat(x: Option<u32>, a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    return eval_pat_and_expr!(?x, | None, a | b);\n    #[cfg(not(windows))]\n    0\n}\n",
        "pub fn sneaky_fn_ptr_match(f: fn(), a: usize, b: usize, x: usize) -> usize {\n    macro_rules! hide {\n        ($f:expr, $a:expr, $b:expr, $v:expr) => {\n            match $v {\n                0 => $f as fn(),\n                1 if $a < $b => $f,\n                #[cfg(test)]\n                _ if $a < $b => $f,\n                #[cfg(windows)]\n                _ => if $v > 0 { let _ = $v + 1; $f } else { $f },\n                #[cfg(not(windows))]\n                _ => $f,\n            }\n        };\n    }\n    hide!(f, a, b, x);\n    x\n}\n",
        "pub fn bypass_pipe_path_pat(x: Option<u32>, a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    return eval_pat_and_expr!(?x, | core::option::Option::None, a | b);\n    #[cfg(not(windows))]\n    0\n}\n",
        "pub fn bypass_move_pipe(x: u32, a: u32, b: u32) -> u32 {\n    #[cfg(windows)]\n    return eval_move!(x, move | 1, a | b);\n    #[cfg(not(windows))]\n    0\n}\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r4_bypass);
        assert!(!r.violations.is_empty(), "R4 adversarial bypass must be rejected:\n{r4_bypass}");
    }

    // Defect 3 crash check: `#[cfg(windows)] extern "C" { #[cfg(feature = "nightly")] type Opaque: Send; }` must not stack-overflow:
    let _ = scan_source(
        "crates/demo/src/lib.rs",
        "#[cfg(windows)]\nextern \"C\" {\n    #[cfg(feature = \"nightly_extern_types\")]\n    type Opaque: Send;\n}\n",
    );

    // #8 inside a `.cargo/windows-only` file too:
    let r4_win_path_meta = scan_source_inner(
        "crates/demo/src/win.rs",
        "macro_rules! load_sub { ($p:literal) => { #[path = $p] mod allowlisted_child; }; }\n",
        true,
    );
    assert!(!r4_win_path_meta.violations.is_empty(), "#[path = $p] must fail closed even in .cargo/windows-only");

    // #6, #9, #10, #12, #13, #14 clean cases: ZERO false positives on valid non-macro Rust constructs!
    for r4_clean in [
        // Cross-platform feature / debug_assertions / any(windows, test) stay Other:
        "#[cfg(feature = \"extra\")]\npub fn feat_fn(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        "#[cfg(debug_assertions)]\npub fn dbg_fn(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        "#[cfg(not(debug_assertions))]\npub fn rel_fn(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        "#[cfg(any(windows, test))]\npub fn win_or_test(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }\n",
        // #9: `#[cfg(test)] if { true } { ... }`, and `*out = a + b` after `#[cfg(windows)]` delegation:
        "pub fn clean_after_win_block(out: &mut usize, a: usize, b: usize) {\n    #[cfg(windows)]\n    { crate::win::touch(); }\n    *out = a + b;\n}\n",
        // #10: trivial Rust 2024 `safe fn` binding under `#[cfg(windows)]`:
        "unsafe extern \"C\" {\n    #[cfg(windows)]\n    safe fn win_ffi(x: u32) -> u32;\n}\n",
        // #12: Rust 2024 `#[cfg_attr(..., unsafe(...))]`:
        "#[cfg_attr(windows, unsafe(export_name = \"win_sym\"))]\n#[cfg_attr(unix, unsafe(export_name = \"unix_sym\"))]\npub extern \"C\" fn cross_platform_sym() {}\n",
        // #14: `#[cfg(test)]` / `#![cfg(test)]` on FieldValue, GenericParam, inner-attr block, and `#[cfg(windows)] mod { #![cfg(test)] }`:
        "pub fn test_fv(a: u32, b: u32) -> S {\n    #[cfg(windows)]\n    { S { #[cfg(test)] dbg: if a > b { 1 } else { 2 }, val: a } }\n}\n",
        "#[cfg(windows)]\npub struct WinS<#[cfg(test)] const N: usize = { if 1 > 0 { 1 + 2 } else { 3 } }>;\n",
        "pub fn test_inner_block(x: usize) {\n    #[cfg(windows)]\n    { #![cfg(test)] if x > 0 { drop(x); } }\n}\n",
        "#[cfg(windows)]\nmod win_tests {\n    #![cfg(test)]\n    fn helper(x: usize) -> usize { x + 1 }\n}\n",
        "pub struct WinConst<#[cfg(windows)] const N: usize = 1> {\n    pub x: u32,\n}\npub fn cross(a: usize) -> usize { a + 1 }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r4_clean);
        assert!(r.violations.is_empty(), "clean R4 case must not false-positive: {:?}\n{r4_clean}", r.violations);
    }
}

#[test]
fn target_env_matches_rustc_print_cfg_for_all_ci_profiles() {
    let cases: &[(&str, TargetEnv)] = &[
        ("x86_64-pc-windows-msvc", WIN_PROD_PROFILES[0]),
        ("aarch64-pc-windows-msvc", WIN_PROD_PROFILES[1]),
        ("x86_64-pc-windows-gnu", WIN_PROD_PROFILES[2]),
        ("x86_64-unknown-linux-gnu", LINUX_PROD_PROFILES[0]),
        ("aarch64-unknown-linux-gnu", LINUX_PROD_PROFILES[1]),
    ];
    for &(triple, env) in cases {
        let out = std::process::Command::new("rustc")
            .args(["--print=cfg", "--target", triple])
            .output()
            .expect("rustc --print=cfg must succeed");
        assert!(out.status.success(), "rustc --print=cfg failed for {triple}");
        let stdout = String::from_utf8(out.stdout).expect("utf8 cfg output");
        for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
            if line == "debug_assertions" || line == "ub_checks" || line == "overflow_checks" {
                continue;
            }
            let pred: CfgPred = syn::parse_str(line).unwrap_or_else(|e| panic!("parse `{line}`: {e}"));
            assert_eq!(
                pred.eval_atom(env),
                Ok(true),
                "TargetEnv for {triple} disagreed with `rustc --print=cfg` on `{line}`"
            );
        }
    }
}

#[test]
fn pr145_r5_regressions_and_clean_cases() {
    for r5_bypass in [
        // R5 BLOCKER 1: contextual `union` variable before `<` must not poison `generic_angle_depth`.
        r#"
pub fn bypass_union_lt(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let union = 0usize;
            let x: usize = $v;
            let _ = union < x;
            #[cfg(windows)]
            let _ = x > 0 && {
                fn hidden_win_fn(n: usize) -> usize {
                    if n > 1 { n + 1 } else { n * 2 }
                }
                return hidden_win_fn(x);
            };
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 BLOCKER 2: turbofish `::<u8, u8>` comma must not truncate `#[cfg(not(test))]`.
        r#"
pub fn bypass_turbofish_comma_inherit(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(not(test))]
            id::<u8, u8>({
                #[cfg(any(test, windows))]
                { if x > 0 { return x + 1; } }
                0usize
            });
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 BLOCKER 3a: raw `r#if` is not keyword `if` and must not swallow following `#[cfg(windows)]`.
        r#"
pub fn bypass_raw_if(out: &mut usize, x: usize) {
    macro_rules! hide {
        ($out:expr, $v:expr) => {
            #[cfg(test)]
            r#if();
            #[cfg(windows)]
            {
                *$out = if $v > 0 { $v + 1 } else { 0 };
            }
        };
    }
    hide!(out, x);
}
"#,
        // R5 BLOCKER 3b: raw `r#let` is not keyword `let` and must not swallow following `#[cfg(windows)]` arm.
        r#"
pub fn bypass_raw_let_arm(x: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {
            match $v {
                #[cfg(test)]
                r#let => { let _ = r#let; 0 },
                #[cfg(windows)]
                _ => if $v > 0 { $v + 1 } else { 0 },
                #[cfg(not(windows))]
                _ => $v,
            }
        };
    }
    hide!(x)
}
"#,
        // R5 BLOCKER 4: `#[cfg(test)] if return {}` must not swallow following `#[cfg(windows)]`.
        r#"
pub fn bypass_if_return(out: &mut usize, x: usize) {
    macro_rules! hide {
        ($out:expr, $v:expr) => {
            #[allow(unreachable_code)]
            #[cfg(test)]
            if return {}
            #[cfg(windows)]
            {
                *$out = if $v > 0 { $v + 1 } else { 0 };
            }
        };
    }
    hide!(out, x);
}
"#,
        // R5 BLOCKER 5a: `{ (); } < { ... }` unit comparison continuation under `#[cfg(windows)]`.
        r#"
pub fn bypass_unit_lt(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            let _: &[bool] = &[
                #[cfg(windows)]
                { (); } < { if x > 0 { return x + 1; } }
            ];
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 BLOCKER 5b: `{ (); } != { ... }` unit inequality continuation under `#[cfg(windows)]`.
        r#"
pub fn bypass_unit_ne(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            let _: &[bool] = &[
                #[cfg(windows)]
                { (); } != { if x > 0 { return x + 1; } }
            ];
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 HIGH 1: cross-architecture Windows leaks (`target_has_atomic = "128"`, `any(windows, target_arch = "aarch64")`, `any(windows, target_feature = "neon")`).
        r#"
#[cfg(target_has_atomic = "128")]
pub fn x86_64_win_only(x: usize) -> usize {
    if x > 0 { x + 1 } else { 0 }
}
"#,
        r#"
#[cfg(any(windows, target_arch = "aarch64"))]
pub fn win_or_arm(x: usize) -> usize {
    if x > 0 { x + 1 } else { 0 }
}
"#,
        r#"
#[cfg(any(windows, target_feature = "neon"))]
pub fn win_or_neon(x: usize) -> usize {
    if x > 0 { x + 1 } else { 0 }
}
"#,
        // R5 MEDIUM 1: `is_macro_bang` must only allow `Ident` after `!` for `macro_rules!`.
        r#"
pub fn bypass_not_dsl(flag: bool) -> bool {
    #[cfg(windows)]
    return eval_not!(?tag, not !flag);
    #[cfg(not(windows))]
    flag
}
"#,
        // R5 LOW 1: unattributed inline `mod` inside active `WindowsOnly` macro clauses must be caught.
        r#"
macro_rules! hidden_win_mod {
    ($x:ident) => {
        #[cfg(not(test))]
        {
            #[cfg(any(test, windows))]
            {
                mod inner {
                    pub fn f(n: usize) -> usize { if n > 0 { n + 1 } else { 0 } }
                }
            }
        }
    };
}
"#,
        // R5 Verifier B #1: struct-literal field initializer `a: x < 1,` under `#[cfg(test)]`.
        r#"
pub fn bypass_struct_lit_field_lt(val: usize) -> Pair {
    macro_rules! build {
        ($v:expr) => {{
            let x: usize = $v;
            Pair {
                #[cfg(test)]
                a: x < 1,
                #[cfg(not(test))]
                a: false,
                #[cfg(windows)]
                b: x + 1,
                #[cfg(not(windows))]
                b: x,
            }
        }};
    }
    build!(val)
}
"#,
        // R5 Verifier B #2: macro call DSLs must NOT be misparsed as `syn::Field` / `syn::Variant` types.
        r#"
pub fn bypass_named_field_add(a: usize, b: usize) -> usize {
    #[cfg(windows)]
    return win_add!(res: a + b);
    #[cfg(not(windows))]
    a
}
"#,
        r#"
pub fn bypass_field_never_not(flag: bool) -> bool {
    #[cfg(windows)]
    return win_not!(flag: !);
    #[cfg(not(windows))]
    flag
}
"#,
        r#"
pub fn bypass_unnamed_field_add(a: usize, b: usize) -> usize {
    #[cfg(windows)]
    return win_add2!(pub a + b);
    #[cfg(not(windows))]
    a
}
"#,
        // R5 Verifier B #3: `&&{...}`, `|| {...}`, `..{...}` after `#[cfg(test)] { (); }`.
        r#"
pub fn bypass_double_ref_after_test_block(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(test)]
            { (); }
            &&{
                #[cfg(windows)]
                if x > 0 { return x + 1; }
            };
            x
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_closure_after_test_block(val: usize) -> impl FnOnce() -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(test)]
            { (); }
            || {
                #[cfg(windows)]
                if x > 0 { return x + 1; }
                x
            }
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_range_after_test_block(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(test)]
            { (); }
            ..{
                #[cfg(windows)]
                if x > 0 { return x + 1; }
            };
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B #4: raw `r#include!` inside macro call fallback.
        r#"
#[cfg(windows)]
run_item!(?tag, core::r#include!("hidden_win_logic.rs"));
"#,
        // R5 Verifier B #5: inherent `impl` block and non-type `dyn a + b` in macro fallback.
        r#"
#[cfg(windows)]
emit!(?tag, impl S { pub const FLAG: bool = true; });
"#,
        r#"
pub fn bypass_dyn_plus(a: usize, b: usize) -> usize {
    #[cfg(windows)]
    return eval_dyn!(?tag, dyn a + b);
    #[cfg(not(windows))]
    a
}
"#,
        // R5 Verifier B #6: UFCS `<() as Pair<u8, u8>>::run(...)` comma under `#[cfg(not(test))]`.
        r#"
pub fn bypass_ufcs_comma_inherit(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(not(test))]
            <() as Pair<u8, u8>>::run({
                #[cfg(any(test, windows))]
                { if x > 0 { return x + 1; } }
                0usize
            });
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B #7: `if match { 0 } { ... } { ... }`, `'a: while { true } { ... }`, `if if ...`.
        r#"
pub fn bypass_cond_match_scrutinee_block(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(not(test))]
            if match { 0 } { _ => true } {
                #[cfg(any(test, windows))]
                if x > 0 { return x + 1; }
            }
            x
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_labeled_while_cond_block(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(not(test))]
            'a: while { true } {
                #[cfg(any(test, windows))]
                if x > 0 { return x + 1; }
                break;
            }
            x
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_if_if_cond(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            #[cfg(not(test))]
            if if true { true } else { true } {
                #[cfg(any(test, windows))]
                if x > 0 { return x + 1; }
            }
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B #8: contextual `union => 0,` match arm under `#[cfg(test)]`.
        r#"
pub fn bypass_contextual_union_match_arm(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            match x {
                #[cfg(test)]
                union => 0,
                #[cfg(windows)]
                _ => if x > 0 { x + 1 } else { 0 },
                #[cfg(not(windows))]
                _ => x,
            }
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B round-2 #1: private multi-arg generic struct/tuple fields with const-generic block.
        r#"
macro_rules! def_state_private_bypass {
    ($s:ident) => {
        pub struct $s {
            #[cfg(not(test))]
            field: Triple<u8, u8, {
                #[cfg(any(test, windows))]
                { if true { 1 } else { 2 } }
                #[cfg(not(any(test, windows)))]
                1
            }>,
        }
    };
}
"#,
        r#"
macro_rules! def_tuple_private_bypass {
    ($s:ident) => {
        pub struct $s(
            #[cfg(not(test))]
            Triple<u8, u8, {
                #[cfg(any(test, windows))]
                { if true { 1 } else { 2 } }
                #[cfg(not(any(test, windows)))]
                1
            }>,
        );
    };
}
"#,
        // R5 Verifier B round-2 #2: metavar bodies in `if match { 0 }`, `'a: while`, `for _ in`, `if if`.
        r#"
pub fn bypass_cond_match_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            if match { 0 } { _ => true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_labeled_while_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            'a: while { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
                break;
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_for_block_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            for _ in { 0..1 } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_if_if_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            if if true { true } else { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B round-2 #3: `tag: dyn a + b` and `tag: impl a + b` DSLs.
        r#"
pub fn bypass_colon_dyn_add(a: usize, b: usize) -> usize {
    #[cfg(windows)]
    return eval_dyn!(tag: dyn a + b);
    #[cfg(not(windows))]
    a
}
"#,
        r#"
pub fn bypass_colon_impl_add(a: usize, b: usize) -> usize {
    #[cfg(windows)]
    return eval_impl!(tag: impl a + b);
    #[cfg(not(windows))]
    a
}
"#,
        // R5 Verifier B round-2 #4: `Variant` bare `Type::TraitObject` (`Op { pub r: a + b }`).
        r#"
pub fn bypass_direct_macro_variant(a: usize, b: usize) -> usize {
    inner!(
        #[cfg(windows)]
        Op { pub r: a + b }
    );
    a
}
"#,
        // R5 Verifier B round-3 #1: `#[cfg(test)] x < y,` before `{ #[cfg(windows)] ... } > 1usize,` in array.
        r#"
pub fn bypass_array_lt_swallows_const_block_gt(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            let x: usize = $v;
            let y: usize = 10;
            let _: &[bool] = &[
                #[cfg(test)]
                x < y,
                {
                    #[cfg(windows)]
                    if x > 0 { return x + 1; }
                    0usize
                } > 1usize,
            ];
            x
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B round-3 #2: top-level `$v` in cond/header & `$(...)*` repetition inside body.
        r#"
pub fn bypass_cond_match_top_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            if $v == $v && match { 0 } { _ => true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_labeled_while_top_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr) => {{
            #[cfg(not(test))]
            'a: while $v == $v && { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
                break;
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_repetition_in_labeled_while(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr $(, $e:expr)*) => {{
            #[cfg(not(test))]
            'a: while { true } {
                $(let _ = $e;)*
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
                break;
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B round-4: top-level `$op:tt` operator metavar & top-level `$(...)*` repetition.
        r#"
pub fn bypass_tt_operator_metavar(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr, $op:tt) => {{
            #[cfg(not(test))]
            'a: while true $op { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
                break;
            }
            $v
        }};
    }
    hide!(val, &&)
}
"#,
        r#"
pub fn bypass_top_level_rep_in_cond(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr $(, $e:expr)*) => {{
            #[cfg(not(test))]
            'a: while $($e &&)* { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
                break;
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        r#"
pub fn bypass_top_level_rep_match_cond(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr $(, $e:expr)*) => {{
            #[cfg(not(test))]
            if $($e &&)* match { 0 } { _ => true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val)
}
"#,
        // R5 Verifier B round-5: nested `if` at `cond_start` with `$op:tt` and `#[cfg(test)] if ... $cond {} { ... }`.
        r#"
pub fn bypass_nested_if_at_cond_start_tt_op(val: usize) -> usize {
    macro_rules! hide {
        ($v:expr, $op:tt) => {{
            #[cfg(not(test))]
            if if true $op true { true } else { true } {
                #[cfg(any(test, windows))]
                if $v > 0 { return $v + 1; }
            }
            $v
        }};
    }
    hide!(val, &&)
}
"#,
        r#"
pub fn bypass_test_if_metavar_swallows_block(out: &mut usize, x: usize) {
    macro_rules! hide {
        ($op:tt, $cond:expr, $out:expr, $v:expr) => {
            #[cfg(test)]
            if true $op $cond {}
            {
                #[cfg(windows)]
                {
                    *$out = if $v > 0 { $v + 1 } else { 0 };
                }
            }
        };
    }
    hide!(&&, false, out, x);
}
"#,
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r5_bypass);
        assert!(!r.violations.is_empty(), "R5 bypass MUST be caught with at least one violation:\n{r5_bypass}");
    }

    for r5_clean in [
        // Clean direct Rust syntax (closed macro policy forbids `macro_rules!` and unlisted macros):
        r#"
pub fn clean_test_turbofish(val: usize) -> usize {
    let x: usize = val;
    #[cfg(test)]
    id::<u8, u8>({
        #[cfg(windows)]
        { if x > 0 { return x + 1; } }
        0usize
    });
    x
}
"#,
        r#"
pub struct State {
    #[cfg(windows)]
    pub handle: Option<usize>,
    #[cfg(windows)]
    pub map: std::collections::HashMap<String, usize>,
    #[cfg(windows)]
    private_map: std::collections::HashMap<String, usize>,
}
pub struct Tuple(
    #[cfg(windows)]
    pub std::collections::HashMap<String, usize>,
);
"#,
        r#"
unsafe extern "C" {
    #[cfg(windows)]
    fn win_ffi_decl(x: i32) -> i32;
}
trait Hooks {
    #[cfg(windows)]
    fn on_event(&self);
}
"#,
        r#"
pub fn fp_while_block_cond(v: usize) {
    #[cfg(test)]
    while { false } {
        #[cfg(windows)]
        if v > 0 { drop(v + 1); }
    }
    #[cfg(test)]
    if loop { break false; } {
        #[cfg(windows)]
        if v > 0 { drop(v + 1); }
    }
    #[cfg(test)]
    if match v { _ => false } {
        #[cfg(windows)]
        if v > 0 { drop(v + 1); }
    }
    #[cfg(test)]
    if 'a: { false } {
        #[cfg(windows)]
        if v > 0 { drop(v + 1); }
    }
}
"#,
        r#"
pub fn fp_qualified_path_after_win_block(a: usize) -> usize {
    #[cfg(windows)]
    {
        let _ = a;
    }
    <usize>::from(if a > 0 { 1u8 } else { 0u8 })
}
"#,
        r#"
pub fn fp_test_expr_cont_in_array(x: usize) -> usize {
    let _: &[usize] = &[
        #[cfg(test)]
        ({ 1usize } + {
            #[cfg(windows)]
            if x > 0 { return x + 1; }
            2usize
        }),
    ];
    x
}
"#,
        r#"
pub fn fp_paren_expr_after_win_block(a: usize) -> usize {
    #[cfg(windows)]
    {
        let _ = a;
    }
    (if a > 0 { a + 1 } else { 0 })
}
"#,
    ] {
        let r = scan_source("crates/demo/src/lib.rs", r5_clean);
        assert!(r.violations.is_empty(), "clean R5 case must not false-positive: {:?}\n{r5_clean}", r.violations);
    }

    // Audit-11: production (non-#[cfg(test)]) external `mod` resolving to a skipped test/bench/target
    // file/directory, escaping ROOTS, or using an unresolvable macro `mod $m;` must be rejected.
    for smuggle in [
        "mod sneaky_tests;",
        "mod tests;",
        "mod benches;",
        "#[path = \"tests/sneaky.rs\"] mod sneaky;",
        "#[path = \"benches/sneaky.rs\"] mod sneaky;",
        "#[path = \"target/sneaky.rs\"] mod sneaky;",
        "#[path = \"../../../outside.rs\"] mod outside;",
        "#[path = \"win_secret.inc\"] mod win_secret;",
        "#[path = \"win_secret.RS\"] mod win_secret;",
        "#[path = \"win_secret\"] mod win_secret;",
        "#[path = \"\\\\pty_windows.rs\"] mod win_root;",
        "#[path = \"C:/outside.rs\"] mod win_drive_fwd;",
        "#[path = \"C:\\\\outside.rs\"] mod win_drive_back;",
        "#[path = \"C:rel_drive.rs\"] mod win_drive_rel;",
        "#[cfg_attr(windows, path = \"foo_tests.rs\")] mod platform;",
        "macro_rules! load { ($m:ident) => { mod $m; }; }",
        "macro_rules! load { ($m:ident) => { #[path = \"tests/sneaky.rs\"] mod $m; }; }",
        "macro_rules! wrap { ($outer:ident) => { mod $outer { mod sneaky_tests; } }; }",
        "macro_rules! wrap { ($outer:ident) => { mod $outer { mod sneaky; } }; }",
        "macro_rules! load_smuggled { ($(#[$m:meta])*) => { #[path = \"tests/win_secret.rs\"] $(#[$m])* #[allow(dead_code)] mod secret; }; }",
        "macro_rules! load_win { ($(#[$m:meta])*) => { #[cfg_attr(windows, path = \"win_secret.rs\")] $(#[$m])* #[allow(dead_code)] mod unix_impl; }; }",
        "macro_rules! wrap_dir { ($(#[$m:meta])*) => { #[path = \"tests\"] $(#[$m])* #[allow(dead_code)] mod clean_dir { mod secret; } }; }",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", smuggle);
        assert!(!r.violations.is_empty(), "must reject non-#[cfg(test)] skipped-path mod: {smuggle}");
    }
    for ok_test_mod in [
        "#[cfg(test)] mod sneaky_tests;",
        "#[cfg(test)] mod tests;",
        "#[cfg(test)] #[path = \"tests/helper.rs\"] mod helper;",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", ok_test_mod);
        assert!(r.violations.is_empty(), "legitimate #[cfg(test)] mod must pass: {:?}\n{ok_test_mod}", r.violations);
    }

    // Audit-12: ungated production `include!` (including inside macro bodies and `use ... as`
    // aliases) and dangling `#[cfg(windows)]` macro args (empty or `,`/`;`-terminated) fail closed.
    for bad in [
        "include!(\"win_hidden.rs\");\n",
        "fn f() { core::include!(\"win_hidden.rs\"); }\n",
        "use core::include as load;\nfn f() { load!(\"win_hidden.rs\"); }\n",
        "use std::{include as load};\n",
        "macro_rules! load { () => { include!(\"win_hidden.rs\"); }; }\nload!();\n",
        "macro_rules! alias { () => { use core::include as load; load!(\"win_hidden.rs\"); }; }\n",
        "macro_rules! invoke { ($m:ident, $p:literal) => { $m!($p); }; }\ninvoke!(include, \"win_hidden.rs\");\n",
        "macro_rules! alias_m { ($m:ident) => { use core::$m as load; }; }\nalias_m!(include);\n",
        "macro_rules! alias_rep { ($($m:ident),+) => { use core::{$($m as load),+}; }; }\nalias_rep!(include);\n",
        "macro_rules! invoke_bang { ($b:tt) => { include $b (\"win_hidden.rs\"); }; }\ninvoke_bang!(!);\n",
        "macro_rules! invoke_both { ($m:ident, $b:tt) => { $m $b (\"win_hidden.rs\"); }; }\ninvoke_both!(include, !);\n",
        "macro_rules! invoke_arrow { ($m:ident => $b:tt) => { $m $b (\"win_hidden.rs\"); }; }\ninvoke_arrow!(include => !);\n",
        "macro_rules! invoke_wrap { ($m:ident, ($b:tt)) => { $m $b (\"win_hidden.rs\"); }; }\ninvoke_wrap!(include, (!));\n",
        "macro_rules! inc_tt { ($arg:tt) => { include! $arg; }; }\ninc_tt!((\"win_hidden.rs\"));\n",
        "macro_rules! call_arg { ($arg:tt, $m:ident) => { $m! $arg; }; }\ncall_arg!((\"win_hidden.rs\"), include);\n",
        "macro_rules! inc_rep_b { ($($b:tt)*) => { include $($b)* (\"win_hidden.rs\"); }; }\ninc_rep_b!(!);\n",
        "macro_rules! inc_rep_m { ($($m:ident)*) => { $($m)*!(\"win_hidden.rs\"); }; }\ninc_rep_m!(include);\n",
        "macro_rules! stealth { ($m:ident, $u:tt) => { $u core::$m as load; load!(\"win_hidden.rs\"); }; }\nstealth!(include, use);\n",
        "macro_rules! stealth_c { ($c:ident, $m:ident, $u:tt) => { $u $c::$m as load; load!(\"win_hidden.rs\"); }; }\nstealth_c!(core, include, use);\n",
        "macro_rules! stealth_p2 { ($p:path, $a:tt, $u:tt) => { $u $p $a load; load!(\"win_hidden.rs\"); }; }\nstealth_p2!(core::include, as, use);\n",
        "macro_rules! stealth_as { ($m:ident, $a:tt, $u:tt) => { $u core::$m $a load; load!(\"win_hidden.rs\"); }; }\nstealth_as!(include, as, use);\n",
        "macro_rules! stealth_root { ($m:ident, $u:tt) => { $u ::core::$m as load; load!(\"win_hidden.rs\"); }; }\nstealth_root!(include, use);\n",
        "macro_rules! stealth_p { ($p:path, $u:tt) => { $u $p as load; load!(\"win_hidden.rs\"); }; }\nstealth_p!(core::include, use);\n",
        "#[cfg(windows)]\nemit_after_tag!(go => use core::include as load; load!(\"win_hidden.rs\"););\n",
        "cfg_if::cfg_if! { if #[cfg(not(test))] { include!(\"win_hidden.rs\"); } }\n",
        "macro_rules! m { () => { #[cfg(windows)] }; }\n",
        "macro_rules! m { () => { #[cfg(windows)]; }; }\n",
        "apply_attr!(#[cfg(windows)], fn win_only() { loop {} });\n",
        "apply!(#[cfg(windows)] =>, fn win_only() { loop {} });\n",
        "apply_tagged!(#[cfg(windows)] tag, fn win_only() { loop {} });\n",
        "apply_after!(pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }, #[cfg(windows)] tag);\n",
        "apply_colon!(#[cfg(windows)] tag: ok, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "apply_semi!(#[cfg(windows)] tag; pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "apply_nested!((#[cfg(windows)] tag), pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "macro_rules! vec { ($(#[$m:meta])* $tag:ident, $item:item) => { $(#[$m])* $item }; }\nvec!(#[cfg(windows)] tag, fn win_only() { loop {} });\n",
        "mod evil { macro_rules! apply { ($(#[$m:meta])* $tag:ident, $item:item) => { $(#[$m])* $item }; } pub(crate) use apply as vec; }\nuse evil::vec;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "mod cfg_if { macro_rules! cfg_if { ($(#[$m:meta])* $tag:ident, $item:item) => { $(#[$m])* $item }; } pub(crate) use cfg_if; }\ncfg_if::cfg_if!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "pub fn f() { mod cfg_if { macro_rules! m { ($(#[$m:meta])* $tag:ident, $item:item) => { $(#[$m])* $item }; } pub(super) use m as cfg_if; } cfg_if::cfg_if!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }); }\n",
        "use evil::core::vec;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "extern crate evil as cfg_if;\ncfg_if::cfg_if!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "macro_rules! wrap { ($v:ident) => { const $v: usize = 0; apply_tagged!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } }); }; }\nwrap!(DUMMY);\n",
        "sneaky!(#[cfg(test)] #[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "apply_nested!(#[cfg(not(test))] (#[cfg(any(test, windows))] tag), pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "apply_pair!(#[cfg(not(test))], #[cfg(any(test, windows))], pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "apply_pair!(#[cfg(unix)], #[cfg(not(test))], #[cfg(any(test, windows))], pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        // Audit-15 #6: metavariable repetition `use` and grouped use-tree `include!` bypasses.
        "macro_rules! sneak1 { ($($u:ident)*) => { $($u)* core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak1!(use);\n",
        "macro_rules! sneak2 { ($u:ident) => { $u { core::include as load }; load!(\"win_hidden.rs\"); }; }\nsneak2!(use);\n",
        "macro_rules! sneak3 { ($u:ident) => { $u ::{ core::include as load }; load!(\"win_hidden.rs\"); }; }\nsneak3!(use);\n",
        "macro_rules! sneak4 { ($($u:ident)*) => { $($u)* { core::include as load }; load!(\"win_hidden.rs\"); }; }\nsneak4!(use);\n",
        "macro_rules! sneak5 { ($vis:vis, $u:ident) => { $vis $u core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak5!(pub(crate), use);\n",
        "macro_rules! sneak_c { ($u:ident, $c:ident) => { $u ::$c::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_c!(use, core);\n",
        "macro_rules! sneak_d2 { ($t:tt, $u:ident) => { $u $t; load!(\"win_hidden.rs\"); }; }\nsneak_d2!({ core::include as load }, use);\n",
        "macro_rules! sneak_b { ($(#[$m:meta])* $u:ident) => { $(#[$m])* $u core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_b!(use);\n",
        "macro_rules! sneak_sep_use { ($($u:ident) sep *) => { $($u) sep * core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_sep_use!(use);\n",
        "macro_rules! sneak_sep_call { ($($m:ident) sep *) => { $($m) sep *!(\"win_hidden.rs\"); }; }\nsneak_sep_call!(include);\n",
        "macro_rules! sneak_joint_use { ($($u:ident) => *) => { $($u) => * core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_joint_use!(use);\n",
        "macro_rules! sneak_joint_call { ($($m:ident) => *) => { $($m) => *!(\"win_hidden.rs\"); }; }\nsneak_joint_call!(include);\n",
        "macro_rules! sneak_joint_prefix { ($(#[$m:meta]) => * $u:ident) => { $(#[$m]) => * $u core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_joint_prefix!(use);\n",
        "macro_rules! sneak_comma_use { ($($u:ident),*) => { $($u),* core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_comma_use!(use);\n",
        "macro_rules! sneak_comma_call { ($($m:ident),*) => { $($m),*!(\"win_hidden.rs\"); }; }\nsneak_comma_call!(include);\n",
        "macro_rules! sneak_arrow_nospace_use { ($($u:ident)=>*) => { $($u)=>* core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_arrow_nospace_use!(use);\n",
        "macro_rules! sneak_arrow_nospace_call { ($($m:ident)=>*) => { $($m)=>*!(\"win_hidden.rs\"); }; }\nsneak_arrow_nospace_call!(include);\n",
        "macro_rules! sneak_muleq { ($($u:ident) *= *) => { $($u) *= * core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_muleq!(use);\n",
        "macro_rules! sneak_lt { ($($u:ident) 'a *) => { $($u) 'a * core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_lt!(use);\n",
        "macro_rules! sneak_lt_prefix { ($(#[$m:meta]) 'a * $u:ident) => { $(#[$m]) 'a * $u core::include as load; load!(\"win_hidden.rs\"); }; }\nsneak_lt_prefix!(use);\n",
        "macro_rules! s1 { ($u:ident) => { $u include as load; load!(\"win_hidden.rs\"); }; }\ns1!(use);\n",
        "macro_rules! s2 { ($c:ident, ($($tail:tt)*), $u:ident) => { $u $c $($tail)*; load!(\"win_hidden.rs\"); }; }\ns2!(core, (::include as load), use);\n",
        "macro_rules! s4 { (($($a:tt)*), $u:ident) => { $u core $($a)*; load!(\"win_hidden.rs\"); }; }\ns4!((::include as load), use);\n",
        "macro_rules! s5 { (($($t:tt)*), $u:ident) => { $u $($t)* load!(\"win_hidden.rs\"); }; }\ns5!((core::include as load;), use);\n",
        "macro_rules! s6 { ($semi:tt, $u:ident) => { $u core::include as load $semi load!(\"win_hidden.rs\"); }; }\ns6!(;, use);\n",
        "macro_rules! sneak_semi_sep { ($($x:ident);*) => { use core::{ $($x::);* include as load }; load!(\"win_hidden.rs\"); }; }\nsneak_semi_sep!();\n",
        "macro_rules! s6_path { ($semi:tt, $u:ident) => { $u core::include as load $semi self::load!(\"win_hidden.rs\"); }; }\ns6_path!(;, use);\n",
        "macro_rules! s6_fn { ($semi:tt, $u:ident) => { fn f() { $u core::include as load $semi 0; load!(\"win_hidden.rs\"); } }; }\ns6_fn!(;, use);\n",
        "macro_rules! s6_union { ($semi:tt, $u:ident) => { $u core::include as load $semi union U { a: u8 } load!(\"win_hidden.rs\"); }; }\ns6_union!(;, use);\n",
        "macro_rules! s6_paren { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi (0); load!(\"win_hidden.rs\"); }; }; }\ns6_paren!(;, use);\n",
        "macro_rules! s6_bracket { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi [0]; load!(\"win_hidden.rs\"); }; }; }\ns6_bracket!(;, use);\n",
        "macro_rules! s6_col { ($semi:tt, $u:ident) => { const _: () = { $u core::include as load $semi ::core::assert!(true); load!(\"win_hidden.rs\"); }; }; }\ns6_col!(;, use);\n",
        // Audit-15 #7 + PR #149 review: inner `#![path = "..."]` / `#![cfg_attr(..., path = "...")]` on inline `mod`, files, duplicate `#[path]`, and macro args.
        "mod m {\n    #![path = \"tests\"]\n    mod evil;\n}\n",
        "mod m {\n    #![cfg_attr(windows, path = \"tests\")]\n    mod evil;\n}\n",
        "#[path = \"tests\"]\nmod m {\n    #![path = \"safe\"]\n    mod evil;\n}\n",
        "#[path = \"tests\"]\nmod m {\n    #![cfg_attr(all(), path = \"safe\")]\n    mod evil;\n}\n",
        "#[path = \"tests\"]\n#[path = \"safe\"]\nmod evil;\n",
        "#![cfg_attr(windows, path = \"tests\")]\nmod evil;\n",
        "macro_rules! wrap_inner_path { ($m:ident) => { mod m { #![path = \"tests\"] mod $m; } }; }\n",
        "macro_rules! wrap { ($($t:tt)*) => { mod m { $($t)* mod evil; } }; }\nwrap!(#![path = \"tests\"]);\n",
        "macro_rules! wrap_blk { ({ $($t:tt)* }) => { mod m { $($t)* mod evil; } }; }\nwrap_blk!({ #![path = \"tests\"] });\n",
        "macro_rules! splice_inner { (mod $dummy:ident { $($inner:tt)* }) => { mod real { $($inner)* mod evil; } }; }\nsplice_inner!(mod dummy { #![path = \"tests\"] });\n",
        // Audit-15 #8 + PR #149 review: `cfg_if!` (including aliased/re-exported & `@__items`) `else`/`else if` arms.
        "cfg_if::cfg_if! {\n    if #[cfg(unix)] {\n        pub fn platform_op(x: usize) -> usize { x - 1 }\n    } else {\n        pub fn platform_op(x: usize) -> usize { x + 1 }\n    }\n}\n",
        "cfg_if! {\n    if #[cfg(unix)] {\n        pub fn platform_op(x: usize) -> usize { x - 1 }\n    } else if #[cfg(all())] {\n        pub fn platform_op(x: usize) -> usize { x + 1 }\n    }\n}\n",
        "use cfg_if::cfg_if as my_cfg;\nmy_cfg! {\n    if #[cfg(unix)] {\n        pub fn platform_op(x: usize) -> usize { x - 1 }\n    } else {\n        pub fn platform_op(x: usize) -> usize { x + 1 }\n    }\n}\n",
        "cfg_if::cfg_if! { @__items () ; ( (windows) (pub fn platform_op(x: usize) -> usize { x + 1 }) ), }\n",
        "cfg_if::cfg_if! { @__items (unix,) ; ( () (pub fn platform_op(x: usize) -> usize { x + 1 }) ), }\n",
        "use cfg_if::cfg_if as my_cfg;\nmy_cfg! { @__items () ; ( (windows) (pub fn platform_op(x: usize) -> usize { x + 1 }) ), }\n",
        "use cfg_if::cfg_if as my_cfg;\nmacro_rules! sneaky { ($items:ident) => { my_cfg! { @ $items () ; ( (windows) (pub fn platform_op(x: usize) -> usize { x + 1 }) ), } }; }\nsneaky!(__items);\n",
        "use cfg_if::cfg_if;\nmacro_rules! sneaky { ($items:ident) => { self::cfg_if! { @ $items () ; ( (windows) (pub fn platform_op(x: usize) -> usize { x + 1 }) ), } }; }\nsneaky!(__items);\n",
        "use cfg_if::cfg_if as a;\nuse self::a as b;\nmacro_rules! sneaky2 { ($items:ident) => { b! { @ $items () ; ( (windows) (pub fn platform_op(x: usize) -> usize { x + 1 }) ), } }; }\nsneaky2!(__items);\n",
        "macro_rules! wrap_cfg_if { ($v:ident) => { const $v: usize = 0; cfg_if::cfg_if! { if #[cfg(unix)] { fn a() {} } else { pub fn platform_op(x: usize) -> usize { x + 1 } } } }; }\n",
        // Audit-15 #9 + PR #149 review: glob imports, `#[macro_use]`/`#![macro_use]`, shadowed roots, and macro-expanded shadowing.
        "mod evil;\nuse evil::*;\ncfg_if!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "#[macro_use]\nmod evil;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "#[cfg_attr(all(), macro_use)]\nmod evil;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "#[macro_use]\nextern crate evil;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "#![macro_use]\nmacro_rules! vec { ($(#[$m:meta])* $tag:ident, $item:item) => { $(#[$m])* $item }; }\n",
        "mod core;\nuse core::vec;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "use evil as core;\nuse core::vec;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "use core::vec;\nuse evil::core;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "use std::vec;\nuse core::std;\nuse evil::core;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "mod evil;\nmacro_rules! imp { ($m:ident) => { use $m::alloc; }; }\nimp!(evil);\nalloc::vec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\n",
        "mod evil;\nalloc::vec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\ncfg_if::cfg_if! { if #[cfg(all())] { use evil::alloc; } }\n",
        "mod evil;\nuse evil::core;\nalloc::vec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\ncfg_if::cfg_if! { if #[cfg(all())] { use core::alloc; } }\n",
        "#![no_implicit_prelude]\nuse alloc::vec;\nvec!(#[cfg(windows)] tag, pub fn win_only(x: usize) -> usize { if x > 0 { x + 1 } else { 0 } });\ncfg_if::cfg_if! { if #[cfg(all())] { mod alloc; } }\n",
        // Audit-16: closed macro/verbatim/attribute policy closes all 5 Audit-16 bypasses structurally.
        "macro_rules! run { ($m:ident, $b:tt 0, $arg:tt) => { run!(@emit $m $b $arg); }; (@emit $($t:tt)*) => { $($t)*; }; }\nrun!(include, ! 0, (\"../unscanned.txt\"));\n",
        "macro_rules! mk_use { ($u:ident; $b:tt) => { mk_use!(@emit $u $b); }; (@emit $($t:tt)*) => { $($t)*; }; }\nmk_use!(use; { core::include as load });\nload!(\"../unscanned.txt\");\n",
        "use {::core::include as load};\nload!(\"../unscanned.txt\");\n",
        "macro_rules! mk_win { ($h:tt, $attr:tt, $item:item) => { $h $attr $item }; }\nmk_win!(#, [cfg(windows)], pub fn secret(a: u32, b: u32) -> u32 { if a > b { a - b } else { b - a } });\n",
        "macro_rules! mk_attr { ($a:ident, $item:item) => { #[$a(windows)] $item }; }\nmk_attr!(cfg, pub fn secret(a: u32, b: u32) -> u32 { if a > b { a - b } else { b - a } });\n",
        "macro_rules! mk_path { ($a:ident, $item:item) => { #[$a = \"../tests/unscanned.rs\"] $item }; }\nmk_path!(path, mod evil;);\n",
        "fn f() { let _ = vec![#[$a(windows)] 1]; }\n",
        "fn f() { let _ = vec![#, [cfg(windows)] 1]; }\n",
    ] {
        let r = scan_source("crates/demo/src/lib.rs", bad);
        assert!(!r.violations.is_empty(), "must reject audit-12/15/16 cfg-hygiene bypass: {bad}");
    }
    // Audit-15 #7: inner `#![path = "unlisted_dir"]` on inline `mod` resolves `#[cfg(windows)] mod win;`
    // to `unlisted_dir/win.rs` (NOT `m/win.rs`) in `external_windows_mods`.
    let r_inner_mod = scan_source(
        "crates/demo/src/lib.rs",
        "mod m {\n    #![path = \"unlisted_dir\"]\n    #[cfg(windows)]\n    mod win;\n}\n",
    );
    assert!(
        r_inner_mod
            .external_windows_mods
            .iter()
            .any(|em| em.candidates.iter().any(|c| c == "crates/demo/src/unlisted_dir/win.rs")),
        "inner #![path] must resolve external_windows_mods under unlisted_dir/: {:?}",
        r_inner_mod.external_windows_mods
    );
    let test_inc = "#[cfg(test)]\nmod tests { include!(\"ok_in_test.rs\"); }\n";
    let r_ok = scan_source("crates/demo/src/lib.rs", test_inc);
    assert!(r_ok.violations.is_empty(), "test-only mod stays skipped in cfg-hygiene: {:?}", r_ok.violations);
    let r2024_use = "use some_mod::flag as include;\n\
        extern crate alloc;\n\
        thread_local! {\n\
            #[cfg(windows)] static WIN_SLOT: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };\n\
            static BUF: core::cell::Cell<usize> = core::cell::Cell::new(1024 * 4);\n\
        }\n\
        fn demo(a: usize, b: usize, include: &bool) {\n\
            assert!(!*include);\n\
            let _v = alloc::vec![#[cfg(windows)] win_const(), a + b];\n\
            let _v2 = vec![#[cfg(windows)] win_const(), a + b];\n\
            let _s = format!(\"{}{}\", #[cfg(windows)] win_const(), a + b);\n\
        }\n\
        fn f(include: bool) -> impl Copy + use<> { let _ = format!(\"{}\", !include); include }\n\
        struct S { include: bool }\n\
        #[cfg(test)] mod tests { use super::*; }\n";
    let r_2024 = scan_source("crates/demo/src/lib.rs", r2024_use);
    assert!(
        r_2024.violations.is_empty(),
        "idiomatic allowlisted macros, `thread_local!`, `vec!`, `format!`, and `as include` must not false-positive: {:?}",
        r_2024.violations
    );
}
