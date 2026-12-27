//! `pre-push`: the checks CI fails a change on that this platform can run, in one command, cheapest first,
//! stopping at the first that fails, the change's mutants included, which nothing else runs before a push.
//!
//! What it does not run is CI's alone: the other platforms' suites and Windows clippy, the libFuzzer
//! `fuzz-smoke` and the AddressSanitizer suite (nightly), and the Playwright `view-e2e`. They are left out so
//! a push is not slowed by them; `cargo xtask check-windows` and `cargo xtask fuzz-smoke` run two of them
//! locally on request. Everything in `crates/apack-os/src/tree_windows.rs` and every
//! ConPTY claim is Windows-only by construction, so a change there is proven by a Windows run or not at all
//! (`CLAUDE.md`, "A platform claim is made on that platform").

use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Where the diff a mutants run reads goes
const CHANGE_DIFF: &str = "target/pre-push/change.diff";

/// Where cargo-mutants lists the mutants the suite passed, one a line (`output` in `.cargo/mutants.toml`)
const SURVIVORS: &str = "target/mutants.out/missed.txt";

/// The mutants a run left alive, from the list it wrote.
///
/// **The list, because the exit code cannot say.** cargo-mutants exits 3 when any mutant timed out and 2
/// when any survived, and 3 wins when a run has both: a change with a hung mutant and a survivor exits
/// exactly as a change with only the hung one does.
pub fn survivors(listed: &str) -> Vec<&str> {
    listed.lines().map(str::trim).filter(|line| !line.is_empty()).collect()
}

/// One check: what it is called, and the command it runs from the workspace root
struct Step {
    name: &'static str,
    command: &'static [&'static str],
}

const fn step(name: &'static str, command: &'static [&'static str]) -> Step {
    Step { name, command }
}

/// As CI runs them (`.github/workflows/ci.yml`): the cheap checks, then the suites
const FIRST: &[Step] = &[
    step("locked dependencies", &["cargo", "fetch", "--locked"]),
    step("format", &["cargo", "fmt", "--all", "--check"]),
    step("clippy", &["cargo", "clippy", "--locked", "--workspace", "--all-targets", "--", "-D", "warnings"]),
];

const THEN: &[Step] = &[
    step("tests", &["cargo", "nextest", "run", "--locked", "--workspace"]),
    step("doc tests", &["cargo", "test", "--locked", "--workspace", "--doc"]),
    // The view (`view/`), which is npm's rather than cargo's: its suite reads the vectors the tests above
    // hold to the encoder, so it runs after them. Installed from its lockfile, as CI installs it
    step("view: locked dependencies", &["npm", "--prefix", "view", "ci", "--no-audit", "--no-fund"]),
    step("view: types", &["npm", "--prefix", "view", "run", "typecheck"]),
    step("view: tests", &["npm", "--prefix", "view", "test"]),
    step("view: build", &["npm", "--prefix", "view", "run", "build"]),
    // The broker's npm package (`node/`): its runtime entry and the release's packing, which need no install
    step("node: tests", &["npm", "--prefix", "node", "test"]),
    // The release build, which is what `binaries.yml` publishes and the app runs. Last because it is the longest
    step("release build", &["cargo", "build", "--release", "--locked", "--bin", "apack-terminal"]),
];

/// A repository check this task runs in-process, by the name it prints
pub type Check<'a> = (&'a str, &'a dyn Fn() -> Result<(), String>);

/// Resolves a step executable name for `os` (on Windows, `npm` is shipped as `npm.cmd`, which
/// `std::process::Command` only resolves when the `.cmd` suffix is explicit).
pub fn resolve_program<'a>(os: &str, program: &'a str) -> &'a str {
    if os == "windows" && program == "npm" { "npm.cmd" } else { program }
}

/// Returns extra default environment variables for `program` on `os` (matching `.github/workflows/ci.yml`
/// and `mutants.yml`: Windows builds `libghostty-vt` with `GHOSTTY_VT_RS_SYS_OPTIMIZE=fast` unless the
/// caller already overrode it so debug-Zig scrollback tests do not time out).
pub fn platform_default_env(
    os: &str,
    program: &str,
    has_optimize_env: bool,
) -> &'static [(&'static str, &'static str)] {
    if os == "windows" && program == "cargo" && !has_optimize_env {
        &[("GHOSTTY_VT_RS_SYS_OPTIMIZE", "fast")]
    } else {
        &[]
    }
}

fn run(root: &Path, step: &Step) -> Result<(), String> {
    let (program, args) = step.command.split_first().expect("a step runs something");
    let executable = resolve_program(std::env::consts::OS, program);
    let defaults =
        platform_default_env(std::env::consts::OS, program, std::env::var_os("GHOSTTY_VT_RS_SYS_OPTIMIZE").is_some());
    let started = Instant::now();
    println!("pre-push: {}", step.name);
    let status = Command::new(executable)
        .args(args.iter().copied())
        .envs(defaults.iter().copied())
        .current_dir(root)
        .status()
        .map_err(|e| format!("pre-push: {} didn't start: {e}", step.name))?;
    if !status.success() {
        return Err(format!("pre-push: {} failed ({status}): the push would fail CI", step.name));
    }
    println!("pre-push: {} passed in {:.0?}", step.name, started.elapsed());
    Ok(())
}

/// The files with changes not committed, a new one git was never told of among them: what is checked has to be what is
/// pushed, and the change's mutants are read from what is committed alone
fn uncommitted(root: &Path) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git status: {e}"))?;
    if !output.status.success() {
        return Err(format!("git status failed: {}", String::from_utf8_lossy(&output.stderr)));
    }
    Ok(String::from_utf8_lossy(&output.stdout).lines().map(str::to_owned).collect())
}

/// The change against `base`, as cargo-mutants reads it: a mutant outside what changed is not this push's
/// to answer for, and a whole-repository run is minutes of mutants nobody edited
fn mutants_of_the_change(root: &Path, base: &str) -> Result<(), String> {
    let diff = root.join(CHANGE_DIFF);
    std::fs::create_dir_all(diff.parent().expect("a parent")).map_err(|e| format!("{CHANGE_DIFF}: {e}"))?;
    let output = Command::new("git")
        .args(["diff", "--merge-base", base, "--", "*.rs"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git diff against {base}: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "git diff against {base} failed: {}; is {base} fetched?",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    if output.stdout.is_empty() {
        println!("pre-push: mutants of the change: the change touches no Rust");
        return Ok(());
    }
    std::fs::write(&diff, &output.stdout).map_err(|e| format!("{CHANGE_DIFF}: {e}"))?;
    // Before the whole suite's pass, which excludes them: what chooses the processes a teardown signals,
    // against the tests that send no signal
    crate::mutants::selection(root, CHANGE_DIFF)?;

    // **A timeout is a kill, so this fails on a survivor and not on one.** cargo-mutants exits 2 for a
    // mutant the suite passed and 3 for one that made it stop ending — and the second is nextest's deadline
    // catching it, which is what `.config/nextest.toml` is for: codec and credit-accounting mutants hang by
    // design. Treating any non-zero exit as failure made this refuse a change whose every mutant was
    // accounted for (15 caught, 3 timed out, none missed), which is how it was found.
    // `.github/workflows/mutants.yml` tolerates the same code for the same reason.
    // What a pass that was ended left in the system's temporary directory, which nothing else removes
    let cleared = crate::leftovers::clear_in(root, &std::env::temp_dir())?;
    if cleared > 0 {
        println!("pre-push: removed {cleared} working copies an earlier mutants run left behind");
    }
    let started = Instant::now();
    println!("pre-push: mutants of the change");
    let changed = Command::new("git")
        .args(["diff", "--merge-base", base, "--name-only", "--diff-filter=d", "--", "*.rs"])
        .current_dir(root)
        .output()
        .map_err(|e| format!("git diff --name-only against {base}: {e}"))?;
    if !changed.status.success() {
        return Err(format!(
            "git diff --name-only against {base} failed: {}",
            String::from_utf8_lossy(&changed.stderr).trim()
        ));
    }
    let changed_files: Vec<String> = String::from_utf8_lossy(&changed.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let windows_only = crate::mutants::windows_only_files(root)?;
    let platform_args = match crate::mutants::scope_for_platform(std::env::consts::OS, &changed_files, &windows_only) {
        crate::mutants::MutantScope::None => {
            println!("pre-push: mutants of the change: the change has none for this platform");
            return Ok(());
        }
        crate::mutants::MutantScope::Args(args) => args,
    };
    // **Asked first whether the change has any**, because a run with none writes no list, and a missing list
    // is otherwise read as a run that failed. A change that only deletes Rust is the case: it touches Rust and
    // leaves nothing to mutate
    let listed = Command::new("cargo")
        .args(["mutants", "--workspace", "--list", "--in-diff", CHANGE_DIFF])
        .args(&platform_args)
        .current_dir(root)
        .output()
        .map_err(|e| format!("pre-push: listing the change's mutants didn't start: {e}"))?;
    if !listed.status.success() {
        return Err(format!(
            "pre-push: listing the change's mutants failed ({}): {}",
            listed.status,
            String::from_utf8_lossy(&listed.stderr).trim()
        ));
    }
    if survivors(&String::from_utf8_lossy(&listed.stdout)).is_empty() {
        println!("pre-push: mutants of the change: the change has none");
        return Ok(());
    }
    let defaults =
        platform_default_env(std::env::consts::OS, "cargo", std::env::var_os("GHOSTTY_VT_RS_SYS_OPTIMIZE").is_some());
    let status = Command::new("cargo")
        .args(["mutants", "--workspace", "--in-diff", CHANGE_DIFF])
        .args(&platform_args)
        .envs(defaults.iter().copied())
        .current_dir(root)
        .status()
        .map_err(|e| format!("pre-push: mutants of the change didn't start: {e}"))?;
    let timed_out = match status.code() {
        Some(0) => false,
        Some(3) => true,
        _ => {
            return Err(format!(
                "pre-push: mutants of the change failed ({status}): the push would fail CI. A survivor is \
                 killed, or excluded in .cargo/mutants.toml with the reason"
            ));
        }
    };
    // A run that wrote no list is not a run with no survivors
    let listed = std::fs::read_to_string(root.join(SURVIVORS))
        .map_err(|e| format!("pre-push: {SURVIVORS}: {e}; the mutants run left nothing to read a survivor from"))?;
    let alive = survivors(&listed);
    if !alive.is_empty() {
        return Err(format!(
            "pre-push: {} of the change's mutants survived, behind a timeout's exit code:\n  {}\nA survivor is \
             killed, or excluded in .cargo/mutants.toml with the reason",
            alive.len(),
            alive.join("\n  ")
        ));
    }
    println!(
        "pre-push: mutants of the change passed in {:.0?}{}",
        started.elapsed(),
        if timed_out {
            "; some timed out, which is the suite's deadline catching them rather than a survivor"
        } else {
            ""
        }
    );
    Ok(())
}

/// `cargo xtask pre-push [--base REF]`: REF is what the change merges into, origin/master unless given,
/// against which its mutants are read
pub fn pre_push(root: &Path, args: &[String], checks: &[Check<'_>]) -> Result<(), String> {
    let base = match args {
        [] => "origin/master".to_owned(),
        [flag, base] if flag == "--base" => base.clone(),
        _ => return Err("usage: cargo xtask pre-push [--base REF]".to_owned()),
    };
    let dirty = uncommitted(root)?;
    if !dirty.is_empty() {
        return Err(format!("pre-push checks what is committed; commit or set aside first:\n{}", dirty.join("\n")));
    }
    let started = Instant::now();
    for step in FIRST {
        run(root, step)?;
    }
    for (name, check) in checks {
        println!("pre-push: {name}");
        check().map_err(|e| format!("pre-push: {name} failed: {e}"))?;
    }
    for step in THEN {
        run(root, step)?;
    }
    mutants_of_the_change(root, &base)?;
    println!("pre-push: everything passed in {:.0?}", started.elapsed());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{platform_default_env, resolve_program, uncommitted};
    use std::process::Command;

    #[test]
    fn a_file_git_was_never_told_of_is_not_committed_and_an_ignored_one_is_no_change() {
        let repo = tempfile::tempdir().unwrap();
        let git = |args: &[&str]| {
            let ran = Command::new("git").args(args).current_dir(repo.path()).output().unwrap();
            assert!(ran.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&ran.stderr));
        };
        let write = |name: &str| std::fs::write(repo.path().join(name), "target\n").unwrap();
        git(&["init", "--quiet"]);
        write(".gitignore");
        write("lib.rs");
        git(&["add", "."]);
        git(&["-c", "user.name=t", "-c", "user.email=t@localhost", "commit", "--quiet", "--no-gpg-sign", "-m", "t"]);
        write("target");
        assert_eq!(uncommitted(repo.path()).unwrap(), Vec::<String>::new());
        write("forgotten.rs");
        assert_eq!(uncommitted(repo.path()).unwrap(), ["?? forgotten.rs"]);
        std::fs::write(repo.path().join("lib.rs"), "changed\n").unwrap();
        assert_eq!(uncommitted(repo.path()).unwrap(), [" M lib.rs", "?? forgotten.rs"]);
    }

    #[test]
    fn resolve_program_maps_npm_to_npm_cmd_on_windows_only() {
        assert_eq!(resolve_program("windows", "npm"), "npm.cmd");
        assert_eq!(resolve_program("windows", "cargo"), "cargo");
        assert_eq!(resolve_program("linux", "npm"), "npm");
        assert_eq!(resolve_program("macos", "npm"), "npm");
        assert_eq!(platform_default_env("windows", "cargo", false), &[("GHOSTTY_VT_RS_SYS_OPTIMIZE", "fast")]);
        assert_eq!(platform_default_env("windows", "cargo", true), &[]);
        assert_eq!(platform_default_env("windows", "npm", false), &[]);
        assert_eq!(platform_default_env("linux", "cargo", false), &[]);
    }
}
