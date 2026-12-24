//! Every exclusion in `.cargo/mutants.toml` excludes something.
//!
//! **A pattern that matches no mutant is worse than no pattern**, because it reads as a decision that was
//! taken: the gate goes on reporting the survivor the exclusion was written for, and the next person reads
//! the comment above it and believes the question is settled. It has happened twice. `security.rs`'s two
//! patterns were written as `in <fn>`, which cargo-mutants prints only for a mutant *inside* a function, so
//! they matched nothing at all; and `tree.rs`'s was written with one backslash, which is not a TOML escape,
//! so the file stopped parsing and every mutants run failed instead.
//!
//! Both were found by CI rather than by the author, which is what this is for. It asks cargo-mutants itself
//! — `--re` filters by the same matching `--exclude-re` uses — so there is no second implementation of the
//! rule to disagree with the first.

use std::path::Path;
use std::process::Command;

/// The mutants of what chooses the processes a teardown signals (`crates/apack-os/src/signal.rs`).
///
/// **They never run with the whole suite.** A mutant that answers yes for any process makes processes
/// outside the session members, and the suite's teardown tests then SIGKILL them: it did, on a developer's
/// machine, before this pass existed. `.cargo/mutants.toml` excludes exactly this pattern (held by
/// [`check_exclusions`]) and [`selection`] runs these mutants against [`SELECTION_TESTS`] alone.
pub const SELECTION_RE: &str = r"^crates/apack-os/src/signal\.rs:[0-9]+:[0-9]+: replace (find_descendant_leader|still_running|kill_target|KillTarget::at) .*|^crates/apack-os/src/signal\.rs:.* in (find_descendant_leader|still_running|kill_target|KillTarget::at)$";

/// The only tests [`SELECTION_RE`]'s mutants run against: `signal::selection_tests`, which send no signal.
/// A filter that matches no test makes nextest refuse the run, so a renamed module fails this pass rather
/// than widening it to the suite.
pub const SELECTION_TESTS: &str = "package(apack-os) & test(/^signal::selection_tests::/)";

/// The file [`SELECTION_RE`]'s mutants are in
const SELECTION_FILE: &str = "crates/apack-os/src/signal.rs";

/// Where [`selection`]'s run writes, apart from the whole suite's run
const SELECTION_OUTPUT: &str = "target/mutants-selection";

/// `cargo xtask mutants-selection DIFF`: the change's process-selection mutants ([`SELECTION_RE`]), each
/// against [`SELECTION_TESTS`] alone. Fails on a survivor. They are Unix code, so Windows has none to run.
pub fn selection(root: &Path, diff: &str) -> Result<(), String> {
    if std::env::consts::OS == "windows" {
        println!("mutants of process selection: Unix code, none on Windows");
        return Ok(());
    }
    // Scoped to the one file as well as by the pattern: cargo-mutants 27.1 lets its `delete field … from
    // struct` mutants through `--re` ([`chosen`]), and those of other crates would otherwise join this run,
    // where no test of theirs is selected and the unmutated baseline fails.
    let scope =
        ["mutants", "--workspace", "--no-config", "--in-diff", diff, "--file", SELECTION_FILE, "--re", SELECTION_RE];
    let list = |pattern: &str| -> Result<Vec<String>, String> {
        let listed = Command::new("cargo")
            .args(&scope[..scope.len() - 1])
            .args([pattern, "--list"])
            .current_dir(root)
            .output()
            .map_err(|e| format!("listing the process-selection mutants didn't start: {e}"))?;
        if !listed.status.success() {
            return Err(format!(
                "listing the process-selection mutants failed ({}): {}",
                listed.status,
                String::from_utf8_lossy(&listed.stderr).trim()
            ));
        }
        Ok(crate::pre_push::survivors(&String::from_utf8_lossy(&listed.stdout))
            .into_iter()
            .map(str::to_owned)
            .collect())
    };
    let count = chosen(&list(SELECTION_RE)?, &list(MATCHES_NOTHING)?);
    if count == 0 {
        println!("mutants of process selection: the change has none");
        return Ok(());
    }
    println!("mutants of process selection: {count}, against signal::selection_tests alone");
    let status = Command::new("cargo")
        .args(scope)
        .args([
            "--test-tool",
            "nextest",
            "--profile",
            "mutants",
            "--output",
            SELECTION_OUTPUT,
            "--",
            "-E",
            SELECTION_TESTS,
        ])
        .current_dir(root)
        .status()
        .map_err(|e| format!("mutants of process selection didn't start: {e}"))?;
    if !matches!(status.code(), Some(0 | 3)) {
        return Err(format!("mutants of process selection failed ({status})"));
    }
    let missed = format!("{SELECTION_OUTPUT}/mutants.out/missed.txt");
    let listed = std::fs::read_to_string(root.join(&missed)).map_err(|e| format!("{missed}: {e}"))?;
    let alive = crate::pre_push::survivors(&listed);
    if !alive.is_empty() {
        return Err(format!(
            "{} process-selection mutants survived signal::selection_tests:\n  {}\nKill each with a test there \
             that sends no signal",
            alive.len(),
            alive.join("\n  ")
        ));
    }
    println!("mutants of process selection passed");
    Ok(())
}

/// That `.cargo/mutants.toml` keeps [`SELECTION_RE`]'s mutants out of the whole suite's run.
fn selection_excluded(patterns: &[String]) -> Result<(), String> {
    if patterns.iter().any(|p| p == SELECTION_RE) {
        Ok(())
    } else {
        Err(format!(
            "{CONFIG} must exclude the process-selection mutants exactly as `cargo xtask mutants-selection` runs \
             them, so the whole suite never signals with one: add '{SELECTION_RE}'"
        ))
    }
}

/// Where the exclusions are declared, and the key that holds them.
const CONFIG: &str = ".cargo/mutants.toml";
const KEY: &str = "exclude_re = [";

/// Each exclusion, as cargo-mutants receives it.
///
/// The block is read rather than the whole file parsed, and **anything in it that is neither a comment nor
/// a quoted string is a refusal**: a loose scan that skipped what it did not recognise could check nothing
/// and say so in the same words as checking everything.
pub fn exclusions(config: &str) -> Result<Vec<String>, String> {
    let block = config
        .split_once(KEY)
        .ok_or_else(|| format!("{CONFIG} declares no {KEY}; this check has lost its subject"))?
        .1
        .split_once("\n]")
        .ok_or_else(|| format!("{CONFIG}'s {KEY} is never closed"))?
        .0;
    let mut patterns = Vec::new();
    for line in block.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let entry = line.strip_suffix(',').unwrap_or(line);
        let pattern = if let Some(literal) = entry.strip_prefix('\'').and_then(|rest| rest.strip_suffix('\'')) {
            literal.to_owned()
        } else if let Some(basic) = entry.strip_prefix('"').and_then(|rest| rest.strip_suffix('"')) {
            unescape_toml_basic(basic)
        } else {
            return Err(format!("{CONFIG}: `{line}` is neither a comment nor a quoted pattern"));
        };
        patterns.push(pattern);
    }
    if patterns.is_empty() {
        return Err(format!("{CONFIG} excludes nothing, so there is nothing to check"));
    }
    Ok(patterns)
}

fn unescape_toml_basic(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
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
    out
}

/// A pattern no mutant's name can match: what cargo-mutants lists for it, it lists whatever it is asked.
const MATCHES_NOTHING: &str = r"[^\s\S]";

/// Lists the mutants cargo-mutants answers `pattern` with, with the config out of the way so an exclusion
/// cannot hide itself.
fn listed(root: &Path, pattern: &str) -> Result<Vec<String>, String> {
    let output = Command::new("cargo")
        .args(["mutants", "--workspace", "--list", "--no-config", "--re", pattern])
        .current_dir(root)
        .output()
        .map_err(|error| format!("cargo mutants didn't start: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo mutants --list refused `{pattern}`: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect())
}

/// How many of the mutants `listing` names a pattern chose: the ones not in `unfiltered`, which is what
/// cargo-mutants lists for a pattern that can match nothing.
///
/// **cargo-mutants 27.1 lists some mutants whatever it is asked** (its `delete field … from struct`
/// mutants pass `--re` and `--exclude-re` alike), so a count of every line it prints is never zero and no
/// pattern would ever read as dead. Those mutants are not a pattern's doing, and an exclusion written for
/// one excludes nothing, so they count for no pattern.
pub fn chosen(listing: &[String], unfiltered: &[String]) -> usize {
    listing.iter().filter(|mutant| !unfiltered.contains(mutant)).count()
}

/// The verdict, over whatever counts the mutants are: separated from the subprocess so the decision can be
/// driven with counts of its own, which is the only way to see this check fail without a dead pattern
/// committed to the file it reads.
pub fn verdict(patterns: &[String], count: impl Fn(&str) -> Result<usize, String>) -> Result<(), String> {
    // The whole population first: a mutants run that lists nothing would make every pattern look dead
    if count(".")? == 0 {
        return Err("cargo mutants --list found no mutants at all; this check looked at nothing".to_owned());
    }
    let dead = patterns
        .iter()
        .filter_map(|pattern| match count(pattern) {
            Ok(0) => Some(Ok(pattern.clone())),
            Ok(_) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>, String>>()?;
    if dead.is_empty() {
        println!("{CONFIG}: {} exclusions, each excluding something", patterns.len());
        return Ok(());
    }
    Err(format!(
        "{CONFIG}: {} of {} exclusions match no mutant, so they exclude nothing and the gate still reports \
         what they were written for:\n  {}",
        dead.len(),
        patterns.len(),
        dead.join("\n  ")
    ))
}

/// The files only Windows compiles (`.cargo/windows-only`), whose mutants a run elsewhere leaves out.
pub const WINDOWS_ONLY: &str = ".cargo/windows-only";

/// The files `WINDOWS_ONLY` lists: each line that is neither blank nor a comment.
pub fn windows_only(listed: &str) -> Vec<String> {
    listed.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with('#')).map(str::to_owned).collect()
}

/// The same, read from where they are listed, refusing a list that names nothing or a file that is not
/// there: a run told to leave out a file that has gone leaves out nothing, and says it did.
pub fn windows_only_files(root: &Path) -> Result<Vec<String>, String> {
    let listed =
        std::fs::read_to_string(root.join(WINDOWS_ONLY)).map_err(|error| format!("{WINDOWS_ONLY}: {error}"))?;
    let files = windows_only(&listed);
    if files.is_empty() {
        return Err(format!("{WINDOWS_ONLY} lists no file, so there is nothing to leave out"));
    }
    let gone: Vec<&String> = files.iter().filter(|file| !root.join(file).is_file()).collect();
    if !gone.is_empty() {
        return Err(format!("{WINDOWS_ONLY} lists files that are not there: {gone:?}"));
    }
    Ok(files)
}

/// Linux-only epoll poller excluded from mutation runs on non-Linux Unix hosts (e.g. macOS).
pub const LINUX_ONLY_EPOLL: &str = "crates/apack-os/src/pty_poller_epoll.rs";

/// Platform-scoped `cargo mutants` filter arguments paired with `--in-diff`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MutantScope {
    /// No changed Rust files are mutatable on this host OS (e.g., Unix-only diff on Windows).
    None,
    /// CLI filter flags (`--file <f>` on Windows, `--exclude <f>` on Unix).
    Args(Vec<String>),
}

/// Computes the platform-appropriate `cargo mutants` scoping flags for a diff. The caller pairs them
/// with `--in-diff` of the change, so only the change's lines are mutated, as the push and pull-request
/// jobs of `.github/workflows/mutants.yml` do (a dispatch there names whole files instead):
/// - On Windows, scope strictly to changed `.cargo/windows-only` files via `--file` so
///   uncompiled `#[cfg(unix)]` code never produces false-positive missed mutants (the Windows job
///   passes the same `--file`s with its `--in-diff`).
/// - On Linux, exclude `.cargo/windows-only` (the Linux job leaves them out of its diff instead).
/// - On other Unix hosts (e.g. macOS), also exclude [`LINUX_ONLY_EPOLL`], which CI never needs to.
pub fn scope_for_platform(os: &str, changed_files: &[String], windows_only: &[String]) -> MutantScope {
    if os == "windows" {
        let mut matched: Vec<String> = Vec::new();
        for file in changed_files {
            let norm = file.replace('\\', "/");
            if windows_only.iter().any(|w| w == &norm) && !matched.contains(&norm) {
                matched.push(norm);
            }
        }
        if matched.is_empty() {
            return MutantScope::None;
        }
        let mut args = Vec::with_capacity(matched.len() * 2);
        for file in matched {
            args.push("--file".to_owned());
            args.push(file);
        }
        return MutantScope::Args(args);
    }
    let mut args = Vec::with_capacity((windows_only.len() + 1) * 2);
    for file in windows_only {
        args.push("--exclude".to_owned());
        args.push(file.clone());
    }
    if os != "linux" {
        args.push("--exclude".to_owned());
        args.push(LINUX_ONLY_EPOLL.to_owned());
    }
    MutantScope::Args(args)
}

/// Fails naming every exclusion that excludes nothing, and every Windows-only file that is not there.
pub fn check_exclusions(root: &Path) -> Result<(), String> {
    let config = std::fs::read_to_string(root.join(CONFIG)).map_err(|error| format!("{CONFIG}: {error}"))?;
    windows_only_files(root)?;
    let patterns = exclusions(&config)?;
    selection_excluded(&patterns)?;
    let unfiltered = listed(root, MATCHES_NOTHING)?;
    verdict(&patterns, |pattern| Ok(chosen(&listed(root, pattern)?, &unfiltered)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_process_selection_mutants_must_be_excluded_exactly_as_their_pass_runs_them() {
        assert!(selection_excluded(&["a".to_owned(), SELECTION_RE.to_owned()]).is_ok());
        assert!(selection_excluded(&["a".to_owned()]).is_err());
        let widened = format!("{SELECTION_RE}|x");
        assert!(selection_excluded(&[widened]).is_err(), "only the pattern the pass runs counts");
    }

    #[test]
    fn scope_for_platform_windows_linux_macos() {
        let win_only = vec![
            "crates/apack-os/src/pty_windows.rs".to_owned(),
            "crates/apack-os/src/transport_windows.rs".to_owned(),
        ];

        // Windows: Unix-only / mixed diff yields MutantScope::None (no false-positive Unix survivors).
        let unix_only = vec![
            "crates/apack-os/src/pty_poller.rs".to_owned(),
            "crates/apack-os/src/image_sources/posix.rs".to_owned(),
            "crates/apack-core/src/session.rs".to_owned(),
        ];
        assert_eq!(scope_for_platform("windows", &unix_only, &win_only), MutantScope::None);

        // Windows: mixed diff touching a windows-only file scopes strictly to that file via --file,
        // normalizing backslashes and deduplicating.
        let mixed = vec![
            "crates/apack-os/src/pty_poller.rs".to_owned(),
            r"crates\apack-os\src\transport_windows.rs".to_owned(),
            "crates/apack-os/src/transport_windows.rs".to_owned(),
        ];
        assert_eq!(
            scope_for_platform("windows", &mixed, &win_only),
            MutantScope::Args(vec!["--file".to_owned(), "crates/apack-os/src/transport_windows.rs".to_owned()])
        );

        // Linux: excludes .cargo/windows-only (keeps epoll poller in scope).
        assert_eq!(
            scope_for_platform("linux", &mixed, &win_only),
            MutantScope::Args(vec![
                "--exclude".to_owned(),
                "crates/apack-os/src/pty_windows.rs".to_owned(),
                "--exclude".to_owned(),
                "crates/apack-os/src/transport_windows.rs".to_owned(),
            ])
        );

        // macOS / other Unix: excludes .cargo/windows-only AND Linux-only epoll poller.
        assert_eq!(
            scope_for_platform("macos", &mixed, &win_only),
            MutantScope::Args(vec![
                "--exclude".to_owned(),
                "crates/apack-os/src/pty_windows.rs".to_owned(),
                "--exclude".to_owned(),
                "crates/apack-os/src/transport_windows.rs".to_owned(),
                "--exclude".to_owned(),
                LINUX_ONLY_EPOLL.to_owned(),
            ])
        );
    }
}
