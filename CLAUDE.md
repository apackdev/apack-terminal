# CLAUDE.md

`apack-terminal` is a sharded, sans-IO terminal broker in Rust paired with the thin TypeScript renderer
`@apackdev/terminal-view`. Read [`docs/architecture/design.md`](docs/architecture/design.md) before changing
anything, and the document that owns the area you are changing — [`protocol.md`](docs/architecture/protocol.md),
[`views.md`](docs/architecture/views.md), [`testing.md`](docs/architecture/testing.md).

## Layout

| Path | What it is |
|---|---|
| `src/main.rs`, `tests/cli.rs` | root `apack-terminal` binary crate (`serve`, `proxy`, `inspect`, `version`) and end-to-end CLI tests |
| `crates/apack-proto/` | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`: 14-byte length-prefixed binary framing + `FIN_FRAME`, canonical LEB128 varints, `PROTOCOL_VERSION = 1` messages, `PackedRow`, bounded decode caps |
| `crates/apack-core/` | `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`: pure sans-IO `BrokerCore` & `SessionMachine` state machines, HMAC-SHA256 handshake (`auth.rs`), leases (`lease.rs`), typestate vouched/claimed shell markers (`marks.rs`), OSC 7501 status table (`status.rs`), adaptive BDP `FrameCredit` + byte-credit flow control (`flow.rs`), `VtEngine` trait (`vt.rs`), `TimerWheel` (`time.rs`) |
| `crates/apack-sim/` | deterministic discrete-event simulator (`SimWorld`), virtual clock, arbitrary byte-chunk fuzzing, slow-consumer/flood chaos harness, mock `VtEngine` |
| `crates/apack-vt-ghostty/` | `libghostty-vt` (`ghostty-vt-rs-sys 0.3.0`) adapter: single-pass `PackedRow` extraction, global 256 MiB content-addressed `ImageStore`, zero file/SHM reads, Kitty graphics placeholders, bounded binary snapshots |
| `crates/apack-os/` | OS boundary: `KillTarget` + POSIX signal guard (`signal.rs`), process trees (`tree.rs`, `tree_windows.rs`), PTYs/ConPTY (`pty.rs`, `pty_unix.rs`, `pty_windows.rs`, `conpty_windows.rs`), `PtyPoller` (`pty_poller.rs`, `pty_poller_epoll.rs`), the descriptor limit and what a child inherits (`descriptors.rs`), noticing that nothing reads an output any more (`unread.rs`), ACL-hardened sockets/pipes & single-instance lock (`transport.rs`, `transport_windows.rs`, `security.rs`, `security_windows.rs`), `image_sources/`. All 8 Windows-only files are listed in `.cargo/windows-only` |
| `crates/apack-wal/` | `#![forbid(unsafe_code)]`: immutable segmented WAL (`meta.apkm`, `seg-*.apks`, `blobs/`), Castagnoli CRC32C framing, dual-layer `Keyframe`, $O(1)$ budget eviction, crash-safe tail truncation, async writer worker |
| `crates/apack-broker/` | sharded I/O runtime (`runtime.rs`, `transport_loop.rs`, `transport_windows.rs`, `shard/`, `shard_windows.rs`), CLI config (`config.rs`), multiplexed `proxy` (`proxy.rs`), live `inspect` (`inspect.rs`), typed Rust client (`client.rs`), golden vector test (`tests/wire_vectors.rs`) |
| `node/` | `@apackdev/terminal` npm package: `brokerBinary()` locator (`index.js`, `index.d.ts`), **generated** `node/wire-vectors.json`, and release packing/smoke scripts (`node/release/`) |
| `view/` | `@apackdev/terminal-view` npm package: binary wire codec (`src/wire/`, where `constants.ts`, `types.ts`, and `messages.ts` are **generated** by `cargo xtask generate`), multiplexed `TerminalClient` & `BrokerSessionSource` (`src/broker/client.ts`), `RowStore`, `Viewport`, `Input`, `Selection`, `links.ts`, `CanvasPainter`, `WebGL2AtlasPainter`, `ShelfPacker`, `createPainter` |
| `xtask/` | workspace tasks (`pre-push`, `generate`, `check-generated`, `check-safety`, `check-cfg-hygiene`, `check-versions`, `check-workflows`, `check-windows`, `notices`, `check-notices`, `check-exclusions`, `mutants-selection`, `clear-mutants`, `fuzz-smoke`, `bench`, `vt-prebuilt`) |
| `fuzz/` | standalone libFuzzer workspace (`wire`, `wal`, `vt`, `kitty_apc`, `snapshot`, `marks`, `broker_core`, `session_status`) run on PRs/pushes via `fuzz-smoke` in `.github/workflows/ci.yml` and nightly by `.github/workflows/fuzz.yml` |
| `windows/conpty/`, `crates/apack-os/build.rs` | bundled Microsoft ConPTY (`conpty.dll`, `OpenConsole.exe`) copied beside Windows binaries & test executables by `crates/apack-os/build.rs` |
| `about.toml`, `about.hbs`, `licenses/` | third-party license config and verbatim non-crate notices used by `cargo xtask notices` |
| `THIRD-PARTY-NOTICES`, `COPYRIGHT-rust-library.html` | **generated** by `cargo xtask notices`; shipped beside every platform binary in `binaries.yml` |

## Checks

**Run `cargo xtask pre-push` before every push.** It runs, cheapest first, this platform's checks from CI's
`checks`, `platforms`, `view` and `node` jobs (format, clippy, the repository checks, the suite, the view and
node suites, the release build) and `cargo mutants` on the diff, and refuses a dirty working tree. It does not
run what needs another platform or a nightly toolchain, which only CI runs: the other platforms' suites and
Windows clippy (`cargo xtask check-windows` cross-checks Windows locally), the libFuzzer `fuzz-smoke`
(`cargo xtask fuzz-smoke`), the AddressSanitizer suite, and the Playwright `view-e2e`. Any surviving mutant must be
killed by a test or excluded in `.cargo/mutants.toml` with a concrete reason verified by `cargo xtask check-exclusions`.

**Process-control mutation safety.** Because the test suite executes real process signals, mutating a signal
target could broadcast `kill(0)` or `kill(-1)` to the host workstation. These invariants prevent this and
must be preserved across any change to `crates/apack-os`:

- **`SignalTarget` and `KillTarget` make `0` and `-1` unrepresentable.** `apack_proto::types::SignalTarget`
  wraps a strictly positive `NonZeroI32` (`SignalTarget::new`), and `apack_os::signal::KillTarget` wraps a
  private `i32` constructed only through `KillTarget::at` / `kill_target` (neither implements `Default`) — so
  mutants returning `Ok(Default::default())` fail to compile.
- **What chooses a signal's target never meets the tests that send signals under a mutant.** The mutants of
  `KillTarget::at` and `kill_target` (the guard against `0`, `1` and `-1`), `find_descendant_leader` (which
  processes are a session's) and `still_running` (that a PID was not reused) are excluded from the suite's
  run and run by `cargo xtask mutants-selection` against `signal::selection_tests` alone, which send no
  signal; pre-push and `mutants.yml` run it. A mutant there that answers yes for any process made every
  process the user owned a session member, and the teardown tests SIGKILLed them. A new function that
  decides which processes are signalled joins that set, with pure tests in that module.
- **Integration brokers run in isolated sessions (`setsid`)**, so no group signal can escape to the test runner.

```sh
cargo xtask pre-push                                     # full pre-push gate + diff mutants
cargo nextest run --workspace                            # full Rust suite (isolated processes)
cargo clippy --workspace --all-targets -- -D warnings    # zero warnings across all targets
cargo fmt --all --check                                  # formatting pinned by rustfmt.toml
cargo xtask generate                                     # regenerate TS wire files & node/wire-vectors.json
cargo xtask check-generated                              # fail if generated TS wire files or wire vectors drifted
cargo xtask check-safety                                 # fail if any unsafe lacks a SAFETY comment
cargo xtask check-cfg-hygiene                            # fail if mutable Windows-only code leaks outside .cargo/windows-only
cargo xtask check-versions                               # fail if crate/npm package versions drift from lockstep
cargo xtask check-workflows                              # fail if a workflow action or image is not pinned by SHA/digest
cargo xtask check-windows                                # cross-check Windows target compilation
cargo xtask notices                                      # regenerate THIRD-PARTY-NOTICES & stdlib HTML
cargo xtask check-notices                                # fail if notices drifted
cargo xtask check-exclusions                             # fail if any mutants exclusion matches nothing
cargo xtask mutants-selection DIFF                       # signal-target mutants, against tests that send no signal
cargo xtask clear-mutants                                # clean temp dirs from aborted mutant runs
cargo xtask fuzz-smoke                                   # run short ASan libFuzzer smoke across every fuzz target
npm --prefix view test                                   # view unit & golden wire vector suite
npm --prefix view run typecheck && npm --prefix view run build
npm --prefix node test                                   # @apackdev/terminal & release packing tests
```

- **Changed the wire protocol?** Update `crates/apack-proto` (and `xtask/src/wire_codegen.rs` for schema/constant
  changes), run `cargo xtask generate` to regenerate `view/src/wire/{constants,types,messages}.ts` and
  `node/wire-vectors.json` (never edit those three generated TS files by hand), and commit all generated
  outputs together. Both Rust (`crates/apack-broker/tests/wire_vectors.rs`) and TypeScript
  (`view/tests/wire-vectors.spec.ts`) verify every vector in `node/wire-vectors.json`.
- **Changed a dependency, `rust-toolchain.toml`, or `ghostty-vt-rs-sys`?** Run `cargo xtask notices` and
  commit `THIRD-PARTY-NOTICES` and `COPYRIGHT-rust-library.html`.
- **Every version is 1 until a release has users**: `PROTOCOL_VERSION`, the recording's `FORMAT_VERSION`,
  `KEYFRAME_LAYOUT`, and the engine snapshot's in `abi_hash`. Change a format in place, and its golden bytes
  with it; whoever has recordings of the old one deletes them. The packages' versions are the only ones that
  move, and nothing is named after a generation (`FooV2`, `foo_v2.rs`, "the v2 broker").

## Rules

- **Preserve sans-IO purity in `apack-proto` and `apack-core`.** Both crates are `#![no_std]` + `alloc` and
  `#![forbid(unsafe_code)]` (with `crates/apack-core/clippy.toml` forbidding wall clocks, sockets, files, and
  env reads). All new protocol logic, state transitions, coalescing, and deadlines belong in `apack-core`
  first and must be tested deterministically in `apack-sim`.
- **A claim is not a fact.** Everything coming out of a PTY is hostile untrusted bytes. Unvouched marks remain
  `CommandOutcome::Claimed`; only `OSC 633;V;...` verified in constant time against `MarksKey` with a strictly
  monotonic sequence number may produce `VouchedExitCode` (`CommandOutcome::Exited`).
- **Feed the authority before bytes leave.** The broker's `VtEngine` ingests PTY bytes before raw output
  subscribers or view projections observe them. Views never parse VT bytes.
- **Zero unbounded buffers & nothing polls.** Every queue, ring, image cache, marker buffer, and WAL backlog
  has an explicit compile-time cap. Conditions fire on state transitions; timers exist only for real wall-clock
  contracts (DEC 2026 holds, idle history compression, lease grace, caller deadlines) in one `TimerWheel`.
- **Every `unsafe` site requires a `SAFETY:` comment** (enforced by `cargo xtask check-safety`).
- **A platform claim is made on that platform.** Windows ConPTY, Job Objects, SDDL pipe ACLs, and
  `.cargo/windows-only` mutants are verified on Windows CI (`ci.yml`, `mutants.yml`).
- **Kill only by captured PID / `KillTarget`**, never by process name.

## Toolchain Alignment

`rust-toolchain.toml` pins the same Rust channel as apack's other Rust repositories (such as `elmdb`) so CI
and local workspace builds share one toolchain.
