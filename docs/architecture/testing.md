# Testing & Verification — apack-terminal

Every invariant in `apack-terminal` is backed by an automated gate. Correctness is proven at six layers:
deterministic sans-IO simulation, Rust → TypeScript wire codegen & golden vectors, cross-platform OS/PTY +
real-Chromium WebGL2 E2E suites, mutation testing & Windows cfg hygiene, sanitizer/fuzzing coverage, and
repeatable throughput/latency benchmarks.

## 1. Sans-IO Deterministic Simulation (`crates/apack-sim`)

Because `apack-proto` and `apack-core` are `#![no_std]` + `alloc` with zero OS dependencies, `apack-sim`
drives the entire broker state machine under a virtual clock (`SimWorld`):

- **Arbitrary Byte-Chunk Invariance:** Wire frames and PTY output reach the broker in seeded random chunk
  splits. The same PTY output fed to a session whole, 1 byte at a time and in random splits must leave the
  same screen, commands, statuses, title, directory, refused-mark count and terminal replies.
- **Slow-Consumer & Flood Chaos:** Simulates views that acknowledge late, raw output subscribers that withhold
  credit, and DEC 2026 sync holds. Views must equal the terminal and get no more frames than they granted, a
  search watch's matches must equal a fresh search, and a `Wait` must end the way its scenario says. Every raw
  output byte is delivered in order or counted in `OutputDropped`, a `BACKPRESSURE_PTY` subscriber loses none,
  and no paused PTY stays paused. After a flood of titles, commands and statuses past the event limits, a client
  that builds its state from events has the session's own.
- **Hostile-PTY Security Tests:** Prints unkeyed marks, and `OSC 633;V;...` marks with wrong keys or replayed
  sequence numbers, both between commands and while a vouched command runs. They must be counted as refused,
  and must not start or end a command, forge `VouchedExitCode` or wake a `WaitCondition::Idle`.
- **Reproducibility:** The same seed must produce the same broker output, byte for byte.

The simulator hands every message over at once and answers every foreground check with a match, and its `MockVt`
does not reflow on a resize. What that leaves out is tested elsewhere: leases, reconnects and grace expiry, slow
socket readers, outbound priorities and memory budgets in `crates/apack-core/src/tests.rs` under the same virtual
time; attach and detach races between shards and the reactor in `crates/apack-broker`; reflow, and search across
it, in `crates/apack-vt-ghostty`.

## 2. Rust → TypeScript Wire Codegen & Golden Vectors

`cargo xtask generate` (`xtask/src/wire_codegen.rs` & `xtask/src/generate.rs`) derives both the TypeScript
wire codec and cross-language test vectors directly from `apack-proto`:

- **Generated TS wire layer:** `view/src/wire/constants.ts`, `view/src/wire/types.ts`, and
  `view/src/wire/messages.ts` are generated deterministically from `apack-proto` constants, bounds (such as
  `MAX_SEARCH_NEEDLE_BYTES`), tags, and declarative wire schemas.
- **Golden wire vectors:** `crates/apack-broker/tests/wire_vectors.rs` encodes every `ClientMsg` and
  `BrokerMsg` variant (plus mutual HMAC-SHA256 proofs) into `node/wire-vectors.json`, each with its
  decoded `value` keyed by the TypeScript field names. The values are written by hand from the Rust types
  (`tests/wire_vectors/value.rs`), never from the codegen schema, so a schema that reads a field into the
  wrong name fails even though its bytes round-trip. The Rust test also requires that the vectors make such a
  swap visible: every message type the codec knows has a vector, every pair of sibling fields differs in some
  vector, every `Option` is both empty and full, and every variant of every enum appears.
- **Drift & release lockstep gates:** `cargo xtask check-generated` fails CI if generated TS wire files or
  `node/wire-vectors.json` drift from Rust, and `cargo xtask check-versions` fails CI if root `Cargo.toml`,
  workspace crates, `node/package.json` (plus platform `optionalDependencies`), `view/package.json`, or
  `view/package-lock.json` drift out of lockstep. `view/tests/wire-vectors.spec.ts` decodes every vector to its `value`,
  re-encodes it byte-for-byte, and holds the set of message types its decoders know to the vectors'.

## 3. Unit, Integration, Cross-Platform & Real-Chromium E2E Suites

Rust tests run under `cargo nextest run --workspace` (each test in its own process with `.config/nextest.toml`
deadlines so a lost wake or signal fails fast instead of hanging):

- **`apack-proto`, `apack-core`, `apack-sim`:** Protocol framing, LEB128 canon, state machine, simulation.
- **`apack-vt-ghostty`:** `libghostty-vt` row extraction, Unicode/grapheme/wide cells, Kitty inline images,
  blocked file/SHM reads inside the VT core, `ImageStore` LRU eviction, snapshot export/import, and
  snapshots cut to a keyframe's size.
- **`apack-os`:** PTY/ConPTY spawn & resize, `KillTarget` invariants, POSIX process-group kill (`tree.rs`),
  Windows Job Objects (`tree_windows.rs`), socket `0o700`/`0o600` + peer UID checks (`transport.rs`), Windows
  SDDL pipe ACLs and owner SID verification (`security.rs`, `security_windows.rs`, `transport_windows.rs`),
  and off-shard Kitty named-source (`t=f` / `t=s`) security enforcement (`image_sources/`).
- **`apack-wal`:** CRC32C framing, SHA-256 `SegmentFooter` authenticity & live-dir verification, `safe_fs`
  regular-file opens, dual-layer `Keyframe`, torn-tail crash recovery, $O(1)$ budget eviction, live blob
  persistence/sweeping, symlink/foreign-directory refusal, zlib bomb caps, async worker flush barriers,
  recovery from injected disk failures, and the bytes of a keyframe (`src/tests/keyframe_layout.hex`), which
  change only together with `KEYFRAME_LAYOUT`.
- **`apack-broker` & root `tests/cli.rs`:** End-to-end sharded broker, `StreamAttachmentId` isolation,
  phase-typed pre-Hello size caps, `SessionLifetime` (`Kept`/`LeaseBound`/`ConnBound`), transactional
  `Rewind`/`Seek` + WAL blob/marks/status hydration, cross-platform WAL rollover & idle compression, `serve`
  single-instance locking & `-h`/`--help`, `proxy` detached autostart & `--no-autostart`, `proxy` ending with its
  client and failing with its broker, `inspect --json`, printing to a closed pipe,
  lease grace expiry, Kitty `t=f`/`t=s` broker wiring (including Unix symlinks/FIFOs and Windows NTFS
  junction/UNC/named-pipe refusal), and real shell integration.
- **View unit suite (`view/`):** Vitest suite covering `src/wire/*` (`wire-vectors.spec.ts`), `client.ts`,
  `row-store.ts`, `viewport.ts`, `local-query.ts`, `input.ts`, `selection.ts`, `links.ts`, `draw.ts`, `images.ts`
  (including `onEvict` GPU release & isolation), `canvas-painter.ts`, `webgl-painter.ts` (content-addressed
  texture keys, `releaseImage`, closed-bitmap sweeping, `ShelfPacker`, `createPainter`), and `view.ts`
  (centralized `isActive()` blink/timer suppression, one-shot `onEnded`, `pointerId` isolation), plus strict
  DOM-only `tsc --noEmit` and Vite bundle build.
- **Real-Chromium Playwright E2E suite (`view/e2e/`):** Boots a real `apack-terminal serve` broker binary
  over a local WebSocket bridge and mounts `TerminalView` in real Chromium for both `WebGL2AtlasPainter` and
  `CanvasPainter`, asserting real rendered pixels (non-blank glyphs, RGB colors, cursor), color emoji vs
  monochrome tinting, Kitty inline + cropped/cell-offset (`sourceRect`/`cellOffset`/`pixelSize`) image
  compositing, scrollback `FetchRows`, mouse-drag selection/copy, live search highlights, resize/reflow, and
  `WEBGL_lose_context` → `webglcontextrestored` recovery. Run locally with `npm --prefix view run test:e2e`
  and enforced in CI (`view-e2e (Linux x64)`).
- **Node (`node/`):** `brokerBinary()` resolution, version-locked `packAll`/`packView` (`gitHead`-stamped
  `@apackdev/terminal-view` tarball), and release smoke verification (`smoke.mjs --require-view`).

CI (`.github/workflows/ci.yml`) runs the full suite (including `cargo clippy` and `node/` tests) on
**Linux x64**, **macOS arm64**, and **Windows x64** (`push` to `master` always runs the full suite without
docs-only skipping).

## 4. Mutation Testing, Windows Cross-Check & `#[cfg]` Hygiene

Every pull request and push runs `cargo mutants --workspace --in-diff` across 8 Linux shards plus a dedicated
Windows runner for `.cargo/windows-only` files (`.github/workflows/mutants.yml`):

- **Zero surviving mutants:** Any missed mutant fails the `mutants` workflow, which is apart from `ci-pass`: a branch
  rule that is to keep a survivor out of `master` has to require its jobs too.
- **Zero dead exclusions:** `cargo xtask check-exclusions` verifies every entry in `.cargo/mutants.toml`
  matches at least one real mutant and every file in `.cargo/windows-only` exists.
- **`#[cfg]` mutant-hygiene gate (`cargo xtask check-cfg-hygiene`):** Enforced in `checks (Linux x64)` and
  `pre-push`. Fails if mutable `#[cfg(windows)]` / `#[cfg(not(unix))]` logic (Windows-only functions, `impl`
  blocks, inline modules, or conditional/arithmetic/match logic inside Windows-gated blocks) is placed outside
  `.cargo/windows-only` files: `cargo mutants` ignores `cfg`, so the Linux shards would report its mutants as
  missed, and no test there could kill one.
- **Fast local Windows cross-check (`cargo xtask check-windows`):** Runs
  `cargo clippy --locked --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings` locally on
  macOS/Linux (using an isolated metadata-only `ghostty-vt-rs-sys` stub under `target/windows-check` so no
  MSVC SDK is required for type/lint checks; pass `--xwin`, `--target`, `--check-only`, or `--no-stub` as
  needed). Requires `rustup target add x86_64-pc-windows-msvc`.
- **Process-control safety:** `SignalTarget` and sealed `KillTarget` make `kill(0)` / `kill(-1)` / `kill(1)`
  unrepresentable; their selection guards (`KillTarget::at`, `kill_target`, `find_descendant_leader`,
  `still_running`) are excluded from the live-teardown mutation run in `.cargo/mutants.toml` and mutation-tested
  in isolation against the signal-free `signal::selection_tests` suite via `cargo xtask mutants-selection`.

## 5. AddressSanitizer, Fuzz Corpora & Continuous Fuzzing

- **ASAN (`.github/workflows/ci.yml`, `AddressSanitizer (Linux x64)` gated by `ci-pass`):** Every code PR runs the workspace suite under
  `RUSTFLAGS=-Zsanitizer=address` on x86_64 Linux to verify the `libghostty-vt` FFI and OS boundaries.
- **Committed Fuzz Seed Corpora (`fuzz/seeds/`):** Compact seed corpora committed for all eight fuzz targets:
  `wire`, `wal`, `vt`, `kitty_apc`, `marks`, `snapshot`, `broker_core`, and
  `session_status`. Every seed is deterministically
  replayed on stable Rust across Linux, macOS, and Windows via `tests/fuzz_corpus.rs` (part of
  `cargo nextest run --workspace`).
- **PR Fuzz Smoke Check (`cargo xtask fuzz-smoke` / CI `fuzz-smoke (Linux x64)`):** Replays all committed
  seed corpora and runs a bounded nightly ASAN libFuzzer smoke pass across every target on every PR, failing
  on any crash, panic, sanitizer violation, or OOM.
- **Nightly Fuzzing (`.github/workflows/fuzz.yml`):** Automatically discovers every `[[bin]]` target in
  `fuzz/Cargo.toml` and fuzzes each with libFuzzer + persisted corpora. The targets that build a real engine per
  input run in bounded chunks, since AddressSanitizer's own memory grows with every input. The smoke check and
  this run share their sanitizer options and those bounds (`xtask/src/fuzz_smoke.rs`).

## 6. Repeatable Performance & Flood Benchmarks (`cargo xtask bench`)

`cargo xtask bench` builds the release `apack-terminal` binary and executes `benches/suite.rs` covering
five repeatable scenarios (sustained PTY flood throughput & isolated broker peak RSS, 60/120Hz TUI frame diff
+ wire encode/decode latency, 55k-line scrollback search + cooperative idle compression ratio/pause, WAL
streaming/rollover/seek latency, and stdio `proxy` RTT overhead). Recorded baselines and methodology live in
[benchmarks.md](benchmarks.md).

## Local Commands

```sh
cargo xtask pre-push                                  # full pre-push gate + diff mutants
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo xtask check-generated
cargo xtask check-safety
cargo xtask check-cfg-hygiene
cargo xtask check-versions
cargo xtask check-workflows
cargo xtask check-windows                             # local Windows clippy cross-check
cargo xtask check-notices
cargo xtask check-exclusions
cargo test --locked --workspace --doc
cargo nextest run --locked --workspace --no-fail-fast
cargo build --release --locked --bin apack-terminal
cargo xtask fuzz-smoke --runs 1500                    # local seed replay + bounded fuzz smoke
cargo xtask bench                                     # release throughput/latency benchmarks
npm --prefix view run typecheck && npm --prefix view test && npm --prefix view run build
npm --prefix view run test:e2e                        # real-Chromium WebGL2 & Canvas E2E
npm --prefix node test
```
