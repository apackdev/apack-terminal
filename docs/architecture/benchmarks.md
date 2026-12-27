# Benchmarks — apack-terminal

`apack-terminal` ships a zero-external-dependency, reproducible release benchmark harness
(`benches/suite.rs`) invoked via `cargo xtask bench`. It measures the five core hot paths end-to-end
against real `libghostty-vt`, real OS PTYs, real segmented WAL files, and a real isolated broker process.

## Running the Suite

```sh
# Full release suite (builds target/release/apack-terminal first for isolated broker RSS):
cargo xtask bench

# Run a single benchmark by substring filter:
cargo xtask bench --filter tui_frames

# Emit machine-readable JSON summary alongside the formatted table:
cargo xtask bench --json

# Fast reduced-scale smoke run:
cargo xtask bench --quick
```

Browser-side Canvas 2D vs WebGL2 glyph atlas timing lives separately in `view/bench/painter-timing.ts`
(`node view/bench/run-painter-timing.mjs`, which needs `npm ci` in `view/` and Playwright's Chromium).

## Baseline Results

Measured on **Apple M1 Pro (10 cores), macOS 26.3.1 (`aarch64`), `rustc 1.99.1`, `--release`** on the
branch the broker was built on (`c3d0aab` and this harness). The WAL figures (section 4) are from the same machine on a
later build, the review fixes on top of `ac12bf0`: the middle one of five runs, with other work going on.

### 1. Sustained PTY Flood Throughput & Peak Broker RSS (`pty_flood`)

Streams `32.0 MiB` of 70-byte lines through a real OS PTY (`cat` loop on a 1 MiB fixture file) into an
isolated `apack-terminal serve` broker subprocess (`scrollback_limit = 50,000`). The child prints `READY`
and blocks on stdin until the harness waits for `WaitCondition::Text("READY")`, attaches
`SUB_VIEW | SUB_EVENTS`, drains and ACKs the initial `full_sync` frame, starts the timer, and writes the
start line (`go\n` on Unix, `go\r\n` on Windows ConPTY) — excluding shell cold-start while ensuring byte 0
streams under live frame credit (`FrameCredit { max_frames: 8, max_bytes: 512 KiB }`) until
`BrokerMsg::Exited`. Peak broker RSS is tracked via kernel `VmHWM` on Linux, `PeakWorkingSet64` on Windows,
and 15 ms `ps` sampling on macOS.

| Metric | Measured Baseline |
| --- | ---: |
| Target flood payload | `32.0 MiB` |
| Broker PTY bytes ingested (incl. PTY `ONLCR` expansion) | `32.46 MiB` (`34,032,988 B`) |
| Wall time from start signal to `Exited` | `1.448 s` |
| Sustained PTY ingestion throughput | **`22.41 MiB/s`** |
| Live differential `FrameUpdate`s delivered & ACKed | `5,564` frames |
| Peak isolated broker RSS (`50,000`-line scrollback cap) | **`58.81 MiB`** |

### 2. 60/120Hz TUI Frame Diffing + Wire Encode/Decode (`tui_frames`)

Drives a `120 × 40` `GhosttyEngine` across `240` measured frames (after `30` warmup frames) with
synchronized-output (`DEC 2026`) redraws: 24-bit RGB status header, 12 colored updating content rows,
footer bar, and cursor movement. Times `feed` + dirty viewport extraction + `BrokerMsg::Frame` wire encode
+ `FrameDecoder` / `BrokerMsg::decode`, asserting all dirty rows round-trip intact.

| Stage (`120 × 40`, `240` frames) | p50 | p95 | p99 | max |
| --- | ---: | ---: | ---: | ---: |
| VT feed + dirty diff + `PackedRow` pack | `53.4 µs` | `58.9 µs` | `89.3 µs` | `592.2 µs` |
| Wire encode (`BrokerMsg::Frame`, avg `2,355 B`, max `2,449 B`) | `1.2 µs` | `1.5 µs` | `2.1 µs` | `7.9 µs` |
| Wire decode (`FrameDecoder` + `BrokerMsg::decode`) | `2.6 µs` | `2.8 µs` | `3.7 µs` | `6.5 µs` |
| **Combined total per frame** | **`57.1 µs`** | **`63.0 µs`** | **`95.2 µs`** | **`606.5 µs`** |

At p99 (`95.2 µs`), the broker VT-diff + wire round-trip consumes **0.57% of a 60 Hz frame budget
(`16.67 ms`)** and **1.14% of a 120 Hz frame budget (`8.33 ms`)**.

### 3. Large Scrollback Search & Cooperative Idle Compression (`scrollback_search_compress`)

Populates a `120 × 40` `GhosttyEngine` (`scrollback_limit = 60,000`) with **`55,001` lines** of realistic
ANSI-styled build output containing `55` embedded match tokens, measures full-scrollback search before
compression, runs cooperative `compress_step(1)` to completion while recording every single-step pause,
and re-measures full-scrollback search on the compressed cold scrollback.

| Metric (`55,001` lines, `55` matches) | Measured Baseline |
| --- | ---: |
| Hot scrollback memory | `54.30 MiB` (`56,934,400 B`) |
| Cold scrollback memory (after Tier-2 zstd) | **`2.39 MiB`** (`2,507,340 B`) |
| Compression ratio | **`22.71×`** |
| Cooperative `compress_step(1)` steps / total time | `156` steps / **`11.30 ms`** |
| Single-step pause latency (p50 / p95 / max) | **`79.9 µs` / `89.8 µs` / `115.6 µs`** |
| Hot full-scrollback search — case-sensitive (p50 / max) | `67.43 ms` / `68.15 ms` |
| Hot full-scrollback search — case-insensitive (p50 / max) | `67.58 ms` / `100.57 ms` |
| Cold full-scrollback search — case-sensitive (p50 / max) | `70.01 ms` / `81.85 ms` |
| Cold full-scrollback search — case-insensitive (p50 / max) | `70.00 ms` / `71.37 ms` |

> **Observed optimization note:** `GhosttyEngine::search_lines` delegates to `libghostty-vt`'s full-scrollback
> search engine regardless of the requested `[from_line, to_line)` slice (~`67 ms` at 55k lines); the library
> offers no way to search fewer rows. Reactive `WaitCondition::Text` checks normally read the changed
> rows once for all waiters (`needles_in_lines`). Epoch changes and needles ending in a newline can need
> a coalesced full scan. Search watches still search the whole terminal per flush, at
> most `MAX_SEARCH_WATCHES_PER_SESSION = 4` per session.

### 4. WAL Streaming Write, Rollover & Seek-to-Timestamp (`wal_stream_rollover_seek`)

Streams **`8.0 MiB`** (`2,048 × 4 KiB` CRC32C-framed records) into a segmented `WalWriter`
(`segment_target_bytes = 512 KiB`, `budget_bytes = 64 MiB`) and into a terminal, as a session does, so each
dual-layer `Keyframe` (`VisualKeyframe` + `GhosttyEngine::export_keyframe`) carries the history so far, up to
`2.2 MiB` of it. Every one of the `16` segment rollovers captures one and runs `sync_data()` + footer seal +
directory sync. It then times footer-indexed `WalReader::open` and `64`
evenly distributed `WalReader::records_for_moment(at_ms)` seeks across the entire recording span.

| Metric (`8.0 MiB`, `2,048` records, `16` rollovers) | Measured Baseline |
| --- | ---: |
| Streaming CRC32C-framed write throughput | **`95.5 MiB/s`** (`24,457 records/s`) |
| Segment rollover + `Keyframe` + `sync_data` (p50 / p95 / max) | `17.85 ms` / `21.14 ms` / `21.94 ms` |
| Footer-indexed `WalReader::open` (all 17 segments) | **`2.74 ms`** |
| Seek-to-timestamp `records_for_moment` (p50 / p95 / p99 / max) | **`3.88 ms` / `4.11 ms` / `4.19 ms` / `4.22 ms`** |

### 5. Zero-Sniff `proxy` Latency Overhead under Simulated RTT (`proxy_rtt_overhead`)

Measures `30` consecutive `Metrics` RPC round-trips against a live `BrokerServer` directly over the local
socket versus routed through `apack_broker::proxy::run_proxy_over` over bidirectional delay pipes injecting
`0 ms`, `20 ms` (`10 ms` each way), and `60 ms` (`30 ms` each way) simulated WAN RTT. Non-pipe overhead
subtracts exact measured `Condvar::wait_timeout` sleep duration inside the delay pipes and direct local
socket p50 to isolate pure proxy splice cost from OS timer coalescing without absorbing proxy CPU stalls.

| Scenario (`30` RPCs each) | Target RTT | Observed p50 | Observed p95 | Pure Proxy Overhead (p50) |
| --- | ---: | ---: | ---: | ---: |
| `direct_local_socket` | `0 ms` | `8.7 µs` | `11.8 µs` | `0.0 µs` (baseline) |
| `proxy_0ms_rtt` | `0 ms` | `14.3 µs` | `22.5 µs` | **`+5.6 µs`** |
| `proxy_20ms_rtt` | `20 ms` | `26.68 ms` | `29.97 ms` | **`+61.7 µs`** |
| `proxy_60ms_rtt` | `60 ms` | `75.89 ms` | `80.11 ms` | **`+74.6 µs`** |

Even under 60 ms WAN RTT, zero-sniff proxy splicing adds **~0.07 ms (~0.1%)** overhead.
