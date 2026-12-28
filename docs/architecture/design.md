# Design — apack-terminal

`apack-terminal` is a clean-room, sans-IO terminal broker and thin view renderer built around five
structural invariants:

1. **Pure sans-IO core.** All state transitions, protocol framing, flow control, shell marker verification,
   program status tracking, and deadline scheduling live in `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`
   crates (`apack-proto`, `apack-core`) driven by explicit events and virtual timestamps.
2. **Single VT authority.** `libghostty-vt` (`apack-vt-ghostty`) runs inside the broker and ingests every
   PTY byte before any raw output subscriber or view sees it. Views (`@apackdev/terminal-view`) interpret zero
   VT bytes.
3. **Sharded zero-lock-contention runtime.** The broker (`apack-broker`) partitions sessions across
   `K = min(cores, 8)` (`MAX_DEFAULT_SHARDS = 8`) dedicated shard threads, each owning its sessions'
   `GhosttyEngine` and `SessionMachine` exclusively on one thread with zero per-session PTY reader threads
   on Unix.
4. **Kernel-enforced process lifetimes.** POSIX sessions/process groups (`setsid` + negative-pgid kill via
   `KillTarget`) and Windows Job Objects (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) guarantee teardown on exit
   or crash without relying on user-space cleanup.
5. **Zero unbounded buffers & crash-safe segmented WAL.** Every queue, ring, image store, and recording
   backlog has a compile-time cap; recordings use immutable CRC32C-framed segments with $O(1)$ eviction and
   dual-layer `Keyframe`.

## Workspace Architecture

```
                     ┌──────────────────────────────────────────┐
                     │          src/main.rs (CLI bin)           │
                     │   serve | proxy | inspect | version      │
                     └────────────────────┬─────────────────────┘
                                          ▼
                     ┌──────────────────────────────────────────┐
                     │           crates/apack-broker            │
                     │ Control Reactor · K Session Shards       │
                     │   Proxy · Inspect · Typed Rust Client    │
                     └───┬──────────┬──────────┬──────────┬─────┘
                         ▼          ▼          ▼          ▼
                ┌────────────┐ ┌─────────┐ ┌────────┐ ┌───────────┐
                │ apack-core │ │apack-vt │ │apack-os│ │ apack-wal │
                │ (sans-IO)  │ │-ghostty │ │(PTY/OS)│ │(segmented)│
                └─────┬──────┘ └────┬────┘ └───┬────┘ └─────┬─────┘
                      └─────────────┴──────────┴────────────┘
                                          ▼
                     ┌──────────────────────────────────────────┐
                     │           crates/apack-proto             │
                     │  Zero-unsafe binary framing & schema     │
                     └──────────────────────────────────────────┘
                                          ▲
                                          │  golden vectors
                                          │  (node/wire-vectors.json)
                                          ▼
                     ┌──────────────────────────────────────────┐
                     │         view/ (@apackdev/terminal-view)  │
                     │  TS Client · Canvas 2D · WebGL2 Atlas    │
                     └──────────────────────────────────────────┘
```

`crates/apack-sim` sits alongside `apack-core` for deterministic discrete-event simulation without OS I/O.
Repeatable throughput, frame-budget, scrollback, WAL, and proxy-RTT benchmarks live in `benches/suite.rs`
(`cargo xtask bench`), with measured baseline numbers recorded in [benchmarks.md](benchmarks.md).

## Concurrency & Sharded Runtime (`apack-broker`)

- **Control Reactor (`transport_loop.rs`, `transport_windows.rs`):** Owns the listener socket/pipe,
  connections, `BrokerCore`, phase-typed decoders (`AwaitingHello` 4 KiB → `AwaitingAuth` 64 B → `Ready` 8 MiB),
  unified per-connection `MemoryBudget` (charging both `OutboundQueue` and `RawOutputFlow::pending_utf8` against
  `max_queue_bytes`), leases, and monotonic `StreamAttachmentId`-keyed routing across shards (preventing stale
  cross-session frame/stall races on `StreamId` reuse). Bounded reactor event draining
  (`MAX_SHARD_EVENTS_PER_TURN`) and per-connection in-flight shard command permits, which also bound the
  payload bytes those commands hold (`MAX_INFLIGHT_BYTES_PER_CONN = 16 MiB`), prevent floods from starving
  control RPCs or shutdown. It sleeps until something wakes it or the next deadline it keeps itself is due.
- **Session Shards (`shard/`, `shard_windows.rs`):** Sessions are placed on the least-loaded shard among
  `K = min(cores, 8)` (overridable via `serve --shards <1..=8>`), counting those the reactor has placed on a
  shard that has not yet reported them registered or refused. Each shard owns its `SessionMachine`s,
  `GhosttyEngine` instances, and `TimerWheel` exclusively on one thread — **zero cross-thread mutexes on the
  hot VT/diff path**:
  - **Unix:** Each shard multiplexes all of its sessions' non-blocking PTY master fds inside one
    `apack_os::pty_poller::PtyPoller` (`epoll` on Linux via `pty_poller_epoll.rs`, `poll(2)` on macOS/BSD),
    draining at most `PTY_READ_QUANTUM_BYTES` (`256 KiB`) per session per tick so one flooding session cannot
    starve peer sessions on the same shard.
  - **Per-session VT time budget:** what a PTY emits can cost the VT engine far more than its bytes
    (`DECCOLM` reflows the whole scrollback from 16 bytes), and the broker does not parse VT bytes
    ahead of `libghostty-vt` to recognise such sequences. Instead each read is fed in slices
    (`GhosttyEngine::feed_paced`, at most `4 KiB`) with the clock read between them: once a session
    has spent `4 ms` of VT time in a turn, what it read and has not fed waits in its backlog, its PTY
    is not read again that turn, and the backlog is fed first next turn. A slice costing more than
    `500 µs` shrinks the session's next slices to fit that at the rate it showed (down to one byte),
    and cheap slices double them back, so a turn overruns the budget by at most one slice. A slice
    also ends before its third `ESC` (`MAX_FEED_SLICE_ESCAPES = 2`), and stops before the second
    `ESC` when the first escape sequence is a DEC private CSI (`?`) (or before the first `ESC` at
    index > 0 when off ground), so no slice can chain costly control sequences however cheap the
    output before it was. After each slice, `reconcile_pty_size_divergence`
    (`crates/apack-vt-ghostty/src/engine/mod.rs`) disarms DEC mode 40 (`ALLOW_80_132_MODE`) and
    restores broker-authoritative geometry via `ghostty_terminal_resize` (emitting
    `VtEvent::EpochChanged`), so untrusted PTY output cannot lock the grid into `DECCOLM`
    80/132-column reflow storms. Where a slice is cut never changes the terminal: `libghostty-vt`
    parses every byte as it would in one write. A session that exits ends once its backlog is fed,
    and its PTY's tail is read only behind it.
  - **Replays keep to the same budget:** a recording can hold output just as costly, and a client
    chooses which recording a `Rewind`, `Seek` or `Spawn { restore_from }` replays, so only the
    keyframe is restored in the command's turn. The records after it are fed by the shard at the start
    of each turn (`feed_replays`, ahead of backlogs and reads) within the session's VT budget, in the
    same slices as PTY output, a resize record charged as it costs; the next turn comes at once while
    any is left. Views are not sent the replay part way: a replay that is over forces them a full
    sync. A `Seek` replaces a replay under way. A restored session's shell output waits in its backlog
    behind the replay, its exit waits for it, and its recording's first keyframe is taken only once it is
    over; ending the session ends the replay where it is, with a CAN if that is inside a sequence, so the
    shell's last output is not taken as the rest of it.
  - **Recordings are opened, and programs started, off the shard (`shard/opening.rs`):** a recording is on a
    disk that may be slow, and one whose last session is still being written out is waited for, up to
    `WRITER_SETTLE_TIMEOUT = 5 s`; a program is started once its directory has been looked at and its file
    loaded, which on a network mount that has gone away takes as long as the mount does. So every `Spawn`,
    `Rewind` and `Seek` has a thread of its own open the recordings it names, read the segment it starts from,
    load that segment's images and start the program, at most `MAX_OPENING = 8` at a time per shard, the rest
    waiting their turn on their clients' command permits. The shard runs its other sessions meanwhile, and
    builds the new one, or shows the moment sought, when `RecordingOpened` comes back. The request is
    answered then, so the same connection's later requests can be answered before it. A `Seek` replaces one of
    the same session that has not been answered yet, which is refused with `Busy`. A shutdown, or the
    shard failing, refuses those still waiting at once, and what is opened for them after that is closed. A
    program started for a session that is not to be, because it was refused or the shard is gone, is killed;
    a broker that is stopping waits for that too, though no longer than `SHARD_JOIN_TIMEOUT = 5 s`.
    A session whose client left while it was starting is ended as soon as it is registered. A recording
    still in use after the wait, or by another broker, is refused with `Busy`; one that another build wrote
    with `Unsupported`. A session that is refused, for this or because its program does not start, leaves no
    recording directory behind that it created and wrote nothing in.
  - **Tier 0 mailbox lanes:** a shard's mailbox has a priority lane (`Shutdown`, `TeardownAll`, lease
    teardowns, `SetKept`, `Detach`, `CancelConnWaiters`, and the shard's own feedback) and one FIFO
    per client connection, which holds that client's requests (`Kill` among them) in the order it sent
    them, so its pipelined requests are answered in order (but for one waiting for a session to be opened or
    its recording to be replayed, which holds up only what needs that session). A `Detach` of a stream with input
    still queued goes right behind that input instead, so what a client typed before it left the stream reaches
    the program; what it had only asked for is dropped. A `Kill` does not wait for a replay: what its client had
    sent the session before it, and is held up by the replay, is answered `NoSuchSession`, and then the `Kill`
    runs. Each turn runs the priority lane in full, then at most
    `MAX_CLIENT_CMDS_PER_TURN = 64` client commands round-robin across connections, stopping early after
    `8 ms` or when priority work arrives (but always running at least one). PTY reads and timers run between
    every two batches, so one client pipelining expensive requests delays its own replies, not other
    sessions. When a connection closes, its queued commands are dropped (a queued `Spawn`, `Rewind` or `Kill` still
    runs). The reactor waits at most `SHARD_JOIN_TIMEOUT = 5 s` for shard threads at exit.
  - **A panicking shard fails alone:** the shard thread catches a panic, tears down its sessions and reports
    them ended, marks itself so new sessions go to other shards, and refuses the request it was handling and
    every command still routed to it until shutdown. Aborting instead would end every other shard's sessions
    too, kept ones included.
  - **PTY in-flight credit:** everything a session's PTY output makes its shard send the reactor unasked —
    raw output chunks and push events alike — is charged to one byte credit (`InflightCredit`) and released
    when the reactor has put it in a connection's outbound queue (where the `16 MiB` budget applies). A
    session's PTY reads pause at `2 MiB` in flight (or the shard's at `8 MiB`) and resume below half that, so
    nothing a PTY emits can outrun the reactor. Inside `SessionMachine`, bursty events (`Bell`,
    `Notification`, `Clipboard`) are limited to `MAX_BURST_EVENTS_PER_WINDOW = 32` per kind per second, the
    rest counted in `SessionSummary::dropped_events`. Events that tell of state (`Title`, `CwdChanged`,
    `Progress`, `ProgramStatus` per id) are coalesced to the latest per VT feed. The command events of a
    session without a marks key are limited to `MAX_UNVOUCHED_CMD_EVENTS_PER_WINDOW = 64` per second, and all
    these events together to `MAX_EVENT_BYTES_PER_WINDOW = 2 MiB` per second.
  - **No state is dropped:** the session remembers what the limits held back (that the title, directory or
    progress changed, which status ids, and the ids of at most the newest `MAX_COMMANDS = 256` commands) and
    sends each as it is by then when the second ends, or before `Exited`, where the commands come as one list
    that all streams share (`FinalCommands`). So a client that builds its state from events ends up with the
    session's own: the last command of a flood does not stay running for it. A command held back keeps every
    later one behind it, so they arrive in order. `ProgramStatusCleared` is never held back.
  - **Shedding:** Exit drains keep reading to unblock the child. At either high-water mark the shard can shed
    intermediate pushes. It counts the missing raw suffix from each attachment's starting offset,
    and refreshes a watch whose baseline the reader missed, even if its timer already fired.
    The final search updates and completion of a running command precede `Exited` and bypass
    shedding only once the machine has stopped. Per-connection budgets still apply.
  - **Windows:** `shard_windows.rs` (`ConPtyBridge`) bridges blocking ConPTY pipe I/O into the shard's
    bounded command channel, using a two-phase `Option<ExitDrainState>` (`None -> Some(ExitDrainState { code, signal, deadline })`)
    so trailing ConPTY bytes flush before `Exited`. `Exited` waits for the end of the output, or for `2 s` in
    which none came: a turn that read some, or could not read because an image was loading, starts the time
    again.
- **Bounded Foreground-Verification Worker (`shard/mod.rs`):** Blocking `sysinfo` foreground-process checks
  for OSC 7501 status confirmation run off the shard thread via a bounded queue (`FG_VERIFY_QUEUE_CAP = 64`)
  with per-session `fg_inflight` coalescing, posting typed confirmation events back to the owning shard.
  ConPTY has no foreground process group, so on Windows a status that names an `app` stays `Confirmed::Unknown`.
- **Unified `TimerWheel` (`apack-core/src/time.rs`):** Nothing polls. Timers exist only for genuine
  wall-clock contracts:
  - DEC 2026 synchronized-output hold cap (`SYNC_HOLD_MAX_MS = 1_000 ms`)
  - Incremental `SetSearch` coalescing (`SEARCH_COALESCE_MS = 150 ms`)
  - The end of a session's event window (`BURST_EVENT_WINDOW_MS = 1_000 ms`) while state waits for it
  - Connection authentication handshake timeout (`AUTH_HANDSHAKE_TIMEOUT_MS = 10_000 ms`)
  - Broker and per-session lease reconnect grace timers
  - Idle session scrollback compression (`DEFAULT_IDLE_COMPRESS = 2 s`), graceful kill escalation
    (`DEFAULT_KILL_ESCALATE = 2 s`), and caller `Wait` deadlines
  - The end of a session that will not go: `KILL_SETTLE = 500 ms` after its `SIGKILL`, `HANG_UP_SETTLE = 1 s`
    after its terminal was closed, with a look at what is left every 20 ms while it is being ended
  - A closing connection whose peer has stopped reading its last replies
    (`DEFAULT_GRACEFUL_DRAIN_TIMEOUT = 5 s` without progress, `MAX_CLOSING_TIME = 5 min` in all)
  - A look, every 250 ms (`TERMINAL_RECHECK`), at the terminal of a program that has closed it and still runs.
    The program can open it again, of which the kernel gives no notice: the master of a terminal nobody has
    open is ready to be read, at end-of-file, all along

- **Search and `Wait` cost:** `libghostty-vt` searches the whole terminal whatever rows are asked for, so
  the session normally checks `WaitCondition::Text` once over the changed rows with a bounded margin
  for wraps and newlines. Registration, incremental scans and deferred scans all test substrings
  of the same formatted text. A case-sensitive cell search can expand a selection to a whole
  space run or grapheme and reject a valid substring. Waiters stream bounded chunks instead.
  Ghostty preserves interior spaces and blank lines across batches. When a batch ends on the
  padding cell before a wrapped wide glyph, its formatter includes the next glyph. We strip the
  formatter's exact contribution for that cell, keeping unwritten spaces and combining marks
  intact. The next row owns the glyph. Overwriting it can clear the padding cell while
  leaving the soft wrap in place. We format each padded row separately, even when it follows
  other soft wraps. For a cleared spacer we count the selected unwritten cells back to the
  last occupied cell. This keeps an empty wrapped row from introducing
  a newline and hiding a later blank line. A partial scan withholds spaces at a soft wrap
  until later text confirms they are interior. Even a short needle
  can span many rows when Ghostty trims wrapped spaces before a hard break. The session counts hard
  breaks in each margin to see which pending needles could still match beyond it. A trailing newline
  can also become visible when a distant row gains text. These cases and epoch changes can require
  a full scan. The session shares one deferred scan across waiters, coalesces it for up to 150 ms
  and runs it before timeout or process exit.
  A grid resize can erase a match or expose one without any new output. Before changing
  the grid, the session finishes any deferred scan against the old screen. After a
  successful resize, all remaining text waits share a single pass over the reflowed
  history and screen in bounded chunks. Pixel-only and identical sizes skip both scans.
  The same rule applies to explicit sizes and viewport hints.
  A session keeps at most `MAX_SEARCH_WATCHES_PER_SESSION = 4` search
  watches (one per stream); a `SetSearch` from another stream past that is refused with `ResourceLimit`.
  When output changes or history is evicted, a query containing a newline gets a full refresh
  on the same timer. A fresh span can start on either side of a dirty range across a hard break.
  A grid resize also has every watch search again on that timer, so dragging a window edge costs one search
  per `150 ms`, not one per size.
  Process exit flushes pending searches before broadcasting `Exited`, so a closed view can keep
  the final matches without another request. Single-line watches keep counts per line from deltas, searching
  whole logical lines: a changed range is widened over every row that wraps onto the next, blank ones too. An
  engine reports overlapping matches (`aa` three times in `aaaa`), so a line's matches never depend on where
  its logical line starts.

## Process-Tree & Lifetime Model (`apack-os`, `apack-core/src/lease.rs`)

### Lease Ownership & `SessionLifetime`

Session lifetimes are explicitly modeled by `SessionLifetime` (`Kept`, `LeaseBound`, `ConnBound(ConnId)` where
`Rewind` sessions are always `ConnBound`) and decoupled from individual socket/pipe connections via explicit
**leases** (`apack_proto::types::LeaseKind`):

- **`LeaseKind::BrokerImmediate`:** Tears down all unkept (`LeaseBound`) sessions immediately when the lease holder
  disconnects (or when the last unleased client disconnects).
- **`LeaseKind::BrokerGrace { grace_ms: LeaseGraceMs, resume_token: ResumeToken }`:** Allows sessions to
  survive control-connection drops for up to `grace_ms`. If no client reclaims `resume_token` before expiry,
  the broker tears down all unkept sessions and exits. The token is a 32-byte secret, so whoever presents it
  takes the lease over even from a connection that still holds it: a client whose link dropped comes back
  before the broker has noticed. The old connection is closed then, and its end tears nothing down.
- **`LeaseKind::Session(SessionId)`:** Scopes a lease to one session (`MAX_SESSION_LEASES_PER_CONN = 64`).
- **Sessions still starting:** A spawn carries the count of teardowns so far (`BrokerAction::SpawnSession`), and
  `BrokerCore::register_spawned_session` tears the session down at once, unless it is kept, if there has been
  one since: whoever it was started for has gone.
- **`SessionLifetime::ConnBound(ConnId)`:** Tears down the session immediately when its owning connection closes
  (used by `Rewind` playback sessions so they never outlive their viewer).
- **Crash-Only Failure Mode:** Failure always errs toward teardown rather than orphaned shells.

### Starting a Shell

- **Directory.** `SpawnSpec::cwd` is where the program starts. An explicit command (`argv` given) is not
  started if that is not there or not a directory: the spawn fails and says so, since a command run elsewhere
  than it was meant for can do harm. The default shell starts in the home directory instead.
- **Descriptors (Unix).** A shell gets its terminal as descriptors 0 to 2 and nothing else of the broker's.
  Between `fork` and `exec` the child marks every other descriptor close-on-exec (`close_range` on Linux, one
  at a time elsewhere), which covers those the broker was itself started with. macOS has no call that opens a
  descriptor and marks it at once, so shells there are also started one at a time, each once its program's
  file has been opened, so one on a network mount that has gone away holds up no other. A shell that held
  another session's terminal would keep that session from ending.
- **Descriptor limit (Unix).** `serve` raises its soft limit to `10_240`, or to the hard limit if that is
  lower: macOS starts programs with 256, which some 75 recorded sessions use up. Shells are given the limit
  the broker was started with.
- **Terminal modes (Unix).** New terminals have `IUTF8` set, so that Backspace in a line the kernel edits
  erases a whole character.

### Signal Safety (`SignalTarget` & `KillTarget`)

- `apack_proto::types::SignalTarget` wraps a strictly positive `NonZeroI32` (`SignalTarget::new`), validated
  at wire decode time.
- `apack_os::signal::KillTarget` wraps a private `i32` constructed exclusively via `KillTarget::at` /
  `kill_target` (neither implements `Default`): `0` (own process group) and `-1` (every process owned by the
  user) are **unrepresentable**.
- On POSIX (`crates/apack-os/src/tree.rs`, `signal.rs`), every spawned shell calls `setsid()` in `pre_exec`,
  making the child the leader of its own session and process group. A session's tree is read with
  `tree_members(leader, Reach)` while the leader is alive (`Reach::Session`: `sid == leader`;
  `Reach::Tree`: also `setsid()` descendants still linked through the parent chain), a process with many
  threads once although Linux gives each an ID; sessions ended together are found in one reading of the
  machine's processes (`ProcessTable`). Each member is
  remembered by PID and start time, so `signal_member` signals it later only if it is still that
  process (through a `pidfd` on Linux). Both are read from `/proc/<pid>/stat` on Linux and with
  `sysctl(KERN_PROC_PID)` on macOS, where `proc_pidinfo` is refused for a program running as another user
  (`sudo`, `top`). A process whose first thread has ended is a zombie to Linux, but it counts as running while
  another of its threads does. Teardown probes exit via `waitid(P_PID, pid, ..., WEXITED | WNOHANG |
  WNOWAIT)`, which only pins the exited leader's PID as a zombie until the ending is over; it never triggers a
  signal. (As with standard POSIX process-tree tracking without OS-specific cgroups or subreapers, a
  grandchild that calls `setsid()` and whose intermediate parent exits before discovery—reparenting it to
  PID 1 under a new SID—cannot be traced back to the session.)
- On Windows (`crates/apack-os/src/tree_windows.rs`, `conpty_windows.rs`), every ConPTY session's process is
  created inside a dedicated Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`
  (`PROC_THREAD_ATTRIBUTE_JOB_LIST` on its own `CreateProcessW`), so no instruction of it, and no process it
  starts, runs outside the job; a job that cannot be assigned fails the spawn. Closing the handle, as the end of
  the broker does however it comes, terminates the entire process tree in the kernel.

### Ending a Session: Two Verbs

`ShardRunner::end_session(id, End)` is the one path that ends a live session, and every caller names the verb.
Both send `SIGHUP` first and give the full grace (`kill_escalate_after`, `2 s` by default) before any
`SIGKILL`; they differ in what the grace running out kills:

- **`End::HangUp`** — the client went away from a session it did not keep (lease released or expired,
  connection closed, broker shutdown). It is what a terminal closing does: every process in the session
  (`sid == leader`) gets `SIGHUP`, and the session ends as soon as its leader has exited. If the leader has not
  exited when the grace runs out, it is killed with its process group, and nothing else is. Jobs that outlive
  their terminal on purpose — a `nohup` job (it ignores the hang-up) or a `setsid` child (it left the session
  and is not hung up) — keep running, and `Exited::survivors` lists the PIDs still running when the session
  ended (at most `MAX_EXIT_SURVIVORS = 64`). A `disown`ed job is hung up like every other member of the
  session: the broker cannot tell it from a job whose shell died before passing the hang-up on, so
  it survives only if it ignores `SIGHUP`.
- **`End::Kill`** — the explicit `Kill` command. Everything in the tree, `setsid()` descendants included, gets
  `SIGHUP` and the same grace so handlers can finish; the session ends once nothing in the tree is left, or
  when the grace runs out, at which point whatever is left — `nohup` and `setsid` descendants included — is
  killed. Those that left the session are stopped (`SIGSTOP`) first, and what they started is looked for, since
  a supervisor would answer its worker's death with a new one that nothing links to the tree once the
  supervisor is gone too. The tree is then read again, and what is found killed, until nothing is found, for at
  most `KILL_SETTLE = 500 ms`. A `Kill` arriving during a hang-up turns it into a kill, with the whole grace from
  there, for what the hang-up had spared.

A process that runs as another user (`sudo`), or is stuck in the kernel, outlives the `SIGKILL`. It holds the
session up for `KILL_SETTLE`. If it is the leader, the broker then closes the terminal's master, for which the
kernel hangs the leader up whichever user it runs as, and gives it `HANG_UP_SETTLE = 1 s` more. The session ends
without it after that: `Exited` has no status, and lists what still runs in `survivors`, for either verb. Once a
session is being ended it cannot be kept any more: `Keep` is refused with `NoSuchSession`.

A shell that exits by itself ends its session with nothing signalled: whatever it left running is left running.
On Windows its job object is let go of for that (`TreeGuard::release`), and only what is attached to the
session's console ends, with the console. Its exit itself wakes the shard: a small thread per session
(`SpawnedPty::on_leader_exit`) blocks until the leader has exited, without reaping it (`waitid(..., WEXITED |
WNOWAIT)`, or a wait on the process handle), since no EOF need follow (a job left running can hold the terminal
open, and ConPTY stays open while the broker holds it). A leader that can no longer be waited for has ended
with its status unknown, and so has its session. `serve` restores the default action of `SIGCHLD` when it
starts, which it can inherit ignored from what started it: Linux would then reap every shell itself, and its
status would be lost. For a shell that a signal ended, `Exited::signal` is the signal's name (`SIGSEGV`),
whatever language the system's messages are in.

On Windows both verbs terminate the session's job object, which ends the whole tree at once with exit code 1,
so a hang-up cannot spare anything there.

### Windows ConPTY

Windows sessions run against the bundled Microsoft ConPTY (`windows/conpty/<arch>/conpty.dll` +
`OpenConsole.exe`), copied beside built binaries and test executables by `crates/apack-os/build.rs`.
`crates/apack-os/src/conpty_windows.rs` owns the spawn: it loads that `conpty.dll` by its full path (never by
bare name, and never falling back to the inbox ConPTY), opens the pseudoconsole and calls `CreateProcessW`
itself, keeping `portable-pty`'s command-line quoting and environment, to which it adds the variables that are
not valid Unicode. A program named without one of the extensions in `PATHEXT` is looked for with each of them
before it is looked for as it stands: npm puts `npm`, a script for Unix shells, beside `npm.cmd`. A working
directory in the form `\\?\C:\proj` is given to the program as `C:\proj`, since `cmd.exe` cannot start in the
other.

Before it binds, the broker restricts every later DLL load to its own directory and System32
(`SetDefaultDllDirectories`), has Ctrl+C handled again (`SetConsoleCtrlHandler(NULL, FALSE)`: a program started
in a new process group, as an auto-started broker is, ignores it, and so would every shell), and loads the
bundled ConPTY, failing at start, by name, if either of its two files is missing.
`crates/apack-os/src/pty_windows.rs` handles ConPTY-specific quirks explicitly: `ClosePseudoConsole` teardown
sequencing and bounded drain behavior without hanging on missing EOF.

## VT Core, Graphics & Hostile-PTY Security Boundary (`apack-vt-ghostty`)

Everything written into a PTY is treated as **hostile untrusted bytes**:

- **Zero file or shared-memory reads inside the VT core.** Kitty graphics `t=f` (file), `t=t` (temp file),
  and `t=s` (POSIX/Win32 shared memory) transmissions are **never opened** by the VT core (`libghostty-vt`
  never touches the filesystem; probe validation uses the sealed `NamedImageProbe` type and all `extern "C"`
  callbacks route through a `catch_unwind` trampoline). When `SpawnSpec.image_files` is enabled, validated
  file/SHM reads run off-shard in `crates/apack-os/src/image_sources/` using handle-relative traversal:
  Windows (`NtCreateFile` + `FILE_OPEN_REPARSE_POINT`) refuses links (reparse points whose tag is a name
  surrogate: symlinks and NTFS junctions; not those of OneDrive or deduplication), UNC shares, devices, and
  named pipes, and from a directory that may not be opened on opens the rest of the path at once with
  `OBJ_DONT_REPARSE`; POSIX (`openat2` / `readlinkat` + `dir_stack`) resolves
  safe symlinks (e.g., macOS `/var -> /private/var`), goes through a directory it may search but not read
  (`O_PATH` / `O_SEARCH`, as opening the full path would), while refusing `/proc`/`/sys`/`/dev` (except `/dev/shm`),
  symlink loops, special filesystems, and non-regular files. Otherwise only inline payloads (`t=d`) are
  accepted.
- **Kitty placement cap:** a screen keeps at most `MAX_IMAGE_PLACEMENTS = 4096` placements (the most one
  `Images` reply carries), whatever the session's settings. The engine writes its input to `libghostty-vt`
  in slices of at most `4 KiB` and counts the placements in the library's storage after each slice that
  changed it; past the cap it deletes the placements of the image with the most (a Kitty `a=d,d=i`
  command written at ground; off ground the next slice stops at ground first), then the next most, until
  under it. The library's own work per placement grows with the placements kept, so the cap is what bounds
  it (about `130 µs` per placement command at the cap).
- **Images that move:** a program scrolling the alternate screen, or a scroll region that feeds the history,
  puts images on other lines without a Kitty command. The engine compares the cells its images start at after
  output that scrolled, and raises `images_gen` when one changed; lines keep their numbers when the whole
  primary screen scrolls, so plain output does not. It reads the cells only while an image starts on the
  screen (under `0.4 ms` at the placement cap). Where images go is the library's doing: it leaves them where they
  are when lines are inserted or deleted (`CSI L`, `CSI M`) and when the whole screen scrolls down (`ESC M`,
  `CSI T`), though the text moves.
- **Relative Kitty placements (`P=`, `Q=`):** one relative to an ordinary placement is listed at the line and
  column its parent and offsets give, down a chain of them too, unless that is above the first line. One
  relative to a virtual (`U=1`) placement is not supported and never listed: the library's storage gives no
  place for it, and its render state measures from the topmost placeholder in view, which is wrong once the
  parent's first rows have scrolled out.
- **Unplaced Kitty image-count cap (`MAX_STORED_IMAGES_PER_SCREEN = 8192`):** images transmitted without
  any placement (`a=t`, `a=T`, `a=f`) are bounded not only by `libghostty-vt`'s `64 MiB` pixel storage
  limit, but also by deterministic per-screen image-count tracking in `GhosttyEngine`
  (`engine/mod.rs`, `engine/render.rs`): explicit IDs are tracked in `stored_image_gens[screen]`
  (verifying `img_gen > prev_gen` against `libghostty-vt` on deduplication so poisoned chunked IDs cannot
  freeze the count) and auto-assigned / frame / refused commits increment `stored_images_auto[screen]`.
  Once `stored_images_total(screen)` exceeds `MAX_STORED_IMAGES_PER_SCREEN` (`8192`, ~8 MiB of metadata
  overhead per screen), `enforce_placement_cap` prunes stored images via `a=d,d=R,x=1,y=4294967295,q=2` at ground.
- **Chunked Kitty transfers & zlib/allocation caps:** `libghostty-vt` buffers a chunked transfer (`m=1`)
  without charging it to the storage limit and exposes neither its size nor a limit for it (it keeps about
  400 MB per screen). The engine always stops its writes at APC starts and ends, streams each Kitty APC's
  `a=`, `i=`, `m=`, `t=`, and numeric control keys through `KittyCmd`, tracks per-screen Kitty transfer
  bytes, and aborts transfers that exceed `KITTY_TRANSFER_MAX_BYTES` (about `90.7 MiB`: the base64 size
  of the `64 MiB` storage limit plus a sixteenth for keys) by writing an empty final chunk (`m=0`) at
  ground so the library releases its buffer. A screen switch does not end the other screen's load in the
  library, so each screen keeps its own count. Each live terminal allocates through its own
  `CappedAllocator` (`engine/alloc.rs`, no `remap`) bounded by `LIVE_TERMINAL_MAX_BYTES` (`512 MiB`) total
  and `LIVE_ALLOC_MAX_BYTES` (`112 MiB`) per allocation, so `o=z` zlib bombs or large allocations fail
  cleanly instead of spiking RSS and ended transfer buffers are reused, while `decode_png_into`
  (`image_store.rs`) enforces PNG pixel and byte limits before decoding.
- **The engine's own Kitty commands replay as they were written:** a recording holds what the engine was
  fed, not the deletes and endings it writes itself; replaying recomputes them, and lands them at the same
  place in the output however it is cut into feeds and slices (a recording joins and cuts output its own
  way): every Kitty command ends a slice (APC starts and ends are always stops), so each check runs right
  after the command that can pass a limit, and what waits for ground is written at the first ground after
  it. What the engine counts of in-flight transfers and stored images is engine state the library's snapshot
  does not hold, so `export_snapshot` appends a variable-length `KittyTrailer` (`engine/snapshot.rs`):
  `stored_id_lens[0] + stored_id_lens[1]` little-endian `u32` explicit stored-image IDs followed by a fixed
  `KITTY_TRAILER_LEN = 57`-byte footer (both screens' transfer byte counts, `abort_pending` +
  `in_chunked_transmit` + sticky `chunked_saw_frame` masks, `ApcState`, the 11-byte `KittyCmd` header-parser
  state, both screens' `active_transmit_id`, `stored_images_auto`, `stored_id_lens`, and magic `APKKTX\0\0`),
  and `restore_snapshot` counts on from it: a terminal restored from a keyframe ends a transfer where the
  live one did. A snapshot without the trailer starts with zero in-flight transfer byte counts and empty
  explicit IDs, while still flooring `stored_images_auto[screen]` against the snapshot's decoded
  `KITTY_IMAGES_PRIMARY`/`KITTY_IMAGES_ALTERNATE` counts (`hydrate_restored_screen`) and reconciling
  `ApcState`/`KittyCmd` from `libghostty-vt`'s retained continuation buffer (`derive_continuation_kitty_state`).
- **Lazily synced image cache & content-addressed `ImageStore` (`256 MiB` LRU cap):** `GhosttyEngine` syncs
  decoded Kitty image metadata into its bounded local cache when images, rows or blobs are next read after
  an image changed (once per frame or `images()` call, not per feed), reading placements through the
  library without the shared `ImageStore` lock and taking it only to touch stored blobs and insert newly
  encoded ones. Views (`@apackdev/terminal-view`) key WebGL2 GPU textures
  by content-addressed `BlobHash` string, releasing textures deterministically on `ImageCache.onEvict`, and
  verify SHA-256 over reassembled `GetImageBlob` chunks.
- **Typestate shell markers (`apack-core/src/marks.rs`):**
  - In `MarksMode::Claimed` (unkeyed), all `OSC 133`/`OSC 633` markers produce `CommandOutcome::Claimed`.
  - In `MarksMode::Keyed(MarksKey)`, only `OSC 633;V;...` sequences carrying the session's secret key
    (compared in constant time via `ct_eq_32`) AND a strictly increasing sequence number can produce
    `VouchedExitCode` (`CommandOutcome::Exited`) or emit `PromptArrived`. Invalid or replayed keyed marks are
    rejected and counted in `refused`, never downgraded to claims.
  - A vouched prompt (`V;A`) or start (`V;S`) ends a command that is still running as
    `Unknown(UnknownReason::Superseded)`: only the shell can vouch for one, and it does so only once that
    command is over, but nothing has vouched for how it ended. So the shell sends `V;F` before `V;A`.
  - A keyed session takes its directory from `V;F` alone, so it hears of a change when the command that made it
    ends. `OSC 7` and an unvouched `OSC 633;P;Cwd=` are ignored there: embedders start programs where the shell
    says it is, and a printed file could name any directory.
  - In `Claimed` mode an `OSC 633;E` that follows the start mark names the running command if it has no text yet,
    and clients get its `CommandStarted` again with the text.
  - A restored tracker holds only what a live one could, since a keyframe comes from a client-chosen
    directory: in `Claimed` mode no command is `Exited` (a restored or replayed-in vouched exit becomes the
    claim of the same code, and so does the history a keyed recording brings to a shell without a key), and
    no two commands share an ID (a repeated ID, or `0`, is given a fresh one above the rest).
  - A session keeps its newest `MAX_COMMANDS = 256` commands. Clients that keep a list of their own from events
    drop the oldest past as many.
  - Where a command's prompt, output and end are is kept as anchors in the text (`VtEngine::anchor_pos`), and
    turned into line numbers only when they are asked for. `libghostty-vt` moves its tracked references with
    the text, so a command keeps its place through scrolling and reflow. It has none while the other screen is
    showing, and has it back after; once its text has left the history it has none for good. An anchor is
    beside the last cell written, not at the blank one after it, which a reflow can drop. After a feed with
    marks the session tells the engine which anchors it still names (`retain_anchors`, at most `MAX_ANCHORS`),
    and until then the engine holds at most as many again, so no output can grow the set. A restored terminal
    is other text, so commands from a recording's keyframe have no place in it.
  - `CommandOutput` reads from the line the output began on to the cell before the place it ended: the row
    above when that is the start of a row, since the shell draws its next prompt there.
  - `TextOf`, `TextOfRect` and `CommandOutput` answer with at most `MAX_STRING_BYTES` (`1 MiB`, a sixteenth of what
    may wait on a connection) and, when there is more, the cell the rest begins at (`VtEngine::text_page`). A page
    ends where a row does and keeps the line break and blanks that lead on to the next, so the pages one after
    another are the whole text. The broker keeps nothing between two of them: `CommandOutput` names the epoch of
    its cell, and one from before a reflow or a switch of screen is refused as `StaleEpoch`, like a span is.
  - `MARKS_KEY_ENV` (`APACK_TERMINAL_KEY`) is kept distinct from the broker auth env var
    (`APACK_TERMINAL_AUTH_KEY`), which `serve` reads and removes from its process environment before spawning
    any worker thread or shell. On Unix it overwrites the value first: the user's other programs can go on
    reading the environment a process was started with (`/proc/<pid>/environ`, `ps eww`). The program that
    started the broker may have it in its own environment still.
- **Bounded OSC 7501 program statuses (`apack-core/src/status.rs`):** Capped at `MAX_STATUSES = 256` records
  and `512` bytes per field, with hierarchical prefix `Clear`, ancestor `app` inheritance, pure sans-IO
  `argv[0]`/interpreter/alias verification against off-shard foreground process checks, late-attach status
  hydration, and `WaitCondition::Status` deferral until foreground confirmation succeeds (never waking on
  `Confirmed::Mismatched`).

## Immutable Segmented WAL & Dual-Layer Restore (`apack-wal`)

Recordings live in an owner-private directory (`0o700` on Unix, symlink-refused) with every file open routed
through `safe_fs` (`O_NOFOLLOW | O_NONBLOCK` + regular-file verification):

```text
<recording-dir>/
├── .lock                    # Held under an exclusive OS lock (flock / LockFileEx) by the one writer
├── meta.apkm                # 40B CRC32C-verified metadata header (magic APKREC\0\0, format 1, UUID)
├── blobs/<sha256>.png|zst   # Immutable content-addressed image blobs (written live & verified on read)
├── seg-000001.apks          # Sealed immutable segment (Keyframe + records + 72B APKFTR\0\0 SHA-256 footer)
└── seg-000002.apks          # Active append-only tail segment
```

- **Crash-only safety & SHA-256 footer authenticity:** Every record carries a 16-byte header and trailing
  Castagnoli CRC32C. Sealing a segment calls `sync_data()`, appends the 72-byte `SegmentFooter` (committing
  `records_end_offset` plus the incremental SHA-256 digest over `[0..records_end_offset]` so untrusted PTY
  bytes inside a record can never spoof a sealed footer), and syncs the directory. Sealed historical segments
  verify via their SHA-256 footer; the tail/active segment and any live claimed directory always verify
  sequentially and truncate torn tails cleanly at `valid_records_end`. A tail is torn only if its bytes are:
  a whole record (its CRC32C holds) that this build cannot read was written by another, and is refused with
  `UnsupportedLayout`, the recording left as it is. A keyframe's payload begins with `KEYFRAME_LAYOUT`,
  which like every version here is 1 until a release has users, and from then on is raised with every change
  to what a `Keyframe` encodes, the wire types in it included. A test compares one with the bytes of
  `crates/apack-wal/src/tests/keyframe_layout.hex` to notice such a change.
- **Rollover after a burst.** When the writer first requests a new keyframe it wakes the owning
  shard. A request can arrive just after the shard has checked the flag and chosen its idle timeout.
  The wake survives that race on both the Unix poller and the Windows mailbox. Further writes share
  the pending request through capture and backpressure. The shard waits for a ground boundary.
  Admitting a keyframe clears the request under the queue lock. Older writes draining ahead of
  that keyframe cannot request another. Writes after the last queued keyframe can wake the shard
  again. The worker signals outside the lock.
- **Keyframes are never more of a recording than its output:** a segment asks for a rollover at
  `segment_target_bytes` (`2 MiB`), or at twice the size of its own keyframe where that is more
  (`WalConfig::rollover_bytes`). A keyframe holds the terminal's stored and part-sent images, so one can be
  larger than the target by itself. Counted against the target whole, it asked for another at every output,
  and each evicted history to repeat the screen. A segment picked up again on resume keeps the same spacing.
- **One writer per recording, across processes:** a writer takes an exclusive OS lock on `<dir>/.lock`
  (`File::try_lock`: `flock` on Unix, `LockFileEx` on Windows) before it recovers or writes anything, and holds
  it for its life; the in-process `RecordingRegistry` cannot see another broker, so without the lock a second
  one adopted the first's tail and both wrote it. A second writer is refused with `AlreadyClaimed`. A foreign
  directory is refused before the lock file is written into it. A tail that has to be recovered while a reader
  holds it is waited for until the same deadline as the recording's last writer. On Unix segment files are also
  opened `O_APPEND`, so a writer the lock does not stop still cannot overwrite a record (not on Windows, where
  an append-only handle cannot be truncated to roll back a failed write).
- **Timestamps a TypeScript peer reads exactly:** `created_ms` in `meta.apkm`, a footer's `first_ms` and
  `last_ms`, and every record's `at_ms` are refused past `MAX_WAL_TIMESTAMP_MS` (`2^53 - 1`) when read, and the
  writer clamps the clock it is given to that bound, so it never writes a recording it cannot read back.
  The timeline never goes back: when the wall clock does, it goes on from the last timestamp written at the
  clock's pace until the clock has passed it again.
- **$O(1)$ budget eviction:** When total size exceeds `DEFAULT_BUDGET_BYTES` (`32 MiB`), oldest unpinned
  sealed segments are unlinked directly (zero full-file rewrites, zero Windows rename-sharing failures) and
  unreferenced blobs are swept, after the keyframe that takes their place is synced to the disk. Eviction stops
  at the first segment that is pinned or cannot be deleted, so it never leaves a hole in the timeline, and tries
  that one again the next time. So a segment is pinned only while it is read. `WalReader::open` pins every
  segment while it indexes them and then releases them all: a rewound session keeps its reader for its life and
  must not stop the eviction of a recording still being written. A read (`pin_moment`, `pin_latest`) pins the
  one segment it reads for as long as its `PinnedSlice` is held, which the shard holds only until the keyframe's
  blobs are loaded. A segment evicted since the reader indexed it is history the recording no longer has: a seek
  to it lands on the oldest indexed segment left (from its keyframe), and `Sought` / `Rewound` report that later
  moment.
- **Image blobs within the budget, rollover or not:** the writer accounts for every blob file in memory
  (listed once at open) and charges a blob to the budget when it is written, evicting history then if it
  is over. A blob is kept while a retained segment's keyframe references it, or, if written since the latest
  keyframe, while the terminal still holds it: the shard sends the images the terminal holds
  (`WalHandle::set_live_blobs`) whenever they change, and the writer deletes the rest
  (`WalWriter::retain_live_blobs`). Without that, blobs waited for the next keyframe, which output that
  never returns to ground never lets come (a rollover is not forced off ground: a keyframe is a screen
  snapshot, not the parser's place inside an unfinished sequence, and output off ground is already capped
  and recorded as a gap, so only blobs grew).
- **Images on screen get at most half the budget:** the blobs a recording cannot evict (on screen since the
  latest keyframe, or referenced by it) are held to `WalConfig::live_blob_cap` (half the budget). A blob
  that would take them past it is not kept (`WalWriter::write_blob` refuses it, and the worker goes on); one
  larger than that is never sent (`WalHandle::max_blob_bytes`), and the shard skips it like any blob that
  can never be written. A keyframe's images are written in the order a restore needs them: those the engine
  checkpoint has no pixels of, then the rest, the screen in use first. So no image, or set of images, on screen
  can evict more than half the history, as one image larger than the budget used to evict all of it. Budgeting
  the two apart, rather than refusing only a single blob over a fraction, is what bounds several images
  together. A restore then shows such an image only if the engine checkpoint holds it; nothing is recorded as a
  gap, since no output was lost.
- **A recording holds what the engine was fed:** every feed of a live session's engine goes through
  `LiveSession::feed_vt`, which stages exactly the bytes fed for the WAL: PTY reads (however the VT budget
  cuts them), passthrough through the Kitty APC scanner, a resolved file load's body with the String
  Terminator that closes it (recorded whole or, past the backlog cap, as a gap), the probes a named load
  is checked with, and the CAN that closes an APC left open when a session ending cancels its load. Before,
  the probes and the CAN reached the engine only, so a session killed during a file load left a recording
  whose last bytes opened an APC: a rewind swallowed what followed, and a session restored from it started
  inside the APC. On cancellation raw subscribers receive the original terminator. The session drains
  already-read output following it through the normal VT and recording path before exit. A named load's
  path, which the scanner swallows and the engine is never fed, is never recorded.
- **Dual-layer `Keyframe` & transactional replay:** Record 0 of every segment is a zlib-compressed
  `Keyframe` (capped at `32 MiB` uncompressed; multi-keyframe amplification bombs after record 0 are
  rejected before inflation). Live shards persist image blobs (`write_blob`) and vouched marks (`write_marks`)
  alongside output, and `Rewind`/`Seek`/`restore_from` hydrate referenced blobs from `<dir>/blobs/` and restore
  through `SessionMachine::restore_replaying` / `replaying`, the tail fed a slice at a time within the VT
  budget (`replay_output_with`), then `finish_replay` (monotonically advancing `epoch`, resetting/replaying
  marks & statuses, refreshing `SearchWatch`es, announcing the title and directory there, and forcing full sync):
  1. `VisualKeyframe` — broker-owned, version-stable snapshot of screen rows, up to `1_000` history rows,
     cursor, modes, palette, image placements, `MarksKey` state, and command history (sanitized on fallback),
     and the name the machine had, by which the directories reported in the records after it are told from those
     on another machine: it can change, with the network for instance. A new shell goes by the name of now.
     While the alternate screen is in use it also has the primary one behind it: rows, cursor and images.
     `shard/visual.rs` draws a terminal from it by feeding a new engine the output that shows the same:
     styles, links, wrapped rows, images from `blobs/`, palette, modes, cursor shape, on both screens. An
     image placed with Unicode placeholders is placed where its pieces were seen. A row gets at most `64 KiB`
     of links, written out again at each change, and a screen its lowest images up to the `64 MiB` of pixels
     the engine keeps for one, so a crafted recording cannot hold its shard up.
  2. Optional `EngineCheckpoint` — ABI-hashed `libghostty-vt` binary snapshot (`<= 8 MiB`) enabling lossless
     restore on matching builds with automatic graceful fallback to `VisualKeyframe` across VT upgrades. The
     hash covers this workspace's version, that of `ghostty-vt-rs-sys`, and its features. A snapshot
     over the size is cut to it at record boundaries (`engine/snapshot_cut.rs`), never at the cost of what is on
     either screen: history past the newest `1_000` rows goes first, oldest first, then image pixels, those of
     the screen not in use first, and older history is kept as far as there is room left after them. An image
     without its pixels is named by its blob, which the recording has in `blobs/`, and gets them back when the
     snapshot is decoded, for at most `256 MiB` of pixels and blobs together (`MAX_PUT_BACK_BYTES`). The part of an image still being sent is left out if it does not fit, and the shard
     takes another keyframe once that image is complete. The decoder and the terminal it builds allocate through
     the engine's allocator, capped: whatever sizes a snapshot declares, its decode holds at most `448 MiB`
     (what a live session's terminal may hold: scrollback, both screens' images, and `64 MiB` more), and one
     that would hold more fails like any other bad checkpoint. Once the snapshot is decoded, `set_live_caps()`
     switches the allocator to the live session limits (`512 MiB` total, `112 MiB` per allocation).
- **A recording survives its disk failing:** a write that fails leaves the recording failed, not ended. What
  is output from then on is counted, and once `1 s` has passed the worker asks the shard for a keyframe to
  start a new segment with; each attempt that fails too doubles the wait, up to `60 s`. A `Gap{DiskError}`
  says how much is missing, at the end of the segment left behind if that can still be written, otherwise
  after the new keyframe. A session that ends meanwhile tries once more at once. A worker that dies leaves
  its recording failed for good. The session runs on regardless, and says how it stands:
  `SessionSummary::recording` is `Off`, `Active` or `Failed`, and `EVENTS` subscribers are pushed
  `Recording { state }` when that changes. A worker thread that cannot be started refuses the one request
  that needed it.
- **Recordings are finished when the broker stops:** a closed recording's worker is handed to the
  `WalReaper`, so no shard waits for a disk. It holds on to every worker still running, and a broker that
  stops waits for them all, together at most `2 s`; `serve` then fails, saying how many were not done.
- **Principled overload accounting:** Continuous non-ground escape runs (`DEFAULT_MAX_NON_GROUND_BYTES = 4 MiB`)
  or slow-disk backlogs (`DEFAULT_MAX_BACKLOG_BYTES = 16 MiB`) emit explicit `WalRecord::Gap` records rather
  than silently dropping bytes or stalling PTY ingestion. The backlog is charged for each queued command beside
  its bytes, and a segment asks for a rollover at half of `MAX_SEGMENT_RECORDS = 262_144`, the most a reader
  decodes of one, so output a byte at a time is bounded in memory too. Output chunks can share a record only
  when their timestamps and ground states agree and both fall on the same side of the escape run cap. The queue
  tracks the run at its tail using the same accounting as the writer. The first chunk over the limit is dropped
  whole. A slower worker cannot take the preceding chunk with it. The chunk that returns to ground is left out
  too and counted: it begins with the rest of a sequence whose beginning is missing, which a replay would print
  as text. Pending loss is recorded at the last omitted chunk before the next control record or return to
  ground. A flush barrier also writes pending loss without resetting the escape run. If the gap cannot fit, the
  barrier reports an error and requests a new segment so the caller can submit a keyframe and retry.

## Transport Security & Remote `proxy`

- **Unix sockets (`crates/apack-os/src/transport.rs`):** Parent directory must be owned by the current UID
  and mode `0o700` (world/group-writable directories like `/tmp` are refused). Socket permissions are `0o600`,
  and both broker and client verify peer UID via `SO_PEERCRED` / `getpeereid`. The directory may be deleted
  under a running broker, and the next broker then makes it again: a lock file that is no longer the one at its
  path does not count as held, and a broker removes a socket only if it is the one it bound (by device and
  inode).
- **Windows named pipes (`crates/apack-os/src/security.rs`, `security_windows.rs`, `transport_windows.rs`):**
  Protected SDDL DACL (`O:{sid}D:P(A;;GA;;;{sid})(A;;GA;;;SY)`), which the kernel checks against each client's
  own token when it opens the pipe and which alone decides who may connect, a client end opened at
  `SECURITY_IDENTIFICATION` so no pipe server can act as the client,
  and client-side pipe owner SID verification (`owned_by_this_user`) before sending a byte ([windows-pipe-access.md](windows-pipe-access.md)).
  A client waits at most 2 s for a busy pipe, and a bind whose name is taken is reported as a running broker
  (`HELD_EXIT`) only when the pipe holding it is this user's; a name another account holds is
  `OsError::HeldByAnotherUser`.
- **Graceful process shutdown (`crates/apack-os/src/transport.rs`, `crates/apack-broker/src/runtime.rs`):**
  `BrokerServer::run` installs async-signal-safe `SIGINT`/`SIGTERM`/`SIGHUP` handlers (self-pipe on Unix;
  `SIGHUP` only if it is not ignored, as it is under `nohup`) and a Windows `SetConsoleCtrlHandler` hook so
  operator termination triggers graceful `TeardownAll`, seals active WAL segments, and removes the broker socket
  cleanly. The socket is unlinked as shutdown begins, so a client
  connecting while sessions are still ending fails at once. A broker no lifecycle client has reached exits
  once its start grace has passed and no connection is open: a client accepted within the grace keeps it up
  while it handshakes (judged on accept). Windows ends the process as soon as the handler returns
  from a console close, logoff or shutdown event, so for those three the handler waits (at most 4.5 s, under
  the system's 5 s time-out) until `BrokerServer::run` drops its guard after the reactor has shut down; the
  guard completes that wait before it takes any lock, so the handler's hold on the OS handler lock never meets
  ours. Windows tells only a process with a console of these events. An auto-started broker has none
  (`DETACHED_PROCESS`), so signing out or shutting down ends it at once: what its recordings had not yet been
  given is lost, and the next broker to open one repairs its end.
- **Optional mutual HMAC-SHA256 authentication (`apack-core/src/auth.rs`, `apack-broker/src/config.rs`):**
  Local transport defaults to `AuthConfig::None` (relying on OS peer UID / pipe owner verification); setting
  `APACK_TERMINAL_AUTH_KEY` derives a 32-byte `AuthSecret` via SHA-256 and enforces the `Hello -> HelloOk -> AuthProof -> AuthOk`
  mutual challenge-response handshake. It proves that both ends know the secret when the connection starts and
  covers nothing after that: a relay between them can pass the handshake through and then read or change the
  traffic, so a transport that leaves the host needs its own protection, as SSH gives the `proxy` below.
- **Zero-sniff multiplexed `proxy` (`crates/apack-broker/src/proxy.rs`):**
  `apack-terminal proxy [--socket <path>] [--no-autostart]` splices stdin/stdout directly to the local broker
  (auto-starting a detached `apack-terminal serve` unless `--no-autostart` is set, with a `1 MiB` replay
  buffer for idle-exit races and universal 4-byte `FIN_FRAME` on stdin EOF), allowing
  `ssh host apack-terminal proxy` to multiplex any number of remote control RPCs, views, raw feeds, and image
  fetches over a single SSH channel.
  It ends with its client: once nothing reads its stdout any more it hangs up on the broker, after forwarding
  what the client sent before it went, so a client whose SSH connection dropped in the middle of a long `Wait`
  does not keep its connection and its lease. On Unix the kernel tells it that at once
  (`crates/apack-os/src/unread.rs`: `poll` for an error alone on Linux, a kqueue write filter on macOS), also
  when nothing is written; a socket whose other end has only stopped writing still reads. On Windows it notices
  with the next thing the broker sends. It exits with status 1 if the broker's side ends before the client ended
  its own, by the end of stdin or a `FIN_FRAME`, so that a broker that died does not look like one that was done.
  On Windows the autostarted broker is also started out of the proxy's job (`CREATE_BREAKAWAY_FROM_JOB`) when
  that job allows breakaway, so it does not die with the terminal or IDE that started the proxy; where the job
  forbids it, the broker is started inside it as before.

## How a Consumer Gets the Broker

Every `master` commit whose CI passed triggers `.github/workflows/binaries.yml` (on CI's completed run, and its
`ci-passed` gate also refuses a commit `master` does not hold), building release binaries for `darwin-arm64`,
`linux-x64` (inside `manylinux_2_28` with glibc ≤ 2.28 enforcement), and `win32-x64` (with bundled ConPTY),
generating CycloneDX SBOMs (`apack-terminal_bin.cdx.json`), shipping `THIRD-PARTY-NOTICES` (which CI's
`check-notices` verified for that commit), packing
`@apackdev/terminal`, `@apackdev/terminal-<platform>`, and `@apackdev/terminal-view` (all version-locked by
`cargo xtask check-versions` and stamped with `gitHead`), smoke-testing both the broker binary and
`@apackdev/terminal-view` ESM imports on every platform (`smoke`), and publishing the immutable GitHub release
`bin-<commit>` with `SHA256SUMS`. It is published as a prerelease, and stops being one when every platform has
installed its packages by their release URLs (`consume`): a release still marked so is one not to pin.
