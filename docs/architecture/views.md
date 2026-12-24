# Views & Rendering — apack-terminal v2

`@apackdev/terminal-view` (`view/`) is a zero-VT TypeScript terminal renderer driven exclusively by
coalesced differential `FrameUpdate` messages from the broker's `libghostty-vt` core.

## Attaching a view

Initialize program status from `source.initialStatuses`, then subscribe. A transport read can
contain both the attach reply and an event that already supersedes that status. Until the first
subscriber arrives the source keeps at most 256 events totaling at most 8 MiB, interleaving them
with retained frames by sequence. Overflow detaches that stream and reports `streamClosed`.
The first subscription drains this buffer even if the process already exited. Callback exceptions
go to `onCallbackError`. If a custom error handler throws, the client makes a best-effort report to
`console.error` and continues delivery and cleanup. A nested subscriber joins the remaining delivery.
Once the last reader unsubscribes, a remount can receive the terminal outcome without repeating old
side effects.

The view records the reason for exit or stream closure before publishing final results. If a final
callback unmounts the view, the next mount delivers `onEnded`. If that callback throws, the active
mount still delivers `onEnded`. Re-entering from `onEnded` cannot deliver it twice. Disposing the
view cancels an undelivered notification.

Live search and command updates schedule a paint before calling `onFound` or `onCommands`.
If a listener throws, the broker reports the first error and the same mount still receives
the remaining notifications for that event. This includes `onEvent` after a command or an
exit. A reset still refreshes commands, search results and images, schedules the committed
frame for paint and releases frame credit.

Each mount takes ownership before its first `onFit`. A callback can move the view to a
second host, including while releasing the pointer, writing focus or returning credit.
The old mount then stops dispatching callbacks and leaves the new element and subscription
intact. If the first mount fails, it rethrows the original error even if cleanup also fails.

Each broker source keeps the last 256 commands in wire order, even while the view is detached.
A history reply replaces the list, including when empty. Subsequent start and finish events
update it by command ID. A screen change clears the line numbers, which count from the top of the
screen they were given for, while keeping the command text and outcome. The broker keeps hold of
each place in the text itself, so the view's next reply gives the lines again: where a resize
wrapped the text to, and the shell's own once a full-screen program has left. While such a program
shows its screen, the shell's commands have no lines. A history reply carries no epoch, so a request
spanning a screen change also loses its line numbers. So does a finish that names the start lines a
running command has just lost, since it can have been queued before the change. A finish that names
only an end is of the new screen and keeps it.

Every current-screen wire snapshot completes the pending view refresh before calling user
code, even while another reader still awaits its reply. A later promise
continuation cannot undo it, even if another reader requested the snapshot or a listener threw.
Sources that only return promises still reconcile the reply with intervening events.

At process exit the broker pushes the final nonempty ring after the last frame. It supplies
outcomes missed under event limits and resolves line numbers for commands spanning a screen
change. The view installs this history before final callbacks, even if the last request never
got a reply. A changed list triggers `onCommands` once. A later mount sees the same outcome
without replaying notifications for individual commands. A stream closure alone cannot restore
history, since a replay seek may have replaced it.

EOF, a broker FIN or a failed write stops new I/O immediately. The client dispatches messages
it has already decoded in receive order, including replies on other streams, before rejecting
unanswered requests and closing streams. This also applies if returning credit triggers the
failure inside a callback. Calling `client.close()` explicitly still cancels delivery immediately.

## Single Authority & Unidirectional Data Flow

```text
PTY bytes ─▶ GhosttyEngine (broker shard) ─▶ SessionMachine (dirty diff)
                                                    │
                                     BrokerMsg::Frame(FrameUpdate)
                                    (PackedRow runs, scroll_delta,
                                     cursor, modes, palette, images_gen,
                                     epoch, full_sync)
                                                    ▼
                    TerminalView ◀── BrokerSessionSource ◀── TerminalClient (v2 wire)
                         │
            ┌────────────┴────────────┐
            ▼                         ▼
    WebGL2AtlasPainter          CanvasPainter (default)
  (ShelfPacker RGBA8 atlas,   (2D canvas + row-shift
   instanced quads, 64 MiB     scroll blitting +
   GPU image texture LRU)      image compositing)
```

Because the broker is the sole VT authority:
- Screen text, scrollback search, word/line selection, shell markers, and rendered pixels can **never diverge**.
- Structured `Key`, `Text`, `Pointer`, `Focus`, and `Paste` messages flow back to the broker, which encodes
  escape sequences using the live terminal modes (Kitty keyboard flags, DECCKM, SGR/UTF-8 mouse modes,
  bracketed paste) directly inside `crates/apack-vt-ghostty/src/input.rs`.

## Differential View Replication & `PackedRow`

Each `BrokerMsg::Frame(FrameUpdate)` carries (`crates/apack-proto/src/messages.rs`):
- `seq`: monotonic per-stream sequence number acknowledged by `FrameAck { seq, credit }`.
- `epoch`: increments on screen reflow or primary/alternate screen transitions, telling `RowStore` to drop
  cached absolute line numbers cleanly.
- `size`, `first_active_line`, `scrollback_lines`: exact viewport geometry and scrollback extent.
- `scroll_delta: i32`: signed vertical scroll shift enabling Canvas/GPU blit shortcuts without repainting
  untouched rows.
- `full_sync: bool`: `true` when `rows` replaces the full active viewport (initial attach, epoch change, or
  large scroll).
- `rows: Vec<PackedRow>`: only the dirty rows since the view's last emitted frame (or full viewport on
  `full_sync`), encoded compactly (`crates/apack-proto/src/types.rs`):
  - `line`: absolute epoch line index
  - `flags`: `FLAG_WRAPPED`, `FLAG_PROMPT`, `FLAG_HAS_BLINK`, `FLAG_HAS_PLACEHOLDER`
  - `styles: Vec<PackedStyle>`: deduplicated style palette for the row (fg, bg, underline color/style, attrs)
  - `links: Vec<String>`: deduplicated per-row OSC 8 hyperlink URIs (index `0` is empty / no link)
  - `runs: Vec<PackedRun>`: contiguous styled text runs (`col_start`, `col_len`, `style_idx`, `link_idx` indexing into `links[link_idx]`, UTF-8 text or `PER_CELL` grapheme/wide breakdown)
  - `pieces`: optional Kitty Unicode placeholder runs on the row
- `cursor`, `modes`, `palette`, `images_gen`: authoritative cursor shape/position/visibility, active DEC/input
  modes, optional palette overrides, and monotonic `images_gen` counter (incremented whenever Kitty image
  placements change, prompting the view to refresh placements via `Images` and fetch missing SHA-256 blobs via
  `GetImageBlob`).
- **DEC 2026 Synchronized Output:** While mode 2026 is active, the shard withholds intermediate `Frame`
  flushes until the program ends the sync block or `SYNC_HOLD_MAX_MS` (`1_000 ms`) expires via the shard's
  `TimerWheel`.

## Painters (`createPainter`)

`TerminalView` defaults to `CanvasPainter`; callers opt into automatic WebGL2 with Canvas 2D fallback by
passing `painter: (font) => createPainter(font)` (`preferWebGL: true` by default; pass `preferWebGL: false`
to force Canvas 2D).

### `WebGL2AtlasPainter` (`view/src/webgl-painter.ts`)
- **Dynamic Glyph Atlas (`ShelfPacker`):** Packs rasterized glyphs into a premultiplied-alpha RGBA8 WebGL2
  texture (`UNPACK_PREMULTIPLY_ALPHA_WEBGL = 1`) with bearing/overhang padding for italic and bold glyphs.
  ASCII fast paths upload directly via WebGL2 9-arg `texSubImage2D` from the scratch canvas with zero
  `getImageData` readbacks; non-ASCII color emoji are detected (including grayscale color glyphs) and
  composited with full RGBA channels.
- **Shader-Driven Decorations & Instanced Rendering:** Backgrounds, glyphs, selection highlights, cursors,
  and single-pass shader-driven solid/double/dotted/dashed/curly underlines (`DrawMode`) render in minimal
  instanced draw calls at exact 1:1 device-pixel coordinates (`uViewportPx`). For that, both painters and
  the view take the gutter as rounded to whole device pixels (`snapped`), as cells are.
- **Bounded GPU Image Texture LRU (`64 MiB`):** Kitty `ImageBitmap`s upload into GPU textures managed by a
  strict byte-budgeted LRU that calls `gl.deleteTexture` on eviction, close, or `dispose()`, batching
  same-texture slices and rendering the cursor strictly above `above: true` image overlays.
- **Context-Loss Resilience:** A browser takes the oldest WebGL context away once a page has about 16, and
  every one when the GPU is reset. While the context is lost the painter draws with a `CanvasPainter` on a 2D
  canvas it puts in its own canvas's place on the page (so `Painter.canvas` is read when it is needed, not
  kept), and asks the view to paint again. When the browser restores the context, the painter rebuilds its GPU
  state and its own canvas goes back. After an eviction Chromium does that only once enough other contexts
  have been garbage-collected, not when they are released, so a view may stay on the 2D canvas for long.
  `dispose()` calls `WEBGL_lose_context`, so a disposed view's context is given up at once.

### `CanvasPainter` (`view/src/canvas-painter.ts`)
- Zero-WebGL 2D canvas renderer supporting full DPR scaling, style runs, underline variants, Kitty image
  placements, and integer-row `tryScrollBlit` fast scrolling.

## Client, Scrollback, Search & Accessibility

- **`TerminalClient` & `BrokerSessionSource` (`view/src/broker/client.ts`):** Multiplexes control RPCs, views,
  incremental `setSearch` subscriptions, and pipelined `64 KiB` `getImageBlob` downloads (with full SHA-256
  verification of the reassembled bytes via `sha256` + `ctEq32`) over one `ByteStream`.
- **`ImageCache` (`view/src/images.ts`):** Decoded images under a byte cap (default `64 MiB`), shared by any
  views a host gives it. Each paint tells it which images are in view and which are prefetched nearby
  (`retain`); an image in view is never evicted, and one nearby only for an image in view. An image that does
  not fit is dropped and not fetched again until what views want changes, so images in view that exceed the
  cap draw what fits instead of refetching forever. An image larger than the cap on its own is refused, and the
  default PNG decoder reads the declared size from IHDR and refuses one that could not fit before decoding.
- **`RowStore` & `Viewport` (`view/src/row-store.ts`, `view/src/viewport.ts`):** Bounded line cache with
  demand-paged scrollback (`fetchRows`) and atomic epoch reset.
- **Final screen** — On exit, the shard extracts the viewport once, including rows that a paused
  view never received. The first part replaces the screen. Each later part adds its rows without
  clearing earlier parts. All parts precede exit, even when frame credit is exhausted. If several
  streams share one final screen that fits in a single frame, their connection queues its rows
  once. Each stream still gets its own sequence number and complete frame on the wire. The same
  byte and hyperlink limits apply as during live updates. See [queue accounting](protocol.md).
- **Incremental Search (`view/src/broker/client.ts`, `view/src/view-search.ts`):** Subscribes to broker-side
  `SearchMatches` / `SearchDelta` updates (coalesced at `150 ms` on the shard) while preserving the active needle
  across screen epoch changes. Queries spanning hard breaks refresh the whole match set.
  Each stream has one watch. A replacement from another view or a direct `source.setSearch`
  call supersedes the previous request on that stream, even for the same query. To search
  independently, attach a separate stream to the session.

  A caller still receives its own reply or error. Only the current request may publish a result,
  reveal a match, clear the watch or renew it after an epoch change. A late promise must never
  undo a newer reply or its deltas, including after `onEnded`. Sources that deliver replies
  only through promises still work. A source with multiple callers can implement
  `searchStatus` to check the owner supplied to `setSearch` and return the latest delivered
  result. The view registers its owner before writing, since a synchronous reply can start
  a replacement before `setSearch` returns. A superseded view can catch up on remount
  without seeing results still waiting in the delivery queue. Wrappers that forward
  `searchStatus` must also forward the optional arguments to `setSearch`.

  The broker source delivers replies and pushes in the same queue. A synchronous callback can
  start a replacement while the initial event buffer drains or between two subscribers. Check
  ownership again before each delivery, so an already queued result stays private once replaced.
  Exit flushes pending changes to the watch. A live view renews it after an epoch reset or remount.
  Multiple renewals during a pending search wait for its reply and then issue at most one request,
  so the last successful reply remains available if the session exits. The broker source folds updates into its last result
  (at most 2,000 matches) even without subscribers or during an automatic renewal. If the session
  ends before the renewal replies, the view recovers the result by the original reply's identity
  before calling `onEnded`. The optional `setSearch` observer records that identity as soon as the
  reply arrives, even if the view is detached and the promise has yet to settle. Only an
  automatic renewal passes that reply back as `renew`. Recovery also requires the same
  query, case option and final screen epoch.
  A renewal can reach the broker after the stream has retired. Its `NoSuchStream` control reply
  can arrive ahead of the remaining match updates and terminal event. Preserve the watch through
  that event. An explicit search (including a repeat), a clear or an actual refusal such as
  `ResourceLimit` rules out recovery of the previous result. A replacement supersedes an
  unanswered request immediately, even when the new query is too large or FIN has stopped writes.
  Sources without the optional `finalSearchFor` use the last delivered reply. The final frame's epoch
  determines whether the result applies. A rejection or an incompatible result clears old matches. The view
  reports changed totals once, whether the request settles before or after remount, and never scrolls
  for a request from the previous mount. Both painters draw the active match last so it stays visible
  where matches overlap.
- **`Input` (`view/src/input.ts`):** Encodes keyboard, IME composition, Option-as-Alt, bracketed paste
  confirmation, and SGR mouse events (ignoring unsupported extra buttons safely). If a source callback
  unmounts the view during input, the old operation cannot scroll the new mount, continue a paste
  confirmation, send more wheel notches or start a mouse press after focus changed. Hosts can still
  initiate text and paste operations while detached.
- **Links (`view/src/links.ts`, `view/src/view-pointer.ts`):** Hover and Cmd/Ctrl-click resolve against the
  rows of the last paint, never rows committed but not yet drawn, so a click opens what the person saw. A link
  that output (or a scroll or fold) puts under a pointer that did not move onto it *dwells*: it cannot be opened
  for `LINK_DWELL_MS` (400 ms), and no pointer move — a jitter, a move off it and back — shortens that. Moving
  onto a link that is already drawn stays instant. A click with no earlier pointer position (after a remount,
  or a pointer that never moved) goes through the same rule. Mouse reporting tells the program where the
  pointer is, but a swap under it still dwells, so that knowledge does not let it win the race. A detector reads
  a cell drawn INVISIBLE (SGR 8) as spaces, so hidden text never extends a detected URL, and a detected URL is
  underlined on every row it spans. A URL with userinfo (`https://github.com@evil.example`), detected or declared
  with OSC 8, is not a link. Text whose colours make it unreadable (fg equal or close to bg) is left to
  `Theme.minimumContrast`, which draws it readable: an equality test in the detector would need the resolved
  palette and still miss a colour one step away.
- **Accessibility:** Mirrors active viewport text in `[data-terminal-text]`.
- **Optional `clock`:** Structural `{ after(ms, run): () => void }` injection lets hosts share one timer
  queue across many open views or run deterministic tests with zero runtime dependencies.
