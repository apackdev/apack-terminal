# @apackdev/terminal-view

Thin TypeScript terminal renderer for `apack-terminal` v2: paints style-run rows, Kitty graphics images,
decorations, selection, links, search highlights, and command gutters without running a terminal emulator.

A package of the [`apack-terminal`](..) repository alongside the Rust broker. The broker's `libghostty-vt`
core is the sole VT authority; `@apackdev/terminal-view` interprets zero VT bytes and communicates over the
v2 multiplexed binary protocol (`PROTOCOL_VERSION = 2`).

```ts
import { TerminalClient, TerminalView, createPainter, sha256 } from '@apackdev/terminal-view'

// Only for a broker started with APACK_TERMINAL_AUTH_KEY, whose text is `key`.
const authSecret = sha256(new TextEncoder().encode(key))

const client = await TerminalClient.connect(stream, { authSecret })
const source = await client.attachSession(sessionId)
const view = new TerminalView(source, {
  font,
  theme,
  painter: (f) => createPainter(f), // prefers WebGL2 with automatic Canvas 2D fallback
})
view.mount(element)
```

`connect` rejects and closes the stream if the broker has not completed the handshake within
`handshakeTimeoutMs`, 10 seconds by default. Raise it for a stream that is still opening when
`connect` is called, such as an SSH command that may ask for a passphrase first.

For an event consumer, seed program status from `source.initialStatuses` and then call
`source.subscribe(sink)`. The first subscriber receives events that arrived with the attach reply
in order with buffered frames, including updates that clear an initial status. The client holds up
to 256 events and 8 MiB of event payloads before the first subscription. Exceeding either limit
detaches that stream and reports `streamClosed`. Unsubscribing ends this initial delivery. A later
subscription is given the current screen first, as one full frame, and can still receive the terminal
outcome, but earlier side effects will not repeat.

A `recording` event says that the session's recording stopped being written (`failed`) or is written
again, and `source.recording` holds the last one. It is `undefined` until there has been one, since
attaching does not say; `SessionSummary.recording` from `client.listSessions()` does.

For a raw feed, supply a synchronous callback when attaching. It may run before the promise resolves.

```ts
import { SubFlags } from '@apackdev/terminal-view'

const raw = await client.attachSession(sessionId, {
  flags: SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY,
  onRawOutput(event) {
    if (event.kind === 'output') consume(event.text)
    else if (event.kind === 'outputDropped') reportDropped(event.bytes)
    else reportThrottle(event.waitedUs)
  },
})
```

`initialOutputCredit` defaults to 64 KiB and must be positive for raw output. The client returns the
UTF-8 byte count of each live output chunk when the callback returns or throws. It reports synchronous
exceptions through `onCallbackError` and does not await promises. If your reporter throws, the client
logs its failure to the console and continues dispatch. A raw stream can deliver final text after
`exited` until `streamClosed`. Call `raw.dispose()` to detach early.

From this directory, on Node 24.12 or later:

```sh
npm ci
npm run typecheck
npm test
npm run build        # dist/, which is what a consumer bundles
```

## Architecture & Modules

| Path | What it is |
|---|---|
| `src/wire/` | canonical LEB128 + binary v2 codec (`constants.ts`, `codec.ts`, `frame.ts`, `auth.ts`, `messages.ts`, `types.ts`) matching `crates/apack-proto` and verified against `node/wire-vectors-v2.json` |
| `src/broker/client.ts` | multiplexed `TerminalClient` and `BrokerSessionSource` (mutual HMAC-SHA256 handshake, `spawn`, `attachSession`, BDP `FrameCredit` `FrameAck`s, incremental `setSearch`, SHA-256-verified `getImageBlob`, leases, signals) |
| `src/source.ts` | pure `TerminalSource` contract so views can be driven by a live broker, WAL playback, or unit tests |
| `src/row-store.ts`, `src/viewport.ts`, `src/local-query.ts` | bounded line-indexed row cache, scrollback paging, local word/line queries, and epoch invalidation |
| `src/draw.ts`, `src/painter.ts` | row-to-scene preparation and the pluggable `Painter` interface |
| `src/canvas-painter.ts` | `CanvasPainter`: default 2D canvas renderer with row-shift scroll blitting and image compositing |
| `src/webgl-painter.ts` | `WebGL2AtlasPainter`, `ShelfPacker`, and `createPainter` (`preferWebGL: true` default, seamless fallback to `CanvasPainter`) |
| `src/input.ts`, `src/selection.ts`, `src/links.ts`, `src/images.ts` | keyboard/IME/mouse encoding, selection, OSC 8 + URL link detection, and decoded image cache |
| `src/view.ts` | `TerminalView`: DOM lifecycle, resize fitting, history paging, `FrameAck` pacing, accessibility mirror (`[data-terminal-text]`) |

## Key Properties

- **Several views of one source.** A view that mounts after others is drawn at once from the screen so
  far. Each view reports its own size, visibility and focus, and the broker is told the focused view's, or
  else the latest visible one's. Frames pause once no view is visible. Unmounting a view counts as hiding it.

- **After the session ends.** The rows a view holds can still be scrolled, selected and copied, and their
  links opened. The broker has let the session go, so history that was never loaded reads
  *history unavailable*, and a selection that crosses it copies nothing rather than text with a gap. Copy or
  read (`source.textOf`) what has to outlive the session before it ends, or record the session.

- **Text is whole or an error.** `textOf`, `textOfRect` and `commandOutput` follow the broker's pages to the
  end. They reject if the screen changes on the way, and past `MAX_TEXT_LENGTH` (64 Mi UTF-16 code units).

- **Pasting.** The broker flags a paste as unsafe when the program could take part of it for typed
  commands. `confirmPaste` is asked about such a paste and sends it by resolving to `true`. Without
  `confirmPaste` it is refused, which `onPasteError` reports and `view.paste` rejects with.

- **One search per stream.** Views sharing a source share its search. A new `find` or
  `source.setSearch` supersedes the previous request, even for the same text. The old
  `setSearch` promise still settles for its caller. Its result cannot overwrite the current
  highlights or the count reported at exit. For independent searches, call `attachSession`
  separately for each view.

- **Ordered shutdown.** The client drains already decoded messages after transport loss. An explicit
  `client.close()` cancels immediately. A view can read the final search count in `onEnded` even if
  an automatic renewal was interrupted. If the final `onFound` unmounts the view, `onEnded` waits
  for the next mount unless the view is disposed. At process exit the view recovers up to 256 commands,
  including rate-limited completions and commands finished during an unmount. The broker supplies
  the final screen's line numbers even if the last history request went unanswered.
  See [view delivery](../docs/architecture/views.md).

- **Listener failures.** A throwing search or command listener leaves the paint queued.
  The current mount still receives subsequent callbacks for that event, and the client
  reports the first error through `onCallbackError`. If a callback mounts the view
  elsewhere, cleanup of the previous mount preserves the new subscription.

- **Dual painter pipeline (`WebGL2AtlasPainter` + `CanvasPainter`).** `TerminalView` defaults to
  `CanvasPainter`; pass `painter: (f) => createPainter(f)` to prefer `WebGL2AtlasPainter` (`preferWebGL !== false`),
  which renders runs through a premultiplied RGBA8 shelf-packed glyph atlas, single-pass shader-driven
  dotted/dashed/curly underlines, instanced quads, and a bounded 64 MiB GPU texture LRU for Kitty images —
  falling back cleanly to `CanvasPainter` when WebGL2 is unavailable or disabled (`preferWebGL: false`), and
  for as long as the browser has taken the WebGL context away, as it does once a page has too many.
- **Adaptive BDP backpressure.** A view acknowledges each rendered frame with `FrameAck { seq, credit: { maxFrames, maxBytes } }`,
  computing adaptive byte credits from EWMA RTT and sending `maxFrames = 0` when hidden so off-screen or slow
  tabs never accumulate stale frames.
- **Authoritative broker queries.** Selection across scrollback (`textOf`, `textOfRect`), word/line boundaries
  (`wordAt`, `lineAt`), incremental server-side search (`setSearch`), command navigation (`commands`,
  `commandOutput`, `scrollToCommand`, `selectOutput`, `copyCommand`), and content-addressed Kitty image blobs
  (`getImageBlob`, verified against the requested SHA-256 digest before returning) all resolve against the
  broker's VT state.
- **Vouched vs claimed command gutter.** Commands render in the gutter by trust outcome: blue (running),
  green (vouched exit 0), red (vouched non-zero exit), yellow (claimed exit regardless of code), grey
  (unknown/not started).
- **Zero runtime dependencies & optional `clock`.** Ships one ES module + `.d.ts` with no WebAssembly or Node
  globals (strict DOM-only types). Pass an optional structural `{ after(ms, run): () => void }` `clock` to
  share timers or drive blink/debounce deterministically in tests.

## Golden Wire Vector Contract

`src/wire/` (`constants.ts`, `codec.ts`, `frame.ts`, `auth.ts`, `messages.ts`, `types.ts`) is the TypeScript half of
`crates/apack-proto`. `node/wire-vectors-v2.json` is generated by the Rust test suite (`cargo xtask generate`)
and verified by `tests/wire-vectors.spec.ts` on every test run so Rust and TypeScript codecs can never
silently drift.

## License

MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)). Input handling draws on
[coder/ghostty-web](https://github.com/coder/ghostty-web) under MIT ([NOTICE](NOTICE)).
