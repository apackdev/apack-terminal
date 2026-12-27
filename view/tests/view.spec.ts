// TerminalView v2 lifecycle: ViewportHint, setVisible(false) pause, incremental SearchWatch,
// blinking cursor/text on TestClock, CommandRecord gutter marks & jumping, and numeric cache keys.
import { beforeEach, describe, expect, it } from 'vitest'
import { BLINK_MS, PackedStyleFlag, type CommandRecord } from '../src/index.ts'
import { MAX_COMMANDS } from '../src/wire/constants.ts'
import { TestClock } from './_clock.ts'
import { framesWaiting, installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

beforeEach(() => installFrames())

describe('TerminalView v2 core lifecycle', () => {
  it('sends declarative ViewportHint on fit/focus/visibility and pauses paints when hidden', () => {
    const source = new FakeSource()
    const { view, host, painted, painter } = mountedView({}, source)
    Object.defineProperty(host, 'clientWidth', { value: 200, configurable: true })
    Object.defineProperty(host, 'clientHeight', { value: 100, configurable: true })
    view.fit()

    expect(source.hints.at(-1)).toEqual({
      size: { cols: 20, rows: 5 },
      cellPx: { width: 10, height: 20 },
      visible: true,
      focused: false,
    })

    // Hiding sends visible: false (which makes BrokerSessionSource send maxFrames = 0)
    view.setVisible(false)
    expect(source.hints.at(-1)?.visible).toBe(false)

    // Frames arriving while hidden do not schedule canvas paints
    const paintsBefore = painter.scenes.length
    source.send(frame({ seq: 1, size: { cols: 20, rows: 5 }, rows: [row(0, 'hidden')] }))
    runFrames()
    expect(painter.scenes.length).toBe(paintsBefore)

    // Making visible again sends visible: true and paints immediately
    view.setVisible(true)
    expect(source.hints.at(-1)?.visible).toBe(true)
    const scene = painted()
    expect(scene.rows[0]!.glyphs[0]!.text).toBe('hidden')
    expect(source.acknowledged).toContain(1)
  })

  it('drives search incrementally via setSearch + SearchDelta without polling timers', async () => {
    const source = new FakeSource()
    const foundUpdates: Array<{ current: number; total: number; more: boolean }> = []
    source.searchResult = {
      epoch: 1,
      matches: [
        { start: { line: 0, col: 0 }, end: { line: 0, col: 2 } },
        { start: { line: 2, col: 4 }, end: { line: 2, col: 6 } },
      ],
      truncated: false,
    }
    const { view, painted } = mountedView({ onFound: (f) => foundUpdates.push(f) }, source)
    source.send(
      frame({
        seq: 1,
        size: { cols: 20, rows: 4 },
        rows: [row(0, 'foo one'), row(1, 'bar'), row(2, 'baz foo'), row(3, 'qux')],
      }),
    )
    painted()

    const count = await view.find('foo')
    expect(count).toBe(2)
    expect(source.searches).toEqual([{ query: 'foo', caseSensitive: false }])
    // Newest match first -> line 2 is match 1 of 2
    expect(view.found).toEqual({ current: 1, total: 2, more: false })

    // Step to older match -> line 0
    view.findNext(1)
    expect(view.found).toEqual({ current: 2, total: 2, more: false })

    // Push incremental SearchDelta replacing line 2..3 with two new matches (zero extra setSearch RPCs!)
    source.pushSearchDelta({
      epoch: 1,
      fromLine: 2,
      toLine: 4,
      added: [
        { start: { line: 2, col: 0 }, end: { line: 2, col: 2 } },
        { start: { line: 3, col: 1 }, end: { line: 3, col: 3 } },
      ],
      truncated: false,
    })
    expect(view.found.total).toBe(3)
    expect(source.searches).toHaveLength(1)
    const scene = painted()
    // Row 0 still highlighted
    expect(scene.rows[0]!.backgrounds.length).toBeGreaterThan(0)

    // Epoch reset preserves active SearchWatch needle so broker's new-epoch SearchMatches + SearchDelta work!
    source.send(frame({ seq: 2, epoch: 2, size: { cols: 20, rows: 4 }, rows: [row(0, 'foo resized')] }))
    source.pushSearchMatches({
      epoch: 2,
      matches: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 2 } }],
      truncated: false,
    })
    expect(view.found).toEqual({ current: 1, total: 1, more: false })
    source.pushSearchDelta({
      epoch: 2,
      fromLine: 1,
      toLine: 2,
      added: [{ start: { line: 1, col: 0 }, end: { line: 1, col: 2 } }],
      truncated: false,
    })
    expect(view.found.total).toBe(2)

    // Clearing search sends empty query once
    await view.find('')
    expect(view.found).toEqual({ current: 0, total: 0, more: false })
  })

  it('blinks focused cursor and blinking text on injected TestClock and preserves unchanged RowDrawing identity', () => {
    const clock = new TestClock()
    const { source, view, painted } = mountedView({ clock })
    view.setFocused(true)
    source.send(
      frame({
        seq: 1,
        size: { cols: 20, rows: 2 },
        cursor: { col: 1, row: 0, shape: 'bar', blinking: true, hidden: false },
        rows: [
          row(0, 'steady'),
          row(1, 'blink', { style: 1, hasBlink: true, styles: [{ flags: PackedStyleFlag.BLINK }] }),
        ],
      }),
    )
    const s1 = painted()
    expect(s1.cursor?.shape).toBe('bar')
    expect(s1.rows[1]!.glyphs).toHaveLength(1)

    // Advance BLINK_MS -> cursor hides and blinking row hides, while steady row keeps exact object identity!
    clock.advance(BLINK_MS)
    const s2 = painted()
    expect(s2.cursor).toBeUndefined()
    expect(s2.rows[1]!.glyphs).toHaveLength(0)
    expect(s2.rows[0]).toBe(s1.rows[0])

    // Unfocus shows cursorInactive shape ('hollow') without blinking
    view.setFocused(false)
    const s3 = painted()
    expect(s3.cursor?.shape).toBe('hollow')
    clock.advance(BLINK_MS * 3)
    expect(painted().cursor?.shape).toBe('hollow')
  })

  it('places what it puts over the text by the gutter as it is drawn, in whole device pixels', () => {
    const before = window.devicePixelRatio
    Object.defineProperty(window, 'devicePixelRatio', { value: 1.25, configurable: true })
    try {
      const { source, painter, field } = mountedView({ gutter: 6 })
      const cursor = { ...frame().cursor, col: 2, row: 0 }
      source.send(frame({ rows: [row(0, 'text')], cursor }))
      runFrames()
      // 6 pixels are 7.5 of the display's, drawn as 8
      expect(field.style.left).toBe('26.4px')
      expect(painter.gutter).toBe(6.4)
    } finally {
      Object.defineProperty(window, 'devicePixelRatio', { value: before, configurable: true })
    }
  })

  it('renders CommandRecord gutter marks from live events and jumps between prompts via scrollToCommand', async () => {
    const source = new FakeSource()
    const c1: CommandRecord = {
      id: 1,
      command: 'ok',
      cwd: '/tmp',
      startedMs: 100,
      finishedMs: 150,
      outcome: { kind: 'exited', code: 0 },
      promptLine: 0,
      outputLine: 1,
      endLine: 2,
    }
    const c2: CommandRecord = {
      id: 2,
      command: 'fail',
      cwd: '/tmp',
      startedMs: 200,
      finishedMs: 250,
      outcome: { kind: 'claimed', code: 0 },
      promptLine: 3,
      outputLine: 4,
      endLine: 5,
    }
    source.commandList = [c1]
    const { view, painted } = mountedView({ gutter: 6 }, source)
    source.send(
      frame({
        seq: 1,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 4,
        scrollbackLines: 4,
        rows: [row(4, 'out'), row(5, 'next'), row(6, 'a'), row(7, 'b')],
      }),
    )
    await settled()
    source.pushEvent({ kind: 'commandFinished', record: c2 })

    // Jump back to prompt 3, then prompt 0
    view.scrollToCommand(-1)
    expect(view.viewport.top).toBe(3)
    const s = painted()
    // Claimed status always renders in yellow (palette[3]), never green
    expect(s.marks).toEqual([{ row: 0, color: s.theme.palette[3] }])

    view.scrollToCommand(-1)
    expect(view.viewport.top).toBe(0)
    expect(view.commandAt(1)?.id).toBe(1)
    expect(view.commandAt(4)?.id).toBe(2)

    view.dispose()
  })

  it('cancels and suppresses blink timers while setVisible(false) and fires onEnded at most once', () => {
    const clock = new TestClock()
    const endedReasons: Array<string | undefined> = []
    const { source, view, painted, painter } = mountedView(
      { clock, onEnded: (reason) => endedReasons.push(reason) },
      undefined,
    )
    view.setFocused(true)
    source.send(
      frame({
        seq: 1,
        size: { cols: 20, rows: 2 },
        cursor: { col: 0, row: 0, shape: 'bar', blinking: true, hidden: false },
        rows: [
          row(0, 'steady'),
          row(1, 'blink', { style: 1, hasBlink: true, styles: [{ flags: PackedStyleFlag.BLINK }] }),
        ],
      }),
    )
    painted()
    expect(clock.pending).toBeGreaterThan(0)

    // Advance to mid-blink-off so we also verify hiding resets both cursor & text blink back to visible!
    clock.advance(BLINK_MS)
    const midBlinkOff = painted()
    expect(midBlinkOff.cursor).toBeUndefined()
    expect(midBlinkOff.rows[1]!.glyphs).toHaveLength(0)

    // M12: hiding cancels both cursor and text blink timers immediately (clock.pending === 0),
    // and neither focus changes nor incoming frames re-arm blink timers while hidden!
    view.setVisible(false)
    expect(clock.pending).toBe(0)
    source.send(
      frame({
        seq: 2,
        size: { cols: 20, rows: 2 },
        cursor: { col: 1, row: 0, shape: 'bar', blinking: true, hidden: false },
        rows: [
          row(0, 'steady2'),
          row(1, 'blink2', { style: 1, hasBlink: true, styles: [{ flags: PackedStyleFlag.BLINK }] }),
        ],
      }),
    )
    view.setFocused(false)
    view.setFocused(true)
    const paintsWhileHidden = painter.scenes.length
    clock.advance(BLINK_MS * 5)
    expect(clock.pending).toBe(0)
    expect(painter.scenes.length).toBe(paintsWhileHidden)

    // Showing again resets both cursor and blinking text to visible, then resumes both blink timers cleanly
    view.setVisible(true)
    const sShown = painted()
    expect(sShown.cursor?.shape).toBe('bar')
    expect(sShown.rows[1]!.glyphs.length).toBeGreaterThan(0)
    clock.advance(BLINK_MS)
    const sBlinked = painted()
    expect(sBlinked.cursor).toBeUndefined()
    expect(sBlinked.rows[1]!.glyphs).toHaveLength(0)

    // M11: receiving both exited and streamClosed invokes onEnded at most once
    source.pushEvent({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    source.pushEvent({ kind: 'streamClosed', reason: 'session ended' })
    expect(endedReasons).toEqual(['exited (0)'])

    view.dispose()
  })

  it('preserves ended state across unmount/remount, bounds commands to MAX_COMMANDS, and stops drag-scroll on setVisible(false)', async () => {
    const source = new FakeSource()
    const endedReasons: Array<string | undefined> = []
    const { view, host, painted, point } = mountedView({ onEnded: (r) => endedReasons.push(r) }, source)
    source.send(
      frame({
        seq: 1,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 20,
        scrollbackLines: 20,
        rows: [row(20, 'line-20'), row(21, 'line-21'), row(22, 'line-22'), row(23, 'line-23')],
      }),
    )
    painted()

    // 1. setVisible(false) cancels active drag-scroll rAF immediately
    point('pointerdown', 2, 1, { button: 0, pointerId: 1, at: 100 })
    // Move pointer above the canvas (row -3 => clientY < canvas top) to start drag-scroll rAF
    point('pointermove', 2, -3, { button: 0, pointerId: 1, at: 120 })
    expect(framesWaiting()).toBeGreaterThan(0)
    view.setVisible(false)
    expect(framesWaiting()).toBe(0)
    point('pointerup', 2, -3, { button: 0, pointerId: 1, at: 140 })
    view.setVisible(true)
    painted()

    // 2. Command list stays bounded at MAX_COMMANDS (retaining newest) across live upserts & snapshots
    for (let id = 1; id <= MAX_COMMANDS + 25; id += 1) {
      source.pushEvent({
        kind: 'commandStarted',
        record: {
          id,
          command: `cmd-${id}`,
          cwd: '/tmp',
          startedMs: id * 10,
          finishedMs: null,
          outcome: { kind: 'running' },
          promptLine: id,
          outputLine: null,
          endLine: null,
        },
      })
    }
    expect(view.commands).toHaveLength(MAX_COMMANDS)
    expect(view.commands[0]!.id).toBe(26)
    expect(view.commands.at(-1)!.id).toBe(MAX_COMMANDS + 25)

    // 3. Unmounting and remounting after session exit preserves `ended` without duplicate `onEnded` or dead RPCs
    source.pushEvent({ kind: 'exited', exitCode: 7, signal: null, survivors: [] })
    expect(endedReasons).toEqual(['exited (7)'])
    const hintsBeforeRemount = source.hints.length
    const imagesBeforeRemount = source.imagesAsked
    view.unmount()
    view.mount(host)
    await settled()
    expect(endedReasons).toEqual(['exited (7)'])
    expect(source.hints.length).toBe(hintsBeforeRemount)
    expect(source.imagesAsked).toBe(imagesBeforeRemount)
    // Final frame still repaints cleanly after remount, and setFocused after exit sends no focus RPC
    const focusesBefore = source.focus_.length
    view.setFocused(true)
    view.setFocused(false)
    expect(source.focus_.length).toBe(focusesBefore)
    const remountScene = painted()
    expect(remountScene.rows[0]!.glyphs.map((g) => g.text).join('')).toBe('line-20')

    view.dispose()

    // 4. Synchronous onEnded -> view.dispose() during mount()/subscribe() immediately runs unsubscribe (zero sink leak!)
    const syncSource = new FakeSource()
    let activeSubscribers = 0
    let triggerSyncExit = false
    const origSub = syncSource.subscribe.bind(syncSource)
    syncSource.subscribe = (sink) => {
      activeSubscribers += 1
      const unsub = origSub(sink)
      if (triggerSyncExit) sink.onEvent?.({ kind: 'exited', exitCode: 2, signal: null, survivors: [] })
      return () => {
        activeSubscribers -= 1
        unsub()
      }
    }
    let selfDisposing!: ReturnType<typeof mountedView>['view']
    const mSync = mountedView({ onEnded: () => selfDisposing.dispose() }, syncSource)
    selfDisposing = mSync.view
    selfDisposing.unmount()
    expect(activeSubscribers).toBe(0)
    triggerSyncExit = true
    selfDisposing.mount(mSync.host)
    expect(activeSubscribers).toBe(0)
  })

  it('guards take() against re-entrant dispose/unmount inside onSelectionChange & onFit, prevents stale fetchCommands clobbering, and releases thumb pointer capture (H4, M7, L9)', async () => {
    // 1. H4: view.dispose() inside onSelectionChange during epoch reset aborts take() cleanly
    const selSrc = new FakeSource()
    let selView!: ReturnType<typeof mountedView>['view']
    const selMount = mountedView(
      {
        onSelectionChange: (selected) => {
          if (!selected) selView.dispose()
        },
      },
      selSrc,
    )
    selView = selMount.view
    selSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'hello world')] }))
    selMount.painted()
    // Create a selection so epoch reset triggers onSelectionChange(false) -> dispose()
    selMount.point('pointerdown', 0, 0, { button: 0, pointerId: 1, at: 10 })
    selMount.point('pointermove', 4, 0, { button: 0, pointerId: 1, at: 20 })
    selMount.point('pointerup', 4, 0, { button: 0, pointerId: 1, at: 30 })
    expect(selView.selection.span).not.toBeNull()
    const cmdsBefore = selSrc.commandsAsked
    // Epoch reset invokes selection.reset() -> onSelectionChange(false) -> selView.dispose() -> must abort before fetchCommands/schedule!
    selSrc.send(frame({ seq: 2, epoch: 2, rows: [row(0, 'after reset')] }))
    expect(selSrc.commandsAsked).toBe(cmdsBefore)
    expect(framesWaiting()).toBe(0)

    // 2. H4: view.unmount() inside onFit during frame resize aborts take() cleanly (no dangling schedule)
    const fitSrc = new FakeSource()
    let fitView!: ReturnType<typeof mountedView>['view']
    let unmountOnNextFit = false
    const fitMount = mountedView(
      {
        onFit: () => {
          if (unmountOnNextFit) {
            unmountOnNextFit = false
            fitView.unmount()
          }
        },
      },
      fitSrc,
    )
    fitView = fitMount.view
    Object.defineProperty(fitMount.host, 'clientWidth', { value: 200, configurable: true })
    Object.defineProperty(fitMount.host, 'clientHeight', { value: 100, configurable: true })
    const origResize = fitMount.painter.resize.bind(fitMount.painter)
    fitMount.painter.resize = (cols, rows) => {
      origResize(cols, rows)
      if (unmountOnNextFit) {
        ;(fitMount.painter as { metrics: { cellWidth: number; cellHeight: number; baseline: number } }).metrics = {
          cellWidth: 12,
          cellHeight: 20,
          baseline: 16,
        }
      }
    }
    fitSrc.send(frame({ seq: 1, epoch: 1, size: { cols: 80, rows: 24 }, rows: [row(0, 'fit1')] }))
    fitMount.painted()
    unmountOnNextFit = true
    fitSrc.send(frame({ seq: 2, epoch: 1, size: { cols: 100, rows: 30 }, rows: [row(0, 'fit2')] }))
    expect(unmountOnNextFit).toBe(false)
    expect(framesWaiting()).toBe(0)
    fitView.dispose()

    // 3. M7: Priority-3 CommandsReply started at epoch === -1 MUST NOT clobber newer Priority-2 commandStarted/commandFinished!
    const cmdSrc = new FakeSource()
    let resolveInitialCmds!: (cmds: CommandRecord[]) => void
    cmdSrc.commands = () =>
      new Promise<CommandRecord[]>((res) => {
        resolveInitialCmds = res
      })
    const cmdMount = mountedView({}, cmdSrc)
    // Before initial fetchCommands() resolves (still at epoch === -1!), a live P2 commandStarted arrives:
    const liveCmd: CommandRecord = {
      id: 99,
      command: 'live-cmd',
      cwd: '/tmp',
      startedMs: 100,
      finishedMs: null,
      outcome: { kind: 'running' },
      promptLine: 0,
      outputLine: null,
      endLine: null,
    }
    cmdSrc.pushEvent({ kind: 'commandStarted', record: liveCmd })
    expect(cmdMount.view.commands).toEqual([liveCmd])
    // Now stale initial CommandsReply resolves with empty list -> MUST be ignored by commandsSeq!
    resolveInitialCmds([])
    await settled()
    expect(cmdMount.view.commands).toEqual([liveCmd])
    cmdMount.view.dispose()

    // 4. L9: thumbDown cleanup calls releasePointerCapture(pointerId)
    const thumbSrc = new FakeSource()
    const thumbMount = mountedView({}, thumbSrc)
    thumbSrc.send(
      frame({
        seq: 1,
        epoch: 1,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 20,
        scrollbackLines: 20,
        rows: [row(20, 'a'), row(21, 'b'), row(22, 'c'), row(23, 'd')],
      }),
    )
    thumbMount.painted()
    const thumbEl = thumbMount.view.element.lastElementChild as HTMLElement
    const releasedIds: number[] = []
    thumbEl.setPointerCapture = () => {}
    thumbEl.releasePointerCapture = (id: number) => {
      releasedIds.push(id)
    }
    thumbEl.dispatchEvent(
      Object.assign(new MouseEvent('pointerdown', { button: 0, clientY: 10, bubbles: true }), { pointerId: 7 }),
    )
    window.dispatchEvent(Object.assign(new MouseEvent('pointerup', { button: 0, clientY: 10 }), { pointerId: 7 }))
    expect(releasedIds).toEqual([7])
    thumbMount.view.dispose()

    // 5. H4: Disposing/unmounting inside `onCommands` or `onFound` during epoch reset aborts take()
    //    before `fetchCommands()` / `syncFrameImages()` / `schedule()`!
    const cmdDispSrc = new FakeSource()
    let cmdDispView!: ReturnType<typeof mountedView>['view']
    let disposeOnNextCmds = false
    const cmdDispMount = mountedView(
      {
        onCommands: () => {
          if (disposeOnNextCmds) {
            disposeOnNextCmds = false
            cmdDispView.dispose()
          }
        },
      },
      cmdDispSrc,
    )
    cmdDispView = cmdDispMount.view
    cmdDispSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'r1')] }))
    cmdDispMount.painted()
    cmdDispSrc.pushEvent({ kind: 'commandStarted', record: liveCmd })
    const cmdDispAsked = cmdDispSrc.commandsAsked
    const cmdDispImgs = cmdDispSrc.imagesAsked
    disposeOnNextCmds = true
    cmdDispSrc.send(frame({ seq: 2, epoch: 2, imagesGen: 2, rows: [row(0, 'r2')] }))
    expect(disposeOnNextCmds).toBe(false)
    expect(cmdDispSrc.commandsAsked).toBe(cmdDispAsked)
    expect(cmdDispSrc.imagesAsked).toBe(cmdDispImgs)
    expect(framesWaiting()).toBe(0)

    const foundDispSrc = new FakeSource()
    let foundDispView!: ReturnType<typeof mountedView>['view']
    let unmountOnNextFound = false
    const foundDispMount = mountedView(
      {
        onFound: () => {
          if (unmountOnNextFound) {
            unmountOnNextFound = false
            foundDispView.unmount()
          }
        },
      },
      foundDispSrc,
    )
    foundDispView = foundDispMount.view
    foundDispSrc.searchResult = {
      epoch: 1,
      matches: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 5 } }],
      truncated: false,
    }
    foundDispSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    foundDispMount.painted()
    await foundDispView.find('needle')
    foundDispMount.painted()
    const foundAsked = foundDispSrc.commandsAsked
    unmountOnNextFound = true
    foundDispSrc.send(frame({ seq: 2, epoch: 2, rows: [row(0, 'reset')] }))
    expect(unmountOnNextFound).toBe(false)
    expect(foundDispSrc.commandsAsked).toBe(foundAsked)
    expect(framesWaiting()).toBe(0)
    // Verify frame 2 was acknowledged during pause() inside onFound (zero FrameAck credit leak!)
    expect(foundDispSrc.acknowledged).toContain(2)
    // Remounting paints coherent epoch-2 state (not stale epoch-1 frame or epoch-1 search highlights!):
    // the remount resyncs the watch, and in epoch 2 'needle' matches nothing.
    foundDispSrc.searchResult = { epoch: 2, matches: [], truncated: false }
    foundDispView.mount(foundDispMount.host)
    const remountedFound = foundDispMount.painted()
    expect(remountedFound.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('reset')
    expect(foundDispView.found.total).toBe(0)
    foundDispView.dispose()

    // 6. Unmounting inside onSelectionChange during epoch reset acks frame.seq AND clears epoch-1 commands & search
    const selUnmountSrc = new FakeSource()
    let selUnmountView!: ReturnType<typeof mountedView>['view']
    let unmountOnSelClear = false
    const selUnmountMount = mountedView(
      {
        onSelectionChange: (selected) => {
          if (!selected && unmountOnSelClear) {
            unmountOnSelClear = false
            selUnmountView.unmount()
          }
        },
      },
      selUnmountSrc,
    )
    selUnmountView = selUnmountMount.view
    selUnmountSrc.searchResult = {
      epoch: 1,
      matches: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 4 } }],
      truncated: false,
    }
    selUnmountSrc.send(frame({ seq: 1, epoch: 1, size: { cols: 20, rows: 4 }, rows: [row(0, 'epoch1')] }))
    selUnmountMount.painted()
    selUnmountSrc.pushEvent({ kind: 'commandStarted', record: liveCmd })
    await selUnmountView.find('epoch')
    selUnmountMount.painted()
    selUnmountMount.point('pointerdown', 0, 0, { button: 0, pointerId: 1, at: 10 })
    selUnmountMount.point('pointermove', 3, 0, { button: 0, pointerId: 1, at: 20 })
    selUnmountMount.point('pointerup', 3, 0, { button: 0, pointerId: 1, at: 30 })
    expect(selUnmountView.selection.span).not.toBeNull()
    unmountOnSelClear = true
    const imagesBefore = selUnmountSrc.imagesAsked
    selUnmountSrc.send(frame({ seq: 2, epoch: 2, imagesGen: 2, size: { cols: 30, rows: 6 }, rows: [row(0, 'epoch2')] }))
    expect(unmountOnSelClear).toBe(false)
    expect(selUnmountSrc.acknowledged).toContain(2)
    expect(selUnmountView.commands).toEqual([])
    expect(selUnmountView.found.total).toBe(0)
    // Painter was resized to 30x6 before the early return, while image RPC stayed suppressed until remount.
    expect(selUnmountMount.painter.resizes.at(-1)).toEqual({ columns: 30, rows: 6 })
    expect(selUnmountSrc.imagesAsked).toBe(imagesBefore)
    selUnmountView.mount(selUnmountMount.host)
    // Remounting re-syncs the skipped epoch-2 imagesGen placements and paints coherent epoch-2 state.
    expect(selUnmountSrc.imagesAsked).toBe(imagesBefore + 1)
    const remountedSel = selUnmountMount.painted()
    expect(remountedSel.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('epoch2')
    selUnmountView.dispose()
  })

  it('guards H2 reparenting during replay, H3 unmount in mount/onFit, M1 multi-frame replay unmount, and L1 following resync', async () => {
    // Shared mini replay source mirroring BrokerSessionSource's multi-sink Set + onSubscribed + re-buffer semantics
    class ReplaySource extends FakeSource {
      readonly activeSinks = new Set<NonNullable<FakeSource['sink']>>()
      buffered: Array<ReturnType<typeof frame>> = []
      pendingEnded: Parameters<NonNullable<NonNullable<FakeSource['sink']>['onEvent']>>[0] | null = null
      override subscribe(
        sink: NonNullable<FakeSource['sink']>,
        options?: { readonly manualAck?: boolean; readonly onSubscribed?: (unsubscribe: () => void) => void },
      ): () => void {
        this.activeSinks.add(sink)
        this.sink = sink
        this.subscribed += 1
        const unsub = () => {
          this.activeSinks.delete(sink)
          if (this.sink === sink) this.sink = null
        }
        options?.onSubscribed?.(unsub)
        while (this.activeSinks.has(sink) && this.buffered.length > 0) {
          sink.onFrame(this.buffered.shift()!)
        }
        if (this.pendingEnded !== null && this.activeSinks.has(sink)) {
          sink.onEvent?.(this.pendingEnded)
        }
        return unsub
      }
      override send(f: ReturnType<typeof frame>): void {
        this.epoch = f.epoch
        for (const s of [...this.activeSinks]) {
          if (this.activeSinks.has(s)) s.onFrame(f)
        }
      }
    }

    // 1. H2: Re-entrant unmount() + mount(host2) inside synchronous subscribe() replay must NOT leak a duplicate sink
    const reparentSrc = new ReplaySource()
    let reparentView!: ReturnType<typeof mountedView>['view']
    const host2 = document.createElement('div')
    document.body.appendChild(host2)
    let reparentOnce = false
    const reparentMount = mountedView(
      {
        onCommands: () => {
          if (reparentOnce) {
            reparentOnce = false
            reparentView.unmount()
            reparentView.mount(host2)
          }
        },
      },
      reparentSrc,
    )
    reparentView = reparentMount.view
    reparentSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'reparent-1')] }))
    reparentMount.painted()
    reparentView.unmount()
    reparentSrc.buffered.push(
      frame({ seq: 2, epoch: 2, imagesGen: 2, rows: [row(0, 'reparent-2')] }),
      frame({ seq: 3, epoch: 2, imagesGen: 3, rows: [row(0, 'reparent-3')] }),
    )
    const cmdsBeforeReparent = reparentSrc.commandsAsked
    const imgsBeforeReparent = reparentSrc.imagesAsked
    reparentOnce = true
    reparentView.mount(reparentMount.host)
    expect(reparentOnce).toBe(false)
    expect(reparentSrc.activeSinks.size).toBe(1)
    // Outer take(f2) must abort via listenGen without duplicating fetchCommands() or clobbering f3's imagesGen=3!
    expect(reparentSrc.commandsAsked).toBe(cmdsBeforeReparent + 1)
    expect(reparentSrc.imagesAsked).toBe(imgsBeforeReparent + 1)
    const afterReparentScene = reparentMount.painted()
    expect(afterReparentScene.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('reparent-3')
    const paintsBeforeLive = reparentMount.painter.scenes.length
    reparentSrc.send(frame({ seq: 4, epoch: 2, imagesGen: 3, rows: [row(0, 'live-after-reparent')] }))
    const liveScene = reparentMount.painted()
    expect(reparentMount.painter.scenes.length).toBe(paintsBeforeLive + 1)
    expect(liveScene.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('live-after-reparent')
    reparentView.dispose()
    expect(reparentSrc.activeSinks.size).toBe(0)

    // 2. H3: onFit calling view.unmount() inside mount() must NOT proceed into resume()
    const fitUnmountSrc = new ReplaySource()
    let fitUnmountView!: ReturnType<typeof mountedView>['view']
    let unmountInFit = false
    const fitUnmountMount = mountedView(
      {
        onFit: () => {
          if (unmountInFit) {
            unmountInFit = false
            fitUnmountView.unmount()
          }
        },
      },
      fitUnmountSrc,
    )
    fitUnmountView = fitUnmountMount.view
    fitUnmountView.unmount()
    expect(fitUnmountSrc.activeSinks.size).toBe(0)
    Object.defineProperty(fitUnmountMount.host, 'clientWidth', { value: 240, configurable: true })
    Object.defineProperty(fitUnmountMount.host, 'clientHeight', { value: 120, configurable: true })
    const cmdsBeforeFit = fitUnmountSrc.commandsAsked
    unmountInFit = true
    fitUnmountView.mount(fitUnmountMount.host)
    expect(unmountInFit).toBe(false)
    expect(fitUnmountSrc.activeSinks.size).toBe(0)
    expect(fitUnmountSrc.commandsAsked).toBe(cmdsBeforeFit)
    expect(framesWaiting()).toBe(0)
    fitUnmountView.dispose()

    // 3. M1: Re-entrant unmount() on f1 during multi-frame [f1, f2] + endedEvent replay re-buffers f2,
    //    suppresses onEnded/onEvent/onCommands while unmounted, and delivers f2 + endedEvent cleanly on remount
    const multiSrc = new ReplaySource()
    let resolvePendingCmds!: (list: CommandRecord[]) => void
    const liveCmd: CommandRecord = {
      id: 99,
      command: 'late-cmd',
      cwd: null,
      startedMs: 1,
      finishedMs: null,
      outcome: { kind: 'running' },
      promptLine: 0,
      outputLine: null,
      endLine: null,
    }
    const endedSeen: string[] = []
    const eventsSeen: string[] = []
    let commandsCallbacks = 0
    let multiView!: ReturnType<typeof mountedView>['view']
    let unmountOnEpoch2 = false
    const multiMount = mountedView(
      {
        onCommands: () => {
          commandsCallbacks += 1
          if (unmountOnEpoch2) {
            unmountOnEpoch2 = false
            multiView.unmount()
          }
        },
        onEnded: (r) => endedSeen.push(r ?? ''),
        onEvent: (ev) => eventsSeen.push(ev.kind),
      },
      multiSrc,
    )
    multiView = multiMount.view
    multiSrc.commands = () =>
      new Promise<CommandRecord[]>((resolve) => {
        resolvePendingCmds = resolve
      })
    multiSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'ep1')] }))
    multiMount.painted()
    // Kick off an in-flight commands() RPC, then unmount before it resolves
    multiView.unmount()
    const callbacksBeforeResolve = commandsCallbacks
    resolvePendingCmds([liveCmd])
    await settled()
    expect(commandsCallbacks).toBe(callbacksBeforeResolve)

    // Queue [f2 (epoch 2), f3 (epoch 2)] + exited; unmount during f2 replay
    multiSrc.buffered.push(
      frame({ seq: 2, epoch: 2, rows: [row(0, 'ep2-first')] }),
      frame({ seq: 3, epoch: 2, rows: [row(0, 'ep2-second')] }),
    )
    multiSrc.pendingEnded = { kind: 'exited', exitCode: 7, signal: null, survivors: [] }
    unmountOnEpoch2 = true
    multiView.mount(multiMount.host)
    expect(unmountOnEpoch2).toBe(false)
    expect(multiSrc.acknowledged).toContain(2)
    expect(multiSrc.buffered.map((f) => f.seq)).toEqual([3])
    expect(endedSeen).toEqual([])
    expect(eventsSeen).toEqual([])

    // Remount delivers re-buffered f3 and pending exited event cleanly
    multiView.mount(multiMount.host)
    const afterRemount = multiMount.painted()
    expect(afterRemount.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('ep2-second')
    expect(endedSeen).toEqual(['exited (7)'])
    expect(eventsSeen).toEqual(['exited'])
    multiView.dispose()

    // 4. L1: Scrolled-back view unmounted inside epoch-reset callback resyncs `onFollowingChange(true)` on remount
    const followSrc = new FakeSource()
    const followingUpdates: boolean[] = []
    let followView!: ReturnType<typeof mountedView>['view']
    let unmountOnFollowSel = false
    const followMount = mountedView(
      {
        onFollowingChange: (f) => followingUpdates.push(f),
        onSelectionChange: (sel) => {
          if (!sel && unmountOnFollowSel) {
            unmountOnFollowSel = false
            followView.unmount()
          }
        },
      },
      followSrc,
    )
    followView = followMount.view
    followSrc.send(
      frame({
        seq: 1,
        epoch: 1,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 20,
        scrollbackLines: 20,
        rows: [row(20, 'active')],
      }),
    )
    followMount.painted()
    followView.scrollTo(5)
    expect(followingUpdates).toEqual([false])
    followMount.point('pointerdown', 0, 0, { button: 0, pointerId: 1, at: 10 })
    followMount.point('pointermove', 3, 0, { button: 0, pointerId: 1, at: 20 })
    followMount.point('pointerup', 3, 0, { button: 0, pointerId: 1, at: 30 })
    unmountOnFollowSel = true
    followSrc.send(
      frame({
        seq: 2,
        epoch: 2,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 0,
        scrollbackLines: 0,
        rows: [row(0, 'reset-following')],
      }),
    )
    expect(unmountOnFollowSel).toBe(false)
    followView.mount(followMount.host)
    expect(followingUpdates).toEqual([false, true])
    followView.dispose()
  })

  it('guards M1 phase-separated epoch callbacks, handleEvent listenGen, mount re-entrancy, and L14 disposed onPasteError', async () => {
    // 1. M1a: Remounting inside onSelectionChange during epoch reset aborts stale onCommands/onFound/fetchCommands
    const src1 = new FakeSource()
    const log: string[] = []
    let view1!: ReturnType<typeof mountedView>['view']
    let remountOnSel = false
    const m1 = mountedView(
      {
        onSelectionChange: (sel) => {
          log.push(`sel:${sel}`)
          if (!sel && remountOnSel) {
            remountOnSel = false
            view1.unmount()
            view1.mount(m1.host)
          }
        },
        onCommands: (cmds) => log.push(`cmds:${cmds.length}`),
        onFound: (f) => log.push(`found:${f.total}`),
      },
      src1,
    )
    view1 = m1.view
    src1.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'hello match')] }))
    m1.painted()
    src1.setSearch = async () => ({
      epoch: 1,
      matches: [{ start: { line: 0, col: 6 }, end: { line: 0, col: 10 } }],
      truncated: false,
    })
    await view1.find('match')
    m1.point('pointerdown', 0, 0, { button: 0, pointerId: 1, at: 10 })
    m1.point('pointermove', 3, 0, { button: 0, pointerId: 1, at: 20 })
    m1.point('pointerup', 3, 0, { button: 0, pointerId: 1, at: 30 })
    log.length = 0
    const cmdsBefore = src1.commandsAsked
    remountOnSel = true
    src1.send(frame({ seq: 2, epoch: 2, rows: [row(0, 'new epoch')] }))
    // onSelectionChange(false) remounted (listenGen advanced): outer take() MUST abort before stale onCommands/onFound!
    expect(log).toEqual(['sel:false'])
    // Only the new mount's resume() called fetchCommands() (not outer take() too)
    expect(src1.commandsAsked).toBe(cmdsBefore + 1)
    expect(view1.commands).toEqual([])
    expect(view1.found.total).toBe(0)
    view1.dispose()

    // 2. M1b: handleEvent() captures listenGen so remount inside onCommands/onEnded suppresses stale onEvent
    const src2 = new FakeSource()
    const events2: string[] = []
    let view2!: ReturnType<typeof mountedView>['view']
    let remountOnCmd = false
    const m2 = mountedView(
      {
        onCommands: () => {
          if (remountOnCmd) {
            remountOnCmd = false
            view2.unmount()
            view2.mount(m2.host)
          }
        },
        onEvent: (ev) => events2.push(ev.kind),
      },
      src2,
    )
    view2 = m2.view
    src2.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'cmd')] }))
    m2.painted()
    remountOnCmd = true
    src2.pushEvent({
      kind: 'commandStarted',
      record: {
        id: 1,
        command: 'ls',
        cwd: null,
        startedMs: 1,
        finishedMs: null,
        outcome: { kind: 'running' },
        promptLine: 0,
        outputLine: 1,
        endLine: null,
      },
    })
    expect(events2).toEqual([])
    view2.dispose()

    // 3. M1c: mount(hostB) checks disposed/mounted right after unmount() before attaching to hostB
    const src3 = new FakeSource()
    const hostB = document.createElement('div')
    document.body.appendChild(hostB)
    const m3 = mountedView({}, src3)
    const origAck = src3.ackFrame.bind(src3)
    src3.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'unacked')] }))
    src3.ackFrame = (seq) => {
      origAck(seq)
      // Re-entrantly dispose during unmount()'s pause() -> ackFrame()
      m3.view.dispose()
    }
    m3.view.mount(hostB)
    expect(hostB.childElementCount).toBe(0)
    expect(m3.view.element.parentElement).toBeNull()
    hostB.remove()

    // 4. L14: onPasteError is suppressed if view is disposed before paste() rejects
    const src4 = new FakeSource()
    let rejectPaste!: (err: unknown) => void
    src4.paste = () =>
      new Promise((_, reject) => {
        rejectPaste = reject
      })
    const pasteErrors: unknown[] = []
    const m4 = mountedView({ onPasteError: (err) => pasteErrors.push(err) }, src4)
    src4.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'paste')] }))
    m4.painted()
    const textarea = m4.view.element.querySelector('textarea')!
    const ev = new Event('paste', { bubbles: true, cancelable: true }) as ClipboardEvent
    Object.defineProperty(ev, 'clipboardData', { value: { getData: () => 'payload' } })
    textarea.dispatchEvent(ev)
    m4.view.dispose()
    rejectPaste(new Error('late paste failure'))
    await settled()
    expect(pasteErrors).toEqual([])
  })

  it('completes full dispose() cleanup even if TerminalSource throws during teardown and aligns MATCH_HIGHLIGHTS with MAX_SEARCH_MATCHES (M2, M3)', async () => {
    const { MATCH_HIGHLIGHTS } = await import('../src/index.ts')
    const { MAX_SEARCH_MATCHES } = await import('../src/wire/constants.ts')
    expect(MATCH_HIGHLIGHTS).toBe(MAX_SEARCH_MATCHES)

    // M2: Throwing sendFocus / ackFrame on a custom TerminalSource must never abort dispose()
    const throwingSrc = new FakeSource()
    let painterDisposed = false
    const mounted = mountedView({}, throwingSrc)
    const origDispose = mounted.painter.dispose.bind(mounted.painter)
    mounted.painter.dispose = () => {
      painterDisposed = true
      origDispose()
    }
    throwingSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'live')] }))
    mounted.view.setFocused(true)
    throwingSrc.sendFocus = () => {
      throw new Error('custom sendFocus failure')
    }
    throwingSrc.ackFrame = () => {
      throw new Error('custom ackFrame failure')
    }
    expect(() => mounted.view.dispose()).toThrow(/custom (sendFocus|ackFrame) failure/)
    expect(mounted.view.element.parentElement).toBeNull()
    expect(painterDisposed).toBe(true)

    // M3: View retains up to MAX_SEARCH_MATCHES (2000) without silently losing matches 1..1500
    // when newer lines 1500..1999 are later cleared via SearchDelta.
    const searchSrc = new FakeSource()
    const foundUpdates: Array<{ current: number; total: number; more: boolean }> = []
    const sm = mountedView({ onFound: (f) => foundUpdates.push(f) }, searchSrc)
    searchSrc.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    sm.painted()
    const initialMatches = Array.from({ length: 1500 }, (_, line) => ({
      start: { line, col: 0 },
      end: { line, col: 5 },
    }))
    searchSrc.setSearch = async () => ({ epoch: 1, matches: initialMatches, truncated: false })
    await sm.view.find('needle')
    expect(sm.view.found.total).toBe(1500)
    expect(sm.view.found.more).toBe(false)

    // Add 500 newer matches (total = 2000 == MATCH_HIGHLIGHTS), then clear lines 1500..2000
    const newerMatches = Array.from({ length: 500 }, (_, i) => ({
      start: { line: 1500 + i, col: 0 },
      end: { line: 1500 + i, col: 5 },
    }))
    searchSrc.pushSearchDelta({ epoch: 1, fromLine: 1500, toLine: 2000, added: newerMatches, truncated: false })
    expect(sm.view.found.total).toBe(2000)
    expect(sm.view.found.more).toBe(false)

    searchSrc.pushSearchDelta({ epoch: 1, fromLine: 1500, toLine: 2000, added: [], truncated: false })
    expect(sm.view.found.total).toBe(1500)
    expect(sm.view.found.more).toBe(false)
    sm.view.dispose()
  })
})
