// Regression tests for Audit-8 Slice 4 findings (H11, M11-M14, M17, L8-L10).
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  ImageCache,
  PAGE_LINES,
  PUSH_REQ_ID,
  TerminalView,
  WireError,
  WireWriter,
  encodeBrokerFrame,
  type ImageBlobData,
  type SearchSnapshot,
} from '../src/index.ts'
import {
  MAX_AUTH_FRAME_PAYLOAD,
  MAX_HELLO_FRAME_PAYLOAD,
  MAX_SEARCH_NEEDLE_BYTES,
  MAX_WIRE_U64,
} from '../src/wire/codec.ts'
import { SearchController } from '../src/view-search.ts'
import { MATCH_HIGHLIGHTS } from '../src/view-types.ts'
import { framesWaiting, installFrames, runFrames } from './_frames.ts'
import { connected, frame as wireFrame } from './_pipe.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { RecordingPainter, mountedView, theme } from './_view.ts'

beforeEach(() => {
  installFrames()
})

describe('H11: giant folds keep history prefetch, image demand, and drawing retention O(screenRows)', () => {
  it('does not fetch or scan 70,000 folded lines when painting across a huge fold', async () => {
    const source = new FakeSource()
    const fetchedRanges: Array<{ from: number; count: number }> = []
    source.fetchRows = async (_epoch, fromLine, count) => {
      fetchedRanges.push({ from: fromLine, count })
      return []
    }
    const hiddenBlob = new Uint8Array(32).fill(0xaa)
    const visibleBlob = new Uint8Array(32).fill(0xbb)
    const fetchedBlobs: number[] = []
    source.getImageBlob = async (blob): Promise<ImageBlobData> => {
      fetchedBlobs.push(blob[0]!)
      return { blob, encoding: 'png', bytes: new Uint8Array([1, 2, 3, 4]) }
    }
    source.images = async () => ({
      imagesGen: 1,
      placements: [
        {
          id: 1,
          blob: hiddenBlob,
          line: 35_000, // deep inside the 70,000-line fold
          col: 0,
          cellOffset: [0, 0],
          cellSpan: [2, 2],
          pixelSize: [16, 32],
          sourceRect: [0, 0, 16, 32],
          zIndex: 0,
        },
        {
          id: 2,
          blob: visibleBlob,
          line: 70_012, // visible right after the fold
          col: 0,
          cellOffset: [0, 0],
          cellSpan: [2, 1],
          pixelSize: [16, 16],
          sourceRect: [0, 0, 16, 16],
          zIndex: 0,
        },
      ],
    })

    const cache = new ImageCache({
      maxBytes: 1 << 20,
      decode: async () => ({ source: { close() {} } as unknown as CanvasImageSource, width: 16, height: 16 }),
    })
    const { view, painted } = mountedView({ imageCache: cache }, source)
    source.send(
      frame({
        seq: 1,
        imagesGen: 1,
        firstActiveLine: 70_020,
        scrollbackLines: 70_020,
        size: { cols: 40, rows: 10 },
        rows: Array.from({ length: 10 }, (_, i) => row(70_020 + i, `active ${i}`)),
      }),
    )
    // Wait for `images()` reply.
    await Promise.resolve()
    await Promise.resolve()

    // Collapse lines 10..=70_010 (70,000 hidden lines) and scroll to line 8 so the fold sits in view.
    view.setFolds([{ first: 10, last: 70_010, label: '70k build log' }])
    fetchedRanges.length = 0
    view.scrollTo(8)
    painted()
    await Promise.resolve()
    await Promise.resolve()

    // Bounded to at most a handful of pages around the visible rows — never ~270+ pages across the fold!
    expect(fetchedRanges.length).toBeLessThanOrEqual(4)
    const lastPageStart = Math.floor(70_010 / PAGE_LINES) * PAGE_LINES
    for (const r of fetchedRanges) {
      // Must never request pages strictly inside the folded interior.
      expect(r.from >= PAGE_LINES && r.from < lastPageStart).toBe(false)
    }
    // Only the visible placement's blob is requested; the folded placement's blob is never fetched.
    expect(fetchedBlobs).toContain(0xbb)
    expect(fetchedBlobs).not.toContain(0xaa)

    view.dispose()
    cache.dispose()
  })
})

describe('M11: mount() rolls back display.attach failures and resume()/take() guard re-entrant teardown', () => {
  it('cleans up appended element and mounted state when display.attach throws via onFit', () => {
    const source = new FakeSource()
    let throwFit = true
    const painter = new RecordingPainter()
    const view = new TerminalView(source, {
      font: { family: 'monospace', size: 14 },
      theme,
      painter: () => painter,
      onFit: () => {
        if (throwFit) throw new Error('boom in onFit')
      },
    })
    const host = document.createElement('div')
    Object.defineProperty(host, 'clientWidth', { configurable: true, value: 400 })
    Object.defineProperty(host, 'clientHeight', { configurable: true, value: 200 })
    document.body.appendChild(host)

    expect(() => view.mount(host)).toThrow('boom in onFit')
    expect(view.element.parentElement).toBeNull()

    // Subsequent mount succeeds cleanly once the host error stops.
    throwFit = false
    view.mount(host)
    expect(view.element.parentElement).toBe(host)
    view.dispose()
    host.remove()
  })

  it('aborts remaining resume() RPCs if pushViewportHint synchronously unmounts or ends the view', () => {
    const source = new FakeSource()
    let commandsCalled = 0
    let imagesCalled = 0
    const { view, host } = mountedView({}, source)
    source.send(frame({ seq: 1, size: { cols: 20, rows: 3 }, rows: [row(0, 'hi')] }))
    view.unmount()

    source.commands = async () => {
      commandsCalled += 1
      return []
    }
    source.images = async () => {
      imagesCalled += 1
      return { imagesGen: 0, placements: [] }
    }
    let hintFired = false
    source.sendViewportHint = () => {
      hintFired = true
      view.unmount()
    }
    view.mount(host)
    expect(hintFired).toBe(true)
    expect(commandsCalled).toBe(0)
    expect(imagesCalled).toBe(0)
    view.dispose()
    host.remove()
  })

  it('aborts remaining take() RPCs on epoch reset if fetchCommands synchronously unmounts the view', () => {
    const source = new FakeSource()
    let imagesCalled = 0
    let setSearchCalled = 0
    source.images = async () => {
      imagesCalled += 1
      return { imagesGen: 1, placements: [] }
    }
    const origSetSearch = source.setSearch.bind(source)
    source.setSearch = async (q, cs) => {
      setSearchCalled += 1
      return origSetSearch(q, cs)
    }
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, imagesGen: 0, size: { cols: 20, rows: 3 }, rows: [row(0, 'abc')] }))
    void view.find('abc')
    setSearchCalled = 0
    imagesCalled = 0
    source.commands = async () => {
      view.unmount()
      return []
    }
    source.send(frame({ seq: 2, epoch: 2, imagesGen: 1, size: { cols: 20, rows: 3 }, rows: [row(0, 'abc')] }))
    expect(setSearchCalled).toBe(0)
    expect(imagesCalled).toBe(0)
    view.dispose()
  })
})

describe('M12: paintedPositionOf returns null for out-of-bounds pointer coordinates', () => {
  it('does not hover or Cmd/Ctrl-click edge links from the gutter or outside the terminal canvas', () => {
    vi.useFakeTimers()
    try {
      const source = new FakeSource()
      const opened: string[] = []
      const { view, painted } = mountedView(
        { gutter: 16, onLink: (link) => opened.push(link.target) },
        source,
      )
      source.send(frame({ seq: 1, size: { cols: 30, rows: 2 }, rows: [row(0, 'https://edge.example/test'), row(1, 'https://bottom.example/ok')] }))
      painted()
      vi.advanceTimersByTime(500)

      const dispatchAt = (clientX: number, clientY: number) => {
        for (const type of ['pointermove', 'pointerdown', 'pointerup'] as const) {
          const ev = new MouseEvent(type, {
            clientX,
            clientY,
            button: 0,
            ctrlKey: true,
            metaKey: true,
            bubbles: true,
            cancelable: true,
          })
          Object.defineProperty(ev, 'pointerId', { value: 1 })
          view.element.dispatchEvent(ev)
        }
      }

      // 1. Inside gutter (x < 0 after subtracting gutter=16): must NOT hover or open col 0 link!
      dispatchAt(4, 4)
      expect(view.element.style.cursor).toBe('text')
      expect(opened).toEqual([])

      // 2. Above canvas (y < 0): must NOT clamp to row 0!
      dispatchAt(24, -5)
      expect(view.element.style.cursor).toBe('text')
      expect(opened).toEqual([])

      // 3. Right of canvas (cols=30, cellWidth=10 -> x >= 300, clientX >= 316): must NOT clamp!
      dispatchAt(400, 4)
      expect(view.element.style.cursor).toBe('text')
      expect(opened).toEqual([])

      // 4. Below canvas (rows=2, cellHeight=20 -> y >= 40): must NOT clamp to row 1!
      dispatchAt(24, 50)
      expect(view.element.style.cursor).toBe('text')
      expect(opened).toEqual([])

      // 5. Inside actual link cell (gutter=16 + col 2 * 10 = 36, row 0 y=10): opens cleanly.
      dispatchAt(36, 10)
      expect(opened).toEqual(['https://edge.example/test'])
      view.dispose()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('M13: empty SearchPatch (fromLine === toLine) preserves spanning multi-line matches', () => {
  it('does not drop a multi-line match spanning across patch.fromLine when fromLine === toLine', async () => {
    const source = new FakeSource()
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, size: { cols: 10, rows: 4 }, rows: [row(0, 'aa'), row(1, 'bb'), row(2, 'cc')] }))
    const initial: SearchSnapshot = {
      epoch: 1,
      matches: [{ start: { line: 0, col: 5 }, end: { line: 2, col: 3 } }],
      truncated: false,
    }
    source.setSearch = async () => {
      source.pushSearchMatches(initial)
      return initial
    }
    await view.find('multiline')
    expect(view.found.total).toBe(1)

    // Empty delta at line 1 (`fromLine === toLine === 1`) falls inside [0, 2] of the spanning match.
    source.pushSearchDelta({ epoch: 1, fromLine: 1, toLine: 1, added: [], truncated: false })
    expect(view.found.total).toBe(1)
    view.dispose()
  })
})

describe('M14: dragScrollStep stops cleanly if a host callback unmounts or hides the view', () => {
  it('does not extend selection or reschedule rAF after onFollowingChange unmounts the view', () => {
    const source = new FakeSource()
    let selectionChanges = 0
    let unmountOnFollow = false
    const { view, painted, point } = mountedView(
      {
        onFollowingChange: () => {
          if (unmountOnFollow) view.unmount()
        },
        onSelectionChange: () => {
          selectionChanges += 1
        },
      },
      source,
    )
    source.send(
      frame({
        seq: 1,
        firstActiveLine: 50,
        scrollbackLines: 50,
        size: { cols: 20, rows: 5 },
        rows: Array.from({ length: 5 }, (_, i) => row(50 + i, `line ${50 + i}`)),
      }),
    )
    painted()

    // Start a drag selection and pull pointer above the canvas to arm dragScroll.
    point('pointerdown', 2, 2, { button: 0, at: 10 })
    point('pointermove', 4, 2, { button: 0, at: 20 })
    point('pointermove', 2, -2, { button: 0, at: 30 })
    const changesBefore = selectionChanges
    unmountOnFollow = true

    // Running the dragScroll rAF triggers scrollBy -> onFollowingChange -> view.unmount().
    // It must NOT run selection.extendTo() or schedule another dragScroll rAF.
    runFrames(16)
    expect(selectionChanges).toBe(changesBefore)
    expect(framesWaiting()).toBe(0)
    view.dispose()
  })
})

describe('M17: generated wire bounds & WireWriter.varU64(bigint) MAX_WIRE_U64 enforcement', () => {
  it('exports MAX_WIRE_U64, MAX_HELLO_FRAME_PAYLOAD, MAX_AUTH_FRAME_PAYLOAD and rejects bigint > MAX_WIRE_U64', () => {
    expect(MAX_WIRE_U64).toBe(Number.MAX_SAFE_INTEGER)
    expect(MAX_HELLO_FRAME_PAYLOAD).toBe(4096)
    expect(MAX_AUTH_FRAME_PAYLOAD).toBe(64)

    const w = new WireWriter()
    w.varU64(BigInt(MAX_WIRE_U64))
    expect(w.length).toBeGreaterThan(0)
    expect(() => new WireWriter().varU64(BigInt(MAX_WIRE_U64) + 1n)).toThrow(WireError)
  })
})

describe('L8: unmount clears painted snapshot and cancels pending link dwell timers', () => {
  it('cancels dwell timers and clears painted rows on unmount', () => {
    vi.useFakeTimers()
    try {
      const source = new FakeSource()
      const { view, painted, point } = mountedView({}, source)
      source.send(frame({ seq: 1, size: { cols: 40, rows: 2 }, rows: [row(0, 'plain')] }))
      painted()
      point('pointermove', 2, 0, { at: 10 })
      // Output paints a link under resting pointer -> arms a dwell timer.
      source.send(frame({ seq: 2, size: { cols: 40, rows: 2 }, rows: [row(0, 'https://dwell.example/a')] }))
      painted()
      expect(vi.getTimerCount()).toBeGreaterThan(0)

      view.unmount()
      // Hovering after unmount must not resolve stale painted rows, and dwell timers are cleared.
      point('pointermove', 2, 0, { at: 20 })
      expect(view.element.style.cursor).toBe('text')
      expect(vi.getTimerCount()).toBe(0)
      view.dispose()
    } finally {
      vi.useRealTimers()
    }
  })
})

describe('L9: a pre-registration failure supersedes the previous search without blocking the next', () => {
  it('resolves the old caller privately when an over-long replacement fails during encode', async () => {
    const { pipe, client } = await connected()
    const source = await client.attachSession(1)
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: wireFrame(1) })

    const delivered: SearchSnapshot[] = []
    source.subscribe({
      onFrame: () => {},
      onSearchMatches: (snap) => delivered.push(snap),
      onSearchDelta: () => {},
    })

    // First valid search goes on the wire.
    const validPromise = source.setSearch('good', false)
    const reqId = pipe.lastReqId('setSearch')

    // Second search fails synchronously during wire encode (> MAX_SEARCH_NEEDLE_BYTES).
    const invalidPromise = source.setSearch('x'.repeat(MAX_SEARCH_NEEDLE_BYTES + 1), false)

    // Reply to the first valid search arrives BEFORE invalidPromise's rejection microtask settles!
    const snap: SearchSnapshot = {
      epoch: 1,
      matches: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 4 } }],
      truncated: false,
    }
    pipe.raw(encodeBrokerFrame(source.streamId, reqId, { kind: 'searchMatches', ...snap }))

    await expect(invalidPromise).rejects.toThrow(WireError)
    const result = await validPromise
    expect(result.matches.length).toBe(1)
    expect(delivered).toEqual([])

    const next = source.setSearch('new', false)
    pipe.push(source.streamId, pipe.lastReqId('setSearch'), { kind: 'searchMatches', ...snap })
    expect(delivered).toEqual([snap])
    expect(await next).toBe(delivered[0])
    client.close()
  })
})

describe('L10: setVisible(false) cancels timers and flushes frame ack even if pushViewportHint throws', () => {
  it('cancels dragScroll and mirrorTimer and sends ackFrame in finally when setViewport throws', () => {
    installFrames()
    let activeTimers = 0
    const clock = {
      after(_ms: number, _run: () => void) {
        activeTimers += 1
        let cancelled = false
        return () => {
          if (!cancelled) {
            cancelled = true
            activeTimers -= 1
          }
        }
      },
    }
    const source = new FakeSource()
    const acks: number[] = []
    source.ackFrame = (seq) => acks.push(seq)
    const { view, painted, point } = mountedView({ clock }, source)
    source.send(
      frame({
        seq: 1,
        firstActiveLine: 20,
        scrollbackLines: 20,
        size: { cols: 20, rows: 3 },
        rows: [row(20, 'first'), row(21, 'second'), row(22, 'third')],
      }),
    )
    painted()
    // Paint a second frame so `mirrorTimer` (200 ms debounce) is armed.
    source.send(
      frame({
        seq: 2,
        firstActiveLine: 20,
        scrollbackLines: 20,
        size: { cols: 20, rows: 3 },
        rows: [row(20, 'updated'), row(21, 'second'), row(22, 'third')],
      }),
    )
    painted()
    expect(activeTimers).toBeGreaterThan(0)
    // Queue a third frame without painting so seq 3 is unacknowledged and a paint rAF is queued.
    source.send(
      frame({
        seq: 3,
        firstActiveLine: 20,
        scrollbackLines: 20,
        size: { cols: 20, rows: 3 },
        rows: [row(20, 'third-frame'), row(21, 'second'), row(22, 'third')],
      }),
    )
    // Arm dragScroll rAF as well.
    point('pointerdown', 1, 1, { button: 0, at: 10 })
    point('pointermove', 3, 1, { button: 0, at: 20 })
    point('pointermove', 2, -2, { button: 0, at: 30 })
    expect(framesWaiting()).toBeGreaterThan(0)

    acks.length = 0
    source.sendViewportHint = () => {
      throw new Error('viewport hint transport error')
    }
    expect(() => view.setVisible(false)).toThrow('viewport hint transport error')
    // Even though sendViewportHint threw, seq 3 was acknowledged and dragScroll + mirrorTimer were cancelled.
    expect(acks).toEqual([3])
    expect(framesWaiting()).toBe(0)
    expect(activeTimers).toBe(0)

    // Because `lastHintSent` rolled back to `visible: true` on throw, calling `setVisible(true)`
    // deduplicates cleanly without resending, and once transport recovers, `setVisible(false)`
    // actually sends `{ visible: false }` (not suppressed by a poisoned `lastHintSent`).
    const sentHints: Array<{ visible: boolean; focused: boolean }> = []
    source.sendViewportHint = (hint) => {
      sentHints.push({ visible: hint.visible, focused: hint.focused })
    }
    view.setVisible(true)
    expect(sentHints).toEqual([])
    view.setVisible(false)
    expect(sentHints).toEqual([{ visible: false, focused: true }])

    // Symmetrically, if `setVisible(true)` throws inside `sendViewportHint`, `schedule()` still
    // runs in `finally` and `lastHintSent` rolls back to `visible: false`.
    source.sendViewportHint = () => {
      throw new Error('viewport hint transport error')
    }
    expect(() => view.setVisible(true)).toThrow('viewport hint transport error')
    expect(framesWaiting()).toBeGreaterThan(0)
    source.sendViewportHint = () => {}
    view.dispose()
  })

  it('PR #143 #13: empty SearchPatch preserves client-side moreMatches when truncated past MATCH_HIGHLIGHTS', async () => {
    const source = new FakeSource()
    const overCapMatches = Array.from({ length: MATCH_HIGHLIGHTS + 2 }, (_, i) => ({
      start: { line: i, col: 0 },
      end: { line: i, col: 2 },
    }))
    source.setSearch = async () => ({ epoch: 1, matches: overCapMatches, truncated: false })

    const foundEvents: Array<{ current: number; total: number; more: boolean }> = []
    const ctrl = new SearchController({
      source,
      isDisposed: () => false,
      epoch: () => 1,
      columns: () => 80,
      onFound: (f) => foundEvents.push(f),
      showMatch: () => {},
      schedule: () => {},
    })

    await ctrl.find('hit')
    expect(ctrl.found.total).toBe(MATCH_HIGHLIGHTS)
    expect(ctrl.found.more).toBe(true)

    // An empty delta with `truncated: false` must NOT clear client-side truncation.
    ctrl.applyDelta({ epoch: 1, fromLine: 0, toLine: 0, added: [], truncated: false })
    expect(ctrl.found.more).toBe(true)
  })
})
