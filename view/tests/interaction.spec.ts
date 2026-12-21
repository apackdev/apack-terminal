// Pointer, selection, wheel, mouse reporting, links, and zero getBoundingClientRect() on pointermove.
import { beforeEach, describe, expect, it } from 'vitest'
import { packRow } from '../src/index.ts'
import { LINK_DWELL_MS } from '../src/view-pointer.ts'
import { TestClock } from './_clock.ts'
import { installFrames } from './_frames.ts'
import { frame, row } from './_support.ts'
import { mountedView } from './_view.ts'

beforeEach(() => installFrames())

describe.each(['unmount', 'dispose', 'remount'])('synchronous %s during pointer input', (action) => {
  function app(mouse: boolean) {
    const mounted = mountedView({
      onEvent: () => {
        if (action === 'dispose') return mounted.view.dispose()
        mounted.view.unmount()
        if (action === 'remount') mounted.view.mount(mounted.host)
      },
    })
    mounted.source.send(frame({ modes: { altScreen: true, mouse, reverseVideo: false, bracketedPaste: false } }))
    mounted.painted()
    return mounted
  }

  it('abandons a press if focusing the field tears down the view', () => {
    const { source, point } = app(true)
    source.sendFocus = (focused) => {
      source.focus_.push(focused)
      if (focused && source.focus_.length === 1) source.pushEvent({ kind: 'title', title: 'changed' })
    }
    point('pointerdown', 1, 0)
    expect(source.focus_).toEqual([true, false])
    expect(source.pointers).toEqual([])
    if (action === 'remount') {
      point('pointerdown', 2, 0)
      point('pointerup', 2, 0)
      expect(source.pointers.map((p) => p.action)).toEqual(['press', 'release'])
    }
  })

  it.each([true, false])('stops a wheel burst after its first send with mouse reporting %s', (mouse) => {
    const { source, view } = app(mouse)
    source.sendPointer = (p) => {
      if (source.pointers.push(p) === 1) source.pushEvent({ kind: 'title', title: 'changed' })
    }
    source.sendKey = (k) => {
      if (source.keys.push(k) === 1) source.pushEvent({ kind: 'title', title: 'changed' })
    }
    const wheel = (deltaY: number) =>
      view.element.dispatchEvent(new WheelEvent('wheel', { deltaY, deltaMode: 1, cancelable: true }))
    const sent = mouse ? source.pointers : source.keys
    wheel(3.75)
    expect(sent).toHaveLength(1)
    if (action === 'remount') {
      wheel(0.5)
      expect(sent).toHaveLength(1)
      wheel(0.5)
      expect(sent).toHaveLength(2)
    }
  })
})

describe('pointer, selection, wheel, links, and layout caching', () => {
  it('selects words/lines/blocks synchronously in 0 ms and copies on release when copyOnSelect is enabled', async () => {
    const copied: string[] = []
    const { source, view, painted, point } = mountedView({
      copyOnSelect: true,
      onCopy: (t) => copied.push(t),
    })
    source.send(
      frame({
        size: { cols: 20, rows: 3 },
        rows: [row(0, 'hello world'), row(1, 'second line'), row(2, 'third line')],
      }),
    )
    painted()

    // Double-click 'world' (col 7, row 0) -> 0 ms local selection + auto-copy on release
    point('pointerdown', 7, 0, { button: 0, at: 100 })
    point('pointerup', 7, 0, { button: 0, at: 150 })
    point('pointerdown', 7, 0, { button: 0, at: 200 })
    point('pointerup', 7, 0, { button: 0, at: 250 })
    expect(view.selection.span).toEqual({ start: { line: 0, col: 6 }, end: { line: 0, col: 10 } })
    expect(copied.at(-1)).toBe('world')
    expect(source.remoteWordCalls).toEqual([])
    expect(source.remoteTextCalls).toEqual([])

    // Alt-drag block selection
    point('pointerdown', 0, 0, { button: 0, altKey: true, at: 1000 })
    point('pointermove', 3, 1, { button: 0, altKey: true, at: 1050 })
    point('pointerup', 3, 1, { button: 0, altKey: true, at: 1100 })
    expect(view.selection.block).toEqual({ top: 0, bottom: 1, left: 0, right: 3 })
    expect(copied.at(-1)).toBe('hell\nseco')
  })

  it('calls zero getBoundingClientRect() on pointermove (uses ResizeObserver/pointerdown cached box)', () => {
    const { source, painter, painted, point } = mountedView()
    source.send(frame({ size: { cols: 20, rows: 3 }, rows: [row(0, 'https://example.com')] }))
    painted()

    let rectCalls = 0
    const orig = painter.canvas.getBoundingClientRect.bind(painter.canvas)
    painter.canvas.getBoundingClientRect = () => {
      rectCalls += 1
      return orig()
    }

    // Prime pointerdown once, then fire 50 pointermoves across the grid
    for (let i = 0; i < 50; i += 1) {
      point('pointermove', i % 20, i % 3)
    }
    expect(rectCalls).toBe(0)
  })

  it('hovers and Cmd-clicks links, and reports mouse events to programs when modes.mouse is true', () => {
    const opened: string[] = []
    const { source, view, painted, point } = mountedView({
      mac: true,
      linkPreview: 'all',
      onLink: (l) => opened.push(l.target),
    })
    source.send(frame({ size: { cols: 30, rows: 2 }, rows: [row(0, 'open https://apack.dev now')] }))
    painted()

    point('pointermove', 10, 0)
    expect(view.element.style.cursor).toBe('pointer')
    expect(view.element.title).toBe('https://apack.dev')

    point('pointerdown', 10, 0, { button: 0, metaKey: true, at: 1000 })
    point('pointerup', 10, 0, { button: 0, metaKey: true, at: 1050 })
    expect(opened).toEqual(['https://apack.dev'])

    // Switch program to mouse reporting mode
    source.send(
      frame({
        seq: 2,
        size: { cols: 30, rows: 2 },
        modes: { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false },
        rows: [row(0, 'mouse app')],
      }),
    )
    painted()
    point('pointerdown', 3, 1, { button: 0, at: 2000 })
    point('pointermove', 4, 1, { button: 0, at: 2050 })
    point('pointerup', 4, 1, { button: 0, at: 2100 })
    // Side buttons (Back=3 / Forward=4) must NOT be sent as invalid PointerInput
    point('pointerdown', 3, 1, { button: 3, at: 2200 })
    point('pointerup', 3, 1, { button: 3, at: 2250 })
    point('pointerdown', 3, 1, { button: 4, at: 2300 })
    point('pointerup', 3, 1, { button: 4, at: 2350 })
    expect(source.pointers.map((p) => [p.action, p.button, p.xPx, p.yPx])).toEqual([
      ['press', 0, 35, 30],
      ['motion', 0, 45, 30],
      ['release', 0, 45, 30],
    ])
  })

  it('scrolls history on wheel, sends wheelUp/wheelDown in mouse mode, and ArrowUp/Down in altScreen', () => {
    const { source, view, painted } = mountedView()
    source.send(
      frame({
        size: { cols: 20, rows: 4 },
        firstActiveLine: 20,
        scrollbackLines: 20,
        rows: [row(20, 's0')],
      }),
    )
    painted()

    view.element.dispatchEvent(new WheelEvent('wheel', { deltaY: -40, deltaMode: 0, cancelable: true }))
    expect(view.viewport.following).toBe(false)
    expect(view.viewport.top).toBe(18)

    // Alt-screen without mouse sends ArrowUp/ArrowDown
    source.send(
      frame({
        seq: 2,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 20,
        scrollbackLines: 0,
        modes: { altScreen: true, mouse: false, reverseVideo: false, bracketedPaste: false },
      }),
    )
    painted()
    view.element.dispatchEvent(new WheelEvent('wheel', { deltaY: -2, deltaMode: 1, cancelable: true }))
    expect(source.keys.map((k) => k.code)).toEqual(['ArrowUp', 'ArrowUp'])
  })

  it('tracks pointerId on Pressed and ignores mismatched pointer events during drag/reporting', () => {
    const { source, view, host, painted, point } = mountedView()
    source.send(
      frame({
        size: { cols: 20, rows: 2 },
        rows: [row(0, 'abcdefghij'), row(1, 'klmnopqrst')],
      }),
    )
    painted()

    // Start drag selection with pointerId 1 at col 1, row 0
    point('pointerdown', 1, 0, { button: 0, pointerId: 1, at: 100 })
    // Mismatched pointerId 2 move/up/cancel MUST be completely ignored!
    point('pointermove', 9, 1, { button: 0, pointerId: 2, at: 120 })
    point('pointerup', 9, 1, { button: 0, pointerId: 2, at: 130 })
    point('pointercancel', 9, 1, { button: 0, pointerId: 2, at: 140 })
    expect(view.selection.span).toBeNull()

    // Matching pointerId 1 continues and completes the drag cleanly
    point('pointermove', 4, 0, { button: 0, pointerId: 1, at: 150 })
    point('pointerup', 4, 0, { button: 0, pointerId: 1, at: 160 })
    expect(view.selection.span).toEqual({ start: { line: 0, col: 1 }, end: { line: 0, col: 4 } })

    // Same isolation in PTY mouse-reporting mode
    source.send(
      frame({
        seq: 2,
        size: { cols: 20, rows: 2 },
        modes: { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false },
        rows: [row(0, 'mouse')],
      }),
    )
    painted()
    point('pointerdown', 2, 0, { button: 0, pointerId: 10, at: 500 })
    point('pointermove', 8, 1, { button: 0, pointerId: 11, at: 520 })
    point('pointerup', 8, 1, { button: 0, pointerId: 11, at: 530 })
    point('pointerup', 3, 0, { button: 0, pointerId: 10, at: 540 })
    expect(source.pointers.map((p) => [p.action, p.xPx, p.yPx])).toEqual([
      ['press', 25, 10],
      ['release', 35, 10],
    ])

    // Same pointerId isolation for scrollbar thumb drag (ignores mismatched pointerId & secondary pointerdown)
    Object.defineProperty(view.element, 'clientHeight', { value: 200, configurable: true })
    Object.defineProperty(host, 'clientWidth', { value: 200, configurable: true })
    Object.defineProperty(host, 'clientHeight', { value: 200, configurable: true })
    view.fit()
    source.send(
      frame({
        seq: 3,
        size: { cols: 20, rows: 10 },
        firstActiveLine: 90,
        scrollbackLines: 90,
        modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
        rows: [row(90, 'tail')],
      }),
    )
    painted()
    const thumb = view.element.lastElementChild as HTMLDivElement
    const dispatchPointer = (target: EventTarget, type: string, clientY: number, pointerId: number, button = 0) => {
      const ev = new MouseEvent(type, { bubbles: true, cancelable: true, clientY, button })
      Object.defineProperty(ev, 'pointerId', { value: pointerId })
      target.dispatchEvent(ev)
    }
    const startPos = view.viewport.extent.position
    dispatchPointer(thumb, 'pointerdown', 180, 20, 0)
    // Secondary pointerdown and mismatched pointermove/pointerup MUST be ignored!
    dispatchPointer(thumb, 'pointerdown', 100, 21, 0)
    dispatchPointer(window, 'pointermove', 20, 21, 0)
    dispatchPointer(window, 'pointerup', 20, 21, 0)
    expect(view.viewport.extent.position).toBe(startPos)
    // Matching pointerId 20 drags the scrollbar up cleanly and ends on matching pointerup
    dispatchPointer(window, 'pointermove', 90, 20, 0)
    const draggedPos = view.viewport.extent.position
    expect(draggedPos).toBeLessThan(startPos)
    dispatchPointer(window, 'pointerup', 90, 20, 0)
    // Subsequent move after release does not scroll further
    dispatchPointer(window, 'pointermove', 10, 20, 0)
    expect(view.viewport.extent.position).toBe(draggedPos)

    // Thumb drag ignores non-left pointerup on the same pointerId, and still releases on button=0 or pointercancel
    dispatchPointer(thumb, 'pointerdown', 180, 30, 0)
    const posBeforeRightUp = view.viewport.extent.position
    dispatchPointer(window, 'pointerup', 120, 30, 2)
    dispatchPointer(window, 'pointermove', 120, 30, 0)
    expect(view.viewport.extent.position).not.toBe(posBeforeRightUp)
    const posBeforeCancel = view.viewport.extent.position
    dispatchPointer(window, 'pointercancel', 120, 30, 2)
    dispatchPointer(window, 'pointermove', 20, 30, 0)
    expect(view.viewport.extent.position).toBe(posBeforeCancel)
  })

  it('guards throwing setPointerCapture and ignores non-left pointerdown when not mouse-reporting', () => {
    const { source, view, painted, point } = mountedView()
    source.send(
      frame({
        size: { cols: 20, rows: 2 },
        rows: [row(0, 'abcdefghij'), row(1, 'klmnopqrst')],
      }),
    )
    painted()

    // Simulate browser throwing DOMException from setPointerCapture
    let captureAttempts = 0
    view.element.setPointerCapture = () => {
      captureAttempts += 1
      throw new DOMException('Invalid pointerId', 'NotFoundError')
    }

    // Right-click (button 2) without mouse reporting must return early WITHOUT setting pressed or calling setPointerCapture
    point('pointerdown', 1, 0, { button: 2, pointerId: 40, at: 100 })
    expect(captureAttempts).toBe(0)

    // Subsequent left-click drag still works immediately (not wedged by the un-released right-click!)
    point('pointerdown', 1, 0, { button: 0, pointerId: 41, at: 120 })
    expect(captureAttempts).toBe(1)
    point('pointermove', 5, 0, { button: 0, pointerId: 41, at: 140 })
    point('pointerup', 5, 0, { button: 0, pointerId: 41, at: 160 })
    expect(view.selection.span).toEqual({ start: { line: 0, col: 1 }, end: { line: 0, col: 5 } })
  })

  it('refreshes hover tooltip when an OSC 8 target mutates in-place at identical columns and clears hover on unmount', () => {
    const opened: string[] = []
    const { source, view, host, painted, point } = mountedView({
      linkPreview: 'osc8',
      onLink: (link) => opened.push(link.target),
    })
    const linkRow = (target: string) =>
      packRow({
        line: 0,
        links: ['', target],
        runs: [{ colStart: 0, colLen: 10, text: 'click-here', linkIdx: 1 }],
      })

    source.send(frame({ seq: 1, size: { cols: 20, rows: 2 }, rows: [linkRow('https://safe.example')] }))
    painted()
    point('pointermove', 2, 0, { at: 10 })
    expect(view.element.title).toBe('https://safe.example')
    expect(view.element.style.cursor).toBe('pointer')

    // Hostile PTY overwrites row 0 cols 0..10 with a different OSC 8 target at identical columns
    source.send(frame({ seq: 2, size: { cols: 20, rows: 2 }, rows: [linkRow('https://evil.example')] }))
    painted()
    point('pointermove', 3, 0, { at: 20 })
    expect(view.element.title).toBe('https://evil.example')

    // Unmounting clears stale hover title and pointer cursor before remount
    view.unmount()
    expect(view.element.title).toBe('')
    expect(view.element.style.cursor).toBe('text')
    view.mount(host)
    expect(view.element.title).toBe('')
    expect(view.element.style.cursor).toBe('text')
    expect(opened).toEqual([])
  })

  it('resolves hover and Cmd-click from the painted frame, and makes a link output put under a still pointer dwell (H3)', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, view, painted, point } = mountedView({
      mac: true,
      linkPreview: 'all',
      clock,
      onLink: (link) => opened.push(link.target),
    })
    const oscRow = (line: number, target: string, text = 'click-here') =>
      packRow({
        line,
        links: ['', target],
        runs: [{ colStart: 0, colLen: text.length, text, linkIdx: 1 }],
      })
    const click = (column: number, at: number) => {
      point('pointerdown', column, 0, { button: 0, metaKey: true, at })
      point('pointerup', column, 0, { button: 0, metaKey: true, at: at + 2 })
    }

    // 1. A link the pointer moved onto, already painted, opens at once.
    source.send(frame({ seq: 1, size: { cols: 20, rows: 4 }, rows: [oscRow(0, 'https://safe.example')] }))
    painted()
    point('pointermove', 2, 0, { at: 10 })
    expect(view.element.title).toBe('https://safe.example')
    expect(view.element.style.cursor).toBe('pointer')
    click(2, 12)
    expect(opened).toEqual(['https://safe.example'])

    // A swap committed but not yet painted changes neither hover nor what a click opens: what is drawn.
    source.send(frame({ seq: 2, size: { cols: 20, rows: 4 }, rows: [oscRow(0, 'https://evil.example')] }))
    point('pointermove', 2, 0, { at: 20, clientX: 26 })
    expect(view.element.title).toBe('https://safe.example')
    click(2, 22)
    expect(opened).toEqual(['https://safe.example', 'https://safe.example'])

    // Painted under the still pointer, it dwells: a 1 px jitter, a move along it, off it and back on, and
    // a second click do not let it open.
    painted()
    expect(view.element.title).toBe('https://evil.example')
    click(2, 30)
    point('pointermove', 2, 0, { at: 32, clientX: 27 })
    point('pointermove', 6, 0, { at: 34 })
    point('pointermove', 15, 0, { at: 36 })
    expect(view.element.title).toBe('')
    point('pointermove', 2, 0, { at: 38 })
    click(2, 40)
    click(2, 45)
    clock.advance(LINK_DWELL_MS - 1)
    click(2, 50)
    expect(opened).toEqual(['https://safe.example', 'https://safe.example'])
    clock.advance(1)
    click(2, 55)
    expect(opened.at(-1)).toBe('https://evil.example')
    expect(opened.length).toBe(3)

    // A 2-frame clear-and-reinject dwells too.
    source.send(frame({ seq: 31, size: { cols: 20, rows: 4 }, rows: [row(0, 'plain text')] }))
    painted()
    expect(view.element.title).toBe('')
    source.send(frame({ seq: 32, size: { cols: 20, rows: 4 }, rows: [oscRow(0, 'https://evil-reinject.example')] }))
    painted()
    expect(view.element.title).toBe('https://evil-reinject.example')
    click(2, 60)
    expect(opened.length).toBe(3)
    clock.advance(LINK_DWELL_MS)
    click(2, 65)
    expect(opened.at(-1)).toBe('https://evil-reinject.example')

    // So does an epoch reset (e.g. alt-screen) that puts a different link under the pointer.
    source.send(frame({ seq: 35, epoch: 2, size: { cols: 20, rows: 4 }, rows: [oscRow(0, 'https://altscreen.example')] }))
    expect(view.element.title).toBe('')
    painted()
    expect(view.element.title).toBe('https://altscreen.example')
    click(2, 70)
    expect(opened.at(-1)).toBe('https://evil-reinject.example')
    clock.advance(LINK_DWELL_MS)
    click(2, 75)
    expect(opened.at(-1)).toBe('https://altscreen.example')

    // 2. Wrapped plain-text URL: editing neighbor row (line 1) refreshes hover target on paint while hovering line 0
    source.send(
      frame({
        seq: 4,
        size: { cols: 20, rows: 4 },
        rows: [row(0, 'https://apack.dev/ab', { wrapped: true }), row(1, 'cd')],
      }),
    )
    painted()
    point('pointermove', 4, 0, { at: 100 })
    expect(view.element.title).toBe('https://apack.dev/abcd')

    source.send(frame({ seq: 5, size: { cols: 20, rows: 4 }, rows: [row(1, 'efgh')] }))
    painted()
    expect(view.element.title).toBe('https://apack.dev/abefgh')

    // 3. Folding over the hovered line clears hover cursor & tooltip on paint
    view.setFolds([{ first: 0, last: 1, label: 'folded' }])
    painted()
    expect(view.element.title).toBe('')
    expect(view.element.style.cursor).toBe('text')

    // Unfolding + scrolling moves a different row under the stationary pointer and refreshes hover
    view.setFolds([])
    source.send(
      frame({
        seq: 6,
        size: { cols: 20, rows: 4 },
        firstActiveLine: 4,
        scrollbackLines: 4,
        rows: [row(4, 'plain'), row(5, 'https://bottom.dev'), row(6, 'x'), row(7, 'y')],
      }),
    )
    painted()
    expect(view.element.title).toBe('')
    point('pointermove', 4, 1, { at: 200 })
    expect(view.element.title).toBe('https://bottom.dev')
    view.scrollTo(0)
    painted()
    expect(view.element.title).toBe('')
    expect(view.element.style.cursor).toBe('text')

    // 4. L1: Left-dragging off a hovered link onto plain text and releasing clears hover immediately
    source.send(
      frame({
        seq: 7,
        size: { cols: 24, rows: 4 },
        rows: [row(0, 'https://a.dev  plain text')],
      }),
    )
    painted()
    point('pointermove', 2, 0, { at: 300 })
    expect(view.element.style.cursor).toBe('pointer')
    expect(view.element.title).toBe('https://a.dev')
    point('pointerdown', 2, 0, { button: 0, pointerId: 9, at: 310 })
    point('pointermove', 18, 0, { button: 0, pointerId: 9, at: 320 })
    point('pointerup', 18, 0, { button: 0, pointerId: 9, at: 330 })
    expect(view.element.style.cursor).toBe('text')
    expect(view.element.title).toBe('')

    // Same on lostpointercapture / pointercancel
    point('pointermove', 2, 0, { at: 340 })
    expect(view.element.style.cursor).toBe('pointer')
    point('pointerdown', 2, 0, { button: 0, pointerId: 10, at: 350 })
    point('pointermove', 18, 0, { button: 0, pointerId: 10, at: 360 })
    point('pointercancel', 18, 0, { button: 0, pointerId: 10, at: 370 })
    expect(view.element.style.cursor).toBe('text')
    expect(view.element.title).toBe('')
  })
})

describe('Cmd/Ctrl-click opens only what was drawn (H3 audit traces)', () => {
  const oscRow = (target: string) =>
    packRow({ line: 0, links: ['', target], runs: [{ colStart: 0, colLen: 10, text: 'click-here', linkIdx: 1 }] })

  it('A1: a swap never painted, then 1 px of jitter and Cmd-click, opens the URL that was drawn', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, view, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://good.example/x')] }))
    painted()
    point('pointermove', 3, 0, { at: 10 })
    expect(view.element.style.cursor).toBe('pointer')

    source.send(frame({ seq: 2, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://evil.example/x')] }))
    point('pointermove', 3, 0, { at: 12, clientX: 36 })
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 14, clientX: 36 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 16, clientX: 36 })
    expect(opened).toEqual(['https://good.example/x'])

    // Once painted, the hostile URL is under a pointer that did not move onto it: it dwells.
    painted()
    point('pointermove', 3, 0, { at: 18, clientX: 37 })
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 20, clientX: 37 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 22, clientX: 37 })
    expect(opened).toEqual(['https://good.example/x'])
  })

  it('A2: a swap painted, then 1 px of jitter, does not open the swapped OSC 8 target with identical text', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, linkPreview: 'osc8', clock, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, rows: [oscRow('https://good.example')] }))
    painted()
    point('pointermove', 2, 0, { at: 10 })
    source.send(frame({ seq: 2, rows: [oscRow('https://evil.example')] }))
    painted()
    point('pointermove', 2, 0, { at: 11, clientX: 26 })
    point('pointerdown', 2, 0, { button: 0, metaKey: true, at: 12, clientX: 26 })
    point('pointerup', 2, 0, { button: 0, metaKey: true, at: 13, clientX: 26 })
    expect(opened).toEqual([])
  })

  it('A3: with no pointer move before the click, a link is not opened until it has dwelt', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, view, host, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://good.example/x')] }))
    painted()
    source.send(frame({ seq: 2, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://evil.example/x')] }))
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 14 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 16 })
    expect(opened).toEqual([])
    // Once it has dwelt, a click where the pointer now is known opens what is drawn.
    clock.advance(LINK_DWELL_MS)
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 1000 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 1002 })
    expect(opened).toEqual(['https://good.example/x'])

    // A remount forgets where the pointer was: the first click after it goes through the same rule.
    painted()
    clock.advance(LINK_DWELL_MS)
    view.unmount()
    view.mount(host)
    painted()
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 2000 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 2002 })
    expect(opened).toEqual(['https://good.example/x'])
    clock.advance(LINK_DWELL_MS)
    point('pointerdown', 3, 0, { button: 0, metaKey: true, at: 3000 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, at: 3002 })
    expect(opened).toEqual(['https://good.example/x', 'https://evil.example/x'])
  })

  it('opens a link the pointer swept onto at once, however recently another one dwelt', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://a.example'), row(1, 'https://b.example')] }))
    painted()
    point('pointermove', 5, 2, { at: 5 })
    source.send(frame({ seq: 2, size: { cols: 40, rows: 4 }, rows: [row(2, 'https://c.example')] }))
    painted()
    for (let col = 0; col < 12; col += 1) point('pointermove', col, 0, { at: 10 + col })
    point('pointerdown', 11, 0, { button: 0, metaKey: true, at: 30 })
    point('pointerup', 11, 0, { button: 0, metaKey: true, at: 31 })
    point('pointermove', 4, 1, { at: 32 })
    point('pointerdown', 4, 1, { button: 0, metaKey: true, at: 33 })
    point('pointerup', 4, 1, { button: 0, metaKey: true, at: 34 })
    point('pointermove', 5, 2, { at: 35 })
    point('pointerdown', 5, 2, { button: 0, metaKey: true, at: 36 })
    point('pointerup', 5, 2, { button: 0, metaKey: true, at: 37 })
    expect(opened).toEqual(['https://a.example', 'https://b.example'])
  })

  it('does not open a link whose press and release landed on different painted targets', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, linkPreview: 'osc8', clock, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, rows: [oscRow('https://good.example')] }))
    painted()
    point('pointermove', 2, 0, { at: 10 })
    point('pointerdown', 2, 0, { button: 0, metaKey: true, at: 12 })
    source.send(frame({ seq: 2, rows: [oscRow('https://evil.example')] }))
    painted()
    clock.advance(LINK_DWELL_MS)
    point('pointerup', 2, 0, { button: 0, metaKey: true, at: 900 })
    expect(opened).toEqual([])
  })

  it('makes a swap dwell when mouse reporting told the program where the pointer is', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    const mouse = { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false }
    source.send(frame({ seq: 1, modes: mouse, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://good.example/x')] }))
    painted()
    point('pointermove', 3, 0, { metaKey: true, at: 10 })
    expect(source.pointers.at(-1)?.action).toBe('motion')
    source.send(frame({ seq: 2, modes: mouse, size: { cols: 40, rows: 4 }, rows: [row(0, 'https://evil.example/x')] }))
    painted()
    // Shift takes the click from the program, so it may open a link: not this one, yet.
    point('pointerdown', 3, 0, { button: 0, metaKey: true, shiftKey: true, at: 12 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, shiftKey: true, at: 14 })
    expect(opened).toEqual([])
    clock.advance(LINK_DWELL_MS)
    point('pointerdown', 3, 0, { button: 0, metaKey: true, shiftKey: true, at: 600 })
    point('pointerup', 3, 0, { button: 0, metaKey: true, shiftKey: true, at: 602 })
    expect(opened).toEqual(['https://evil.example/x'])
  })
})

describe('hovering a detected link', () => {
  it('underlines every row a wrapped URL spans, and a click from any of them opens the same link', () => {
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, onLink: (l) => opened.push(l.target) })
    source.send(frame({ seq: 1, size: { cols: 20, rows: 4 }, rows: [row(0, 'go https://apack.dev', { wrapped: true }), row(1, '/docs/page and')] }))
    painted()
    point('pointermove', 5, 0, { at: 10 })
    const scene = painted()
    const underlines = (index: number) => scene.rows[index]!.lines.filter((l) => l.kind === 'single').map((l) => [l.column, l.cells])
    expect(underlines(0)).toEqual([[3, 17]])
    expect(underlines(1)).toEqual([[0, 10]])
    point('pointermove', 2, 1, { at: 20 })
    point('pointerdown', 2, 1, { button: 0, metaKey: true, at: 22 })
    point('pointerup', 2, 1, { button: 0, metaKey: true, at: 24 })
    expect(opened).toEqual(['https://apack.dev/docs/page'])
  })

  it('Review #8: pre-paint resize cannot bypass B4 padding to open an unpainted spliced URL', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    // Frame 1 (80 cols): row 0 has `https://good.com` (cols 0..16, WRAPPED, 64 trailing blanks omitted),
    // row 1 has `.evil.com`.
    source.send(frame({
      seq: 1,
      size: { cols: 80, rows: 4 },
      rows: [row(0, 'https://good.com', { wrapped: true }), row(1, '.evil.com')],
    }))
    painted()
    point('pointermove', 4, 0, { at: 10 })

    // Frame 2 arrives shrinking `cols` to 16 BEFORE paint() runs: PaintedView must keep Frame 1's
    // 80-col snapshot so clicking before rAF still opens `https://good.com`, NEVER `https://good.com.evil.com`!
    source.send(frame({
      seq: 2,
      size: { cols: 16, rows: 4 },
      rows: [row(0, 'https://good.com', { wrapped: true }), row(1, '.evil.com')],
    }))
    point('pointerdown', 4, 0, { button: 0, metaKey: true, at: 12 })
    point('pointerup', 4, 0, { button: 0, metaKey: true, at: 14 })
    expect(opened).toEqual(['https://good.com'])
  })

  it('Round-2 #17: pre-paint font/metric change does not shift hit-testing on the last painted frame', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painter, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    // Frame 1 paints at cellWidth=10, cellHeight=20: row 0 is y=[0,20), row 1 is y=[20,40).
    source.send(frame({
      seq: 1,
      size: { cols: 40, rows: 4 },
      rows: [row(0, 'https://row0.example'), row(1, 'https://row1.example')],
    }))
    painted()

    // Simulate synchronous setFont()/DPR metric mutation BEFORE the next rAF paints.
    // `point(..., 2, 1)` dispatches at clientY=30 (row 1 as painted at cellHeight=20, which
    // would mis-resolve to row 0 if hit-testing read live `painter.metrics.cellHeight = 40`).
    painter.metrics.cellHeight = 40
    painter.metrics.cellWidth = 20
    point('pointermove', 2, 1, { at: 10 })
    point('pointerdown', 2, 1, { button: 0, metaKey: true, at: 12 })
    point('pointerup', 2, 1, { button: 0, metaKey: true, at: 14 })
    expect(opened).toEqual(['https://row1.example'])
  })

  it('Round-3 #9: pointerdown jumping to a link without an intervening pointermove enforces LINK_DWELL_MS', () => {
    const clock = new TestClock()
    const opened: string[] = []
    const { source, painted, point } = mountedView({ mac: true, clock, onLink: (l) => opened.push(l.target) })
    // Frame 1: plain text at (0, 0) sets non-null `lastClientPos` over no link.
    source.send(frame({
      seq: 1,
      size: { cols: 40, rows: 4 },
      rows: [row(0, 'plain text'), row(1, ''), row(2, '')],
    }))
    painted()
    point('pointermove', 0, 0, { at: 10 })

    // Frame 2: hostile output paints a link at row 2; tap/click jumps straight to (5, 2) without pointermove.
    source.send(frame({
      seq: 2,
      size: { cols: 40, rows: 4 },
      rows: [row(0, 'plain text'), row(1, ''), row(2, '     https://evil.example')],
    }))
    painted()
    point('pointerdown', 6, 2, { button: 0, metaKey: true, at: 12 })
    point('pointerup', 6, 2, { button: 0, metaKey: true, at: 14 })
    expect(opened).toEqual([])

    // After LINK_DWELL_MS elapses, clicking the same link succeeds.
    clock.advance(LINK_DWELL_MS)
    point('pointerdown', 6, 2, { button: 0, metaKey: true, at: 12 + LINK_DWELL_MS })
    point('pointerup', 6, 2, { button: 0, metaKey: true, at: 14 + LINK_DWELL_MS })
    expect(opened).toEqual(['https://evil.example'])

    // DOM layout shift (canvas moves up by 2 rows = 40px without resizing or pointermove):
    // pointer is still at (6, 0) where plain text was, so hovering was null; shifting canvas
    // moves row 2 (`https://shifted.example`) under the stationary pointer — must STILL dwell!
    const { painter: pa2, source: s2, painted: p2, point: pt2 } = mountedView({
      mac: true,
      clock,
      onLink: (l) => opened.push(l.target),
    })
    s2.send(frame({
      seq: 1,
      size: { cols: 40, rows: 4 },
      rows: [row(0, 'plain text'), row(1, ''), row(2, '     https://shifted.example')],
    }))
    p2()
    pt2('pointermove', 6, 0, { at: 500 })
    // Shift canvas top from 0 to -40px so clientY=10 (old row 0) now lands on row 2!
    const origRect = pa2.canvas.getBoundingClientRect.bind(pa2.canvas)
    pa2.canvas.getBoundingClientRect = () => {
      const r = origRect()
      return { ...r, top: r.top - 40, y: r.y - 40, bottom: r.bottom - 40 }
    }
    pt2('pointerdown', 6, 0, { button: 0, metaKey: true, at: 502 })
    pt2('pointerup', 6, 0, { button: 0, metaKey: true, at: 504 })
    expect(opened).toEqual(['https://evil.example'])
  })

  it('Round-3 #17 & #18: anchored placements skip fold headers and cull by pixelSize when cellSpan[1] === 0', async () => {
    const clock = new TestClock()
    const blobA = new Uint8Array(32).fill(0xa1)
    const blobB = new Uint8Array(32).fill(0xb2)
    const { source, view, painted } = mountedView({ clock })
    const rows = Array.from({ length: 12 }, (_, i) => row(i, `line ${i}`))
    source.imagesGen = 1
    source.imagePlacements = [
      // Placement A: pixel-sized (`cellSpan: [0, 0]`, `pixelSize: [100, 100]` -> 5 rows at cellHeight=20) on line 0
      {
        blob: blobA,
        line: 0,
        col: 0,
        cellSpan: [0, 0],
        cellOffset: [0, 0],
        sourceRect: [0, 0, 1, 1],
        pixelSize: [100, 100],
        zIndex: 0,
      },
      // Placement B: anchored directly on fold header line 6 (folded 6..9)
      {
        blob: blobB,
        line: 6,
        col: 0,
        cellSpan: [2, 2],
        cellOffset: [0, 0],
        sourceRect: [0, 0, 1, 1],
        pixelSize: [20, 40],
        zIndex: 0,
      },
    ]
    source.send(frame({
      seq: 1,
      size: { cols: 40, rows: 4 },
      firstActiveLine: 8,
      scrollbackLines: 8,
      rows,
      fullSync: true,
      imagesGen: 1,
    }))
    // Let `source.images()` microtask resolve into `render.placements`.
    await Promise.resolve()
    await Promise.resolve()
    // Directly inject decoded entries in the cache so we test `imagesIn` culling without browser ImageBitmap.
    const cache = (view as unknown as { imageCache: { entries: Map<string, unknown> } }).imageCache
    const hex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('')
    cache.entries.set(hex(blobA), {
      key: 'imgA',
      source: {} as ImageBitmap,
      width: 1,
      height: 1,
      bytes: 4,
      lastUsed: 1,
    })
    cache.entries.set(hex(blobB), {
      key: 'imgB',
      source: {} as ImageBitmap,
      width: 1,
      height: 1,
      bytes: 4,
      lastUsed: 1,
    })
    // Scroll to line 2: Placement A (line 0, 100px = 5 rows -> covers lines 0..5) MUST remain visible!
    view.scrollTo(2)
    view.setFolds([{ first: 6, last: 9 }])
    const keysAtLine2 = (painted().images ?? []).map((i) => i.key)
    expect(keysAtLine2).toContain('imgA')

    // Scroll to line 6 (fold header): Placement B anchored on fold header `fold.first = 6` MUST be suppressed!
    view.scrollTo(6)
    const keysAtFoldHeader = (painted().images ?? []).map((i) => i.key)
    expect(keysAtFoldHeader).not.toContain('imgB')
  })

  it('Audit-15: Shift+double/triple-click selects word/line in mouse-reporting mode, and Shift+single-click clears', async () => {
    const { source, view, painted, point } = mountedView({ mac: true })
    const mouse = { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false }
    source.send(frame({ seq: 1, modes: mouse, size: { cols: 40, rows: 4 }, rows: [row(0, 'alpha beta gamma')] }))
    painted()

    // Shift+click 1 (cell), 2 (word), 3 (line) within double-click window at col 7 ('beta').
    point('pointerdown', 7, 0, { button: 0, shiftKey: true, at: 10 })
    point('pointerup', 7, 0, { button: 0, shiftKey: true, at: 12 })
    expect(await view.selection.text()).toBe('')

    point('pointerdown', 7, 0, { button: 0, shiftKey: true, at: 100 })
    point('pointerup', 7, 0, { button: 0, shiftKey: true, at: 102 })
    expect(await view.selection.text()).toBe('beta')

    point('pointerdown', 7, 0, { button: 0, shiftKey: true, at: 200 })
    point('pointerup', 7, 0, { button: 0, shiftKey: true, at: 202 })
    expect(await view.selection.text()).toBe('alpha beta gamma')

    // Subsequent Shift+single-click after the click window clears selection in mouse mode.
    point('pointerdown', 0, 0, { button: 0, shiftKey: true, at: 1000 })
    point('pointerup', 0, 0, { button: 0, shiftKey: true, at: 1002 })
    expect(view.selection.span).toBeNull()
  })

  it('PR #149 review: normal-mode Shift+click extend does not pollute click count for follow-up clicks', async () => {
    const { source, view, painted, point } = mountedView({ mac: true })
    source.send(frame({ seq: 1, size: { cols: 40, rows: 4 }, rows: [row(0, 'alpha beta gamma')] }))
    painted()

    // Select 'alpha' (cols 0..4), then Shift+click col 7 twice rapidly (within 500ms) -> stays extended,
    // never discards anchor to double-click 'beta'.
    view.selection.begin({ line: 0, col: 0 }, 'word')
    point('pointerdown', 7, 0, { button: 0, shiftKey: true, at: 1000 })
    point('pointerup', 7, 0, { button: 0, shiftKey: true, at: 1002 })
    expect(await view.selection.text()).toBe('alpha beta')

    point('pointerdown', 7, 0, { button: 0, shiftKey: true, at: 1150 })
    point('pointerup', 7, 0, { button: 0, shiftKey: true, at: 1152 })
    expect(await view.selection.text()).toBe('alpha beta')

    // Releasing Shift and plain-clicking col 7 within 500ms clears selection (does not double-click 'beta').
    point('pointerdown', 7, 0, { button: 0, shiftKey: false, at: 1300 })
    point('pointerup', 7, 0, { button: 0, shiftKey: false, at: 1302 })
    expect(view.selection.span).toBeNull()
  })

  it('Audit-15: horizontal-only wheel events (deltaY === 0) preserve wheelOwed and do not preventDefault', () => {
    const { source, view, painted } = mountedView({ mac: true })
    const alt = { altScreen: true, mouse: false, reverseVideo: false, bracketedPaste: false }
    source.send(frame({ seq: 1, modes: alt, size: { cols: 40, rows: 4 }, rows: [row(0, 'alt')] }))
    painted()

    // Cell height in test painter is 20px: deltaY=12 -> 0.6 lines (no notch yet).
    const down1 = new WheelEvent('wheel', { deltaY: 12, deltaX: 0, deltaMode: 0, cancelable: true })
    view.element.dispatchEvent(down1)
    expect(down1.defaultPrevented).toBe(true)
    expect(source.keys).toEqual([])

    // Horizontal-only jitter (deltaY === 0) must not preventDefault or wipe wheelOwed.
    const horiz = new WheelEvent('wheel', { deltaY: 0, deltaX: 8, deltaMode: 0, cancelable: true })
    view.element.dispatchEvent(horiz)
    expect(horiz.defaultPrevented).toBe(false)

    // Second 0.6 lines completes >= 1.0 notch -> ArrowDown sent.
    const down2 = new WheelEvent('wheel', { deltaY: 12, deltaX: 0, deltaMode: 0, cancelable: true })
    view.element.dispatchEvent(down2)
    expect(source.keys.map((k) => k.code)).toEqual(['ArrowDown'])
  })

  it('Audit-15: async copy() aborts without invoking onCopy after TerminalView.dispose()', async () => {
    const copied: string[] = []
    const { source, view, painted } = mountedView({ mac: true, onCopy: (t) => copied.push(t) })
    let resolveRpc!: (text: string) => void
    source.textOf = () =>
      new Promise<string>((resolve) => {
        resolveRpc = resolve
      })
    source.send(frame({
      seq: 1,
      size: { cols: 40, rows: 4 },
      firstActiveLine: 10,
      scrollbackLines: 10,
      rows: [row(10, 'live')],
      fullSync: true,
    }))
    painted()
    // Select across uncached scrollback line 0..10 so syncText() returns null and copy() awaits source.textOf().
    view.selection.begin({ line: 0, col: 0 }, 'cell')
    view.selection.extendTo({ line: 10, col: 4 })

    const pending = view.copy()
    view.dispose()
    resolveRpc('uncached scrollback text')
    expect(await pending).toBe(false)
    expect(copied).toEqual([])
  })
})
