// What a view still does once its program has exited: the rows it holds can be read and copied, history that was
// never loaded says so, and nothing is left running.
import { beforeEach, describe, expect, it } from 'vitest'
import type { FrameUpdate, SessionEvent } from '../src/source.ts'
import { BLINK_MS } from '../src/view.ts'
import { TestClock } from './_clock.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

beforeEach(() => installFrames())

const EXITED: SessionEvent = { kind: 'exited', exitCode: 0, signal: null, survivors: [] }
const CLOSED: SessionEvent = { kind: 'streamClosed', reason: 'transport lost' }

/** A screen of three rows with a hundred lines above it that the view has not loaded. */
function scrolledSession() {
  const source = new FakeSource()
  const copied: string[] = []
  const made = mountedView({ onCopy: (text) => { copied.push(text) } }, source)
  const screen = (seq: number, overrides: Partial<FrameUpdate> = {}) => frame({
    seq,
    size: { cols: 20, rows: 3 },
    firstActiveLine: 100,
    scrollbackLines: 100,
    rows: [row(100, 'first'), row(101, 'second'), row(102, 'third')],
    ...overrides,
  })
  source.send(screen(1))
  runFrames()
  return { ...made, source, copied, screen }
}

const drawnText = (made: ReturnType<typeof mountedView>) =>
  made.painted().rows.map((drawn) => drawn?.glyphs.map((glyph) => glyph.text).join('') ?? null)

describe('a view whose program exited', () => {
  it('copies rows that scrolled off just before the end, without asking the broker', async () => {
    const { view, source, copied, screen } = scrolledSession()
    // Two rows scroll off: until they are read again from the history they are only believed.
    source.send(screen(2, {
      firstActiveLine: 102, scrollbackLines: 102, scrollDelta: 2, fullSync: false,
      rows: [row(103, 'fourth'), row(104, 'fifth')],
    }))
    runFrames()
    view.selection.select({ start: { line: 100, col: 0 }, end: { line: 101, col: 5 } })
    source.textOf = async () => { throw new Error('session removed') }
    expect(await view.copy()).toBe(false)

    source.pushEvent(EXITED)
    expect(await view.copy()).toBe(true)
    expect(copied).toEqual(['first\nsecond'])
  })

  it.each([EXITED, CLOSED])('says on the page and in its mirror which rows it never loaded ($kind)', async (end) => {
    const made = scrolledSession()
    const { view, source, host } = made
    source.fetchRows = async () => { throw new Error('no answer') }
    view.store.absorb(1, 99, 1, [row(99, 'loaded')])
    view.scrollTo(98)
    // Blank while the broker may still answer
    expect(drawnText(made)).toEqual([null, 'loaded', 'first'])
    await settled()

    source.pushEvent(end)
    expect(drawnText(made)).toEqual(['history unavailable', 'loaded', 'first'])
    view.flushMirror()
    const mirror = host.querySelector('[data-terminal-text]')!
    expect([...mirror.children].map((line) => line.textContent)).toEqual(['history unavailable', 'loaded', 'first'])
  })

  it('leaves blank a line the broker said was not there', () => {
    const made = scrolledSession()
    made.view.store.absorb(1, 98, 2, [row(98, 'loaded')])
    made.source.pushEvent(EXITED)
    made.view.scrollTo(98)
    expect(drawnText(made)).toEqual(['loaded', null, 'first'])
  })

  it('selects a word and a line whose neighbours were lost, up to where the history stops', async () => {
    const { view, source, copied, point } = scrolledSession()
    source.pushEvent(EXITED)
    runFrames()
    // The row above the first of the screen is history nobody loaded, so it cannot be said to run on into it.
    point('pointerdown', 1, 0, { at: 1000 })
    point('pointerup', 1, 0, { at: 1010 })
    point('pointerdown', 1, 0, { at: 1100 })
    point('pointerup', 1, 0, { at: 1110 })
    expect(view.selection.span).toEqual({ start: { line: 100, col: 0 }, end: { line: 100, col: 4 } })
    expect(source.remoteWordCalls).toEqual([])
    expect(await view.copy()).toBe(true)
    expect(copied).toEqual(['first'])
  })

  it('ends a wrapped line at a lost row below it', () => {
    const made = scrolledSession()
    const { view, source } = made
    view.store.absorb(1, 60, 1, [row(60, 'runs on', { wrapped: true })])
    source.pushEvent(EXITED)
    view.scrollTo(60)
    runFrames()
    made.point('pointerdown', 1, 0, { at: 1000 })
    made.point('pointerup', 1, 0, { at: 1010 })
    made.point('pointerdown', 1, 0, { at: 1100 })
    expect(view.selection.span).toEqual({ start: { line: 60, col: 0 }, end: { line: 60, col: 3 } })
  })

  it('copies nothing of a selection that crosses lost history, rather than part of it', async () => {
    const { view, source, copied } = scrolledSession()
    source.pushEvent(EXITED)
    source.textOf = async () => { throw new Error('session removed') }
    view.selection.select({ start: { line: 98, col: 0 }, end: { line: 101, col: 5 } })
    expect(await view.copy()).toBe(false)
    expect(copied).toEqual([])
  })

  it('stops blinking its cursor, and leaves it shown', () => {
    const clock = new TestClock()
    const source = new FakeSource()
    const { view, painted } = mountedView({ clock }, source)
    view.setFocused(true)
    source.send(frame({ cursor: { row: 0, col: 0, shape: 'block', blinking: true, hidden: false }, rows: [row(0, '$ ')] }))
    expect(painted().cursor).toBeDefined()
    clock.advance(BLINK_MS)
    expect(painted().cursor).toBeUndefined()

    source.pushEvent(EXITED)
    expect(painted().cursor).toBeDefined()
    clock.advance(BLINK_MS)
    expect(painted().cursor).toBeDefined()
    // Nothing is left but the mirror's own delay, which that paint started.
    clock.advance(10 * BLINK_MS)
    expect(clock.pending).toBe(0)
  })
})
