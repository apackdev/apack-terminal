// What a press, a move and a release mean when the screen, the menu or the page does something in between.
import { beforeEach, describe, expect, it } from 'vitest'
import type { CellSpan, FrameUpdate } from '../src/source.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

beforeEach(() => installFrames())

const MOUSE = { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false }

/** A screen of four rows that starts at `first`, with that many lines of history */
const screen = (seq: number, first: number, overrides: Partial<FrameUpdate> = {}) => frame({
  seq,
  size: { cols: 20, rows: 4 },
  firstActiveLine: first,
  scrollbackLines: first,
  rows: Array.from({ length: 4 }, (_, index) => row(first + index, `line ${first + index} words`)),
  ...overrides,
})

function shown(options: Parameters<typeof mountedView>[0] = {}, source = new FakeSource()) {
  const copied: string[] = []
  const made = mountedView({ onCopy: (text) => { copied.push(text) }, ...options }, source)
  source.send(screen(1, 100))
  runFrames()
  return { ...made, source, copied, scroll: (first: number, overrides?: Partial<FrameUpdate>) => {
    source.send(screen(first, first, overrides))
    runFrames()
  } }
}

const from = (line: number, col: number, toLine: number, toCol: number): CellSpan =>
  ({ start: { line, col }, end: { line: toLine, col: toCol } })

describe('a press while output scrolls under it', () => {
  it('is a click when the pointer stays in its cell, however far the lines have moved', () => {
    const { view, copied, point, scroll } = shown({ copyOnSelect: true })
    point('pointerdown', 3, 2)
    scroll(103)
    point('pointermove', 3, 2, { clientX: 39, clientY: 41 })
    point('pointerup', 3, 2)
    expect(view.selection.span).toBeNull()
    expect(copied).toEqual([])
  })

  it('still selects from the text pressed once the pointer leaves its cell', () => {
    const { view, point, scroll } = shown()
    point('pointerdown', 3, 2)
    scroll(103)
    point('pointermove', 4, 2)
    expect(view.selection.span).toEqual(from(102, 3, 105, 4))
  })

  it.each([[2, 2], [4, 2], [3, 1], [3, 3]])('is a drag from the first cell beside its own (%i, %i)', (column, line) => {
    const { view, point } = shown()
    point('pointerdown', 3, 2)
    point('pointermove', column, line)
    expect(view.selection.span).not.toBeNull()
  })

  it('counts cells as they were drawn when the grid was between two rows', () => {
    const { view, point } = shown()
    view.scrollBy(-0.5)
    // The grid is up by half a row: the first row ends 10 pixels down, and the next is whole.
    point('pointerdown', 3, 0, { clientY: 11 })
    point('pointermove', 3, 0, { clientY: 29 })
    expect(view.selection.span).toBeNull()
    point('pointermove', 3, 0, { clientY: 31 })
    expect(view.selection.span).toEqual(from(100, 3, 101, 3))
  })
})

describe('a press that outlives its screen', () => {
  it('drags from what is now where it was pressed, not from a line of the old numbering', () => {
    const { view, point, scroll } = shown()
    point('pointerdown', 3, 1)
    scroll(500, { epoch: 2 })
    point('pointermove', 5, 2)
    expect(view.selection.span).toEqual(from(501, 3, 502, 5))
  })
})

describe('a control-click', () => {
  it('on a Mac opens the menu and selects nothing, leaving what is selected', () => {
    const { view, point } = shown({ copyOnSelect: true })
    view.selection.select(from(100, 0, 100, 3))
    point('pointerdown', 3, 1, { ctrlKey: true })
    point('contextmenu', 3, 1, { ctrlKey: true })
    // The menu took the release.
    point('pointermove', 8, 3, { buttons: 0 })
    expect(view.selection.span).toEqual(from(100, 0, 100, 3))
  })

  it('elsewhere is a click like any other', () => {
    const { view, point } = shown({ mac: false })
    point('pointerdown', 3, 1, { ctrlKey: true })
    point('pointermove', 5, 1, { ctrlKey: true })
    expect(view.selection.span).toEqual(from(101, 3, 101, 5))
  })

  it('goes to a program that asked for the mouse', () => {
    const { source, point, scroll } = shown()
    scroll(101, { modes: MOUSE })
    point('pointerdown', 3, 1, { ctrlKey: true })
    expect(source.pointers.map((sent) => [sent.action, sent.button])).toEqual([['press', 0]])
  })
})

describe('a release that never came', () => {
  it('ends the drag at the next move with nothing held, keeping what was selected and copying nothing', () => {
    const { view, copied, point } = shown({ copyOnSelect: true })
    point('pointerdown', 3, 1)
    point('pointermove', 5, 1)
    point('pointermove', 9, 2, { buttons: 0 })
    point('pointermove', 12, 3, { buttons: 0 })
    expect(view.selection.span).toEqual(from(101, 3, 101, 5))
    expect(copied).toEqual([])
    // Another press is not taken for a second finger.
    point('pointerdown', 1, 0)
    point('pointermove', 2, 0)
    expect(view.selection.span).toEqual(from(100, 1, 100, 2))
  })

  it('is told to the program where the pointer is, which then only moves', () => {
    const { source, point, scroll } = shown()
    scroll(101, { modes: MOUSE })
    point('pointerdown', 3, 1)
    point('pointermove', 6, 2, { buttons: 0 })
    expect(source.pointers.map((sent) => [sent.action, sent.button, sent.xPx, sent.yPx])).toEqual([
      ['press', 0, 35, 30], ['release', 0, 65, 50], ['motion', 255, 65, 50],
    ])
  })
})

describe('leaving the page with a button the program was told of held', () => {
  it('releases it where the program last saw the pointer', () => {
    const { view, source, point, scroll } = shown()
    scroll(101, { modes: MOUSE })
    point('pointerdown', 3, 1, { shiftKey: false, ctrlKey: true })
    point('pointermove', 6, 2, { ctrlKey: true })
    view.unmount()
    expect(source.pointers.at(-1)).toEqual({
      action: 'release', button: 0, modifiers: 0, xPx: 65, yPx: 50, cellPx: { width: 10, height: 20 },
    })
    expect(source.pointers).toHaveLength(3)
  })

  it('releases it where it was pressed when it has not moved', () => {
    const { view, source, point, scroll } = shown()
    scroll(101, { modes: MOUSE })
    point('pointerdown', 3, 1, { button: 2 })
    view.unmount()
    expect(source.pointers.at(-1)).toMatchObject({ action: 'release', button: 2, xPx: 35, yPx: 30 })
  })
})

describe('copying on select a word the broker has to find', () => {
  function asking() {
    const answers: Array<(span: CellSpan | null) => void> = []
    const source = new FakeSource()
    const ask = () => new Promise<CellSpan | null>((resolve) => { answers.push(resolve) })
    source.wordAt = ask
    source.lineAt = ask
    const made = shown({ copyOnSelect: true }, source)
    // The row above is not loaded, so this one may go on from it.
    const double = () => {
      made.point('pointerdown', 9, 0, { at: 1000 })
      made.point('pointerup', 9, 0, { at: 1010 })
      made.point('pointerdown', 9, 0, { at: 1100 })
      made.point('pointerup', 9, 0, { at: 1110 })
    }
    return { ...made, answers, double }
  }

  it('waits for the whole word, and copies once', async () => {
    const { view, copied, answers, double } = asking()
    double()
    await settled()
    expect(copied).toEqual([])
    answers[0]!(from(100, 9, 100, 13))
    await settled()
    expect(view.selection.span).toEqual(from(100, 9, 100, 13))
    expect(copied).toEqual(['words'])
  })

  it('waits for the far end of a drag by words too', async () => {
    const { copied, answers, point } = asking()
    point('pointerdown', 9, 0, { at: 1000 })
    point('pointerup', 9, 0, { at: 1010 })
    point('pointerdown', 9, 0, { at: 1100 })
    point('pointermove', 6, 0, { at: 1150 })
    point('pointerup', 6, 0, { at: 1160 })
    answers[0]!(from(100, 9, 100, 13))
    await settled()
    expect(copied).toEqual([])
    answers[1]!(from(100, 5, 100, 7))
    await settled()
    expect(copied).toEqual(['100 words'])
  })

  it('copies nothing when the selection is replaced before the answer', async () => {
    const { view, copied, answers, double } = asking()
    double()
    view.selection.select(from(101, 0, 101, 3))
    answers[0]!(from(100, 9, 100, 13))
    await settled()
    expect(copied).toEqual([])
    expect(view.selection.span).toEqual(from(101, 0, 101, 3))
  })

  it('copies the cell when the broker finds no word', async () => {
    const { copied, answers, double } = asking()
    double()
    answers[0]!(null)
    await settled()
    expect(copied).toEqual(['w'])
  })
})
