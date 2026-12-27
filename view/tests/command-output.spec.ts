// Selecting and copying what a command printed, to its last character: a command that ends without a newline leaves
// the shell to draw its prompt on the same row, and only the source knows where the one stops and the other starts.
import { beforeEach, describe, expect, it } from 'vitest'
import type { CellSpan, CommandRecord, PackedRow } from '../src/source.ts'
import { unendedLine } from '../src/view-commands.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

beforeEach(() => installFrames())

const finished = (outputLine: number, endLine: number | null): CommandRecord => ({
  id: 7, command: 'printf', cwd: null, startedMs: 1000, finishedMs: 1200, outcome: { kind: 'exited', code: 0 },
  promptLine: 0, outputLine, endLine,
})

/** A view of `rows` whose source says that the command printed `output`, or that it no longer knows. */
function shown(rows: readonly PackedRow[], output: string | null | Error, columns = 20) {
  const source = Object.assign(new FakeSource(), {
    asked: [] as number[],
    commandOutput: async (id: number) => {
      source.asked.push(id)
      if (output instanceof Error) throw output
      return output
    },
  })
  const copied: string[] = []
  const made = mountedView({ onCopy: (text) => { copied.push(text) } }, source)
  source.send(frame({ size: { cols: columns, rows: rows.length }, rows: [...rows] }))
  runFrames()
  return { ...made, source, copied }
}

const cells = (fromLine: number, toLine: number, toCol: number) => ({
  start: { line: fromLine, col: 0 }, end: { line: toLine, col: toCol },
})

describe('the output of a command', () => {
  it('is its only line when that has no newline, up to the prompt', async () => {
    const { view, copied } = shown([row(0, '$ printf abc'), row(1, 'abc$ next')], 'abc')
    expect(await view.selectOutput(finished(1, 1))).toBe(true)
    expect(view.selection.span).toEqual(cells(1, 1, 2))
    expect(await view.copyCommand(finished(1, 1))).toBe(true)
    expect(copied).toEqual(['abc'])
  })

  it('has its last line though that has no newline', async () => {
    const { view, copied } = shown([row(0, '$ x'), row(1, 'one'), row(2, 'two  3$ next')], 'one\ntwo  3')
    const selected = view.selectOutput(finished(1, 2))
    // What is known needs no answer
    expect(view.selection.span).toEqual(cells(1, 1, 19))
    expect(await selected).toBe(true)
    expect(view.selection.span).toEqual(cells(1, 2, 5))
    expect(await view.copy()).toBe(true)
    expect(await view.copyCommand(finished(1, 2))).toBe(true)
    expect(copied).toEqual(['one\ntwo  3', 'one\ntwo  3'])
  })

  it('stops at the row before the prompt when it ended its last line', async () => {
    // The prompt starts with the text of the line before it, so the row alone would not tell.
    const { view, copied } = shown([row(0, '$ x'), row(1, '$'), row(2, '$ next')], '$')
    expect(await view.selectOutput(finished(1, 2))).toBe(true)
    expect(view.selection.span).toEqual(cells(1, 1, 19))
    expect(await view.copyCommand(finished(1, 2))).toBe(true)
    expect(copied).toEqual(['$'])
  })

  it('counts wide characters by the cells they take', async () => {
    const { view } = shown([row(0, '$ x'), row(1, '日本e\u0301$ next')], '日本e')
    await view.selectOutput(finished(1, 1))
    expect(view.selection.span).toEqual(cells(1, 1, 4))
  })

  it('goes on from a wrapped row into the one the prompt is on', async () => {
    const { view } = shown([row(0, 'abcde', { wrapped: true }), row(1, 'fg$ n')], 'abcdefg', 5)
    await view.selectOutput(finished(0, 1))
    expect(view.selection.span).toEqual(cells(0, 1, 1))
  })

  it('is nothing for a command that printed nothing', async () => {
    const { view, copied } = shown([row(0, '$ true'), row(1, '$ next')], '')
    expect(await view.selectOutput(finished(1, 1))).toBe(false)
    expect(view.selection.span).toBeNull()
    expect(await view.copyCommand(finished(1, 1))).toBe(false)
    expect(copied).toEqual([])
  })

  it('runs to the end of the screen while the command does, without asking what it printed to select it', async () => {
    const { view, source, copied } = shown([row(0, '$ make'), row(1, 'building')], 'building')
    expect(await view.selectOutput(finished(1, null))).toBe(true)
    expect(view.selection.span).toEqual(cells(1, 1, 19))
    expect(source.asked).toEqual([])
    expect(await view.copyCommand(finished(1, null))).toBe(true)
    expect(copied).toEqual(['building'])
  })

  it.each([null, new Error('session removed')])('is copied from the rows held when the source cannot say (%s)', async (answer) => {
    const { view, copied } = shown([row(0, '$ x'), row(1, 'one'), row(2, '$ next')], answer)
    expect(await view.selectOutput(finished(1, 2))).toBe(true)
    expect(await view.copyCommand(finished(1, 2))).toBe(true)
    expect(copied).toEqual(['one'])
  })

  it.each([null, new Error('session removed')])('is copied as far as the history still has it (%s)', async (answer) => {
    const { view, source, copied } = shown([row(0, 'filler')], answer)
    const asked: CellSpan[] = []
    source.remoteTextAnswer = (span) => {
      asked.push(span)
      return 'the lines that are left'
    }
    // Lines 0 to 49 have left the history, and none of the others is loaded
    source.send(frame({ seq: 2, size: { cols: 20, rows: 1 }, firstActiveLine: 90, scrollbackLines: 40, rows: [row(90, 'z')] }))
    expect(await view.copyCommand(finished(11, 60))).toBe(true)
    expect(copied).toEqual(['the lines that are left'])
    expect(asked).toEqual([cells(50, 59, 19)])

    expect(await view.copyCommand(finished(11, 40))).toBe(false)
    expect(copied).toHaveLength(1)
  })

  it('is what was selected at first though the person selects something else while the source is asked', async () => {
    const { view, copied } = shown([row(0, '$ x'), row(1, 'one'), row(2, '$ next')], null)
    const done = view.copyCommand(finished(1, 2))
    view.selection.select(cells(0, 0, 3))
    expect(await done).toBe(true)
    expect(copied).toEqual(['one'])
  })

  it('is not copied when neither its text nor its rows can be had', async () => {
    const { view, source, copied } = shown([row(0, 'filler')], null)
    source.remoteTextAnswer = () => { throw new Error('epoch gone') }
    source.send(frame({ seq: 2, size: { cols: 20, rows: 1 }, firstActiveLine: 90, scrollbackLines: 90, rows: [row(90, 'z')] }))
    expect(await view.copyCommand(finished(11, 60))).toBe(false)
    expect(copied).toEqual([])
  })

  it('asks for the last row when that is not loaded', async () => {
    const { view, source } = shown([row(0, 'filler')], 'one\ntwo')
    source.send(frame({ seq: 2, size: { cols: 20, rows: 1 }, firstActiveLine: 50, scrollbackLines: 50, rows: [row(50, 'z')] }))
    source.history.set(12, row(12, 'two$ next'))
    source.remoteTextAnswer = 'one'
    expect(await view.selectOutput(finished(11, 12))).toBe(true)
    expect(source.fetched.at(-1)).toEqual({ epoch: 1, fromLine: 12, count: 1 })
    expect(view.selection.span).toEqual(cells(11, 12, 2))
  })

  it('does not take back a selection the person made while the source was asked', async () => {
    const { view } = shown([row(0, '$ x'), row(1, 'one'), row(2, 'two$ next')], 'one\ntwo')
    const selected = view.selectOutput(finished(1, 2))
    view.selection.select(cells(0, 0, 3))
    await selected
    await settled()
    expect(view.selection.span).toEqual(cells(0, 0, 3))
  })
})

describe('the line a command left unended', () => {
  it.each([
    ['one\ntwo', 'one', 'two'],
    ['one\n\n\ntwo', 'one', 'two'],
    ['one\n\n\ntwo', 'one\n\n', 'two'],
    ['  two', '', '  two'],
    ['one', 'one', ''],
    ['one', 'one\n\n', ''],
    ['other', 'one', ''],
    ['one\ntwo\nthree', 'one', ''],
  ])('of %j after %j is %j', (output, lines, rest) => {
    expect(unendedLine(output, lines)).toBe(rest)
  })
})
