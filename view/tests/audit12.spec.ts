// @vitest-environment jsdom
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  PackedStyleFlag,
  packRow,
  rowPlainText,
} from '../src/index.ts'
import { Input } from '../src/input.ts'
import { SearchController } from '../src/view-search.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView } from './_view.ts'

beforeEach(() => installFrames())

describe('Audit-12 View regressions', () => {
  it('rowPlainText masks INVISIBLE runs and preserves spaces for u16Len=0 styled blank runs', () => {
    const r = packRow({
      line: 0,
      styles: [
        {},
        { flags: PackedStyleFlag.INVISIBLE },
        { bg: 1 },
      ],
      runs: [
        { colStart: 0, colLen: 2, text: 'hi', styleIdx: 0 },
        { colStart: 2, colLen: 3, text: '', styleIdx: 2 },
        { colStart: 5, colLen: 4, text: 'pass', styleIdx: 1 },
        { colStart: 9, colLen: 2, text: 'ok', styleIdx: 0 },
      ],
    })
    expect(rowPlainText(r)).toBe('hi       ok')
  })

  it('Input.keyUp always emits release for tracked keys even if Meta or IME started mid-hold', () => {
    const sent: unknown[] = []
    const input = new Input(
      {
        sendKey: (k: unknown) => sent.push(k),
        sendText: () => {},
      } as never,
      { mac: true, copy: () => {}, paste: () => {}, focused: () => {} },
    )
    const field = input.field
    field.dispatchEvent(new KeyboardEvent('keydown', { code: 'KeyA', key: 'a', bubbles: true }))
    // User presses Meta while KeyA is still down, then releases KeyA.
    field.dispatchEvent(new KeyboardEvent('keyup', { code: 'KeyA', key: 'a', metaKey: true, bubbles: true }))
    expect(sent).toHaveLength(2)
    expect(sent[0]).toMatchObject({ action: 'press', code: 'KeyA' })
    expect(sent[1]).toMatchObject({ action: 'release', code: 'KeyA' })
    input.dispose()
  })

  it('SearchController.findNext emits onFound with the updated current match index', () => {
    const foundEvents: Array<{ current: number; total: number }> = []
    const search = new SearchController({
      source: { setSearch: () => new Promise(() => {}) } as never,
      isDisposed: () => false,
      epoch: () => 1,
      columns: () => 80,
      showMatch: () => {},
      onFound: (f) => foundEvents.push({ current: f.current, total: f.total }),
      schedule: () => {},
    })
    search.find('foo')
    search.applySnapshot({
      epoch: 1,
      matches: [
        { start: { line: 0, col: 0 }, end: { line: 0, col: 2 } },
        { start: { line: 1, col: 0 }, end: { line: 1, col: 2 } },
      ],
      truncated: false,
    }, true)
    foundEvents.length = 0
    search.findNext(1)
    expect(foundEvents).toEqual([{ current: 2, total: 2 }])
    search.findNext(1)
    expect(foundEvents).toEqual([{ current: 2, total: 2 }, { current: 1, total: 2 }])
  })

  it('unmount sends focused=false viewport hint before detaching display, and live scroll avoids FetchRows churn', () => {
    const source = new FakeSource()
    const { view, host } = mountedView({}, source)

    // Feed initial 4-row frame at firstActiveLine=0, then scroll by +2 while following live output.
    source.send(frame({
      seq: 1,
      size: { cols: 20, rows: 4 },
      firstActiveLine: 0,
      scrollbackLines: 0,
      fullSync: true,
      rows: [row(0, 'l0'), row(1, 'l1'), row(2, 'l2'), row(3, 'l3')],
    }))
    runFrames()
    const fetchSpy = vi.spyOn(source, 'fetchRows')
    source.send(frame({
      seq: 2,
      size: { cols: 20, rows: 4 },
      firstActiveLine: 2,
      scrollbackLines: 2,
      scrollDelta: 2,
      fullSync: false,
      rows: [row(4, 'l4'), row(5, 'l5')],
    }))
    runFrames()
    expect(fetchSpy).not.toHaveBeenCalled()

    view.setFocused(true)
    const hintsBefore = source.hints.length
    view.unmount()
    const afterHints = source.hints.slice(hintsBefore)
    expect(afterHints.some((h) => h.focused === false)).toBe(true)

    view.dispose()
    host.remove()
  })
})
