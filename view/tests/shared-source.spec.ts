// Several subscribers on one `BrokerSessionSource`: the broker knows one stream, sends each change once and
// is told one size, so the source has to give a late subscriber its screen and settle on one view's hint.
import { describe, expect, it } from 'vitest'
import {
  PUSH_REQ_ID, SubFlags, TerminalView, packRow,
  type BrokerSessionSource, type FrameUpdate, type SessionEvent, type SourceSink, type ViewportHint,
} from '../src/index.ts'
import { installFrames, runFrames } from './_frames.ts'
import { connected, frame as pipeFrame, type Pipe } from './_pipe.ts'
import { RecordingPainter, theme } from './_view.ts'

const textRow = (line: number, text: string) => packRow({ line, runs: [{ colStart: 0, colLen: text.length, text }] })

function sink(onFrame: (frame: FrameUpdate) => void, onEvent?: (event: SessionEvent) => void): SourceSink {
  return { onFrame, onSearchMatches: () => {}, onSearchDelta: () => {}, onEvent }
}

/** The rows a subscriber that applied `frames` in order has on its screen. */
function screenOf(frames: readonly FrameUpdate[]): string[] {
  const rows = new Map<number, string>()
  for (const f of frames) {
    if (f.fullSync) rows.clear()
    for (const r of f.rows) rows.set(r.line, r.text)
    for (const line of rows.keys()) if (line < f.firstActiveLine) rows.delete(line)
  }
  return [...rows].sort(([a], [b]) => a - b).map(([, text]) => text)
}

const push = (pipe: Pipe, source: BrokerSessionSource, parts: Partial<FrameUpdate> & { seq: number }) =>
  pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...pipeFrame(parts.seq), ...parts } })

const acks = (pipe: Pipe) => pipe.sent.flatMap(({ msg }) => (msg.kind === 'frameAck' ? [msg.seq] : []))

describe('a subscriber that joins a source later', () => {
  const palette = { fg: null, bg: 0x010203, cursor: null, palette: [] }

  async function withScreen() {
    const { pipe, client, errors } = await connected()
    const source = await client.attachSession(1)
    const first: FrameUpdate[] = []
    const leave = source.subscribe(sink((f) => first.push(f)))
    push(pipe, source, { seq: 1, palette, rows: [textRow(0, 'a'), textRow(1, 'b'), textRow(2, 'c')] })
    push(pipe, source, { seq: 2, rows: [textRow(1, 'B')] })
    push(pipe, source, { seq: 3, firstActiveLine: 1, scrollbackLines: 1, scrollDelta: 1, rows: [textRow(3, 'd')] })
    return { pipe, client, errors, source, first, leave }
  }

  it('is given the whole screen as one full sync, with its palette and position', async () => {
    const { pipe, source, first } = await withScreen()
    const second: FrameUpdate[] = []
    source.subscribe(sink((f) => second.push(f)))
    expect(second).toHaveLength(1)
    expect(second[0]).toMatchObject({ seq: 3, fullSync: true, scrollDelta: 0, firstActiveLine: 1, scrollbackLines: 1, palette })
    expect(screenOf(second)).toEqual(['B', 'c', 'd'])
    push(pipe, source, { seq: 4, firstActiveLine: 1, scrollbackLines: 1, rows: [textRow(2, 'C')] })
    expect(first).toHaveLength(4)
    expect(screenOf(second)).toEqual(['B', 'C', 'd'])
    expect(screenOf(second)).toEqual(screenOf(first))
  })

  it('is given it when nobody is left, with the frames that came meanwhile', async () => {
    const { pipe, source, leave } = await withScreen()
    leave()
    push(pipe, source, { seq: 4, firstActiveLine: 1, scrollbackLines: 1, rows: [textRow(2, 'C')] })
    const second: FrameUpdate[] = []
    source.subscribe(sink((f) => second.push(f)))
    expect(second.map((f) => [f.seq, f.fullSync])).toEqual([[3, true], [4, false]])
    expect(screenOf(second)).toEqual(['B', 'C', 'd'])
  })

  it('is given the screen of the latest epoch and nothing of the one before', async () => {
    const { pipe, source } = await withScreen()
    push(pipe, source, { seq: 4, epoch: 2, rows: [textRow(0, 'alt')], fullSync: true })
    push(pipe, source, { seq: 5, epoch: 2, rows: [textRow(1, 'more')] })
    const second: FrameUpdate[] = []
    source.subscribe(sink((f) => second.push(f)))
    expect(second.map((f) => f.epoch)).toEqual([2])
    expect(screenOf(second)).toEqual(['alt', 'more'])
  })

  it('is given it before the end when the program has exited, whoever saw it first', async () => {
    const { pipe, source } = await withScreen()
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    const log: string[] = []
    const nested: string[] = []
    source.subscribe(sink((f) => {
      log.push(screenOf([f]).join())
      source.subscribe(sink((g) => nested.push(screenOf([g]).join()), (event) => nested.push(event.kind)))
    }, (event) => log.push(event.kind)))
    expect(log).toEqual(['B,c,d', 'exited'])
    expect(nested).toEqual(['B,c,d', 'exited'])
  })

  it('is given nothing once the source is disposed', async () => {
    const { source } = await withScreen()
    source.dispose()
    const seen: string[] = []
    source.subscribe(sink((f) => seen.push(`frame ${f.seq}`), (event) => seen.push(event.kind)))
    expect(seen).toEqual(['streamClosed'])
  })

  it('leaves the acks to the subscribers that owe them', async () => {
    const { pipe, client } = await connected()
    const source = await client.attachSession(1)
    source.subscribe(sink(() => {}), { manualAck: true })
    push(pipe, source, { seq: 1 })
    source.subscribe(sink(() => {}), { manualAck: true })
    expect(acks(pipe)).toEqual([])
    source.ackFrame(1)
    expect(acks(pipe)).toEqual([1])
    source.subscribe(sink(() => {}), { manualAck: true })
    expect(acks(pipe)).toEqual([1])
    push(pipe, source, { seq: 2 })
    expect(acks(pipe)).toEqual([1])
    source.ackFrame(2)
    expect(acks(pipe)).toEqual([1, 2])
  })

  it('does not stop the others when it throws', async () => {
    const { pipe, source, first, errors } = await withScreen()
    const failure = new Error('bad subscriber')
    source.subscribe(sink(() => { throw failure }), { manualAck: true })
    expect(errors).toEqual([failure])
    push(pipe, source, { seq: 4 })
    expect(first.map((f) => f.seq)).toEqual([1, 2, 3, 4])
    expect(acks(pipe).at(-1)).toBe(4)
  })
})

describe('the viewport hint of views that share a source', () => {
  const hint = (cols: number, parts: Partial<ViewportHint> = {}): ViewportHint => ({
    size: { cols, rows: 24 }, cellPx: { width: 8, height: 16 }, visible: true, focused: false, ...parts,
  })
  const hidden = { visible: false }

  async function shared() {
    const { pipe, client } = await connected()
    const source = await client.attachSession(1, { flags: SubFlags.VIEW })
    source.subscribe(sink(() => {}))
    push(pipe, source, { seq: 1 })
    const hints = () => pipe.sent.flatMap(({ msg }) => (msg.kind === 'viewportHint' ? [msg.hint] : []))
    const credit = () => pipe.sent.flatMap(({ msg }) => (msg.kind === 'frameAck' ? [msg.credit.maxFrames] : [])).at(-1)
    return { source, hints, credit, a: Symbol('a'), b: Symbol('b') }
  }

  it('goes back to the view that stays when the latest one hides, and frames keep coming', async () => {
    const { source, hints, credit, a, b } = await shared()
    source.sendViewportHint(hint(80), a)
    source.sendViewportHint(hint(100), b)
    source.sendViewportHint(hint(100, hidden), b)
    expect(hints().map((h) => [h.size.cols, h.visible])).toEqual([[80, true], [100, true], [80, true]])
    expect(credit()).toBeGreaterThan(0)
    source.sendViewportHint(hint(80, hidden), a)
    expect(hints().at(-1)).toEqual(hint(80, hidden))
    expect(credit()).toBe(0)
    source.sendViewportHint(hint(90), a)
    expect(hints().at(-1)).toEqual(hint(90))
    expect(credit()).toBeGreaterThan(0)
  })

  it('stays with the visible view when another hides, without saying so twice', async () => {
    const { source, hints, a, b } = await shared()
    source.sendViewportHint(hint(80), a)
    source.sendViewportHint(hint(100), b)
    source.sendViewportHint(hint(80, hidden), a)
    source.sendViewportHint(hint(60, hidden), a)
    expect(hints().map((h) => h.size.cols)).toEqual([80, 100])
  })

  it('is the focused view\'s, whichever spoke last', async () => {
    const { source, hints, a, b } = await shared()
    source.sendViewportHint(hint(80, { focused: true }), a)
    source.sendViewportHint(hint(100), b)
    expect(hints().at(-1)!.size.cols).toBe(80)
    source.sendViewportHint(hint(80), a)
    source.sendViewportHint(hint(100, { focused: true }), b)
    expect(hints().at(-1)!.size.cols).toBe(100)
  })
})

describe('views mounted on one source', () => {
  /** A place on the page `cols` by 10 cells large */
  function place(cols: number): HTMLElement {
    const host = document.createElement('div')
    Object.defineProperty(host, 'clientWidth', { value: cols * 10 })
    Object.defineProperty(host, 'clientHeight', { value: 200 })
    document.body.appendChild(host)
    return host
  }

  async function twoViews() {
    installFrames()
    const { pipe, client } = await connected()
    const source = await client.attachSession(1, { flags: SubFlags.VIEW })
    const made = [80, 40].map((cols) => {
      const painter = new RecordingPainter()
      const view = new TerminalView(source, { font: { family: 'monospace', size: 14 }, theme, painter: () => painter })
      const host = place(cols)
      view.mount(host)
      return { view, painter, host }
    })
    const hints = () => pipe.sent.flatMap(({ msg }) => (msg.kind === 'viewportHint' ? [msg.hint] : []))
    const told = () => { const last = hints().at(-1)!; return [last.size.cols, last.visible] }
    const credit = () => pipe.sent.flatMap(({ msg }) => (msg.kind === 'frameAck' ? [msg.credit.maxFrames] : [])).at(-1)
    push(pipe, source, { seq: 1, fullSync: true, rows: [textRow(0, 'one')] })
    runFrames()
    return { pipe, source, first: made[0]!, second: made[1]!, told, hints, credit }
  }

  it('give up their say in the size when they leave the page and take it back when they return', async () => {
    const { pipe, source, first, second, told, credit } = await twoViews()
    expect(told()).toEqual([40, true])
    second.view.unmount()
    expect(told()).toEqual([80, true])
    expect(credit()).toBeGreaterThan(0)

    first.view.unmount()
    expect(told()).toEqual([80, false])
    expect(credit()).toBe(0)

    second.view.mount(second.host)
    expect(told()).toEqual([40, true])
    expect(credit()).toBeGreaterThan(0)
    push(pipe, source, { seq: 2, rows: [textRow(1, 'two')] })
    runFrames()
    expect(second.painter.scenes.at(-1)!.rows.slice(0, 2).map((r) => r?.glyphs[0]?.text)).toEqual(['one', 'two'])
    first.view.dispose()
    second.view.dispose()
  })

  it('leave the size alone when one that is not deciding it goes', async () => {
    const { first, second, told, hints } = await twoViews()
    const before = hints().length
    first.view.dispose()
    expect(hints()).toHaveLength(before)
    second.view.dispose()
    expect(told()).toEqual([40, false])
  })
})
