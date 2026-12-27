// A view's match list agrees with the broker's SearchWatch: it applies exactly the pushes of the watch it
// installed, in wire order, and resyncs whenever it may have missed some (an epoch reset, a remount).
import { beforeEach, describe, expect, it } from 'vitest'
import {
  CONTROL_STREAM_ID, FIN_FRAME, FrameDecoder, PROTOCOL_VERSION, PUSH_REQ_ID, SubFlags, TerminalClient, TerminalView,
  decodeClientMsg, encodeBrokerFrame, packRow, type BrokerMsg, type ByteStream, type CellSpan, type ClientMsg,
  type FrameUpdate, type RawOutputEvent, type ViewOptions,
} from '../src/index.ts'
import { MAX_SEARCH_MATCHES } from '../src/wire/constants.ts'
import { installFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { RecordingPainter, mountedView, settled, theme } from './_view.ts'

beforeEach(() => installFrames())

const span = (line: number, col: number, len: number): CellSpan => ({ start: { line, col }, end: { line, col: col + len - 1 } })

function brokerFrame(seq: number): FrameUpdate {
  return {
    seq, epoch: 1, size: { cols: 20, rows: 4 }, firstActiveLine: 0, scrollbackLines: 0, scrollDelta: 0,
    cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: false },
    modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
    palette: null, imagesGen: 0, fullSync: true,
    rows: [packRow({ line: 0, runs: [{ colStart: 0, colLen: 13, text: 'needle needle' }] })],
  }
}

/**
 * A real `TerminalClient` + `BrokerSessionSource` + `TerminalView` over a broker that answers `SetSearch`
 * with what `answer` returns: the frames it writes, each one socket read.
 */
async function viewOverBroker(
  answer: (streamId: number, reqId: number, query: string) => Uint8Array[],
  options: Partial<ViewOptions> = {},
  mount = true,
  initialFrame = true,
  holdCommands = false,
  onRawOutput?: (event: RawOutputEvent) => void,
) {
  const decoder = new FrameDecoder()
  const handlers = new Set<(chunk: Uint8Array) => void>()
  const push = (bytes: Uint8Array) => { for (const cb of [...handlers]) cb(bytes) }
  const send = (streamId: number, reqId: number, msg: BrokerMsg) => push(encodeBrokerFrame(streamId, reqId, msg))
  const onClient = (streamId: number, reqId: number, msg: ClientMsg) => {
    if (msg.kind === 'hello') {
      send(streamId, reqId, { kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, authRequired: false, serverNonce: new Uint8Array(32), wordDelimiters: ' ', capabilities: 1 })
    } else if (msg.kind === 'attach') {
      send(CONTROL_STREAM_ID, reqId, { kind: 'attached', session: msg.session, streamId: msg.streamId, epoch: 1, size: { cols: 20, rows: 4 }, firstActiveLine: 0, scrollbackLines: 0, foreground: null, statuses: [] })
    } else if (msg.kind === 'commands') {
      if (!holdCommands) send(streamId, reqId, { kind: 'commandsReply', commands: [] })
    } else if (msg.kind === 'images') {
      send(streamId, reqId, { kind: 'imagesReply', imagesGen: 0, placements: [] })
    } else if (msg.kind === 'key' || msg.kind === 'text' || msg.kind === 'paste') {
      // A synchronous transport can deliver an event before the input call returns.
      send(streamId, PUSH_REQ_ID, { kind: 'title', title: msg.kind })
      if (msg.kind === 'paste') send(streamId, reqId, { kind: 'pasted', outcome: 'pasted' })
    } else if (msg.kind === 'setSearch') {
      for (const read of answer(streamId, reqId, msg.query)) push(read)
    }
  }
  const stream: ByteStream = {
    write: (bytes) => {
      for (const f of decoder.push(bytes)) {
        if (f.kind !== 'fin') onClient(f.header.streamId, f.header.reqId, decodeClientMsg(f.header.msgType, f.payload))
      }
    },
    onData: (cb) => { handlers.add(cb); return () => handlers.delete(cb) },
    onClose: () => () => {},
    close: () => {},
  }
  const client = await TerminalClient.connect(stream, {})
  const flags = SubFlags.VIEW | SubFlags.EVENTS | (onRawOutput ? SubFlags.RAW_OUTPUT : 0)
  const source = await client.attachSession(1, { flags, onRawOutput })
  const totals: number[] = []
  const view = new TerminalView(source, {
    font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(), mac: true,
    onFound: (found) => totals.push(found.total),
    ...options,
  })
  const host = document.createElement('div')
  document.body.appendChild(host)
  if (mount) view.mount(host)
  if (initialFrame) send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: brokerFrame(1) })
  return { view, totals, host, source, send, push }
}

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) { out.set(p, at); at += p.length }
  return out
}

describe('search: the pushes of the installed watch, in wire order', () => {
  it('shows the entire current match when neighboring matches overlap it', async () => {
    const normal = 0x111111
    const current = 0x333333
    const { source, view, painted } = mountedView({
      theme: { ...theme, matchBackground: normal, currentMatchBackground: current },
    })
    source.send(frame({ seq: 1, rows: [row(0, 'aaaa')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 2), span(0, 1, 2), span(0, 2, 2)], truncated: false }
    const colors = () => {
      const cells = Array<number>(4)
      for (const run of painted().rows[0]!.backgrounds) cells.fill(run.color, run.column, run.column + run.cells)
      return cells
    }
    expect(await view.find('aa')).toBe(3)
    expect(colors()).toEqual([normal, normal, current, current])
    view.findNext()
    expect(colors()).toEqual([normal, current, current, normal])
    view.findNext()
    expect(colors()).toEqual([current, current, normal, normal])
  })

  it('starts at the newest of more matches than are sent, from a result that lists the oldest first', async () => {
    const current = 0x333333
    const { source, view, painted } = mountedView({ theme: { ...theme, currentMatchBackground: current } })
    const last = MAX_SEARCH_MATCHES
    source.send(frame({ seq: 1, firstActiveLine: last - 1, scrollbackLines: last - 1, rows: [row(last - 1, 'aa'), row(last, 'aa')] }))
    const matches = Array.from({ length: MAX_SEARCH_MATCHES }, (_, i) => span(i + 1, 0, 2))
    source.searchResult = { epoch: 1, matches, truncated: true }
    const isCurrent = () => painted().rows.slice(0, 2).map((r) => r!.backgrounds.some((run) => run.color === current))
    expect(await view.find('aa')).toBe(MAX_SEARCH_MATCHES)
    expect(view.found).toEqual({ current: 1, total: MAX_SEARCH_MATCHES, more: true })
    expect(isCurrent()).toEqual([false, true])
    view.findNext()
    expect(isCurrent()).toEqual([true, false])
  })

  for (const together of [false, true]) {
    it(`applies a SearchDelta that follows the SetSearch reply${together ? ' in the same socket read' : ''}`, async () => {
      const { view } = await viewOverBroker((streamId, reqId) => {
        const reply = encodeBrokerFrame(streamId, reqId, { kind: 'searchMatches', epoch: 1, matches: [], truncated: false })
        const delta = encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 6)], truncated: false })
        return together ? [concat(reply, delta)] : [reply, delta]
      })
      await view.find('needle')
      await settled()
      expect(view.found.total).toBe(1)
      view.dispose()
    })
  }

  it('ignores pushes of the watch being replaced that arrive before the reply', async () => {
    const { view, totals } = await viewOverBroker((streamId, reqId) => [concat(
      encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 6), span(0, 7, 6)], truncated: false }),
      encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 3), span(1, 0, 3), span(2, 0, 3)], truncated: false }),
      encodeBrokerFrame(streamId, reqId, { kind: 'searchMatches', epoch: 1, matches: [], truncated: false }),
      encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 7, 6)], truncated: false }),
    )])
    await view.find('needle')
    await settled()
    expect(view.found.total).toBe(1)
    expect(totals).toEqual([1])
    view.dispose()
  })

  it('applies only the reply of the latest of two overlapping requests, and the pushes after it', async () => {
    let first = 0
    const { view, totals } = await viewOverBroker((streamId, reqId, query) => {
      if (query === 'nee') {
        first = reqId
        return []
      }
      return [concat(
        encodeBrokerFrame(streamId, first, { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 3), span(0, 7, 3), span(1, 0, 3)], truncated: false }),
        encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 2, toLine: 3, added: [span(2, 0, 3)], truncated: false }),
        encodeBrokerFrame(streamId, reqId, { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false }),
        encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 1, toLine: 2, added: [span(1, 0, 6)], truncated: false }),
      )]
    })
    const stale = view.find('nee')
    await view.find('needle')
    await stale
    await settled()
    expect(view.found.total).toBe(2)
    // The superseded reply (3 matches) and its push never reached the list.
    expect(totals.length).toBeGreaterThan(0)
    expect(totals.every((total) => total <= 2)).toBe(true)
    view.dispose()
  })
})

describe('search: replies the view applies itself', () => {
  it('applies the reply of a source that does not deliver it to the sink', async () => {
    const source = new FakeSource()
    source.setSearch = async (query, caseSensitive) => {
      source.searches.push({ query, caseSensitive })
      return { epoch: 1, matches: [span(0, 0, 6)], truncated: false }
    }
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    expect(await view.find('needle')).toBe(1)
    expect(view.found).toEqual({ current: 1, total: 1, more: false })
  })

  it('drops the previous needle\'s matches when the reply is for an epoch the view has not drawn yet', async () => {
    const source = new FakeSource()
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 1)], truncated: false }
    await view.find('n')
    expect(view.found.total).toBe(1)

    source.epoch = 2
    source.searchResult = { epoch: 2, matches: [span(0, 0, 6), span(1, 0, 6)], truncated: false }
    expect(await view.find('needle')).toBe(0)
    expect(view.found.total).toBe(0)
    source.send(frame({ seq: 2, epoch: 2, fullSync: true, rows: [row(0, 'needle'), row(1, 'needle')] }))
    await settled()
    expect(view.found.total).toBe(2)
  })
})

describe('search: resync when pushes may have been missed', () => {
  it('pauses a search started by a synchronous epoch reset during the final frame ack', async () => {
    const totals: number[] = []
    const { view, host, source } = mountedView({ onFound: (found) => totals.push(found.total) })
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    source.setSearch = async () => ({ epoch: source.epoch, matches: [span(0, 0, 6)], truncated: false })
    await view.find('needle')
    source.ackFrame = (seq) => {
      if (seq === 1) source.send(frame({ seq: 2, epoch: 2, fullSync: true, rows: [row(0, 'needle')] }))
    }
    view.unmount()
    expect(view.store.epoch).toBe(2)
    const before = [...totals]
    await settled()
    expect(totals).toEqual(before)
    expect(view.found.total).toBe(0)
    view.mount(host)
    await settled()
    expect(totals).toEqual([...before, 1])
  })

  it('does not reveal a delayed reply after unmount and resyncs in place on remount', async () => {
    const totals: number[] = []
    const { view, host, source } = mountedView({ onFound: (found) => totals.push(found.total) })
    source.send(frame({ firstActiveLine: 10, scrollbackLines: 10, rows: [row(10, 'live')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 6)], truncated: false }
    const setSearch = source.setSearch.bind(source)
    source.setSearch = async (...args) => {
      await Promise.resolve()
      return setSearch(...args)
    }
    const pending = view.find('needle')
    view.unmount()
    await pending
    expect(totals).toEqual([])
    expect(view.viewport.following).toBe(true)
    view.mount(host)
    await settled()
    expect(totals).toEqual([1])
    expect(view.viewport.following).toBe(true)
  })

  it('lets a new detached search supersede a reply waiting for remount', async () => {
    const totals: number[] = []
    const { view, source, host } = mountedView({ onFound: (found) => totals.push(found.total) })
    source.send(frame({ rows: [row(0, 'needle needle')] }))
    source.setSearch = async (query) => ({
      epoch: 1, truncated: false,
      matches: query === 'needle' ? [span(0, 0, 6), span(0, 7, 6)] : [span(0, 0, 13)],
    })
    const pending = view.find('needle')
    source.pushEvent({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    view.unmount()
    await pending
    expect(totals).toEqual([])
    expect(await view.find('needle needle')).toBe(1)
    expect(totals).toEqual([1])
    view.mount(host)
    expect(view.found.total).toBe(1)
    expect(totals).toEqual([1])
  })

  it('does not reveal a fallback snapshot after its onFound callback disposes the view', async () => {
    const { view, source } = mountedView({ onFound: () => view.dispose() })
    source.send(frame({ firstActiveLine: 10, scrollbackLines: 10, rows: [row(10, 'live')] }))
    source.setSearch = async () => ({ epoch: 1, matches: [span(0, 0, 6)], truncated: false })
    await view.find('needle')
    expect(view.viewport.following).toBe(true)
  })

  it.each(['live', 'ended', 'ended on subscribe'])('reports a rejected search once on remount without reinstalling it (%s)', async (session) => {
    const totals: number[] = []
    const { view, host, source } = mountedView({ onFound: (found) => totals.push(found.total) })
    source.send(frame({ rows: [row(0, 'needle')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 6)], truncated: false }
    await view.find('needle')
    const setSearch = source.setSearch.bind(source)
    const queries: string[] = []
    source.setSearch = async (query, matchCase) => {
      queries.push(query)
      if (query) throw new Error('search rejected')
      return setSearch(query, matchCase)
    }
    const pending = view.find('invalid')
    const exit = () => source.pushEvent({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    if (session === 'ended') exit()
    view.unmount()
    await pending
    expect(totals).toEqual([1])
    if (session === 'ended on subscribe') {
      const subscribe = source.subscribe.bind(source)
      source.subscribe = (...args) => {
        const unsubscribe = subscribe(...args)
        exit()
        return unsubscribe
      }
    }
    view.mount(host)
    await settled()
    view.unmount()
    view.mount(host)
    expect(queries).toEqual(['invalid', ''])
    expect(totals).toEqual([1, 0])
  })

  it('recovers matches for a new epoch whose push arrived before the epoch\'s frame', async () => {
    const source = new FakeSource()
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 6)], truncated: false }
    await view.find('needle')
    expect(view.found.total).toBe(1)

    // The broker's epoch moves; its search flush outruns the frame (frames are held for credit).
    source.pushSearchMatches({ epoch: 2, matches: [span(0, 0, 6), span(1, 0, 6)], truncated: false })
    source.searchResult = { epoch: 2, matches: [span(0, 0, 6), span(1, 0, 6)], truncated: false }
    const asked = source.searches.length
    source.send(frame({ seq: 2, epoch: 2, fullSync: true, rows: [row(0, 'needle'), row(1, 'needle')] }))
    await settled()

    expect(source.searches.slice(asked)).toEqual([{ query: 'needle', caseSensitive: false }])
    expect(view.found.total).toBe(2)
  })

  it('drops what a remount would keep stale and resyncs the SearchWatch', async () => {
    const source = new FakeSource()
    const { view, host } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'needle')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 6)], truncated: false }
    await view.find('needle')
    expect(view.found.total).toBe(1)

    view.unmount()
    // Line 0 stops matching while no sink is subscribed: the broker's removal reaches nobody.
    source.pushSearchDelta({ epoch: 1, fromLine: 0, toLine: 1, added: [], truncated: false })
    source.searchResult = { epoch: 1, matches: [], truncated: false }
    const asked = source.searches.length
    view.mount(host)
    source.send(frame({ seq: 2, epoch: 1, rows: [row(0, 'other!')] }))
    await settled()

    expect(source.searches.slice(asked)).toEqual([{ query: 'needle', caseSensitive: false }])
    expect(view.found.total).toBe(0)
  })

  it('does not resync without an active needle, and does not move the viewport to a match on resync', async () => {
    const source = new FakeSource()
    const { view, host } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, size: { cols: 20, rows: 2 }, firstActiveLine: 10, scrollbackLines: 10, rows: [row(10, 'x'), row(11, 'y')] }))
    view.unmount()
    view.mount(host)
    source.send(frame({ seq: 2, epoch: 2, size: { cols: 20, rows: 2 }, firstActiveLine: 10, scrollbackLines: 10, fullSync: true, rows: [row(10, 'x'), row(11, 'y')] }))
    await settled()
    expect(source.searches).toEqual([])

    source.searchResult = { epoch: 2, matches: [span(10, 0, 1)], truncated: false }
    await view.find('x')
    expect(view.viewport.following).toBe(true)
    view.scrollBy(-5)
    const top = view.viewport.top
    source.searchResult = { epoch: 3, matches: [span(0, 0, 1), span(10, 0, 1)], truncated: false }
    source.send(frame({ seq: 3, epoch: 3, size: { cols: 20, rows: 2 }, firstActiveLine: 10, scrollbackLines: 10, fullSync: true, rows: [row(10, 'x'), row(11, 'y')] }))
    await settled()
    expect(view.found.total).toBe(2)
    expect(view.viewport.top).toBe(top)
  })

  it('clears needle and tears down prior broker watch when setSearch rejects (Audit-16)', async () => {
    const source = new FakeSource()
    const { view, host } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'foo')] }))
    source.searchResult = { epoch: 1, matches: [span(0, 0, 3)], truncated: false }
    await view.find('foo')
    expect(view.found.total).toBe(1)

    // Subsequent setSearch rejects (e.g. needle > MAX_SEARCH_NEEDLE_BYTES or BrokerError).
    const origSetSearch = source.setSearch.bind(source)
    const tearDownQueries: string[] = []
    source.setSearch = async (query, caseSensitive) => {
      if (query.length > 4096) throw new Error('needle too long')
      tearDownQueries.push(query)
      return origSetSearch(query, caseSensitive)
    }

    const count = await view.find('x'.repeat(5000))
    expect(count).toBe(0)
    expect(view.found.total).toBe(0)
    // Prior broker watch must have been explicitly cleared with empty query.
    expect(tearDownQueries).toContain('')

    // Any stale SearchDelta from the old watch must be ignored (state is idle).
    source.pushSearchDelta({ epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 3)], truncated: false })
    expect(view.found.total).toBe(0)

    // Remounting must NOT re-send the rejected 5000-byte needle.
    const beforeRemount = source.searches.length
    view.unmount()
    view.mount(host)
    await settled()
    expect(source.searches.length).toBe(beforeRemount)
  })

  it('merges in-flight fetchCommands() snapshot with live commandStarted/commandFinished pushes (Audit-16)', async () => {
    const source = new FakeSource()
    let resolveCommands!: (cmds: readonly import('../src/source.ts').CommandRecord[]) => void
    source.commands = () =>
      new Promise((resolve) => {
        resolveCommands = resolve
      })

    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, '$ ls'), row(1, '$ pwd')] }))

    const mkCmd = (id: number, command: string, running: boolean): import('../src/source.ts').CommandRecord => ({
      id,
      promptLine: id - 1,
      outputLine: id - 1,
      endLine: running ? null : id - 1,
      command,
      cwd: null,
      outcome: running ? { kind: 'running' } : { kind: 'exited', code: 0 },
      startedMs: id * 10,
      finishedMs: running ? null : id * 10 + 1,
    })

    // While `source.commands()` is still in flight, live pushes arrive: c2 finishes and c3 starts.
    source.pushEvent({ kind: 'commandFinished', record: mkCmd(2, 'pwd', false) })
    source.pushEvent({ kind: 'commandStarted', record: mkCmd(3, 'sleep 1', true) })

    // Now the historical snapshot [c1, c2(running)] arrives late: must merge to [c1, c2(finished), c3(running)]!
    resolveCommands([mkCmd(1, 'ls', false), mkCmd(2, 'pwd', true)])
    await settled()

    expect(view.commands.map((c) => [c.id, c.outcome.kind])).toEqual([
      [1, 'exited'],
      [2, 'exited'],
      [3, 'running'],
    ])
  })

  it('preserves wrapped non-monotonic command IDs and does not resurrect stale pre-unmount commands (Audit-16)', async () => {
    const source = new FakeSource()
    let resolveCommands!: (cmds: readonly import('../src/source.ts').CommandRecord[]) => void
    source.commands = () =>
      new Promise((resolve) => {
        resolveCommands = resolve
      })

    const { view, host } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, '$ a')] }))

    const mkCmd = (id: number, running: boolean): import('../src/source.ts').CommandRecord => ({
      id,
      promptLine: 0,
      outputLine: 0,
      endLine: running ? null : 0,
      command: `cmd-${id}`,
      cwd: null,
      outcome: running ? { kind: 'running' } : { kind: 'exited', code: 0 },
      startedMs: 1,
      finishedMs: running ? null : 2,
    })

    // Wrapped ID `1` arrives live while snapshot `[MAX_SAFE_INTEGER, 2]` is in flight:
    // chronological order `[MAX_SAFE_INTEGER, 2, 1]` must be preserved without dropping `1`!
    source.pushEvent({ kind: 'commandStarted', record: mkCmd(1, true) })
    resolveCommands([mkCmd(Number.MAX_SAFE_INTEGER, false), mkCmd(2, false)])
    await settled()
    expect(view.commands.map((c) => c.id)).toEqual([Number.MAX_SAFE_INTEGER, 2, 1])

    // Unmount and remount when broker returns empty `[]`: must NOT resurrect stale pre-unmount commands!
    view.unmount()
    view.mount(host)
    resolveCommands([])
    await settled()
    expect(view.commands).toEqual([])

    // Rejected `source.commands()` must cancel pendingLive tracking cleanly so later fetches do not
    // replay stale pre-rejection pushes on top of a new snapshot.
    source.commands = () => Promise.reject(new Error('transient commands error'))
    view.unmount()
    view.mount(host)
    await settled()
    source.pushEvent({ kind: 'commandStarted', record: mkCmd(99, true) })
    source.commands = () => Promise.resolve([])
    view.unmount()
    view.mount(host)
    await settled()
    expect(view.commands).toEqual([])
  })

  it('tears down in-flight broker watch on overlapping rejected find() and ignores stale syncing deltas (Audit-16)', async () => {
    const source = new FakeSource()
    const { view } = mountedView({}, source)
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'foo bar')] }))

    let resolveBar!: (snap: import('../src/source.ts').SearchSnapshot) => void
    const calls: string[] = []
    source.setSearch = (query) => {
      calls.push(query)
      if (query === 'bar') {
        return new Promise((resolve) => {
          resolveBar = resolve
        })
      }
      if (query.length > 4096) return Promise.reject(new Error('too long'))
      return Promise.resolve({ epoch: 1, matches: [], truncated: false })
    }

    // Start `find('bar')` from idle (in flight on wire); while syncing, a stale delta arrives and must be ignored.
    const pBar = view.find('bar')
    source.pushSearchDelta({ epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 3)], truncated: false })
    expect(view.found.total).toBe(0)

    // Before `bar` resolves, an oversized `find` fails client-side: must send teardown `setSearch('', false)`.
    const count = await view.find('x'.repeat(5000))
    expect(count).toBe(0)
    expect(calls).toContain('')

    // Even after the superseded `bar` reply resolves, view stays idle and ignores subsequent pushes.
    resolveBar({ epoch: 1, matches: [span(0, 4, 7)], truncated: false })
    await pBar
    expect(view.found.total).toBe(0)
    source.pushSearchDelta({ epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 4, 7)], truncated: false })
    expect(view.found.total).toBe(0)
  })

  it('orders wire teardown before onFound callbacks and drops unsolicited syncing snapshots (PR #150 H6/M6)', async () => {
    const source = new FakeSource()
    const calls: string[] = []
    let triggerReentrant = false
    let reentrantPromise: Promise<number> | null = null
    let viewRef!: ReturnType<typeof mountedView>['view']
    const { view } = mountedView(
      {
        onFound: (found) => {
          if (triggerReentrant && found.total === 0) {
            triggerReentrant = false
            reentrantPromise = viewRef.find('bar')
          }
        },
      },
      source,
    )
    viewRef = view
    source.send(frame({ seq: 1, epoch: 1, rows: [row(0, 'foo bar')] }))

    source.setSearch = (query) => {
      calls.push(query)
      if (query.length > 4096) return Promise.reject(new Error('too long'))
      if (query === 'foo') return Promise.resolve({ epoch: 1, matches: [span(0, 0, 3)], truncated: false })
      if (query === 'bar') return Promise.resolve({ epoch: 1, matches: [span(0, 4, 7)], truncated: false })
      return Promise.resolve({ epoch: 1, matches: [], truncated: false })
    }

    await view.find('foo')
    expect(view.found.total).toBe(1)

    // H6: Re-entrant `find('bar')` from `onFound` during rejected-search teardown must serialize
    // AFTER `setSearch('', false)` on the wire (never clobbered by a trailing `''`).
    calls.length = 0
    triggerReentrant = true
    await view.find('x'.repeat(5000))
    await reentrantPromise
    expect(calls).toEqual(['x'.repeat(5000), '', 'bar'])
    expect(view.found.total).toBe(1)

    // M6: Unsolicited `SearchMatches` push during `'syncing'` (without `isReply: true`) must be
    // dropped and must NOT disarm `applyDelta`'s syncing guard.
    let resolveBaz!: (snap: import('../src/source.ts').SearchSnapshot) => void
    source.setSearch = () =>
      new Promise((resolve) => {
        resolveBaz = resolve
      })
    const pBaz = view.find('baz')
    source.pushSearchMatches({ epoch: 1, matches: [span(0, 0, 3)], truncated: false })
    source.pushSearchDelta({ epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 3)], truncated: false })
    expect(view.found.total).toBe(1) // untouched while syncing
    resolveBaz({ epoch: 1, matches: [span(0, 4, 7)], truncated: false })
    await pBaz
    expect(view.found.total).toBe(1)
  })

  it('supersedes pre-snapshot epoch/evicted commands via wire-ordered onCommandsSnapshot (PR #150 H5/M4)', async () => {
    const source = new FakeSource()
    const sinkBox: { current: import('../src/source.ts').SourceSink | null } = { current: null }
    const origSub = source.subscribe.bind(source)
    source.subscribe = (sink, opts) => {
      sinkBox.current = sink
      return origSub(sink, opts)
    }

    const mkCmd = (
      id: number,
      lines: [number | null, number | null, number | null],
    ): import('../src/source.ts').CommandRecord => ({
      id,
      promptLine: lines[0],
      outputLine: lines[1],
      endLine: lines[2],
      command: `cmd-${id}`,
      cwd: null,
      outcome: { kind: 'exited', code: 0 },
      startedMs: id,
      finishedMs: id + 1,
    })

    let resolveCmds!: (cmds: readonly import('../src/source.ts').CommandRecord[]) => void
    source.commands = () =>
      new Promise((resolve) => {
        resolveCmds = resolve
      })

    const { view } = mountedView({}, source)
    // Epoch 2 frame triggers fetchCommands(). Delayed pre-epoch CommandFinished(5) and evicted
    // burst CommandFinished(257) arrive BEFORE the same-lane FIFO CommandsReply.
    source.send(frame({ seq: 1, epoch: 2, rows: [row(0, '$ ')] }))
    source.pushEvent({ kind: 'commandFinished', record: mkCmd(5, [10, 11, 20]) })
    source.pushEvent({ kind: 'commandFinished', record: mkCmd(257, [1, 1, 2]) })

    // Wire-ordered CommandsReply arrives synchronously on the sink, followed in the same read by
    // post-snapshot command 514.
    const snapshot = [mkCmd(5, [null, null, null]), mkCmd(258, [0, 0, 0])]
    sinkBox.current?.onCommandsSnapshot?.(snapshot)
    source.pushEvent({ kind: 'commandStarted', record: { ...mkCmd(514, [0, null, null]), outcome: { kind: 'running' }, finishedMs: null } })
    resolveCmds(snapshot)
    await settled()

    // Authoritative epoch-2 null lines preserved, evicted 257 gone, post-snapshot 514 kept!
    expect(view.commands.map((c) => [c.id, c.promptLine])).toEqual([
      [5, null],
      [258, 0],
      [514, 0],
    ])
  })
})

describe('the last screen before exit', () => {
  const exit = { kind: 'exited', exitCode: 0, signal: null, survivors: [] } as const
  const initial = { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false } as const
  const record = {
    id: 1, command: 'echo hi', cwd: null, promptLine: 0, outputLine: 1, startedMs: 1,
    endLine: 1, finishedMs: 2, outcome: { kind: 'exited', code: 0 },
  } as const

  function answerFirstSearch() {
    let replied = false
    return (id: number, req: number) => {
      if (replied) return []
      replied = true
      return [encodeBrokerFrame(id, req, initial)]
    }
  }

  it.each(['mounted', 'hidden', 'remount', 'late', 'unsettled'])(
    'keeps the final watch without revealing it when the epoch changes (%s)',
    async (mode) => {
      for (const frameFirst of [true, false]) {
        let countAtExit: number | undefined
        const { view, host, totals, source, send } = await viewOverBroker(answerFirstSearch(), {
          onEnded: () => { countAtExit = view.found.total },
        })
        try {
          if (mode === 'hidden') view.setVisible(false)
          const pending = view.find('needle', { matchCase: true })
          if (mode !== 'unsettled') await pending
          if (mode === 'late' || mode === 'remount') view.unmount()
          const screen = () => send(source.streamId, PUSH_REQ_ID, {
            kind: 'frame',
            frame: { ...brokerFrame(2), epoch: 2, firstActiveLine: 10, scrollbackLines: 10, rows: [row(10, 'live')] },
          })
          if (frameFirst) screen()
          send(source.streamId, PUSH_REQ_ID, {
            ...initial, epoch: 2, matches: [span(1, 0, 6), span(2, 0, 6)],
          })
          if (!frameFirst) screen()
          if (mode === 'remount') view.mount(host)
          // A renewal has no reply when the broker is already closing. Its watch still
          // owns the last patch, which removes one of the matches in history.
          send(source.streamId, PUSH_REQ_ID, {
            kind: 'searchDelta', epoch: 2, fromLine: 2, toLine: 3, added: [], truncated: false,
          })
          send(source.streamId, PUSH_REQ_ID, exit)
          if (mode === 'late') view.mount(host)
          await pending
          await settled()
          expect(view.store.epoch).toBe(2)
          expect(countAtExit).toBe(1)
          expect(view.found.total).toBe(1)
          expect(view.viewport.following).toBe(true)
          view.unmount()
          view.mount(host)
          expect(totals).toEqual([1, 0, 1])
        } finally {
          view.dispose()
        }
      }
    },
  )

  it('keeps the last accepted watch when another remount overlaps a pending renewal', async () => {
    let countAtExit: number | undefined
    const requests: number[] = []
    const { view, host, totals, source, send } = await viewOverBroker((id, req) => {
      requests.push(req)
      return requests.length === 1 ? [encodeBrokerFrame(id, req, initial)] : []
    }, { onEnded: () => { countAtExit = view.found.total } })
    try {
      await view.find('needle')
      for (let i = 0; i < 2; i++) {
        view.unmount()
        view.mount(host)
      }
      send(source.streamId, requests[1]!, { ...initial, matches: [span(0, 0, 6), span(1, 0, 6)] })
      send(source.streamId, PUSH_REQ_ID, exit)
      await settled()
      expect([countAtExit, view.found.total]).toEqual([2, 2])
      expect(totals).toEqual([1, 2])
    } finally {
      view.dispose()
    }
  })

  it.each(['initial', 'renewal'])('restores a detached %s reply before onEnded in the same turn', async (kind) => {
    let countAtExit: number | undefined
    const requests: number[] = []
    const { view, host, totals, source, send } = await viewOverBroker((id, req) => {
      requests.push(req)
      return requests.length === 1 ? [encodeBrokerFrame(id, req, initial)] : []
    }, { onEnded: () => { countAtExit = view.found.total } }, kind === 'renewal')
    try {
      const pending = view.find('needle')
      if (kind === 'renewal') {
        await pending
        view.unmount()
        view.mount(host)
        view.unmount()
        send(source.streamId, requests[1]!, { ...initial, matches: [span(0, 0, 6), span(1, 0, 6)] })
      }
      // No microtask between the detached reply, remount and exit.
      view.mount(host)
      send(source.streamId, PUSH_REQ_ID, exit)
      const expected = kind === 'renewal' ? 2 : 1
      await pending
      await settled()
      expect([countAtExit, view.found.total]).toEqual([expected, expected])
      expect(totals).toEqual(kind === 'renewal' ? [1, 2] : [1])
    } finally {
      view.dispose()
    }
  })

  it('retains the watch when mounting between its reply and promise settlement', async () => {
    const { view, host, totals, source, send } = await viewOverBroker(answerFirstSearch(), {}, false)
    try {
      const pending = view.find('needle')
      view.mount(host)
      send(source.streamId, PUSH_REQ_ID, { ...initial, epoch: 2 })
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      send(source.streamId, PUSH_REQ_ID, exit)
      await pending
      await settled()
      expect(view.found.total).toBe(1)
      expect(totals).toEqual([1])
    } finally {
      view.dispose()
    }
  })

  it.each([['ordinary', false], ['ordinary', true], ['raw', false], ['raw', true]] as const)(
    'keeps a retiring %s watch when NoSuchStream overtakes the last search pushes (settled %s)',
    async (kind, settleFirst) => {
      const requests: string[] = []
      const atExit: number[] = []
      const tail: string[] = []
      const consume = kind === 'raw' ? (event: RawOutputEvent) => tail.push(event.kind) : undefined
      const { view, host, totals, source, send } = await viewOverBroker((id, req, query) => {
        requests.push(query)
        return [encodeBrokerFrame(id, req, requests.length === 1
          ? initial
          : { kind: 'error', code: 'noSuchStream', message: 'stream retired' })]
      }, { onEnded: () => atExit.push(view.found.total) }, true, true, false, consume)
      try {
        await view.find('needle')
        // The final frame triggers renewal. The broker has retired the stream and
        // its control error can pass the search updates queued behind row replies.
        send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
        if (settleFirst) await settled()
        send(source.streamId, PUSH_REQ_ID, { ...initial, epoch: 2 })
        send(source.streamId, PUSH_REQ_ID, {
          kind: 'searchDelta', epoch: 2, fromLine: 1, toLine: 2, added: [span(1, 0, 6)], truncated: false,
        })
        send(source.streamId, PUSH_REQ_ID, exit)
        if (kind === 'raw') {
          send(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'tail' })
          send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'done' })
        }
        await settled()
        expect(atExit).toEqual([2])
        expect(requests).toEqual(['needle', 'needle'])
        expect(tail).toEqual(kind === 'raw' ? ['output'] : [])
        view.unmount()
        view.mount(host)
        expect(view.found.total).toBe(2)
        expect(totals).toEqual([1, 0, 2])
      } finally {
        view.dispose()
      }
    },
  )

  it.each(['FIN', 'oversize'])('supersedes the old reply even when the replacement cannot register (%s)', async (mode) => {
    const atExit: number[] = []
    let replacement: Promise<number> | undefined
    const { view, totals } = await viewOverBroker((id, req) => [concat(
      encodeBrokerFrame(id, PUSH_REQ_ID, { kind: 'title', title: 'replace' }),
      encodeBrokerFrame(id, req, initial),
      encodeBrokerFrame(id, PUSH_REQ_ID, exit),
      ...(mode === 'FIN' ? [FIN_FRAME] : []),
    )], {
      onEvent: (e) => {
        if (e.kind === 'title') replacement = view.find(mode === 'FIN' ? 'second' : 'x'.repeat(4097))
      },
      onEnded: () => atExit.push(view.found.total),
    })
    try {
      await view.find('first')
      expect(await replacement).toBe(0)
      expect(atExit).toEqual([0])
      expect(totals).toEqual([])
      expect(view.found.total).toBe(0)
    } finally {
      view.dispose()
    }
  })

  it('keeps the installed watch when FIN prevents an automatic renewal', async () => {
    const atExit: number[] = []
    const { view, totals, source, push } = await viewOverBroker((id, req) => [encodeBrokerFrame(id, req, initial)], {
      onEnded: () => atExit.push(view.found.total),
    })
    try {
      expect(await view.find('needle')).toBe(1)
      push(concat(
        encodeBrokerFrame(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } }),
        encodeBrokerFrame(source.streamId, PUSH_REQ_ID, {
          ...initial, epoch: 2, matches: [span(0, 0, 6), span(0, 7, 6)],
        }),
        encodeBrokerFrame(source.streamId, PUSH_REQ_ID, exit),
        FIN_FRAME,
      ))
      await settled()
      expect(atExit).toEqual([2])
      expect(totals).toEqual([1, 0, 2])
      expect(view.found.total).toBe(2)
    } finally {
      view.dispose()
    }
  })

  it.each(['explicit', 'renewal'])('ignores a superseded %s reply overtaken by the latest search error', async (kind) => {
    const atExit: number[] = []
    let first = 0
    const { view, totals, source, send } = await viewOverBroker((id, req, query) => {
      if (kind === 'renewal' && !first && query === 'first') {
        first = req
        return [encodeBrokerFrame(id, req, initial)]
      }
      if (query === 'first') {
        first = req
        return []
      }
      if (query !== 'second') return []
      return [concat(
        encodeBrokerFrame(id, req, { kind: 'error', code: 'noSuchStream', message: 'retired' }),
        encodeBrokerFrame(id, first, { ...initial, epoch: kind === 'renewal' ? 2 : 1 }),
        encodeBrokerFrame(id, PUSH_REQ_ID, exit),
      )]
    }, { onEnded: () => atExit.push(view.found.total) })
    try {
      const earlier = view.find('first')
      if (kind === 'renewal') {
        expect(await earlier).toBe(1)
        send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      }
      expect(await view.find('second')).toBe(0)
      await earlier
      await settled()
      expect(atExit).toEqual([0])
      expect(view.found.total).toBe(0)
      expect(totals).toEqual(kind === 'renewal' ? [1, 0] : [])
    } finally {
      view.dispose()
    }
  })

  it.each(['', 'needle'])('does not restore a retired watch after explicit find(%s)', async (query) => {
    let requests = 0
    const atExit: number[] = []
    const { view, source, send } = await viewOverBroker((id, req) => [
      encodeBrokerFrame(id, req, ++requests === 1 ? initial : { kind: 'error', code: 'noSuchStream', message: 'retired' }),
    ], { onEnded: () => atExit.push(view.found.total) })
    try {
      await view.find('needle')
      const pending = view.find(query)
      send(source.streamId, PUSH_REQ_ID, initial)
      send(source.streamId, PUSH_REQ_ID, exit)
      expect(await pending).toBe(0)
      expect(atExit).toEqual([0])
      expect(view.found.total).toBe(0)
    } finally {
      view.dispose()
    }
  })

  it('does not revive a watch whose renewal was explicitly refused before exit', async () => {
    let requests = 0
    let countAtExit: number | undefined
    const { view, host, totals, source, send } = await viewOverBroker((id, req) => [
      encodeBrokerFrame(id, req, ++requests === 1
        ? initial
        : { kind: 'error', code: 'resourceLimit', message: 'too many watches' }),
    ], { onEnded: () => { countAtExit = view.found.total } })
    try {
      await view.find('needle')
      view.unmount()
      view.mount(host)
      send(source.streamId, PUSH_REQ_ID, exit)
      await settled()
      expect(countAtExit).toBe(0)
      expect(totals).toEqual([1, 0])
      expect(view.found.total).toBe(0)
      view.unmount()
      view.mount(host)
      expect(view.found.total).toBe(0)
    } finally {
      view.dispose()
    }
  })

  it.each([['needle', true], ['needle', false], ['other', true]] as const)(
    'does not revive the previous watch after an explicit rejected find(%s, %s)',
    async (query, matchCase) => {
      let countAtExit: number | undefined
      const { view, host, totals, source, send } = await viewOverBroker(answerFirstSearch(), {
        onEnded: () => { countAtExit = view.found.total },
      })
      try {
        await view.find('needle', { matchCase: true })
        const pending = view.find(query, { matchCase })
        send(source.streamId, PUSH_REQ_ID, initial)
        send(source.streamId, PUSH_REQ_ID, exit)
        expect(await pending).toBe(0)
        expect(countAtExit).toBe(0)
        expect(totals).toEqual([1, 0])
        view.unmount()
        view.mount(host)
        expect(view.found.total).toBe(0)
      } finally {
        view.dispose()
      }
    },
  )

  it.each(['early', 'late'])('keeps a finished command through the final full sync (%s mount)', async (mount) => {
    const seen: number[] = []
    const { view, host, source, send } = await viewOverBroker(() => [], {
      onCommands: (commands) => seen.push(commands.length),
    }, mount === 'early')
    try {
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'commandStarted', record: { ...record, endLine: null, finishedMs: null, outcome: { kind: 'running' } },
      })
      send(source.streamId, PUSH_REQ_ID, { kind: 'commandFinished', record })
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: brokerFrame(2) })
      send(source.streamId, PUSH_REQ_ID, exit)
      if (mount === 'late') view.mount(host)
      await settled()
      expect(view.commands).toEqual([record])
      expect(seen.slice(seen.indexOf(1))).toEqual([1, 1])
    } finally {
      view.dispose()
    }
  })

  it.each([['early', 1], ['early', 2], ['late', 1], ['late', 2]] as const)(
    'checks the first frame against the epoch of a pending command (%s mount, epoch %i)',
    async (mount, epoch) => {
      const seen: Array<number | null> = []
      const { view, host, source, send } = await viewOverBroker(() => [], {
        onCommands: (commands) => seen.push(commands[0]?.promptLine ?? null),
      }, mount === 'early', false, true)
      try {
        send(source.streamId, PUSH_REQ_ID, { kind: 'commandFinished', record })
        send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(1), epoch } })
        send(source.streamId, PUSH_REQ_ID, exit)
        if (mount === 'late') view.mount(host)
        await settled()
        const expected = epoch === 1 ? record : { ...record, promptLine: null, outputLine: null, endLine: null }
        expect(view.commands).toEqual([expected])
        expect(view.commandAt(0)).toEqual(epoch === 1 ? record : null)
        expect(seen).toEqual(epoch === 1 ? [0] : mount === 'early' ? [0, null] : [null])
      } finally {
        view.dispose()
      }
    },
  )

  it.each([true, false])('invalidates only command lines before a buffered epoch change (initial frame %s)', async (initialFrame) => {
    const { view, host, source, send } = await viewOverBroker(() => [], {}, false, initialFrame, true)
    try {
      send(source.streamId, PUSH_REQ_ID, { kind: 'commandFinished', record })
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      send(source.streamId, PUSH_REQ_ID, { kind: 'commandFinished', record: { ...record, id: 2 } })
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(3), epoch: 2 } })
      send(source.streamId, PUSH_REQ_ID, exit)
      view.mount(host)
      expect(view.commands).toEqual([
        { ...record, promptLine: null, outputLine: null, endLine: null },
        { ...record, id: 2 },
      ])
    } finally {
      view.dispose()
    }
  })
})

describe('search when the session ends with a request outstanding', () => {
  for (const end of ['exited', 'streamClosed'] as const) {
    for (const result of ['empty', 'rejected']) {
      it.each(['attached', 'remount-first', 'settle-first', 'remount in onEnded'])(
        `clears the previous matches once on ${end} when the search is ${result} (%s)`,
        async (order) => {
          let pending = 0
          const { view, totals, host, source, send } = await viewOverBroker((id, req, query) => {
            if (query === 'needle') {
              return [encodeBrokerFrame(id, req, {
                kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false,
              })]
            }
            pending = req
            return []
          }, {
            onEnded: () => {
              if (order !== 'remount in onEnded') return
              view.unmount()
              view.mount(host)
            },
          })
          try {
            await view.find('needle')
            const search = view.find('absent')
            const detached = order === 'remount-first' || order === 'settle-first'
            if (detached) view.unmount()
            if (result === 'empty') {
              send(source.streamId, pending, { kind: 'searchMatches', epoch: 1, matches: [], truncated: false })
            }
            // Ending the stream rejects any unanswered request. Its continuation can run after mount().
            send(source.streamId, PUSH_REQ_ID, end === 'exited'
              ? { kind: 'exited', exitCode: 0, signal: null, survivors: [] }
              : { kind: 'streamClosed', reason: 'closed' })
            if (order === 'settle-first') await search
            if (detached) {
              expect(totals).toEqual([1])
              view.mount(host)
            }
            expect(await search).toBe(0)
            expect(view.found.total).toBe(0)
            expect(totals).toEqual([1, 0])
            view.unmount()
            view.mount(host)
            expect(totals).toEqual([1, 0])
          } finally {
            view.dispose()
          }
        },
      )
    }
  }

  it.each(['remount-first', 'settle-first'])('keeps the final matches without scrolling (%s)', async (order) => {
    let pending = 0
    const { view, totals, host, source, send } = await viewOverBroker((_id, req) => {
      pending = req
      return []
    })
    try {
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'frame', frame: { ...brokerFrame(2), firstActiveLine: 10, scrollbackLines: 10, rows: [row(10, 'live')] },
      })
      const search = view.find('needle')
      view.unmount()
      send(source.streamId, pending, {
        kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false,
      })
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      if (order === 'settle-first') await search
      expect(totals).toEqual([])
      view.mount(host)
      expect(await search).toBe(1)
      expect(view.found.total).toBe(1)
      expect(totals).toEqual([1])
      expect(view.viewport.following).toBe(true)
    } finally {
      view.dispose()
    }
  })

  it.each([
    [1, 'before', 'settle-first'], [2, 'before', 'settle-first'],
    [2, 'after', 'settle-first'], [2, 'after', 'remount-first'],
  ] as const)('checks epoch %i for a request started %s unmount (%s)', async (epoch, start, order) => {
    let pending = 0
    const { view, totals, host, source, send } = await viewOverBroker((_id, req) => {
      pending = req
      return []
    })
    try {
      if (start === 'after') view.unmount()
      const search = view.find('needle')
      if (start === 'before') view.unmount()
      send(source.streamId, pending, { kind: 'searchMatches', epoch, matches: [span(0, 0, 6)], truncated: false })
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      if (order === 'settle-first') await search
      view.mount(host)
      await search
      await settled()
      expect(view.store.epoch).toBe(2)
      expect(view.found.total).toBe(epoch === 2 ? 1 : 0)
      expect(totals).toEqual(epoch === 2 ? [1] : [])
    } finally {
      view.dispose()
    }
  })

  it('keeps the new search started by the pending clear notification on remount', async () => {
    const queries: string[] = []
    const { view, host, source } = mountedView({
      onFound: ({ total }) => { if (!total) void view.find('new') },
    })
    source.send(frame({ rows: [row(0, 'needle new')] }))
    source.setSearch = async (query) => {
      queries.push(query)
      if (query === 'bad') throw new Error('rejected')
      return { epoch: 1, matches: [span(0, 0, 3)], truncated: false }
    }
    await view.find('needle')
    const rejected = view.find('bad')
    view.unmount()
    await rejected
    view.mount(host)
    await settled()
    expect(queries).toEqual(['needle', 'bad', '', 'new'])
    expect(view.found.total).toBe(1)
  })

  it('retains only the current watch and bounds the detached result across patches', async () => {
    const { view, source, send } = await viewOverBroker((id, req) => [
      encodeBrokerFrame(id, req, { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 1)], truncated: false }),
    ])
    try {
      view.unmount()
      const first = await source.setSearch('old', false)
      const current = await source.setSearch('new', false)
      const added = Array.from({ length: 2_000 }, (_, i) => span(i + 1, 0, 1))
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'searchDelta', epoch: 1, fromLine: 1, toLine: 2_001, added, truncated: false,
      })
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 0, added: [], truncated: false,
      })
      expect(source.finalSearchFor(current)).toBeUndefined()
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      expect(source.finalSearchFor(first)).toBeUndefined()
      const final = source.finalSearchFor(current)
      expect(final?.matches).toHaveLength(2_000)
      expect(final?.matches[0]).toEqual(span(2_000, 0, 1))
      expect(final?.truncated).toBe(true)
      expect(current.matches).toEqual([span(0, 0, 1)])
    } finally {
      view.dispose()
    }
  })

  it('reports the cleared count when a new empty search supersedes a paused rejection', async () => {
    let pending = 0
    const { view, totals, host, source, send } = await viewOverBroker((id, req, query) => {
      if (query === 'rejected') {
        pending = req
        return []
      }
      return [encodeBrokerFrame(id, req, {
        kind: 'searchMatches', epoch: 1, matches: query === 'needle' ? [span(0, 0, 6)] : [], truncated: false,
      })]
    })
    try {
      await view.find('needle')
      const rejected = view.find('rejected')
      view.unmount()
      send(source.streamId, pending, { kind: 'error', code: 'resourceLimit', message: 'too many' })
      await rejected
      await view.find('absent')
      view.mount(host)
      await settled()
      expect(view.found.total).toBe(0)
      expect(totals).toEqual([1, 0])
    } finally {
      view.dispose()
    }
  })

  it.each(['before', 'while', 'after'])('keeps a final delta when the reply settles %s detaching', async (when) => {
    let pending = 0
    const { view, totals, host, source, send } = await viewOverBroker((_id, req) => {
      pending = req
      return []
    })
    try {
      const search = view.find('needle')
      if (when !== 'before') view.unmount()
      send(source.streamId, pending, {
        kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false,
      })
      if (when !== 'after') await search
      if (when === 'before') view.unmount()
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [], truncated: false,
      })
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      view.mount(host)
      await search
      expect(view.found.total).toBe(0)
      expect(totals).toEqual(when === 'before' ? [1, 0] : [])
    } finally {
      view.dispose()
    }
  })

  it.each(['mount-first', 'settle-first'])('recovers a watch installed before the first mount (%s)', async (order) => {
    const { view, totals, host, source, send } = await viewOverBroker((id, req) => [
      encodeBrokerFrame(id, req, {
        kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false,
      }),
    ], {}, false)
    try {
      const search = view.find('needle')
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      if (order === 'settle-first') await search
      view.mount(host)
      await search
      await settled()
      expect(view.found.total).toBe(1)
      expect(totals).toEqual([1])
    } finally {
      view.dispose()
    }
  })

  it('recovers a removal between ordered delivery and promise settlement across a remount', async () => {
    const { view, totals, host, source, send } = await viewOverBroker((id, req) => [
      encodeBrokerFrame(id, req, {
        kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 6)], truncated: false,
      }),
    ])
    try {
      const search = view.find('needle')
      view.unmount()
      send(source.streamId, PUSH_REQ_ID, {
        kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [], truncated: false,
      })
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      view.mount(host)
      expect(await search).toBe(0)
      expect(view.found.total).toBe(0)
      expect(totals).toEqual([1, 0])
    } finally {
      view.dispose()
    }
  })

  it('preserves a delta applied before unmount when the reply promise settles later', async () => {
    const { view, totals, host, source, send } = await viewOverBroker((id, req) => [concat(
      encodeBrokerFrame(id, req, { kind: 'searchMatches', epoch: 1, matches: [], truncated: false }),
      encodeBrokerFrame(id, PUSH_REQ_ID, {
        kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: [span(0, 0, 6)], truncated: false,
      }),
    )])
    try {
      const search = view.find('needle')
      view.unmount()
      send(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'closed' })
      expect(await search).toBe(1)
      view.mount(host)
      expect(view.found.total).toBe(1)
      expect(totals).toEqual([1])
    } finally {
      view.dispose()
    }
  })
})

describe('input on a synchronous transport', () => {
  for (const input of ['key', 'composition', 'typeText', 'paste']) {
    it.each(['dispose', 'unmount', 'remount'])(`does not follow output after %s during ${input}`, async (end) => {
      const changes: boolean[] = []
      const received: string[] = []
      const { view, host, source, send } = await viewOverBroker(() => [], {
        onEvent: (event) => {
          if (event.kind !== 'title') return
          received.push(event.title)
          if (end === 'dispose') view.dispose()
          else view.unmount()
          if (end === 'remount') view.mount(host)
        },
        onFollowingChange: (following) => changes.push(following),
      })
      try {
        send(source.streamId, PUSH_REQ_ID, {
          kind: 'frame', frame: { ...brokerFrame(2), firstActiveLine: 25, scrollbackLines: 25, rows: [row(25, 'live')] },
        })
        view.scrollBy(-10)
        const field = view.element.querySelector('textarea')!
        if (input === 'key') {
          field.dispatchEvent(new KeyboardEvent('keydown', { bubbles: true, cancelable: true, code: 'KeyA', key: 'a' }))
        } else if (input === 'composition') {
          field.dispatchEvent(new Event('compositionstart'))
          field.value = 'あ'
          field.dispatchEvent(new Event('compositionend'))
        } else if (input === 'typeText') {
          view.typeText('a')
        } else {
          await view.paste('a')
        }
        expect(received).toEqual([input === 'key' || input === 'paste' ? input : 'text'])
        expect(view.viewport.following).toBe(false)
        expect(changes).toEqual([false])
      } finally {
        view.dispose()
      }
    })
  }
})

describe('search ownership on a shared stream', () => {
  const one = { kind: 'searchMatches', epoch: 1, matches: [span(0, 0, 1)], truncated: false } as const
  const two = { ...one, matches: [span(0, 0, 1), span(0, 7, 1)] }
  const delta = { kind: 'searchDelta', epoch: 1, fromLine: 0, toLine: 1, added: two.matches, truncated: false } as const
  const exit = { kind: 'exited', exitCode: 0, signal: null, survivors: [] } as const

  it.each(['live', 'exit', 'retired', 'repeat', 'peer view'])(
    'never restores an older private reply after the latest request (%s)', async (mode) => {
      const ids: number[] = []
      const trace: string[] = []
      const { view, source, push } = await viewOverBroker((_id, req) => { ids.push(req); return [] }, {
        onFound: ({ total }) => trace.push('found ' + total),
        onEnded: () => trace.push('ended ' + view.found.total),
      })
      const peer = mode === 'peer view' ? new TerminalView(source, {
        font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(), mac: true,
      }) : null
      try {
        peer?.mount(document.createElement('div'))
        const first = view.find('first')
        const second = peer ? peer.find('second') : source.setSearch(mode === 'repeat' ? 'first' : 'second', false)
        const id = source.streamId
        const earlier = encodeBrokerFrame(id, ids[0]!, one)
        const later = encodeBrokerFrame(id, ids[1]!, mode === 'retired'
          ? { kind: 'error', code: 'noSuchStream', message: 'retired' }
          : two)
        const replies = mode === 'retired' ? [later, earlier] : [earlier, later]
        if (mode !== 'live') replies.push(encodeBrokerFrame(id, PUSH_REQ_ID, exit))
        push(concat(...replies))
        if (mode === 'retired') await expect(second).rejects.toMatchObject({ code: 'noSuchStream' })
        else await second
        await first
        expect(trace).toEqual(mode === 'retired' ? ['ended 0'] : mode === 'live' ? ['found 2'] : ['found 2', 'ended 2'])
        expect(view.found.total).toBe(mode === 'retired' ? 0 : 2)
        if (peer) expect(peer.found.total).toBe(2)
      } finally {
        peer?.dispose()
        view.dispose()
      }
    },
  )

  it.each(['live', 'exit'] as const)('recovers a peer search and its missed delta on %s remount', async mode => {
    const queries: string[] = []
    let atExit: number | undefined
    const { view, source, host, send } = await viewOverBroker((id, req, query) => {
      queries.push(query)
      return [encodeBrokerFrame(id, req, one)]
    }, { onEnded: () => { atExit = view.found.total } })
    try {
      await view.find('first')
      view.unmount()
      await source.setSearch('second', false)
      send(source.streamId, PUSH_REQ_ID, delta)
      if (mode === 'exit') send(source.streamId, PUSH_REQ_ID, exit)
      view.mount(host)
      await settled()
      expect(queries).toEqual(['first', 'second'])
      expect(view.found.total).toBe(2)
      expect(atExit).toBe(mode === 'exit' ? 2 : undefined)
    } finally {
      view.dispose()
    }
  })

  it.each(['before', 'after', 'nested before', 'nested after'])('follows a peer replacement when its update arrives %s the new frame', async order => {
    let next: Promise<unknown> | undefined
    const changes = (id: number) => {
      const frame = encodeBrokerFrame(id, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      const update = encodeBrokerFrame(id, PUSH_REQ_ID, { ...two, epoch: 2 })
      return order.endsWith('before') ? concat(update, frame) : concat(frame, update)
    }
    const nested = order.startsWith('nested')
    const { view, source, push } = await viewOverBroker((id, req, query) => {
      if (query === 'first') return [encodeBrokerFrame(id, req, one)]
      const reply = encodeBrokerFrame(id, req, two)
      return [nested ? concat(reply, changes(id)) : reply]
    }, {
      onFound: found => { if (found.total === 1 && !next) next = source.setSearch('second', false) },
    })
    try {
      await view.find('first')
      await next
      if (!nested) push(changes(source.streamId))
      expect(view.found.total).toBe(2)
    } finally {
      view.dispose()
    }
  })

  it.each([false, true])('does not peek past a buffered event during peer remount (replace again %s)', async again => {
    const three = { ...two, matches: [...two.matches, span(1, 0, 1)] }
    const trace: number[] = []
    const { view, source, host, send } = await viewOverBroker((id, req, query) => {
      if (query === 'a') return []
      if (query === 'c') return [encodeBrokerFrame(id, req, one)]
      return [concat(encodeBrokerFrame(id, req, two), encodeBrokerFrame(id, PUSH_REQ_ID, three))]
    }, {
      onFound: found => trace.push(found.total),
      onEvent: event => {
        if (event.kind !== 'title') return
        void source.setSearch('b', false)
        view.unmount()
        view.mount(host)
        if (again) void source.setSearch('c', false)
      },
    }, false)
    try {
      send(source.streamId, PUSH_REQ_ID, { kind: 'title', title: 'ready' })
      void view.find('a')
      view.mount(host)
      await settled()
      expect(trace).toEqual(again ? [1] : [2, 3])
    } finally {
      view.dispose()
    }
  })

  it.each(['repeat', 'oversize', 'clear', 'retired', 'refused'])(
    'keeps pushes of an abandoned watch private after another reader’s %s', async (mode) => {
      let count = 0
      const trace: number[] = []
      const { view, source, send, totals } = await viewOverBroker((id, req) => {
        if (++count === 1) return [encodeBrokerFrame(id, req, one)]
        if (mode !== 'retired' && mode !== 'refused') return []
        const code = mode === 'retired' ? 'noSuchStream' : 'resourceLimit'
        return [encodeBrokerFrame(id, req, { kind: 'error', code, message: 'refused' })]
      }, { onEnded: () => trace.push(view.found.total) })
      const peer = new TerminalView(source, {
        font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(), mac: true,
        onEnded: () => trace.push(peer.found.total),
      })
      try {
        peer.mount(document.createElement('div'))
        await view.find('first')
        const replacement = peer.find(mode === 'oversize' ? 'x'.repeat(4097) : mode === 'clear' ? '' : 'first')
        await settled()
        send(source.streamId, PUSH_REQ_ID, two)
        send(source.streamId, PUSH_REQ_ID, delta)
        send(source.streamId, PUSH_REQ_ID, exit)
        await replacement
        expect(totals).toEqual([1, 0])
        expect(trace).toEqual([0, 0])
      } finally {
        peer.dispose()
        view.dispose()
      }
    },
  )

  it.each(['reply', 'rejection'])('does not clear or renew a stale query after its private %s', async (mode) => {
    const queries: string[] = []
    let pending = 0
    const { view, source, send } = await viewOverBroker((id, req, query) => {
      queries.push(query)
      if (query === 'first') {
        pending = req
        return []
      }
      if (query === 'second') return [concat(
        encodeBrokerFrame(id, pending, mode === 'reply' ? one : { kind: 'error', code: 'busy', message: 'busy' }),
        encodeBrokerFrame(id, req, one),
        encodeBrokerFrame(id, PUSH_REQ_ID, delta),
      )]
      return [encodeBrokerFrame(id, req, one)]
    })
    try {
      await view.find('initial')
      await Promise.all([view.find('first'), source.setSearch('second', false)])
      expect(queries).toEqual(['initial', 'first', 'second'])
      expect(view.found.total).toBe(2)
      send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...brokerFrame(2), epoch: 2 } })
      expect(queries.slice(3)).not.toContain('first')
    } finally {
      view.dispose()
    }
  })

  it.each(['reply', 'delta'])('checks ownership again between subscribers of a %s', async (mode) => {
    const { view, source, send } = await viewOverBroker((id, req, query) =>
      [encodeBrokerFrame(id, req, query === 'first' ? one : two)])
    const seen: number[] = []
    let next: ReturnType<typeof source.setSearch> | undefined
    const replace = () => { next ??= source.setSearch('second', false) }
    const a = source.subscribe({
      onFrame: () => {},
      onSearchMatches: () => { if (mode === 'reply') replace() },
      onSearchDelta: replace,
    })
    const b = source.subscribe({
      onFrame: () => {},
      onSearchMatches: (result) => seen.push(result.matches.length),
      onSearchDelta: () => seen.push(-1),
    })
    try {
      const first = source.setSearch('first', false)
      if (mode === 'delta') send(source.streamId, PUSH_REQ_ID, delta)
      expect((await first).matches).toEqual(one.matches)
      expect((await next)?.matches).toEqual(two.matches)
      expect(seen).toEqual(mode === 'reply' ? [2] : [1, 2])
    } finally {
      a()
      b()
      view.dispose()
    }
  })

  it.each(['repeat', 'oversize', 'FIN', 'different', 'accepted'])(
    'drops buffered replies and deltas superseded during the first handoff (%s)', async (mode) => {
      const searches: Promise<number>[] = []
      const trace: string[] = []
      let count = 0
      const { view, source, host, send } = await viewOverBroker((id, req) => {
        if (++count > 1) return mode === 'accepted' ? [encodeBrokerFrame(id, req, one)] : []
        const replies = [encodeBrokerFrame(id, req, one), encodeBrokerFrame(id, PUSH_REQ_ID, delta)]
        if (mode === 'FIN') replies.push(encodeBrokerFrame(id, PUSH_REQ_ID, exit), FIN_FRAME)
        return [concat(...replies)]
      }, {
        onEvent: (event) => {
          if (event.kind !== 'title') return
          const replacement = mode === 'oversize' ? 'x'.repeat(4097) : mode === 'different' ? 'second' : 'first'
          searches.push(view.find(event.title === 'first' ? 'first' : replacement))
        },
        onFound: ({ total }) => trace.push('found ' + total),
        onEnded: () => trace.push('ended ' + view.found.total),
      }, false)
      try {
        send(source.streamId, PUSH_REQ_ID, { kind: 'title', title: 'first' })
        send(source.streamId, PUSH_REQ_ID, { kind: 'title', title: 'second' })
        view.mount(host)
        if (mode !== 'FIN') send(source.streamId, PUSH_REQ_ID, exit)
        await Promise.all(searches)
        expect(trace).toEqual(mode === 'accepted' ? ['found 1', 'ended 1'] : ['ended 0'])
      } finally {
        view.dispose()
      }
    },
  )
})
