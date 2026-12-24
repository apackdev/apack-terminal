// A history page the broker cut short to fit its frame budget (`Rows.truncated`) is fetched to the end,
// never left blank as if the lines it did not send did not exist.
import { beforeEach, describe, expect, it } from 'vitest'
import {
  CONTROL_STREAM_ID, FrameDecoder, PROTOCOL_VERSION, PUSH_REQ_ID, SubFlags, TerminalClient, TerminalView,
  WireError, decodeClientMsg, encodeBrokerFrame, packRow, type BrokerMsg, type ByteStream, type ClientMsg,
  type FrameUpdate, type PackedRow,
} from '../src/index.ts'
import { installFrames, runFrames } from './_frames.ts'
import { RecordingPainter, settled, theme } from './_view.ts'

beforeEach(() => installFrames())

const textRow = (line: number) => packRow({ line, runs: [{ colStart: 0, colLen: 8, text: `line ${String(line).padStart(3, '0')}` }] })

/** A broker over a synchronous transport whose `FetchRows` replies `answer` decides. */
async function connect(answer: (fromLine: number, count: number) => { rows: PackedRow[]; truncated: boolean }) {
  const decoder = new FrameDecoder()
  const handlers = new Set<(chunk: Uint8Array) => void>()
  const fetches: Array<[number, number]> = []
  const send = (streamId: number, reqId: number, msg: BrokerMsg) => {
    const bytes = encodeBrokerFrame(streamId, reqId, msg)
    for (const cb of [...handlers]) cb(bytes)
  }
  const onClient = (streamId: number, reqId: number, msg: ClientMsg) => {
    if (msg.kind === 'hello') {
      send(streamId, reqId, { kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, authRequired: false, serverNonce: new Uint8Array(32), wordDelimiters: ' ', capabilities: 1 })
    } else if (msg.kind === 'attach') {
      send(CONTROL_STREAM_ID, reqId, { kind: 'attached', session: msg.session, streamId: msg.streamId, epoch: 1, size: { cols: 20, rows: 4 }, firstActiveLine: 0, scrollbackLines: 0, foreground: null, statuses: [] })
    } else if (msg.kind === 'commands') {
      send(streamId, reqId, { kind: 'commandsReply', commands: [] })
    } else if (msg.kind === 'images') {
      send(streamId, reqId, { kind: 'imagesReply', imagesGen: 0, placements: [] })
    } else if (msg.kind === 'fetchRows') {
      fetches.push([msg.fromLine, msg.count])
      const { rows, truncated } = answer(msg.fromLine, msg.count)
      send(streamId, reqId, { kind: 'rows', epoch: msg.epoch, rows, truncated })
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
  const source = await client.attachSession(1, { flags: SubFlags.VIEW })
  return { source, fetches, send }
}

/** History of `total` lines, at most `perReply` rows to a reply */
const budgeted = (total: number, perReply: number) => (fromLine: number, count: number) => {
  const end = Math.min(total, fromLine + count)
  const stop = Math.min(end, fromLine + perReply)
  const rows: PackedRow[] = []
  for (let line = fromLine; line < stop; line += 1) rows.push(textRow(line))
  return { rows, truncated: stop < end }
}

describe('history rows cut short by the frame budget', () => {
  it('fetches the rest of a truncated reply, and stops at a reply that is not', async () => {
    const { source, fetches } = await connect(budgeted(300, 4))
    const rows = await source.fetchRows(1, 0, 10)
    expect(rows.map((r) => r.line)).toEqual([0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
    expect(fetches).toEqual([[0, 10], [4, 6], [8, 2]])

    fetches.length = 0
    const tail = await source.fetchRows(1, 296, 10)
    expect(tail.map((r) => r.line)).toEqual([296, 297, 298, 299])
    expect(fetches).toEqual([[296, 10]])
  })

  it('continues after the last row sent, even when lines in between were skipped', async () => {
    const replies = [
      { rows: [textRow(0), textRow(2)], truncated: true },
      { rows: [textRow(3)], truncated: false },
    ]
    const { source, fetches } = await connect(() => replies.shift()!)
    const rows = await source.fetchRows(1, 0, 6)
    expect(rows.map((r) => r.line)).toEqual([0, 2, 3])
    expect(fetches).toEqual([[0, 6], [3, 3]])
  })

  it('refuses a truncated reply that makes no progress', async () => {
    const { source, fetches } = await connect(() => ({ rows: [], truncated: true }))
    await expect(source.fetchRows(1, 0, 6)).rejects.toBeInstanceOf(WireError)
    expect(fetches.length).toBe(1)
  })

  it('draws every history line of a page whose replies were cut short', async () => {
    const { source, send } = await connect(budgeted(300, 37))
    const painter = new RecordingPainter()
    const view = new TerminalView(source, { font: { family: 'monospace', size: 14 }, theme, painter: () => painter, mac: true })
    const host = document.createElement('div')
    document.body.appendChild(host)
    view.mount(host)
    const frame: FrameUpdate = {
      seq: 1, epoch: 1, size: { cols: 20, rows: 4 }, firstActiveLine: 300, scrollbackLines: 300, scrollDelta: 0,
      cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: true },
      modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
      palette: null, imagesGen: 0, fullSync: true, rows: [300, 301, 302, 303].map(textRow),
    }
    send(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame })
    view.scrollTo(100)
    for (let i = 0; i < 4; i += 1) {
      runFrames()
      await settled()
    }
    const scene = painter.scenes.at(-1)!
    expect(scene.rows.map((r) => r?.glyphs.map((g) => g.text).join(''))).toEqual(['line 100', 'line 101', 'line 102', 'line 103'])
    for (let line = 0; line < 256; line += 1) expect(view.store.row(line)?.line).toBe(line)
    // The page around the viewport (lines 0..255) is whole: nothing in it was marked absent.
    expect(view.store.missing(0, 256)).toEqual([])
    view.dispose()
  })
})
