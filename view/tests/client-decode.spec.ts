// What a `TerminalClient` does with a frame it can frame but cannot decode: the stream the frame was
// on fails, with its `streamClosed`, and the connection and every other stream carry on. Only a
// framing error, or an undecodable frame that belongs to no stream, ends the connection.
import { describe, expect, it } from 'vitest'
import {
  CONTROL_STREAM_ID,
  DisconnectedError,
  FrameDecoder,
  PUSH_REQ_ID,
  WireError,
  encodeBrokerFrame,
  encodeFrame,
  type BrokerMsg,
  type FrameUpdate,
  type SessionEvent,
} from '../src/index.ts'
import { connected, frame } from './_pipe.ts'

function msgTypeOf(msg: BrokerMsg): number {
  const [f] = new FrameDecoder().push(encodeBrokerFrame(1, 0, msg))
  if (f?.kind !== 'frame') throw new Error('unreachable')
  return f.header.msgType
}

/** `var_u64` of 2^53 + 1: a well-formed varint no TypeScript peer can hold in a `number`. */
const ABOVE_SAFE = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10]

/**
 * The audit's trace as the broker sent it before the fix: `CommandStarted` for `OSC 633;V;S;
 * 9007199254740993;<key>;ls`, id 2^53 + 1, command `ls`, the rest of the record as `marks.rs` built it.
 */
function unsafeCommandStarted(streamId: number): Uint8Array {
  const rest = [0x01, 0x02, 0x6c, 0x73, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00]
  const type = msgTypeOf({
    kind: 'commandStarted',
    record: {
      id: 1, command: 'ls', cwd: null, startedMs: 1, finishedMs: null, outcome: { kind: 'running' },
      promptLine: null, outputLine: 0, endLine: null,
    },
  } as BrokerMsg)
  return encodeFrame(streamId, type, PUSH_REQ_ID, new Uint8Array([...ABOVE_SAFE, ...rest]))
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}


describe('a frame that cannot be decoded', () => {
  it('fails only the stream it was on, in wire order, and the connection carries on', async () => {
    const { pipe, client, errors } = await connected()
    const s1 = await client.attachSession(1)
    const s2 = await client.attachSession(2)
    const seen1: string[] = []
    const seen2: string[] = []
    const sink = (log: string[]) => ({
      onFrame: (f: FrameUpdate) => log.push(`frame:${f.seq}`),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev: SessionEvent) => log.push(ev.kind === 'streamClosed' ? `closed:${ev.reason}` : ev.kind),
    })
    s1.subscribe(sink(seen1))
    s2.subscribe(sink(seen2))

    const pendingOnS1 = s1.commands()
    const listing = client.listSessions()
    const listReq = pipe.lastReqId('listSessions')
    pipe.raw(concat(
      encodeBrokerFrame(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) }),
      unsafeCommandStarted(s1.streamId),
      encodeBrokerFrame(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(2) }),
      encodeBrokerFrame(s2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) }),
      encodeBrokerFrame(CONTROL_STREAM_ID, listReq, { kind: 'sessionsList', sessions: [] }),
    ))

    expect(client.isClosed).toBe(false)
    expect(seen1).toHaveLength(2)
    expect(seen1[0]).toBe('frame:1')
    expect(seen1[1]).toMatch(/^closed:.*safe integer/)
    expect(seen2).toEqual(['frame:1'])
    await expect(listing).resolves.toEqual([])
    await expect(pendingOnS1).rejects.toThrow(DisconnectedError)
    // The broker is told the stream is gone, so it stops sending on it.
    expect(pipe.sent.some((s) => s.msg.kind === 'detach' && s.msg.streamId === s1.streamId)).toBe(true)
    // Nothing more reaches the failed stream; the other one carries on.
    pipe.push(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(3) })
    pipe.push(s2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(2) })
    expect(seen1).toHaveLength(2)
    expect(seen2).toEqual(['frame:1', 'frame:2'])
    expect(errors).toEqual([])
    client.close()
  })

  it('rejects the RPC whose reply it was, and nothing else', async () => {
    const { pipe, client } = await connected()
    const s1 = await client.attachSession(1)
    const seen: string[] = []
    s1.subscribe({
      onFrame: (f) => seen.push(`frame:${f.seq}`),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => seen.push(ev.kind),
    })
    const seeking = client.seek(1, 5)
    const sought = msgTypeOf({ kind: 'sought', atMs: 1 })
    pipe.raw(encodeFrame(CONTROL_STREAM_ID, sought, pipe.lastReqId('seek'), new Uint8Array(ABOVE_SAFE)))
    await expect(seeking).rejects.toThrow(WireError)
    expect(client.isClosed).toBe(false)
    pipe.push(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    expect(seen).toEqual(['frame:1'])
    client.close()
  })

  it('on a stream that is already gone, is dropped like any frame for it', async () => {
    const { pipe, client } = await connected()
    pipe.raw(unsafeCommandStarted(77))
    expect(client.isClosed).toBe(false)
    expect(pipe.sent.some((s) => s.msg.kind === 'detach')).toBe(false)
    client.close()
  })

  it('ends the connection when it belongs to no stream, and so does a framing error', async () => {
    const control = await connected()
    const s = await control.client.attachSession(1)
    const closed: string[] = []
    s.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        if (ev.kind === 'streamClosed') closed.push(ev.reason)
      },
    })
    const title = msgTypeOf({ kind: 'title', title: 'x' })
    control.pipe.raw(encodeFrame(CONTROL_STREAM_ID, title, PUSH_REQ_ID, new Uint8Array([0xff])))
    expect(control.client.isClosed).toBe(true)
    expect(closed).toHaveLength(1)

    const framing = await connected()
    const bad = new Uint8Array(14)
    new DataView(bad.buffer).setUint32(0, 5, true) // shorter than the 10-byte inner header
    framing.pipe.raw(bad)
    expect(framing.client.isClosed).toBe(true)
  })
})
