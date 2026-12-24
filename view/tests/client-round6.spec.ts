// What the Round-6 client fixes hold to, each stated as behaviour: a subscriber that throws does not
// cost its siblings their events, a transport that fails closes the connection and releases the transport,
// and what the broker sends while a subscriber is still being called reaches it after that call, in wire order.
import { describe, expect, it } from 'vitest'
import { DisconnectedError, PUSH_REQ_ID, SubFlags, type SessionEvent, type SourceSink } from '../src/index.ts'
import { connected, frame } from './_pipe.ts'

function sink(log: string[], extra: Partial<SourceSink> = {}): SourceSink {
  return {
    onFrame: (f) => log.push(`frame:${f.seq}`),
    onSearchMatches: () => {},
    onSearchDelta: () => {},
    onEvent: (ev: SessionEvent) => log.push(ev.kind),
    ...extra,
  }
}

describe('a subscriber that throws', () => {
  it('on streamClosed does not keep it from the subscribers after it', async () => {
    const { pipe, client, errors } = await connected()
    const s = await client.attachSession(1)
    const second: string[] = []
    s.subscribe(sink([], { onEvent: () => { throw new Error('first subscriber') } }))
    s.subscribe(sink(second))
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'gone' })
    expect(second).toEqual(['streamClosed'])
    expect(errors.map((e) => (e as Error).message)).toEqual(['first subscriber'])
    expect(client.isClosed).toBe(false)
    client.close()
  })

  it('on an ended event it is replayed late does not throw out of subscribe()', async () => {
    const { pipe, client, errors } = await connected()
    // With raw output, `exited` is not the stream's last frame: the source keeps it for a late subscriber
    const s = await client.attachSession(1, {
      flags: SubFlags.VIEW | SubFlags.EVENTS | SubFlags.RAW_OUTPUT, onRawOutput: () => {},
    })
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 3, signal: null, survivors: [] })
    const later: string[] = []
    expect(() => s.subscribe(sink([], { onEvent: () => { throw new Error('late subscriber') } }))).not.toThrow()
    s.subscribe(sink(later))
    expect(later).toEqual(['exited'])
    expect(errors.map((e) => (e as Error).message)).toEqual(['late subscriber'])
    client.close()
  })
})

describe('a transport write that throws', () => {
  it('for an RPC closes the connection, tells every stream, and releases the transport', async () => {
    const { pipe, client } = await connected()
    const s = await client.attachSession(1)
    const seen: string[] = []
    s.subscribe(sink(seen))
    const pending = s.commands()
    pipe.failWrites = true
    await expect(client.listSessions()).rejects.toThrow('EPIPE')
    await expect(pending).rejects.toThrow(DisconnectedError)
    expect(client.isClosed).toBe(true)
    expect(seen).toEqual(['streamClosed'])
    expect(pipe.closeCalls).toBeGreaterThan(0)
  })

  it('for a push closes the connection and releases the transport', async () => {
    const { pipe, client } = await connected()
    const s = await client.attachSession(1)
    pipe.failWrites = true
    expect(() => s.sendFocus(true)).not.toThrow()
    expect(client.isClosed).toBe(true)
    expect(pipe.closeCalls).toBeGreaterThan(0)
  })
})

describe('what arrives while a subscriber is being called', () => {
  /**
   * A frame buffered before anyone subscribed is handed over inside `subscribe()`; the transport here
   * answers synchronously, so a message the subscriber's own call provokes arrives during that call.
   */
  async function duringReplay(msg: Parameters<Awaited<ReturnType<typeof connected>>['pipe']['push']>[2]) {
    const { pipe, client } = await connected()
    const s = await client.attachSession(1)
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    const log: string[] = []
    s.subscribe(
      sink(log, {
        onFrame: (f) => {
          log.push(`frame:${f.seq}:start`)
          pipe.push(s.streamId, PUSH_REQ_ID, msg)
          log.push(`frame:${f.seq}:end`)
        },
      }),
    )
    const seen = [...log]
    client.close()
    return seen
  }

  it('is an event delivered after the call returns', async () => {
    expect(await duringReplay({ kind: 'title', title: 't' })).toEqual(['frame:1:start', 'frame:1:end', 'title'])
  })

  it('is a streamClosed delivered after the call returns', async () => {
    expect(await duringReplay({ kind: 'streamClosed', reason: 'gone' })).toEqual([
      'frame:1:start',
      'frame:1:end',
      'streamClosed',
    ])
  })

  it('is the last exited delivered after the call returns', async () => {
    expect(await duringReplay({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })).toEqual([
      'frame:1:start',
      'frame:1:end',
      'exited',
    ])
  })
})

describe('audit-7 client follow-ups', () => {
  it('reconciles credit in ackFrame() when frame 2 threw while frame 1 was still unacked (M13)', async () => {
    const { pipe, client, errors } = await connected()
    const s = await client.attachSession(1, { maxInFlightFrames: 2 })
    let calls = 0
    s.subscribe(
      sink([], {
        onFrame: (f) => {
          calls += 1
          if (f.seq === 2) throw new Error('boom on frame 2')
        },
      }),
      { manualAck: true },
    )
    pipe.sent.length = 0
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(2) })
    expect(calls).toBe(2)
    expect(errors.map((e) => (e as Error).message)).toEqual(['boom on frame 2'])
    expect(pipe.sent.filter((m) => m.msg.kind === 'frameAck')).toHaveLength(0)

    // Subscriber finishes painting frame 1 and acks seq=1; reconcileFrameCredit must immediately
    // advance the ack to seq=2 so the broker FramePacer is not permanently stalled.
    s.ackFrame(1)
    const acks = pipe.sent.filter((m) => m.msg.kind === 'frameAck').map((m) => (m.msg as { seq: number }).seq)
    expect(acks).toEqual([1, 2])
    client.close()
  })

  it('commits stream deletion and rejects stream RPCs before invoking streamClosed callback (M26)', async () => {
    const { pipe, client } = await connected()
    const s = await client.attachSession(1)
    const pending = s.commands()
    const cmdReqId = pipe.lastReqId('commands')
    const events: string[] = []
    s.subscribe(
      sink([], {
        onEvent: (ev) => {
          events.push(ev.kind)
          if (ev.kind === 'streamClosed') {
            // If stream routing or RPC rejection had not already committed before this callback,
            // pushing a bell or a valid commands reply for `s.streamId` synchronously here would
            // either route the bell to this subscriber or resolve `pending` instead of rejecting it.
            pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'bell' })
            pipe.push(s.streamId, cmdReqId, { kind: 'commandsReply', commands: [] })
          }
        },
      }),
    )
    pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'ended' })
    expect(events).toEqual(['streamClosed'])
    await expect(pending).rejects.toThrow(DisconnectedError)
    client.close()
  })
})
