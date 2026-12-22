// What a `TerminalClient` holds to when its transport delivers bytes synchronously, re-entrantly, or a
// callback throws: wire order, returned credit, and a close that always completes.
import { describe, expect, it, vi } from 'vitest'
import {
  CONTROL_STREAM_ID,
  DisconnectedError,
  FIN_FRAME,
  FrameDecoder,
  PROTOCOL_VERSION,
  PUSH_REQ_ID,
  SubFlags,
  TerminalClient,
  decodeClientMsg,
  encodeBrokerFrame,
  packRow,
  type BrokerMsg,
  type ByteStream,
  type ClientMsg,
  type FrameUpdate,
  type SessionEvent,
  type StatusRecord,
} from '../src/index.ts'

/** A broker on the far side of a synchronous transport: every write is answered before it returns. */
class SyncPipe {
  readonly sent: Array<{ readonly streamId: number; readonly reqId: number; readonly msg: ClientMsg }> = []
  closed = false
  writes = 0
  closeCalls = 0
  statuses: readonly StatusRecord[] = []
  afterAttach: readonly BrokerMsg[] = []
  hook?: (streamId: number, reqId: number, msg: ClientMsg) => void
  unsubDataThrows = false
  private readonly decoder = new FrameDecoder()
  private readonly dataHandlers = new Set<(chunk: Uint8Array) => void>()
  private readonly closeHandlers = new Set<() => void>()

  readonly stream: ByteStream = {
    write: (bytes) => {
      this.writes++
      if (this.closed) return
      for (const f of this.decoder.push(bytes)) {
        if (f.kind === 'fin') continue
        const msg = decodeClientMsg(f.header.msgType, f.payload)
        this.sent.push({ streamId: f.header.streamId, reqId: f.header.reqId, msg })
        if (msg.kind === 'hello') {
          this.push(CONTROL_STREAM_ID, f.header.reqId, {
            kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, serverNonce: new Uint8Array(32),
            authRequired: false, capabilities: 0, wordDelimiters: ' ',
          })
        } else if (msg.kind === 'attach') {
          const attached = encodeBrokerFrame(CONTROL_STREAM_ID, f.header.reqId, {
            kind: 'attached', session: msg.session, streamId: msg.streamId, size: { cols: 80, rows: 24 },
            epoch: 1, firstActiveLine: 0, scrollbackLines: 0, foreground: null, statuses: this.statuses,
          })
          this.raw(cat(attached, ...this.afterAttach.map((m) => encodeBrokerFrame(msg.streamId, PUSH_REQ_ID, m))))
        }
        this.hook?.(f.header.streamId, f.header.reqId, msg)
      }
    },
    onData: (cb) => {
      this.dataHandlers.add(cb)
      return () => {
        if (this.unsubDataThrows) throw new Error('unsubscribe failed')
        this.dataHandlers.delete(cb)
      }
    },
    onClose: (cb) => {
      this.closeHandlers.add(cb)
      return () => this.closeHandlers.delete(cb)
    },
    close: () => {
      this.closeCalls++
      if (this.closed) return
      this.closed = true
      for (const cb of [...this.closeHandlers]) cb()
    },
  }

  push(streamId: number, reqId: number, msg: BrokerMsg): void {
    this.raw(encodeBrokerFrame(streamId, reqId, msg))
  }

  raw(bytes: Uint8Array): void {
    for (const cb of [...this.dataHandlers]) cb(bytes)
  }

  acks(streamId?: number): number[] {
    return this.sent
      .filter((s) => s.msg.kind === 'frameAck' && (streamId === undefined || s.streamId === streamId))
      .map((s) => (s.msg as Extract<ClientMsg, { kind: 'frameAck' }>).seq)
  }
}

function frame(seq: number): FrameUpdate {
  return {
    seq, epoch: 1, size: { cols: 80, rows: 24 }, firstActiveLine: 0, scrollbackLines: 0, scrollDelta: 0,
    cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: false },
    modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
    palette: null, rows: [packRow({ line: 0, runs: [{ colStart: 0, colLen: 1, text: 'x' }] })], imagesGen: 0,
    fullSync: seq === 1,
  }
}

const frameBytes = (streamId: number, seq: number) => encodeBrokerFrame(streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(seq) })

function cat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let at = 0
  for (const p of parts) {
    out.set(p, at)
    at += p.length
  }
  return out
}

const noSearch = { onSearchMatches: () => {}, onSearchDelta: () => {} }

describe('TerminalClient attachment', () => {
  it('reports only the installed reply while detached and isolates observer errors', async () => {
    const pipe = new SyncPipe()
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (error) => errors.push(error) })
    const source = await client.attachSession(1)
    const seen: unknown[] = []
    const failure = new Error('observer')
    const observe = (reply: unknown) => { seen.push(reply); throw failure }
    const first = source.setSearch('first', false, observe)
    const last = source.setSearch('last', false, observe)
    for (const { reqId, msg } of pipe.sent) {
      if (msg.kind === 'setSearch') pipe.push(source.streamId, reqId, {
        kind: 'searchMatches', epoch: 1, matches: [], truncated: false,
      })
    }
    expect(seen).toHaveLength(1)
    expect(errors).toEqual([failure])
    expect(seen[0]).toBe(await last)
    expect(seen[0]).not.toBe(await first)
    expect(client.isClosed).toBe(false)
    client.close()
  })

  it('requires a raw consumer and positive credit before sending Attach', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const flags = SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY
    await expect(client.attachSession(1, { flags })).rejects.toThrow(/onRawOutput/)
    await expect(client.attachSession(1, { flags: SubFlags.RAW_OUTPUT, initialOutputCredit: 64 })).rejects.toThrow(/onRawOutput/)
    await expect(client.attachSession(1, { flags, initialOutputCredit: 0, onRawOutput: () => {} })).rejects.toThrow(/credit/i)
    expect(pipe.sent.map((s) => s.msg.kind)).toEqual(['hello'])
    expect((await client.attachSession(1)).streamId).toBe(1)
    client.close()
  })

  it('returns consumed UTF-8 bytes even on callback error, then delivers post-exit output without granting more', async () => {
    const pipe = new SyncPipe()
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
    const credits = () => pipe.sent.flatMap(({ msg }) => msg.kind === 'outputCredit' ? [msg.bytes] : [])
    pipe.afterAttach = [
      { kind: 'output', text: 'あ🙂' }, { kind: 'outputDropped', bytes: 10 }, { kind: 'throttled', waitedUs: 2 },
    ]
    const seen: string[] = []
    const source = await client.attachSession(1, {
      flags: SubFlags.EVENTS | SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY,
      onRawOutput: (e) => {
        if (e.kind === 'output') {
          seen.push(e.text)
          if (e.text === 'あ🙂') throw new Error('raw consumer')
        } else if (e.kind === 'outputDropped') seen.push('dropped-' + e.bytes)
        else seen.push('wait-' + e.waitedUs)
      },
    })
    const attach = pipe.sent[1]!.msg
    expect(attach.kind === 'attach' && attach.initialOutputCredit).toBe(65536)
    expect(errors).toEqual([new Error('raw consumer')])
    expect(credits()).toEqual([7])
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => seen.push(e.kind) })
    for (const text of ['A', 'ß']) pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'last' })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'done' })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'ignored' })
    expect(seen).toEqual(['あ🙂', 'dropped-10', 'wait-2', 'A', 'ß', 'exited', 'last', 'streamClosed'])
    expect(credits()).toEqual([7, 1, 2])
    client.close()
  })

  it('stops credit when the raw consumer detaches in the callback', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT, initialOutputCredit: 1, onRawOutput: () => source.dispose(),
    })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text: '🙂' })
    expect(pipe.sent.map((s) => s.msg.kind)).toEqual(['hello', 'attach', 'detach'])
    client.close()
  })

  it('handles a one-byte window crossing a scalar and synchronous repeated credit', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const seen: string[] = []
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY,
      initialOutputCredit: 1,
      onRawOutput: (e) => { if (e.kind === 'output') seen.push(e.text) },
    })
    const credits: number[] = []
    pipe.hook = (id, _req, msg) => {
      if (msg.kind !== 'outputCredit') return
      credits.push(msg.bytes)
      if (credits.length < 4) pipe.push(id, PUSH_REQ_ID, { kind: 'output', text: 'ç' })
    }
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text: '🙂' })
    expect(credits).toEqual([4, 2, 2, 2])
    expect(seen).toEqual(['🙂', 'ç', 'ç', 'ç'])
    client.close()
  })

  it('isolates throwing callbacks throughout a completed handoff', async () => {
    const pipe = new SyncPipe()
    pipe.afterAttach = [
      { kind: 'title', title: 'early' },
      { kind: 'frame', frame: frame(1) },
      { kind: 'programStatusCleared', id: 'agent' },
      { kind: 'exited', exitCode: 0, signal: null, survivors: [] },
      { kind: 'streamClosed', reason: 'done' },
    ]
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
    const source = await client.attachSession(1, {
      flags: SubFlags.VIEW | SubFlags.EVENTS | SubFlags.RAW_OUTPUT,
      onRawOutput: () => {},
    })
    const seen: string[] = []
    source.subscribe({
      ...noSearch,
      onFrame: () => { throw new Error('frame') },
      onEvent(e) {
        seen.push(e.kind)
        if (e.kind === 'title' || e.kind === 'exited') throw new Error(e.kind)
      },
    })
    expect(seen).toEqual(['title', 'programStatusCleared', 'exited', 'streamClosed'])
    expect(errors).toEqual([new Error('title'), new Error('frame'), new Error('exited')])
    client.close()
  })

  it('does not let a nested subscriber steal the remaining handoff from the first reader', async () => {
    const pipe = new SyncPipe()
    pipe.afterAttach = [
      { kind: 'title', title: 'first' },
      { kind: 'programStatusCleared', id: 'agent' },
      { kind: 'frame', frame: frame(1) },
      { kind: 'exited', exitCode: 0, signal: null, survivors: [] },
    ]
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const first: string[] = []
    const second: string[] = []
    source.subscribe({
      ...noSearch, onFrame: () => first.push('frame'),
      onEvent(e) {
        first.push(e.kind)
        if (e.kind === 'title') source.subscribe({
          ...noSearch, onFrame: () => second.push('frame'), onEvent: (e) => second.push(e.kind),
        })
      },
    })
    expect(first).toEqual(['title', 'programStatusCleared', 'frame', 'exited'])
    expect(second).toEqual(['programStatusCleared', 'frame', 'exited'])
    client.close()
  })

  it('drains raw output received during handoff before transport close', async () => {
    const pipe = new SyncPipe()
    pipe.afterAttach = [{ kind: 'title', title: 'first' }, { kind: 'bell' }]
    const client = await TerminalClient.connect(pipe.stream)
    const seen: string[] = []
    const source = await client.attachSession(1, {
      flags: SubFlags.EVENTS | SubFlags.RAW_OUTPUT,
      onRawOutput: (e) => seen.push(e.kind),
    })
    source.subscribe({
      ...noSearch, onFrame: () => {},
      onEvent(e) {
        seen.push(e.kind)
        if (e.kind === 'title') {
          pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'hi' })
          pipe.stream.close()
          seen.push('return')
        }
      },
    })
    expect(seen).toEqual(['title', 'return', 'bell', 'output', 'streamClosed'])
    expect(pipe.sent.some(({ msg }) => msg.kind === 'outputCredit')).toBe(false)
  })

  it('keeps both exit and close when a raw session ends in the attach read', async () => {
    const pipe = new SyncPipe()
    pipe.afterAttach = [
      { kind: 'bell' },
      { kind: 'exited', exitCode: 0, signal: null, survivors: [] },
      { kind: 'output', text: 'tail' },
      { kind: 'streamClosed', reason: 'done' },
    ]
    const client = await TerminalClient.connect(pipe.stream)
    const raw: string[] = []
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT | SubFlags.EVENTS,
      onRawOutput: (e) => { if (e.kind === 'output') raw.push(e.text) },
    })
    const seen: string[] = []
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => seen.push(e.kind) })
    expect(raw).toEqual(['tail'])
    expect(seen).toEqual(['bell', 'exited', 'streamClosed'])
    expect(pipe.sent.map((s) => s.msg.kind)).toEqual(['hello', 'attach'])
    client.close()
  })

  it.each(['exited', 'streamClosed', 'live'] as const)('delivers the attach snapshot and pushes in order (%s)', async (end) => {
    const pipe = new SyncPipe()
    pipe.statuses = [{
      id: 'agent', state: 'working', kind: null, progress: 40, app: 'codex', title: 'Working',
      message: null, changed: 1, sinceMs: 1000, confirmed: 'matched',
    }]
    pipe.afterAttach = [
      { kind: 'title', title: 'shell' },
      { kind: 'frame', frame: frame(1) },
      { kind: 'programStatusCleared', id: 'agent' },
      { kind: 'frame', frame: frame(2) },
      { kind: 'bell' },
    ]
    if (end === 'exited') pipe.afterAttach = [...pipe.afterAttach, { kind: end, exitCode: 0, signal: null, survivors: [] }]
    if (end === 'streamClosed') pipe.afterAttach = [...pipe.afterAttach, { kind: end, reason: 'done' }]
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const active = new Set(source.initialStatuses.map((r) => r.id))
    expect([...active]).toEqual(['agent'])
    const seen: string[] = []
    const unsub = source.subscribe({
      ...noSearch,
      onFrame: (f) => seen.push('frame-' + f.seq),
      onEvent: (e) => {
        seen.push(e.kind)
        if (e.kind === 'programStatusCleared') active.delete(e.id)
        if (e.kind === 'title' && end === 'live') pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'cwdChanged', cwd: '/' })
      },
    })
    expect(seen).toEqual(['title', 'frame-1', 'programStatusCleared', 'frame-2', 'bell', end === 'live' ? 'cwdChanged' : end])
    expect(active.size).toBe(0)
    unsub()
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'bell' })
    const later: string[] = []
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => later.push(e.kind) })
    expect(later).toEqual(end === 'live' ? [] : [end])
    client.close()
  })

  it('ends only an overflowing stream and reports the handoff limit', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const slow = await client.attachSession(1)
    for (let i = 0; i < 300; i++) pipe.push(slow.streamId, PUSH_REQ_ID, { kind: 'bell' })
    const events: SessionEvent[] = []
    slow.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => events.push(e) })
    expect(events.at(-1)).toMatchObject({ kind: 'streamClosed', reason: expect.stringMatching(/limit/i) })
    expect(events.length).toBeLessThan(300)
    expect(pipe.sent.filter((s) => s.msg.kind === 'detach')).toHaveLength(1)
    const other = await client.attachSession(2)
    expect(other.streamId).not.toBe(slow.streamId)
    client.close()
  })

  it('also bounds a small number of large event payloads by encoded byte length', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const bytes = encodeBrokerFrame(source.streamId, PUSH_REQ_ID, { kind: 'title', title: 'é'.repeat(512 * 1024) })
    for (let i = 0; i < 9; i++) pipe.raw(bytes)
    const seen: string[] = []
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => seen.push(e.kind) })
    expect(seen.at(-1)).toEqual('streamClosed')
    expect(seen.length).toBeLessThan(10)
    client.close()
  })

  it('stops handing off side effects when the first subscriber unmounts mid-delivery', async () => {
    const pipe = new SyncPipe()
    pipe.afterAttach = [{ kind: 'title', title: 'shell' }, { kind: 'bell' }]
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    let unsubscribe!: () => void
    const seen: string[] = []
    source.subscribe({
      ...noSearch, onFrame: () => {},
      onEvent: (e) => { seen.push(e.kind); unsubscribe() },
    }, { onSubscribed: (u) => { unsubscribe = u } })
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => seen.push(e.kind) })
    expect(seen).toEqual(['title'])
    client.close()
  })
})

describe('TerminalClient dispatch on a synchronous transport', () => {
  it.each(['EOF', 'EPIPE', 'EOF then EPIPE'])('drains decoded frames and replies when output credit hits %s', async (failure) => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const seen: string[] = []
    const other = await client.attachSession(2)
    let lateRequest: Promise<unknown> | undefined
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT | SubFlags.EVENTS,
      onRawOutput(e) {
        if (e.kind !== 'output') return
        seen.push(e.text)
        if (e.text === 'b') {
          // No new requests or input may enter the queue while it drains.
          lateRequest = client.listSessions().catch((error: unknown) => error)
          pipe.push(other.streamId, PUSH_REQ_ID, { kind: 'bell' })
        }
      },
    })
    source.subscribe({ ...noSearch, onFrame() {}, onEvent: (e) => seen.push(e.kind) })
    other.subscribe({
      ...noSearch,
      onFrame: () => seen.push('frame'),
      onCommandsSnapshot: () => seen.push('reply'),
      onEvent: (e) => seen.push('other-' + e.kind),
    })
    const unanswered = client.listSessions().catch((error: unknown) => error)
    const commands = other.commands().catch((error: unknown) => error)
    const req = pipe.sent.at(-1)!.reqId
    const writes = pipe.writes
    pipe.hook = (_id, _req, msg) => {
      if (msg.kind !== 'outputCredit') return
      // A separate read that arrived before the write failed must follow the current one.
      pipe.push(other.streamId, PUSH_REQ_ID, { kind: 'title', title: 'last' })
      if (failure !== 'EPIPE') pipe.stream.close()
      if (failure !== 'EOF') throw new Error('EPIPE')
    }
    const push = (msg: BrokerMsg) => encodeBrokerFrame(source.streamId, PUSH_REQ_ID, msg)
    pipe.raw(cat(
      push({ kind: 'output', text: 'a' }),
      push({ kind: 'output', text: 'b' }),
      encodeBrokerFrame(other.streamId, req, { kind: 'commandsReply', commands: [] }),
      push({ kind: 'exited', exitCode: 0, signal: null, survivors: [] }),
      frameBytes(other.streamId, 1),
      push({ kind: 'output', text: 'tail' }),
      push({ kind: 'streamClosed', reason: 'ended' }),
    ))
    expect(seen).toEqual(['a', 'b', 'reply', 'exited', 'frame', 'tail', 'streamClosed', 'other-title', 'other-streamClosed'])
    expect(await commands).toEqual([])
    expect(await unanswered).toBeInstanceOf(DisconnectedError)
    expect(await lateRequest).toBeInstanceOf(DisconnectedError)
    expect(client.isClosed).toBe(true)
    client.close()
    expect(pipe.writes).toBe(writes + 1)
    expect(pipe.closeCalls).toBe(1)
  })

  it('drains output preceding a coalesced FIN without writing new credit or RPCs', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const seen: string[] = []
    let request: Promise<unknown> | undefined
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT,
      onRawOutput(e) {
        if (e.kind !== 'output') return
        seen.push(e.text)
        if (e.text === 'a') request = client.listSessions().catch((error: unknown) => error)
      },
    })
    source.subscribe({ ...noSearch, onFrame() {}, onEvent: (e) => seen.push(e.kind) })
    const writes = pipe.writes
    pipe.raw(cat(
      encodeBrokerFrame(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'a' }),
      encodeBrokerFrame(source.streamId, PUSH_REQ_ID, { kind: 'output', text: 'b' }),
      FIN_FRAME,
    ))
    expect(seen).toEqual(['a', 'b', 'streamClosed'])
    expect(await request).toBeInstanceOf(DisconnectedError)
    client.close()
    expect(pipe.writes).toBe(writes)
    expect(pipe.closeCalls).toBe(1)
  })

  it('lets an explicit close cancel the remaining decoded frames immediately', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const seen: string[] = []
    const source = await client.attachSession(1, {
      flags: SubFlags.RAW_OUTPUT,
      onRawOutput(e) {
        if (e.kind !== 'output') return
        seen.push(e.text)
        if (e.text === 'b') client.close()
      },
    })
    source.subscribe({ ...noSearch, onFrame() {}, onEvent: (e) => seen.push(e.kind) })
    pipe.hook = (_id, _req, msg) => { if (msg.kind === 'outputCredit') pipe.stream.close() }
    const writes = pipe.writes
    pipe.raw(cat(...['a', 'b', 'c'].map((text) => encodeBrokerFrame(source.streamId, PUSH_REQ_ID, { kind: 'output', text }))))
    expect(seen).toEqual(['a', 'b', 'streamClosed'])
    expect(pipe.writes).toBe(writes + 1)
    expect(pipe.closeCalls).toBe(1)
  })

  it('honors a reentrant RPC reply received before its write threw', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const seen: string[] = []
    let answer: Promise<unknown> | undefined
    pipe.hook = (id, req, msg) => {
      if (msg.kind !== 'commands') return
      pipe.push(id, req, { kind: 'commandsReply', commands: [] })
      throw new Error('EPIPE')
    }
    source.subscribe({
      ...noSearch, onFrame() {},
      onEvent(e) {
        seen.push(e.kind)
        if (e.kind === 'bell') answer = source.commands().catch((error: unknown) => error)
      },
      onCommandsSnapshot: () => seen.push('reply'),
    })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'bell' })
    expect(await answer).toEqual([])
    expect(seen).toEqual(['bell', 'reply', 'streamClosed'])
    expect(pipe.closeCalls).toBe(1)
  })

  it('delivers every frame of a broker that answers each FrameAck with the next frame, without recursing', async () => {
    const pipe = new SyncPipe()
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
    const source = await client.attachSession(1)
    const other = await client.attachSession(2)
    const N = 20_000
    let next = 2
    pipe.hook = (streamId, _reqId, msg) => {
      if (msg.kind === 'frameAck' && streamId === source.streamId && next <= N) pipe.push(streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(next++) })
    }
    const seen: number[] = []
    const events: SessionEvent[] = []
    source.subscribe({ ...noSearch, onFrame: (f) => seen.push(f.seq), onEvent: (e) => events.push(e) })
    other.subscribe({ ...noSearch, onFrame: () => {} })

    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })

    expect(seen.length).toBe(N)
    expect(seen.every((seq, i) => seq === i + 1)).toBe(true)
    expect(client.isClosed).toBe(false)
    expect(events).toEqual([])
    expect(errors).toEqual([])
    expect(pipe.acks(source.streamId).at(-1)).toBe(N)
    // The connection still answers.
    const listing = client.listSessions()
    pipe.push(CONTROL_STREAM_ID, pipe.sent.at(-1)!.reqId, { kind: 'sessionsList', sessions: [] })
    await expect(listing).resolves.toEqual([])
  })

  it('delivers a chunk that arrives during a callback after the rest of the chunk being dispatched', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const seen: number[] = []
    source.subscribe({
      ...noSearch,
      onFrame: (f) => {
        seen.push(f.seq)
        if (f.seq === 1) pipe.raw(frameBytes(source.streamId, 3))
      },
    })
    pipe.raw(cat(frameBytes(source.streamId, 1), frameBytes(source.streamId, 2)))

    expect(seen).toEqual([1, 2, 3])
    const acks = pipe.acks(source.streamId)
    expect(acks.at(-1)).toBe(3)
    for (let i = 1; i < acks.length; i += 1) expect(acks[i]!).toBeGreaterThanOrEqual(acks[i - 1]!)
  })

  it('keeps wire order for frames, events and close that arrive re-entrantly in separate chunks', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const log: string[] = []
    source.subscribe({
      ...noSearch,
      onFrame: (f) => {
        log.push(`frame:${f.seq}`)
        if (f.seq === 1) {
          pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'title', title: 't' })
          pipe.raw(frameBytes(source.streamId, 3))
        }
      },
      onEvent: (e) => log.push(`event:${e.kind}`),
    })
    pipe.raw(cat(frameBytes(source.streamId, 1), frameBytes(source.streamId, 2)))
    pipe.raw(FIN_FRAME)

    expect(log).toEqual(['frame:1', 'frame:2', 'event:title', 'frame:3', 'event:streamClosed'])
    expect(client.isClosed).toBe(true)
  })

  it.each(['output', 'close', 'unsubscribe'])(
    'a throwing error reporter during %s cannot interrupt peer callbacks, FIN or outstanding requests',
    async (stage) => {
      const pipe = new SyncPipe()
      const errors: unknown[] = []
      const seen: string[] = []
      const reporterFailure = new Error('reporter failed')
      const client = await TerminalClient.connect(pipe.stream, {
        onCallbackError(error) {
          errors.push(error)
          throw reporterFailure
        },
      })
      const first = await client.attachSession(1, {
        flags: SubFlags.EVENTS | SubFlags.RAW_OUTPUT, initialOutputCredit: 32,
        onRawOutput() {
          seen.push('output')
          if (stage === 'output') throw new Error('output failed')
        },
      })
      const peer = await client.attachSession(2)
      first.subscribe({
        ...noSearch, onFrame: () => {},
        onEvent: (e) => {
          seen.push(`first:${e.kind}`)
          if (stage === 'close') throw new Error('close failed')
        },
      })
      peer.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => seen.push(`peer:${e.kind}`) })
      pipe.unsubDataThrows = stage === 'unsubscribe'
      const rejected = client.listSessions().catch((err: unknown) => err)
      const log = vi.spyOn(console, 'error').mockImplementation(() => {})
      try {
        pipe.raw(cat(
          encodeBrokerFrame(first.streamId, PUSH_REQ_ID, { kind: 'output', text: 'a' }),
          encodeBrokerFrame(peer.streamId, PUSH_REQ_ID, { kind: 'bell' }),
          FIN_FRAME,
        ))
        expect(client.isClosed).toBe(true)
        expect(seen).toEqual(['output', 'peer:bell', 'first:streamClosed', 'peer:streamClosed'])
        expect(await rejected).toBeInstanceOf(DisconnectedError)
        expect(errors).toHaveLength(1)
        expect(log).toHaveBeenCalledWith(expect.any(String), reporterFailure)
      } finally {
        log.mockRestore()
      }
    },
  )

  it('completes a close even when unsubscribing from the transport throws', async () => {
    const pipe = new SyncPipe()
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
    const source = await client.attachSession(1)
    const events: string[] = []
    source.subscribe({ ...noSearch, onFrame: () => {}, onEvent: (e) => events.push(e.kind) })
    const listing = client.listSessions()
    pipe.unsubDataThrows = true

    pipe.raw(FIN_FRAME)

    expect(client.isClosed).toBe(true)
    await expect(listing).rejects.toBeInstanceOf(DisconnectedError)
    expect(events).toEqual(['streamClosed'])
    expect(errors.length).toBe(1)
  })
})

describe('BrokerSessionSource frame credit', () => {
  it('returns credit for a frame a manualAck subscriber threw on, since that subscriber will not ack it', async () => {
    const pipe = new SyncPipe()
    const errors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
    const source = await client.attachSession(1)
    source.subscribe({ ...noSearch, onFrame: () => { throw new Error('boom') } }, { manualAck: true })

    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(2) })

    expect(errors.length).toBe(2)
    expect(pipe.acks(source.streamId).at(-1)).toBe(2)
  })

  it('still waits for a manualAck subscriber that took the frame, and for one that acks from inside onFrame', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    source.subscribe({ ...noSearch, onFrame: () => {} }, { manualAck: true })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    expect(pipe.acks(source.streamId)).toEqual([])
    source.ackFrame(1)
    expect(pipe.acks(source.streamId)).toEqual([1])

    const eager = await client.attachSession(2)
    eager.subscribe({ ...noSearch, onFrame: (f) => eager.ackFrame(f.seq) }, { manualAck: true })
    pipe.push(eager.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    pipe.push(eager.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(2) })
    expect(pipe.acks(eager.streamId)).toEqual([1, 2])
  })

  it('holds an explicit maxInFlightFrames exactly, and scales the default from 2 up to 4 as frames slow', async () => {
    let now = 0
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream, { nowMs: () => now })
    const one = await client.attachSession(1, { maxInFlightFrames: 1 })
    const eight = await client.attachSession(2, { maxInFlightFrames: 8 })
    const auto = await client.attachSession(3)
    for (const s of [one, eight, auto]) s.subscribe({ ...noSearch, onFrame: () => {} })

    const credits = () => [one, eight, auto].map((s) => s.currentCredit().maxFrames)
    expect(credits()).toEqual([1, 8, 2])
    const feed = (seq: number, gapMs: number) => {
      now += gapMs
      for (const s of [one, eight, auto]) pipe.push(s.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(seq) })
    }
    for (let seq = 1; seq <= 4; seq += 1) feed(seq, 8)
    expect(credits()).toEqual([1, 8, 2])
    for (let seq = 5; seq <= 12; seq += 1) feed(seq, 250)
    expect(auto.estimatedFrameIntervalMs).toBeGreaterThan(100)
    expect(credits()).toEqual([1, 8, 4])
    // Every FrameAck the broker saw for an explicit stream advertised exactly what was configured.
    const advertised = (streamId: number) => pipe.sent
      .filter((s) => s.streamId === streamId && s.msg.kind === 'frameAck')
      .map((s) => (s.msg as Extract<ClientMsg, { kind: 'frameAck' }>).credit.maxFrames)
    expect(new Set(advertised(one.streamId))).toEqual(new Set([1]))
    expect(new Set(advertised(eight.streamId))).toEqual(new Set([8]))
    expect(Math.max(...advertised(auto.streamId))).toBe(4)
  })

  it('does not keep a subscription whose onSubscribed threw', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const seen: number[] = []
    expect(() => source.subscribe(
      { ...noSearch, onFrame: (f) => seen.push(f.seq) },
      { manualAck: true, onSubscribed: () => { throw new Error('host failed') } },
    )).toThrow('host failed')
    const later: number[] = []
    source.subscribe({ ...noSearch, onFrame: (f) => later.push(f.seq) })

    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })

    expect(seen).toEqual([])
    expect(later).toEqual([1])
    // The abandoned manualAck subscription owes nothing, so the frame's credit comes straight back.
    expect(pipe.acks(source.streamId)).toEqual([1])
  })
})

describe('BrokerSessionSource search', () => {
  it('keeps delivering search pushes after a SetSearch that never reached the broker', async () => {
    const pipe = new SyncPipe()
    const client = await TerminalClient.connect(pipe.stream)
    const source = await client.attachSession(1)
    const deltas: number[] = []
    source.subscribe({ onFrame: () => {}, onSearchMatches: () => {}, onSearchDelta: (p) => deltas.push(p.fromLine) })

    await expect(source.setSearch('x'.repeat(5000), false)).rejects.toThrow(/search query/)
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'searchDelta', epoch: 1, fromLine: 3, toLine: 4, added: [], truncated: false })

    expect(deltas).toEqual([3])
  })
})
