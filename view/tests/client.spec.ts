import { describe, expect, it } from 'vitest'
import {
  BrokerError,
  CONTROL_STREAM_ID,
  DisconnectedError,
  FIN_FRAME,
  FrameDecoder,
  PROTOCOL_VERSION,
  PUSH_REQ_ID,
  SubFlags,
  TerminalClient,
  computeClientProof,
  computeServerProof,
  decodeClientMsg,
  encodeBrokerFrame,
  packRow,
  sha256,
  type BrokerMsg,
  type ByteStream,
  type ClientMsg,
  type FrameUpdate,
  type SourceSink,
} from '../src/index.ts'

class MockBrokerPipe {
  readonly sentToBroker: Array<{ readonly streamId: number; readonly reqId: number; readonly msg: ClientMsg }> = []
  finSeen = false
  closed = false

  private readonly decoder = new FrameDecoder()
  private readonly dataHandlers = new Set<(chunk: Uint8Array) => void>()
  private readonly closeHandlers = new Set<() => void>()
  onClientFrame?: (streamId: number, reqId: number, msg: ClientMsg) => void

  readonly stream: ByteStream = {
    write: (bytes) => {
      if (this.closed) return
      const frames = this.decoder.push(bytes)
      for (const f of frames) {
        if (f.kind === 'fin') {
          this.finSeen = true
          continue
        }
        const msg = decodeClientMsg(f.header.msgType, f.payload)
        this.sentToBroker.push({ streamId: f.header.streamId, reqId: f.header.reqId, msg })
        this.onClientFrame?.(f.header.streamId, f.header.reqId, msg)
      }
    },
    onData: (cb) => {
      this.dataHandlers.add(cb)
      return () => this.dataHandlers.delete(cb)
    },
    onClose: (cb) => {
      this.closeHandlers.add(cb)
      return () => this.closeHandlers.delete(cb)
    },
    close: () => {
      if (this.closed) return
      this.closed = true
      for (const cb of this.closeHandlers) cb()
    },
  }

  pushBroker(streamId: number, reqId: number, msg: BrokerMsg): void {
    const wire = encodeBrokerFrame(streamId, reqId, msg)
    for (const cb of this.dataHandlers) cb(wire)
  }

  pushRaw(bytes: Uint8Array): void {
    for (const cb of this.dataHandlers) cb(bytes)
  }

  pushFin(): void {
    for (const cb of this.dataHandlers) cb(FIN_FRAME)
  }
}

function sampleFrame(seq: number, lineText = 'hello'): FrameUpdate {
  return {
    seq,
    epoch: 1,
    size: { cols: 80, rows: 24 },
    firstActiveLine: 0,
    scrollbackLines: 0,
    scrollDelta: 0,
    cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: false },
    modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
    palette: null,
    rows: [packRow({ line: 0, runs: [{ colStart: 0, colLen: lineText.length, text: lineText }] })],
    imagesGen: 0,
    fullSync: seq === 1,
  }
}

describe('TerminalClient & BrokerSessionSource', () => {
  it('completes mutual HMAC-SHA256 handshake and rejects auth downgrade or wrong server HMAC', async () => {
    const secret = new Uint8Array(32).fill(0x5a)
    const clientNonce = new Uint8Array(32).fill(0x11)
    const serverNonce = new Uint8Array(32).fill(0x22)

    // 1. Happy mutual HMAC handshake
    const pipe = new MockBrokerPipe()
    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: true,
          serverNonce,
          wordDelimiters: ' /:',
          capabilities: 0x07,
        })
      } else if (msg.kind === 'authProof') {
        expect(msg.hmac).toEqual(computeClientProof(secret, clientNonce, serverNonce))
        pipe.pushBroker(streamId, reqId, {
          kind: 'authOk',
          serverHmac: computeServerProof(secret, serverNonce, clientNonce),
        })
      }
    }

    const client = await TerminalClient.connect(pipe.stream, {
      authSecret: secret,
      nonce: () => clientNonce,
    })
    expect(client.wordDelimiters).toBe(' /:')
    expect(client.capabilities).toBe(0x07)
    client.close()
    expect(pipe.finSeen).toBe(true)

    // 2. Rejects auth downgrade when client configured authSecret but server says authRequired: false
    const downgradePipe = new MockBrokerPipe()
    downgradePipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        downgradePipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce,
          wordDelimiters: ' ',
          capabilities: 0,
        })
      }
    }
    await expect(
      TerminalClient.connect(downgradePipe.stream, { authSecret: secret, nonce: () => clientNonce }),
    ).rejects.toThrow(/downgraded authentication/i)

    // 3. Rejects forged server HMAC
    const forgedPipe = new MockBrokerPipe()
    forgedPipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        forgedPipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: true,
          serverNonce,
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'authProof') {
        forgedPipe.pushBroker(streamId, reqId, {
          kind: 'authOk',
          serverHmac: new Uint8Array(32).fill(0xff),
        })
      }
    }
    await expect(
      TerminalClient.connect(forgedPipe.stream, { authSecret: secret, nonce: () => clientNonce }),
    ).rejects.toThrow(/mutual HMAC/i)
  })

  it('multiplexes multiple sessions, paces BDP FrameCredit, pauses when hidden, and pipelines 64 KiB image blobs', async () => {
    const pipe = new MockBrokerPipe()
    let now = 100
    // 140 KiB blob => 3 chunks (64 KiB + 64 KiB + 12 KiB)
    const blobBytes = new Uint8Array(65_536 * 2 + 12_345)
    for (let i = 0; i < blobBytes.length; i += 1) blobBytes[i] = (i * 17) & 0xff
    const blobHash = sha256(blobBytes)

    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' \t',
          capabilities: 1,
        })
      } else if (msg.kind === 'attach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          epoch: 1,
          size: { cols: 80, rows: 24 },
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      } else if (msg.kind === 'detach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, { kind: 'ok' })
      } else if (msg.kind === 'getImageBlob') {
        const end = Math.min(blobBytes.length, msg.offset + msg.maxBytes)
        pipe.pushBroker(streamId, reqId, {
          kind: 'imageBlobChunk',
          blob: msg.blob,
          encoding: 'png',
          totalBytes: blobBytes.length,
          offset: msg.offset,
          data: blobBytes.subarray(msg.offset, end),
        })
      } else if (msg.kind === 'paste') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'pasted',
          outcome: msg.allowUnsafe ? 'pasted' : 'unsafe',
        })
      } else if (msg.kind === 'listSessions') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, { kind: 'error', code: 'busy', message: 'busy' })
      }
    }

    const client = await TerminalClient.connect(pipe.stream, { nowMs: () => now })
    const s1 = await client.attachSession(10, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    const s2 = await client.attachSession(20, { flags: SubFlags.VIEW })
    expect(s1.streamId).not.toBe(s2.streamId)

    // Subscribe with manualAck like TerminalView
    const received: FrameUpdate[] = []
    const unsub = s1.subscribe(
      {
        onFrame: (f) => received.push(f),
        onSearchMatches: () => {},
        onSearchDelta: () => {},
      },
      { manualAck: true },
    )

    pipe.pushBroker(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'alpha') })
    expect(received).toHaveLength(1)
    // No FrameAck sent yet while manualAck subscriber hasn't painted
    expect(pipe.sentToBroker.filter((m) => m.msg.kind === 'frameAck')).toHaveLength(0)

    s1.ackFrame(1)
    const acks1 = pipe.sentToBroker.filter((m) => m.msg.kind === 'frameAck')
    expect(acks1).toHaveLength(1)
    if (acks1[0]!.msg.kind === 'frameAck') {
      expect(acks1[0]!.msg.seq).toBe(1)
      expect(acks1[0]!.msg.credit.maxFrames).toBeGreaterThan(0)
    }

    // Hiding the viewport immediately sends FrameAck with maxFrames = 0 to pause broker emission
    s1.sendViewportHint({
      size: { cols: 80, rows: 24 },
      cellPx: { width: 10, height: 20 },
      visible: false,
      focused: false,
    })
    const lastAck = pipe.sentToBroker.filter((m) => m.msg.kind === 'frameAck').at(-1)!
    if (lastAck.msg.kind === 'frameAck') {
      expect(lastAck.msg.credit.maxFrames).toBe(0)
    }

    // Attaching hidden (`visible: false`, so initialFrameCredit.maxFrames === 0) and later becoming
    // visible BEFORE frame 1 arrives must immediately grant credit via FrameAck(seq=0, maxFrames>0)!
    const hiddenSource = await client.attachSession(30, {
      flags: SubFlags.VIEW | SubFlags.EVENTS,
      initialViewport: {
        size: { cols: 80, rows: 24 },
        cellPx: { width: 10, height: 20 },
        visible: false,
        focused: false,
      },
    })
    const hiddenEvents: string[] = []
    hiddenSource.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => hiddenEvents.push(ev.kind),
    })
    const acksBeforeReveal = pipe.sentToBroker.filter(
      (m) => m.streamId === hiddenSource.streamId && m.msg.kind === 'frameAck',
    ).length
    hiddenSource.sendViewportHint({
      size: { cols: 80, rows: 24 },
      cellPx: { width: 10, height: 20 },
      visible: true,
      focused: true,
    })
    const revealAcks = pipe.sentToBroker.filter(
      (m) => m.streamId === hiddenSource.streamId && m.msg.kind === 'frameAck',
    )
    expect(revealAcks.length).toBe(acksBeforeReveal + 1)
    const revealAck = revealAcks.at(-1)!
    if (revealAck.msg.kind === 'frameAck') {
      expect(revealAck.msg.seq).toBe(0)
      expect(revealAck.msg.credit.maxFrames).toBeGreaterThan(0)
    }
    // programStatusCleared forwards cleanly as a SessionEvent
    pipe.pushBroker(hiddenSource.streamId, PUSH_REQ_ID, { kind: 'programStatusCleared', id: 'agent-1' })
    expect(hiddenEvents).toContain('programStatusCleared')

    // Unsolicited stream-scoped Error push (e.g., PTY write rejected on exited/rewound session)
    // must NOT dispose the stream or close the multiplexed connection!
    pipe.pushBroker(hiddenSource.streamId, PUSH_REQ_ID, { kind: 'error', code: 'pty', message: 'PTY write rejected' })
    expect(client.isClosed).toBe(false)
    expect(hiddenEvents).not.toContain('streamClosed')
    pipe.pushBroker(hiddenSource.streamId, PUSH_REQ_ID, { kind: 'bell' })
    expect(hiddenEvents).toContain('bell')

    // Oversized search / wait needles (> 4 KiB) reject locally BEFORE sending any frame to the broker!
    const sentBeforeOversized = pipe.sentToBroker.length
    const hugeNeedle = 'x'.repeat(4097)
    await expect(hiddenSource.setSearch(hugeNeedle, false)).rejects.toThrow(/limit exceeded/i)
    await expect(client.wait(30, { kind: 'text', needle: hugeNeedle }, 1000)).rejects.toThrow(/limit exceeded/i)
    expect(pipe.sentToBroker.length).toBe(sentBeforeOversized)
    expect(client.isClosed).toBe(false)

    hiddenSource.dispose()

    // Pipelined 64 KiB image blob reassembly
    const blob = await s1.getImageBlob(blobHash)
    expect(blob.encoding).toBe('png')
    expect(blob.bytes.length).toBe(blobBytes.length)
    expect(blob.bytes[0]).toBe(blobBytes[0])
    expect(blob.bytes.at(-1)).toBe(blobBytes.at(-1))

    // Error propagation as typed BrokerError
    await expect(client.listSessions()).rejects.toBeInstanceOf(BrokerError)

    // Paste unsafe/allowUnsafe round-trip
    expect(await s1.paste('rm -rf /\n', false)).toBe('unsafe')
    expect(await s1.paste('rm -rf /\n', true)).toBe('pasted')

    // DisconnectedError when broker sends FIN
    unsub()
    const pending = s2.fetchRows(1, 0, 10)
    pipe.pushFin()
    await expect(pending).rejects.toBeInstanceOf(DisconnectedError)
  })

  it('rejects 0-byte/short/mismatched-hash image chunks, FIN piggybacked on HelloOk, and post-dispose calls', async () => {
    // 1. FIN arriving in same chunk right after HelloOk marks returned client closed
    const finPipe = new MockBrokerPipe()
    finPipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        const helloOk = encodeBrokerFrame(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
        const combined = new Uint8Array(helloOk.length + FIN_FRAME.length)
        combined.set(helloOk, 0)
        combined.set(FIN_FRAME, helloOk.length)
        // Push both in one read chunk
        finPipe.stream.onData(() => {}) // no-op
        ;(finPipe as unknown as { dataHandlers: Set<(c: Uint8Array) => void> }).dataHandlers.forEach((cb) => cb(combined))
      }
    }
    const cFin = await TerminalClient.connect(finPipe.stream)
    expect(cFin.isClosed).toBe(true)

    // 2. Hostile 0-byte initial chunk for totalBytes = 64 MiB fails fast without OOM/hang
    const imgPipe = new MockBrokerPipe()
    const wantedBlob = new Uint8Array(32).fill(0x42)
    let mode: 'zero' | 'wrongHash' | 'corruptBody' = 'zero'
    imgPipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        imgPipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        imgPipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          epoch: 1,
          size: { cols: 80, rows: 24 },
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      } else if (msg.kind === 'getImageBlob') {
        imgPipe.pushBroker(streamId, reqId, {
          kind: 'imageBlobChunk',
          blob: mode === 'wrongHash' ? new Uint8Array(32).fill(0x99) : msg.blob,
          encoding: 'png',
          totalBytes: mode === 'zero' ? 64 * 1024 * 1024 : 4,
          offset: 0,
          data: mode === 'zero' ? new Uint8Array(0) : new Uint8Array([1, 2, 3, 4]),
        })
      }
    }
    const client = await TerminalClient.connect(imgPipe.stream)
    const session = await client.attachSession(1)
    await expect(session.getImageBlob(wantedBlob)).rejects.toThrow(/short initial image blob chunk/i)
    mode = 'wrongHash'
    await expect(session.getImageBlob(wantedBlob)).rejects.toThrow(/hash mismatch/i)
    mode = 'corruptBody'
    await expect(session.getImageBlob(wantedBlob)).rejects.toThrow(/SHA-256 mismatch/i)

    session.dispose()
    await expect(session.commands()).rejects.toBeInstanceOf(DisconnectedError)
    client.close()
  })

  it('cleans up stream on exited when !RAW_OUTPUT and enforces MAX_CLIENT_NAME_BYTES', async () => {
    const pipe = new MockBrokerPipe()
    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses:
            msg.session === 1
              ? [
                  {
                    id: '',
                    state: 'working',
                    kind: null,
                    progress: 40,
                    app: 'codex',
                    title: 'Working',
                    message: null,
                    changed: 1,
                    sinceMs: 1000,
                    confirmed: 'matched',
                  },
                ]
              : [],
        })
      }
    }

    // Overlong clientName (> 256 bytes) rejected before connecting
    const badPipe = new MockBrokerPipe()
    await expect(
      TerminalClient.connect(badPipe.stream, { clientName: 'a'.repeat(257) }),
    ).rejects.toThrow(/limit exceeded/i)

    const client = await TerminalClient.connect(pipe.stream, { clientName: 'a'.repeat(256) })
    const viewOnly = await client.attachSession(1, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    const rawAlso = await client.attachSession(2, {
      flags: SubFlags.VIEW | SubFlags.EVENTS | SubFlags.RAW_OUTPUT, onRawOutput: () => {},
    })
    expect(viewOnly.initialStatuses).toHaveLength(1)
    expect(viewOnly.initialStatuses[0]?.app).toBe('codex')
    expect(rawAlso.initialStatuses).toHaveLength(0)

    // Pending RPC on non-RAW_OUTPUT stream rejects immediately on Exited (broker suppresses redundant StreamClosed)
    // and marks BrokerSessionSource locally disposed without emitting a synthetic streamClosed.
    const viewEvents: string[] = []
    viewOnly.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => viewEvents.push(ev.kind),
    })
    const pendingView = viewOnly.fetchRows(1, 0, 10)
    pipe.pushBroker(viewOnly.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    await expect(pendingView).rejects.toBeInstanceOf(DisconnectedError)
    expect(viewEvents).toEqual(['exited'])
    const sentAfterExit = pipe.sentToBroker.length
    await expect(viewOnly.fetchRows(1, 0, 10)).rejects.toBeInstanceOf(DisconnectedError)
    viewOnly.sendKey({
      code: 'KeyA',
      action: 'press',
      modifiers: 0,
      text: 'a',
      unshiftedCodepoint: 97,
      composed: false,
    })
    expect(pipe.sentToBroker.length).toBe(sentAfterExit)

    // Pending RPC on RAW_OUTPUT stream stays alive across Exited until trailing StreamClosed arrives
    const rawEvents: string[] = []
    rawAlso.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => rawEvents.push(ev.kind),
    })
    const pendingRaw = rawAlso.fetchRows(1, 0, 10)
    pipe.pushBroker(rawAlso.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    pipe.pushBroker(rawAlso.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'session ended' })
    await expect(pendingRaw).rejects.toBeInstanceOf(DisconnectedError)
    expect(rawEvents).toEqual(['exited', 'streamClosed'])

    // L9: if an earlier frame in a multi-frame chunk closes the client, remaining frames are NOT dispatched!
    const multiPipe = new MockBrokerPipe()
    multiPipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        multiPipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        multiPipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      }
    }
    const cMulti = await TerminalClient.connect(multiPipe.stream)
    const sMulti = await cMulti.attachSession(9, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    const seenEvents: string[] = []
    sMulti.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        seenEvents.push(ev.kind)
        if (ev.kind === 'bell') cMulti.close()
      },
    })
    const f1 = encodeBrokerFrame(sMulti.streamId, PUSH_REQ_ID, { kind: 'bell' })
    const f2 = encodeBrokerFrame(sMulti.streamId, PUSH_REQ_ID, { kind: 'title', title: 'must-not-dispatch' })
    const combined = new Uint8Array(f1.length + f2.length)
    combined.set(f1, 0)
    combined.set(f2, f1.length)
    ;(multiPipe as unknown as { dataHandlers: Set<(c: Uint8Array) => void> }).dataHandlers.forEach((cb) => cb(combined))
    expect(seenEvents).toEqual(['bell', 'streamClosed'])

    client.close()
  })

  it('replays buffered final frame and terminal event to late subscribe()rs and coalesces >8 unsubscribed deltas losslessly', async () => {
    const pipe = new MockBrokerPipe()
    const attachCredits: number[] = []
    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        attachCredits.push(msg.initialFrameCredit.maxFrames)
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 4 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      }
    }

    const client = await TerminalClient.connect(pipe.stream)

    // 1. Fast-exit race (H2): final FrameUpdate + Exited arrive BEFORE subscribe()
    const fastExit = await client.attachSession(101, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    pipe.pushBroker(fastExit.streamId, PUSH_REQ_ID, {
      kind: 'frame',
      frame: { ...sampleFrame(1, 'final output'), fullSync: true },
    })
    pipe.pushBroker(fastExit.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 42, signal: null, survivors: [] })

    const lateFrames: FrameUpdate[] = []
    const lateEvents: string[] = []
    let lateExitCode: number | null = null
    const unsubFast = fastExit.subscribe({
      onFrame: (f) => lateFrames.push(f),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        lateEvents.push(ev.kind)
        if (ev.kind === 'exited') lateExitCode = ev.exitCode
      },
    })
    expect(lateFrames).toHaveLength(1)
    expect(lateFrames[0]!.rows[0]!.text).toBe('final output')
    expect(lateEvents).toEqual(['exited'])
    expect(lateExitCode).toBe(42)
    unsubFast()

    // 2. streamClosed before subscribe() also replays cleanly
    const closedEarly = await client.attachSession(102, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    pipe.pushBroker(closedEarly.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'broker shutting down' })
    const closedEvents: string[] = []
    closedEarly.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        if (ev.kind === 'streamClosed') closedEvents.push(ev.reason)
      },
    })
    expect(closedEvents).toEqual(['broker shutting down'])

    // 3. Unsubscribed frame buffering: initialFrameCredit.maxFrames capped <= 8, and >8 delta frames
    //    coalesce losslessly without dropping earlier active rows or palette overrides!
    const burst = await client.attachSession(103, {
      flags: SubFlags.VIEW | SubFlags.EVENTS,
      maxInFlightFrames: 32,
    })
    expect(attachCredits.at(-1)).toBe(8)
    // Frame 1 (fullSync) sets row 0 + palette override
    pipe.pushBroker(burst.streamId, PUSH_REQ_ID, {
      kind: 'frame',
      frame: {
        ...sampleFrame(1, 'row0-base'),
        size: { cols: 80, rows: 4 },
        fullSync: true,
        palette: { fg: 0x112233, bg: null, cursor: null, palette: [] },
        rows: [
          packRow({ line: 0, runs: [{ colStart: 0, colLen: 9, text: 'row0-base' }] }),
          packRow({ line: 1, runs: [{ colStart: 0, colLen: 9, text: 'row1-base' }] }),
        ],
      },
    })
    // Frames 2..12 are delta frames updating row 2 and row 3 while row 0 and row 1 stay untouched
    for (let seq = 2; seq <= 12; seq += 1) {
      const text = `delta-${seq}`
      pipe.pushBroker(burst.streamId, PUSH_REQ_ID, {
        kind: 'frame',
        frame: {
          ...sampleFrame(seq, text),
          size: { cols: 80, rows: 4 },
          fullSync: false,
          rows: [packRow({ line: seq % 2 === 0 ? 2 : 3, runs: [{ colStart: 0, colLen: text.length, text }] })],
        },
      })
    }
    const burstFrames: FrameUpdate[] = []
    burst.subscribe({
      onFrame: (f) => burstFrames.push(f),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    // Coalesced frame must retain row 0, row 1, latest row 2 (delta-12), latest row 3 (delta-11), and palette!
    const allRows = new Map<number, string>()
    let sawPaletteFg: number | null = null
    for (const f of burstFrames) {
      if (f.palette?.fg !== null && f.palette?.fg !== undefined) sawPaletteFg = f.palette.fg
      for (const r of f.rows) allRows.set(r.line, r.text)
    }
    expect(allRows.get(0)).toBe('row0-base')
    expect(allRows.get(1)).toBe('row1-base')
    expect(allRows.get(2)).toBe('delta-12')
    expect(allRows.get(3)).toBe('delta-11')
    expect(sawPaletteFg).toBe(0x112233)
    expect(burstFrames.at(-1)?.seq).toBe(12)
    expect(burstFrames[0]!.fullSync).toBe(true)
    expect(burstFrames[0]!.scrollDelta).toBe(0)

    // 4. Re-entrant client.close() or source.dispose() inside onFrame during subscribe() replay
    //    must stop replaying subsequent buffered frames and must NOT deliver duplicate/spurious streamClosed!
    const reentrantClose = await client.attachSession(104, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    pipe.pushBroker(reentrantClose.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'first') })
    pipe.pushBroker(reentrantClose.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'second') })
    const reentrantDisposeFrames: number[] = []
    const reentrantDisposeEvents: string[] = []
    reentrantClose.subscribe({
      onFrame: (f) => {
        reentrantDisposeFrames.push(f.seq)
        reentrantClose.dispose()
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => reentrantDisposeEvents.push(ev.kind),
    })
    expect(reentrantDisposeFrames).toEqual([1])
    expect(reentrantDisposeEvents).toEqual([])

    // 5. hasRawOutput: true with exited BEFORE subscribe() replays exited once and stays open for trailing streamClosed
    const rawLate = await client.attachSession(105, {
      flags: SubFlags.VIEW | SubFlags.EVENTS | SubFlags.RAW_OUTPUT,
      onRawOutput: () => {},
    })
    pipe.pushBroker(rawLate.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    const rawLateEvents: string[] = []
    rawLate.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => rawLateEvents.push(ev.kind),
    })
    expect(rawLateEvents).toEqual(['exited'])
    pipe.pushBroker(rawLate.streamId, PUSH_REQ_ID, { kind: 'streamClosed', reason: 'done' })
    expect(rawLateEvents).toEqual(['exited', 'streamClosed'])

    // 6. Coalesced non-fullSync delta frames preserve positive scrollDelta floor when firstActiveLine advances
    //    even if a later frame has negative scrollDelta (so RowStore doubts scrolled-off rows) and clamp signed i32.
    const scrollBurst = await client.attachSession(106, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    for (let seq = 1; seq <= 10; seq += 1) {
      pipe.pushBroker(scrollBurst.streamId, PUSH_REQ_ID, {
        kind: 'frame',
        frame: {
          ...sampleFrame(seq, `line-${seq}`),
          fullSync: false,
          firstActiveLine: seq === 1 ? 0 : 2,
          scrollbackLines: seq === 1 ? 0 : 2,
          scrollDelta: seq === 2 ? 2 : seq === 3 ? -2 : 0,
          rows: [packRow({ line: seq === 1 ? 0 : 2, runs: [{ colStart: 0, colLen: 6, text: `line-${seq}` }] })],
        },
      })
    }
    const scrollCoalesced: FrameUpdate[] = []
    scrollBurst.subscribe({
      onFrame: (f) => scrollCoalesced.push(f),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    expect(scrollCoalesced[0]!.firstActiveLine).toBe(2)
    expect(scrollCoalesced[0]!.scrollDelta).toBeGreaterThan(0)
    expect(scrollCoalesced[0]!.scrollDelta).toBeLessThanOrEqual(0x7fffffff)

    // 7. Re-entrant client.close() inside onFrame during replay delivers streamClosed at most once!
    const reentrantClientClose = await client.attachSession(107, { flags: SubFlags.VIEW | SubFlags.EVENTS })
    pipe.pushBroker(reentrantClientClose.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'f1') })
    pipe.pushBroker(reentrantClientClose.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'f2') })
    const closeFrames: number[] = []
    const closeEvents: string[] = []
    reentrantClientClose.subscribe({
      onFrame: (f) => {
        closeFrames.push(f.seq)
        client.close()
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => closeEvents.push(ev.kind),
    })
    expect(closeFrames).toEqual([1])
    expect(closeEvents).toEqual(['streamClosed'])

    client.close()
  })

  it('re-prepends undelivered replay frames on re-entrant unsub, guards auto-ack on sinks.size > 0, snapshots sinks, and clamps maxInFlightFrames to u16', async () => {
    const pipe = new MockBrokerPipe()
    const acks: Array<{ streamId: number; seq: number; maxFrames: number }> = []
    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      } else if (msg.kind === 'frameAck') {
        acks.push({ streamId, seq: msg.seq, maxFrames: msg.credit.maxFrames })
      }
    }

    const client = await TerminalClient.connect(pipe.stream, { clientName: 'reentrancy-test' })

    // 1. L8: maxInFlightFrames > 0xffff clamps to 0xffff (valid u16)
    const clamped = await client.attachSession(201, { maxInFlightFrames: 100_000 })
    const clampedSub = clamped.subscribe({ onFrame: () => {}, onSearchMatches: () => {}, onSearchDelta: () => {} })
    expect(clamped.currentCredit().maxFrames).toBe(0xffff)
    clampedSub()

    // 2. H4: Manual-ack sole sink unsubscribing inside live onFrame MUST NOT auto-ack!
    const acksBefore = acks.length
    const manualOnly = await client.attachSession(203)
    const manualSeen: number[] = []
    const unsubManual = manualOnly.subscribe(
      {
        onFrame: (f) => {
          manualSeen.push(f.seq)
          if (f.seq === 1) unsubManual()
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
      },
      { manualAck: true },
    )
    pipe.pushBroker(manualOnly.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'live1') })
    expect(manualSeen).toEqual([1])
    // Because zero sinks remain after unsubManual(), NEITHER unsub() NOR handleStreamMessage() may auto-ack!
    expect(acks.length).toBe(acksBefore)

    // 3. H4: Snapshot `[...this.sinks]` skips sibling sink removed during live frame dispatch
    const snapA: number[] = []
    const snapB: number[] = []
    let unsubB!: () => void
    const liveSnap = await client.attachSession(204)
    const unsubA = liveSnap.subscribe({
      onFrame: (f) => {
        snapA.push(f.seq)
        unsubB()
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    unsubB = liveSnap.subscribe({
      onFrame: (f) => snapB.push(f.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    pipe.pushBroker(liveSnap.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'snap') })
    expect(snapA).toEqual([1])
    expect(snapB).toEqual([])
    unsubA()

    // 4. H4: Re-entrant unsubscribe during multi-frame subscribe() replay preserves undelivered frames
    //    [2, 3] for the next subscriber, after the screen so far, AND does not auto-ack when zero sinks remain!
    const replay = await client.attachSession(202)
    pipe.pushBroker(replay.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'f1') })
    pipe.pushBroker(replay.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'f2') })
    pipe.pushBroker(replay.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(3, 'f3') })
    const replaySeen1: number[] = []
    const replaySeen2: number[] = []
    let unsubSame!: () => void
    const sameSink = {
      onFrame: (f: FrameUpdate) => {
        replaySeen1.push(f.seq)
        if (f.seq === 1) unsubSame()
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    }
    const acksBeforeReplay = acks.length
    replay.subscribe(sameSink, { manualAck: true, onSubscribed: (u) => { unsubSame = u } })
    expect(replaySeen1).toEqual([1])
    expect(acks.length).toBe(acksBeforeReplay)
    const unsubNext = replay.subscribe({
      onFrame: (f) => replaySeen2.push(f.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    expect(replaySeen2).toEqual([1, 2, 3])
    expect(acks.length).toBe(acksBeforeReplay + 1)
    unsubNext()

    // 5. H4: Replacement sinkB subscribing before sinkA unsubscribes during replay MUST NOT leak
    //    stale frames into bufferedFrames for a later sinkC!
    const handoff = await client.attachSession(205)
    pipe.pushBroker(handoff.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'h1') })
    pipe.pushBroker(handoff.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'h2') })
    const handoffA: number[] = []
    const handoffB: number[] = []
    const handoffC: number[] = []
    let unsubHandoffA!: () => void
    let unsubHandoffB!: () => void
    const sinkA = {
      onFrame: (f: FrameUpdate) => {
        handoffA.push(f.seq)
        if (f.seq === 1) {
          unsubHandoffB = handoff.subscribe({
            onFrame: (fb) => handoffB.push(fb.seq),
            onSearchMatches: () => {},
            onSearchDelta: () => {},
          })
          unsubHandoffA()
        }
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    }
    handoff.subscribe(sinkA, { manualAck: true, onSubscribed: (u) => { unsubHandoffA = u } })
    expect(handoffA).toEqual([1])
    pipe.pushBroker(handoff.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(3, 'h3') })
    // sinkB receives the screen so far and undelivered buffered frame 2 in order during handoff, then live frame 3!
    expect(handoffB).toEqual([1, 2, 3])
    const unsubHandoffC = handoff.subscribe({
      onFrame: (fc) => handoffC.push(fc.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    // sinkC receives the current screen, and MUST NOT receive stale frame 2 from bufferedFrames!
    expect(handoffC).toEqual([3])
    unsubHandoffB()
    unsubHandoffC()

    // 6. Auto-ack sinkA handing off to auto-ack sinkB during replay MUST still auto-ack `lastSeq`
    //    because `sinks.size > 0 && manualAckSinks.size === 0`!
    const autoHandoff = await client.attachSession(206)
    pipe.pushBroker(autoHandoff.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'a1') })
    pipe.pushBroker(autoHandoff.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'a2') })
    const acksBeforeAuto = acks.length
    let unsubAutoA!: () => void
    let unsubAutoB!: () => void
    const autoA = {
      onFrame: (f: FrameUpdate) => {
        if (f.seq === 1) {
          unsubAutoB = autoHandoff.subscribe({
            onFrame: () => {},
            onSearchMatches: () => {},
            onSearchDelta: () => {},
          })
          unsubAutoA()
        }
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    }
    autoHandoff.subscribe(autoA, { onSubscribed: (u) => { unsubAutoA = u } })
    expect(acks.length).toBe(acksBeforeAuto + 1)
    expect(acks.at(-1)).toMatchObject({ streamId: autoHandoff.streamId, seq: 2 })
    unsubAutoB()

    // 7. H1: Unconditional post-subscribe auto-ack when `bufferedFrames` is empty and `lastSeq > lastAckedSeq`
    //    (a) Auto-ack sinkA unsubscribes inside live onFrame(1) -> bufferedFrames stays empty; sinkB must ack 1!
    const emptyBufAuto = await client.attachSession(207, { maxInFlightFrames: 1 })
    let unsubEmptyA!: () => void
    unsubEmptyA = emptyBufAuto.subscribe({
      onFrame: () => { unsubEmptyA() },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    const acksBeforeEmptyAuto = acks.length
    pipe.pushBroker(emptyBufAuto.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'e1') })
    expect(acks.length).toBe(acksBeforeEmptyAuto)
    const unsubEmptyB = emptyBufAuto.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    expect(acks.length).toBe(acksBeforeEmptyAuto + 1)
    expect(acks.at(-1)).toMatchObject({ streamId: emptyBufAuto.streamId, seq: 1 })
    unsubEmptyB()

    //    (b) Sole manualAck sink unsubscribes without acking live frame 1 -> auto-ack sinkB must ack 1!
    const emptyBufManual = await client.attachSession(208, { maxInFlightFrames: 1 })
    const unsubManualOnly = emptyBufManual.subscribe(
      { onFrame: () => {}, onSearchMatches: () => {}, onSearchDelta: () => {} },
      { manualAck: true },
    )
    const acksBeforeEmptyManual = acks.length
    pipe.pushBroker(emptyBufManual.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'm1') })
    unsubManualOnly()
    expect(acks.length).toBe(acksBeforeEmptyManual)
    const unsubAutoAfterManual = emptyBufManual.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    expect(acks.length).toBe(acksBeforeEmptyManual + 1)
    expect(acks.at(-1)).toMatchObject({ streamId: emptyBufManual.streamId, seq: 1 })
    unsubAutoAfterManual()

    // 8. L2: Sibling sink unsubscribed during markClosed() / exited (!hasRawOutput) fan-out must NOT fire
    const fanOutClose = await client.attachSession(209)
    const fanEvents: string[] = []
    let unsubFanB!: () => void
    fanOutClose.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        fanEvents.push(`A:${ev.kind}`)
        unsubFanB()
      },
    })
    unsubFanB = fanOutClose.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => { fanEvents.push(`B:${ev.kind}`) },
    })
    pipe.pushBroker(fanOutClose.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    expect(fanEvents).toEqual(['A:exited'])

    // 9. Re-entrant unsub1() + subscribe(sink2) during multi-frame live replay MUST deliver the screen
    //    so far and then f2 to sink2 (no drop/credit stall)
    const liveReenter = await client.attachSession(210, { maxInFlightFrames: 2 })
    pipe.pushBroker(liveReenter.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'lr1') })
    pipe.pushBroker(liveReenter.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'lr2') })
    const lr1Seen: number[] = []
    const lr2Seen: number[] = []
    let unsubLr1!: () => void
    let unsubLr2!: () => void
    liveReenter.subscribe(
      {
        onFrame: (f) => {
          lr1Seen.push(f.seq)
          liveReenter.ackFrame(f.seq)
          unsubLr1()
          unsubLr2 = liveReenter.subscribe(
            {
              onFrame: (f2) => {
                lr2Seen.push(f2.seq)
                liveReenter.ackFrame(f2.seq)
              },
              onSearchMatches: () => {},
              onSearchDelta: () => {},
            },
            { manualAck: true },
          )
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
      },
      { manualAck: true, onSubscribed: (u) => { unsubLr1 = u } },
    )
    expect(lr1Seen).toEqual([1])
    expect(lr2Seen).toEqual([1, 2])
    expect(acks.at(-1)).toMatchObject({ streamId: liveReenter.streamId, seq: 2 })
    unsubLr2()

    // 10. Re-entrant unsub1() + subscribe(sink2) during multi-frame disposed replay delivers the screen so far
    //     and f2 BEFORE exited,
    //     and source.dispose() inside onFrame(f1) never resurrects f2
    const dispReenter = await client.attachSession(211)
    pipe.pushBroker(dispReenter.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'dr1') })
    pipe.pushBroker(dispReenter.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'dr2') })
    pipe.pushBroker(dispReenter.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 5, signal: null, survivors: [] })
    const dr2Trace: string[] = []
    let unsubDr1!: () => void
    dispReenter.subscribe(
      {
        onFrame: () => {
          unsubDr1()
          dispReenter.subscribe({
            onFrame: (f2) => dr2Trace.push(`frame:${f2.seq}`),
            onSearchMatches: () => {},
            onSearchDelta: () => {},
            onEvent: (ev) => dr2Trace.push(`event:${ev.kind}`),
          })
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
        onEvent: (ev) => dr2Trace.push(`s1:${ev.kind}`),
      },
      { onSubscribed: (u) => { unsubDr1 = u } },
    )
    expect(dr2Trace).toEqual(['frame:1', 'frame:2', 'event:exited'])

    const dispKill = await client.attachSession(212)
    pipe.pushBroker(dispKill.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'dk1') })
    pipe.pushBroker(dispKill.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'dk2') })
    pipe.pushBroker(dispKill.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    let unsubDk1!: () => void
    dispKill.subscribe(
      {
        onFrame: () => {
          unsubDk1()
          dispKill.dispose()
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
      },
      { onSubscribed: (u) => { unsubDk1 = u } },
    )
    const dk2Seen: number[] = []
    dispKill.subscribe({
      onFrame: (f) => dk2Seen.push(f.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    expect(dk2Seen).toEqual([])

    client.close()
  })

  it('prevents H1 manualAck credit stall, H2 out-of-order drain/premature ack, and H3 same-sink re-entrant aliasing', async () => {
    const pipe = new MockBrokerPipe()
    const acks: Array<{ streamId: number; seq: number }> = []
    pipe.onClientFrame = (streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(streamId, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          authRequired: false,
          serverNonce: new Uint8Array(32),
          wordDelimiters: ' ',
          capabilities: 0,
        })
      } else if (msg.kind === 'attach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 4 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      } else if (msg.kind === 'frameAck') {
        acks.push({ streamId, seq: msg.seq })
      }
    }

    const client = await TerminalClient.connect(pipe.stream)

    // H1: Prior sink consumes frame 1 and unsubscribes leaving lastSeq=1, lastAckedSeq=0, bufferedFrames=[].
    //     A fresh TerminalView attaching with manualAck: true is given that screen and owes no ack for it, so
    //     credit replenishes immediately!
    const h1 = await client.attachSession(301, { maxInFlightFrames: 1 })
    const unsubPrior = h1.subscribe(
      { onFrame: () => {}, onSearchMatches: () => {}, onSearchDelta: () => {} },
      { manualAck: true },
    )
    const acksBeforeH1 = acks.length
    pipe.pushBroker(h1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'prior-consumed') })
    unsubPrior()
    expect(acks.length).toBe(acksBeforeH1)
    const h1Frames: number[] = []
    const unsubView = h1.subscribe(
      { onFrame: (f) => h1Frames.push(f.seq), onSearchMatches: () => {}, onSearchDelta: () => {} },
      { manualAck: true },
    )
    expect(h1Frames).toEqual([1])
    expect(acks.length).toBe(acksBeforeH1 + 1)
    expect(acks.at(-1)).toEqual({ streamId: h1.streamId, seq: 1 })
    // Subsequent frame 2 delivered to view sets owedAckSeq=2 -> held until view calls ackFrame(2)
    pipe.pushBroker(h1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'for-view') })
    expect(h1Frames).toEqual([1, 2])
    expect(acks.length).toBe(acksBeforeH1 + 1)
    h1.ackFrame(2)
    expect(acks.at(-1)).toEqual({ streamId: h1.streamId, seq: 2 })
    unsubView()

    // H2: Buffered [F1, F2] -> manualAck sub1.onFrame(F1) unsubscribes sub1 AND live F3 arrives during drain
    //     while auto-ack sub2 is subscribed -> strict FIFO [F1, F2, F3] and NO premature ack before F3!
    const h2 = await client.attachSession(302, { maxInFlightFrames: 4 })
    pipe.pushBroker(h2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'f1') })
    pipe.pushBroker(h2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'f2') })
    const trace: string[] = []
    let unsubS1!: () => void
    let unsubS2!: () => void
    const acksBeforeH2 = acks.length
    h2.subscribe(
      {
        onFrame: (f) => {
          trace.push(`s1:${f.seq}`)
          if (f.seq === 1) {
            unsubS2 = h2.subscribe({
              onFrame: (f2) => trace.push(`s2:${f2.seq}`),
              onSearchMatches: () => {},
              onSearchDelta: () => {},
            })
            unsubS1()
            // Must NOT have acked yet while draining with F2 still queued!
            expect(acks.length).toBe(acksBeforeH2)
            // Live F3 arrives mid-drain -> MUST queue behind F2, never leapfrog F2!
            pipe.pushBroker(h2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(3, 'f3') })
          }
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
      },
      { manualAck: true, onSubscribed: (u) => { unsubS1 = u } },
    )
    expect(trace).toEqual(['s1:1', 's2:1', 's2:2', 's2:3'])
    expect(acks.length).toBe(acksBeforeH2 + 1)
    expect(acks.at(-1)).toEqual({ streamId: h2.streamId, seq: 3 })
    unsubS2()

    // H3: Re-entrant unsub1() + subscribe(sameSink) on unique subscription tokens:
    //     (a) calling stale unsub1() a second time does NOT kill u2,
    //     (b) with RAW_OUTPUT + buffered [F1, F2] + exited, endedEvent is delivered ONCE to u2 AFTER F2!
    //     u2 is a new subscription, so it starts from the screen F1 made.
    const h3 = await client.attachSession(303, {
      flags: SubFlags.VIEW | SubFlags.EVENTS | SubFlags.RAW_OUTPUT, onRawOutput: () => {},
    })
    pipe.pushBroker(h3.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'r1') })
    pipe.pushBroker(h3.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'r2') })
    pipe.pushBroker(h3.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 9, signal: null, survivors: [] })

    const h3Log: string[] = []
    let u1!: () => void
    let u2!: () => void
    let reentered = false
    const sameSink: SourceSink = {
      onFrame: (f) => {
        h3Log.push(`frame:${f.seq}`)
        if (!reentered) {
          reentered = true
          u1()
          u2 = h3.subscribe(sameSink)
          // Calling stale u1() again must be a strict no-op and never delete u2!
          u1()
        }
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => h3Log.push(`event:${ev.kind}`),
    }
    h3.subscribe(sameSink, { onSubscribed: (u) => { u1 = u } })
    expect(h3Log).toEqual(['frame:1', 'frame:1', 'frame:2', 'event:exited'])

    // u2 is still alive (stale u1() did not kill it) and receives subsequent live frames
    pipe.pushBroker(h3.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(3, 'r3') })
    expect(h3Log).toEqual(['frame:1', 'frame:1', 'frame:2', 'event:exited', 'frame:3'])
    u2()
    pipe.pushBroker(h3.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(4, 'r4') })
    expect(h3Log).toEqual(['frame:1', 'frame:1', 'frame:2', 'event:exited', 'frame:3'])

    client.close()
  })

  it('isolates subscriber callback exceptions across multiplexed chunks/streams, guards sendPush write throws, and preserves FIFO order on synchronous loopback (M1, M2, L2)', async () => {
    // 1. M1: Throwing subscriber on Stream 1 in a multi-frame chunk does NOT close the shared
    //    TerminalClient, does NOT drop Stream 2's frame or RPC reply in the same chunk, cleans up
    //    stream state before throwing on streamClosed/exited, and isolates sibling subscribers.
    const pipe = new MockBrokerPipe()
    pipe.onClientFrame = (_streamId, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          serverNonce: new Uint8Array(32),
          authRequired: false,
          capabilities: 0,
          wordDelimiters: ' ',
        })
      } else if (msg.kind === 'attach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      } else if (msg.kind === 'detach') {
        pipe.pushBroker(CONTROL_STREAM_ID, reqId, { kind: 'ok' })
      }
    }
    const callbackErrors: unknown[] = []
    const client = await TerminalClient.connect(pipe.stream, {
      onCallbackError: (err) => callbackErrors.push(err),
    })
    const s1 = await client.attachSession(401)
    const s2 = await client.attachSession(402)

    const s1SiblingSeen: number[] = []
    const s2Seen: number[] = []
    s1.subscribe({
      onFrame: () => {
        throw new Error('tab-1 frame reducer crash')
      },
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: () => {
        throw new Error('tab-1 event crash')
      },
    })
    s1.subscribe({
      onFrame: (f) => s1SiblingSeen.push(f.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })
    s2.subscribe({
      onFrame: (f) => s2Seen.push(f.seq),
      onSearchMatches: () => {},
      onSearchDelta: () => {},
    })

    // Start an unrelated RPC on control stream whose reply is packed AFTER Stream 1's crashing frame.
    const listPromise = client.listSessions()
    const listReqId = pipe.sentToBroker.at(-1)!.reqId
    const f1 = encodeBrokerFrame(s1.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'boom') })
    const f2 = encodeBrokerFrame(s2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'healthy') })
    const rpcReply = encodeBrokerFrame(CONTROL_STREAM_ID, listReqId, { kind: 'sessionsList', sessions: [] })
    const combined = new Uint8Array(f1.length + f2.length + rpcReply.length)
    combined.set(f1, 0)
    combined.set(f2, f1.length)
    combined.set(rpcReply, f1.length + f2.length)
    pipe.pushRaw(combined)

    expect(client.isClosed).toBe(false)
    expect(s1SiblingSeen).toEqual([1])
    expect(s2Seen).toEqual([1])
    await expect(listPromise).resolves.toEqual([])
    expect(callbackErrors.map((e) => (e as Error).message)).toEqual(['tab-1 frame reducer crash'])

    // Throwing callback on terminal `exited` still tears down streamId & rejects pending stream RPCs!
    const pendingOnS1 = s1.commands()
    pipe.pushBroker(s1.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    await expect(pendingOnS1).rejects.toThrow(DisconnectedError)
    expect(client.isClosed).toBe(false)
    expect(callbackErrors.map((e) => (e as Error).message)).toEqual([
      'tab-1 frame reducer crash',
      'tab-1 event crash',
    ])

    // Healthy Stream 2 continues receiving frames after Stream 1's crash + exit
    pipe.pushBroker(s2.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'still-alive') })
    expect(s2Seen).toEqual([1, 2])

    // 2. L2: Synchronous loopback delivering [frame 2, title, exited] inside onFrame(frame 1)
    //    must deliver strictly FIFO: frame:1 -> frame:2 -> title -> exited!
    const syncSource = await client.attachSession(403)
    const fifoLog: string[] = []
    let loopbackTriggered = false
    syncSource.subscribe(
      {
        onFrame: (f) => {
          fifoLog.push(`frame:${f.seq}`)
          if (f.seq === 1 && !loopbackTriggered) {
            loopbackTriggered = true
            pipe.pushBroker(syncSource.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(2, 'sync-2') })
            pipe.pushBroker(syncSource.streamId, PUSH_REQ_ID, { kind: 'title', title: 'mid-title' })
            pipe.pushBroker(syncSource.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: 0, signal: null, survivors: [] })
          }
        },
        onSearchMatches: () => {},
        onSearchDelta: () => {},
        onEvent: (ev) => fifoLog.push(`event:${ev.kind}`),
      },
      { manualAck: true },
    )
    pipe.pushBroker(syncSource.streamId, PUSH_REQ_ID, { kind: 'frame', frame: sampleFrame(1, 'sync-1') })
    expect(fifoLog).toEqual(['frame:1', 'frame:2', 'event:title', 'event:exited'])
    client.close()

    // 3. M2: Synchronous ByteStream.write() throw in sendPush closes client cleanly without throwing,
    //    while encoding WireErrors still throw loudly.
    let failWrites = false
    const pipe2 = new MockBrokerPipe()
    const rawWrite = pipe2.stream.write
    const flakyStream: ByteStream = {
      write: (bytes) => {
        if (failWrites) throw new Error('EPIPE synchronous write error')
        rawWrite(bytes)
      },
      onData: pipe2.stream.onData,
      onClose: pipe2.stream.onClose,
      close: () => {
        if (failWrites) throw new Error('close also throws')
        pipe2.stream.close()
      },
    }
    pipe2.onClientFrame = (_sid, reqId, msg) => {
      if (msg.kind === 'hello') {
        pipe2.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'helloOk',
          protocolVersion: PROTOCOL_VERSION,
          serverNonce: new Uint8Array(32),
          authRequired: false,
          capabilities: 0,
          wordDelimiters: ' ',
        })
      } else if (msg.kind === 'attach') {
        pipe2.pushBroker(CONTROL_STREAM_ID, reqId, {
          kind: 'attached',
          session: msg.session,
          streamId: msg.streamId,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 0,
          scrollbackLines: 0,
          foreground: null,
          statuses: [],
        })
      }
    }
    const client2 = await TerminalClient.connect(flakyStream)
    const sFlaky = await client2.attachSession(404)
    const closedEvents: string[] = []
    sFlaky.subscribe({
      onFrame: () => {},
      onSearchMatches: () => {},
      onSearchDelta: () => {},
      onEvent: (ev) => {
        if (ev.kind === 'streamClosed') closedEvents.push(ev.reason)
      },
    })
    // Caller WireError during encoding must still surface loudly before touching stream.write
    expect(() =>
      client2.sendPush(sFlaky.streamId, {
        kind: 'text',
        text: 'a'.repeat(5 * 1024 * 1024),
      }),
    ).toThrow(/wire limit|limit exceeded/i)
    expect(client2.isClosed).toBe(false)

    // Transport write throw must NOT throw from sendPush; it closes the client cleanly.
    failWrites = true
    expect(() => sFlaky.sendFocus(false)).not.toThrow()
    expect(client2.isClosed).toBe(true)
    expect(closedEvents).toEqual(['EPIPE synchronous write error'])
  })
})
