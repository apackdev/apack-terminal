/**
 * Single-connection multiplexed v2 binary broker client (`TerminalClient`) and per-session
 * `BrokerSessionSource` implementing `TerminalSource`.
 *
 * Features:
 * - Mutual HMAC-SHA256 handshake (`apack-v2-client` / `apack-v2-server`) with strict downgrade rejection
 * - Universal 4-byte `FIN_FRAME` clean close
 * - Multiplexed `NonZeroStreamId` streams & correlated `RequestId` RPCs
 * - Byte-bounded BDP `FrameCredit` pacing (`maxFrames`, `maxBytes`, dynamic EWMA `ackRttMs`,
 *   `maxFrames = 0` when hidden)
 * - Pipelined `64 KiB` `GetImageBlob` chunk assembly (`window = 8` chunks in flight)
 */
import { mergeSearchMatches } from '../search-results.ts'
import { BULK_CHUNK_BYTES, MAX_FRAME_PAYLOAD, PROTOCOL_VERSION, WireError, WireReader } from '../wire/codec.ts'
import { MAX_COMMANDS, MAX_HELLO_FRAME_PAYLOAD } from '../wire/constants.ts'
import { computeClientProof, ctEq32, randomNonce32, sha256, verifyServerProof } from '../wire/auth.ts'
import { FrameDecoder, encodeFin, type FrameHeader } from '../wire/frame.ts'
import {
  decodeBrokerMsg,
  encodeClientFrame,
  type BrokerMsg,
  type ClientMsg,
  type FrameUpdate,
  type SessionSummary,
  type SpawnSpec,
} from '../wire/messages.ts'
import {
  CONTROL_STREAM_ID,
  PUSH_REQ_ID,
  SubFlags,
  type CellPos,
  type CellPx,
  type CellSpan,
  type CommandRecord,
  type CursorShape,
  type ErrorCode,
  type FrameCredit,
  type GridSize,
  type ImageBlobData,
  type ImageEncoding,
  type ImagePlacement,
  type KeyInput,
  type LeaseKind,
  type MetricsSnapshot,
  type PackedRow,
  type PasteOutcome,
  type PointerInput,
  type RecordingState,
  type SearchPatch,
  type SearchSnapshot,
  type SearchRegistration,
  type SessionEvent,
  type SignalKind,
  type SignalScope,
  type SourceSink,
  type StatusRecord,
  type TerminalSource,
  type TextCursor,
  type ViewportHint,
  type WaitCondition,
  type WaitOutcome,
} from '../source.ts'

/** Minimal byte-oriented transport connecting `TerminalClient` to a local socket, IPC bridge, or SSH proxy. */
export interface ByteStream {
  write(bytes: Uint8Array): void
  onData(listener: (chunk: Uint8Array) => void): () => void
  onClose(listener: () => void): () => void
  close(): void
}

/** Structured error returned by the broker for a correlated request or fatal connection error. */
export class BrokerError extends Error {
  readonly code: ErrorCode
  constructor(code: ErrorCode, message: string) {
    super(`${code}: ${message}`)
    this.name = 'BrokerError'
    this.code = code
  }
}

/** Thrown when an in-flight RPC fails because the connection closed or a stream detached. */
export class DisconnectedError extends Error {
  constructor(message = 'connection closed before broker answered') {
    super(message)
    this.name = 'DisconnectedError'
  }
}

export interface ConnectOptions {
  readonly clientName?: string
  /**
   * Optional 32-byte shared secret for mutual HMAC-SHA256 authentication: the SHA-256 of the UTF-8 bytes of
   * the broker's `APACK_TERMINAL_AUTH_KEY`, `sha256(new TextEncoder().encode(key))`.
   */
  readonly authSecret?: Uint8Array
  /**
   * How long the broker may take to complete the handshake before `connect` closes the transport and
   * rejects, in milliseconds. Defaults to 10 s, the broker's own limit. Raise it for a transport that is
   * still opening when `connect` is called, such as an SSH command that may ask for a passphrase first, to
   * `Infinity` to wait for as long as that takes.
   */
  readonly handshakeTimeoutMs?: number
  /** Optional deterministic nonce supplier (defaults to `crypto.getRandomValues`). */
  readonly nonce?: () => Uint8Array
  /** Optional monotonic millisecond clock for BDP RTT EWMA (defaults to `performance.now`). */
  readonly nowMs?: () => number
  /**
   * Optional sink for synchronous exceptions thrown by subscriber callbacks during frame/event
   * dispatch. Defaults to rethrowing asynchronously on a microtask so user exceptions never
   * tear down the multiplexed transport or starve sibling streams. If a custom sink itself
   * throws, its failure goes to console.error and dispatch continues.
   */
  readonly onCallbackError?: (error: unknown) => void
}

/** Ordered raw output and flow-control reports from one broker stream. */
export type RawOutputEvent = Extract<BrokerMsg, { kind: 'output' | 'outputDropped' | 'throttled' }>

export interface AttachOptions {
  readonly flags?: number
  readonly initialViewport?: ViewportHint | null
  /**
   * Required with RAW_OUTPUT. Runs synchronously, possibly before attachSession resolves and through
   * the final output after exit. Copy or consume the text here. The client returns byte credit when
   * this callback returns or throws, without waiting for asynchronous work.
   */
  readonly onRawOutput?: (event: RawOutputEvent) => void
  /** Positive UTF-8 byte window for RAW_OUTPUT. Defaults to 64 KiB. The broker caps credit at 4 MiB. */
  readonly initialOutputCredit?: number
  readonly initialFrameCredit?: FrameCredit
  /**
   * Maximum in-flight frames when visible. When set (here or as `initialFrameCredit.maxFrames`), every
   * `FrameAck` advertises exactly this many, whatever the frame interval. When omitted, the client
   * advertises `2` and scales up to `4` as the smoothed frame interval grows (`3` from 40 ms, `4` from
   * 80 ms), as over a high-RTT SSH link.
   */
  readonly maxInFlightFrames?: number
  /** Maximum in-flight frame payload bytes (default `262_144` = 256 KiB). */
  readonly maxInFlightBytes?: number
}

interface PendingRpc {
  readonly streamId: number
  readonly resolve: (msg: BrokerMsg) => void
  readonly reject: (err: Error) => void
  /** Runs when the reply is dispatched, in wire order with every other frame, before the promise settles. */
  readonly onReply?: (msg: BrokerMsg) => void
  /** A synchronous transport may return a reply and then throw before dispatch gets to it. */
  writeFailure?: { readonly error: Error; readonly notify?: () => void }
}

interface AttachedStream {
  readonly hasRawOutput: boolean
  onMessage(msg: BrokerMsg, payloadBytes: number): void
  onClosed(reason: string, drain: boolean): void
}

/** Broker frames and the end of the transport in receive order. */
type InboxItem =
  | { readonly kind: 'closed'; readonly reason: string }
  | { readonly kind: 'msg'; readonly streamId: number; readonly reqId: number; readonly msg: BrokerMsg; readonly payloadBytes: number }
  | { readonly kind: 'undecodable'; readonly streamId: number; readonly reqId: number; readonly error: Error }

/** Dispatched entries a client's queue may hold before the consumed prefix is dropped. */
const INBOX_COMPACT_AT = 1024

const DEFAULT_MAX_FRAMES = 2
/** The most frames the adaptive default (`maxInFlightFrames` omitted) ever advertises. */
const ADAPTIVE_MAX_FRAMES = 4
const DEFAULT_MAX_BYTES = 262_144
const IMAGE_PIPELINE_WINDOW = 8
const MAX_IMAGE_BLOB_BYTES = 65 * 1024 * 1024
const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000
/** The longest a timer waits. One set for longer goes off at once. */
const MAX_TIMER_MS = 0x7fff_ffff

/** The longest text `textOf`, `textOfRect` and `commandOutput` return, in UTF-16 code units. Past it they reject. */
export const MAX_TEXT_LENGTH = 64 * 1024 * 1024

function defaultOnCallbackError(error: unknown): void {
  queueMicrotask(() => {
    throw error
  })
}

function callbackErrorHandler(report: ConnectOptions['onCallbackError']): (error: unknown) => void {
  if (!report) return defaultOnCallbackError
  return (error) => {
    try {
      report(error)
    } catch (failure) {
      // Reporting must never interrupt frame delivery or leave a close half complete.
      try { console.error('Terminal onCallbackError failed', failure) } catch { /* best effort */ }
    }
  }
}

function safeCloseTransport(stream: ByteStream): void {
  try {
    stream.close()
  } catch {
    // Transport may already be closed or broken.
  }
}

/**
 * Single-connection multiplexed client speaking the unified v2 binary protocol.
 */
export class TerminalClient {
  readonly wordDelimiters: string
  readonly capabilities: number
  private readonly stream: ByteStream
  private readonly decoder = new FrameDecoder()
  private readonly pending = new Map<number, PendingRpc>()
  private readonly streams = new Map<number, AttachedStream>()
  private readonly unsubData: () => void
  private readonly unsubClose: () => void
  private readonly nowMs: () => number
  private readonly onCallbackError: (error: unknown) => void
  private nextReqId = 1
  private nextStreamId = 1
  private closed = false
  private transportEnded = false
  /**
   * Decoded frames in wire order, dispatched one at a time. A chunk that arrives while a frame is being
   * dispatched (a synchronous transport answering a write made from a callback) is appended here and
   * dispatched after everything before it, never in the middle of it.
   */
  private readonly inbox: Array<InboxItem | undefined> = []
  private inboxHead = 0
  private dispatching = false

  private constructor(
    stream: ByteStream,
    wordDelimiters: string,
    capabilities: number,
    nowMs: () => number,
    onCallbackError: (error: unknown) => void,
    decoder: FrameDecoder,
    unsubData: () => void,
    unsubClose: () => void,
  ) {
    this.stream = stream
    this.wordDelimiters = wordDelimiters
    this.capabilities = capabilities
    this.nowMs = nowMs
    this.onCallbackError = onCallbackError
    this.decoder = decoder
    this.unsubData = unsubData
    this.unsubClose = unsubClose
  }

  /** Connects over `stream`, completes `Hello`/`HelloOk` (+ mutual HMAC if required), and returns a live client. */
  static async connect(stream: ByteStream, options: ConnectOptions = {}): Promise<TerminalClient> {
    const clientName = options.clientName ?? 'terminal-view-v2'
    const authSecret = options.authSecret
    if (authSecret !== undefined && authSecret.length !== 32) {
      throw new Error('authSecret must be exactly 32 bytes')
    }
    const clientNonce = (options.nonce ?? randomNonce32)()
    if (clientNonce.length !== 32) throw new Error('clientNonce must be 32 bytes')
    const nowMs = options.nowMs ?? (() => (typeof performance !== 'undefined' ? performance.now() : Date.now()))
    const onCallbackError = callbackErrorHandler(options.onCallbackError)

    const decoder = new FrameDecoder(MAX_HELLO_FRAME_PAYLOAD)
    let instance: TerminalClient | null = null
    type HandshakeItem =
      | { readonly kind: 'msg'; readonly header: FrameHeader; readonly msg: BrokerMsg }
      | { readonly kind: 'fin' }
    const pendingChunks: Uint8Array[] = []
    let pendingOffset = 0
    let handshakeWaiter: ((item: HandshakeItem) => void) | null = null
    let handshakeReject: ((err: Error) => void) | null = null
    let earlyError: Error | null = null

    const failEarly = (err: Error) => {
      if (earlyError !== null) return
      earlyError = err
      if (handshakeReject) {
        const rej = handshakeReject
        handshakeWaiter = null
        handshakeReject = null
        rej(err)
      }
    }

    /**
     * Decodes at most ONE handshake frame via `decoder.step()` from `pendingChunks` so any
     * post-handshake frames coalesced into the same read chunk remain untouched in `pendingChunks`
     * until `decoder.setMaxPayloadLen(MAX_FRAME_PAYLOAD)` lifts the 4 KiB pre-auth cap.
     */
    const stepOneHandshakeItem = (): HandshakeItem | null => {
      while (pendingChunks.length > 0) {
        const head = pendingChunks[0]!
        const slice = pendingOffset === 0 ? head : head.subarray(pendingOffset)
        const res = decoder.step(slice)
        pendingOffset += res.consumed
        if (pendingOffset >= head.length) {
          pendingChunks.shift()
          pendingOffset = 0
        }
        if (res.frame !== null) {
          if (res.frame.kind === 'fin') {
            return { kind: 'fin' }
          }
          const msg = decodeBrokerMsg(res.frame.header.msgType, res.frame.payload)
          return { kind: 'msg', header: res.frame.header, msg }
        }
      }
      return null
    }

    const pumpHandshake = () => {
      if (handshakeWaiter === null || earlyError !== null) return
      try {
        const item = stepOneHandshakeItem()
        if (item !== null) {
          const w = handshakeWaiter
          handshakeWaiter = null
          handshakeReject = null
          w(item)
        }
      } catch (err) {
        failEarly(err instanceof Error ? err : new Error(String(err)))
        safeCloseTransport(stream)
      }
    }

    const unsubData = stream.onData((chunk) => {
      if (instance !== null) {
        instance.onBytes(chunk)
        return
      }
      if (chunk.length > 0) {
        pendingChunks.push(chunk)
      }
      pumpHandshake()
    })

    const unsubClose = stream.onClose(() => {
      if (instance) {
        instance.endTransport('transport closed')
      } else {
        failEarly(new DisconnectedError('transport closed during handshake'))
      }
    })

    const nextHandshakeMsg = (expectedReqId: number): Promise<BrokerMsg> => {
      const consume = (item: HandshakeItem): BrokerMsg => {
        if (item.kind === 'fin') {
          throw new DisconnectedError('broker sent FIN during handshake')
        }
        // The broker reports a timeout or a malformed frame as a push, which answers no request.
        const answers = item.header.reqId === expectedReqId || item.msg.kind === 'error'
        if (item.header.streamId !== CONTROL_STREAM_ID || !answers) {
          throw new WireError(
            'InvalidValue',
            `unexpected handshake header (stream=${item.header.streamId}, req=${item.header.reqId})`,
          )
        }
        return item.msg
      }
      try {
        const immediate = stepOneHandshakeItem()
        if (immediate !== null) {
          return Promise.resolve(consume(immediate))
        }
      } catch (err) {
        const e = err instanceof Error ? err : new Error(String(err))
        failEarly(e)
        safeCloseTransport(stream)
        return Promise.reject(e)
      }
      if (earlyError !== null) return Promise.reject(earlyError)
      return new Promise((resolve, reject) => {
        handshakeWaiter = (item) => {
          try {
            resolve(consume(item))
          } catch (err) {
            reject(err instanceof Error ? err : new Error(String(err)))
          }
        }
        handshakeReject = reject
      })
    }

    const timeoutMs = options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS
    const timeout = setTimeout(() => {
      failEarly(new DisconnectedError(`broker did not complete the handshake within ${timeoutMs} ms`))
      safeCloseTransport(stream)
    }, Math.min(timeoutMs, MAX_TIMER_MS))

    try {
      // 1. Send Hello (reqId = 1)
      stream.write(
        encodeClientFrame(CONTROL_STREAM_ID, 1, {
          kind: 'hello',
          protocolVersion: PROTOCOL_VERSION,
          clientNonce,
          clientName,
        }),
      )
      const first = await nextHandshakeMsg(1)
      if (first.kind === 'error') throw new BrokerError(first.code, first.message)
      if (first.kind !== 'helloOk') {
        throw new WireError('InvalidTag', `expected helloOk, got ${first.kind}`)
      }
      if (first.protocolVersion !== PROTOCOL_VERSION) {
        throw new WireError('InvalidValue', `protocol version mismatch: ${first.protocolVersion}`)
      }
      // Reject auth downgrade: if caller configured a secret, broker MUST require auth.
      if (authSecret !== undefined && !first.authRequired) {
        throw new BrokerError('unauthorized', 'broker downgraded authentication to none')
      }
      if (first.authRequired) {
        if (authSecret === undefined) {
          throw new BrokerError('unauthorized', 'broker requires authentication but no authSecret was provided')
        }
        const proof = computeClientProof(authSecret, clientNonce, first.serverNonce)
        stream.write(encodeClientFrame(CONTROL_STREAM_ID, 2, { kind: 'authProof', hmac: proof }))
        const second = await nextHandshakeMsg(2)
        if (second.kind === 'error') throw new BrokerError(second.code, second.message)
        if (second.kind !== 'authOk') {
          throw new WireError('InvalidTag', `expected authOk, got ${second.kind}`)
        }
        if (!verifyServerProof(authSecret, first.serverNonce, clientNonce, second.serverHmac)) {
          throw new BrokerError('unauthorized', 'broker failed mutual HMAC verification')
        }
      }

      if (earlyError !== null) throw earlyError
      // Handshake and mutual auth succeeded: lift the pre-auth 4 KiB frame cap to full
      // `MAX_FRAME_PAYLOAD` BEFORE decoding any coalesced post-handshake trailing bytes.
      decoder.setMaxPayloadLen(MAX_FRAME_PAYLOAD)

      const client = new TerminalClient(
        stream,
        first.wordDelimiters,
        first.capabilities,
        nowMs,
        onCallbackError,
        decoder,
        unsubData,
        unsubClose,
      )
      client.nextReqId = 3
      instance = client
      while (pendingChunks.length > 0) {
        const head = pendingChunks.shift()!
        const rem = pendingOffset === 0 ? head : head.subarray(pendingOffset)
        pendingOffset = 0
        if (rem.length > 0) {
          client.onBytes(rem)
        }
      }
      client.pump()
      return client
    } catch (err) {
      unsubData()
      unsubClose()
      safeCloseTransport(stream)
      throw err
    } finally {
      clearTimeout(timeout)
    }
  }

  get isClosed(): boolean {
    return this.closed || this.transportEnded
  }

  private allocReqId(): number {
    for (let tries = 0; tries < 65_536; tries += 1) {
      const id = this.nextReqId
      this.nextReqId = id === 0xffff_ffff ? 1 : id + 1
      if (!this.pending.has(id)) return id
    }
    throw new WireError('LimitExceeded', 'too many concurrent in-flight requests')
  }

  private allocStreamId(): number {
    for (let tries = 0; tries < 65_536; tries += 1) {
      const id = this.nextStreamId
      this.nextStreamId = id === 0xffff_ffff ? 1 : id + 1
      if (!this.streams.has(id)) return id
    }
    throw new WireError('LimitExceeded', 'too many concurrent attached streams')
  }

  private safeCloseStream(): void {
    if (!this.transportEnded) safeCloseTransport(this.stream)
  }

  // Returning credit can synchronously signal EOF or fail during dispatch. Stop I/O
  // now, but let frames already received settle their RPCs and streams in wire order.
  private endTransport(reason: string, closeTransport = false): void {
    if (this.isClosed) return
    this.transportEnded = true
    if (closeTransport) safeCloseTransport(this.stream)
    this.inbox.push({ kind: 'closed', reason })
    this.pump()
  }

  private writeEncoded(bytes: Uint8Array): boolean {
    if (this.isClosed) return false
    try {
      this.stream.write(bytes)
      return true
    } catch (err) {
      this.endTransport(err instanceof Error ? err.message : String(err), true)
      return false
    }
  }

  /** Sends a fire-and-forget frame (`reqId = 0`). */
  sendPush(streamId: number, msg: ClientMsg): void {
    if (this.isClosed) return
    // Encode outside the transport try/catch so caller WireErrors surface loudly.
    const bytes = encodeClientFrame(streamId, PUSH_REQ_ID, msg)
    this.writeEncoded(bytes)
  }

  /** Sends a correlated RPC and resolves with its reply `BrokerMsg` (rejecting on `BrokerError` or close). */
  request(streamId: number, msg: ClientMsg): Promise<BrokerMsg> {
    return this.requestOrdered(streamId, msg)
  }

  /**
   * @internal Like `request`, and calls `onReply` with the reply when it is dispatched: synchronously, in
   * wire order, before any frame that followed it. The promise settles a microtask later, after such frames.
   */
  requestOrdered(
    streamId: number,
    msg: ClientMsg,
    onReply?: (msg: BrokerMsg) => void,
    hooks?: { readonly onRegister?: () => void; readonly onWriteError?: () => void },
  ): Promise<BrokerMsg> {
    if (this.isClosed) return Promise.reject(new DisconnectedError())
    let reqId: number
    let bytes: Uint8Array
    try {
      reqId = this.allocReqId()
      bytes = encodeClientFrame(streamId, reqId, msg)
    } catch (err) {
      return Promise.reject(err instanceof Error ? err : new Error(String(err)))
    }
    return new Promise<BrokerMsg>((resolve, reject) => {
      const entry: PendingRpc = { streamId, resolve, reject, onReply }
      this.pending.set(reqId, entry)
      hooks?.onRegister?.()
      try {
        this.stream.write(bytes)
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err))
        entry.writeFailure = { error, notify: hooks?.onWriteError }
        this.endTransport(error.message, true)
      }
    })
  }

  private onBytes(chunk: Uint8Array): void {
    if (this.isClosed) return
    // Phase 1: wire framing & decode. A framing error is fatal protocol corruption: a chunk is framed whole
    // before any of it is queued, so a corrupt chunk closes the connection without delivering part of it.
    // A frame that is framed but whose payload does not decode is queued in its place, and fails only the
    // stream (or RPC) it belongs to when it is dispatched: the frames around it are still in step.
    const decoded: InboxItem[] = []
    let fin = false
    try {
      const frames = this.decoder.push(chunk)
      for (const f of frames) {
        if (f.kind === 'fin') {
          fin = true
          break
        }
        const { streamId, reqId } = f.header
        let msg: BrokerMsg
        try {
          msg = decodeBrokerMsg(f.header.msgType, f.payload)
        } catch (err) {
          decoded.push({ kind: 'undecodable', streamId, reqId, error: err instanceof Error ? err : new Error(String(err)) })
          continue
        }
        // Output is one length-prefixed string. Reuse its validated UTF-8 length for credit,
        // avoiding another encode and allocation per PTY chunk.
        const payloadBytes = msg.kind === 'output' ? new WireReader(f.payload).varU32() : f.payload.byteLength
        decoded.push({ kind: 'msg', streamId, reqId, msg, payloadBytes })
      }
    } catch (err) {
      this.handleClosed(err instanceof Error ? err.message : String(err))
      this.safeCloseStream()
      return
    }
    for (const item of decoded) this.inbox.push(item)
    // A FIN in this read forbids new writes, even from a callback on an earlier frame.
    if (fin) this.endTransport('broker sent FIN', true)
    else this.pump()
  }

  /**
   * Phase 2: dispatches queued frames in wire order, one at a time, fault-isolated so a throwing
   * subscriber on one stream never tears down the connection or drops the frames after it. Re-entered
   * from a callback (directly, or by a synchronous transport answering a write such as a `FrameAck`),
   * it returns at once and the outer call dispatches what was queued, so the stack never grows with
   * the number of frames.
   */
  private pump(): void {
    if (this.dispatching) return
    this.dispatching = true
    try {
      while (!this.closed && this.inboxHead < this.inbox.length) {
        const item = this.inbox[this.inboxHead]!
        this.inbox[this.inboxHead] = undefined
        this.inboxHead += 1
        if (this.inboxHead >= INBOX_COMPACT_AT) {
          this.inbox.splice(0, this.inboxHead)
          this.inboxHead = 0
        }
        if (item.kind === 'closed') {
          this.handleClosed(item.reason)
          break
        }
        try {
          if (item.kind === 'undecodable') this.dispatchUndecodable(item.streamId, item.reqId, item.error)
          else this.dispatchFrame(item.streamId, item.reqId, item.msg, item.payloadBytes)
        } catch (err) {
          this.onCallbackError(err)
        }
      }
    } finally {
      this.dispatching = false
      if (this.closed || this.inboxHead >= this.inbox.length) {
        this.inbox.length = 0
        this.inboxHead = 0
      }
    }
  }

  private dispatchFrame(streamId: number, reqId: number, msg: BrokerMsg, payloadBytes: number): void {
    if (reqId !== PUSH_REQ_ID) {
      const entry = this.pending.get(reqId)
      if (entry) {
        if (entry.streamId !== streamId) {
          this.handleClosed(`protocol error: reply reqId ${reqId} arrived on stream ${streamId}, expected ${entry.streamId}`)
          this.safeCloseStream()
          return
        }
        this.pending.delete(reqId)
        try {
          entry.onReply?.(msg)
        } finally {
          if (msg.kind === 'error') {
            entry.reject(new BrokerError(msg.code, msg.message))
          } else {
            entry.resolve(msg)
          }
        }
        return
      }
      // Only a push can install the broker's final ring. Ignore stray RPC replies.
      if (msg.kind === 'commandsReply') return
    }
    if (streamId !== CONTROL_STREAM_ID) {
      const st = this.streams.get(streamId)
      if (st) {
        // Commit stream teardown before invoking user callbacks so a throwing callback
        // can never leak `streamId` or hang pending stream RPCs.
        if (msg.kind === 'streamClosed') {
          this.streams.delete(streamId)
          this.rejectPendingForStream(streamId, new DisconnectedError(msg.reason))
        } else if (msg.kind === 'exited' && !st.hasRawOutput) {
          this.streams.delete(streamId)
          const reason = msg.signal ?? (msg.exitCode !== null ? `exited (${msg.exitCode})` : 'session ended')
          this.rejectPendingForStream(streamId, new DisconnectedError(reason))
        }
        st.onMessage(msg, payloadBytes)
      }
      return
    }
    if (msg.kind === 'error') {
      this.handleClosed(`${msg.code}: ${msg.message}`)
      this.safeCloseStream()
    }
  }

  /**
   * A frame whose payload did not decode: the RPC it answers is rejected with the decode error, and
   * the stream it was on fails as if the broker had closed it. One on a stream already gone is dropped
   * like any frame for it. One that belongs to no stream (an unsolicited control frame) leaves the
   * connection in a state the client cannot know, so it ends the connection.
   */
  private dispatchUndecodable(streamId: number, reqId: number, error: Error): void {
    const reason = `undecodable frame: ${error.message}`
    let answered = false
    if (reqId !== PUSH_REQ_ID) {
      const entry = this.pending.get(reqId)
      if (entry) {
        if (entry.streamId !== streamId) {
          this.handleClosed(`protocol error: reply reqId ${reqId} arrived on stream ${streamId}, expected ${entry.streamId}`)
          this.safeCloseStream()
          return
        }
        this.pending.delete(reqId)
        entry.reject(error)
        answered = true
      }
    }
    if (streamId !== CONTROL_STREAM_ID) {
      this.failStream(streamId, reason)
      return
    }
    if (!answered) {
      this.handleClosed(reason)
      this.safeCloseStream()
    }
  }

  /** Ends one stream from this side: its RPCs are rejected, the broker is told, and its subscribers get `streamClosed`. */
  private failStream(streamId: number, reason: string): void {
    const st = this.streams.get(streamId)
    if (st === undefined) return
    this.streams.delete(streamId)
    this.rejectPendingForStream(streamId, new DisconnectedError(reason))
    if (!this.isClosed) {
      void this.request(CONTROL_STREAM_ID, { kind: 'detach', streamId }).catch(() => {})
    }
    st.onMessage({ kind: 'streamClosed', reason }, 0)
  }

  private rejectPendingForStream(streamId: number, err: Error): void {
    for (const [reqId, entry] of this.pending) {
      if (entry.streamId === streamId) {
        this.pending.delete(reqId)
        entry.reject(err)
      }
    }
  }

  /**
   * Commits the close before anything that can throw, then always rejects every pending RPC and tells
   * every stream, whatever the transport's unsubscribe functions or a stream's callbacks do.
   */
  private handleClosed(reason: string, drain = true): void {
    if (this.closed) return
    this.closed = true
    this.inbox.length = 0
    this.inboxHead = 0
    const pending = [...this.pending.values()]
    this.pending.clear()
    const streams = [...this.streams.values()]
    this.streams.clear()
    for (const unsubscribe of [this.unsubData, this.unsubClose]) {
      try {
        unsubscribe()
      } catch (err) {
        this.onCallbackError(err)
      }
    }
    const err = new DisconnectedError(reason)
    for (const entry of pending) {
      entry.reject(entry.writeFailure?.error ?? err)
      try {
        entry.writeFailure?.notify?.()
      } catch (callbackErr) {
        this.onCallbackError(callbackErr)
      }
    }
    for (const st of streams) {
      try {
        st.onClosed(reason, drain)
      } catch (callbackErr) {
        this.onCallbackError(callbackErr)
      }
    }
  }

  /** Cleanly ends the connection by writing the universal 4-byte `FIN_FRAME` before closing. */
  close(): void {
    if (this.closed) return
    // Block synchronous input during FIN and skip I/O if already draining a remote close.
    const sendFin = !this.transportEnded
    this.transportEnded = true
    if (sendFin) {
      try {
        this.stream.write(encodeFin())
      } catch {
        // Transport may already be closed
      }
    }
    this.handleClosed('client closed', false)
    if (sendFin) safeCloseTransport(this.stream)
  }

  // --- Control-plane RPCs (Stream 0) ---

  async acquireLease(lease: LeaseKind): Promise<{ readonly leaseId: number; readonly resumed: boolean }> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'acquireLease', lease })
    if (reply.kind !== 'leaseAck') throw new WireError('InvalidTag', `expected leaseAck, got ${reply.kind}`)
    return { leaseId: reply.leaseId, resumed: reply.resumed }
  }

  async releaseLease(leaseId: number): Promise<void> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'releaseLease', leaseId })
    if (reply.kind !== 'ok') throw new WireError('InvalidTag', `expected ok, got ${reply.kind}`)
  }

  async spawn(spec: SpawnSpec): Promise<{ readonly session: number; readonly pid: number | null }> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'spawn', spec })
    if (reply.kind !== 'spawned') throw new WireError('InvalidTag', `expected spawned, got ${reply.kind}`)
    return { session: reply.session, pid: reply.pid }
  }

  async kill(session: number): Promise<void> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'kill', session })
    if (reply.kind !== 'ok') throw new WireError('InvalidTag', `expected ok, got ${reply.kind}`)
  }

  async signal(session: number, signal: SignalKind, scope: SignalScope): Promise<void> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'signal', session, signal, scope })
    if (reply.kind !== 'ok') throw new WireError('InvalidTag', `expected ok, got ${reply.kind}`)
  }

  async owns(session: number, pid: number): Promise<boolean> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'owns', session, pid })
    if (reply.kind !== 'ownsReply') throw new WireError('InvalidTag', `expected ownsReply, got ${reply.kind}`)
    return reply.owned
  }

  async listSessions(): Promise<readonly SessionSummary[]> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'listSessions' })
    if (reply.kind !== 'sessionsList') throw new WireError('InvalidTag', `expected sessionsList, got ${reply.kind}`)
    return reply.sessions
  }

  async rewind(recordDir: string, atMs: number | null = null): Promise<{ readonly session: number; readonly durationMs: number; readonly atMs: number }> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'rewind', recordDir, atMs })
    if (reply.kind !== 'rewound') throw new WireError('InvalidTag', `expected rewound, got ${reply.kind}`)
    return { session: reply.session, durationMs: reply.durationMs, atMs: reply.atMs }
  }

  async seek(session: number, atMs: number): Promise<number> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'seek', session, atMs })
    if (reply.kind !== 'sought') throw new WireError('InvalidTag', `expected sought, got ${reply.kind}`)
    return reply.atMs
  }

  async metrics(): Promise<MetricsSnapshot> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'metrics' })
    if (reply.kind !== 'metricsReply') throw new WireError('InvalidTag', `expected metricsReply, got ${reply.kind}`)
    return reply.metrics
  }

  async keep(session: number, kept: boolean): Promise<void> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'keep', session, kept })
    if (reply.kind !== 'ok') throw new WireError('InvalidTag', `expected ok, got ${reply.kind}`)
  }

  async wait(session: number, condition: WaitCondition, timeoutMs: number): Promise<WaitOutcome> {
    const reply = await this.request(CONTROL_STREAM_ID, { kind: 'wait', session, condition, timeoutMs })
    if (reply.kind !== 'waited') throw new WireError('InvalidTag', `expected waited, got ${reply.kind}`)
    return reply.outcome
  }

  /** Attaches a multiplexed stream to `session` and returns a v2 `BrokerSessionSource`. */
  async attachSession(session: number, options: AttachOptions = {}): Promise<BrokerSessionSource> {
    const flags = options.flags ?? (SubFlags.VIEW | SubFlags.EVENTS)
    const raw = (flags & SubFlags.RAW_OUTPUT) !== 0
    const onRawOutput = options.onRawOutput
    if (raw && typeof onRawOutput !== 'function') {
      throw new WireError('InvalidValue', 'RAW_OUTPUT requires an onRawOutput callback')
    }
    if (!raw && onRawOutput !== undefined) {
      throw new WireError('InvalidValue', 'onRawOutput requires RAW_OUTPUT')
    }
    const initialOutputCredit = options.initialOutputCredit ?? (raw ? BULK_CHUNK_BYTES : 0)
    if (raw && initialOutputCredit === 0) {
      throw new WireError('InvalidValue', 'RAW_OUTPUT requires positive initialOutputCredit')
    }
    const streamId = this.allocStreamId()
    const configuredFrames = options.maxInFlightFrames ?? options.initialFrameCredit?.maxFrames
    const rawMaxFrames = configuredFrames ?? DEFAULT_MAX_FRAMES
    const maxFrames = Number.isFinite(rawMaxFrames)
      ? Math.min(0xffff, Math.max(0, Math.floor(rawMaxFrames)))
      : DEFAULT_MAX_FRAMES
    const maxBytes = options.maxInFlightBytes ?? options.initialFrameCredit?.maxBytes ?? DEFAULT_MAX_BYTES
    const visible = options.initialViewport?.visible ?? true
    const initialMaxFrames = visible ? Math.min(maxFrames, MAX_BUFFERED_FRAMES) : 0
    const initialFrameCredit: FrameCredit = { maxFrames: initialMaxFrames, maxBytes }

    const source = new BrokerSessionSource(
      this,
      session,
      streamId,
      maxFrames,
      maxBytes,
      visible,
      this.nowMs,
      this.onCallbackError,
      configuredFrames === undefined,
    )
    this.streams.set(streamId, source.handler(onRawOutput))

    try {
      const reply = await this.requestOrdered(CONTROL_STREAM_ID, {
        kind: 'attach',
        session,
        streamId,
        flags,
        initialViewport: options.initialViewport ?? null,
        initialOutputCredit,
        initialFrameCredit,
      }, (msg) => {
        // Commands and a different screen can follow Attached in this very read.
        if (msg.kind === 'attached') source.setInitialStatuses(msg.statuses, msg.epoch)
      })
      if (reply.kind !== 'attached') throw new WireError('InvalidTag', `expected attached, got ${reply.kind}`)
      return source
    } catch (err) {
      // An error reply left nothing attached. Any other failure may have come after the broker attached
      // the stream, such as a reply that does not decode, so the broker is told to let go of it.
      if (err instanceof BrokerError) this.streams.delete(streamId)
      else this.detachStream(streamId)
      throw err
    }
  }

  /** Internal helper called by `BrokerSessionSource.dispose()`. */
  detachStream(streamId: number): void {
    if (!this.streams.delete(streamId)) return
    this.rejectPendingForStream(streamId, new DisconnectedError('stream detached'))
    if (!this.isClosed) {
      void this.request(CONTROL_STREAM_ID, { kind: 'detach', streamId }).catch(() => {})
    }
  }
}

const MAX_BUFFERED_FRAMES = 8
const MAX_INITIAL_EVENTS = 256

/**
 * Losslessly coalesces two `FrameUpdate`s into one bounded active-screen frame so unsubscribed
 * buffering never silently drops delta rows or palette overrides.
 */
function coalesceFrameUpdate(prev: FrameUpdate, next: FrameUpdate): FrameUpdate {
  if (next.fullSync || next.epoch !== prev.epoch) return next
  const minLine = Math.max(0, next.firstActiveLine)
  const maxLine = minLine + Math.max(0, next.size.rows)
  const byLine = new Map<number, FrameUpdate['rows'][number]>()
  for (const row of prev.rows) {
    if (row.line >= minLine && row.line < maxLine) byLine.set(row.line, row)
  }
  for (const row of next.rows) {
    if (row.line >= minLine && row.line < maxLine) byLine.set(row.line, row)
  }
  const rows = [...byLine.values()].sort((a, b) => a.line - b.line)
  let scrollDelta = 0
  if (!prev.fullSync) {
    const summed = prev.scrollDelta + next.scrollDelta
    let floored = summed
    if (next.firstActiveLine > prev.firstActiveLine) {
      floored = Math.max(floored, next.firstActiveLine - prev.firstActiveLine)
    }
    // Preserve positive scrollDelta once any forward scroll occurred so opposing-sign deltas
    // never cancel out RowStore.apply's stale-scrollback doubting across coalesced frames.
    if (prev.scrollDelta > 0 && next.firstActiveLine >= prev.firstActiveLine) {
      floored = Math.max(floored, 1)
    }
    scrollDelta = Math.max(-0x80000000, Math.min(0x7fffffff, floored))
  }
  return {
    seq: next.seq,
    epoch: next.epoch,
    size: next.size,
    firstActiveLine: next.firstActiveLine,
    scrollbackLines: next.scrollbackLines,
    scrollDelta,
    cursor: next.cursor,
    modes: next.modes,
    palette: next.palette ?? prev.palette,
    rows,
    imagesGen: next.imagesGen,
    fullSync: prev.fullSync,
  }
}

interface Subscription {
  readonly sink: SourceSink
  readonly manualAck: boolean
  active: boolean
  /** Whether it has yet to be given the screen the frames before it joined added up to. */
  joining: boolean
  owedAckSeq: number
  pendingEnded: SessionEvent | null
}

function isAfter(a: CellPos, b: CellPos): boolean {
  return a.line > b.line || (a.line === b.line && a.col > b.col)
}

function withPage(text: string, page: string): string {
  if (text.length + page.length > MAX_TEXT_LENGTH) {
    throw new WireError('LimitExceeded', `text is longer than ${MAX_TEXT_LENGTH} UTF-16 code units`)
  }
  return text + page
}

/** SHA-256 off the page's thread where WebCrypto exists (a secure context), and on it elsewhere. */
async function sha256Of(bytes: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const subtle = globalThis.crypto?.subtle as SubtleCrypto | undefined
  return subtle ? new Uint8Array(await subtle.digest('SHA-256', bytes)) : sha256(bytes)
}

/** Line numbers count from the top of one screen, so a screen change makes the ones a view holds name other rows. */
function withoutCommandLines(record: CommandRecord): CommandRecord {
  if (record.promptLine === null && record.outputLine === null && record.endLine === null) return record
  return { ...record, promptLine: null, outputLine: null, endLine: null }
}

/** Someone who subscribed after the stream had ended. */
interface ReplayReader {
  readonly sink: SourceSink
  joining: boolean
}

interface InitialHandoff {
  readonly events: Array<{ readonly afterSeq: number; readonly event: SessionEvent }>
  payloadBytes: number
  closeAfterExit: SessionEvent | null
}

interface SearchRequest {
  pending: boolean
  readonly owner: symbol | undefined
}

type SearchDelivery =
  | { readonly kind: 'searchMatches'; readonly snapshot: SearchSnapshot; readonly isReply: boolean }
  | { readonly kind: 'searchDelta'; readonly patch: SearchPatch }

type QueuedDelivery =
  | { readonly kind: 'frame'; readonly frame: FrameUpdate }
  | { readonly kind: 'raw'; readonly event: RawOutputEvent; readonly bytes: number; readonly consume: (event: RawOutputEvent) => void }
  | (SearchDelivery & { readonly request: SearchRequest | undefined })
  | { readonly kind: 'commandsSnapshot'; readonly commands: readonly CommandRecord[] }
  | { readonly kind: 'event'; readonly event: SessionEvent }
  | { readonly kind: 'exited'; readonly event: SessionEvent; readonly terminal: boolean }
  | { readonly kind: 'closed'; readonly reason: string }

/**
 * One multiplexed session attachment implementing `TerminalSource` with byte-bounded BDP
 * `FrameCredit` pacing and pipelined `64 KiB` `GetImageBlob` chunk assembly.
 */
export class BrokerSessionSource implements TerminalSource {
  private readonly subs = new Set<Subscription>()
  private readonly bufferedFrames: FrameUpdate[] = []
  /**
   * The screen every frame delivered so far adds up to, as one full sync. A subscriber that joins later is
   * given it first, because the broker sends only what changes.
   */
  private screen: FrameUpdate | null = null
  private replayReaders?: Set<ReplayReader>
  // Attach and the first pushes can share a read. Hold side effects only until the first subscriber.
  // Frame sequence numbers keep them in order even when newer frames supersede buffered frames.
  private handoff: InitialHandoff | null = { events: [], payloadBytes: 0, closeAfterExit: null }
  private _initialCommandEpoch?: number
  private commandEpoch?: number
  // Mirror the bounded broker ring in wire order. No event callbacks are replayed on remount.
  private readonly commandHistory = new Map<number, CommandRecord>()
  private previousEpochThrough = -1
  private readonly liveQueue: QueuedDelivery[] = []
  private draining = false
  private lastSeq = 0
  private lastAckedSeq = 0
  /** The frames the last ack granted, or `null` before the first. */
  private grantedFrames: number | null = null
  private lastFrameAtMs: number | null = null
  private ewmaIntervalMs = 16
  private visible: boolean
  /** The hint each visible view sent last, the latest at the end. The broker sees one view per stream. */
  private readonly hints = new Map<symbol | undefined, ViewportHint>()
  private sentHint: ViewportHint | null = null
  private everGrantedCredit: boolean
  private disposed = false
  /**
   * Subscribers only see the latest `SetSearch` reply and the pushes after it. Earlier pushes
   * can still update the final snapshot while the same watch is being renewed.
   */
  private searchRequest?: SearchRequest
  // A closed stream cannot reinstall a watch. Keep one bounded result, never
  // a backlog of pushes or a reference to an unsubscribed view.
  // Before the first registered request (undefined), pass through unsolicited
  // pushes. After a replacement or clear (null), they belong to an old watch.
  private watch: {
    query: string
    caseSensitive: boolean
    reply: SearchSnapshot
    latest: SearchSnapshot | undefined
    clipped: boolean
  } | null | undefined
  private endedEvent: SessionEvent | null = null
  private _initialStatuses: readonly StatusRecord[] = []
  private _recording: RecordingState | undefined

  constructor(
    private readonly client: TerminalClient,
    readonly sessionId: number,
    readonly streamId: number,
    private readonly maxFrames: number,
    private readonly maxBytes: number,
    visible: boolean,
    private readonly nowMs: () => number,
    private readonly onCallbackError: (error: unknown) => void = defaultOnCallbackError,
    /** Whether `maxFrames` was left to the default, so the credit may scale with the frame interval. */
    private readonly adaptiveFrames = false,
  ) {
    this.visible = visible
    this.everGrantedCredit = visible && maxFrames > 0
  }

  get wordDelimiters(): string {
    return this.client.wordDelimiters
  }

  /** Active OSC 7501 program status records present on the session at attach time. */
  get initialStatuses(): readonly StatusRecord[] {
    return this._initialStatuses
  }

  get initialCommandEpoch(): number | undefined {
    return this._initialCommandEpoch
  }

  get recording(): RecordingState | undefined {
    return this._recording
  }

  /** @internal Populated by `TerminalClient.attachSession` from the `Attached` reply. */
  setInitialStatuses(statuses: readonly StatusRecord[], epoch?: number): void {
    this._initialStatuses = statuses
    this._initialCommandEpoch = epoch
    this.commandEpoch = epoch
  }

  /** Smoothed frame inter-arrival / ack interval estimate in milliseconds. */
  get estimatedFrameIntervalMs(): number {
    return this.ewmaIntervalMs
  }

  /** Current byte-bounded BDP credit advertised in `FrameAck` (`maxFrames = 0` when hidden). */
  currentCredit(): FrameCredit {
    if (!this.visible) return { maxFrames: 0, maxBytes: this.maxBytes }
    // A configured maximum is advertised exactly; only the default scales, from 2 locally up to 4 when
    // frames arrive slowly (high-RTT SSH).
    const desiredFrames = !this.adaptiveFrames
      ? this.maxFrames
      : this.ewmaIntervalMs >= 80
        ? ADAPTIVE_MAX_FRAMES
        : this.ewmaIntervalMs >= 40
          ? ADAPTIVE_MAX_FRAMES - 1
          : DEFAULT_MAX_FRAMES
    const boundedFrames = this.subs.size === 0 ? Math.min(desiredFrames, MAX_BUFFERED_FRAMES) : desiredFrames
    return { maxFrames: boundedFrames, maxBytes: this.maxBytes }
  }

  private forEachActiveSub(fn: (sub: Subscription) => void): void {
    for (const sub of [...this.subs]) {
      if (this.disposed || !sub.active) continue
      try {
        fn(sub)
      } catch (err) {
        this.onCallbackError(err)
      }
    }
  }

  private fanOutTerminalEvent(event: SessionEvent): void {
    if (this.disposed) return
    this.disposed = true
    this.liveQueue.length = 0
    const currentSubs = [...this.subs]
    try {
      for (const sub of currentSubs) {
        if (!sub.active) continue
        sub.pendingEnded = null
        try {
          sub.sink.onEvent?.(event)
        } catch (err) {
          this.onCallbackError(err)
        }
      }
    } finally {
      for (const sub of this.subs) sub.active = false
      this.subs.clear()
    }
  }

  private markClosed(reason: string, wireOrdered = false): void {
    if (this.disposed) return
    if (wireOrdered && this.draining) {
      this.liveQueue.push({ kind: 'closed', reason })
      return
    }
    const event: SessionEvent = { kind: 'streamClosed', reason }
    if (this.endedEvent === null) this.endedEvent = event
    else if (this.handoff && this.endedEvent.kind === 'exited') this.handoff.closeAfterExit = event
    this.fanOutTerminalEvent(event)
  }

  handler(onRawOutput?: AttachOptions['onRawOutput']): AttachedStream {
    return {
      hasRawOutput: onRawOutput !== undefined,
      onMessage: (msg, bytes) => this.handleStreamMessage(msg, bytes, onRawOutput),
      onClosed: (reason, drain) => this.markClosed(reason, drain),
    }
  }

  private deliverRaw(event: RawOutputEvent, bytes: number, consume: (event: RawOutputEvent) => void): void {
    // Credit is measured in UTF-8 bytes, including a scalar that crossed the previous credit boundary.
    try {
      consume(event)
    } catch (err) {
      this.onCallbackError(err)
    } finally {
      // The broker flushes any remaining text without charging credit once the session has exited.
      if (bytes > 0 && !this.disposed && this.endedEvent === null) {
        this.client.sendPush(this.streamId, { kind: 'outputCredit', bytes })
      }
    }
  }

  private nextBuffered(): Extract<QueuedDelivery, { kind: 'frame' | 'event' }> | undefined {
    const events = this.handoff?.events
    const first = events?.[0]
    const frame = this.bufferedFrames[0]
    if (first && (!frame || first.afterSeq < frame.seq)) {
      events.shift()
      const { event, afterSeq } = first
      if (event.kind === 'commandStarted' || event.kind === 'commandFinished') {
        if (afterSeq <= this.previousEpochThrough) {
          const record = withoutCommandLines(event.record)
          return { kind: 'event', event: { ...event, record } }
        }
        // A discarded frame can already have established the newer screen for
        // this command. The surviving full sync will be the view's first frame.
        if (frame && afterSeq > 0) this._initialCommandEpoch = frame.epoch
      }
      return { kind: 'event', event }
    }
    if (frame) {
      this.bufferedFrames.shift()
      this.addToScreen(frame)
      return { kind: 'frame', frame }
    }
    this.handoff = null
    return undefined
  }

  /** Adds a frame that is about to be delivered to `screen`. */
  private addToScreen(frame: FrameUpdate): void {
    const merged = this.screen === null ? frame : coalesceFrameUpdate(this.screen, frame)
    this.screen = { ...merged, palette: frame.palette ?? this.screen?.palette ?? null, scrollDelta: 0, fullSync: true }
  }

  private pushBufferedFrame(frame: FrameUpdate): void {
    const last = this.bufferedFrames.at(-1)
    const epochChanged = last !== undefined && last.epoch !== frame.epoch
    if (frame.fullSync || epochChanged) {
      this.bufferedFrames.length = 0
      this.bufferedFrames.push(frame)
    } else if (this.bufferedFrames.length >= MAX_BUFFERED_FRAMES) {
      let merged = this.bufferedFrames[0]!
      for (let i = 1; i < this.bufferedFrames.length; i += 1) {
        merged = coalesceFrameUpdate(merged, this.bufferedFrames[i]!)
      }
      merged = coalesceFrameUpdate(merged, frame)
      this.bufferedFrames.length = 0
      this.bufferedFrames.push(merged)
    } else {
      this.bufferedFrames.push(frame)
    }
  }

  /**
   * Single serialized FIFO delivery pump. Guarantees strict wire ordering across buffered frames,
   * re-entrant `subscribe()`/`unsub()`, and live frames/events/search/terminal messages arriving
   * during callbacks (including on synchronous loopback `ByteStream`s).
   */
  private drainBuffered(): void {
    if (this.draining || this.disposed) return
    this.draining = true
    try {
      while (!this.disposed) {
        if (this.subs.size > 0) {
          const joined = [...this.subs].find((sub) => sub.joining)
          if (joined) {
            joined.joining = false
            if (this.screen) {
              try {
                // No ack is owed for it: the broker waits for the frames it is made of, not for this one.
                joined.sink.onFrame(this.screen)
              } catch (err) {
                this.onCallbackError(err)
              }
            }
            continue
          }
          const buffered = this.nextBuffered()
          if (buffered) {
            this.forEachActiveSub((sub) => {
              if (buffered.kind === 'frame') this.deliverFrame(sub, buffered.frame)
              else sub.sink.onEvent?.(buffered.event)
            })
            continue
          }
          let deliveredPendingEnded = false
          for (const sub of [...this.subs]) {
            if (this.disposed || !sub.active || sub.pendingEnded === null) continue
            const ended = sub.pendingEnded
            sub.pendingEnded = null
            deliveredPendingEnded = true
            try {
              sub.sink.onEvent?.(ended)
            } catch (err) {
              this.onCallbackError(err)
            }
            if (this.bufferedFrames.length > 0) break
          }
          if (deliveredPendingEnded) continue
        }
        if (this.liveQueue.length === 0) break
        const item = this.liveQueue.shift()!
        switch (item.kind) {
          case 'raw':
            this.deliverRaw(item.event, item.bytes, item.consume)
            break
          case 'frame':
            if (this.subs.size > 0) {
              this.addToScreen(item.frame)
              this.forEachActiveSub((sub) => this.deliverFrame(sub, item.frame))
            } else {
              this.pushBufferedFrame(item.frame)
            }
            break
          case 'searchMatches':
          case 'searchDelta':
            if (item.request !== this.searchRequest) break
            this.accumulateSearch(item)
            this.forEachActiveSub((sub) => {
              // A buffered event or an earlier subscriber can start another search.
              if (item.request !== this.searchRequest) return
              if (item.kind === 'searchMatches') sub.sink.onSearchMatches(item.snapshot, item.isReply)
              else sub.sink.onSearchDelta(item.patch)
            })
            break
          case 'commandsSnapshot':
            this.forEachActiveSub((sub) => sub.sink.onCommandsSnapshot?.(item.commands))
            break
          case 'event':
            this.forEachActiveSub((sub) => sub.sink.onEvent?.(item.event))
            break
          case 'exited':
            this.endedEvent = item.event
            if (item.terminal) {
              this.fanOutTerminalEvent(item.event)
            } else {
              this.forEachActiveSub((sub) => {
                sub.pendingEnded = null
                sub.sink.onEvent?.(item.event)
              })
            }
            break
          case 'closed': {
            const event: SessionEvent = { kind: 'streamClosed', reason: item.reason }
            if (this.endedEvent === null) this.endedEvent = event
            this.fanOutTerminalEvent(event)
            break
          }
        }
      }
    } finally {
      this.draining = false
    }
    this.reconcileFrameCredit()
  }

  /**
   * Hands `frame` to one subscriber. A `manualAck` subscriber owes an ack for it only once `onFrame`
   * has returned: one that threw did not take the frame and will not ack it, so recording the debt
   * first would hold the stream's credit forever.
   */
  private deliverFrame(sub: Subscription, frame: FrameUpdate): void {
    sub.sink.onFrame(frame)
    if (sub.manualAck) sub.owedAckSeq = Math.max(sub.owedAckSeq, frame.seq)
  }

  /**
   * Single-owner credit reconciliation: auto-acks `lastSeq` only when idle, fully drained,
   * subscribed, and no active `manualAck` subscription still owes an ack beyond `lastAckedSeq`.
   */
  private reconcileFrameCredit(): void {
    if (
      this.disposed
      || this.draining
      || this.bufferedFrames.length > 0
      || this.liveQueue.length > 0
      || this.subs.size === 0
      || this.lastSeq <= this.lastAckedSeq
    ) {
      return
    }
    for (const sub of this.subs) {
      if (sub.active && sub.manualAck && sub.owedAckSeq > this.lastAckedSeq) return
    }
    this.ackFrame(this.lastSeq)
  }

  private handleStreamMessage(msg: BrokerMsg, payloadBytes: number, onRawOutput?: AttachOptions['onRawOutput']): void {
    if (this.disposed) return
    switch (msg.kind) {
      case 'commandsReply':
        // Ordered after the last frame and before Exited. Install silently so
        // finalCommands() can reconcile once, even for a late mount.
        this.replaceCommandHistory(msg.commands)
        break
      case 'output':
      case 'outputDropped':
      case 'throttled':
        if (onRawOutput) {
          const bytes = msg.kind === 'output' ? payloadBytes : 0
          if (this.draining) this.liveQueue.push({ kind: 'raw', event: msg, bytes, consume: onRawOutput })
          else this.deliverRaw(msg, bytes, onRawOutput)
        }
        break
      case 'frame': {
        const now = this.nowMs()
        if (this.lastFrameAtMs !== null) {
          const dt = Math.max(1, now - this.lastFrameAtMs)
          this.ewmaIntervalMs = this.ewmaIntervalMs * 0.75 + dt * 0.25
        }
        this.lastFrameAtMs = now
        if (this.commandEpoch !== undefined && this.commandEpoch !== msg.frame.epoch) {
          this.previousEpochThrough = this.lastSeq
          for (const [id, record] of this.commandHistory) this.commandHistory.set(id, withoutCommandLines(record))
        }
        this.commandEpoch = msg.frame.epoch
        this.lastSeq = msg.frame.seq
        if (this.draining) {
          this.liveQueue.push({ kind: 'frame', frame: msg.frame })
        } else {
          this.pushBufferedFrame(msg.frame)
          if (this.subs.size > 0) this.drainBuffered()
        }
        break
      }
      case 'searchMatches':
        this.deliverSearch({
          kind: 'searchMatches',
          snapshot: { epoch: msg.epoch, matches: msg.matches, truncated: msg.truncated },
          isReply: false,
        })
        break
      case 'searchDelta':
        this.deliverSearch({
          kind: 'searchDelta',
          patch: {
            epoch: msg.epoch,
            fromLine: msg.fromLine,
            toLine: msg.toLine,
            added: msg.added,
            truncated: msg.truncated,
          },
        })
        break
      case 'title':
      case 'bell':
      case 'clipboard':
      case 'notification':
      case 'progress':
      case 'programStatus':
      case 'programStatusCleared':
      case 'commandStarted':
      case 'commandFinished':
      case 'cwdChanged':
      case 'recording':
        if (msg.kind === 'recording') this._recording = msg.state
        if (msg.kind === 'commandStarted' || msg.kind === 'commandFinished') {
          // A screen change can overtake a queued finish, whose lines are then the
          // old screen's. An event carries no epoch, so a finish that names the
          // start lines this command lost is not trusted with any: the reply to
          // the request that follows a screen change has the current ones.
          const prior = this.commandHistory.get(msg.record.id)
          if (msg.kind === 'commandFinished' && prior?.outcome.kind === 'running'
            && prior.outputLine === null && (msg.record.outputLine !== null || msg.record.promptLine !== null)) {
            msg = { ...msg, record: withoutCommandLines(msg.record) }
          }
          this.commandHistory.set(msg.record.id, msg.record)
          if (this.commandHistory.size > MAX_COMMANDS) this.commandHistory.delete(this.commandHistory.keys().next().value!)
        }
        if (this.subs.size > 0 || this.draining) {
          this.liveQueue.push({ kind: 'event', event: msg })
          if (!this.draining) this.drainBuffered()
        } else if (this.handoff) {
          const handoff = this.handoff
          if (handoff.events.length >= MAX_INITIAL_EVENTS || handoff.payloadBytes + payloadBytes > MAX_FRAME_PAYLOAD) {
            this.markClosed('initial event buffer limit exceeded')
            this.client.detachStream(this.streamId)
          } else {
            handoff.payloadBytes += payloadBytes
            handoff.events.push({ afterSeq: this.lastSeq, event: msg })
          }
        }
        break
      case 'exited': {
        // Without SUB_RAW_OUTPUT, `exited` is the final frame on this stream (no trailing
        // `streamClosed` follows): dispose locally while retaining any unconsumed final frame
        // and `endedEvent` for late `subscribe()` callers, without emitting a synthetic `streamClosed`.
        const event: SessionEvent = msg
        const terminal = onRawOutput === undefined
        if (this.draining) {
          this.liveQueue.push({ kind: 'exited', event, terminal })
        } else if (this.subs.size === 0) {
          this.endedEvent = event
          if (terminal) this.disposed = true
        } else {
          this.liveQueue.push({ kind: 'exited', event, terminal })
          this.drainBuffered()
        }
        break
      }
      case 'streamClosed':
        this.markClosed(msg.reason, true)
        break
      case 'error':
        // Unsolicited stream-scoped errors (reqId === 0, e.g., fire-and-forget Key/Text/Pointer
        // writes rejected on an exited/rewound session or transient PTY stdin backpressure) are
        // non-fatal: the broker keeps the stream attached until an explicit `streamClosed`.
        break
      default:
        break
    }
  }

  finalSearchFor(reply: SearchSnapshot): SearchSnapshot | undefined {
    if (this.endedEvent && this.watch?.reply === reply) return this.watch.latest
    return undefined
  }

  searchStatus(owner: symbol) {
    return { current: this.searchRequest?.owner === owner, latest: this.watch?.latest }
  }

  // Recovery can run inside an earlier event callback. Advance the snapshot
  // at delivery, so a remount cannot see replies still queued behind that event.
  private accumulateSearch(item: SearchDelivery): void {
    const watch = this.watch
    if (watch && item.kind === 'searchMatches') {
      watch.latest = item.snapshot
      watch.clipped = false
    } else if (watch?.latest && item.kind === 'searchDelta' && item.patch.epoch === watch.latest.epoch) {
      const patch = item.patch
      let matches = watch.latest.matches
      if (patch.fromLine < patch.toLine || patch.added.length > 0) {
        const merged = mergeSearchMatches(matches, patch)
        matches = merged.matches
        watch.clipped = merged.clipped
      }
      watch.latest = { epoch: patch.epoch, matches, truncated: patch.truncated || watch.clipped }
    }
  }

  private deliverSearch(item: SearchDelivery | Extract<QueuedDelivery, { kind: 'commandsSnapshot' }>): void {
    if (this.disposed) return
    const detached = this.subs.size === 0 && !this.draining
    if (item.kind === 'commandsSnapshot') {
      if (detached) return
      this.liveQueue.push(item)
    } else {
      // Preserve private updates for a detached view or an interrupted renewal.
      // A clear reply still goes to subscribers, even though it leaves no watch.
      const push = item.kind === 'searchDelta' || !item.isReply
      if (detached || (push && (this.searchRequest?.pending || this.watch === null))) {
        this.accumulateSearch(item)
        return
      }
      this.liveQueue.push({ ...item, request: this.searchRequest })
    }
    if (!this.draining) this.drainBuffered()
  }

  // A callback may subscribe another reader before the current delivery has finished. Let
  // that reader join this drain without taking the remaining frames away from its siblings.
  private replayClosed(sink: SourceSink, onSubscribed?: (unsubscribe: () => void) => void): () => void {
    const readers = this.replayReaders ?? new Set<ReplayReader>()
    const reader: ReplayReader = { sink, joining: true }
    const unsubscribe = () => {
      if (readers.delete(reader) && readers.size === 0) this.handoff = null
    }
    readers.add(reader)
    const nested = this.replayReaders !== undefined
    this.replayReaders = readers
    const deliver = (fn: (s: SourceSink) => void, to: readonly ReplayReader[] = [...readers]) => {
      for (const item of to) {
        if (!readers.has(item)) continue
        try {
          fn(item.sink)
        } catch (err) {
          this.onCallbackError(err)
        }
      }
    }
    try {
      onSubscribed?.(unsubscribe)
      if (nested) return unsubscribe
      const close = this.handoff?.closeAfterExit
      while (readers.size > 0) {
        const joined = [...readers].find((item) => item.joining)
        if (joined) {
          joined.joining = false
          const { screen } = this
          if (screen) deliver((s) => s.onFrame(screen), [joined])
          continue
        }
        const item = this.nextBuffered()
        if (!item) break
        deliver((s) => item.kind === 'frame' ? s.onFrame(item.frame) : s.onEvent?.(item.event))
      }
      // Subscriptions from an end callback get their own terminal notification.
      this.replayReaders = undefined
      const ended = this.endedEvent
      if (ended) deliver((s) => s.onEvent?.(ended))
      if (close) deliver((s) => s.onEvent?.(close))
      return unsubscribe
    } catch (err) {
      unsubscribe()
      throw err
    } finally {
      if (!nested) {
        readers.clear()
        this.replayReaders = undefined
      }
    }
  }

  subscribe(
    sink: SourceSink,
    options?: { readonly manualAck?: boolean; readonly onSubscribed?: (unsubscribe: () => void) => void },
  ): () => void {
    const pendingEnded = this.endedEvent
    if (this.disposed) return this.replayClosed(sink, options?.onSubscribed)
    const sub: Subscription = {
      sink,
      manualAck: Boolean(options?.manualAck),
      active: true,
      joining: true,
      owedAckSeq: 0,
      pendingEnded,
    }
    const unsub = () => {
      if (!sub.active) return
      sub.active = false
      sub.pendingEnded = null
      this.subs.delete(sub)
      if (this.subs.size === 0) this.handoff = null
      this.reconcileFrameCredit()
    }
    this.subs.add(sub)
    try {
      options?.onSubscribed?.(unsub)
    } catch (err) {
      unsub()
      throw err
    }
    this.drainBuffered()
    return unsub
  }

  ackFrame(seq: number): void {
    if (this.disposed) return
    const nextSeq = Math.max(this.lastAckedSeq, seq)
    const credit = this.currentCredit()
    const news = nextSeq !== this.lastAckedSeq || credit.maxFrames !== this.grantedFrames
    this.lastAckedSeq = nextSeq
    this.grantedFrames = credit.maxFrames
    for (const sub of this.subs) {
      if (sub.owedAckSeq <= nextSeq) sub.owedAckSeq = 0
    }
    if (credit.maxFrames > 0) this.everGrantedCredit = true
    // Several views, and a hint beside a paint, can each ack one frame.
    if (news) this.client.sendPush(this.streamId, { kind: 'frameAck', seq: nextSeq, credit })
    // Reconcile any newer frames whose subscriber threw after an earlier unacked frame succeeded.
    this.reconcileFrameCredit()
  }

  sendViewportHint(own: ViewportHint, view?: symbol): void {
    if (this.disposed) return
    this.hints.delete(view)
    if (own.visible) this.hints.set(view, own)
    // Chosen as the broker chooses between streams: the focused view's, or else the latest.
    const latest = [...this.hints.values()].reverse()
    const hint = latest.find((h) => h.focused) ?? latest[0] ?? own
    if (hint === this.sentHint) return
    const visibilityChanged = this.visible !== hint.visible
    this.visible = hint.visible
    this.client.sendPush(this.streamId, { kind: 'viewportHint', hint })
    this.sentHint = hint
    // Send an out-of-band FrameAck when visibility changes if either:
    // - at least one frame has been observed (`lastSeq > 0`), or
    // - we attached hidden (`!everGrantedCredit`, so the broker cannot have sent frame 1 yet)
    //   and just became visible for the first time, granting initial credit safely with `seq = 0`.
    if (visibilityChanged && (this.lastSeq > 0 || (hint.visible && !this.everGrantedCredit))) {
      this.ackFrame(this.lastSeq)
    }
  }

  private ensureActive(): void {
    if (this.disposed) throw new DisconnectedError('stream disposed')
  }

  async explicitResize(size: GridSize, cellPx: CellPx): Promise<void> {
    this.ensureActive()
    const reply = await this.client.request(this.streamId, { kind: 'explicitResize', size, cellPx })
    if (reply.kind !== 'ok') throw new WireError('InvalidTag', `expected ok, got ${reply.kind}`)
  }

  setCursorDefaults(shape: CursorShape, blinking: boolean): void {
    if (this.disposed) return
    this.client.sendPush(this.streamId, { kind: 'setCursorDefaults', shape, blinking })
  }

  sendKey(input: KeyInput): void {
    if (this.disposed) return
    this.client.sendPush(this.streamId, { kind: 'key', input })
  }

  sendText(text: string): void {
    if (this.disposed) return
    this.client.sendPush(this.streamId, { kind: 'text', text })
  }

  sendPointer(input: PointerInput): void {
    if (this.disposed) return
    this.client.sendPush(this.streamId, { kind: 'pointer', input })
  }

  sendFocus(focused: boolean): void {
    if (this.disposed) return
    this.client.sendPush(this.streamId, { kind: 'focus', focused })
  }

  async paste(text: string, allowUnsafe = false): Promise<PasteOutcome> {
    this.ensureActive()
    const reply = await this.client.request(this.streamId, { kind: 'paste', text, allowUnsafe })
    if (reply.kind !== 'pasted') throw new WireError('InvalidTag', `expected pasted, got ${reply.kind}`)
    return reply.outcome
  }

  /**
   * Fetches the rows of `[fromLine, fromLine + count)` that exist. A reply the broker cut short to fit its
   * frame budget (`truncated`) is followed by a request for the rest, from after the last row it sent, so
   * a line missing from the answer does not exist.
   */
  async fetchRows(epoch: number, fromLine: number, count: number): Promise<readonly PackedRow[]> {
    this.ensureActive()
    const end = fromLine + count
    const rows: PackedRow[] = []
    let from = fromLine
    while (from < end) {
      const reply = await this.client.request(this.streamId, { kind: 'fetchRows', epoch, fromLine: from, count: end - from })
      if (reply.kind !== 'rows') throw new WireError('InvalidTag', `expected rows, got ${reply.kind}`)
      if (reply.epoch !== epoch) {
        throw new WireError('InvalidValue', `rows reply epoch ${reply.epoch} does not match requested epoch ${epoch}`)
      }
      let prevLine = from - 1
      for (const row of reply.rows) {
        if (row.line <= prevLine || row.line >= end) {
          throw new WireError('InvalidValue', `rows reply line ${row.line} out of range [${prevLine + 1}, ${end})`)
        }
        prevLine = row.line
      }
      if (rows.length + reply.rows.length > count) {
        throw new WireError('LimitExceeded', `rows reply exceeded requested count ${count}`)
      }
      rows.push(...reply.rows)
      if (!reply.truncated) break
      const next = (reply.rows.at(-1)?.line ?? from - 1) + 1
      if (next <= from) throw new WireError('InvalidValue', 'truncated rows reply made no progress')
      from = next
    }
    return rows
  }

  async wordAt(epoch: number, pos: CellPos): Promise<CellSpan | null> {
    this.ensureActive()
    const reply = await this.client.request(this.streamId, { kind: 'wordAt', epoch, pos })
    if (reply.kind !== 'spanReply') throw new WireError('InvalidTag', `expected spanReply, got ${reply.kind}`)
    return reply.span
  }

  async lineAt(epoch: number, line: number): Promise<CellSpan | null> {
    this.ensureActive()
    const reply = await this.client.request(this.streamId, { kind: 'lineAt', epoch, line })
    if (reply.kind !== 'spanReply') throw new WireError('InvalidTag', `expected spanReply, got ${reply.kind}`)
    return reply.span
  }

  textOf(epoch: number, span: CellSpan): Promise<string> {
    return this.readText('textOf', epoch, span, (next) => next)
  }

  textOfRect(epoch: number, span: CellSpan): Promise<string> {
    return this.readText('textOfRect', epoch, span, (next) => ({ line: next.line, col: span.start.col }))
  }

  /** Reads a span's text page by page. `startOf` is where the rest of the span starts, given a page's `next`. */
  private async readText(
    kind: 'textOf' | 'textOfRect', epoch: number, span: CellSpan, startOf: (next: CellPos) => CellPos,
  ): Promise<string> {
    let text = ''
    let start = span.start
    for (;;) {
      this.ensureActive()
      const reply = await this.client.request(this.streamId, { kind, epoch, span: { start, end: span.end } })
      if (reply.kind !== 'textReply') throw new WireError('InvalidTag', `expected textReply, got ${reply.kind}`)
      text = withPage(text, reply.text)
      if (reply.next === null) return text
      const next = startOf(reply.next)
      if (!isAfter(next, start)) throw new WireError('InvalidValue', 'text reply made no progress')
      start = next
    }
  }

  /**
   * Installs (or clears, with `''`) the stream's `SearchWatch`. The reply is also delivered to subscribers'
   * `onSearchMatches`, in wire order, before any push that follows it, and the promise resolves with that
   * same snapshot object. Pushes that arrive while a request is unanswered belong to the watch it replaces
   * and stay private, as does the reply to a request a later one has already superseded.
   */
  async setSearch(
    query: string, caseSensitive: boolean, onInstalled?: (reply: SearchSnapshot) => void,
    registration?: SearchRegistration,
  ): Promise<SearchSnapshot> {
    // Register before encoding or writing. Even a failed replacement supersedes
    // the old request, and a synchronous write can install another one.
    const request: SearchRequest = { pending: true, owner: registration?.owner }
    this.searchRequest = request
    if (this.watch && (this.watch.reply !== registration?.renew || this.watch.query !== query || this.watch.caseSensitive !== caseSensitive)) {
      this.watch = null
    }
    let installed: SearchSnapshot | null = null
    try {
      this.ensureActive()
      const reply = await this.client.requestOrdered(
        this.streamId,
        { kind: 'setSearch', query, caseSensitive },
        (msg) => {
          request.pending = false
          const current = request === this.searchRequest
          if (msg.kind !== 'searchMatches') {
            // NoSuchStream can overtake the retired stream's queued search updates.
            // Keep their watch until exit. A refused search still invalidates it.
            const retired = msg.kind === 'error' && msg.code === 'noSuchStream'
            if (current && !retired) this.watch = null
            return
          }
          installed = { epoch: msg.epoch, matches: msg.matches, truncated: msg.truncated }
          if (current) {
            this.watch = query ? { query, caseSensitive, reply: installed, latest: undefined, clipped: false } : null
            this.deliverSearch({ kind: 'searchMatches', snapshot: installed, isReply: true })
            // A detached caller has no sink to observe this reply before the next frame.
            try {
              if (request === this.searchRequest) onInstalled?.(installed)
            } catch (error) {
              this.onCallbackError(error)
            }
          }
        },
        {
          onRegister: () => { this.watch ??= null },
          onWriteError: () => { request.pending = false },
        },
      )
      if (reply.kind !== 'searchMatches') throw new WireError('InvalidTag', `expected searchMatches, got ${reply.kind}`)
      // `onReply` ran before the promise settled, so `installed` is the snapshot subscribers were given.
      return installed as unknown as SearchSnapshot
    } finally {
      request.pending = false
    }
  }

  private replaceCommandHistory(records: readonly CommandRecord[]): void {
    this.commandHistory.clear()
    for (const record of records) this.commandHistory.set(record.id, record)
  }

  finalCommands(): readonly CommandRecord[] | undefined {
    // Rewound sessions end with StreamClosed, never Exited. A seek may have replaced
    // the entire history, so only restore the ring after a real process exit.
    return this.endedEvent?.kind === 'exited' ? [...this.commandHistory.values()] : undefined
  }

  async commands(): Promise<readonly CommandRecord[]> {
    this.ensureActive()
    const epoch = this.commandEpoch
    const reply = await this.client.requestOrdered(this.streamId, { kind: 'commands' }, (msg) => {
      if (msg.kind !== 'commandsReply') return
      // A Frame can overtake the Event lane. A pre-switch request can
      // still be the last snapshot before a process exits, but it cannot
      // supply current coordinates or replace a replay's post-seek state.
      const moved = epoch !== this.commandEpoch
      this.replaceCommandHistory(moved ? msg.commands.map(withoutCommandLines) : msg.commands)
      // Replies and command events share a FIFO. Publish every current snapshot
      // before its promise settles, even if another reader is awaiting a reply.
      if (!moved) this.deliverSearch({ kind: 'commandsSnapshot', commands: msg.commands })
    })
    if (reply.kind !== 'commandsReply') throw new WireError('InvalidTag', `expected commandsReply, got ${reply.kind}`)
    // Frames in the same read as the reply were dispatched before this continuation ran.
    return epoch === this.commandEpoch ? reply.commands : reply.commands.map(withoutCommandLines)
  }

  async commandOutput(commandId: number): Promise<string | null> {
    let text = ''
    let from: TextCursor | null = null
    for (;;) {
      this.ensureActive()
      const reply = await this.client.request(this.streamId, { kind: 'commandOutput', commandId, from })
      if (reply.kind !== 'commandOutputReply') {
        throw new WireError('InvalidTag', `expected commandOutputReply, got ${reply.kind}`)
      }
      if (reply.text === null) {
        if (from === null) return null
        throw new WireError('InvalidValue', `the output of command ${commandId} went away while it was read`)
      }
      text = withPage(text, reply.text)
      if (reply.next === null) return text
      if (from !== null && (reply.next.epoch !== from.epoch || !isAfter(reply.next.pos, from.pos))) {
        throw new WireError('InvalidValue', 'command output reply made no progress')
      }
      from = reply.next
    }
  }

  async images(): Promise<{ readonly imagesGen: number; readonly placements: readonly ImagePlacement[] }> {
    this.ensureActive()
    const reply = await this.client.request(this.streamId, { kind: 'images' })
    if (reply.kind !== 'imagesReply') throw new WireError('InvalidTag', `expected imagesReply, got ${reply.kind}`)
    return { imagesGen: reply.imagesGen, placements: reply.placements }
  }

  /**
   * Downloads a content-addressed image blob in pipelined `64 KiB` chunks (up to 8 requests in
   * flight simultaneously so high-RTT SSH links stream images in 1–2 RTTs!).
   */
  async getImageBlob(blob: Uint8Array): Promise<ImageBlobData> {
    this.ensureActive()
    if (blob.length !== 32) throw new WireError('InvalidValue', 'image blob hash must be 32 bytes')
    const first = await this.requestImageChunk(blob, 0, BULK_CHUNK_BYTES)
    if (!ctEq32(first.blob, blob)) {
      throw new WireError('InvalidValue', 'image blob chunk hash mismatch')
    }
    const total = first.totalBytes
    if (total > MAX_IMAGE_BLOB_BYTES) {
      throw new WireError('LimitExceeded', `image blob ${total} bytes exceeds safety cap`)
    }
    const encoding: ImageEncoding = first.encoding
    if (first.offset !== 0) {
      throw new WireError('InvalidValue', `unexpected initial image chunk offset ${first.offset}`)
    }
    if (total === 0) {
      const empty = new Uint8Array(0)
      if (!ctEq32(await sha256Of(empty), blob)) {
        throw new WireError('InvalidValue', 'image blob SHA-256 mismatch')
      }
      return { blob, encoding, bytes: empty }
    }
    const expectedFirst = Math.min(BULK_CHUNK_BYTES, total)
    if (first.data.length !== expectedFirst) {
      throw new WireError(
        'UnexpectedEof',
        `short initial image blob chunk: got ${first.data.length}, expected ${expectedFirst}`,
      )
    }
    if (first.data.length === total) {
      const single = first.data.slice()
      if (!ctEq32(await sha256Of(single), blob)) {
        throw new WireError('InvalidValue', 'image blob SHA-256 mismatch')
      }
      return { blob, encoding, bytes: single }
    }

    const out = new Uint8Array(total)
    out.set(first.data, 0)

    const offsets: number[] = []
    for (let off = first.data.length; off < total; off += BULK_CHUNK_BYTES) {
      offsets.push(off)
    }

    let cursor = 0
    let aborted = false
    const worker = async (): Promise<void> => {
      try {
        while (!aborted && cursor < offsets.length) {
          const off = offsets[cursor++]!
          const expectedLen = Math.min(BULK_CHUNK_BYTES, total - off)
          const chunk = await this.requestImageChunk(blob, off, expectedLen)
          if (aborted) return
          if (
            !ctEq32(chunk.blob, blob)
            || chunk.encoding !== encoding
            || chunk.totalBytes !== total
            || chunk.offset !== off
          ) {
            throw new WireError('InvalidValue', 'inconsistent image blob chunk metadata')
          }
          if (chunk.data.length !== expectedLen) {
            throw new WireError(
              'UnexpectedEof',
              `short image blob chunk at ${off}: got ${chunk.data.length}, expected ${expectedLen}`,
            )
          }
          out.set(chunk.data, off)
        }
      } catch (err) {
        aborted = true
        throw err
      }
    }

    const workers: Promise<void>[] = []
    const concurrency = Math.min(IMAGE_PIPELINE_WINDOW, offsets.length)
    for (let i = 0; i < concurrency; i += 1) workers.push(worker())
    await Promise.all(workers)
    if (!ctEq32(await sha256Of(out), blob)) {
      throw new WireError('InvalidValue', 'image blob SHA-256 mismatch')
    }
    return { blob, encoding, bytes: out }
  }

  private async requestImageChunk(blob: Uint8Array, offset: number, maxBytes: number) {
    const reply = await this.client.request(this.streamId, {
      kind: 'getImageBlob',
      blob,
      offset,
      maxBytes,
    })
    if (reply.kind !== 'imageBlobChunk') {
      throw new WireError('InvalidTag', `expected imageBlobChunk, got ${reply.kind}`)
    }
    return reply
  }

  dispose(): void {
    this.handoff = null
    this.bufferedFrames.length = 0
    this.screen = null
    this.liveQueue.length = 0
    if (this.endedEvent === null) {
      this.endedEvent = { kind: 'streamClosed', reason: 'stream disposed' }
    }
    if (this.disposed) return
    this.disposed = true
    for (const sub of this.subs) sub.active = false
    this.subs.clear()
    this.client.detachStream(this.streamId)
  }
}
