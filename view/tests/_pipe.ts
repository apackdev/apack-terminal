// A broker on the far side of a synchronous transport, for the client's specs: every write is decoded and
// answered (hello, attach, detach) before it returns, and a write can be made to throw.
import {
  CONTROL_STREAM_ID,
  FrameDecoder,
  PROTOCOL_VERSION,
  TerminalClient,
  decodeClientMsg,
  encodeBrokerFrame,
  packRow,
  type BrokerMsg,
  type ByteStream,
  type ClientMsg,
  type FrameUpdate,
} from '../src/index.ts'

export class Pipe {
  readonly sent: Array<{ readonly streamId: number; readonly reqId: number; readonly msg: ClientMsg }> = []
  closed = false
  private readonly decoder = new FrameDecoder()
  private readonly dataHandlers = new Set<(chunk: Uint8Array) => void>()
  private readonly closeHandlers = new Set<() => void>()

  /** Answers a message in place of the pipe when it returns true */
  answer?: (streamId: number, reqId: number, msg: ClientMsg) => boolean

  /** Set to make the next write throw, as a broken transport does */
  failWrites = false
  /** How many times the client asked the transport to close */
  closeCalls = 0

  readonly stream: ByteStream = {
    write: (bytes) => {
      if (this.failWrites) throw new Error('EPIPE')
      if (this.closed) return
      for (const f of this.decoder.push(bytes)) {
        if (f.kind === 'fin') continue
        const msg = decodeClientMsg(f.header.msgType, f.payload)
        this.sent.push({ streamId: f.header.streamId, reqId: f.header.reqId, msg })
        const reqId = f.header.reqId
        if (this.answer?.(f.header.streamId, reqId, msg)) continue
        if (msg.kind === 'hello') {
          this.push(CONTROL_STREAM_ID, reqId, {
            kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, serverNonce: new Uint8Array(32),
            authRequired: false, capabilities: 0, wordDelimiters: ' ',
          })
        } else if (msg.kind === 'attach') {
          this.push(CONTROL_STREAM_ID, reqId, {
            kind: 'attached', session: msg.session, streamId: msg.streamId, size: { cols: 80, rows: 24 },
            epoch: 1, firstActiveLine: 0, scrollbackLines: 0, foreground: null, statuses: [],
          })
        } else if (msg.kind === 'detach') {
          this.push(CONTROL_STREAM_ID, reqId, { kind: 'ok' })
        }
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
      this.closeCalls += 1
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

  lastReqId(kind: ClientMsg['kind']): number {
    return this.sent.filter((s) => s.msg.kind === kind).at(-1)!.reqId
  }
}

export function frame(seq: number): FrameUpdate {
  return {
    seq, epoch: 1, size: { cols: 80, rows: 24 }, firstActiveLine: 0, scrollbackLines: 0, scrollDelta: 0,
    cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: false },
    modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
    palette: null, rows: [packRow({ line: 0, runs: [{ colStart: 0, colLen: 2, text: 'hi' }] })],
    imagesGen: 0, fullSync: seq === 1,
  }
}


export async function connected(): Promise<{ pipe: Pipe; client: TerminalClient; errors: unknown[] }> {
  const pipe = new Pipe()
  const errors: unknown[] = []
  const client = await TerminalClient.connect(pipe.stream, { onCallbackError: (e) => errors.push(e) })
  return { pipe, client, errors }
}
