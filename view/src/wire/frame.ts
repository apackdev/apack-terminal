/**
 * Total, streaming, memory-bounded binary frame encoder & decoder matching
 * `crates/apack-proto/src/frame.rs`.
 */
import {
  FRAME_HEADER_LEN,
  INNER_HEADER_LEN,
  MAX_FRAME_PAYLOAD,
  WireError,
  isUint8Array,
  safeDescribe,
} from './codec.ts'

export interface FrameHeader {
  readonly streamId: number
  readonly msgType: number
  readonly reqId: number
  readonly payloadLen: number
}

export type DecodedFrame =
  | { readonly kind: 'fin' }
  | { readonly kind: 'frame'; readonly header: FrameHeader; readonly payload: Uint8Array }

export function encodeHeader(
  streamId: number,
  msgType: number,
  reqId: number,
  payloadLen: number,
): Uint8Array {
  if (!Number.isInteger(streamId) || streamId < 0 || streamId > 0xffff_ffff) {
    throw new WireError('InvalidValue', `streamId out of range: ${safeDescribe(streamId)}`)
  }
  if (!Number.isInteger(msgType) || msgType < 0 || msgType > 0xffff) {
    throw new WireError('InvalidValue', `msgType out of range: ${safeDescribe(msgType)}`)
  }
  if (!Number.isInteger(reqId) || reqId < 0 || reqId > 0xffff_ffff) {
    throw new WireError('InvalidValue', `reqId out of range: ${safeDescribe(reqId)}`)
  }
  if (!Number.isInteger(payloadLen) || payloadLen < 0) {
    throw new WireError('InvalidValue', `payloadLen out of range: ${safeDescribe(payloadLen)}`)
  }
  if (payloadLen > MAX_FRAME_PAYLOAD) {
    throw new WireError('FrameTooLarge', `wire frame payload ${payloadLen} bytes exceeds limit`)
  }
  const header = new Uint8Array(FRAME_HEADER_LEN)
  const view = new DataView(header.buffer)
  view.setUint32(0, INNER_HEADER_LEN + payloadLen, true)
  view.setUint32(4, streamId, true)
  view.setUint16(8, msgType, true)
  view.setUint32(10, reqId, true)
  return header
}

export function encodeFrame(
  streamId: number,
  msgType: number,
  reqId: number,
  payload: Uint8Array,
): Uint8Array {
  if (!isUint8Array(payload)) {
    throw new WireError('InvalidValue', 'frame payload must be a Uint8Array')
  }
  const header = encodeHeader(streamId, msgType, reqId, payload.length)
  if (payload.length === 0) return header
  const out = new Uint8Array(FRAME_HEADER_LEN + payload.length)
  out.set(header, 0)
  out.set(payload, FRAME_HEADER_LEN)
  return out
}

export function encodeFin(): Uint8Array {
  return new Uint8Array(4)
}

type DecoderState =
  | { readonly kind: 'length'; readonly buf: Uint8Array; have: number }
  | { readonly kind: 'inner'; readonly payloadLen: number; readonly buf: Uint8Array; have: number }
  | {
      readonly kind: 'payload'
      readonly header: FrameHeader
      /** Single exponentially-grown buffer (0 bytes allocated until payload bytes arrive; no chunk amplification) */
      buf: Uint8Array | null
      have: number
    }
  | { readonly kind: 'closed' }

function fillFixed(
  dst: Uint8Array,
  have: number,
  input: Uint8Array,
  offset: number,
): { have: number; offset: number; done: boolean } {
  const take = Math.min(dst.length - have, input.length - offset)
  dst.set(input.subarray(offset, offset + take), have)
  const nextHave = have + take
  return { have: nextHave, offset: offset + take, done: nextHave === dst.length }
}

/** A usable payload limit: a value that is no size at all becomes `-1`, which refuses every frame. */
function clampMaxPayload(limit: number): number {
  if (!Number.isFinite(limit) || limit < 0) return -1
  return Math.min(MAX_FRAME_PAYLOAD, Math.floor(limit))
}

/** Streaming binary frame decoder invariant across arbitrary 1-byte and random chunk splits. */
export class FrameDecoder {
  private state: DecoderState = { kind: 'length', buf: new Uint8Array(4), have: 0 }
  private maxPayloadLen: number

  constructor(maxPayloadLen: number = MAX_FRAME_PAYLOAD) {
    this.maxPayloadLen = clampMaxPayload(maxPayloadLen)
  }

  /** Updates the per-frame payload limit (e.g. lifting handshake caps once mutual auth succeeds). */
  setMaxPayloadLen(limit: number): void {
    this.maxPayloadLen = clampMaxPayload(limit)
  }

  get closed(): boolean {
    return this.state.kind === 'closed'
  }

  /**
   * Feeds `input` and yields either a complete frame/FIN plus `consumed` bytes, or `null` when all
   * of `input` was consumed and more bytes are needed.
   */
  step(input: Uint8Array): { consumed: number; frame: DecodedFrame | null } {
    let offset = 0
    while (offset < input.length) {
      const st = this.state
      if (st.kind === 'closed') {
        return { consumed: input.length, frame: null }
      }
      if (st.kind === 'length') {
        const res = fillFixed(st.buf, st.have, input, offset)
        st.have = res.have
        offset = res.offset
        if (res.done) {
          const view = new DataView(st.buf.buffer, st.buf.byteOffset, 4)
          const bodyLen = view.getUint32(0, true)
          if (bodyLen === 0) {
            this.state = { kind: 'closed' }
            return { consumed: offset, frame: { kind: 'fin' } }
          }
          if (bodyLen < INNER_HEADER_LEN) {
            this.state = { kind: 'closed' }
            throw new WireError('InvalidValue', 'frame shorter than header')
          }
          const payloadLen = bodyLen - INNER_HEADER_LEN
          if (!(payloadLen <= this.maxPayloadLen)) {
            this.state = { kind: 'closed' }
            throw new WireError('FrameTooLarge', `wire frame payload ${payloadLen} bytes exceeds limit`)
          }
          this.state = {
            kind: 'inner',
            payloadLen,
            buf: new Uint8Array(INNER_HEADER_LEN),
            have: 0,
          }
        }
        continue
      }
      if (st.kind === 'inner') {
        const res = fillFixed(st.buf, st.have, input, offset)
        st.have = res.have
        offset = res.offset
        if (res.done) {
          const view = new DataView(st.buf.buffer, st.buf.byteOffset, INNER_HEADER_LEN)
          const header: FrameHeader = {
            streamId: view.getUint32(0, true),
            msgType: view.getUint16(4, true),
            reqId: view.getUint32(6, true),
            payloadLen: st.payloadLen,
          }
          if (header.payloadLen === 0) {
            this.state = { kind: 'length', buf: new Uint8Array(4), have: 0 }
            return { consumed: offset, frame: { kind: 'frame', header, payload: new Uint8Array(0) } }
          }
          this.state = { kind: 'payload', header, buf: null, have: 0 }
        }
        continue
      }
      // payload
      const expected = st.header.payloadLen
      const need = expected - st.have
      const take = Math.min(need, input.length - offset)
      if (st.buf === null && take === expected) {
        // Fast path: full payload arrived in one chunk
        const payload = input.slice(offset, offset + take)
        offset += take
        const header = st.header
        this.state = { kind: 'length', buf: new Uint8Array(4), have: 0 }
        return { consumed: offset, frame: { kind: 'frame', header, payload } }
      }
      const nextHave = st.have + take
      if (st.buf === null) {
        const initialCap = Math.min(expected, Math.max(256, nextHave))
        st.buf = new Uint8Array(initialCap)
      } else if (nextHave > st.buf.length) {
        let nextCap = st.buf.length
        while (nextCap < nextHave) {
          nextCap = Math.min(expected, nextCap * 2)
        }
        const grown = new Uint8Array(nextCap)
        grown.set(st.buf.subarray(0, st.have), 0)
        st.buf = grown
      }
      st.buf.set(input.subarray(offset, offset + take), st.have)
      st.have = nextHave
      offset += take
      if (st.have === expected) {
        const payload = st.buf.length === expected ? st.buf : st.buf.subarray(0, expected)
        const header = st.header
        this.state = { kind: 'length', buf: new Uint8Array(4), have: 0 }
        return { consumed: offset, frame: { kind: 'frame', header, payload } }
      }
    }
    return { consumed: offset, frame: null }
  }

  /** Convenience helper draining all complete frames contained in `chunk`. */
  push(chunk: Uint8Array): DecodedFrame[] {
    const out: DecodedFrame[] = []
    let rest = chunk
    while (rest.length > 0 && !this.closed) {
      const { consumed, frame } = this.step(rest)
      if (frame !== null) out.push(frame)
      if (consumed === 0) break
      rest = rest.subarray(consumed)
    }
    return out
  }
}
