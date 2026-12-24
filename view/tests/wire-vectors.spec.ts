import vm from 'node:vm'
import { describe, expect, it } from 'vitest'
import goldenRaw from '../../node/wire-vectors-v2.json'
import {
  FIN_FRAME,
  FrameDecoder,
  MsgType,
  WireError,
  WireReader,
  WireWriter,
  computeClientProof,
  computeServerProof,
  decodeBrokerMsg,
  decodeClientMsg,
  decodePackedRow,
  encodeBrokerFrame,
  encodeClientFrame,
  encodeFin,
  encodeFrame,
  encodeHeader,
  encodePackedRow,
  verifyServerProof,
} from '../src/index.ts'
import { decodeUtf8Strict, encodeUtf8 } from '../src/wire/codec.ts'
import {
  MAX_BLOB_BYTES,
  MAX_PACKED_ROW_TEXT_BYTES,
  MAX_ROWS_PER_FETCH,
  MAX_SCROLLBACK_LINES,
  MAX_SEARCH_NEEDLE_BYTES,
  MAX_STRING_BYTES,
  MAX_WAIT_STATUSES,
} from '../src/wire/constants.ts'
import { encodeBrokerPayload, encodeClientPayload } from '../src/wire/messages.ts'
import { encodePackedRows } from '../src/wire/types.ts'
import {
  SubFlags,
  decodeImagePlacement,
  decodeMarksKey,
  decodeSubFlags,
  encodeCellSpan,
  encodeCommandOutcome,
  encodeGridSize,
  encodeImagePiece,
  encodeImagePlacement,
  encodeKeyInput,
  encodeLeaseKind,
  encodeMarksKey,
  encodePointerInput,
  encodeRgb24,
  encodeSignalKind,
  encodeSignalScope,
  encodeStatusRecord,
  encodeSubFlags,
  encodeViewModes,
  encodeWaitCondition,
  isValidPackedColor,
} from '../src/wire/types.ts'

interface GoldenFrame {
  readonly name: string
  readonly streamId: number
  readonly msgType: number
  readonly reqId: number
  readonly hex: string
  /** The message Rust encoded, keyed by the TypeScript field names (`crates/apack-broker/tests/wire_vectors_v2/value.rs`). */
  readonly value: unknown
}

interface GoldenFile {
  readonly protocolVersion: number
  readonly finFrameHex: string
  readonly auth: {
    readonly secretHex: string
    readonly clientNonceHex: string
    readonly serverNonceHex: string
    readonly clientHmacHex: string
    readonly serverHmacHex: string
  }
  readonly client: readonly GoldenFrame[]
  readonly broker: readonly GoldenFrame[]
  readonly malformed: ReadonlyArray<{
    readonly name: string
    readonly direction: 'frame' | 'client' | 'broker'
    readonly hex: string
    readonly reason: string
  }>
}

function fromHex(hex: string): Uint8Array {
  if (hex.length % 2 !== 0) throw new Error(`odd hex length: ${hex.length}`)
  const out = new Uint8Array(hex.length / 2)
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function toHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i]!.toString(16).padStart(2, '0')
  }
  return out
}

const golden = goldenRaw as GoldenFile

/**
 * A decoded message in the shape Rust writes each vector's `value`: bytes as lowercase hex, and a
 * `PackedRow` as what it means (each run's text and named fields) rather than its packed words.
 */
function normalize(value: unknown): unknown {
  if (value instanceof Uint8Array) return toHex(value)
  if (Array.isArray(value)) return value.map(normalize)
  if (value === null || typeof value !== 'object') return value
  const obj = value as Record<string, unknown>
  if (obj.runs instanceof Uint32Array && obj.styles instanceof Uint32Array && typeof obj.text === 'string') {
    const text = obj.text
    const runs = obj.runs
    const styles = obj.styles
    const runList = []
    for (let i = 0; i < runs.length; i += 4) {
      const [col, txt, sl, flags] = [runs[i]!, runs[i + 1]!, runs[i + 2]!, runs[i + 3]!]
      const start = txt & 0xffff
      runList.push({
        colStart: col & 0xffff,
        colLen: col >>> 16,
        text: text.slice(start, start + (txt >>> 16)),
        styleIdx: sl & 0xffff,
        linkIdx: sl >>> 16,
        flags,
      })
    }
    const styleList = []
    for (let i = 0; i < styles.length; i += 4) {
      styleList.push({ fg: styles[i]!, bg: styles[i + 1]!, underlineColor: styles[i + 2]!, flags: styles[i + 3]! })
    }
    return {
      line: obj.line,
      flags: obj.flags,
      text,
      runs: runList,
      styles: styleList,
      links: obj.links,
      pieces: normalize(obj.pieces ?? []),
    }
  }
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) out[k] = normalize(v)
  return out
}

const EMPTY_BYTES = new Uint8Array(0)

/** Every `msgType` a decoder knows: those it does not refuse as an unknown tag. */
function knownTypes(decode: (msgType: number, payload: Uint8Array) => unknown, side: string): Set<number> {
  const known = new Set<number>()
  const prevLimit = Error.stackTraceLimit
  Error.stackTraceLimit = 0
  try {
    for (let t = 0; t <= 0xffff; t += 1) {
      try {
        decode(t, EMPTY_BYTES)
        known.add(t)
      } catch (err) {
        if (!(err instanceof WireError && err.kind === 'InvalidTag' && err.message === `invalid ${side} wire tag ${t}`)) {
          known.add(t)
        }
      }
    }
  } finally {
    Error.stackTraceLimit = prevLimit
  }
  return known
}

describe('v2 golden wire vectors (Rust <-> TypeScript parity)', () => {
  it('matches FIN_FRAME and mutual HMAC-SHA256 golden vector byte-for-byte', () => {
    expect(toHex(FIN_FRAME)).toBe(golden.finFrameHex)
    const secret = fromHex(golden.auth.secretHex)
    const clientNonce = fromHex(golden.auth.clientNonceHex)
    const serverNonce = fromHex(golden.auth.serverNonceHex)
    const clientProof = computeClientProof(secret, clientNonce, serverNonce)
    const serverProof = computeServerProof(secret, serverNonce, clientNonce)
    expect(toHex(clientProof)).toBe(golden.auth.clientHmacHex)
    expect(toHex(serverProof)).toBe(golden.auth.serverHmacHex)
    expect(verifyServerProof(secret, serverNonce, clientNonce, serverProof)).toBe(true)
    const tampered = new Uint8Array(serverProof)
    tampered[0] = (tampered[0]! ^ 0x01) & 0xff
    expect(verifyServerProof(secret, serverNonce, clientNonce, tampered)).toBe(false)
  })

  it('decodes and re-encodes every ClientMsg golden vector byte-for-byte', () => {
    expect(golden.client.length).toBeGreaterThanOrEqual(40)
    for (const vec of golden.client) {
      const wire = fromHex(vec.hex)
      const decoder = new FrameDecoder()
      const frames = decoder.push(wire)
      expect(frames.length, vec.name).toBe(1)
      const f = frames[0]!
      expect(f.kind, vec.name).toBe('frame')
      if (f.kind !== 'frame') continue
      expect(f.header.streamId, vec.name).toBe(vec.streamId)
      expect(f.header.reqId, vec.name).toBe(vec.reqId)
      expect(f.header.msgType, vec.name).toBe(vec.msgType)

      const decoded = decodeClientMsg(f.header.msgType, f.payload)
      const reencoded = encodeClientFrame(vec.streamId, vec.reqId, decoded)
      expect(toHex(reencoded), `round-trip mismatch for ${vec.name}`).toBe(vec.hex)
    }
  })

  it('decodes and re-encodes every BrokerMsg golden vector byte-for-byte', () => {
    expect(golden.broker.length).toBeGreaterThanOrEqual(35)
    for (const vec of golden.broker) {
      const wire = fromHex(vec.hex)
      const decoder = new FrameDecoder()
      const frames = decoder.push(wire)
      expect(frames.length, vec.name).toBe(1)
      const f = frames[0]!
      expect(f.kind, vec.name).toBe('frame')
      if (f.kind !== 'frame') continue
      expect(f.header.streamId, vec.name).toBe(vec.streamId)
      expect(f.header.reqId, vec.name).toBe(vec.reqId)
      expect(f.header.msgType, vec.name).toBe(vec.msgType)

      const decoded = decodeBrokerMsg(f.header.msgType, f.payload)
      const reencoded = encodeBrokerFrame(vec.streamId, vec.reqId, decoded)
      expect(toHex(reencoded), `round-trip mismatch for ${vec.name}`).toBe(vec.hex)
    }
  })

  // With the byte round-trips above, this also holds the encoders to Rust: the object they re-encode
  // to the same bytes is the one Rust encoded, field by field.
  it('decodes every vector to the value Rust encoded, field by field', () => {
    for (const vec of golden.client) {
      const [f] = new FrameDecoder().push(fromHex(vec.hex))
      if (f?.kind !== 'frame') throw new Error(vec.name)
      expect(normalize(decodeClientMsg(f.header.msgType, f.payload)), vec.name).toStrictEqual(vec.value)
    }
    for (const vec of golden.broker) {
      const [f] = new FrameDecoder().push(fromHex(vec.hex))
      if (f?.kind !== 'frame') throw new Error(vec.name)
      expect(normalize(decodeBrokerMsg(f.header.msgType, f.payload)), vec.name).toStrictEqual(vec.value)
    }
  })

  it('covers every message type, and the decoders know no others', () => {
    const clientTypes = new Set(golden.client.map((v) => v.msgType))
    const brokerTypes = new Set(golden.broker.map((v) => v.msgType))
    expect(new Set([...clientTypes, ...brokerTypes])).toEqual(new Set(Object.values(MsgType)))
    expect(knownTypes(decodeClientMsg, 'ClientMsg')).toEqual(clientTypes)
    expect(knownTypes(decodeBrokerMsg, 'BrokerMsg')).toEqual(brokerTypes)
  }, 15_000)

  it('rejects every malformed frame/payload vector with WireError', () => {
    expect(golden.malformed.length).toBeGreaterThanOrEqual(10)
    for (const vec of golden.malformed) {
      const bytes = fromHex(vec.hex)
      if (vec.direction === 'frame') {
        expect(() => {
          const dec = new FrameDecoder()
          dec.push(bytes)
        }, vec.name).toThrow(WireError)
      } else {
        expect(() => {
          const dec = new FrameDecoder()
          const frames = dec.push(bytes)
          for (const f of frames) {
            if (f.kind !== 'frame') continue
            if (vec.direction === 'client') decodeClientMsg(f.header.msgType, f.payload)
            else decodeBrokerMsg(f.header.msgType, f.payload)
          }
        }, vec.name).toThrow(WireError)
      }
    }
  })

  it('is chunk-boundary invariant across 1-byte and pseudo-random multi-chunk splits', () => {
    const chunks: Uint8Array[] = []
    for (const v of golden.client) chunks.push(fromHex(v.hex))
    for (const v of golden.broker) chunks.push(fromHex(v.hex))
    chunks.push(FIN_FRAME)

    const totalLen = chunks.reduce((acc, c) => acc + c.length, 0)
    const stream = new Uint8Array(totalLen)
    let off = 0
    for (const c of chunks) {
      stream.set(c, off)
      off += c.length
    }

    // 1. 1-byte split
    const oneByte = new FrameDecoder()
    const gotOneByte = []
    for (let i = 0; i < stream.length; i += 1) {
      gotOneByte.push(...oneByte.push(stream.subarray(i, i + 1)))
    }
    expect(gotOneByte.length).toBe(golden.client.length + golden.broker.length + 1)
    expect(gotOneByte.at(-1)?.kind).toBe('fin')

    // 2. Deterministic pseudo-random chunk sizes (1..73 bytes)
    let seed = 0x1234_5678
    const rand = () => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0
      return 1 + (seed % 73)
    }
    const randDec = new FrameDecoder()
    const gotRand = []
    for (let pos = 0; pos < stream.length; ) {
      const step = Math.min(rand(), stream.length - pos)
      gotRand.push(...randDec.push(stream.subarray(pos, pos + step)))
      pos += step
    }
    expect(gotRand.length).toBe(gotOneByte.length)
    for (let i = 0; i < gotOneByte.length; i += 1) {
      const a = gotOneByte[i]!
      const b = gotRand[i]!
      expect(b.kind).toBe(a.kind)
      if (a.kind === 'frame' && b.kind === 'frame') {
        expect(b.header).toEqual(a.header)
        expect(toHex(b.payload)).toBe(toHex(a.payload))
      }
    }
  })

  it('enforces generated wire invariants: SubFlags, GridSize, MarksKey, PackedRow u16, and fail-fast headers', () => {
    const expectWireErr = (fn: () => void, kind: WireError['kind']) => {
      let caught: unknown
      try {
        fn()
      } catch (e) {
        caught = e
      }
      expect(caught).toBeInstanceOf(WireError)
      expect((caught as WireError).kind).toBe(kind)
    }

    // 1. SubFlags rejects BACKPRESSURE_PTY without RAW_OUTPUT on both encode and decode, and rejects floats.
    const wSub = new WireWriter()
    expectWireErr(() => encodeSubFlags(wSub, SubFlags.BACKPRESSURE_PTY), 'InvalidValue')
    expectWireErr(() => encodeSubFlags(wSub, 1.5), 'InvalidValue')
    expect(wSub.length).toBe(0)
    expectWireErr(() => decodeSubFlags(new WireReader(new Uint8Array([SubFlags.BACKPRESSURE_PTY]))), 'InvalidValue')
    encodeSubFlags(wSub, SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY)
    expect(decodeSubFlags(new WireReader(wSub.toBytes()))).toBe(SubFlags.RAW_OUTPUT | SubFlags.BACKPRESSURE_PTY)

    // 2. encodeGridSize validates integer + bounds BEFORE mutating WireWriter.
    const wGrid = new WireWriter()
    expectWireErr(() => encodeGridSize(wGrid, { cols: 80, rows: 0 }), 'InvalidValue')
    expectWireErr(() => encodeGridSize(wGrid, { cols: 80.5, rows: 24 }), 'InvalidValue')
    expect(wGrid.length).toBe(0)

    // 3. encodeLeaseKind brokerGrace validates resumeToken length & non-zero BEFORE writing tag/graceMs.
    const wLease = new WireWriter()
    expectWireErr(
      () => encodeLeaseKind(wLease, { kind: 'brokerGrace', graceMs: 1000, resumeToken: new Uint8Array(4) }),
      'InvalidValue',
    )
    expect(wLease.length).toBe(0)
    expectWireErr(
      () => encodeLeaseKind(wLease, { kind: 'brokerGrace', graceMs: 1000, resumeToken: new Uint8Array(32) }),
      'InvalidValue',
    )
    expect(wLease.length).toBe(0)

    // 4. decodeMarksKey throws InvalidValue (not InvalidUtf8) on non-UTF-8 bytes, matching Rust.
    const badUtf8 = new Uint8Array(32).fill(0xff)
    expectWireErr(() => decodeMarksKey(new WireReader(badUtf8)), 'InvalidValue')

    // 5. PackedRow MAX_PACKED_ROW_TEXT_BYTES exact pass (65_535) and reject (65_536) on both encode & decode,
    //    plus empty non-zero links rejection.
    const exactText = 'a'.repeat(MAX_PACKED_ROW_TEXT_BYTES)
    const exactRuns = new Uint32Array([0 | (1 << 16), (MAX_PACKED_ROW_TEXT_BYTES - 1) | (1 << 16), 0, 0])
    const exactW = new WireWriter()
    encodePackedRow(exactW, {
      line: 0,
      flags: 0,
      text: exactText,
      runs: exactRuns,
      styles: new Uint32Array(0),
      links: [],
    })
    const exactDecoded = decodePackedRow(new WireReader(exactW.toBytes()))
    expect(exactDecoded.text.length).toBe(MAX_PACKED_ROW_TEXT_BYTES)
    expect(exactDecoded.runs[1]).toBe((MAX_PACKED_ROW_TEXT_BYTES - 1) | (1 << 16))

    const overRow = new WireWriter()
    overRow.varU64(0) // line
    overRow.u8(0) // flags
    overRow.bytes(new Uint8Array(MAX_PACKED_ROW_TEXT_BYTES + 1).fill(0x61))
    expectWireErr(() => decodePackedRow(new WireReader(overRow.toBytes())), 'LimitExceeded')
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 0,
          flags: 0,
          text: 'a'.repeat(MAX_PACKED_ROW_TEXT_BYTES + 1),
          runs: new Uint32Array(0),
          styles: new Uint32Array(0),
          links: [],
        }),
      'LimitExceeded',
    )
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 0,
          flags: 0,
          text: '',
          runs: new Uint32Array(0),
          styles: new Uint32Array(0),
          links: ['', 'https://ok.test', ''],
        }),
      'InvalidValue',
    )

    // 6. Fail-fast header validation throws InvalidValue even on truncated trailing payloads.
    const badFrame = new WireWriter()
    badFrame.varU64(1) // seq
    badFrame.varU64(1) // epoch
    badFrame.u16(80)
    badFrame.u16(24)
    badFrame.varU64(10) // firstActiveLine
    badFrame.varU64(11) // scrollbackLines > firstActiveLine (truncated immediately after!)
    expectWireErr(() => decodeBrokerMsg(MsgType.FRAME, badFrame.toBytes()), 'InvalidValue')

    const badAttached = new WireWriter()
    badAttached.varU64(1) // session
    badAttached.u32(1) // streamId
    badAttached.u16(80)
    badAttached.u16(24)
    badAttached.varU64(1) // epoch
    badAttached.varU64(5) // firstActiveLine
    badAttached.varU64(6) // scrollbackLines > firstActiveLine (truncated before foreground!)
    expectWireErr(() => decodeBrokerMsg(MsgType.ATTACHED, badAttached.toBytes()), 'InvalidValue')

    const badDelta = new WireWriter()
    badDelta.varU64(1) // epoch
    badDelta.varU64(10) // fromLine
    badDelta.varU64(9) // toLine < fromLine (truncated before added!)
    expectWireErr(() => decodeBrokerMsg(MsgType.SEARCH_DELTA, badDelta.toBytes()), 'InvalidValue')
  })

  it('validates encodeHeader ranges, bytesBounded clamp, varU64 safe integer boundary, and symmetric TS encoders', () => {
    const expectWireErr = (fn: () => void, kind: WireError['kind']) => {
      let caught: unknown
      try {
        fn()
      } catch (e) {
        caught = e
      }
      expect(caught).toBeInstanceOf(WireError)
      expect((caught as WireError).kind).toBe(kind)
    }

    // 1. encodeHeader rejects out-of-range / non-integer streamId, msgType, reqId.
    expectWireErr(() => encodeHeader(-1, MsgType.OK, 0, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(0x1_0000_0000, MsgType.OK, 0, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(1.5, MsgType.OK, 0, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, -1, 0, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, 0x1_0000, 0, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, MsgType.OK, -1, 0), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, MsgType.OK, 0x1_0000_0000, 0), 'InvalidValue')

    // 2. WireReader.bytesBounded clamps maxLen > MAX_BLOB_BYTES to MAX_BLOB_BYTES.
    const overBlob = new WireWriter()
    overBlob.varU32(MAX_BLOB_BYTES + 1)
    expectWireErr(
      () => new WireReader(overBlob.toBytes()).bytesBounded(MAX_BLOB_BYTES + 1024, 'oversized'),
      'LimitExceeded',
    )

    // 3. varU64 exact MAX_WIRE_U64 boundary pass + MAX_WIRE_U64 + 1 reject (both number & bigint).
    const wSafe = new WireWriter()
    wSafe.varU64(Number.MAX_SAFE_INTEGER)
    expect(new WireReader(wSafe.toBytes()).varU64()).toBe(Number.MAX_SAFE_INTEGER)
    const wSafeBig = new WireWriter()
    wSafeBig.varU64(BigInt(Number.MAX_SAFE_INTEGER))
    expect(new WireReader(wSafeBig.toBytes()).varU64()).toBe(Number.MAX_SAFE_INTEGER)
    expectWireErr(() => new WireWriter().varU64(Number.MAX_SAFE_INTEGER + 1), 'InvalidValue')
    expectWireErr(() => new WireWriter().varU64(BigInt(Number.MAX_SAFE_INTEGER) + 1n), 'InvalidValue')
    // Raw LEB128 encoding of 2^53 = Number.MAX_SAFE_INTEGER + 1 (7 continuation 0x80 bytes + 0x10).
    const rawOverSafe = new Uint8Array([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x10])
    expect(new WireReader(rawOverSafe).varU64Big()).toBe(BigInt(Number.MAX_SAFE_INTEGER) + 1n)
    expectWireErr(() => new WireReader(rawOverSafe).varU64(), 'LimitExceeded')

    // 4. Symmetric TS encoder validation matches Rust decode constraints without partial writes.
    const blob = new Uint8Array(32).fill(0x42)

    const wWait = new WireWriter()
    expectWireErr(() => encodeWaitCondition(wWait, { kind: 'status', states: [] }), 'InvalidValue')
    expectWireErr(
      () =>
        encodeWaitCondition(wWait, {
          kind: 'status',
          states: Array.from({ length: MAX_WAIT_STATUSES + 1 }, () => 'idle' as const),
        }),
      'LimitExceeded',
    )
    expect(wWait.length).toBe(0)

    const wSpan = new WireWriter()
    expectWireErr(
      () => encodeCellSpan(wSpan, { start: { line: 5, col: 2 }, end: { line: 4, col: 9 } }),
      'InvalidValue',
    )
    expect(wSpan.length).toBe(0)

    const wKey = new WireWriter()
    expectWireErr(
      () =>
        encodeKeyInput(wKey, {
          code: 'KeyA',
          action: 'press',
          modifiers: 0xff,
          text: 'a',
          unshiftedCodepoint: 97,
          composed: false,
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodeKeyInput(wKey, {
          code: 'KeyA',
          action: 'press',
          modifiers: 0,
          text: '',
          unshiftedCodepoint: 0xd800,
          composed: false,
        }),
      'InvalidValue',
    )
    expect(wKey.length).toBe(0)

    const wPtr = new WireWriter()
    expectWireErr(
      () =>
        encodePointerInput(wPtr, {
          action: 'press',
          button: 99,
          modifiers: 0,
          xPx: 0,
          yPx: 0,
          cellPx: { width: 8, height: 16 },
        }),
      'InvalidValue',
    )
    expect(wPtr.length).toBe(0)

    const wPiece = new WireWriter()
    expectWireErr(
      () => encodeImagePiece(wPiece, { blob, colStart: 0, colLen: 0, srcRect: [0, 0, 1, 1], dstPx: [1, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePiece(wPiece, { blob, colStart: 0, colLen: 1, srcRect: [0, 0, 0, 1], dstPx: [1, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePiece(wPiece, { blob, colStart: 0, colLen: 1, srcRect: [0, 0, 1, 1], dstPx: [0, 1] }),
      'InvalidValue',
    )
    expect(wPiece.length).toBe(0)

    const validPlacement = {
      blob,
      line: 3,
      col: -1,
      sourceRect: [2, 4, 30, 20] as const,
      cellOffset: [1, 3] as const,
      pixelSize: [60, 40] as const,
      cellSpan: [4, 2] as const,
      zIndex: -2,
    }
    const wPlace = new WireWriter()
    encodeImagePlacement(wPlace, validPlacement)
    expect(decodeImagePlacement(new WireReader(wPlace.toBytes()))).toEqual(validPlacement)

    const wBadPlace = new WireWriter()
    expectWireErr(
      () => encodeImagePlacement(wBadPlace, { ...validPlacement, sourceRect: [0, 0, 0, 10] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wBadPlace, { ...validPlacement, sourceRect: [0xffff_ffff, 0, 1, 10] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wBadPlace, { ...validPlacement, pixelSize: [0, 40] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wBadPlace, { ...validPlacement, cellSpan: [4, 0] }),
      'InvalidValue',
    )
    expect(wBadPlace.length).toBe(0)

    const wStatus = new WireWriter()
    expectWireErr(
      () =>
        encodeStatusRecord(wStatus, {
          id: 'agent',
          state: 'working',
          kind: 'permission',
          progress: null,
          app: null,
          title: null,
          message: null,
          changed: 1,
          sinceMs: 1,
          confirmed: 'unknown',
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodeStatusRecord(wStatus, {
          id: 'agent',
          state: 'working',
          kind: null,
          progress: 101,
          app: null,
          title: null,
          message: null,
          changed: 1,
          sinceMs: 1,
          confirmed: 'unknown',
        }),
      'InvalidValue',
    )
    expect(wStatus.length).toBe(0)

    expectWireErr(
      () => encodeClientPayload({ kind: 'fetchRows', epoch: 1, fromLine: 0, count: 0 }),
      'LimitExceeded',
    )
    expectWireErr(
      () => encodeClientPayload({ kind: 'fetchRows', epoch: 1, fromLine: 0, count: -1 }),
      'LimitExceeded',
    )
    expectWireErr(
      () => encodeClientPayload({ kind: 'fetchRows', epoch: 1, fromLine: 0, count: MAX_ROWS_PER_FETCH + 1 }),
      'LimitExceeded',
    )
    expectWireErr(
      () => encodeClientPayload({ kind: 'getImageBlob', blob, offset: 0, maxBytes: 0 }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeClientPayload({ kind: 'getImageBlob', blob, offset: 0, maxBytes: -1 }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeBrokerPayload({ kind: 'progress', state: 'indeterminate', percent: 50 }),
      'InvalidValue',
    )

    // 5. Additional adversarial checks: atomic rollback, surrogate-pair split, rgb24/color validation,
    //    NaN maxLen fail-closed, WireWriter.str/bytes caps, remaining ImagePlacement axes & broker encoders.
    expectWireErr(() => encodeHeader(0, MsgType.OK, 0, -1), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, MsgType.OK, 0, Number.NaN), 'InvalidValue')
    expectWireErr(() => encodeHeader(0, MsgType.OK, 0, MAX_BLOB_BYTES + 1), 'FrameTooLarge')

    expectWireErr(() => new WireReader(new Uint8Array([0])).bytesBounded(Number.NaN, 'nan'), 'InvalidValue')
    expectWireErr(() => new WireWriter().strBounded('a', Number.NaN, 'nan'), 'InvalidValue')
    expectWireErr(() => new WireWriter().str('a'.repeat(MAX_STRING_BYTES + 1)), 'LimitExceeded')
    expectWireErr(() => new WireWriter().bytes(new Uint8Array(MAX_BLOB_BYTES + 1)), 'LimitExceeded')

    const wRgb = new WireWriter()
    expectWireErr(() => encodeRgb24(wRgb, Number.NaN), 'InvalidValue')
    expectWireErr(() => encodeRgb24(wRgb, -1), 'InvalidValue')
    expectWireErr(() => encodeRgb24(wRgb, 1.5), 'InvalidValue')
    expectWireErr(() => encodeRgb24(wRgb, 0x01_00_00_00), 'InvalidValue')
    expect(wRgb.length).toBe(0)
    expect(isValidPackedColor(Number.NaN)).toBe(false)
    expect(isValidPackedColor(1.5)).toBe(false)
    expect(isValidPackedColor(0x1_0000_0001)).toBe(false)

    // Atomic rollback on tagged unions, structs, and PackedRow mid-encode errors.
    const wAtom = new WireWriter()
    expectWireErr(
      () => encodeWaitCondition(wAtom, { kind: 'text', needle: 'a'.repeat(MAX_SEARCH_NEEDLE_BYTES + 1) }),
      'LimitExceeded',
    )
    expectWireErr(() => encodeLeaseKind(wAtom, { kind: 'session', session: 0 }), 'InvalidValue')
    expectWireErr(() => encodeSignalScope(wAtom, { kind: 'pid', pid: 0 }), 'InvalidValue')
    expectWireErr(
      () => encodeCellSpan(wAtom, { start: { line: 0, col: 0 }, end: { line: Number.NaN, col: 0 } }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePiece(wAtom, { blob, colStart: 10, colLen: -5, srcRect: [0, 0, 1, 1], dstPx: [1, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePiece(wAtom, { blob, colStart: 0, colLen: 1, srcRect: [-1, 0, 0x1_0000_0000, 1], dstPx: [1, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePiece(wAtom, { blob, colStart: 0, colLen: 1, srcRect: [0, 0, 1, 1], dstPx: [-1, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, sourceRect: [0, 0, 10, 0] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, sourceRect: [0, 0xffff_ffff, 10, 1] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, sourceRect: [-1, 0, 10, 10] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, pixelSize: [10, 0] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, pixelSize: [-1, 10] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, cellSpan: [0, 2] }),
      'InvalidValue',
    )
    expectWireErr(
      () => encodeImagePlacement(wAtom, { ...validPlacement, zIndex: Number.NaN }),
      'InvalidValue',
    )
    // PackedRow surrogate-pair split ("🚀" has UTF-16 length 2) + invalid run/style atomic rollback.
    expectWireErr(
      () =>
        encodePackedRow(wAtom, {
          line: 0,
          flags: 0,
          text: '🚀',
          runs: new Uint32Array([0 | (2 << 16), 0 | (1 << 16), 0, 1]),
          styles: new Uint32Array(0),
          links: [],
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodePackedRow(wAtom, {
          line: 0,
          flags: 0,
          text: '🚀',
          runs: new Uint32Array([0 | (2 << 16), 1 | (1 << 16), 0, 1]),
          styles: new Uint32Array(0),
          links: [],
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodePackedRow(wAtom, {
          line: 0,
          flags: 0,
          text: 'hi',
          runs: new Uint32Array([0 | (2 << 16), 0 | (2 << 16), 0, 0]),
          styles: new Uint32Array([1, 0, 0, 0]), // styles[0] not default
          links: [],
        }),
      'InvalidValue',
    )
    expect(wAtom.length).toBe(0)

    // Broker message encode invariants (FrameUpdate, Attached, SearchDelta, ImageBlobChunk).
    expectWireErr(
      () =>
        encodeBrokerPayload({
          kind: 'frame',
          frame: {
            seq: 1,
            epoch: 1,
            size: { cols: 80, rows: 24 },
            firstActiveLine: 5,
            scrollbackLines: 6,
            scrollDelta: 0,
            cursor: { col: 0, row: 0, shape: 'block', blinking: false, hidden: false },
            modes: { altScreen: false, mouse: false, reverseVideo: false, bracketedPaste: false },
            palette: null,
            rows: [],
            imagesGen: 0,
            fullSync: true,
          },
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodeBrokerPayload({
          kind: 'attached',
          session: 1,
          streamId: 1,
          size: { cols: 80, rows: 24 },
          epoch: 1,
          firstActiveLine: 5,
          scrollbackLines: 6,
          foreground: null,
          statuses: [],
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodeBrokerPayload({
          kind: 'searchDelta',
          epoch: 1,
          fromLine: 10,
          toLine: 5,
          added: [],
          truncated: false,
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodeBrokerPayload({
          kind: 'imageBlobChunk',
          blob,
          encoding: 'png',
          totalBytes: 4,
          offset: 2,
          data: new Uint8Array([1, 2, 3]),
        }),
      'InvalidValue',
    )

    // SpawnSpec.scrollbackLimit enforces 0..=MAX_SCROLLBACK_LINES on both encode and decode.
    const spawnBase = (scrollbackLimit: number) => ({
      kind: 'spawn' as const,
      spec: {
        argv: [],
        cwd: null,
        env: [],
        size: { cols: 80, rows: 24 },
        cellPx: { width: 0, height: 0 },
        scrollbackLimit,
        marksKey: null,
        resizePolicy: 'explicitOverride' as const,
        recordDir: null,
        restoreFrom: null,
        imageFiles: false,
        kept: false,
      },
    })
    const okSpawn = encodeClientPayload(spawnBase(MAX_SCROLLBACK_LINES))
    const decodedSpawn = decodeClientMsg(okSpawn.msgType, okSpawn.payload)
    expect(decodedSpawn.kind).toBe('spawn')
    if (decodedSpawn.kind === 'spawn') expect(decodedSpawn.spec.scrollbackLimit).toBe(MAX_SCROLLBACK_LINES)
    expectWireErr(() => encodeClientPayload(spawnBase(MAX_SCROLLBACK_LINES + 1)), 'LimitExceeded')
    expectWireErr(() => encodeClientPayload(spawnBase(-1)), 'LimitExceeded')
    expectWireErr(() => encodeClientPayload(spawnBase(Number.NaN)), 'LimitExceeded')
    expectWireErr(() => encodeClientPayload(spawnBase(1.5)), 'LimitExceeded')
    // Decode-side boundary rejection on a raw wire payload with scrollbackLimit = MAX_SCROLLBACK_LINES + 1.
    const rawSpawnOver = new WireWriter()
    rawSpawnOver.varU32(0) // argv
    rawSpawnOver.bool(false) // cwd
    rawSpawnOver.varU32(0) // env
    rawSpawnOver.u16(80) // size.cols
    rawSpawnOver.u16(24) // size.rows
    rawSpawnOver.u16(0) // cellPx.width
    rawSpawnOver.u16(0) // cellPx.height
    rawSpawnOver.varU32(MAX_SCROLLBACK_LINES + 1) // scrollbackLimit (over limit)
    expectWireErr(() => decodeClientMsg(MsgType.SPAWN, rawSpawnOver.toBytes()), 'LimitExceeded')
  })

  it('preserves leading UTF-8 BOM (U+FEFF) in strings and PackedRow without stripping', () => {
    const bomStr = '\uFEFFhello'
    const w = new WireWriter()
    w.str(bomStr)
    const r = new WireReader(w.toBytes())
    expect(r.str()).toBe(bomStr)
    expect(r.remaining).toBe(0)

    // PackedRow starting with U+FEFF must preserve exact text and run byte/code-unit slices
    const rowText = '\uFEFFhi'
    const wRow = new WireWriter()
    encodePackedRow(wRow, {
      line: 7,
      flags: 0,
      text: rowText,
      // PackedRow runs in JS store UTF-16 code-unit offsets/lengths (`\uFEFF` is 1 code unit, 'hi' is 2)
      // while wire encoding converts them to UTF-8 byte offsets (3 bytes + 2 bytes = 5 bytes).
      runs: new Uint32Array([
        0 | (1 << 16),
        0 | (1 << 16),
        0,
        0,
        1 | (2 << 16),
        1 | (2 << 16),
        0,
        0,
      ]),
      styles: new Uint32Array([0, 0, 0, 0]),
      links: [],
    })
    const decodedRow = decodePackedRow(new WireReader(wRow.toBytes()))
    expect(decodedRow.line).toBe(7)
    expect(decodedRow.text).toBe(rowText)
    expect(decodedRow.text.charCodeAt(0)).toBe(0xfeff)
    expect(decodedRow.runs[1]).toBe(0 | (1 << 16))
    expect(decodedRow.runs[5]).toBe(1 | (2 << 16))
  })

  it('verifies decoded field values on representative ClientMsg and BrokerMsg golden vectors', () => {
    const decodeGoldenClient = (name: string) => {
      const vec = golden.client.find((v) => v.name === name)
      expect(vec, `missing client vector ${name}`).toBeDefined()
      const frames = new FrameDecoder().push(fromHex(vec!.hex))
      expect(frames).toHaveLength(1)
      const f = frames[0]!
      if (f.kind !== 'frame') throw new Error('expected frame')
      return decodeClientMsg(f.header.msgType, f.payload)
    }
    const decodeGoldenBroker = (name: string) => {
      const vec = golden.broker.find((v) => v.name === name)
      expect(vec, `missing broker vector ${name}`).toBeDefined()
      const frames = new FrameDecoder().push(fromHex(vec!.hex))
      expect(frames).toHaveLength(1)
      const f = frames[0]!
      if (f.kind !== 'frame') throw new Error('expected frame')
      return decodeBrokerMsg(f.header.msgType, f.payload)
    }

    const hello = decodeGoldenClient('hello')
    expect(hello.kind).toBe('hello')
    if (hello.kind === 'hello') {
      expect(hello.protocolVersion).toBe(golden.protocolVersion)
      expect(hello.clientName).toBe('terminal-view-v2')
      expect(hello.clientNonce[0]).toBe(0x11)
      expect(hello.clientNonce).toHaveLength(32)
    }

    const spawn = decodeGoldenClient('spawn')
    expect(spawn.kind).toBe('spawn')
    if (spawn.kind === 'spawn') {
      expect(spawn.spec.argv).toEqual(['/bin/sh', '-i'])
      expect(spawn.spec.cwd).toBe('/tmp')
      expect(spawn.spec.env).toEqual([['TERM', 'xterm-256color']])
      expect(spawn.spec.size).toEqual({ cols: 120, rows: 40 })
      expect(spawn.spec.cellPx).toEqual({ width: 9, height: 18 })
      expect(spawn.spec.scrollbackLimit).toBe(10_000)
      expect(spawn.spec.resizePolicy).toBe('minFit')
      expect(spawn.spec.recordDir).toBe('/tmp/rec')
      expect(spawn.spec.kept).toBe(true)
    }

    const sig = decodeGoldenClient('signal_pid')
    expect(sig).toEqual({
      kind: 'signal',
      session: 7,
      signal: 'term',
      scope: { kind: 'pid', pid: 4242 },
    })

    const helloOk = decodeGoldenBroker('hello_ok')
    expect(helloOk.kind).toBe('helloOk')
    if (helloOk.kind === 'helloOk') {
      expect(helloOk.protocolVersion).toBe(golden.protocolVersion)
      expect(helloOk.authRequired).toBe(true)
      expect(helloOk.capabilities).toBe(0x07)
      expect(helloOk.serverNonce[0]).toBe(0x44)
    }

    const errMsg = decodeGoldenBroker('error')
    expect(errMsg).toEqual({ kind: 'error', code: 'staleEpoch', message: 'epoch changed' })

    const metrics = decodeGoldenBroker('metrics_reply')
    expect(metrics.kind).toBe('metricsReply')
    if (metrics.kind === 'metricsReply') {
      expect(metrics.metrics).toEqual({
        liveSessions: 2,
        rewoundSessions: 1,
        connections: 3,
        activeTimers: 5,
        scrollbackBytes: 1_048_576,
        imageStoreBytes: 524_288,
        totalPtyBytes: 9_999_999,
        totalThrottledUs: 12_345,
      })
    }

    const attached = decodeGoldenBroker('attached')
    expect(attached.kind).toBe('attached')
    if (attached.kind === 'attached') {
      expect(attached.session).toBe(7)
      expect(attached.streamId).toBe(3)
      expect(attached.epoch).toBe(4)
      expect(attached.firstActiveLine).toBe(100)
      expect(attached.scrollbackLines).toBe(80)
      expect(attached.foreground).toEqual({ pid: 4243, name: 'zsh' })
      expect(attached.statuses).toHaveLength(1)
      expect(attached.statuses[0]!.state).toBe('working')
      expect(attached.statuses[0]!.app).toBe('codex')
      expect(attached.statuses[0]!.confirmed).toBe('matched')
    }

    const frameMsg = decodeGoldenBroker('frame')
    expect(frameMsg.kind).toBe('frame')
    if (frameMsg.kind === 'frame') {
      expect(frameMsg.frame.seq).toBe(15)
      expect(frameMsg.frame.epoch).toBe(4)
      expect(frameMsg.frame.size).toEqual({ cols: 80, rows: 24 })
      expect(frameMsg.frame.firstActiveLine).toBe(42)
      expect(frameMsg.frame.scrollbackLines).toBe(30)
      expect(frameMsg.frame.scrollDelta).toBe(2)
      expect(frameMsg.frame.cursor).toEqual({ col: 7, row: 0, shape: 'block', blinking: true, hidden: false })
      expect(frameMsg.frame.modes).toEqual({ altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: true })
      expect(frameMsg.frame.imagesGen).toBe(9)
      expect(frameMsg.frame.fullSync).toBe(true)
      expect(frameMsg.frame.rows).toHaveLength(1)
      const row0 = frameMsg.frame.rows[0]!
      expect(row0.line).toBe(42)
      expect(row0.text).toBe('Hi 世界🚀')
      expect(row0.links).toEqual(['', 'https://example.com/docs'])
      expect(row0.pieces).toHaveLength(1)
      expect(row0.pieces![0]!.colStart).toBe(10)
      expect(row0.pieces![0]!.colLen).toBe(4)
      expect(row0.pieces![0]!.srcRect).toEqual([0, 16, 64, 32])
      expect(row0.pieces![0]!.dstPx).toEqual([32, 16])
    }
  })

  it('hardens WireWriter(NaN), WireReader.take/vecBounded(NaN/non-integer), and encodePackedRows atomicity', () => {
    const expectWireErr = (fn: () => void, kind: WireError['kind']) => {
      try {
        fn()
      } catch (err) {
        expect(err).toBeInstanceOf(WireError)
        expect((err as WireError).kind).toBe(kind)
        return
      }
      throw new Error(`expected WireError(${kind})`)
    }

    // 1. WireWriter(NaN / Infinity / negative) must initialize safely and grow without looping.
    for (const cap of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -10, 0, 3.7]) {
      const w = new WireWriter(cap)
      w.u32(0x12345678)
      expect(w.length).toBe(4)
      expect(new WireReader(w.toBytes()).u32()).toBe(0x12345678)
    }

    // 2. WireReader.take rejects NaN, Infinity, negative, and fractional lengths without corrupting offset.
    for (const badLen of [Number.NaN, Number.POSITIVE_INFINITY, -1, 1.5]) {
      const r = new WireReader(new Uint8Array([1, 2, 3]))
      expectWireErr(() => r.take(badLen), 'InvalidValue')
      expect(r.remaining).toBe(3)
      expect(r.u8()).toBe(1)
    }

    // 3. WireReader.vecBounded rejects NaN, Infinity, and negative caps instead of failing open.
    for (const badMax of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1]) {
      const r = new WireReader(new Uint8Array([2, 10, 20]))
      expectWireErr(() => r.vecBounded(badMax, 'bad-cap', (rd) => rd.u8()), 'InvalidValue')
      expect(r.remaining).toBe(3)
    }

    // 4. encodePackedRows is atomic on mid-array validation errors.
    const validRow = {
      line: 1,
      flags: 0,
      text: 'ok',
      runs: new Uint32Array(0),
      styles: new Uint32Array(0),
      links: [],
    }
    const invalidRow = {
      line: 2,
      flags: 0xff, // invalid PackedRow flag bits
      text: 'bad',
      runs: new Uint32Array(0),
      styles: new Uint32Array(0),
      links: [],
    }
    const w = new WireWriter()
    w.u8(0xaa)
    expect(w.length).toBe(1)
    expectWireErr(() => encodePackedRows(w, [validRow, invalidRow]), 'InvalidValue')
    expect(w.length).toBe(1)
    expect(w.toBytes()).toEqual(new Uint8Array([0xaa]))

    // 5. Audit-15: WireWriter.opt() and WireWriter.slice() are atomic on inner encoder error.
    const wOpt = new WireWriter()
    wOpt.u8(0xaa)
    expectWireErr(() => wOpt.opt(300, (wr, n) => wr.u8(n)), 'InvalidValue')
    expect(wOpt.length).toBe(1)
    expect(wOpt.toBytes()).toEqual(new Uint8Array([0xaa]))

    const wSlice = new WireWriter()
    wSlice.u8(0xaa)
    expectWireErr(() => wSlice.slice([1, 2, 300], (wr, n) => wr.u8(n)), 'InvalidValue')
    expect(wSlice.length).toBe(1)
    expect(wSlice.toBytes()).toEqual(new Uint8Array([0xaa]))

    // 6. Audit-16: fail-closed runtime validation at WireWriter boundary, sparse links, unknown union/msg kinds, and immutable encodeFin().
    const wStr = new WireWriter()
    expectWireErr(() => wStr.str(undefined as unknown as string), 'InvalidValue')
    expectWireErr(() => wStr.bytes(undefined as unknown as Uint8Array), 'InvalidValue')
    expect(wStr.length).toBe(0)

    const sparseLinks: string[] = ['', ,] as unknown as string[]
    const wSparse = new WireWriter()
    expectWireErr(
      () =>
        encodePackedRow(wSparse, {
          line: 1,
          flags: 0,
          text: 'hi',
          runs: new Uint32Array(0),
          styles: new Uint32Array(0),
          links: sparseLinks,
        }),
      'InvalidValue',
    )
    expect(wSparse.length).toBe(0)

    const wUnion = new WireWriter()
    wUnion.u8(0x55)
    expectWireErr(() => encodeSignalScope(wUnion, { kind: 'bogus' } as never), 'InvalidTag')
    expectWireErr(() => encodeSignalScope(wUnion, null as never), 'InvalidTag')
    expectWireErr(() => encodeLeaseKind(wUnion, { kind: 'bogus' } as never), 'InvalidTag')
    expectWireErr(() => encodeLeaseKind(wUnion, undefined as never), 'InvalidTag')
    expect(wUnion.toBytes()).toEqual(new Uint8Array([0x55]))

    expectWireErr(() => encodeClientPayload({ kind: 'bogus' } as never), 'InvalidTag')
    expectWireErr(() => encodeClientPayload(null as never), 'InvalidTag')
    expectWireErr(() => encodeClientFrame(0, 1, { kind: 'bogus' } as never), 'InvalidTag')
    expectWireErr(() => encodeBrokerPayload({ kind: 'bogus' } as never), 'InvalidTag')
    expectWireErr(() => encodeBrokerPayload(undefined as never), 'InvalidTag')
    expectWireErr(() => encodeBrokerFrame(0, 1, { kind: 'bogus' } as never), 'InvalidTag')

    // PackedRow must reject non-Uint32Array runs/styles and non-Array links with WireError('InvalidValue').
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 1,
          flags: 0,
          text: 'hi',
          runs: new Int32Array([-65536, 0, 0, 0]) as unknown as Uint32Array,
          styles: new Uint32Array(0),
          links: [],
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 1,
          flags: 0,
          text: 'hi',
          runs: new Uint32Array(0),
          styles: [0, 0, 0, 0] as unknown as Uint32Array,
          links: [],
        }),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 1,
          flags: 0,
          text: 'hi',
          runs: new Uint32Array(0),
          styles: new Uint32Array(0),
          links: null as unknown as string[],
        }),
      'InvalidValue',
    )

    const savedFin0 = FIN_FRAME[0]!
    try {
      FIN_FRAME[0] = 0x99
      expect(encodeFin()).toEqual(new Uint8Array([0, 0, 0, 0]))
    } finally {
      FIN_FRAME[0] = savedFin0
    }

    // PR #150 H1: Intrinsic TypedArray brand check rejects Symbol.toStringTag spoofing,
    // Object.create fakes, and detached ArrayBuffers, while accepting cross-realm vm & Node Buffer.
    const spoofedDv = Object.defineProperty(new DataView(new ArrayBuffer(8)), Symbol.toStringTag, {
      value: 'Uint8Array',
    })
    const wKeep = new WireWriter()
    wKeep.u8(0xaa)
    expectWireErr(() => wKeep.raw(spoofedDv as unknown as Uint8Array), 'InvalidValue')
    expect(wKeep.toBytes()).toEqual(new Uint8Array([0xaa]))
    expectWireErr(() => wKeep.raw(Object.create(Uint8Array.prototype) as Uint8Array), 'InvalidValue')
    const spoofedF32 = Object.defineProperty(new Float32Array([65536.5, 0.5, 0.5, 0]), Symbol.toStringTag, {
      value: 'Uint32Array',
    })
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 1,
          flags: 0,
          text: 'a',
          runs: spoofedF32 as unknown as Uint32Array,
          styles: new Uint32Array(0),
          links: [],
        }),
      'InvalidValue',
    )
    const ab = new ArrayBuffer(4)
    const detached = new Uint8Array(ab)
    ;(ab as ArrayBuffer & { transfer(): ArrayBuffer }).transfer()
    expectWireErr(() => wKeep.bytes(detached), 'InvalidValue')
    expect(wKeep.toBytes()).toEqual(new Uint8Array([0xaa])) // atomic: no leaked varint 0x00!
    // Cross-realm Uint8Array/Uint32Array & Node Buffer remain accepted:
    const crossU8 = vm.runInNewContext('new Uint8Array([1, 2, 3])') as Uint8Array
    const crossU32 = vm.runInNewContext('new Uint32Array(0)') as Uint32Array
    const wCross = new WireWriter()
    wCross.bytes(crossU8)
    wCross.bytes(Buffer.from([4, 5]))
    encodePackedRow(wCross, { line: 1, flags: 0, text: '', runs: crossU32, styles: crossU32, links: [] })
    expect(wCross.length).toBeGreaterThan(0)

    // PR #150 H2: assertUnreachable & WireError formatting never throw TypeError on null-proto/Symbol/throwing toString.
    expectWireErr(() => encodeClientPayload(Object.create(null) as never), 'InvalidTag')
    expectWireErr(() => encodeClientPayload({ kind: Object.create(null) } as never), 'InvalidTag')
    expectWireErr(
      () =>
        encodeClientPayload({
          kind: {
            toString() {
              throw new Error('boom')
            },
          },
        } as never),
      'InvalidTag',
    )
    expectWireErr(() => encodeCommandOutcome(new WireWriter(), Object.create(null) as never), 'InvalidTag')
    expectWireErr(() => encodeWaitCondition(new WireWriter(), { kind: Symbol('x') } as never), 'InvalidTag')
    expectWireErr(() => new WireWriter().u8(Symbol('x') as unknown as number), 'InvalidValue')
    expectWireErr(() => encodeRgb24(new WireWriter(), Symbol('x') as unknown as number), 'InvalidValue')

    // PR #150 H3: encodePackedRows & encodePackedRow fail closed on bad rows/links/pieces.
    expectWireErr(
      () =>
        encodePackedRows(new WireWriter(), [
          { line: 1, flags: 0, text: 'hi', runs: new Uint32Array(0), styles: new Uint32Array(0), links: null as never },
        ]),
      'InvalidValue',
    )
    expectWireErr(
      () =>
        encodePackedRow(new WireWriter(), {
          line: 1,
          flags: 0,
          text: 'hi',
          runs: new Uint32Array(0),
          styles: new Uint32Array(0),
          links: [],
          pieces: '' as never,
        }),
      'InvalidValue',
    )

    // PR #150 H4 & L3: strict bool, encodeFrame, slice, struct/enum/marksKey/decodeUtf8Strict validation.
    expectWireErr(() => new WireWriter().bool('false' as unknown as boolean), 'InvalidValue')
    expectWireErr(() => encodeFrame(0, MsgType.TEXT, 1, 'hello' as unknown as Uint8Array), 'InvalidValue')
    expectWireErr(() => new WireWriter().slice('abc' as unknown as string[], (wr, s) => wr.str(s)), 'InvalidValue')
    expectWireErr(() => encodeViewModes(new WireWriter(), 42 as never), 'InvalidValue')
    expectWireErr(() => encodeGridSize(new WireWriter(), null as never), 'InvalidValue')
    expectWireErr(() => encodeSignalKind(new WireWriter(), 'toString' as never), 'InvalidTag')
    expectWireErr(() => encodeSignalKind(new WireWriter(), Object.create(null) as never), 'InvalidTag')
    expectWireErr(() => encodeMarksKey(new WireWriter(), Symbol('k') as never), 'InvalidValue')
    expectWireErr(() => encodeClientPayload({ kind: 'hello', protocolVersion: 2, clientNonce: undefined as never, clientName: 'x' }), 'InvalidValue')
    expectWireErr(() => encodeUtf8(undefined as unknown as string), 'InvalidValue')
    expectWireErr(() => decodeUtf8Strict(undefined as unknown as Uint8Array), 'InvalidValue')
    expectWireErr(() => decodeUtf8Strict('abc' as unknown as Uint8Array), 'InvalidValue')
  })
})
