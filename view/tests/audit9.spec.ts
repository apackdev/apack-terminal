import { describe, expect, it } from 'vitest'
import {
  ImageCache,
  linkAt,
  linkRuns,
  localTextOf,
  localWordAt,
  RowStore,
  urls,
  type ImageBlobData,
  type PackedRow,
} from '../src/index.ts'
import { CommandFoldController } from '../src/view-commands.ts'
import { Viewport } from '../src/viewport.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'

function packedRow(line: number, text: string, wrapped = false, linkTarget?: string): PackedRow {
  return linkTarget ? row(line, text, { wrapped, links: ['', linkTarget], linkIdx: 1 }) : row(line, text, { wrapped })
}

describe('Audit-9 B4/H6/L6 view hardening', () => {
  it('B4: pads omitted trailing cells on wrapped rows in linkAt, linkRuns, and localTextOf', () => {
    // Row 0 (80 cols) ends at col 16 with `https://good.com`, followed by 64 omitted blank/placeholder
    // cells and RowFlag.WRAPPED; Row 1 starts at col 0 with `.evil.com`.
    const r0 = packedRow(0, 'https://good.com', true)
    const r1 = packedRow(1, '.evil.com', false)
    const map = new Map<number, PackedRow>([
      [0, r0],
      [1, r1],
    ])
    const link = linkAt(r0, 4, [urls], (l) => map.get(l), 80)
    expect(link?.target).toBe('https://good.com')

    // Full-width wrapped URL (fills all 16 cols of a 16-col terminal) STILL joins seamlessly!
    const fullLink = linkAt(r0, 4, [urls], (l) => map.get(l), 16)
    expect(fullLink?.target).toBe('https://good.com.evil.com')

    // OSC 8 declared link with omitted trailing gap on an 80-col wrapped row must NOT span into row 1.
    const d0 = packedRow(0, 'click', true, 'https://example.com')
    const d1 = packedRow(1, 'next', false, 'https://example.com')
    const dMap = new Map<number, PackedRow>([
      [0, d0],
      [1, d1],
    ])
    const dLink = linkAt(d0, 1, [urls], (l) => dMap.get(l), 80)!
    expect(linkRuns(dLink, d0, 1, (l) => dMap.get(l), 80)).toEqual([{ line: 0, from: 0, to: 5 }])
    expect(linkRuns(dLink, d0, 1, (l) => dMap.get(l), 5)).toEqual([
      { line: 0, from: 0, to: 5 },
      { line: 1, from: 0, to: 4 },
    ])

    // localTextOf preserves trailing spaces up to store.columns on wrapped rows.
    const store = new RowStore()
    store.apply(frame({ size: { cols: 20, rows: 2 }, rows: [r0, r1], fullSync: true }))
    expect(localTextOf(store, { start: { line: 0, col: 0 }, end: { line: 1, col: 8 } })).toBe(
      'https://good.com    .evil.com',
    )

    // Review #4: authoritative `RowFlag.WRAP_SPACER` (`SPACER_HEAD`) before a wrapped 2-cell wide
    // char (`中`) at col `columns - 1` must NOT insert a spurious space in linkAt, linkRuns, or localTextOf!
    const w0 = row(0, 'https://a', { wrapped: true, wrapSpacer: true }) // 9 cols on a 10-col terminal -> SPACER_HEAD
    const w1 = packedRow(1, '中b', false) // col 0 is width-2 `中`
    const wMap = new Map<number, PackedRow>([
      [0, w0],
      [1, w1],
    ])
    expect(linkAt(w0, 4, [urls], (l) => wMap.get(l), 10)?.target).toBe('https://a中b')
    const dw0 = row(0, 'https://a', { wrapped: true, wrapSpacer: true, links: ['', 'https://example.org'], linkIdx: 1 })
    const dw1 = packedRow(1, '中b', false, 'https://example.org')
    const dwMap = new Map<number, PackedRow>([
      [0, dw0],
      [1, dw1],
    ])
    const dwLink = linkAt(dw0, 1, [urls], (l) => dwMap.get(l), 10)!
    expect(linkRuns(dwLink, dw0, 1, (l) => dwMap.get(l), 10)).toEqual([
      { line: 0, from: 0, to: 9 },
      { line: 1, from: 0, to: 3 },
    ])
    const wStore = new RowStore()
    wStore.apply(frame({ size: { cols: 10, rows: 2 }, rows: [w0, w1], fullSync: true }))
    expect(localTextOf(wStore, { start: { line: 0, col: 0 }, end: { line: 1, col: 2 } })).toBe('https://a中b')
    // Review #16: `localWordAt` must also skip `SPACER_HEAD` at `cols - 1` before a wrapped wide char.
    expect(localWordAt(wStore, { line: 0, col: 4 }, ' ()[]{}')).toEqual({
      start: { line: 0, col: 0 },
      end: { line: 1, col: 2 },
    })

    // Review #16: Kitty placeholder `piece` at `columns - 1` is NOT an empty `SPACER_HEAD` and
    // MUST still pad `' '` so fullwidth `．` (U+FF0E, width 2) on the next row cannot splice a URL!
    const p0 = row(0, 'https://example.com', {
      wrapped: true,
      pieces: [{ colStart: 19, colLen: 1, blob: new Uint8Array(32), srcRect: [0, 0, 8, 16], dstPx: [8, 16] }],
    })
    const p1 = packedRow(1, '．evil.com', false)
    const pMap = new Map<number, PackedRow>([
      [0, p0],
      [1, p1],
    ])
    expect(linkAt(p0, 4, [urls], (l) => pMap.get(l), 20)?.target).toBe('https://example.com')
    const pStore = new RowStore()
    pStore.apply(frame({ size: { cols: 20, rows: 2 }, rows: [p0, p1], fullSync: true }))
    expect(localTextOf(pStore, { start: { line: 0, col: 0 }, end: { line: 1, col: 9 } })).toBe(
      'https://example.com ．evil.com',
    )

    // Round-2 #8: explicit trailing `' '` run emitted by `rows.rs` for an unresolved Kitty
    // placeholder (`U+10EEEE` with empty `pieces`) or `ECH 1` at `columns - 1` prevents `．evil.com`
    // (width 2) from splicing onto `https://example.com`.
    const u0 = packedRow(0, 'https://example.com ', true)
    const uMap = new Map<number, PackedRow>([
      [0, u0],
      [1, p1],
    ])
    expect(linkAt(u0, 4, [urls], (l) => uMap.get(l), 20)?.target).toBe('https://example.com')
    const uStore = new RowStore()
    uStore.apply(frame({ size: { cols: 20, rows: 2 }, rows: [u0, p1], fullSync: true }))
    expect(localWordAt(uStore, { line: 0, col: 4 }, ' ()[]{}')).toEqual({
      start: { line: 0, col: 0 },
      end: { line: 0, col: 18 },
    })
    expect(localTextOf(uStore, { start: { line: 0, col: 0 }, end: { line: 1, col: 9 } })).toBe(
      'https://example.com ．evil.com',
    )
  })

  it('H6: ImageCache bounds concurrent getImageBlob RPCs, caps queue depth, and prioritizes visible over nearby', async () => {
    let activeFetches = 0
    let peakFetches = 0
    const fetchOrder: number[] = []
    const fetchReleases: Array<() => void> = []

    const cache = new ImageCache({
      maxBytes: 1024 * 1024,
      decode: async (_blob: ImageBlobData) => ({
        source: { close() {} } as unknown as CanvasImageSource,
        width: 4,
        height: 4,
      }),
    })
    const source = new FakeSource()
    source.getImageBlob = async (blob: Uint8Array) => {
      activeFetches += 1
      peakFetches = Math.max(peakFetches, activeFetches)
      fetchOrder.push(blob[0]!)
      await new Promise<void>((resolve) => fetchReleases.push(resolve))
      activeFetches -= 1
      return { blob, encoding: 'png', bytes: new Uint8Array([1, 2, 3, 4]) }
    }

    // Flood 200 distinct blobs: concurrent getImageBlob calls must stay <= 8 and excess beyond
    // queue cap return null immediately without flooding the transport.
    const blobs = Array.from({ length: 200 }, (_, i) => {
      const b = new Uint8Array(32)
      b[0] = i & 0xff
      b[1] = (i >> 8) & 0xff
      return b
    })
    // Mark blob 12 as visible and blobs 8..11 as nearby so blob 12 jumps ahead of nearby once a slot frees.
    cache.retain({}, [blobs[12]!], [blobs[8]!, blobs[9]!, blobs[10]!, blobs[11]!])
    const promises = blobs.map((b) => cache.ensure(source, b))
    await Promise.resolve()
    expect(peakFetches).toBeLessThanOrEqual(8)
    expect(fetchReleases.length).toBe(8)

    // Release one active slot: visible blob 12 must be picked before nearby blobs 8..11!
    fetchReleases.shift()!()
    await new Promise((r) => setTimeout(r, 0))
    expect(fetchOrder[8]).toBe(12)

    // Drain remaining active/queued fetches.
    for (let guard = 0; guard < 500 && fetchReleases.length > 0; guard += 1) {
      fetchReleases.shift()!()
      await new Promise((r) => setTimeout(r, 0))
    }
    await Promise.all(promises)
    expect(peakFetches).toBe(8)
    // Excess blobs past active(8)+queue(64)=72 were shed without calling getImageBlob.
    expect(fetchOrder.length).toBe(72)

    // Review #5 & #9: shared cache — View A queues 72 visible images; View B asks for 1 visible
    // image with `viewBPaint`. Even if 1 slow fetch on View A stays in-flight (7 of 8 slots open,
    // waiter queue drained), `viewBPaint` MUST fire instead of starving until `activeFetches === 0`!
    const failReleases: Array<() => void> = []
    const sharedSrc = new FakeSource()
    sharedSrc.getImageBlob = async () => {
      await new Promise<void>((resolve) => failReleases.push(resolve))
      throw new Error('simulated fetch failure')
    }
    const viewA = {}
    const viewB = {}
    const aBlobs = Array.from({ length: 72 }, (_, i) => {
      const b = new Uint8Array(32)
      b[0] = i + 1
      b[2] = 0xaa
      return b
    })
    const bBlob = new Uint8Array(32).fill(0xbb)
    cache.retain(viewA, aBlobs, [])
    cache.retain(viewB, [bBlob], [])
    const aPromises = aBlobs.map((b) => cache.ensure(sharedSrc, b))
    let viewBRepaints = 0
    const bResult = await cache.ensure(sharedSrc, bBlob, () => {
      viewBRepaints += 1
    })
    expect(bResult).toBeNull()
    // Drain 71 of 72 fetches, leaving 1 slow fetch permanently in-flight (`activeFetches === 1`).
    let releasedCount = 0
    for (let guard = 0; guard < 500 && releasedCount < 71; guard += 1) {
      if (failReleases.length > 1 || (releasedCount === 70 && failReleases.length > 0)) {
        failReleases.shift()!()
        releasedCount += 1
      }
      await new Promise((r) => setTimeout(r, 0))
    }
    expect(viewBRepaints).toBe(1)
    // Now release the last stalled fetch so promises clean up cleanly.
    while (failReleases.length > 0) failReleases.shift()!()
    await Promise.all(aPromises)

    // Review #10 & #15:
    // (1) Synchronous `onReady` callback firing during slot release must NOT steal a slot ahead
    //     of queued `visible` waiters or grow `fetchWaiters` past `MAX_PENDING_FETCHES` (64).
    // (2) Preempting a `nearby` waiter clears its inflight entry immediately and preserves its
    //     callback so a concurrent scroll-into-view does not attach to a doomed promise.
    const cache2 = new ImageCache({
      maxBytes: 1024 * 1024,
      decode: async () => ({ source: { close() {} } as unknown as CanvasImageSource, width: 2, height: 2 }),
    })
    const rel2: Array<{ readonly id: number; readonly release: () => void }> = []
    const order2: number[] = []
    const src2 = new FakeSource()
    src2.getImageBlob = async (blob: Uint8Array) => {
      const id = blob[0]!
      order2.push(id)
      await new Promise<void>((resolve) => rel2.push({ id, release: resolve }))
      return { blob, encoding: 'png', bytes: new Uint8Array([1, 2, 3, 4]) }
    }
    const mkBlob = (id: number) => {
      const b = new Uint8Array(32)
      b[0] = id
      b[3] = 0xcc
      return b
    }
    const visible72 = Array.from({ length: 72 }, (_, i) => mkBlob(i + 1))
    const nearbyThief = mkBlob(200)
    const nearbyVictim = mkBlob(201)
    const visiblePreemptor = mkBlob(202)
    cache2.retain(viewA, visible72.slice(0, 71), [nearbyVictim, nearbyThief])
    let thiefTried = false
    const p2 = visible72.slice(0, 71).map((b, idx) =>
      cache2.ensure(src2, b, idx === 0
        ? () => {
          if (!thiefTried) {
            thiefTried = true
            void cache2.ensure(src2, nearbyThief)
          }
        }
        : undefined),
    )
    // Slot 72 is `nearbyVictim`; then `visiblePreemptor` preempts `nearbyVictim` synchronously!
    let victimRepaints = 0
    void cache2.ensure(src2, nearbyVictim, () => {
      victimRepaints += 1
    })
    cache2.retain(viewB, [visiblePreemptor], [])
    const preemptorP = cache2.ensure(src2, visiblePreemptor)
    // Immediately scroll `nearbyVictim` into view BEFORE the preemption microtask runs:
    // its callback must NOT be dropped and its inflight slot was already cleared!
    cache2.retain(viewB, [visiblePreemptor, nearbyVictim], [])
    let victimPromotedRepaints = 0
    const promotedRes = await cache2.ensure(src2, nearbyVictim, () => {
      victimPromotedRepaints += 1
    })
    expect(promotedRes).toBeNull() // queue is full of 64 visible waiters, so it registers overflow callback
    // Release active slot #1 (triggers `idx === 0` `onReady` synchronously -> calls `ensure(nearbyThief)`).
    rel2.shift()!.release()
    await new Promise((r) => setTimeout(r, 0))
    // `nearbyThief` (id=200) MUST NOT steal slot #9 ahead of queued visible waiters!
    expect(order2[8]).not.toBe(200)
    // Drain all remaining fetches cleanly.
    for (let guard = 0; guard < 500 && rel2.length > 0; guard += 1) {
      rel2.shift()!.release()
      await new Promise((r) => setTimeout(r, 0))
    }
    await Promise.all([...p2, preemptorP])
    expect(victimRepaints).toBeGreaterThanOrEqual(1)
    expect(victimPromotedRepaints).toBeGreaterThanOrEqual(1)
    cache2.dispose()
    cache.dispose()
  })

  it('L6 & Review #18: CommandFoldController filters invalid/MAX_SAFE_INTEGER folds on non-empty viewport', () => {
    const store = new RowStore()
    // Populate 80 real rows so `viewport.visible` is non-empty (`[0, 24]`) and `layout()` genuinely
    // executes its `while (lines.length < count)` loop!
    const rows = Array.from({ length: 80 }, (_, i) => packedRow(i, `line ${i}`))
    store.apply(frame({ size: { cols: 80, rows: 24 }, firstActiveLine: 56, scrollbackLines: 56, rows, fullSync: true }))
    const viewport = new Viewport(store)
    viewport.scrollTo(0)
    const ctrl = new CommandFoldController(viewport, 0)

    // Non-finite (`Infinity`, `NaN`), negative, fractional, and `MAX_SAFE_INTEGER` folds must be
    // filtered cleanly so `layout()` never hangs or emits duplicate `2^53` lines.
    ctrl.setFolds([
      { first: 0, last: Number.POSITIVE_INFINITY },
      { first: 0, last: Number.MAX_SAFE_INTEGER },
      { first: Number.NaN, last: 5 },
      { first: -2, last: 3 },
      { first: 1.5, last: 4.5 },
      { first: 10, last: 20 },
      { first: 30, last: 40 },
      { first: 50, last: 60 },
    ])

    expect(ctrl.foldStartingAt(0)).toBeUndefined()
    expect(ctrl.foldStartingAt(10)).toEqual({ first: 10, last: 20 })
    expect(ctrl.foldStartingAt(30)).toEqual({ first: 30, last: 40 })
    expect(ctrl.foldStartingAt(50)).toEqual({ first: 50, last: 60 })
    expect(ctrl.foldStartingAt(25)).toBeUndefined()
    const layout = ctrl.layout()
    expect(layout.lines.length).toBe(24)
    expect(new Set(layout.lines).size).toBe(24)
    expect(layout.lines[10]).toBe(10)
    expect(layout.lines[11]).toBe(21)
  })
})
