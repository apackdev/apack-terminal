import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ImageCache, blobHashToHex } from '../src/index.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'
import { framesWaiting, installFrames } from './_frames.ts'

function fakeBitmap(width: number, height: number) {
  let closed = false
  return {
    width,
    height,
    get closed() {
      return closed
    },
    close() {
      closed = true
    },
  }
}

describe('ImageCache and TerminalView image placements', () => {
  beforeEach(() => {
    installFrames()
  })
  afterEach(() => {
    document.body.innerHTML = ''
  })

  it('deduplicates concurrent fetches and evicts least-recently-used entries under byte cap', async () => {
    const source = new FakeSource()
    const b1 = new Uint8Array(32).fill(1)
    const b2 = new Uint8Array(32).fill(2)
    const b3 = new Uint8Array(32).fill(3)
    for (const b of [b1, b2, b3]) {
      source.blobs.set(blobHashToHex(b), { blob: b, encoding: 'png', bytes: new Uint8Array([1, 2, 3]) })
    }

    const bitmaps: Array<ReturnType<typeof fakeBitmap>> = []
    // Each 16x16 RGBA image = 1024 bytes; cap at 2048 bytes => holds at most 2 images
    const cache = new ImageCache({
      maxBytes: 2048,
      decode: async () => {
        const bm = fakeBitmap(16, 16)
        bitmaps.push(bm)
        return { source: bm as unknown as CanvasImageSource, width: 16, height: 16 }
      },
    })

    // Deduplicate concurrent ensure() calls for b1
    const [r1a, r1b] = await Promise.all([cache.ensure(source, b1), cache.ensure(source, b1)])
    expect(r1a).toBe(r1b)
    expect(source.blobsAsked).toHaveLength(1)

    await cache.ensure(source, b2)
    // Touch b1 so b2 becomes least-recently-used
    expect(cache.get(b1)).toBeDefined()
    await cache.ensure(source, b3)

    expect(cache.size).toBe(2)
    expect(cache.bytesUsed).toBeLessThanOrEqual(2048)
    expect(cache.get(b1)).toBeDefined()
    expect(cache.get(b3)).toBeDefined()
    expect(cache.get(b2)).toBeUndefined()
    // Evicted bitmap must be closed!
    expect(bitmaps[1]!.closed).toBe(true)
    cache.dispose()
    expect(cache.size).toBe(0)
    expect(bitmaps[0]!.closed).toBe(true)
    expect(bitmaps[2]!.closed).toBe(true)
  })

  it('fetches placements on imagesGen bump and renders both placements and placeholder pieces in z-order', async () => {
    const source = new FakeSource()
    const bgBlob = new Uint8Array(32).fill(0x10)
    const fgBlob = new Uint8Array(32).fill(0x20)
    const pieceBlob = new Uint8Array(32).fill(0x30)
    for (const b of [bgBlob, fgBlob, pieceBlob]) {
      source.blobs.set(blobHashToHex(b), { blob: b, encoding: 'png', bytes: new Uint8Array([9]) })
    }
    source.imagesGen = 1
    source.imagePlacements = [
      // Large natural pixelSize (2000x1500) placed in 4x1 cells -> drawn at 4*10=40 by 1*20=20 CSS px!
      {
        blob: fgBlob,
        line: 1,
        col: 2,
        sourceRect: [0, 0, 2000, 1500],
        cellOffset: [0, 0],
        pixelSize: [2000, 1500],
        cellSpan: [4, 1],
        zIndex: 5,
      },
      {
        blob: bgBlob,
        line: 0,
        col: 0,
        sourceRect: [0, 0, 800, 600],
        cellOffset: [0, 0],
        pixelSize: [800, 600],
        cellSpan: [2, 1],
        zIndex: -2,
      },
    ]

    const pics = new Map<string, CanvasImageSource>()
    const cache = new ImageCache({
      decode: async (data) => {
        const pic = document.createElement('canvas')
        pic.width = 40
        pic.height = 20
        pics.set(blobHashToHex(data.blob), pic)
        return { source: pic, width: 40, height: 20 }
      },
    })

    const { view, painted } = mountedView({ imageCache: cache }, source)
    source.send(
      frame({
        seq: 1,
        imagesGen: 1,
        rows: [
          row(0, 'top', {
            pieces: [{ blob: pieceBlob, colStart: 1, colLen: 2, srcRect: [0, 0, 20, 20], dstPx: [20, 20] }],
          }),
          row(1, 'mid'),
        ],
      }),
    )
    painted()
    await settled()
    await settled()
    const scene = painted()

    expect(source.imagesAsked).toBe(1)
    expect(scene.images?.length).toBe(3)
    // Sorted by z: bg (-2) -> piece (-1) -> fg (+5)
    expect(scene.images![0]!.picture).toBe(pics.get(blobHashToHex(bgBlob)))
    expect(scene.images![0]!.above).toBe(false)
    expect(scene.images![1]!.picture).toBe(pics.get(blobHashToHex(pieceBlob)))
    expect(scene.images![1]!.above).toBe(false)
    expect(scene.images![2]!.picture).toBe(pics.get(blobHashToHex(fgBlob)))
    expect(scene.images![2]!.above).toBe(true)
    expect(scene.images![2]!.width).toBe(40)
    expect(scene.images![2]!.height).toBe(20)

    view.dispose()
    cache.dispose()
  })

  it('notifies painter.releaseImage on ImageCache eviction, honors anchored sourceRect/cellOffset/pixelSize, and reschedules doubted askPage fetches', async () => {
    const source = new FakeSource()
    const b1 = new Uint8Array(32).fill(0x51)
    const b2 = new Uint8Array(32).fill(0x52)
    const b3 = new Uint8Array(32).fill(0x53)
    for (const b of [b1, b2, b3]) {
      source.blobs.set(blobHashToHex(b), { blob: b, encoding: 'png', bytes: new Uint8Array([1, 2, 3]) })
    }
    source.imagesGen = 1
    source.imagePlacements = [
      {
        blob: b1,
        line: 0,
        col: 1,
        sourceRect: [4, 2, 12, 10],
        cellOffset: [3, 5],
        pixelSize: [12, 10],
        cellSpan: [3, 2],
        zIndex: 1,
      },
    ]

    // Cap at 2048 bytes (each 16x16 RGBA = 1024 bytes => inserting b3 evicts b1)
    const cache = new ImageCache({
      maxBytes: 2048,
      decode: async () => {
        const pic = document.createElement('canvas')
        pic.width = 16
        pic.height = 16
        return { source: pic, width: 16, height: 16 }
      },
    })
    const { view, painter, painted } = mountedView({ imageCache: cache }, source)
    source.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'anchored'), row(1, 'below')] }))
    painted()
    await settled()
    await settled()
    const scene = painted()

    // H10 (view): anchored placement honors sourceRect, cellOffset, pixelSize (12x10, not stretched to 30x40), and key!
    expect(scene.images).toHaveLength(1)
    const img = scene.images![0]!
    expect(img.key).toBe(blobHashToHex(b1))
    expect(img.x).toBe(1 * 10 + 3)
    expect(img.y).toBe(0 * 20 + 5)
    expect(img.width).toBe(12)
    expect(img.height).toBe(10)
    expect(img.source).toEqual({ x: 4, y: 2, width: 12, height: 10 })

    // H10 edge cases: oversized cellOffset clamps inside the cell (max cellWidth-1 / cellHeight-1),
    // destination width/height never overflow spanCols*cellWidth - offX / spanRows*cellHeight - offY,
    // and NaN/zero-sized placements are safely skipped!
    source.imagesGen = 2
    source.imagePlacements = [
      {
        blob: b1,
        line: 0,
        col: 0,
        sourceRect: [0, 0, 16, 16],
        cellOffset: [999, -5],
        pixelSize: [500, 500],
        cellSpan: [2, 1],
        zIndex: 0,
      },
      {
        blob: b1,
        line: 0,
        col: 2,
        sourceRect: [Number.NaN, 0, 16, 16],
        cellOffset: [0, 0],
        pixelSize: [0, 0],
        cellSpan: [0, 0],
        zIndex: 0,
      },
    ]
    source.send(frame({ seq: 2, imagesGen: 2, rows: [row(0, 'anchored'), row(1, 'below')] }))
    painted()
    await settled()
    const clampedScene = painted()
    expect(clampedScene.images).toHaveLength(1)
    // cellWidth=10 -> offX clamped to 9, maxW = 2*10 - 9 = 11; cellHeight=20 -> offY clamped to 0, maxH = 1*20 - 0 = 20
    expect(clampedScene.images![0]!.x).toBe(9)
    expect(clampedScene.images![0]!.y).toBe(0)
    expect(clampedScene.images![0]!.width).toBe(11)
    expect(clampedScene.images![0]!.height).toBe(20)

    // H14: evicting an image from ImageCache immediately calls painter.releaseImage(hex)
    // even when another onEvict listener throws (error isolation prevents bitmap/texture leaks)!
    // b1 is in view, so the cache keeps it and evicts b2, which nothing wants, to make room for b3.
    const unsubThrow = cache.onEvict(() => { throw new Error('boom') })
    await cache.ensure(source, b2)
    await cache.ensure(source, b3)
    unsubThrow()
    expect(painter.releasedImages).toEqual([blobHashToHex(b2)])
    expect(cache.get(b1)).toBeDefined()

    // M13: when store.imagesChanged increments while fetchRows is in flight, askPage reschedules
    // so doubted placeholder rows are refetched automatically!
    let resolveFetch!: (rows: readonly ReturnType<typeof row>[]) => void
    let fetchCalls = 0
    const origFetch = source.fetchRows.bind(source)
    source.fetchRows = (epoch, from, count) => {
      fetchCalls += 1
      if (fetchCalls === 1) {
        return new Promise((res) => { resolveFetch = res })
      }
      return origFetch(epoch, from, count)
    }
    const pieceRow = row(0, 'stale-placeholder', {
      pieces: [{ blob: b2, colStart: 0, colLen: 2, srcRect: [0, 0, 16, 16], dstPx: [16, 16] }],
    })
    source.history.set(0, row(0, 'fresh-placeholder'))
    source.send(
      frame({
        seq: 3,
        epoch: 2,
        imagesGen: 2,
        firstActiveLine: 5,
        scrollbackLines: 5,
        size: { cols: 20, rows: 2 },
        rows: [row(5, 'bottom0'), row(6, 'bottom1')],
      }),
    )
    view.scrollTo(0)
    painted()
    expect(fetchCalls).toBe(1)
    // Bump imagesGen while fetchRows #1 is still in flight, then drain syncFrameImages + pending frames
    // BEFORE resolving fetch #1 so the ONLY trigger for refetch #2 is askPage's M13 reschedule!
    source.send(
      frame({
        seq: 4,
        epoch: 2,
        imagesGen: 3,
        firstActiveLine: 5,
        scrollbackLines: 5,
        size: { cols: 20, rows: 2 },
        rows: [row(5, 'bottom0'), row(6, 'bottom1')],
      }),
    )
    painted()
    await settled()
    painted()
    expect(fetchCalls).toBe(1)
    expect(framesWaiting()).toBe(0)

    // Complete stale fetch #1 returning a placeholder row (doubted/discarded by RowStore.absorb -> absorbed = [])
    resolveFetch([pieceRow])
    await settled()
    expect(framesWaiting()).toBeGreaterThan(0)
    painted()
    await settled()
    expect(fetchCalls).toBe(2)
    const refetchedScene = painted()
    expect(refetchedScene.rows[0]?.glyphs.map((g) => g.text).join('')).toBe('fresh-placeholder')

    view.dispose()
    cache.dispose()
  })

  it('isolates throwing onEvict listeners so dispose closes every ImageBitmap and notifies siblings', async () => {
    const bitmaps: Array<ReturnType<typeof fakeBitmap>> = []
    const cache = new ImageCache({
      maxBytes: 4096,
      decode: async () => {
        const bm = fakeBitmap(8, 8)
        bitmaps.push(bm)
        return { source: bm as unknown as CanvasImageSource, width: 8, height: 8 }
      },
    })
    const source = new FakeSource()
    const b1 = new Uint8Array(32).fill(0x51)
    const b2 = new Uint8Array(32).fill(0x52)
    source.blobs.set(blobHashToHex(b1), { blob: b1, encoding: 'png', bytes: new Uint8Array([1]) })
    source.blobs.set(blobHashToHex(b2), { blob: b2, encoding: 'png', bytes: new Uint8Array([2]) })
    await cache.ensure(source, b1)
    await cache.ensure(source, b2)

    const seen: string[] = []
    cache.onEvict(() => { throw new Error('listener-failure') })
    cache.onEvict((key) => seen.push(key))
    cache.dispose()

    expect(seen).toEqual([blobHashToHex(b1), blobHashToHex(b2)])
    expect(bitmaps.every((bm) => bm.closed)).toBe(true)
    expect(cache.size).toBe(0)
  })

  it('negative-caches failures per source, isolates throwing onReady, handles sync throws, isolates per-source dedup, and rejects non-finite dimensions', async () => {
    // 1. Permanent fetch/decode failure negative-caches per source (stops per-paint RPC retry storms!)
    const sourceFail = new FakeSource()
    const missingBlob = new Uint8Array(32).fill(0x71)
    let failAttempts = 0
    sourceFail.getImageBlob = async () => {
      failAttempts += 1
      throw new Error('NoSuchBlob')
    }
    const cache = new ImageCache({
      decode: async () => {
        const bm = fakeBitmap(8, 8)
        return { source: bm as unknown as CanvasImageSource, width: 8, height: 8 }
      },
    })
    expect(await cache.ensure(sourceFail, missingBlob)).toBeNull()
    expect(await cache.ensure(sourceFail, missingBlob)).toBeNull()
    expect(await cache.ensure(sourceFail, missingBlob)).toBeNull()
    expect(failAttempts).toBe(1)

    // Healthy second source is NOT poisoned by sourceFail's negative cache!
    const sourceHealthy = new FakeSource()
    sourceHealthy.blobs.set(blobHashToHex(missingBlob), { blob: missingBlob, encoding: 'png', bytes: new Uint8Array([1]) })
    const recovered = await cache.ensure(sourceHealthy, missingBlob)
    expect(recovered).not.toBeNull()
    expect(cache.get(missingBlob)).toBe(recovered!)

    // 2. Throwing onReady callback does NOT discard decoded image or starve sibling callbacks
    const cbBlob = new Uint8Array(32).fill(0x72)
    sourceHealthy.blobs.set(blobHashToHex(cbBlob), { blob: cbBlob, encoding: 'png', bytes: new Uint8Array([2]) })
    let siblingRan = false
    const [resA, resB] = await Promise.all([
      cache.ensure(sourceHealthy, cbBlob, () => {
        throw new Error('onReady-boom')
      }),
      cache.ensure(sourceHealthy, cbBlob, () => {
        siblingRan = true
      }),
    ])
    expect(resA).not.toBeNull()
    expect(resB).toBe(resA)
    expect(siblingRan).toBe(true)
    expect(cache.get(cbBlob)).toBe(resA!)

    // 3. Per-source in-flight dedup: a hung sourceA never blocks sourceB for the same blob hash
    const sharedBlob = new Uint8Array(32).fill(0x73)
    const hungSource = new FakeSource()
    hungSource.getImageBlob = () => new Promise(() => {}) // never resolves
    sourceHealthy.blobs.set(blobHashToHex(sharedBlob), { blob: sharedBlob, encoding: 'png', bytes: new Uint8Array([3]) })
    void cache.ensure(hungSource, sharedBlob)
    const fromHealthy = await cache.ensure(sourceHealthy, sharedBlob)
    expect(fromHealthy).not.toBeNull()

    // 4. Synchronous getImageBlob throw resolves to null without leaking inflight state
    const syncThrowBlob = new Uint8Array(32).fill(0x74)
    const syncThrowSource = new FakeSource()
    let syncCalls = 0
    syncThrowSource.getImageBlob = () => {
      syncCalls += 1
      throw new Error('sync-disposed')
    }
    expect(await cache.ensure(syncThrowSource, syncThrowBlob)).toBeNull()
    expect(await cache.ensure(syncThrowSource, syncThrowBlob)).toBeNull()
    expect(syncCalls).toBe(1)

    // 5. Non-finite / non-positive decoded dimensions are rejected, bitmap is closed, and bytesUsed stays finite
    const badDimBitmaps: Array<ReturnType<typeof fakeBitmap>> = []
    const badDimCache = new ImageCache({
      decode: async () => {
        const bm = fakeBitmap(Number.NaN, 16)
        badDimBitmaps.push(bm)
        return { source: bm as unknown as CanvasImageSource, width: Number.NaN, height: 16 }
      },
    })
    const badDimBlob = new Uint8Array(32).fill(0x75)
    sourceHealthy.blobs.set(blobHashToHex(badDimBlob), { blob: badDimBlob, encoding: 'png', bytes: new Uint8Array([4]) })
    expect(await badDimCache.ensure(sourceHealthy, badDimBlob)).toBeNull()
    expect(badDimBitmaps[0]!.closed).toBe(true)
    expect(Number.isFinite(badDimCache.bytesUsed)).toBe(true)
    expect(badDimCache.bytesUsed).toBe(0)
    expect(badDimCache.size).toBe(0)

    // 6. ImagePiece bounds/finiteness clamping in ViewRenderer (including invalid colLen <= 0 / NaN!)
    const pieceSource = new FakeSource()
    const pieceBlob = new Uint8Array(32).fill(0x76)
    pieceSource.blobs.set(blobHashToHex(pieceBlob), { blob: pieceBlob, encoding: 'png', bytes: new Uint8Array([5]) })
    const pieceCache = new ImageCache({
      decode: async () => {
        const c = document.createElement('canvas')
        c.width = 16
        c.height = 16
        return { source: c, width: 16, height: 16 }
      },
    })
    await pieceCache.ensure(pieceSource, pieceBlob)
    const { view, painted } = mountedView({ imageCache: pieceCache }, pieceSource)
    pieceSource.send(
      frame({
        seq: 1,
        rows: [
          row(0, 'pieces', {
            pieces: [
              // Oversized srcRect (8..8+999 -> 8..16) and dstPx (500x500 -> clamped to colLen*10=20, cellHeight=20)
              { blob: pieceBlob, colStart: 1, colLen: 2, srcRect: [8, -4, 999, 999], dstPx: [500, 500] },
              // Invalid negative colStart / colLen <= 0 / NaN colLen / out-of-bounds srcRect origin must be skipped
              { blob: pieceBlob, colStart: -1, colLen: 2, srcRect: [0, 0, 16, 16], dstPx: [10, 10] },
              { blob: pieceBlob, colStart: 2, colLen: 0, srcRect: [0, 0, 16, 16], dstPx: [1e9, 10] },
              { blob: pieceBlob, colStart: 2, colLen: Number.NaN, srcRect: [0, 0, 16, 16], dstPx: [1e9, 10] },
              { blob: pieceBlob, colStart: 3, colLen: 2, srcRect: [999, 0, 16, 16], dstPx: [10, 10] },
            ],
          }),
        ],
      }),
    )
    const scene = painted()
    expect(scene.images).toHaveLength(1)
    expect(scene.images![0]!.x).toBe(10)
    expect(scene.images![0]!.width).toBe(20)
    expect(scene.images![0]!.height).toBe(20)
    expect(scene.images![0]!.source).toEqual({ x: 8, y: 0, width: 8, height: 16 })

    // 7. Concurrent duplicate decode across two sources preserves first entry without firing onEvict and closes duplicate bitmap
    const dupBlob = new Uint8Array(32).fill(0x77)
    const dupSource1 = new FakeSource()
    const dupSource2 = new FakeSource()
    let resolveDup2!: (d: { blob: Uint8Array; encoding: 'png'; bytes: Uint8Array }) => void
    dupSource1.blobs.set(blobHashToHex(dupBlob), { blob: dupBlob, encoding: 'png', bytes: new Uint8Array([1]) })
    dupSource2.getImageBlob = () => new Promise((res) => { resolveDup2 = res })
    const dupBitmaps: Array<ReturnType<typeof fakeBitmap>> = []
    const dupEvictions: string[] = []
    const dupCache = new ImageCache({
      decode: async () => {
        const bm = fakeBitmap(8, 8)
        dupBitmaps.push(bm)
        return { source: bm as unknown as CanvasImageSource, width: 8, height: 8 }
      },
    })
    dupCache.onEvict((k) => dupEvictions.push(k))
    const pDup2 = dupCache.ensure(dupSource2, dupBlob)
    const firstDecoded = await dupCache.ensure(dupSource1, dupBlob)
    resolveDup2({ blob: dupBlob, encoding: 'png', bytes: new Uint8Array([1]) })
    const secondDecoded = await pDup2
    expect(secondDecoded).toBe(firstDecoded)
    expect(dupEvictions).toEqual([])
    expect(dupBitmaps).toHaveLength(2)
    expect(dupBitmaps[0]!.closed).toBe(false)
    expect(dupBitmaps[1]!.closed).toBe(true)

    // 8. Disposing cache inside onReady stops sibling callbacks and resolves to null, and clearFailed lets retries happen
    const disposeBlob = new Uint8Array(32).fill(0x78)
    dupSource1.blobs.set(blobHashToHex(disposeBlob), { blob: disposeBlob, encoding: 'png', bytes: new Uint8Array([2]) })
    let afterDisposeRan = false
    const [d1, d2] = await Promise.all([
      dupCache.ensure(dupSource1, disposeBlob, () => dupCache.dispose()),
      dupCache.ensure(dupSource1, disposeBlob, () => { afterDisposeRan = true }),
    ])
    expect(d1).toBeNull()
    expect(d2).toBeNull()
    expect(afterDisposeRan).toBe(false)

    // clearFailed(source) clears negative cache for that source cleanly
    cache.clearFailed(sourceFail)
    sourceFail.blobs.set(blobHashToHex(missingBlob), { blob: missingBlob, encoding: 'png', bytes: new Uint8Array([1]) })
    // Even if missingBlob wasn't in entries (use a fresh blob to test clearFailed directly!)
    const retryBlob = new Uint8Array(32).fill(0x79)
    let retryCalls = 0
    sourceFail.getImageBlob = async () => {
      retryCalls += 1
      if (retryCalls === 1) throw new Error('evicted-temporarily')
      return { blob: retryBlob, encoding: 'png', bytes: new Uint8Array([9]) }
    }
    expect(await cache.ensure(sourceFail, retryBlob)).toBeNull()
    expect(await cache.ensure(sourceFail, retryBlob)).toBeNull()
    expect(retryCalls).toBe(1)
    cache.clearFailed(sourceFail)
    expect(await cache.ensure(sourceFail, retryBlob)).not.toBeNull()
    expect(retryCalls).toBe(2)

    // 9. L7: Non-finite maxBytes (NaN / Infinity) falls back to DEFAULT_MAX_BYTES instead of bricking cache!
    const nanCache = new ImageCache({
      maxBytes: Number.NaN,
      decode: async () => {
        const bm = fakeBitmap(8, 8)
        return { source: bm as unknown as CanvasImageSource, width: 8, height: 8 }
      },
    })
    expect(await nanCache.ensure(sourceHealthy, missingBlob)).not.toBeNull()
    expect(nanCache.size).toBe(1)
    nanCache.dispose()

    // 10. L9: Non-finite ImagePlacement coordinates (NaN line/col/cellSpan/zIndex) are skipped without crashing!
    const badPlaceSource = new FakeSource()
    badPlaceSource.blobs.set(blobHashToHex(pieceBlob), { blob: pieceBlob, encoding: 'png', bytes: new Uint8Array([5]) })
    badPlaceSource.imagePlacements = [
      {
        blob: pieceBlob,
        line: Number.NaN,
        col: 0,
        cellSpan: [2, 2],
        cellOffset: [0, 0],
        pixelSize: [16, 16],
        sourceRect: [0, 0, 16, 16],
        zIndex: 0,
      },
      {
        blob: pieceBlob,
        line: 0,
        col: Number.NaN,
        cellSpan: [2, 2],
        cellOffset: [0, 0],
        pixelSize: [16, 16],
        sourceRect: [0, 0, 16, 16],
        zIndex: 0,
      },
      {
        blob: pieceBlob,
        line: 0,
        col: 0,
        cellSpan: [Number.NaN, 2],
        cellOffset: [0, 0],
        pixelSize: [16, 16],
        sourceRect: [0, 0, 16, 16],
        zIndex: 0,
      },
      {
        blob: pieceBlob,
        line: 0,
        col: 0,
        cellSpan: [2, 2],
        cellOffset: [0, 0],
        pixelSize: [16, 16],
        sourceRect: [0, 0, 16, 16],
        zIndex: Number.NaN,
      },
      {
        blob: pieceBlob,
        line: 0,
        col: 1,
        cellSpan: [2, 1],
        cellOffset: [0, 0],
        pixelSize: [16, 16],
        sourceRect: [0, 0, 16, 16],
        zIndex: 1,
      },
    ]
    const badPlaceMount = mountedView({ imageCache: pieceCache }, badPlaceSource)
    badPlaceSource.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'ok')] }))
    await settled()
    const placeScene = badPlaceMount.painted()
    expect(placeScene.images).toHaveLength(1)
    expect(placeScene.images![0]!.x).toBe(10)
    badPlaceMount.view.dispose()

    view.dispose()
    pieceCache.dispose()
    badDimCache.dispose()
    cache.dispose()
  })
})
