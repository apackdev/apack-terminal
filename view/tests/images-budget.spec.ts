// An image cache over its byte cap neither thrashes what a paint asked for nor grows past the cap, and the
// default decoder refuses dimensions that could never fit before decoding.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ImageCache, blobHashToHex, type ImagePlacement } from '../src/index.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { framesWaiting, installFrames, runFrames } from './_frames.ts'
import { mountedView, settled } from './_view.ts'

const blob = (fill: number) => new Uint8Array(32).fill(fill)

function sourceWith(...blobs: Uint8Array[]): FakeSource {
  const source = new FakeSource()
  for (const b of blobs) source.blobs.set(blobHashToHex(b), { blob: b, encoding: 'png', bytes: new Uint8Array([1]) })
  return source
}

/** A cache whose every image decodes to `side` x `side` RGBA, counting decodes */
function cacheOf(maxBytes: number, side = 16) {
  const counts = { decodes: 0 }
  const cache = new ImageCache({
    maxBytes,
    decode: async () => {
      counts.decodes += 1
      return { source: document.createElement('canvas'), width: side, height: side }
    },
  })
  return { cache, counts }
}

const placed = (b: Uint8Array, line: number): ImagePlacement => ({
  blob: b, line, col: 0, sourceRect: [0, 0, 16, 16], cellOffset: [0, 0], pixelSize: [16, 16], cellSpan: [2, 1], zIndex: 1,
})

beforeEach(() => installFrames())
afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('ImageCache over its cap', () => {
  it('stops fetching, decoding and repainting when the images in view do not all fit (D1)', async () => {
    const a = blob(0xa1)
    const b = blob(0xb2)
    const source = sourceWith(a, b)
    source.imagesGen = 1
    source.imagePlacements = [placed(a, 0), placed(b, 1)]
    const { cache, counts } = cacheOf(1536) // each image is 1024 bytes: one fits, two do not
    const { view, painter } = mountedView({ imageCache: cache }, source)
    source.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'a'), row(1, 'b')] }))
    for (let i = 0; i < 40; i += 1) {
      runFrames()
      await settled()
    }
    expect(source.blobsAsked.length).toBe(2)
    expect(counts.decodes).toBe(2)
    expect(framesWaiting()).toBe(0)
    expect(painter.scenes.length).toBeLessThan(6)
    expect(painter.scenes.at(-1)!.images!.length).toBe(1)
    expect(cache.bytesUsed).toBeLessThanOrEqual(1536)
    view.dispose()
  })

  it('never evicts an image in view for one that is not; an image in view displaces one only nearby', async () => {
    const [a, b, c] = [blob(1), blob(2), blob(3)]
    const source = sourceWith(a, b, c)
    const { cache } = cacheOf(2048)
    const owner = {}
    cache.retain(owner, [a], [c])
    await cache.ensure(source, a)
    await cache.ensure(source, c)
    expect(cache.size).toBe(2)

    // An unrequested image does not fit without evicting a requested one: it is dropped instead.
    await expect(cache.ensure(source, b)).resolves.toBeNull()
    expect(cache.get(a)).toBeDefined()
    expect(cache.get(c)).toBeDefined()

    // In view, it displaces the nearby one, which is then not fetched again while the view is unchanged.
    cache.retain(owner, [a, b], [c])
    expect(await cache.ensure(source, b)).not.toBeNull()
    expect(cache.get(c)).toBeUndefined()
    const asked = source.blobsAsked.length
    await expect(cache.ensure(source, c)).resolves.toBeNull()
    cache.retain(owner, [a, b], [c])
    await expect(cache.ensure(source, c)).resolves.toBeNull()
    expect(source.blobsAsked.length).toBe(asked)

    // When what is wanted changes, a key dropped for space is tried again.
    cache.retain(owner, [c], [])
    expect(await cache.ensure(source, c)).not.toBeNull()
    expect(source.blobsAsked.length).toBe(asked + 1)
    expect(cache.bytesUsed).toBeLessThanOrEqual(2048)
    cache.dispose()
  })

  it('keeps an image wanted by any one of several views sharing the cache', async () => {
    const [a, b] = [blob(1), blob(2)]
    const source = sourceWith(a, b)
    const { cache } = cacheOf(1536)
    const left = {}
    const right = {}
    cache.retain(left, [a], [])
    cache.retain(right, [b], [])
    await cache.ensure(source, a)
    await expect(cache.ensure(source, b)).resolves.toBeNull()
    expect(cache.get(a)).toBeDefined()
    cache.retain(left, [], [])
    expect(await cache.ensure(source, b)).not.toBeNull()
    expect(cache.get(a)).toBeUndefined()
    cache.dispose()
  })

  it('does not keep, or fetch again, a single image larger than the cap', async () => {
    const big = blob(9)
    const source = sourceWith(big)
    const { cache, counts } = cacheOf(1536, 32) // 32 x 32 RGBA = 4096 bytes
    await expect(cache.ensure(source, big)).resolves.toBeNull()
    expect(cache.size).toBe(0)
    expect(cache.bytesUsed).toBe(0)
    await expect(cache.ensure(source, big)).resolves.toBeNull()
    // Not even when what views want changes, which retries images merely dropped for space.
    cache.retain({}, [big], [])
    await expect(cache.ensure(source, big)).resolves.toBeNull()
    expect(source.blobsAsked.length).toBe(1)
    expect(counts.decodes).toBe(1)

    // Compressed bytes over the cap are refused before decoding.
    const fat = blob(8)
    source.blobs.set(blobHashToHex(fat), { blob: fat, encoding: 'png', bytes: new Uint8Array(1537) })
    await expect(cache.ensure(source, fat)).resolves.toBeNull()
    expect(counts.decodes).toBe(1)
    cache.dispose()
  })

  it('lets a paused view\'s images go, so a view sharing the cache can show its own', async () => {
    const [a, b] = [blob(1), blob(2)]
    const { cache } = cacheOf(1536)
    const first = sourceWith(a, b)
    first.imagesGen = 1
    first.imagePlacements = [placed(a, 0)]
    const second = sourceWith(a, b)
    second.imagesGen = 1
    second.imagePlacements = [placed(b, 0)]
    const left = mountedView({ imageCache: cache }, first)
    first.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'a')] }))
    for (let i = 0; i < 3; i += 1) { runFrames(); await settled() }
    expect(cache.get(a)).toBeDefined()

    left.view.unmount()
    const right = mountedView({ imageCache: cache }, second)
    second.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'b')] }))
    for (let i = 0; i < 3; i += 1) { runFrames(); await settled() }
    expect(cache.get(b)).toBeDefined()
    expect(right.painter.scenes.at(-1)!.images!.length).toBe(1)
    left.view.dispose()
    right.view.dispose()
  })
})

describe('the default PNG decoder', () => {
  /** A PNG signature and IHDR chunk declaring `width` x `height` */
  function pngHeader(width: number, height: number): Uint8Array {
    const bytes = new Uint8Array(33)
    bytes.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52])
    const view = new DataView(bytes.buffer)
    view.setUint32(16, width)
    view.setUint32(20, height)
    return bytes
  }

  it('refuses a PNG whose declared size could never fit before handing it to createImageBitmap', async () => {
    const decoded: Blob[] = []
    vi.stubGlobal('createImageBitmap', async (input: Blob) => {
      decoded.push(input)
      return { width: 16, height: 16, close() {} }
    })
    const [huge, small, notPng] = [blob(1), blob(2), blob(3)]
    const source = new FakeSource()
    source.blobs.set(blobHashToHex(huge), { blob: huge, encoding: 'png', bytes: pngHeader(20_000, 20_000) })
    source.blobs.set(blobHashToHex(small), { blob: small, encoding: 'png', bytes: pngHeader(16, 16) })
    source.blobs.set(blobHashToHex(notPng), { blob: notPng, encoding: 'png', bytes: new Uint8Array(33) })
    const cache = new ImageCache({ maxBytes: 64 * 1024 })

    await expect(cache.ensure(source, huge)).resolves.toBeNull()
    await expect(cache.ensure(source, notPng)).resolves.toBeNull()
    expect(decoded.length).toBe(0)
    expect(await cache.ensure(source, small)).not.toBeNull()
    expect(decoded.length).toBe(1)
    cache.dispose()
  })
})
