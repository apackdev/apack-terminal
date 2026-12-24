/**
 * Bounded content-addressed LRU image cache for v2 Kitty/Sixel placements.
 *
 * - Fetches compressed blobs (`png` or `zstdRgba`) over `TerminalSource.getImageBlob` (pipelined
 *   in 64 KiB chunks by `BrokerSessionSource`).
 * - Decodes validated single-frame PNGs off the JS main thread via `createImageBitmap(new Blob(...))`
 *   with zero main-thread RGBA copy loops.
 * - Enforces a hard client-side byte cap (`default 64 MiB`) and closes evicted `ImageBitmap`s.
 * - Never evicts an image a view asked to keep for its current paint (`retain`): one that does not fit
 *   is dropped and not fetched again until what is wanted changes, so a view whose images in view exceed
 *   the cap draws what fits instead of fetching, decoding and repainting forever.
 */
import { blobHashToHex, type ImageBlobData, type TerminalSource } from './source.ts'

export interface DecodedImage {
  readonly key: string
  readonly source: CanvasImageSource
  readonly width: number
  readonly height: number
  readonly byteSize: number
}

export interface ImageCacheOptions {
  /** Maximum decoded image bytes retained in memory (default 64 MiB). */
  readonly maxBytes?: number
  /** Optional custom PNG/Zstd-RGBA decoder (useful for tests or custom zstd WASM decoders). */
  readonly decode?: (blob: ImageBlobData) => Promise<{ readonly source: CanvasImageSource; readonly width: number; readonly height: number }>
}

const DEFAULT_MAX_BYTES = 64 * 1024 * 1024
const MAX_FAILED_PER_SOURCE = 1024
const MAX_DROPPED_FOR_SPACE = 4096
const MAX_CONCURRENT_DECODES = 4
const MAX_CONCURRENT_FETCHES = 8
const MAX_PENDING_FETCHES = 64

const PNG_SIGNATURE = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]
const IHDR = [0x49, 0x48, 0x44, 0x52]

/** The width and height a PNG's IHDR chunk declares, throwing when `bytes` does not start like a PNG. */
function pngSize(bytes: Uint8Array): { readonly width: number; readonly height: number } {
  if (bytes.length < 24 || PNG_SIGNATURE.some((b, i) => bytes[i] !== b) || IHDR.some((b, i) => bytes[12 + i] !== b)) {
    throw new Error('not a PNG')
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 24)
  return { width: view.getUint32(16), height: view.getUint32(20) }
}

async function defaultDecodeBlob(
  blob: ImageBlobData,
  maxPixelBytes: number,
): Promise<{ readonly source: CanvasImageSource; readonly width: number; readonly height: number }> {
  if (blob.encoding !== 'png') {
    throw new Error(`Image encoding '${blob.encoding}' requires a custom decode hook`)
  }
  // Bound what decoding would allocate before decoding: a few hundred bytes can declare gigapixels.
  const size = pngSize(blob.bytes)
  if (size.width * size.height * 4 > maxPixelBytes) {
    throw new Error(`PNG ${size.width}x${size.height} cannot fit the image cache`)
  }
  if (typeof createImageBitmap !== 'function') {
    throw new Error('createImageBitmap is unavailable in this environment')
  }
  const pngBytes = new Uint8Array(blob.bytes.length)
  pngBytes.set(blob.bytes)
  const bitmap = await createImageBitmap(new Blob([pngBytes], { type: 'image/png' }), {
    premultiplyAlpha: 'premultiply',
  })
  return { source: bitmap, width: bitmap.width, height: bitmap.height }
}

export class ImageCache {
  private readonly entries = new Map<string, DecodedImage>()
  private inflight = new WeakMap<TerminalSource, Map<string, Promise<DecodedImage | null>>>()
  private inflightCallbacks = new WeakMap<TerminalSource, Map<string, Set<() => void>>>()
  private failed = new WeakMap<TerminalSource, Set<string>>()
  private readonly evictListeners = new Set<(key: string) => void>()
  /** What each view asked to keep for its current paint: images in view, and images near it */
  private readonly wanted = new Map<object, { readonly visible: ReadonlySet<string>; readonly nearby: ReadonlySet<string> }>()
  /** Wanted keys that did not fit, not fetched again until what is wanted changes */
  private readonly droppedForSpace = new Set<string>()
  private readonly maxBytes: number
  private readonly decode: NonNullable<ImageCacheOptions['decode']>
  private usedBytes = 0
  private activeDecodes = 0
  private readonly decodeWaiters: Array<() => void> = []
  private activeFetches = 0
  private readonly fetchWaiters: Array<{
    readonly key: string
    readonly source: TerminalSource
    readonly wake: (granted: boolean) => void
  }> = []
  private readonly overflowCallbacks = new Set<() => void>()
  private disposed = false

  constructor(options: ImageCacheOptions = {}) {
    const rawMax = options.maxBytes ?? DEFAULT_MAX_BYTES
    this.maxBytes = Number.isFinite(rawMax) ? Math.max(1024, rawMax) : DEFAULT_MAX_BYTES
    this.decode = options.decode ?? ((blob) => defaultDecodeBlob(blob, this.maxBytes))
  }

  /**
   * Says which images `owner` (a view) draws in its current paint and which it prefetches nearby,
   * replacing what it said before; empty lists release it. An image in view is never evicted, and one
   * nearby only for an image in view. Any change lets keys dropped for space be tried again.
   */
  retain(owner: object, visible: Iterable<Uint8Array>, nearby: Iterable<Uint8Array>): void {
    if (this.disposed) return
    const inView = new Set<string>()
    for (const blob of visible) inView.add(blobHashToHex(blob))
    const near = new Set<string>()
    for (const blob of nearby) {
      const key = blobHashToHex(blob)
      if (!inView.has(key)) near.add(key)
    }
    const before = this.wanted.get(owner)
    if (inView.size === 0 && near.size === 0) this.wanted.delete(owner)
    else this.wanted.set(owner, { visible: inView, nearby: near })
    const same = (a: ReadonlySet<string>, b: ReadonlySet<string>) => a.size === b.size && [...a].every((k) => b.has(k))
    const empty: ReadonlySet<string> = new Set()
    if (!same(before?.visible ?? empty, inView) || !same(before?.nearby ?? empty, near)) this.droppedForSpace.clear()
  }

  /** Whether any view wants `key` in view, nearby, or not at all */
  private wantOf(key: string): 'visible' | 'nearby' | null {
    let nearby = false
    for (const { visible, nearby: near } of this.wanted.values()) {
      if (visible.has(key)) return 'visible'
      if (near.has(key)) nearby = true
    }
    return nearby ? 'nearby' : null
  }

  private dropForSpace(key: string): void {
    this.droppedForSpace.delete(key)
    this.droppedForSpace.add(key)
    if (this.droppedForSpace.size > MAX_DROPPED_FOR_SPACE) {
      this.droppedForSpace.delete(this.droppedForSpace.values().next().value!)
    }
  }

  private wakeNextFetchWaiter(): void {
    if (this.fetchWaiters.length === 0) return
    // Prioritize visible placements ahead of nearby prefetches so a frame with many images
    // always loads what is on screen first (`H6`).
    let pick = -1
    for (let i = 0; i < this.fetchWaiters.length; i += 1) {
      const w = this.wantOf(this.fetchWaiters[i]!.key)
      if (w === 'visible') {
        pick = i
        break
      }
      if (w === 'nearby' && pick === -1) pick = i
    }
    if (pick === -1) pick = 0
    const next = this.fetchWaiters.splice(pick, 1)[0]!
    next.wake(true)
  }

  private async acquireFetchSlot(source: TerminalSource, key: string): Promise<boolean> {
    if (this.disposed) return false
    if (this.activeFetches < MAX_CONCURRENT_FETCHES) {
      this.activeFetches += 1
      return true
    }
    // Slot ownership transfers atomically from `releaseFetchSlot()` when `granted === true`:
    // never re-check `activeFetches` or re-push onto `fetchWaiters` (prevents synchronous slot
    // stealing / priority inversion and unbounded `fetchWaiters` growth past `MAX_PENDING_FETCHES`).
    const granted = await new Promise<boolean>((resolve) => {
      this.fetchWaiters.push({ key, source, wake: resolve })
    })
    if (!granted) return false
    if (this.disposed) {
      this.activeFetches = Math.max(0, this.activeFetches - 1)
      return false
    }
    return true
  }

  private releaseFetchSlot(): void {
    if (this.fetchWaiters.length > 0 && !this.disposed) {
      // Transfer the held slot atomically to the highest-priority waiter (activeFetches unchanged).
      this.wakeNextFetchWaiter()
      return
    }
    this.activeFetches = Math.max(0, this.activeFetches - 1)
    // Flush shed overflow callbacks as soon as the waiter queue drains and ANY fetch slot opens
    // (not only when `activeFetches === 0`, preventing starvation while a slow fetch stays active).
    if (
      this.fetchWaiters.length === 0
      && this.activeFetches < MAX_CONCURRENT_FETCHES
      && !this.disposed
      && this.overflowCallbacks.size > 0
    ) {
      const callbacks = [...this.overflowCallbacks]
      this.overflowCallbacks.clear()
      for (const cb of callbacks) {
        if (this.disposed) break
        try {
          cb()
        } catch {
          // Isolate callback failures so sibling views still repaint and retry shed images.
        }
      }
    }
  }

  private async runBoundedDecode(
    data: ImageBlobData,
  ): Promise<{ readonly source: CanvasImageSource; readonly width: number; readonly height: number } | null> {
    while (!this.disposed && this.activeDecodes >= MAX_CONCURRENT_DECODES) {
      await new Promise<void>((resolve) => {
        this.decodeWaiters.push(resolve)
      })
    }
    if (this.disposed) return null
    this.activeDecodes += 1
    try {
      return await this.decode(data)
    } finally {
      this.activeDecodes -= 1
      const next = this.decodeWaiters.shift()
      if (next) next()
    }
  }

  /** Subscribes to key evictions, replacements, and cache disposal so painters can free GPU textures. */
  onEvict(listener: (key: string) => void): () => void {
    this.evictListeners.add(listener)
    return () => {
      this.evictListeners.delete(listener)
    }
  }

  private notifyEvict(key: string): void {
    for (const listener of [...this.evictListeners]) {
      try {
        listener(key)
      } catch {
        // Isolate listener failures so sibling views still release GPU textures and ImageBitmaps always close.
      }
    }
  }

  private inflightFor(source: TerminalSource): Map<string, Promise<DecodedImage | null>> {
    let map = this.inflight.get(source)
    if (!map) {
      map = new Map()
      this.inflight.set(source, map)
    }
    return map
  }

  private callbacksFor(source: TerminalSource): Map<string, Set<() => void>> {
    let map = this.inflightCallbacks.get(source)
    if (!map) {
      map = new Map()
      this.inflightCallbacks.set(source, map)
    }
    return map
  }

  private recordFailed(source: TerminalSource, key: string): void {
    if (this.disposed) return
    let set = this.failed.get(source)
    if (!set) {
      set = new Set()
      this.failed.set(source, set)
    }
    set.delete(key)
    set.add(key)
    while (set.size > MAX_FAILED_PER_SOURCE) {
      const oldest = set.values().next().value
      if (oldest === undefined) break
      set.delete(oldest)
    }
  }

  /** Clears negative-cached failures for `source` (e.g. when a session's `imagesGen` changes). */
  clearFailed(source: TerminalSource): void {
    this.failed.delete(source)
  }

  get bytesUsed(): number {
    return this.usedBytes
  }

  get size(): number {
    return this.entries.size
  }

  /** Synchronously returns a cached `DecodedImage` (bumping its LRU recency), or `undefined`. */
  get(blob: Uint8Array): DecodedImage | undefined {
    const key = blobHashToHex(blob)
    const hit = this.entries.get(key)
    if (!hit) return undefined
    this.entries.delete(key)
    this.entries.set(key, hit)
    return hit
  }

  /** Requests & decodes `blob` once per source (deduplicating concurrent callers), calling `onReady` when loaded. */
  ensure(source: TerminalSource, blob: Uint8Array, onReady?: () => void): Promise<DecodedImage | null> {
    if (this.disposed) return Promise.resolve(null)
    const key = blobHashToHex(blob)
    const cached = this.entries.get(key)
    if (cached) return Promise.resolve(cached)
    if (this.failed.get(source)?.has(key) || this.droppedForSpace.has(key)) return Promise.resolve(null)

    const sourceInflight = this.inflightFor(source)
    const sourceCallbacks = this.callbacksFor(source)
    const existing = sourceInflight.get(key)
    if (existing) {
      if (onReady) sourceCallbacks.get(key)?.add(onReady)
      return existing
    }
    if (this.activeFetches >= MAX_CONCURRENT_FETCHES && this.fetchWaiters.length >= MAX_PENDING_FETCHES) {
      let preempted = false
      if (this.wantOf(key) === 'visible') {
        for (let i = this.fetchWaiters.length - 1; i >= 0; i -= 1) {
          if (this.wantOf(this.fetchWaiters[i]!.key) !== 'visible') {
            const victim = this.fetchWaiters.splice(i, 1)[0]!
            // Clear the preempted waiter from inflight maps synchronously and preserve its
            // callbacks in `overflowCallbacks` so a concurrent scroll into view never attaches to
            // a doomed promise or drops its repaint callback.
            this.inflight.get(victim.source)?.delete(victim.key)
            const victimCbs = this.inflightCallbacks.get(victim.source)?.get(victim.key)
            this.inflightCallbacks.get(victim.source)?.delete(victim.key)
            if (victimCbs) {
              for (const cb of victimCbs) {
                if (this.overflowCallbacks.size < MAX_PENDING_FETCHES) this.overflowCallbacks.add(cb)
              }
            }
            victim.wake(false)
            preempted = true
            break
          }
        }
      }
      if (!preempted) {
        if (onReady && this.overflowCallbacks.size < MAX_PENDING_FETCHES) {
          this.overflowCallbacks.add(onReady)
        }
        return Promise.resolve(null)
      }
    }

    const callbacks = new Set<() => void>()
    if (onReady) callbacks.add(onReady)
    sourceCallbacks.set(key, callbacks)

    let settled = false
    let selfPromise: Promise<DecodedImage | null> | undefined
    const promise = (async (): Promise<DecodedImage | null> => {
      let entry: DecodedImage | null = null
      let waiting: Set<() => void> | undefined
      let slotHeld = false
      try {
        slotHeld = await this.acquireFetchSlot(source, key)
        if (!slotHeld || this.disposed) return null
        const alreadyCached = this.entries.get(key)
        if (alreadyCached) {
          entry = alreadyCached
          waiting = sourceCallbacks.get(key)
        } else if (this.failed.get(source)?.has(key) || this.droppedForSpace.has(key)) {
          return null
        } else {
          const data = await source.getImageBlob(blob)
          if (this.disposed) return null
          if (data.bytes.length > this.maxBytes) {
            this.recordFailed(source, key)
            return null
          }
          const decoded = await this.runBoundedDecode(data)
          if (!decoded) return null
          if (this.disposed) {
            closeIfBitmap(decoded.source)
            return null
          }
          const validDims =
            Number.isFinite(decoded.width)
            && Number.isFinite(decoded.height)
            && decoded.width > 0
            && decoded.height > 0
          const pixelBytes = validDims ? decoded.width * decoded.height * 4 : Number.NaN
          // An image that alone exceeds the cap can never be kept: refused like a failure, not fetched again.
          if (!validDims || !Number.isFinite(pixelBytes) || pixelBytes > this.maxBytes) {
            closeIfBitmap(decoded.source)
            this.recordFailed(source, key)
            return null
          }
          const existingEntry = this.entries.get(key)
          if (existingEntry) {
            closeIfBitmap(decoded.source)
            entry = existingEntry
          } else {
            const byteSize = Math.max(data.bytes.length, pixelBytes)
            const made: DecodedImage = {
              key,
              source: decoded.source,
              width: decoded.width,
              height: decoded.height,
              byteSize,
            }
            if (!this.insert(made)) return null
            entry = made
          }
          waiting = sourceCallbacks.get(key)
        }
      } catch {
        this.recordFailed(source, key)
        return null
      } finally {
        settled = true
        // Only delete inflight entries that still belong to THIS promise (preemption may have
        // already replaced them with a fresh visible retry), and clean up BEFORE releasing the
        // fetch slot so overflow callbacks see clean inflight state.
        if (sourceInflight.get(key) === selfPromise) sourceInflight.delete(key)
        if (sourceCallbacks.get(key) === callbacks) sourceCallbacks.delete(key)
        if (slotHeld) this.releaseFetchSlot()
      }

      if (this.disposed) return null
      if (waiting) {
        for (const cb of [...waiting]) {
          if (this.disposed) return null
          try {
            cb()
          } catch {
            // Isolate callback failures so a decoded entry stays cached and sibling callers still run.
          }
        }
      }
      return this.disposed ? null : entry
    })()

    selfPromise = promise
    if (!settled) sourceInflight.set(key, promise)
    return promise
  }

  /**
   * Adds `entry`, evicting least-recently-used images no view wants, then (for an image in view) ones
   * only wanted nearby. When that is not enough, `entry` is not kept: answers whether it was.
   */
  private insert(entry: DecodedImage): boolean {
    const prev = this.entries.get(entry.key)
    if (prev) {
      this.usedBytes -= prev.byteSize
      this.entries.delete(entry.key)
      this.notifyEvict(entry.key)
      closeIfBitmap(prev.source)
    }
    const want = this.wantOf(entry.key)
    // Check whether evictable entries can actually free enough space BEFORE evicting any `nearby`
    // entry, so an oversized/unfit entry never needlessly drops cached nearby images.
    if (this.usedBytes + entry.byteSize > this.maxBytes) {
      let evictable = 0
      for (const [k, existing] of this.entries) {
        const w = this.wantOf(k)
        if (w === null || (w === 'nearby' && want === 'visible')) evictable += existing.byteSize
      }
      if (this.usedBytes - evictable + entry.byteSize > this.maxBytes) {
        closeIfBitmap(entry.source)
        this.dropForSpace(entry.key)
        return false
      }
    }
    this.entries.set(entry.key, entry)
    this.usedBytes += entry.byteSize
    while (this.usedBytes > this.maxBytes) {
      const victim = this.victimFor(entry.key, want)
      if (victim === undefined) {
        this.entries.delete(entry.key)
        this.usedBytes -= entry.byteSize
        closeIfBitmap(entry.source)
        this.dropForSpace(entry.key)
        return false
      }
      const evicted = this.entries.get(victim)!
      this.entries.delete(victim)
      this.usedBytes -= evicted.byteSize
      this.notifyEvict(victim)
      closeIfBitmap(evicted.source)
      // Still wanted nearby: asking for it again would only evict something else.
      if (this.wantOf(victim) !== null) this.dropForSpace(victim)
    }
    return true
  }

  /** The least recently used image that may make room for `key`, wanted as `want` */
  private victimFor(key: string, want: 'visible' | 'nearby' | null): string | undefined {
    let nearby: string | undefined
    for (const candidate of this.entries.keys()) {
      if (candidate === key) continue
      const candidateWant = this.wantOf(candidate)
      if (candidateWant === null) return candidate
      if (candidateWant === 'nearby' && want === 'visible') nearby ??= candidate
    }
    return nearby
  }

  dispose(): void {
    this.disposed = true
    for (const waiter of this.fetchWaiters.splice(0)) waiter.wake(false)
    this.overflowCallbacks.clear()
    for (const wake of this.decodeWaiters.splice(0)) wake()
    const keys = [...this.entries.keys()]
    const sources = [...this.entries.values()].map((e) => e.source)
    this.entries.clear()
    this.inflight = new WeakMap()
    this.inflightCallbacks = new WeakMap()
    this.failed = new WeakMap()
    this.wanted.clear()
    this.droppedForSpace.clear()
    this.usedBytes = 0
    for (const key of keys) this.notifyEvict(key)
    for (const source of sources) closeIfBitmap(source)
    this.evictListeners.clear()
  }
}

function closeIfBitmap(source: CanvasImageSource): void {
  if (typeof source === 'object' && source !== null && 'close' in source && typeof source.close === 'function') {
    source.close()
  }
}
