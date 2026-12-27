import { Timer, type Clock } from './clock.ts'
import { drawRow, rowPlainText, type RowDrawing, type SelectedCells, type Theme } from './draw.ts'
import { type ImageCache } from './images.ts'
import { type Input } from './input.ts'
import { MAX_JOINED_CELLS, isWrapped } from './links.ts'
import { resolveLocalRow } from './local-query.ts'
import { type Painter, type Scene } from './painter.ts'
import { PAGE_LINES, type RowStore } from './row-store.ts'
import { type Selection } from './selection.ts'
import {
  PackedStyleFlag,
  type CursorShape,
  type FrameUpdate,
  type ImagePlacement,
  type PackedRow,
  type TerminalSource,
} from './source.ts'
import { type Viewport } from './viewport.ts'
import { type CommandFoldController } from './view-commands.ts'
import { type PointerController } from './view-pointer.ts'
import { type SearchController } from './view-search.ts'
import { LOST_ROW, MIRROR_DEBOUNCE_MS, blinksIn, cellAtColumn } from './view-types.ts'

/** How long after a failed request for the image list it is asked for again, once. */
export const IMAGES_RETRY_MS = 1000

interface KeptDrawing {
  readonly row: PackedRow
  readonly selVer: number
  readonly matchVer: number
  readonly hoverVer: number
  readonly blinkedOff: boolean
  readonly drawing: RowDrawing
}

export interface RenderHost {
  readonly element: HTMLDivElement
  readonly mirror: HTMLDivElement
  readonly painter: Painter
  readonly imageCache: ImageCache
  readonly input: Input
  readonly source: TerminalSource
  readonly store: RowStore
  readonly viewport: Viewport
  readonly selection: Selection
  readonly search: SearchController
  readonly commands: CommandFoldController
  readonly pointer: PointerController
  /** The gutter as it is drawn. */
  gutter(): number
  theme(): Theme
  isDisposed(): boolean
  isEnded(): boolean
  isListening(): boolean
  isFocused(): boolean
  isCursorShown(): boolean
  isTextShown(): boolean
  cursorInactive(): CursorShape
  blinkText(inView: boolean): void
  schedule(): void
}

function hasLineInRange(sorted: readonly number[], start: number, end: number): boolean {
  let lo = 0
  let hi = sorted.length
  while (lo < hi) {
    const mid = (lo + hi) >> 1
    if (sorted[mid]! < start) lo = mid + 1
    else hi = mid
  }
  return lo < sorted.length && sorted[lo]! < end
}

/**
 * Owns the dirty-checked `RowDrawing` cache, paged history prefetching, Kitty image texture
 * demand/compositing, lazy DOM mirror coalescing, and per-frame `Scene` assembly.
 */
export class ViewRenderer {
  private readonly drawings = new Map<number, KeptDrawing>()
  private readonly asking = new Set<number>()
  private readonly mirrorTimer: Timer
  private readonly imagesRetry: Timer
  private mirrorDirty = false
  private lastLayoutLines: number[] = []
  private readonly mirrored: Array<PackedRow | null | undefined> = []
  private drawnSeq = -1
  private placements: readonly ImagePlacement[] = []
  private imagesGenSeen = -1
  private readonly schedulePaint: () => void

  constructor(private readonly host: RenderHost, clock: Clock) {
    this.mirrorTimer = new Timer(clock)
    this.imagesRetry = new Timer(clock)
    this.schedulePaint = () => this.host.schedule()
  }

  clearDrawings(): void {
    this.drawings.clear()
  }

  deleteDrawing(line: number): void {
    this.drawings.delete(line)
  }

  cancelMirrorTimer(): void {
    this.mirrorTimer.cancel()
  }

  resetForEpoch(): void {
    this.drawings.clear()
    this.asking.clear()
    this.placements = []
    this.imagesGenSeen = -1
    this.imagesRetry.cancel()
  }

  syncFrameImages(frame: FrameUpdate, retry = true): void {
    if (frame.imagesGen === this.imagesGenSeen) return
    this.imagesRetry.cancel()
    const targetGen = (this.imagesGenSeen = frame.imagesGen)
    this.host.imageCache.clearFailed(this.host.source)
    const epoch = frame.epoch
    void this.host.source.images().then((reply) => {
      if (this.host.isDisposed() || epoch !== this.host.store.epoch || targetGen !== this.imagesGenSeen) return
      this.placements = reply.placements
      this.wantPicturesInView()
      this.host.schedule()
    }, () => {
      if (epoch !== this.host.store.epoch || this.imagesGenSeen !== targetGen) return
      this.imagesGenSeen = -1
      // The next frame asks again, but an idle session may never send one.
      if (retry && this.host.isListening() && !this.host.isEnded()) {
        this.imagesRetry.arm(IMAGES_RETRY_MS, () => {
          if (!this.host.isEnded()) this.syncFrameImages(frame, false)
        })
      }
    })
  }

  wantPicturesInView(): void {
    const { lines } = this.host.commands.layout()
    if (lines.length === 0) return
    const { visible, nearby } = this.windowLines(lines)
    this.wantPictures(visible, nearby)
  }

  paint(frame: FrameUpdate): void {
    const { first, lines } = this.host.commands.layout()
    const span = lines.length > 0 ? lines[lines.length - 1]! - first + 1 : 0
    // What this paint draws is what hover and Cmd/Ctrl-click resolve against until the next one.
    const drawn = new Map<number, PackedRow | null>()
    for (const line of lines) {
      const row = this.host.commands.foldStartingAt(line) ? undefined : this.host.store.row(line)
      if (row) drawn.set(line, row)
    }
    this.addContinuations(drawn, lines, frame.size.cols)
    const { cellWidth, cellHeight } = this.host.painter.metrics
    this.host.pointer.commitPainted({
      lines,
      offset: this.host.viewport.offset,
      rows: drawn,
      columns: frame.size.cols,
      rowCount: frame.size.rows,
      cellWidth,
      cellHeight,
    })

    let blinking = false
    for (const line of lines) {
      if (this.host.commands.foldStartingAt(line)) continue
      const row = this.host.store.row(line)
      if (row !== undefined && blinksIn(row)) {
        blinking = true
        break
      }
    }
    this.host.blinkText(blinking)

    const theme = this.host.theme()
    const rows: Array<RowDrawing | null> = lines.map((line) => {
      const fold = this.host.commands.foldStartingAt(line)
      return fold ? this.host.commands.foldDrawing(fold, theme) : this.drawingOf(line)
    })

    if (lines.length > 0) {
      const { visible, nearby, all } = this.windowLines(lines)
      const keep = new Set(all)
      for (const line of this.drawings.keys()) {
        if (!keep.has(line)) this.drawings.delete(line)
      }
      // While following live output at the bottom, only fetch missing visible lines so rows that
      // just scrolled off into `nearby` (marked `doubted` in RowStore) do not trigger continuous
      // `FetchRows` + rAF churn; prefetch `all` once the user scrolls up into scrollback.
      this.ask(this.host.viewport.following ? visible : all)
      this.wantPictures(visible, nearby)
    }

    const cursor = this.cursorIn(frame, lines)
    const scene: Scene = {
      theme,
      epoch: this.host.store.epoch,
      rows,
      offset: this.host.viewport.offset,
      scrollPosition: this.host.viewport.rowsBetween(0, this.host.viewport.top),
      cursor,
      marks: this.host.commands.marksIn(first, lines, theme),
      images: this.imagesIn(first, span, lines),
    }
    this.host.painter.paint(scene)
    this.afterPaint(frame, first, lines)
  }

  /**
   * Adds the rows that the wrapped lines among `lines` go on into where those are not drawn, so a link is read
   * whole. A row that is not loaded, or is still to be checked against the history, is left out.
   */
  private addContinuations(rows: Map<number, PackedRow | null>, lines: readonly number[], columns: number): void {
    const { store } = this.host
    const most = Math.ceil(MAX_JOINED_CELLS / Math.max(1, columns))
    const known = (line: number) =>
      line < store.oldest || line >= store.end ? null : resolveLocalRow(store, line)
    for (const line of lines) {
      if (!rows.has(line)) continue
      for (let above = line - 1; line - above <= most && !rows.has(above); above -= 1) {
        // One that was not wrapped when it scrolled off starts no link that goes on below it, checked or not.
        const held = store.row(above)
        const row = held && !isWrapped(held) ? held : known(above)
        if (row === undefined) break
        rows.set(above, row)
        if (row === null || !isWrapped(row)) break
      }
      for (let last = line; last - line < most && !rows.has(last + 1); last += 1) {
        const row = rows.get(last)
        const next = row && isWrapped(row) ? known(last + 1) : undefined
        if (next === undefined) break
        rows.set(last + 1, next)
      }
    }
  }

  /** Asks for the history row at `line`, with whatever else its page is missing. */
  load(line: number): void {
    if (!this.host.isEnded()) this.askPage(Math.floor(line / PAGE_LINES))
  }

  /** Synchronously flushes any pending lazy DOM mirror updates (useful for a11y/tests). */
  flushMirror(): void {
    this.mirrorTimer.cancel()
    this.mirrorDirty = false
    const lines = this.lastLayoutLines
    const count = lines.length
    const mirror = this.host.mirror
    while (mirror.childElementCount < count) mirror.appendChild(document.createElement('div'))
    while (mirror.childElementCount > count) mirror.lastElementChild!.remove()
    this.mirrored.length = count
    for (let index = 0; index < count; index += 1) {
      const line = lines[index]!
      const fold = this.host.commands.foldStartingAt(line)
      const row = fold ? this.host.commands.foldRow(fold) : (this.rowOf(line) ?? null)
      if (this.mirrored[index] === row) continue
      this.mirrored[index] = row
      mirror.children[index]!.textContent = row ? rowPlainText(row) : ''
    }
  }

  /**
   * Collects the drawn `lines` plus up to `lines.length` non-hidden rows above and below via
   * `viewport.stepRows`, bounding prefetch/cache retention to `O(screenRows)` even across huge folds.
   */
  private windowLines(lines: readonly number[]): {
    readonly visible: readonly number[]
    readonly nearby: readonly number[]
    readonly all: readonly number[]
  } {
    const count = lines.length
    if (count === 0) return { visible: [], nearby: [], all: [] }
    const oldest = this.host.store.oldest
    const newest = this.host.store.firstActive + this.host.store.screenRows - 1
    const above: number[] = []
    let cur = lines[0]!
    for (let i = 0; i < count; i += 1) {
      const prev = Math.floor(this.host.viewport.stepRows(cur, -1))
      if (prev >= cur || prev < oldest) break
      above.push(prev)
      cur = prev
    }
    above.reverse()
    const below: number[] = []
    cur = lines[count - 1]!
    for (let i = 0; i < count; i += 1) {
      const next = Math.floor(this.host.viewport.stepRows(cur, 1))
      if (next <= cur || next > newest) break
      below.push(next)
      cur = next
    }
    const nearby = [...above, ...below]
    const all = [...above, ...lines, ...below]
    return { visible: lines, nearby, all }
  }

  /** Row span of an anchored placement, accounting for pixel-sized (`cellSpan[1] === 0`) placements. */
  private placementRowSpan(placement: ImagePlacement, cellHeight: number): number {
    const spanRows = placement.cellSpan[1]
    if (spanRows > 0) return spanRows
    const rawPxH = placement.pixelSize[1]
    if (Number.isFinite(rawPxH) && rawPxH > 0 && cellHeight > 0) {
      const rawOffY = placement.cellOffset[1]
      const maxOffY = Math.max(0, cellHeight - 1)
      const offY = Number.isFinite(rawOffY) ? Math.min(Math.max(0, rawOffY), maxOffY) : 0
      return Math.max(1, Math.ceil((rawPxH + offY) / cellHeight))
    }
    return 1
  }

  /**
   * Asks the cache for the images on `visible` lines and on up to a screen's worth of non-hidden
   * `nearby` rows either side, skipping folded interiors so a huge fold never triggers an O(fold) scan.
   */
  private wantPictures(visible: readonly number[], nearby: readonly number[]): void {
    if (this.host.isEnded() || !this.host.isListening() || visible.length === 0) return
    const { cellHeight } = this.host.painter.metrics
    const visibleBlobs: Uint8Array[] = []
    const nearbyBlobs: Uint8Array[] = []
    for (const placement of this.placements) {
      if (!Number.isFinite(placement.line) || !Number.isFinite(placement.cellSpan[1])) continue
      if (this.host.commands.hiddenIn(placement.line) || this.host.commands.foldStartingAt(placement.line)) continue
      const pRows = this.placementRowSpan(placement, cellHeight)
      const end = placement.line + pRows
      if (hasLineInRange(visible, placement.line, end)) {
        visibleBlobs.push(placement.blob)
      } else if (hasLineInRange(nearby, placement.line, end)) {
        nearbyBlobs.push(placement.blob)
      }
    }
    for (const line of visible) {
      if (this.host.commands.foldStartingAt(line)) continue
      const pieces = this.host.store.row(line)?.pieces
      if (!pieces) continue
      for (const piece of pieces) visibleBlobs.push(piece.blob)
    }
    for (const line of nearby) {
      if (this.host.commands.foldStartingAt(line)) continue
      const pieces = this.host.store.row(line)?.pieces
      if (!pieces) continue
      for (const piece of pieces) nearbyBlobs.push(piece.blob)
    }
    this.host.imageCache.retain(this, visibleBlobs, nearbyBlobs)
    for (const blob of [...visibleBlobs, ...nearbyBlobs]) {
      void this.host.imageCache.ensure(this.host.source, blob, this.schedulePaint)
    }
  }

  /** Tells the cache this view keeps no images now (paused or disposed), so it may evict them. */
  releasePictures(): void {
    this.imagesRetry.cancel()
    this.host.imageCache.retain(this, [], [])
  }

  private imagesIn(first: number, span: number, lines: number[]): NonNullable<Scene['images']> {
    const { cellWidth, cellHeight } = this.host.painter.metrics
    const images: Array<NonNullable<Scene['images']>[number] & { z: number }> = []

    // 1. Placeholder pieces on visible rows (drawn under text at z = -1)
    for (const line of lines) {
      const row = this.host.store.row(line)
      if (!row?.pieces || this.host.commands.foldStartingAt(line)) continue
      const top = this.host.viewport.rowsBetween(first, line) * cellHeight
      for (const piece of row.pieces) {
        const decoded = this.host.imageCache.get(piece.blob)
        if (!decoded) continue
        if (!Number.isFinite(piece.colStart) || piece.colStart < 0) continue
        if (!Number.isFinite(piece.colLen) || piece.colLen <= 0) continue
        const [rawSx, rawSy, rawSw, rawSh] = piece.srcRect
        const sx = Number.isFinite(rawSx) ? Math.min(Math.max(0, rawSx), decoded.width) : 0
        const sy = Number.isFinite(rawSy) ? Math.min(Math.max(0, rawSy), decoded.height) : 0
        const availW = decoded.width - sx
        const availH = decoded.height - sy
        const sw = Number.isFinite(rawSw) && rawSw > 0 ? Math.min(rawSw, availW) : availW
        const sh = Number.isFinite(rawSh) && rawSh > 0 ? Math.min(rawSh, availH) : availH
        if (!(sw > 0) || !(sh > 0)) continue
        const [rawDstW, rawDstH] = piece.dstPx
        const maxDstW = piece.colLen * cellWidth
        const dstW = Number.isFinite(rawDstW) && rawDstW > 0 ? rawDstW : 0
        const dstH = Number.isFinite(rawDstH) && rawDstH > 0 ? rawDstH : 0
        const width = dstW > 0 ? Math.min(dstW, maxDstW) : maxDstW
        const height = dstH > 0 ? Math.min(dstH, cellHeight) : cellHeight
        if (!(width > 0) || !(height > 0)) continue
        images.push({
          key: decoded.key,
          picture: decoded.source,
          x: piece.colStart * cellWidth,
          y: top,
          width,
          height,
          source: { x: sx, y: sy, width: sw, height: sh },
          above: false,
          z: -1,
        })
      }
    }

    // 2. Anchored placements from `source.images()`
    for (const placement of this.placements) {
      if (!Number.isFinite(placement.line) || !Number.isFinite(placement.col)) continue
      const [spanCols, spanRows] = placement.cellSpan
      if (!Number.isFinite(spanCols) || !Number.isFinite(spanRows)) continue
      if (!Number.isFinite(placement.zIndex)) continue
      const pRows = this.placementRowSpan(placement, cellHeight)
      if (placement.line + pRows <= first || placement.line >= first + span) continue
      if (this.host.commands.hiddenIn(placement.line) || this.host.commands.foldStartingAt(placement.line)) continue
      const decoded = this.host.imageCache.get(placement.blob)
      if (!decoded) continue
      const [rawSx, rawSy, rawSw, rawSh] = placement.sourceRect
      const sx = Number.isFinite(rawSx) ? Math.min(Math.max(0, rawSx), decoded.width) : 0
      const sy = Number.isFinite(rawSy) ? Math.min(Math.max(0, rawSy), decoded.height) : 0
      const availW = decoded.width - sx
      const availH = decoded.height - sy
      const sw = Number.isFinite(rawSw) && rawSw > 0 ? Math.min(rawSw, availW) : availW
      const sh = Number.isFinite(rawSh) && rawSh > 0 ? Math.min(rawSh, availH) : availH
      if (!(sw > 0) || !(sh > 0)) continue
      const [rawOffX, rawOffY] = placement.cellOffset
      const maxOffX = Math.max(0, cellWidth - 1)
      const maxOffY = Math.max(0, cellHeight - 1)
      const offX = Number.isFinite(rawOffX) ? Math.min(Math.max(0, rawOffX), maxOffX) : 0
      const offY = Number.isFinite(rawOffY) ? Math.min(Math.max(0, rawOffY), maxOffY) : 0
      const [rawPxW, rawPxH] = placement.pixelSize
      const pxW = Number.isFinite(rawPxW) && rawPxW > 0 ? rawPxW : 0
      const pxH = Number.isFinite(rawPxH) && rawPxH > 0 ? rawPxH : 0
      const maxW = spanCols > 0 ? Math.max(0, spanCols * cellWidth - offX) : pxW
      const maxH = spanRows > 0 ? Math.max(0, spanRows * cellHeight - offY) : pxH
      const width = spanCols > 0 ? (pxW > 0 ? Math.min(pxW, maxW) : maxW) : pxW
      const height = spanRows > 0 ? (pxH > 0 ? Math.min(pxH, maxH) : maxH) : pxH
      if (!(width > 0) || !(height > 0)) continue
      let x = placement.col * cellWidth + offX
      let drawW = width
      let cropX = sx
      let cropW = sw
      if (x < 0) {
        const clipped = -x
        if (clipped >= drawW) continue
        const frac = clipped / drawW
        cropX += cropW * frac
        cropW -= cropW * frac
        drawW -= clipped
        x = 0
      }
      images.push({
        key: decoded.key,
        picture: decoded.source,
        x,
        y: this.host.viewport.rowsBetween(first, placement.line) * cellHeight + offY,
        width: drawW,
        height,
        source: { x: cropX, y: sy, width: cropW, height: sh },
        above: placement.zIndex >= 0,
        z: placement.zIndex,
      })
    }

    return images.sort((a, b) => a.z - b.z)
  }

  private afterPaint(frame: FrameUpdate, first: number, lines: number[]): void {
    this.lastLayoutLines = lines
    // Populate DOM mirror synchronously on initial empty paint, then coalesce at 200 ms via Clock
    if (this.host.mirror.childElementCount === 0 && lines.length > 0) {
      this.flushMirror()
    } else {
      this.mirrorDirty = true
      if (!this.mirrorTimer.active) {
        this.mirrorTimer.arm(MIRROR_DEBOUNCE_MS, () => {
          if (this.mirrorDirty && !this.host.isDisposed()) this.flushMirror()
        })
      }
    }

    this.host.pointer.updateThumb()

    const { cellWidth, cellHeight } = this.host.painter.metrics
    const cursorLine = frame.firstActiveLine + frame.cursor.row
    const row = this.host.viewport.rowsBetween(first, this.host.commands.hiddenIn(cursorLine)?.first ?? cursorLine)
    this.host.input.moveTo(
      this.host.gutter() + frame.cursor.col * cellWidth,
      Math.max(0, row - this.host.viewport.offset) * cellHeight,
      cellHeight,
    )

    if (frame.seq !== this.drawnSeq) {
      this.drawnSeq = frame.seq
      this.host.element.dataset.terminalDrawn = String(frame.seq)
    }
  }

  /** What is shown on `line`, which for history nobody can load any more is that it is unavailable. */
  private rowOf(line: number): PackedRow | undefined {
    return this.host.store.row(line) ?? (this.host.store.isLost(line) ? LOST_ROW : undefined)
  }

  private drawingOf(line: number): RowDrawing | null {
    const row = this.rowOf(line)
    if (!row) return null
    const selVer = this.host.selection.version
    const matchVer = this.host.search.version
    const hoverVer = this.host.pointer.hoverVersion
    const blinkedOff = !this.host.isTextShown() && blinksIn(row)

    const kept = this.drawings.get(line)
    if (
      kept
      && kept.row === row
      && kept.selVer === selVer
      && kept.matchVer === matchVer
      && kept.hoverVer === hoverVer
      && kept.blinkedOff === blinkedOff
    ) {
      return kept.drawing
    }

    const theme = this.host.theme()
    const selected: SelectedCells | undefined = this.host.selection.on(line)
    const hovered = this.host.pointer.hoveredRunsOn(line)
    const matched = this.host.search.hasMatches ? this.host.search.matchesOn(line) : []
    const { matchBackground = 0x623315, currentMatchBackground = 0x9e6a03 } = theme
    const found = matched.map((m) => ({
      from: m.from,
      to: m.to,
      color: m.current ? currentMatchBackground : matchBackground,
    }))
    let drawing = drawRow(row, theme, selected, blinkedOff, found)
    if (hovered.length > 0) {
      drawing = {
        ...drawing,
        lines: [
          ...drawing.lines,
          ...hovered.map((run) => ({
            kind: 'single' as const,
            column: run.from,
            cells: run.to - run.from,
            color: theme.foreground,
          })),
        ],
      }
    }
    this.drawings.set(line, { row, selVer, matchVer, hoverVer, blinkedOff, drawing })
    return drawing
  }

  private ask(lines: readonly number[]): void {
    if (this.host.isEnded() || lines.length === 0) return
    // Group sorted visible + nearby non-fold lines into contiguous runs so folded interiors never
    // trigger `fetchRows` RPCs.
    let runStart = -1
    let runEnd = -1
    const askRun = (from: number, count: number) => {
      for (const span of this.host.store.missing(from, count)) {
        for (let page = Math.floor(span.from / PAGE_LINES); page * PAGE_LINES < span.from + span.count; page += 1) {
          this.askPage(page)
        }
      }
    }
    for (const line of lines) {
      if (this.host.commands.foldStartingAt(line)) continue
      if (runStart === -1) {
        runStart = line
        runEnd = line + 1
      } else if (line === runEnd) {
        runEnd += 1
      } else {
        askRun(runStart, runEnd - runStart)
        runStart = line
        runEnd = line + 1
      }
    }
    if (runStart !== -1) askRun(runStart, runEnd - runStart)
  }

  private askPage(page: number): void {
    if (this.asking.has(page) || this.host.store.epoch < 0) return
    const runs = this.host.store.missing(page * PAGE_LINES, PAGE_LINES)
    const last = runs.at(-1)
    if (!last) return
    const from = runs[0]!.from
    const to = last.from + last.count
    this.asking.add(page)
    const epoch = this.host.store.epoch
    const atImagesChanged = this.host.store.imagesChanged
    void this.host.source.fetchRows(epoch, from, to - from).then((fetched) => {
      if (this.host.isDisposed() || epoch !== this.host.store.epoch) return
      this.asking.delete(page)
      const absorbed = this.host.store.absorb(epoch, from, to - from, fetched, this.host.viewport.top, atImagesChanged)
      for (const line of absorbed) this.drawings.delete(line)
      const stillMissing = this.host.store.missing(page * PAGE_LINES, PAGE_LINES).length > 0
      if (absorbed.length > 0 || atImagesChanged !== this.host.store.imagesChanged || stillMissing) this.host.schedule()
    }, () => {
      if (epoch === this.host.store.epoch) this.asking.delete(page)
    })
  }

  private cursorIn(frame: FrameUpdate, lines: number[]): Scene['cursor'] {
    const cursor = frame.cursor
    if (cursor.hidden || !this.host.isCursorShown()) return undefined
    const line = frame.firstActiveLine + cursor.row
    const index = lines.indexOf(line)
    if (index === -1) return undefined
    const fold = this.host.commands.foldStartingAt(line)
    const row = fold ? this.host.commands.foldRow(fold) : this.host.store.row(line)
    const cell = row ? cellAtColumn(row, cursor.col) : null
    const visible =
      cell !== null
      && (cell.flags & PackedStyleFlag.INVISIBLE) === 0
      && !(!this.host.isTextShown() && (cell.flags & PackedStyleFlag.BLINK) !== 0)
    return {
      column: cell ? cell.col : cursor.col,
      row: index,
      cells: cell ? cell.width : 1,
      shape: this.host.isFocused() ? cursor.shape : this.host.cursorInactive(),
      text:
        cell && visible && cell.text !== ' ' && cell.text !== ''
          ? {
              text: cell.text,
              bold: (cell.flags & PackedStyleFlag.BOLD) !== 0,
              italic: (cell.flags & PackedStyleFlag.ITALIC) !== 0,
            }
          : undefined,
    }
  }
}
