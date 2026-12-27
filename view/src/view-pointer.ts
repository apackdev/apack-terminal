import { type Clock } from './clock.ts'
import { modifiersOf } from './input.ts'
import { findLink, linkRuns, type Detector, type Link, type LinkRun } from './links.ts'
import { integerCellPx, type Painter } from './painter.ts'
import { type RowStore } from './row-store.ts'
import { type Granularity, type Selection } from './selection.ts'
import { type CellPos, type FrameUpdate, type PackedRow, type PointerInput, type TerminalSource } from './source.ts'
import { type Viewport } from './viewport.ts'
import { previewOf, type LinkPreview } from './view-types.ts'

const DRAG_LINES_PER_SECOND = 15
const CLICK_AGAIN_MS = 500
const CLICK_AGAIN_PIXELS = 4
const THUMB_MIN = 20

/**
 * How long a link that output put under the pointer must have been on screen before Cmd/Ctrl-click opens
 * it. A pointer move does not shorten it.
 */
export const LINK_DWELL_MS = 400

/** Links under dwell at once; past this the one armed first, nearest to expiry, is let go. */
const MAX_DWELLING_LINKS = 64

/** What the last paint drew: the rows hover and Cmd/Ctrl-click are resolved against. */
export interface PaintedView {
  /** The line drawn on each screen row, top to bottom */
  readonly lines: readonly number[]
  /** The viewport's fractional row offset when drawn */
  readonly offset: number
  /**
   * Each drawn line's row, by line, and those its wrapped lines go on into off the screen or in a fold, `null` for
   * one that is blank or not there. A fold header is not a row, nor is one that is not loaded.
   */
  readonly rows: ReadonlyMap<number, PackedRow | null>
  /** Terminal column count when drawn (prevents pre-paint resize from bypassing B4 padding) */
  readonly columns: number
  /** Terminal row count when drawn */
  readonly rowCount: number
  /** Cell pixel width when drawn (prevents pre-paint font/DPR changes from shifting hit-testing) */
  readonly cellWidth: number
  /** Cell pixel height when drawn */
  readonly cellHeight: number
}

interface Hover {
  readonly key: string
  readonly link: Link
  readonly runs: LinkRun[]
}

/** Who a link is: where it is drawn, on every row, and what it opens. */
function linkKey(link: Link, runs: readonly LinkRun[]): string {
  return `${link.kind}\u0000${link.target}\u0000${runs.map((run) => `${run.line}:${run.from}-${run.to}`).join(',')}`
}

interface Pressed {
  readonly pointerId: number
  readonly button: number
  readonly reporting: boolean
  /** The cell pressed, whose line is of `epoch` */
  readonly at: CellPos
  readonly epoch: number
  /** Where on the page it was pressed, and how far the grid was shifted up then */
  readonly point: Point
  readonly offset: number
  /** Whether the pointer has left the cell of the screen it was pressed on, which output scrolling by does not do */
  moved: boolean
  readonly block: boolean
  /** The painted link under the press, which the release must still be over to open it */
  readonly downKey: string | null
}

interface Point {
  readonly clientX: number
  readonly clientY: number
}

interface CachedBox {
  readonly left: number
  readonly top: number
  readonly scaleX: number
  readonly scaleY: number
}

export interface PointerHost {
  readonly element: HTMLDivElement
  readonly thumb: HTMLDivElement
  readonly painter: Painter
  readonly source: TerminalSource
  readonly store: RowStore
  readonly viewport: Viewport
  readonly selection: Selection
  /** The gutter as it is drawn. */
  gutter(): number
  readonly mac: boolean
  readonly detectors: readonly Detector[]
  readonly clock: Clock
  frame(): FrameUpdate | null
  columns(): number
  rows(): number
  height(): number
  layout(): { first: number; lines: number[] }
  copyOnSelect(): boolean
  linkPreview(): LinkPreview
  onLink(link: Link, event: MouseEvent): void
  focus(): void
  copy(): Promise<boolean>
  scrollBy(rows: number): void
  scrollToPosition(position: number): void
  /** Asks for the history row at `line`, and paints once it is there. */
  load(line: number): void
  schedule(): void
}

/** Whether two reports to the program are of one cell and button, so the second says nothing new. */
function sameReport(a: PointerInput, b: PointerInput): boolean {
  const column = ({ xPx, cellPx }: PointerInput) => Math.floor(xPx / cellPx.width)
  const row = ({ yPx, cellPx }: PointerInput) => Math.floor(yPx / cellPx.height)
  return a.button === b.button && column(a) === column(b) && row(a) === row(b)
}

/**
 * Owns mouse/pointer selection, PTY mouse reporting, link hover/open, wheel scrolling,
 * scrollbar thumb dragging, and cached canvas bounding-box coordinates.
 */
export class PointerController {
  private cachedBox: CachedBox | null = null
  private thumbDrawn = { height: 0, top: 0, shown: false }
  private thumbRelease: (() => void) | null = null
  private hovered: Hover | null = null
  private lastClientPos: Point | null = null
  private painted: PaintedView | null = null
  /** Links output put under the pointer, by key, each with the cancel of its dwell timer */
  private readonly dwelling = new Map<string, () => void>()
  private hoverVer = 0
  private pressed: Pressed | null = null
  private lastPress: { time: number; clientX: number; clientY: number; button: number; count: number } | null = null
  /** The last press or move the program was told of, until a release */
  private reported: PointerInput | null = null
  private dragScroll: { point: Point; frame: number; at: number | null } | null = null
  private wheelOwed = 0
  /** Focus and input sends can synchronously unmount and remount this view. */
  private generation = 0

  constructor(private readonly host: PointerHost) {
    const { element, thumb } = host
    element.addEventListener('wheel', this.wheel, { passive: false })
    element.addEventListener('pointerdown', this.pointerDown)
    element.addEventListener('pointermove', this.pointerMove)
    element.addEventListener('pointerup', this.pointerUp)
    element.addEventListener('pointercancel', this.pointerLost)
    element.addEventListener('lostpointercapture', this.pointerLost)
    element.addEventListener('pointerleave', this.pointerLeave)
    element.addEventListener('contextmenu', this.contextMenu)
    thumb.addEventListener('pointerdown', this.thumbDown)
  }

  get hoverVersion(): number {
    return this.hoverVer
  }

  hoveredRunsOn(line: number): readonly LinkRun[] {
    return this.hovered?.runs.filter((run) => run.line === line) ?? []
  }

  updateLinkPreviewTitle(): void {
    if (this.hovered) {
      this.host.element.title = this.previews(this.hovered.link) ? previewOf(this.hovered.link.target) : ''
    }
  }

  resetHover(clearPointer = true): void {
    this.hovered = null
    if (clearPointer) this.lastClientPos = null
    this.hoverVer += 1
    this.host.element.style.cursor = 'text'
    this.host.element.title = ''
  }

  /** Refreshes cached canvas bounding box (called on mount, ResizeObserver, scroll, resize, pointerdown — never pointermove). */
  refreshBox(): CachedBox {
    const canvas = this.host.painter.canvas
    const box = canvas.getBoundingClientRect()
    const scaleX = canvas.offsetWidth > 0 && box.width > 0 ? box.width / canvas.offsetWidth : 1
    const scaleY = canvas.offsetHeight > 0 && box.height > 0 ? box.height / canvas.offsetHeight : 1
    this.cachedBox = { left: box.left, top: box.top, scaleX, scaleY }
    return this.cachedBox
  }

  releaseOnUnmount(): void {
    this.generation += 1
    this.wheelOwed = 0
    this.cachedBox = null
    this.painted = null
    for (const cancel of this.dwelling.values()) cancel()
    this.dwelling.clear()
    this.resetHover()
    this.thumbRelease?.()
    const pressed = this.pressed
    const last = this.reported
    this.pressed = null
    this.reported = null
    if (pressed?.reporting && last) this.host.source.sendPointer({ ...last, action: 'release', modifiers: 0 })
  }

  stopDragScroll(): void {
    if (this.dragScroll) cancelAnimationFrame(this.dragScroll.frame)
    this.dragScroll = null
  }

  updateThumb(): void {
    const thumb = this.thumbAt()
    const next = {
      height: thumb?.height ?? 0,
      top: thumb?.top ?? 0,
      shown: thumb !== null && !this.host.viewport.following,
    }
    const last = this.thumbDrawn
    if (next.height !== last.height) this.host.thumb.style.height = `${next.height}px`
    if (next.top !== last.top) this.host.thumb.style.top = `${next.top}px`
    if (next.shown !== last.shown) {
      this.host.thumb.style.opacity = next.shown ? '0.35' : '0'
      this.host.thumb.style.pointerEvents = next.shown ? 'auto' : 'none'
    }
    this.thumbDrawn = next
  }

  dispose(): void {
    const { element, thumb } = this.host
    element.removeEventListener('wheel', this.wheel)
    element.removeEventListener('pointerdown', this.pointerDown)
    element.removeEventListener('pointermove', this.pointerMove)
    element.removeEventListener('pointerup', this.pointerUp)
    element.removeEventListener('pointercancel', this.pointerLost)
    element.removeEventListener('lostpointercapture', this.pointerLost)
    element.removeEventListener('pointerleave', this.pointerLeave)
    element.removeEventListener('contextmenu', this.contextMenu)
    thumb.removeEventListener('pointerdown', this.thumbDown)
    this.thumbRelease?.()
    this.pressed = null
    this.stopDragScroll()
    for (const cancel of this.dwelling.values()) cancel()
    this.dwelling.clear()
  }

  private readonly wheel = (event: WheelEvent) => {
    const frame = this.host.frame()
    if (!frame || event.ctrlKey) return
    const { cellHeight } = this.host.painter.metrics
    const lines =
      event.deltaMode === 1
        ? event.deltaY
        : event.deltaMode === 2
          ? event.deltaY * this.host.rows()
          : event.deltaY / cellHeight
    if (lines === 0 || !Number.isFinite(lines)) return
    const toProgram = frame.modes.mouse && !event.shiftKey && this.host.viewport.following
    if (!toProgram && !frame.modes.altScreen) {
      if (this.host.store.scrollback === 0) return
      event.preventDefault()
      this.host.scrollBy(lines)
      return
    }
    event.preventDefault()
    if (this.wheelOwed !== 0 && Math.sign(lines) !== Math.sign(this.wheelOwed)) this.wheelOwed = 0
    this.wheelOwed += lines
    const notches = Math.trunc(this.wheelOwed)
    this.wheelOwed -= notches
    const generation = this.generation
    for (let sent = 0; sent < Math.min(Math.abs(notches), 20); sent += 1) {
      if (toProgram) {
        this.host.source.sendPointer(this.pointerInput(event, notches < 0 ? 'wheelUp' : 'wheelDown', 255))
      } else {
        this.host.source.sendKey({
          action: 'press',
          code: notches < 0 ? 'ArrowUp' : 'ArrowDown',
          modifiers: 0,
          text: '',
          unshiftedCodepoint: 0,
          composed: false,
        })
      }
      if (this.generation !== generation) return
    }
  }

  private pointIn(point: Point): { x: number; y: number } {
    const box = this.cachedBox ?? this.refreshBox()
    return {
      x: (point.clientX - box.left) / box.scaleX - this.host.gutter(),
      y: (point.clientY - box.top) / box.scaleY,
    }
  }

  /** The cell of the screen nearest to `point`, with the grid shifted up by `offset` of a row. */
  private cellAt(point: Point, offset: number): { row: number; col: number } {
    const { cellWidth, cellHeight } = this.host.painter.metrics
    const { x, y } = this.pointIn(point)
    const lastRow = Math.ceil(this.host.rows() + offset) - 1
    return {
      row: Math.max(0, Math.min(Math.floor(y / cellHeight + offset), lastRow)),
      col: Math.max(0, Math.min(Math.floor(x / cellWidth), this.host.columns() - 1)),
    }
  }

  private positionOf(point: Point): CellPos {
    const { row, col } = this.cellAt(point, this.host.viewport.offset)
    return { line: this.host.layout().lines[row] ?? this.host.store.firstActive, col }
  }

  /** Whether `point` is over another cell of the screen than the one pressed. */
  private leftCell(pressed: Pressed, point: Point): boolean {
    const from = this.cellAt(pressed.point, pressed.offset)
    const to = this.cellAt(point, pressed.offset)
    return from.row !== to.row || from.col !== to.col
  }

  private beyond(point: Point): number {
    const { cellHeight } = this.host.painter.metrics
    const { y } = this.pointIn(point)
    const bottom = this.host.rows() * cellHeight
    return y < 0 ? y / cellHeight : y > bottom ? (y - bottom) / cellHeight : 0
  }

  private pointerInput(event: MouseEvent, action: PointerInput['action'], button: number): PointerInput {
    const metrics = this.host.painter.metrics
    const { cellWidth, cellHeight } = metrics
    const { x, y } = this.pointIn(event)
    const cols = Math.max(0, this.host.columns())
    const rows = Math.max(0, this.host.rows())
    // Map fractional CSS coordinates into the exact same integer CSS-pixel grid (`integerCellPx`)
    // reported by `ViewportHint` (`TIOCGWINSZ`, `CSI 14t`/`16t`, and `DECSET 1016` SGR-Pixels).
    // Using `Math.floor` and clamping strictly to `[0, cols * width - 1]` guarantees both
    // `floor(xPx / width) === floor(x / cellWidth)` at every subpixel (zero cumulative HiDPI drift
    // and no trailing-edge rounding shift) and strict `0..cols-1` cell bounds.
    const cellPx = integerCellPx(metrics)
    const safeX = Number.isFinite(x) && x > 0 ? x : 0
    const safeY = Number.isFinite(y) && y > 0 ? y : 0
    const xPx =
      cols > 0 && Number.isFinite(cellWidth) && cellWidth > 0
        ? Math.max(0, Math.min(cols * cellPx.width - 1, Math.floor((safeX * cellPx.width) / cellWidth)))
        : 0
    const yPx =
      rows > 0 && Number.isFinite(cellHeight) && cellHeight > 0
        ? Math.max(0, Math.min(rows * cellPx.height - 1, Math.floor((safeY * cellPx.height) / cellHeight)))
        : 0
    return {
      action,
      button,
      modifiers: modifiersOf(event),
      xPx,
      yPx,
      cellPx,
    }
  }

  private reportMove(event: MouseEvent, button: number): void {
    const input = this.pointerInput(event, 'motion', button)
    if (this.reported && sameReport(this.reported, input)) return
    this.reported = input
    this.host.source.sendPointer(input)
  }

  private clicks(event: PointerEvent): number {
    const last = this.lastPress
    const again =
      last !== null
      && last.button === event.button
      && event.timeStamp - last.time <= CLICK_AGAIN_MS
      && Math.abs(event.clientX - last.clientX) <= CLICK_AGAIN_PIXELS
      && Math.abs(event.clientY - last.clientY) <= CLICK_AGAIN_PIXELS
    const count = again && last.count < 3 ? last.count + 1 : 1
    this.lastPress = {
      time: event.timeStamp,
      clientX: event.clientX,
      clientY: event.clientY,
      button: event.button,
      count,
    }
    return count
  }

  private readonly pointerDown = (event: PointerEvent) => {
    if (event.target === this.host.thumb) return
    if (this.pressed) {
      event.preventDefault()
      return
    }
    this.refreshBox()
    const generation = this.generation
    this.host.focus()
    event.preventDefault()
    if (this.generation !== generation) return
    const downHover = this.paintedHoverAt(event)
    this.lastClientPos = { clientX: event.clientX, clientY: event.clientY }
    if (downHover !== null && downHover.key !== (this.hovered?.key ?? null)) {
      // Either no pointer move was recorded yet, pointerdown jumped to a different link without an
      // intervening `pointermove` (e.g. touch tap / unfocused window), or the container shifted in
      // the DOM without resizing: dwell it like any link appearing under the pointer.
      this.refreshHover(true)
      if (this.hovered) this.dwell(this.hovered.key)
    }
    const at = this.positionOf(event)
    const validButton = event.button >= 0 && event.button <= 2
    const reporting =
      validButton && this.host.frame()?.modes.mouse === true && !event.shiftKey && this.host.viewport.following
    // On a Mac, Control-click asks for the menu, which may take the release so that none comes here.
    const forMenu = this.host.mac && event.ctrlKey && !event.metaKey
    if (!reporting && (event.button !== 0 || forMenu)) return
    this.pressed = {
      pointerId: event.pointerId,
      button: event.button,
      reporting,
      at,
      epoch: this.host.store.epoch,
      point: { clientX: event.clientX, clientY: event.clientY },
      offset: this.host.viewport.offset,
      moved: false,
      block: event.altKey,
      downKey: this.paintedHoverAt(event)?.key ?? null,
    }
    try {
      this.host.element.setPointerCapture?.(event.pointerId)
    } catch {
      // Synthetic pointer events in unit tests or detached elements do not register active browser pointer IDs.
    }
    if (reporting) {
      this.reported = this.pointerInput(event, 'press', event.button)
      this.host.source.sendPointer(this.reported)
      return
    }
    const mouseOverride = this.host.frame()?.modes.mouse === true && this.host.viewport.following
    if (event.shiftKey && !mouseOverride && this.host.selection.span) {
      this.lastPress = null
      this.host.selection.extendTo(at)
      return
    }
    const clicks = this.clicks(event)
    const granularity: Granularity = clicks === 3 ? 'line' : clicks === 2 ? 'word' : 'cell'
    if (granularity === 'cell') this.host.selection.clear()
    else this.host.selection.begin(at, granularity)
  }

  private readonly pointerMove = (event: PointerEvent) => {
    if (this.pressed && event.pointerId !== this.pressed.pointerId) return
    if (this.pressed && event.buttons === 0) {
      // The release went to something else, such as a menu: nothing is held any more.
      const generation = this.generation
      this.released(event)
      if (this.generation !== generation) return
    }
    const pressed = this.pressed
    this.lastClientPos = { clientX: event.clientX, clientY: event.clientY }
    if (pressed?.reporting) {
      this.reportMove(event, pressed.button)
      return
    }
    if (!pressed && this.host.frame()?.modes.mouse && !event.shiftKey && this.host.viewport.following) {
      this.reportMove(event, 255)
    }
    if (pressed) {
      if (!pressed.moved && this.leftCell(pressed, event)) {
        pressed.moved = true
        if (!this.host.selection.span) {
          // A new epoch has numbered the lines anew, so the drag starts at what is now where it was pressed.
          const from = pressed.epoch === this.host.store.epoch ? pressed.at : this.positionOf(pressed.point)
          this.host.selection.begin(from, 'cell', pressed.block ? 'block' : 'linear')
        }
      }
      if (pressed.moved) {
        this.host.selection.extendTo(this.positionOf(event))
        this.dragScrollTo(event)
      }
      return
    }
    this.refreshHover(true)
  }

  private readonly pointerUp = (event: PointerEvent) => {
    const pressed = this.released(event)
    if (!pressed) return
    if (pressed.reporting) {
      this.lastClientPos = { clientX: event.clientX, clientY: event.clientY }
      this.refreshHover(true)
      return
    }
    if (pressed.button === 0 && this.host.copyOnSelect() && this.host.selection.span) void this.host.copy()
    this.lastClientPos = { clientX: event.clientX, clientY: event.clientY }
    this.refreshHover(true)
    const opening = this.host.mac ? event.metaKey : event.ctrlKey
    if (pressed.button !== 0 || pressed.moved || !opening) return
    // Only what was drawn opens: the painted link under the release, the same one as under the press,
    // and not one output put under the pointer less than `LINK_DWELL_MS` ago.
    const hover = this.paintedHoverAt(event)
    if (!hover || hover.key !== pressed.downKey || this.dwelling.has(hover.key)) return
    this.host.onLink(hover.link, event)
  }

  private readonly pointerLost = (event: PointerEvent) => {
    if (this.released(event)) this.refreshHover(true)
  }

  private released(event: PointerEvent): Pressed | null {
    const pressed = this.pressed
    if (!pressed) return null
    if (event.pointerId !== pressed.pointerId) return null
    if (event.type === 'pointerup' && event.button !== pressed.button) return null
    this.pressed = null
    this.stopDragScroll()
    if (this.host.element.hasPointerCapture?.(event.pointerId)) {
      try {
        this.host.element.releasePointerCapture(event.pointerId)
      } catch {
        // Ignore if capture was already released by the browser.
      }
    }
    if (pressed.reporting) {
      this.reported = null
      this.host.source.sendPointer(this.pointerInput(event, 'release', pressed.button))
    }
    return pressed
  }

  private dragScrollTo(point: Point): void {
    if (this.beyond(point) === 0) return this.stopDragScroll()
    const kept = { clientX: point.clientX, clientY: point.clientY }
    if (this.dragScroll) this.dragScroll.point = kept
    else this.dragScroll = { point: kept, at: null, frame: requestAnimationFrame(this.dragScrollStep) }
  }

  private readonly dragScrollStep = (time: number) => {
    const drag = this.dragScroll
    if (!drag) return
    const elapsed = drag.at === null ? 16 : Math.min(Math.max(time - drag.at, 0), 100)
    drag.at = time
    const top = this.host.viewport.top
    this.host.scrollBy((this.beyond(drag.point) * elapsed * DRAG_LINES_PER_SECOND) / 1000)
    if (this.dragScroll !== drag) return
    this.host.selection.extendTo(this.positionOf(drag.point))
    if (this.dragScroll !== drag) return
    if (elapsed > 0 && this.host.viewport.top === top) {
      this.dragScroll = null
      return
    }
    drag.frame = requestAnimationFrame(this.dragScrollStep)
  }

  private readonly pointerLeave = () => {
    this.lastClientPos = null
    this.refreshHover(true)
  }

  private readonly contextMenu = (event: MouseEvent) => {
    if (this.host.frame()?.modes.mouse && !event.shiftKey && this.host.viewport.following) event.preventDefault()
  }

  /** The cell under `point` in the last painted frame, or `null` when out of bounds or before paint. */
  private paintedPositionOf(point: Point): CellPos | null {
    const painted = this.painted
    if (!painted || painted.lines.length === 0 || painted.columns <= 0 || painted.rowCount <= 0) return null
    const cols = painted.columns
    const rows = painted.rowCount
    const { cellWidth, cellHeight } = painted
    if (!(cellWidth > 0) || !(cellHeight > 0)) return null
    const { x, y } = this.pointIn(point)
    if (!(x >= 0) || !(y >= 0) || y >= rows * cellHeight) return null
    const col = Math.floor(x / cellWidth)
    const row = Math.floor(y / cellHeight + painted.offset)
    if (!(col >= 0 && col < cols && row >= 0 && row < painted.lines.length)) return null
    return { line: painted.lines[row]!, col }
  }

  /**
   * The link drawn under `point` in the last painted frame, resolved from the rows of that paint alone. One that
   * goes on into a row that is not loaded is no link yet: the row is asked for.
   */
  private paintedHoverAt(point: Point): Hover | null {
    const at = this.paintedPositionOf(point)
    const painted = this.painted
    const rows = painted?.rows
    const row = at ? rows?.get(at.line) : undefined
    if (!at || !painted || !rows || !row) return null
    const rowAt = (line: number) => rows.get(line)
    const cols = painted.columns
    const link = findLink(row, at.col, this.host.detectors, rowAt, cols)
    if (typeof link === 'number') this.host.load(link)
    if (link === null || typeof link === 'number') return null
    const runs = linkRuns(link, row, at.col, rowAt, cols)
    return { key: linkKey(link, runs), link, runs }
  }

  /**
   * Takes what a paint is about to draw as what hover and clicks resolve against. A link that this puts
   * under a pointer that did not move (output, a scroll, a fold) dwells: it cannot be opened for
   * `LINK_DWELL_MS`, whatever the pointer does meanwhile.
   */
  commitPainted(painted: PaintedView): void {
    this.painted = painted
    if (this.pressed !== null) {
      // Even while a button is held, a new link painted under the pointer must dwell so an
      // immediate follow-up Cmd/Ctrl-click after release cannot open an unreviewed target.
      const under = this.lastClientPos !== null ? this.paintedHoverAt(this.lastClientPos) : null
      if (under && under.key !== this.pressed.downKey && under.key !== this.hovered?.key) {
        this.dwell(under.key)
      }
      return
    }
    const before = this.hovered
    if (!this.refreshHover(false)) return
    const after: Hover | null = this.hovered
    if (after && after.key !== before?.key) this.dwell(after.key)
  }

  private dwell(key: string): void {
    this.dwelling.get(key)?.()
    this.dwelling.delete(key)
    if (this.dwelling.size >= MAX_DWELLING_LINKS) {
      const [oldest, cancel] = this.dwelling.entries().next().value!
      cancel()
      this.dwelling.delete(oldest)
    }
    this.dwelling.set(key, this.host.clock.after(LINK_DWELL_MS, () => this.dwelling.delete(key)))
  }

  /**
   * Derives the hovered link from the last painted frame at `lastClientPos`, answering whether it changed.
   * Invoked on pointer moves, releases and leaves, and when a paint commits what it draws.
   */
  refreshHover(scheduleIfChanged = false): boolean {
    if (this.pressed !== null) return false
    const pos = this.lastClientPos
    const hover = pos !== null ? this.paintedHoverAt(pos) : null
    if ((hover?.key ?? null) === (this.hovered?.key ?? null)) return false
    this.hovered = hover
    this.hoverVer += 1
    this.host.element.style.cursor = hover ? 'pointer' : 'text'
    this.host.element.title = hover && this.previews(hover.link) ? previewOf(hover.link.target) : ''
    if (scheduleIfChanged) this.host.schedule()
    return true
  }

  private previews(link: Link): boolean {
    const mode = this.host.linkPreview()
    return mode === 'all' || (mode === 'osc8' && link.kind === 'declared')
  }

  private thumbAt(): { height: number; top: number; travel: number } | null {
    const { total, position, shown } = this.host.viewport.extent
    const h = this.host.height()
    if (total <= shown || h <= 0) return null
    const height = Math.min(h, Math.max(THUMB_MIN, (shown / total) * h))
    const travel = h - height
    return { height, top: (position / (total - shown)) * travel, travel }
  }

  private readonly thumbDown = (event: PointerEvent) => {
    if (event.button !== 0 || this.thumbRelease !== null) return
    event.preventDefault()
    event.stopPropagation()
    const pointerId = event.pointerId
    try {
      this.host.thumb.setPointerCapture?.(pointerId)
    } catch {
      // Synthetic pointer events in unit tests do not register active browser pointer IDs.
    }
    const start = { y: event.clientY, position: this.host.viewport.extent.position }
    const move = (moved: PointerEvent) => {
      if (moved.pointerId !== pointerId) return
      const { total, shown } = this.host.viewport.extent
      const travel = this.thumbAt()?.travel ?? 0
      if (travel > 0) this.host.scrollToPosition(start.position + ((moved.clientY - start.y) / travel) * (total - shown))
    }
    const up = (ended?: PointerEvent) => {
      if (ended) {
        if (ended.pointerId !== pointerId) return
        if (ended.type === 'pointerup' && ended.button !== 0) return
      }
      window.removeEventListener('pointermove', move)
      window.removeEventListener('pointerup', up)
      window.removeEventListener('pointercancel', up)
      this.host.thumb.removeEventListener('lostpointercapture', up)
      this.thumbRelease = null
      try {
        this.host.thumb.releasePointerCapture?.(pointerId)
      } catch {
        // Ignore when capture was already released or not active (e.g. synthetic events / lostpointercapture).
      }
    }
    window.addEventListener('pointermove', move)
    window.addEventListener('pointerup', up)
    window.addEventListener('pointercancel', up)
    this.host.thumb.addEventListener('lostpointercapture', up)
    this.thumbRelease = () => up()
  }
}
