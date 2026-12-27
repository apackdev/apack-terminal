import type { RowDrawing, Theme } from './draw.ts'
import type { CursorShape } from './source.ts'

/** The typeface a view draws in */
export interface Font {
  readonly family: string
  /** In CSS pixels */
  readonly size: number
}

/** One cell, in CSS pixels. Whole device pixels, so that a column of cells has no seams */
export interface Metrics {
  readonly cellWidth: number
  readonly cellHeight: number
  /** From the top of a cell down to where a character sits */
  readonly baseline: number
}

/**
 * Single source of truth for the integer CSS-pixel cell dimensions reported on the wire
 * (`ViewportHint.cellPx`, `PointerInput.cellPx`, and unmount mouse releases).
 *
 * Clamped to `[1, 256]` and safe under non-finite painter metrics so `TIOCGWINSZ`, `CSI 14t`/
 * `CSI 16t`, Kitty image geometry, and SGR-Pixels (`DECSET 1016`) mouse reporting all agree on
 * the exact same integer CSS-pixel coordinate grid.
 */
export function integerCellPx(metrics: Pick<Metrics, 'cellWidth' | 'cellHeight'>): {
  readonly width: number
  readonly height: number
} {
  const rawW = Number.isFinite(metrics.cellWidth) && metrics.cellWidth > 0 ? Math.round(metrics.cellWidth) : 1
  const rawH = Number.isFinite(metrics.cellHeight) && metrics.cellHeight > 0 ? Math.round(metrics.cellHeight) : 1
  return {
    width: Math.max(1, Math.min(256, rawW)),
    height: Math.max(1, Math.min(256, rawH)),
  }
}

/** Everything one frame of drawing needs */
export interface Scene {
  readonly theme: Theme
  /** Monotonic broker epoch of the rows in this scene (invalidates scroll-blit caches on reset). */
  readonly epoch?: number
  /** The rows to draw, top to bottom. `null` is a line the view does not hold yet: it is drawn blank */
  readonly rows: ReadonlyArray<RowDrawing | null>
  /**
   * How far the grid is shifted up, as a fraction of a row: the view is between two lines. A painter draws it as
   * `snapped` makes it, so that rows stay on whole device pixels.
   */
  readonly offset: number
  /**
   * Monotonic drawn-row scroll position of the top of the viewport (optional). When supplied,
   * painters like `CanvasPainter` can detect uniform row shifts and blit unchanged pixel bands
   * in O(1) via `drawImage(canvas, ...)` instead of repainting the whole viewport.
   */
  readonly scrollPosition?: number
  /**
   * Rows marked in the gutter, each in a colour: where a command began, coloured by how it ended. Drawn
   * only where the painter was given a gutter to draw them in.
   */
  readonly marks?: ReadonlyArray<{ readonly row: number; readonly color: number }>
  /**
   * Images a program placed, in the order to draw them. Positions and sizes are in CSS pixels from the
   * top-left of the first row, before `offset` is applied; `source` is the part of the picture drawn.
   */
  readonly images?: ReadonlyArray<{
    /** Optional content-addressed image key (hex `BlobHash`) for GPU texture ownership & explicit release. */
    readonly key?: string
    readonly picture: CanvasImageSource
    readonly x: number
    readonly y: number
    readonly width: number
    readonly height: number
    readonly source: { readonly x: number; readonly y: number; readonly width: number; readonly height: number }
    /** Drawn under the text when false: the program put it behind what it prints */
    readonly above: boolean
  }>
  /** Absent when there is none to draw: hidden by the program, off the view, or in the off half of a blink */
  readonly cursor?: {
    readonly column: number
    /** Among `rows` */
    readonly row: number
    readonly cells: number
    readonly shape: CursorShape
    /** The character under a block cursor, drawn again over it in the cursor's text colour */
    readonly text?: { readonly text: string; readonly bold: boolean; readonly italic: boolean }
  }
}

/**
 * What draws a scene. This package has two, `CanvasPainter` on a 2D canvas and `WebGL2AtlasPainter` on the
 * GPU; a host that draws another way gives a view its own, and a view does not know which it holds.
 */
export interface Painter {
  /**
   * What it draws on now. A painter whose canvas can no longer be drawn on puts another in its place on
   * the page, so this is asked for when it is needed, not kept.
   */
  readonly canvas: HTMLCanvasElement
  /** One cell as last measured: by `resize` for the display it names, and by `setFont` */
  readonly metrics: Metrics
  /**
   * The view is `columns` by `rows` cells, on a display with `pixelRatio` device pixels to a CSS pixel.
   * `gutter` is a strip of that many pixels left of the first column, which rows are not drawn in. It is
   * drawn as `snapped` makes it, so the columns after it start on a device pixel.
   */
  resize(columns: number, rows: number, pixelRatio: number, gutter?: number): void
  /** Draws in another typeface from here on, with cells measured for it */
  setFont(font: Font): void
  /**
   * Gives the painter a way to say that what it drew is gone through no doing of the view's — a context
   * the browser took away and gave back blank — so the view paints again. A painter that cannot lose what
   * it drew has no need of one.
   */
  whenCleared?(repaint: () => void): void
  /** Explicitly releases any GPU texture cached under content-addressed image `key`. */
  releaseImage?(key: string): void
  paint(scene: Scene): void
  dispose(): void
}

/** `0xRRGGBB` as a CSS colour */
export function css(color: number, alpha = 1): string {
  const r = (color >> 16) & 0xff
  const g = (color >> 8) & 0xff
  const b = color & 0xff
  return alpha === 1 ? `rgb(${r} ${g} ${b})` : `rgb(${r} ${g} ${b} / ${alpha})`
}

/** The CSS font shorthand for a character of this weight and slant */
export function fontOf(font: Font, bold: boolean, italic: boolean): string {
  return `${italic ? 'italic ' : ''}${bold ? 'bold ' : ''}${font.size}px ${font.family}`
}

/** `length` CSS pixels, rounded to a whole number of device pixels */
export function snapped(length: number, pixelRatio: number): number {
  return Math.round(length * pixelRatio) / pixelRatio
}

/**
 * One cell of `font`, snapped to whole device pixels.
 *
 * **Snapped because a fraction accumulates.** A cell 8.4 pixels wide puts the hundredth column forty
 * pixels from where a rounded one would, and a background drawn per cell shows a seam wherever two of them
 * meet between pixels. The width a browser measures is rounded to the device grid and every cell is that.
 */
export function measure(context: CanvasRenderingContext2D, font: Font, pixelRatio: number): Metrics {
  const ratio = Number.isFinite(pixelRatio) && pixelRatio > 0 ? pixelRatio : 1
  context.font = fontOf(font, false, false)
  const measured = context.measureText('M')
  const snap = (value: number) => Math.max(1, Math.round(value * ratio)) / ratio
  const positive = (value: number | undefined): number | undefined =>
    value !== undefined && Number.isFinite(value) && value > 0 ? value : undefined
  const ascent = positive(measured.fontBoundingBoxAscent) ?? positive(measured.actualBoundingBoxAscent) ?? font.size * 0.8
  const descent = positive(measured.fontBoundingBoxDescent) ?? positive(measured.actualBoundingBoxDescent) ?? font.size * 0.2
  const width = positive(measured.width) ?? font.size * 0.6
  return {
    cellWidth: snap(width),
    cellHeight: snap(ascent + descent),
    baseline: snap(ascent),
  }
}
