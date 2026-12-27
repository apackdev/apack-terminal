import { describe, expect, it } from 'vitest'
import { CanvasPainter, PackedStyleFlag, drawRow, type Scene, type Theme } from '../src/index.ts'
import { recordingContext, textDrawn } from './_canvas.ts'
import { PALETTE, row } from './_support.ts'

const theme: Theme = {
  background: 0x1e1e1e,
  foreground: 0xd4d4d4,
  palette: PALETTE,
  cursor: 0xffffff,
  cursorText: 0x000000,
  selectionBackground: 0x264f78,
  selectionForeground: null,
}

describe('CanvasPainter v2', () => {
  it('batches printable ASCII runs into two fillText calls when font-advance probe passes, and falls back per-cell when proportional', () => {
    // 1. Uniform monospace font (measureText('MMMM') === 4 * cellWidth) -> batched!
    const mono = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, mono.canvas, 1)
    painter.resize(20, 2, 1)
    expect(painter.canBatchFace(false, false)).toBe(true)

    const r0 = drawRow(row(0, 'hello world'), theme)
    painter.paint({ theme, rows: [r0, null], offset: 0 })
    const texts = mono.drawn.filter((d) => d.kind === 'text')
    // No two characters that a font could join are drawn side by side
    expect(texts.map((d) => d.text)).toEqual(['h l o w r d', ' e l   o l '])
    expect(textDrawn(mono.drawn)).toEqual([{ text: 'hello world', x: 0, y: 16 }])
    // Zero whole-row clips!
    expect(texts[0]!.clips).toEqual([])
    painter.dispose()

    // 2. Proportional font where 'iiii' measures narrower than 4 * cellWidth -> per-cell fallback!
    const prop = recordingContext(10)
    const ctx = prop.canvas.getContext('2d')!
    ctx.measureText = ((text: string) => ({
      width: text === 'iiii' ? 20 : text.length * 10,
      fontBoundingBoxAscent: 16,
      fontBoundingBoxDescent: 4,
    })) as CanvasRenderingContext2D['measureText']

    const propPainter = new CanvasPainter({ family: 'proportional', size: 14 }, prop.canvas, 1)
    propPainter.resize(20, 2, 1)
    expect(propPainter.canBatchFace(false, false)).toBe(false)
    propPainter.paint({ theme, rows: [r0, null], offset: 0 })
    const propTexts = prop.drawn.filter((d) => d.kind === 'text')
    expect(propTexts.map((d) => [d.text, d.x])).toEqual([
      ['h', 0], ['e', 10], ['l', 20], ['l', 30], ['o', 40],
      ['w', 60], ['o', 70], ['r', 80], ['l', 90], ['d', 100],
    ])
    propPainter.dispose()
  })

  it('clips ONLY individual overhanging glyphs and never wraps entire rows in save/clip/restore', () => {
    const rec = recordingContext(10)
    const ctx = rec.canvas.getContext('2d')!
    ctx.measureText = ((text: string) => ({
      width: text === '⚡' ? 25 : text.length * 10,
      fontBoundingBoxAscent: 16,
      fontBoundingBoxDescent: 4,
    })) as CanvasRenderingContext2D['measureText']

    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 2, 1)
    const r0 = drawRow(row(0, 'a⚡b'), theme)
    painter.paint({ theme, rows: [r0, null], offset: 0 })

    const texts = rec.drawn.filter((d) => d.kind === 'text')
    const normalA = texts.find((t) => t.text === 'a')!
    const wideBolt = texts.find((t) => t.text === '⚡')!
    const normalB = texts.find((t) => t.text === 'b')!
    expect(normalA.clips).toEqual([])
    expect(wideBolt.clips.length).toBe(1)
    expect(normalB.clips).toEqual([])
    painter.dispose()
  })

  it('uses O(1) drawImage scroll-blit fast path on uniform scroll shifts and repaints only newly exposed edge rows', () => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 8, 1)

    const rows = Array.from({ length: 9 }, (_, i) => drawRow(row(i, `line-${i}`), theme))
    const scene1: Scene = { theme, epoch: 1, rows: rows.slice(0, 8), offset: 0, scrollPosition: 0 }
    painter.paint(scene1)
    rec.drawn.length = 0

    // Scroll down by 1 row (scrollPosition: 0 -> 1)
    const scene2: Scene = { theme, epoch: 1, rows: rows.slice(1, 9), offset: 0, scrollPosition: 1 }
    painter.paint(scene2)

    // Must blit self canvas once with srcY=20, dstY=0, height=140 (8*20 - 20)
    const blits = rec.drawn.filter((d) => d.kind === 'image' && d.picture === rec.canvas)
    expect(blits).toHaveLength(1)
    expect(blits[0]!.source).toEqual([0, 20, 100, 140])
    expect(blits[0]!.y).toBe(0)
    expect(blits[0]!.height).toBe(140)

    // Newly exposed bottom row (line-8) and top clip-edge row (line-1, clearing scrolled-off descenders)
    // are repainted, while interior blitted lines (line-3, line-4) must NOT be redrawn!
    const redrawnTexts = textDrawn(rec.drawn).map((d) => d.text)
    expect(redrawnTexts).toContain('line-8')
    expect(redrawnTexts).toContain('line-1')
    expect(redrawnTexts).not.toContain('line-3')
    expect(redrawnTexts).not.toContain('line-4')

    // Epoch change invalidates scroll-blit and forces full repaint instead of blitting stale pixels
    rec.drawn.length = 0
    painter.paint({ theme, epoch: 2, rows: rows.slice(2, 9).concat([drawRow(row(9, 'line-9'), theme)]), offset: 0, scrollPosition: 2 })
    expect(rec.drawn.filter((d) => d.kind === 'image' && d.picture === rec.canvas)).toHaveLength(0)

    // Fractional scroll shift (+0.5 row = 10px) where a middle row mutated MUST repaint the dirty row!
    rec.drawn.length = 0
    const mutatedMid = [...rows.slice(2, 9), drawRow(row(9, 'line-9'), theme), drawRow(row(10, 'line-10'), theme)]
    mutatedMid[3] = drawRow(row(5, 'mid-updated'), theme)
    painter.paint({ theme, epoch: 2, rows: mutatedMid, offset: 0.5, scrollPosition: 2.5 })
    const fracTexts = textDrawn(rec.drawn).map((d) => d.text)
    expect(fracTexts).toContain('mid-updated')
    painter.dispose()
  })

  it('preserves colour and glyph-width caches across grid resizes when font and DPR are unchanged', () => {
    const rec = recordingContext(10)
    let measureCalls = 0
    const ctx = rec.canvas.getContext('2d')!
    const origMeasure = ctx.measureText
    ctx.measureText = ((text: string) => {
      if (text === 'é') measureCalls += 1
      return origMeasure(text)
    }) as CanvasRenderingContext2D['measureText']

    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 2, 1)
    const r0 = drawRow(row(0, 'é'), theme)
    painter.paint({ theme, rows: [r0, null], offset: 0 })
    expect(measureCalls).toBe(1)

    // Resize grid columns/rows with SAME DPR & font -> wider cache preserved!
    painter.resize(20, 4, 1)
    painter.paint({ theme, rows: [r0, null, null, null], offset: 0 })
    expect(measureCalls).toBe(1)

    // Changing DPR invalidates wider cache
    painter.resize(20, 4, 2)
    painter.paint({ theme, rows: [r0, null, null, null], offset: 0 })
    expect(measureCalls).toBe(2)
    painter.dispose()
  })

  it('repaints dirty bands only when a single row changes and fires whenCleared on contextrestored', () => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 6, 1)

    const r = Array.from({ length: 6 }, (_, i) => drawRow(row(i, `r${i}`), theme))
    painter.paint({ theme, rows: r, offset: 0 })
    rec.drawn.length = 0

    // Mutate only row 5
    const next = [...r]
    next[5] = drawRow(row(5, 'changed'), theme)
    painter.paint({ theme, rows: next, offset: 0 })

    const drawnTexts = textDrawn(rec.drawn).map((d) => d.text)
    expect(drawnTexts).toContain('changed')
    expect(drawnTexts).not.toContain('r0')
    expect(drawnTexts).not.toContain('r1')

    let cleared = 0
    painter.whenCleared(() => { cleared += 1 })
    rec.canvas.dispatchEvent(new Event('contextrestored'))
    expect(cleared).toBe(1)
    painter.dispose()

    // L9: all methods after dispose() are safe no-ops
    rec.drawn.length = 0
    painter.resize(30, 10, 2)
    painter.setFont({ family: 'serif', size: 18 })
    painter.paint({ theme, rows: r, offset: 0 })
    rec.canvas.dispatchEvent(new Event('contextrestored'))
    painter.dispose()
    expect(rec.drawn).toHaveLength(0)
    expect(cleared).toBe(1)
    expect(rec.canvas.width).toBe(0)
  })

  it('requires exact integer device-pixel offsets and shifts for tryScrollBlit (M3)', () => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 8, 1)
    const { cellHeight } = painter.metrics

    const rows = Array.from({ length: 8 }, (_, i) => drawRow(row(i, `line-${i}`), theme))
    // 1. Sub-pixel deltaRows = 1.002 -> |dyDev - rawDyDev| = 0.002 * cellHeight (0.04 at 20px, previously <= 0.05!)
    //    MUST NOT scroll-blit (prevents unbounded vertical tearing on smooth fractional scrolls).
    painter.paint({ theme, epoch: 1, rows, offset: 0, scrollPosition: 0 })
    rec.drawn.length = 0
    painter.paint({ theme, epoch: 1, rows, offset: 0.002, scrollPosition: 1.002 })
    expect(rec.drawn.filter((d) => d.kind === 'image')).toHaveLength(0)

    // 2. Non-integer shown.offset * cellHeight * dpr with integer deltaRows MUST NOT scroll-blit either.
    painter.paint({ theme, epoch: 1, rows, offset: 0.13, scrollPosition: 1.13 })
    rec.drawn.length = 0
    painter.paint({ theme, epoch: 1, rows, offset: 0.13, scrollPosition: 2.13 })
    expect(rec.drawn.filter((d) => d.kind === 'image')).toHaveLength(0)

    // 3. Exact integer device-pixel shift at fractional DPR (1.25) when cellHeight * 1.25 * deltaRows is integer
    painter.resize(10, 8, 1.25)
    const stepRows = Number.isInteger(cellHeight * 1.25) ? 1 : 4
    painter.paint({ theme, epoch: 1, rows, offset: 0, scrollPosition: 0 })
    rec.drawn.length = 0
    painter.paint({ theme, epoch: 1, rows, offset: 0, scrollPosition: stepRows })
    expect(rec.drawn.filter((d) => d.kind === 'image')).toHaveLength(1)

    painter.dispose()
  })

  it('draws a run that has no two characters side by side with one call', () => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 1, 1)
    painter.paint({ theme, rows: [drawRow(row(0, 'a b c'), theme)], offset: 0 })
    expect(rec.drawn.filter((d) => d.kind === 'text').map((d) => d.text)).toEqual(['a b c'])
    painter.dispose()
  })

  it.each([1, 1.25, 1.5, 2])('draws rows, marks, images and the cursor on device pixels between two rows, at a ratio of %d', (ratio) => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, ratio)
    painter.resize(10, 2, ratio, 8)
    const { cellHeight, baseline } = painter.metrics
    const rows = [0, 1, 2].map((line) => drawRow(row(line, 'x', { styles: [{ bg: 0x01204060, flags: 0 }], style: 1 }), theme))
    painter.paint({
      theme, rows, offset: 0.37,
      marks: [{ row: 1, color: 0x123456 }],
      images: [{ picture: document.createElement('img'), x: 0, y: cellHeight, width: 5, height: 5, source: { x: 0, y: 0, width: 5, height: 5 }, above: true }],
      cursor: { row: 1, column: 0, cells: 1, shape: 'underline' },
    })
    const shift = Math.round(0.37 * cellHeight * ratio) / ratio
    expect(shift).not.toBe(0.37 * cellHeight)
    const second = cellHeight - shift
    const at = (y: number) => expect.closeTo(y, 9)
    expect(rec.drawn.filter((d) => d.kind === 'text').map((d) => d.y)).toEqual([0, 1, 2].map((r) => at(r * cellHeight - shift + baseline)))
    expect(rec.drawn.find((d) => d.color === 'rgb(18 52 86)')!.y).toEqual(at(second + 2))
    expect(rec.drawn.filter((d) => d.color === 'rgb(32 64 96)').map((d) => d.y)).toEqual([0, 1, 2].map((r) => at(r * cellHeight - shift)))
    expect(rec.drawn.find((d) => d.kind === 'image')!.y).toEqual(at(second))
    expect(rec.drawn.at(-1)!.y).toEqual(at(second + cellHeight - 2))
    painter.dispose()
  })

  it('draws an overline along the top of its cells', () => {
    const rec = recordingContext(10)
    const painter = new CanvasPainter({ family: 'monospace', size: 14 }, rec.canvas, 1)
    painter.resize(10, 2, 1)
    const over = row(1, 'abc', { styles: [{ flags: PackedStyleFlag.OVERLINE }], style: 1 })
    painter.paint({ theme, rows: [null, drawRow(over, theme)], offset: 0 })
    expect(rec.drawn.filter((d) => d.kind === 'stroke')).toMatchObject([{ x: 0, y: 20.5, width: 30 }])
    painter.dispose()
  })
})
