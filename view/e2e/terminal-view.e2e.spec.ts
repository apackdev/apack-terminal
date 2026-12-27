import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { startLiveBrokerBridge, type LiveBrokerBridge } from './broker-bridge.ts'
import { LIGATURES, ligatureFont } from './ligature-font.ts'
import { countMatchingPixels, countNonBackgroundPixels, decodePng, type DecodedPng } from './png.ts'

const BG_RGB: readonly [number, number, number] = [10, 13, 18]

interface E2EHarnessApi {
  mountLiveSession(opts: {
    mode: 'webgl2' | 'canvas2d'
    argv: string[]
    cols?: number
    rows?: number
    widthPx?: number
    heightPx?: number
    /** On every side of the element the view is mounted in, whose size stays as asked */
    paddingPx?: number
    /** A font file to load and draw with */
    font?: { family: string; size: number; base64: string }
    scrollbackLimit?: number
    imageFiles?: boolean
    mac?: boolean
    linkPreview?: 'off' | 'osc8' | 'all'
  }): Promise<{
    session: number
    painterKind: 'webgl2' | 'canvas2d' | 'unknown'
    metrics: { cellWidth: number; cellHeight: number } | null
  }>
  waitForText(needle: string, timeoutMs?: number): Promise<string>
  waitAnimationFrames(n?: number): Promise<void>
  mirrorText(): string
  visibleLines(): string[]
  painterStats(): {
    kind: 'webgl2' | 'canvas2d'
    isContextLost: boolean
    atlasEntryCount: number
    imageTextureCount: number
    decodedImageCount: number
    canvasWidth: number
    canvasHeight: number
    storeEpoch: number
    contextLostCount: number
    lastFit: { columns: number; rows: number; cellWidth: number; cellHeight: number } | null
    lastFound: { current: number; total: number; more: boolean } | null
    lastCopied: string
    metrics: { cellWidth: number; cellHeight: number }
  } | null
  scrollTo(line: number): void
  scrollBy(rows: number): void
  hasEnded(): boolean
  follow(): void
  find(needle: string, matchCase?: boolean): Promise<number>
  copy(): Promise<{ ok: boolean; text: string }>
  resizeHost(widthPx: number, heightPx: number): void
  redraw(): void
  hoverInfo(): { title: string; cursor: string; openedLinks: string[] } | null
  sendText(text: string): void
  loseAndRestoreWebGLContext(): Promise<{
    duringLoss: { isContextLost: boolean; contextLostCount: number }
    afterRestore: { isContextLost: boolean; atlasEntryCount: number; imageTextureCount: number }
  }>
  crowdOutWebGLContext(): Promise<{ isContextLost: boolean; opened: number }>
  uncrowdWebGLContexts(): Promise<void>
  teardown(): Promise<void>
}

declare global {
  interface Window {
    __apackE2E: E2EHarnessApi
  }
}

/** Builds a Kitty inline `t=d` RGBA graphics escape sequence for a solid-color WxH image. */
function makeKittyInlineImage(
  widthPx: number,
  heightPx: number,
  cols: number,
  rows: number,
  rgba: readonly [number, number, number, number],
  imageId: number,
): string {
  const raw = Buffer.alloc(widthPx * heightPx * 4)
  for (let i = 0; i < raw.length; i += 4) {
    raw[i] = rgba[0]
    raw[i + 1] = rgba[1]
    raw[i + 2] = rgba[2]
    raw[i + 3] = rgba[3]
  }
  const b64 = raw.toString('base64')
  return `\x1b_Ga=T,f=32,s=${widthPx},v=${heightPx},c=${cols},r=${rows},i=${imageId},t=d,q=2;${b64}\x1b\\`
}

/**
 * Builds a 32x16 two-half Kitty image (left 16x16 bright red, right 16x16 bright green) placed
 * with source crop `x=16,y=0,w=16,h=16` and cell offset `X=6,Y=3` (`H10` view verification).
 */
function makeKittyCroppedOffsetImage(imageId: number): string {
  const w = 32
  const h = 16
  const raw = Buffer.alloc(w * h * 4)
  for (let y = 0; y < h; y += 1) {
    for (let x = 0; x < w; x += 1) {
      const idx = (y * w + x) * 4
      if (x < 16) {
        raw[idx] = 255
        raw[idx + 1] = 20
        raw[idx + 2] = 20
        raw[idx + 3] = 255
      } else {
        raw[idx] = 20
        raw[idx + 1] = 255
        raw[idx + 2] = 60
        raw[idx + 3] = 255
      }
    }
  }
  const b64 = raw.toString('base64')
  return `\x1b_Ga=T,f=32,s=${w},v=${h},x=16,y=0,w=16,h=16,X=6,Y=3,c=3,r=2,i=${imageId},t=d,q=2;${b64}\x1b\\`
}

let bridge: LiveBrokerBridge

test.beforeEach(async () => {
  bridge = await startLiveBrokerBridge()
})

test.afterEach(async ({ page }) => {
  try {
    await Promise.race([
      page.evaluate(() => window.__apackE2E?.teardown()).catch(() => {}),
      new Promise((r) => setTimeout(r, 3000)),
    ])
  } finally {
    await bridge?.close()
  }
})

for (const mode of ['webgl2', 'canvas2d'] as const) {
  test.describe(`TerminalView live broker E2E (${mode})`, () => {
    test('renders real glyphs, RGB colors, cursor, emoji vs monochrome tinting, and Kitty inline image', async ({
      page,
    }) => {
      const pageErrors: string[] = []
      page.on('pageerror', (err) => pageErrors.push(err.message))

      // Write exact terminal escape sequences to a file inside the bridge tmp dir so shell quoting
      // never alters escapes or UTF-8 emoji bytes.
      const seqFile = join(bridge.tmpDir, `render-${mode}.bin`)
      const magentaImg = makeKittyInlineImage(16, 16, 6, 3, [255, 0, 255, 255], 7)
      const croppedGreenImg = makeKittyCroppedOffsetImage(8)
      const stream = [
        '\x1b[38;2;255;40;40mRED_ROW_GLYPHS\x1b[0m\r\n',
        '\x1b[38;2;40;255;40mGREEN_ROW_GLYPHS\x1b[0m\r\n',
        '\x1b[38;2;40;120;255mBLUE_ROW_GLYPHS\x1b[0m\r\n',
        '\x1b[48;2;240;220;30m\x1b[38;2;0;0;0mYELLOW_BG_BLOCK\x1b[0m\r\n',
        '\x1b[38;2;0;120;255m######\x1b[0m  🟥🟥  \x1b[38;2;255;255;255mEMOJI_ROW\x1b[0m\r\n',
        `${magentaImg}\x1b[6;16H${croppedGreenImg}\r\n\r\n\r\n`,
        'RENDER_READY_OK ',
      ].join('')
      writeFileSync(seqFile, stream, 'utf8')

      await page.goto(bridge.baseUrl)
      const mounted = await page.evaluate(
        ({ m, file }) =>
          window.__apackE2E.mountLiveSession({
            mode: m,
            argv: ['/bin/sh', '-c', 'cat "$1"; sleep 60', 'sh', file],
            cols: 80,
            rows: 20,
            widthPx: 720,
            heightPx: 360,
          }),
        { m: mode, file: seqFile },
      )
      expect(mounted.painterKind).toBe(mode)
      expect(mounted.metrics).not.toBeNull()
      const cellW = mounted.metrics!.cellWidth
      const cellH = mounted.metrics!.cellHeight

      expect(await page.evaluate(() => window.__apackE2E.waitForText('RENDER_READY_OK', 8000))).toBe('met')

      // Deterministically wait for the browser-side TerminalView to receive the final text AND decode
      // the Kitty inline image blob (no fixed sleeps!).
      await expect
        .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 8000 })
        .toContain('RENDER_READY_OK')
      await expect
        .poll(async () => (await page.evaluate(() => window.__apackE2E.painterStats()))?.decodedImageCount ?? 0, {
          timeout: 8000,
        })
        .toBeGreaterThanOrEqual(2)
      if (mode === 'webgl2') {
        await expect
          .poll(async () => (await page.evaluate(() => window.__apackE2E.painterStats()))?.imageTextureCount ?? 0, {
            timeout: 8000,
          })
          .toBeGreaterThanOrEqual(2)
      }
      await page.evaluate(async () => {
        window.__apackE2E.redraw()
        await window.__apackE2E.waitAnimationFrames(4)
      })

      const canvas = page.locator('#terminal-host canvas').first()
      const png = decodePng(await canvas.screenshot())

      // Row 0: red glyphs (`r > 180, g < 100, b < 100`)
      const redPixels = countMatchingPixels(
        png,
        { x: 0, y: 0, w: cellW * 16, h: cellH },
        (r, g, b) => r > 170 && g < 100 && b < 100,
      )
      expect(redPixels).toBeGreaterThan(20)

      // Row 1: green glyphs (`g > 180, r < 100, b < 100`)
      const greenPixels = countMatchingPixels(
        png,
        { x: 0, y: cellH, w: cellW * 18, h: cellH },
        (r, g, b) => g > 170 && r < 100 && b < 100,
      )
      expect(greenPixels).toBeGreaterThan(20)

      // Row 2: blue glyphs (`b > 170, r < 100`)
      const bluePixels = countMatchingPixels(
        png,
        { x: 0, y: cellH * 2, w: cellW * 18, h: cellH },
        (r, g, b) => b > 170 && r < 100 && g < 160,
      )
      expect(bluePixels).toBeGreaterThan(20)

      // Row 3: bright yellow background block (`r > 200, g > 180, b < 80`)
      const yellowPixels = countMatchingPixels(
        png,
        { x: 0, y: cellH * 3, w: cellW * 16, h: cellH },
        (r, g, b) => r > 200 && g > 180 && b < 80,
      )
      expect(yellowPixels).toBeGreaterThan(200)

      // Row 4: monochrome blue `######` vs color emoji `🟥🟥` (red square, NOT tinted blue!)
      const monoBluePixels = countMatchingPixels(
        png,
        { x: 0, y: cellH * 4, w: cellW * 7, h: cellH },
        (r, _g, b) => b > 150 && r < 90,
      )
      expect(monoBluePixels).toBeGreaterThan(15)

      const emojiBand = { x: cellW * 7, y: cellH * 4, w: cellW * 8, h: cellH }
      const emojiNonBg = countNonBackgroundPixels(png, emojiBand, BG_RGB)
      expect(emojiNonBg).toBeGreaterThan(15)
      // On hosts with a color emoji font (macOS Apple Color Emoji & Ubuntu Noto Color Emoji),
      // `🟥` renders strongly red-dominant pixels proving COLOR_TEX preserves native RGB channels.
      const emojiRedPixels = countMatchingPixels(png, emojiBand, (r, _g, b) => r > 150 && r > b + 60)
      expect(emojiRedPixels).toBeGreaterThan(15)

      // Rows 5..8: Kitty inline magenta image texture compositing (`r > 210, g < 50, b > 210`)
      const magentaPixels = countMatchingPixels(
        png,
        { x: 0, y: cellH * 5, w: cellW * 10, h: cellH * 4 },
        (r, g, b) => r > 210 && g < 50 && b > 210,
      )
      expect(magentaPixels).toBeGreaterThan(200)

      // Row 5, col 15 (`\x1b[6;16H`, 0-based col 15): cropped right-half green Kitty image (`x=16,w=16,h=16,X=6,Y=3`)
      // MUST render ONLY bright green pixels (proving sourceRect crop) at the offset position (ZERO red half leaked!).
      const cropBand = { x: cellW * 15, y: cellH * 5, w: cellW * 5, h: cellH * 2 }
      const croppedGreenPixels = countMatchingPixels(png, cropBand, (r, g, b) => g > 200 && r < 60 && b < 100)
      const croppedRedLeak = countMatchingPixels(png, cropBand, (r, g, b) => r > 180 && g < 80 && b < 80)
      expect(croppedGreenPixels).toBeGreaterThan(150)
      expect(croppedRedLeak).toBe(0)
      // Verify `X=6, Y=3` cell offset kept the top-left 4x2 px corner of col 15 row 5 unpainted (background)!
      const topLeftOffsetPixels = countMatchingPixels(
        png,
        { x: Math.round(cellW * 15), y: Math.round(cellH * 5), w: 4, h: 2 },
        (r, g, b) => g > 200 && r < 60 && b < 100,
      )
      expect(topLeftOffsetPixels).toBe(0)

      // Cursor: bright cyan (`0x00ffff` -> `r < 40, g > 200, b > 200`) on the `RENDER_READY_OK ` row
      const cursorPixels = countMatchingPixels(
        png,
        { x: 0, y: cellH * 5, w: png.width, h: png.height - cellH * 5 },
        (r, g, b) => r < 40 && g > 200 && b > 200,
      )
      expect(cursorPixels).toBeGreaterThan(20)

      if (mode === 'webgl2') {
        const stats = await page.evaluate(() => window.__apackE2E.painterStats())
        expect(stats?.atlasEntryCount).toBeGreaterThan(10)
        expect(stats?.imageTextureCount).toBeGreaterThan(0)
      }

      expect(pageErrors).toEqual([])
      await page.evaluate(() => window.__apackE2E.teardown())
    })

    test('supports scrollback history fetch, mouse selection/copy, search highlights, and resize/reflow', async ({
      page,
    }) => {
      const pageErrors: string[] = []
      page.on('pageerror', (err) => pageErrors.push(err.message))

      // Emit 120 lines so early lines scroll well into broker scrollback; include known selection,
      // search, and 70-column reflow targets near the bottom viewport.
      const reflowLong = 'REFLOW_START_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_REFLOW_END'
      const script = [
        'i=1',
        'while [ $i -le 120 ]; do',
        '  if [ $i -eq 112 ]; then printf "HIST_LINE_%04d FIND_ME_99 ALPHA\\r\\n" $i;',
        '  elif [ $i -eq 115 ]; then printf "HIST_LINE_%04d COPY_TARGET_42 BETA\\r\\n" $i;',
        '  elif [ $i -eq 117 ]; then printf "HIST_LINE_%04d FIND_ME_99 GAMMA\\r\\n" $i;',
        `  elif [ $i -eq 118 ]; then printf "${reflowLong}\\r\\n";`,
        '  else printf "HIST_LINE_%04d_PADDING_TEXT\\r\\n" $i; fi',
        '  i=$((i+1))',
        'done',
        'sleep 60',
      ].join('\n')

      await page.goto(bridge.baseUrl)
      const mounted = await page.evaluate(
        ({ m, sh }) =>
          window.__apackE2E.mountLiveSession({
            mode: m,
            argv: ['/bin/sh', '-c', sh],
            cols: 80,
            rows: 20,
            widthPx: 720,
            heightPx: 360,
          }),
        { m: mode, sh: script },
      )
      expect(mounted.painterKind).toBe(mode)
      expect(await page.evaluate(() => window.__apackE2E.waitForText('HIST_LINE_0120', 8000))).toBe('met')
      await expect
        .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 8000 })
        .toContain('HIST_LINE_0120')
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(4))

      const canvas = page.locator('#terminal-host canvas').first()
      const bottomPng = decodePng(await canvas.screenshot())

      // 1. Scrollback history fetch: scroll to top (line 0) and confirm broker FetchRows populates early lines.
      await page.evaluate(() => window.__apackE2E.scrollTo(0))
      await expect
        .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 6000 })
        .toContain('HIST_LINE_0001')
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))
      const topPng = decodePng(await canvas.screenshot())
      expect(Buffer.from(topPng.rgba).equals(Buffer.from(bottomPng.rgba))).toBe(false)

      // Return to live bottom viewport.
      await page.evaluate(() => window.__apackE2E.follow())
      await expect
        .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 6000 })
        .toContain('HIST_LINE_0120')
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))

      // 2. Mouse selection + copy on the row containing `COPY_TARGET_42`.
      const visLines = await page.evaluate(() => window.__apackE2E.visibleLines())
      const copyRowIdx = visLines.findIndex((l) => l.includes('COPY_TARGET_42'))
      expect(copyRowIdx).toBeGreaterThanOrEqual(0)

      const box = await canvas.boundingBox()
      expect(box).not.toBeNull()
      const metrics = mounted.metrics!
      const dragY = box!.y + (copyRowIdx + 0.5) * metrics.cellHeight
      const dragXStart = box!.x + 12 * metrics.cellWidth
      const dragXEnd = box!.x + 34 * metrics.cellWidth

      await page.mouse.move(dragXStart, dragY)
      await page.mouse.down()
      await page.mouse.move(dragXEnd, dragY, { steps: 6 })
      await page.mouse.up()
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))

      const selectedPng = decodePng(await canvas.screenshot())
      // Selection highlight uses `selectionBackground: 0x3b82f6` (`b > 200, g > 100, r < 100`).
      const selPixels = countMatchingPixels(
        selectedPng,
        { x: 0, y: copyRowIdx * metrics.cellHeight, w: selectedPng.width, h: metrics.cellHeight + 2 },
        (r, g, b) => b > 190 && g > 95 && r < 100,
      )
      expect(selPixels).toBeGreaterThan(80)

      const copied = await page.evaluate(() => window.__apackE2E.copy())
      expect(copied.ok).toBe(true)
      expect(copied.text).toContain('COPY_TARGET_42')

      // 3. Live search highlights (`FIND_ME_99` appears on lines 112 & 117).
      const matchTotal = await page.evaluate(() => window.__apackE2E.find('FIND_ME_99', true))
      expect(matchTotal).toBeGreaterThanOrEqual(2)
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))
      const searchPng = decodePng(await canvas.screenshot())
      // `matchBackground: 0xff8800` (orange) and `currentMatchBackground: 0xff00ff` (magenta)
      const highlightPixels = countMatchingPixels(
        searchPng,
        { x: 0, y: 0, w: searchPng.width, h: searchPng.height },
        (r, g, b) => (r > 210 && g > 100 && g < 175 && b < 40) || (r > 210 && g < 40 && b > 210),
      )
      expect(highlightPixels).toBeGreaterThan(100)

      // 4. Resize / reflow: confirm the 72-char line is unwrapped before resize, then shrink the
      //    container, poll until the broker's resized FrameUpdate actually resizes the painter canvas
      //    and bumps epoch, and verify the 72-char line reflowed across two consecutive rows!
      const beforeLines = await page.evaluate(() => window.__apackE2E.visibleLines())
      const unwrappedRow = beforeLines.findIndex((l) => l.includes('REFLOW_START_') && l.includes('_REFLOW_END'))
      expect(unwrappedRow).toBeGreaterThanOrEqual(0)

      const statsBefore = await page.evaluate(() => window.__apackE2E.painterStats())
      expect(statsBefore).not.toBeNull()
      await page.evaluate(() => window.__apackE2E.resizeHost(360, 220))
      await expect
        .poll(
          async () => {
            const st = await page.evaluate(() => window.__apackE2E.painterStats())
            return st !== null && st.canvasWidth < statsBefore!.canvasWidth && st.storeEpoch > statsBefore!.storeEpoch
          },
          { timeout: 8000 },
        )
        .toBe(true)
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))
      const afterLines = await page.evaluate(() => window.__apackE2E.visibleLines())
      const startIdx = afterLines.findIndex((l) => l.includes('REFLOW_START_'))
      const endIdx = afterLines.findIndex((l) => l.includes('_REFLOW_END'))
      expect(startIdx).toBeGreaterThanOrEqual(0)
      expect(endIdx).toBe(startIdx + 1)

      const resizedPng = decodePng(await canvas.screenshot())
      expect(resizedPng.width).toBeLessThan(bottomPng.width)
      expect(
        countNonBackgroundPixels(resizedPng, { x: 0, y: 0, w: resizedPng.width, h: resizedPng.height }, BG_RGB),
      ).toBeGreaterThan(200)

      expect(pageErrors).toEqual([])
      await page.evaluate(() => window.__apackE2E.teardown())
    })

    test('fits inside the padding of the element it is mounted in', async ({ page }) => {
      await page.goto(bridge.baseUrl)
      const mounted = await page.evaluate(
        (m) =>
          window.__apackE2E.mountLiveSession({
            mode: m,
            argv: ['/bin/sh', '-c', 'printf READY; sleep 60'],
            widthPx: 500,
            heightPx: 300,
            paddingPx: 23,
          }),
        mode,
      )
      expect(mounted.painterKind).toBe(mode)
      const { cellWidth, cellHeight } = mounted.metrics!
      const size = { columns: Math.floor((500 - 46) / cellWidth), rows: Math.floor((300 - 46) / cellHeight) }
      const stats = () => page.evaluate(() => window.__apackE2E.painterStats())
      await expect.poll(async () => (await stats())?.lastFit).toMatchObject(size)
      await expect.poll(async () => (await stats())?.canvasWidth).toBe(Math.round(size.columns * cellWidth))
      const host = (await page.locator('#terminal-host').boundingBox())!
      const canvas = (await page.locator('#terminal-host canvas').first().boundingBox())!
      expect(canvas.x).toBeGreaterThanOrEqual(host.x + 23)
      expect(canvas.y).toBeGreaterThanOrEqual(host.y + 23)
      expect(canvas.x + canvas.width).toBeLessThanOrEqual(host.x + 500 - 23)
      expect(canvas.y + canvas.height).toBeLessThanOrEqual(host.y + 300 - 23)
    })

    test('scrolls and copies the rows it holds after the program exits, and says which are lost', async ({ page }) => {
      const script = [
        'i=1',
        'while [ $i -le 1500 ]; do printf "HIST_LINE_%04d\\r\\n" $i; i=$((i+1)); done',
        'IFS= read -r _line',
      ].join('\n')
      await page.goto(bridge.baseUrl)
      const mounted = await page.evaluate(
        ({ m, sh }) => window.__apackE2E.mountLiveSession({ mode: m, argv: ['/bin/sh', '-c', sh], rows: 20 }),
        { m: mode, sh: script },
      )
      const mirror = () => page.evaluate(() => window.__apackE2E.mirrorText())
      await expect.poll(mirror, { timeout: 8000 }).toContain('HIST_LINE_1500')
      await page.evaluate(() => window.__apackE2E.sendText('\n'))
      await expect.poll(() => page.evaluate(() => window.__apackE2E.hasEnded())).toBe(true)

      const lines = await page.evaluate(() => window.__apackE2E.visibleLines())
      const row = lines.findIndex((line) => line.includes('HIST_LINE_1495'))
      expect(row).toBeGreaterThanOrEqual(0)
      const { cellWidth, cellHeight } = mounted.metrics!
      const box = (await page.locator('#terminal-host canvas').first().boundingBox())!
      const y = box.y + (row + 0.5) * cellHeight
      await page.mouse.move(box.x + 0.5 * cellWidth, y)
      await page.mouse.down()
      await page.mouse.move(box.x + 13.5 * cellWidth, y + cellHeight, { steps: 4 })
      await page.mouse.up()
      expect(await page.evaluate(() => window.__apackE2E.copy())).toEqual({
        ok: true,
        text: 'HIST_LINE_1495\nHIST_LINE_1496',
      })

      await page.evaluate(() => window.__apackE2E.scrollTo(0))
      await expect.poll(mirror).toContain('history unavailable')
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))
      const png = decodePng(await page.locator('#terminal-host canvas').first().screenshot())
      expect(countNonBackgroundPixels(png, { x: 0, y: 0, w: png.width, h: cellHeight }, BG_RGB)).toBeGreaterThan(20)
    })

    test('draws each character of what a font has a ligature for on its own', async ({ page }) => {
      const text = LIGATURES.map(({ pair }) => pair).join('')
      await page.goto(bridge.baseUrl)
      const mounted = await page.evaluate(
        ({ m, font, sh }) =>
          window.__apackE2E.mountLiveSession({
            mode: m,
            argv: ['/bin/sh', '-c', sh],
            // Its characters are 9 pixels wide at this size, and only whole pixels are drawn a run at a time
            font: { family: 'Ligature Test', size: 15, base64: font },
          }),
        // The cursor goes below, away from the text
        { m: mode, font: ligatureFont().toString('base64'), sh: `printf '%s\\r\\n' '${text}'; sleep 60` },
      )
      expect(mounted.painterKind).toBe(mode)
      expect(mounted.metrics!.cellWidth).toBe(9)
      await expect.poll(() => page.evaluate(() => window.__apackE2E.mirrorText())).toContain(text)
      await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))
      const png = decodePng(await page.locator('#terminal-host canvas').first().screenshot())
      const { cellWidth, cellHeight } = mounted.metrics!
      const inkAround = (x: number) => countNonBackgroundPixels(png, { x: x - 1, y: 0, w: 2, h: cellHeight }, BG_RGB)
      for (let column = 0; column < text.length; column += 1) {
        expect(inkAround((column + 0.5) * cellWidth), `inside character ${column}`).toBeGreaterThan(5)
        expect(inkAround((column + 1) * cellWidth), `after character ${column}`).toBe(0)
      }
    })
  })
}

for (const ratio of [1, 1.25, 2]) {
  test(`both painters draw rows on the same device pixels between two rows at a pixel ratio of ${ratio}`, async ({
    browser,
  }) => {
    const context = await browser.newContext({ viewport: { width: 900, height: 600 }, deviceScaleFactor: ratio })
    const page = await context.newPage()
    try {
      // Bands of colour a row high, so that a row between two device pixels would show as blended edges
      const script = [
        'i=0',
        'while [ $i -lt 60 ]; do',
        '  printf "\\033[48;2;%d;0;200m    \\033[0m\\r\\n" $(( (i % 2) * 200 )); i=$((i+1))',
        'done',
        'printf DONE; sleep 60',
      ].join('\n')
      await page.goto(bridge.baseUrl)
      const shots: DecodedPng[] = []
      let cellWidth = 0
      for (const mode of ['webgl2', 'canvas2d'] as const) {
        const mounted = await page.evaluate(
          ({ m, sh }) => window.__apackE2E.mountLiveSession({ mode: m, argv: ['/bin/sh', '-c', sh], rows: 20 }),
          { m: mode, sh: script },
        )
        expect(mounted.painterKind).toBe(mode)
        cellWidth = mounted.metrics!.cellWidth
        await expect.poll(() => page.evaluate(() => window.__apackE2E.mirrorText())).toContain('DONE')
        await page.evaluate(() => window.__apackE2E.scrollBy(-3.37))
        await page.evaluate(() => window.__apackE2E.waitAnimationFrames(4))
        shots.push(decodePng(await page.locator('#terminal-host canvas').first().screenshot()))
      }
      const column = (png: DecodedPng) => {
        const x = Math.floor(2 * cellWidth * ratio)
        const at = (y: number) => (y * png.width + x) * 4
        return Array.from({ length: png.height }, (_, y) => png.rgba.slice(at(y), at(y) + 3).join())
      }
      const [webgl, canvas] = shots.map(column) as [string[], string[]]
      expect(canvas).toEqual(webgl)
      expect([...new Set(webgl)].sort()).toEqual(['0,0,200', '200,0,200'])
    } finally {
      await context.close()
    }
  })
}

test('WebGL2AtlasPainter recovers cleanly from WEBGL_lose_context -> webglcontextrestored', async ({ page }) => {
  const pageErrors: string[] = []
  page.on('pageerror', (err) => pageErrors.push(err.message))

  const seqFile = join(bridge.tmpDir, 'webgl-loss.bin')
  const magentaImg = makeKittyInlineImage(16, 16, 6, 3, [255, 0, 255, 255], 19)
  writeFileSync(
    seqFile,
    `\x1b[38;2;255;40;40mBEFORE_AND_AFTER_LOSS\x1b[0m\r\n${magentaImg}\r\n\r\n\r\nCTX_READY\r\n`,
    'utf8',
  )

  await page.goto(bridge.baseUrl)
  const mounted = await page.evaluate(
    ({ file }) =>
      window.__apackE2E.mountLiveSession({
        mode: 'webgl2',
        argv: ['/bin/sh', '-c', 'cat "$1"; sleep 60', 'sh', file],
        cols: 80,
        rows: 20,
        widthPx: 720,
        heightPx: 360,
      }),
    { file: seqFile },
  )
  expect(mounted.painterKind).toBe('webgl2')
  expect(await page.evaluate(() => window.__apackE2E.waitForText('CTX_READY', 8000))).toBe('met')
  await expect
    .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 8000 })
    .toContain('CTX_READY')
  await expect
    .poll(async () => (await page.evaluate(() => window.__apackE2E.painterStats()))?.imageTextureCount ?? 0, {
      timeout: 8000,
    })
    .toBeGreaterThan(0)
  await page.evaluate(() => window.__apackE2E.waitAnimationFrames(4))

  const canvas = page.locator('#terminal-host canvas').first()
  const beforePng = decodePng(await canvas.screenshot())
  const beforeRed = countMatchingPixels(
    beforePng,
    { x: 0, y: 0, w: beforePng.width, h: 40 },
    (r, g, b) => r > 170 && g < 100 && b < 100,
  )
  const beforeMagenta = countMatchingPixels(
    beforePng,
    { x: 0, y: 12, w: 120, h: 100 },
    (r, g, b) => r > 210 && g < 50 && b > 210,
  )
  expect(beforeRed).toBeGreaterThan(20)
  expect(beforeMagenta).toBeGreaterThan(200)

  // Trigger real WebGL2 context loss & restoration via WEBGL_lose_context.
  const recovery = await page.evaluate(() => window.__apackE2E.loseAndRestoreWebGLContext())
  expect(recovery.duringLoss.isContextLost).toBe(true)
  expect(recovery.duringLoss.contextLostCount).toBe(1)
  expect(recovery.afterRestore.isContextLost).toBe(false)
  expect(recovery.afterRestore.atlasEntryCount).toBeGreaterThan(5)
  expect(recovery.afterRestore.imageTextureCount).toBeGreaterThan(0)

  // Verify real composited pixels AFTER restoration contain BOTH the red glyphs AND magenta image!
  const afterPng = decodePng(await canvas.screenshot())
  const afterRed = countMatchingPixels(
    afterPng,
    { x: 0, y: 0, w: afterPng.width, h: 40 },
    (r, g, b) => r > 170 && g < 100 && b < 100,
  )
  const afterMagenta = countMatchingPixels(
    afterPng,
    { x: 0, y: 12, w: 120, h: 100 },
    (r, g, b) => r > 210 && g < 50 && b > 210,
  )
  expect(afterRed).toBeGreaterThan(20)
  expect(afterMagenta).toBeGreaterThan(200)

  expect(pageErrors).toEqual([])
  await page.evaluate(() => window.__apackE2E.teardown())
})

test('goes on drawing when other WebGL contexts crowd out its own, and takes it back once they are gone', async ({ page }) => {
  const pageErrors: string[] = []
  page.on('pageerror', (err) => pageErrors.push(err.message))
  const seqFile = join(bridge.tmpDir, 'webgl-crowd.bin')
  writeFileSync(seqFile, '\x1b[38;2;255;40;40mSTILL_SHOWN_HERE\x1b[0m\r\nCROWD_READY\r\n', 'utf8')

  await page.goto(bridge.baseUrl)
  const mounted = await page.evaluate(
    ({ file }) =>
      window.__apackE2E.mountLiveSession({
        mode: 'webgl2',
        argv: ['/bin/sh', '-c', 'cat "$1"; read -r line; printf "\\033[38;2;40;255;40m%s\\033[0m" "GOT_$line"; sleep 60', 'sh', file],
        cols: 80,
        rows: 20,
        widthPx: 720,
        heightPx: 360,
      }),
    { file: seqFile },
  )
  expect(mounted.painterKind).toBe('webgl2')
  expect(await page.evaluate(() => window.__apackE2E.waitForText('CROWD_READY', 8000))).toBe('met')
  await expect
    .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 8000 })
    .toContain('CROWD_READY')

  const canvas = page.locator('#terminal-host canvas').first()
  const shown = async () => {
    const png = decodePng(await canvas.screenshot())
    const all = { x: 0, y: 0, w: png.width, h: png.height }
    return {
      red: countMatchingPixels(png, all, (r, g, b) => r > 170 && g < 100 && b < 100),
      green: countMatchingPixels(png, all, (r, g, b) => r < 100 && g > 170 && b < 100),
    }
  }
  expect((await shown()).red).toBeGreaterThan(20)

  const crowded = await page.evaluate(() => window.__apackE2E.crowdOutWebGLContext())
  expect(crowded.isContextLost).toBe(true)
  expect((await shown()).red).toBeGreaterThan(20)
  // And what the program prints from then on.
  await page.evaluate(() => window.__apackE2E.sendText('it\r'))
  await expect.poll(async () => (await shown()).green, { timeout: 8000 }).toBeGreaterThan(20)

  // Chromium gives an evicted context back when others are collected, not when they are released.
  await page.evaluate(() => window.__apackE2E.uncrowdWebGLContexts())
  const devtools = await page.context().newCDPSession(page)
  await devtools.send('HeapProfiler.collectGarbage')
  await expect
    .poll(async () => (await page.evaluate(() => window.__apackE2E.painterStats()))?.isContextLost, { timeout: 10_000 })
    .toBe(false)
  await page.evaluate(() => window.__apackE2E.waitAnimationFrames(4))
  const back = await shown()
  expect(back.red).toBeGreaterThan(20)
  expect(back.green).toBeGreaterThan(20)

  expect(pageErrors).toEqual([])
  await page.evaluate(() => window.__apackE2E.teardown())
})

test('renders crisply at fractional DPR (1.25), opens OSC 8 links on Ctrl-click, and refreshes hover under a stationary pointer', async ({
  browser,
}) => {
  const context = await browser.newContext({
    viewport: { width: 900, height: 600 },
    deviceScaleFactor: 1.25,
  })
  const page = await context.newPage()
  const pageErrors: string[] = []
  page.on('pageerror', (err) => pageErrors.push(err.message))

  try {
    // Emit an OSC 8 hyperlink on row 0, then wait for stdin newline before overwriting row 0 in-place
    // with a second OSC 8 target at the exact same columns (same epoch).
    const sh = [
      'printf "\\033[1;1H\\033]8;;https://first.apack.dev\\033\\\\OPEN_LINK\\033]8;;\\033\\\\ READY_ONE\\r\\n"',
      'IFS= read -r _line',
      'printf "\\033[1;1H\\033]8;;https://second.apack.dev\\033\\\\OPEN_LINK\\033]8;;\\033\\\\ READY_TWO\\r\\n"',
      'sleep 60',
    ].join('\n')

    await page.goto(bridge.baseUrl)
    const dpr = await page.evaluate(() => window.devicePixelRatio)
    expect(dpr).toBe(1.25)

    const mounted = await page.evaluate(
      ({ script }) =>
        window.__apackE2E.mountLiveSession({
          mode: 'canvas2d',
          argv: ['/bin/sh', '-c', script],
          cols: 60,
          rows: 12,
          widthPx: 600,
          heightPx: 260,
          mac: false,
          linkPreview: 'osc8',
        }),
      { script: sh },
    )
    expect(mounted.painterKind).toBe('canvas2d')
    expect(await page.evaluate(() => window.__apackE2E.waitForText('READY_ONE', 8000))).toBe('met')
    await expect
      .poll(async () => page.evaluate(() => window.__apackE2E.mirrorText()), { timeout: 8000 })
      .toContain('READY_ONE')
    await page.evaluate(() => window.__apackE2E.waitAnimationFrames(3))

    const canvas = page.locator('#terminal-host canvas').first()
    const box = await canvas.boundingBox()
    expect(box).not.toBeNull()
    const { cellWidth, cellHeight } = mounted.metrics!
    const linkX = box!.x + cellWidth * 3.5
    const linkY = box!.y + cellHeight * 0.5

    // Verify real fractional-DPR canvas renders visible glyphs
    const shot = decodePng(await canvas.screenshot())
    expect(
      countNonBackgroundPixels(shot, { x: 0, y: 0, w: shot.width, h: Math.min(shot.height, Math.ceil(cellHeight * 2)) }, BG_RGB),
    ).toBeGreaterThan(20)

    // Hover OSC 8 link and Ctrl-click to open it
    await page.mouse.move(linkX, linkY)
    await expect
      .poll(async () => page.evaluate(() => window.__apackE2E.hoverInfo()), { timeout: 5000 })
      .toEqual({ title: 'https://first.apack.dev', cursor: 'pointer', openedLinks: [] })

    await page.keyboard.down('Control')
    await page.mouse.click(linkX, linkY)
    await page.keyboard.up('Control')
    await expect
      .poll(async () => (await page.evaluate(() => window.__apackE2E.hoverInfo()))?.openedLinks ?? [], { timeout: 5000 })
      .toEqual(['https://first.apack.dev'])

    // Trigger in-place same-epoch overwrite under the stationary pointer (ZERO mouse movement!)
    await page.evaluate(() => window.__apackE2E.sendText('\n'))
    expect(await page.evaluate(() => window.__apackE2E.waitForText('READY_TWO', 8000))).toBe('met')
    await expect
      .poll(async () => (await page.evaluate(() => window.__apackE2E.hoverInfo()))?.title ?? '', { timeout: 8000 })
      .toBe('https://second.apack.dev')

    // Stationary Ctrl-click (`down` + `up` with zero `mousemove`) after silent target mutation MUST NOT open the spoofed link!
    await page.keyboard.down('Control')
    await page.mouse.down()
    await page.mouse.up()
    await page.keyboard.up('Control')
    await page.evaluate(() => window.__apackE2E.waitAnimationFrames(2))
    expect((await page.evaluate(() => window.__apackE2E.hoverInfo()))?.openedLinks).toEqual(['https://first.apack.dev'])

    expect(pageErrors).toEqual([])
    await page.evaluate(() => window.__apackE2E.teardown())
  } finally {
    await context.close()
  }
})
