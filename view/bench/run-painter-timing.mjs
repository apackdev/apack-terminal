// Runs the painter timing page (painter-timing.ts) in Chromium, once for each painter, and prints each result as one
// JSON line.
//
//   [CHROME=<a chromium binary>] node view/bench/run-painter-timing.mjs [frames=300] [minimumContrast=4.5]
//
// The page's settings are the query string: see painter-timing.ts. It draws with whatever GPU the browser is given,
// so a WebGL2 figure from a machine with none is of a software rasteriser. Playwright's own Chromium is the one run
// unless CHROME names another.
import { fileURLToPath } from 'node:url'
import { chromium } from '@playwright/test'
import { createServer } from 'vite'

const settings = process.argv.slice(2)
const server = await createServer({
  root: fileURLToPath(new URL('..', import.meta.url)),
  logLevel: 'error',
  server: { host: '127.0.0.1', port: 0 },
})
await server.listen()
const browser = await chromium.launch({ headless: true, executablePath: process.env.CHROME || undefined })
try {
  for (const painter of ['canvas', 'webgl2']) {
    const tab = await browser.newPage({ viewport: { width: 1700, height: 1000 } })
    const failed = new Promise((_, reject) => tab.on('pageerror', reject))
    const query = new URLSearchParams([['painter', painter], ...settings.map((setting) => setting.split('='))])
    const { port } = server.httpServer.address()
    await tab.goto(`http://127.0.0.1:${port}/bench/painter-timing.html?${query}`)
    const done = tab.waitForFunction(() => window.__result !== undefined, null, { timeout: 900_000, polling: 250 })
    await Promise.race([done, failed])
    console.log(JSON.stringify(await tab.evaluate(() => window.__result)))
    await tab.close()
  }
} finally {
  await browser.close()
  await server.close()
}
