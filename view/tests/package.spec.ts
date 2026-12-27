import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { expect, it } from 'vitest'

it('resolves to one module, for a loader that asks as `require` does too', () => {
  const { main, types, exports } = JSON.parse(readFileSync(join(import.meta.dirname, '../package.json'), 'utf8'))
  expect(exports['.']).toEqual({ types, import: main, default: main })
  // The first condition that matches is taken, so the one that always does comes last.
  expect(Object.keys(exports['.']).at(-1)).toBe('default')
})
