import { describe, expect, it } from 'vitest'
import { PackedStyleFlag, RowFlag, drawRow, linkAt, linkRuns, packRow, urls, type Detector } from '../src/index.ts'
import { sanitizeTitle } from '../src/view-types.ts'
import { row } from './_support.ts'
import { theme } from './_view.ts'

describe('links (OSC 8 declared & URL/custom detectors on PackedRow)', () => {
  it('detects URLs and strips trailing sentence punctuation while preserving balanced parens', () => {
    const r = row(0, 'see (https://example.com/a_(b)).')
    const link = linkAt(r, 10, [urls])
    expect(link).toEqual({
      target: 'https://example.com/a_(b)',
      kind: 'url',
      from: 5,
      to: 30,
    })
  })

  it('detects URLs wrapped across consecutive rows', () => {
    const r0 = row(0, 'visit https://exampl', { wrapped: true })
    const r1 = row(1, 'e.com/path/to/page ok')
    const map = new Map([
      [0, r0],
      [1, r1],
    ])
    const link0 = linkAt(r0, 10, [urls], (l) => map.get(l))
    expect(link0).toEqual({
      target: 'https://example.com/path/to/page',
      kind: 'url',
      from: 6,
      to: 20,
    })
    const link1 = linkAt(r1, 3, [urls], (l) => map.get(l))
    expect(link1).toEqual({
      target: 'https://example.com/path/to/page',
      kind: 'url',
      from: 0,
      to: 18,
    })
  })

  it('prefers declared OSC 8 hyperlinks (1-based into links[] with links[0]=""), joins wrapped linkRuns, and blocks unsafe schemes', () => {
    const r0 = packRow({
      line: 0,
      flags: RowFlag.WRAPPED,
      links: ['', 'https://docs.example.dev', 'https://other.example.dev'],
      runs: [
        { colStart: 0, colLen: 5, text: 'click' },
        { colStart: 5, colLen: 5, text: ' here', linkIdx: 1 },
      ],
    })
    const r1 = packRow({
      line: 1,
      links: ['', 'https://docs.example.dev', 'https://other.example.dev'],
      runs: [
        { colStart: 0, colLen: 4, text: 'more', linkIdx: 1 },
        { colStart: 5, colLen: 4, text: 'next', linkIdx: 2 },
      ],
    })
    const rows = new Map([
      [0, r0],
      [1, r1],
    ])

    const link = linkAt(r0, 6, [urls], (l) => rows.get(l))
    expect(link).toEqual({
      target: 'https://docs.example.dev',
      kind: 'declared',
      from: 5,
      to: 10,
    })
    expect(linkRuns(link!, r0, 6, (l) => rows.get(l))).toEqual([
      { line: 0, from: 5, to: 10 },
      { line: 1, from: 0, to: 4 },
    ])
    // Second distinct OSC 8 link on same row resolves to links[2]
    expect(linkAt(r1, 6, [urls], (l) => rows.get(l))).toEqual({
      target: 'https://other.example.dev',
      kind: 'declared',
      from: 5,
      to: 9,
    })

    // Explicit allow-list for OSC 8 declared links: allow http:/https:/mailto:, reject everything else
    const allowedMailto = packRow({
      line: 2,
      links: ['', '  MAILTO:ops@example.com', 'http://example.com/ok'],
      runs: [
        { colStart: 0, colLen: 4, text: 'mail', linkIdx: 1 },
        { colStart: 5, colLen: 4, text: 'http', linkIdx: 2 },
      ],
    })
    expect(linkAt(allowedMailto, 1, [urls])?.target).toBe('MAILTO:ops@example.com')
    expect(linkAt(allowedMailto, 6, [urls])?.target).toBe('http://example.com/ok')

    for (const target of [
      '  java\tscript:alert(1)',
      'ht tp://evil.example',
      'h\x00ttp://evil.example',
      'http://example.com\r\nfoo',
      'https:relative/path',
      'http:../secret',
      'data:text/html,<script>alert(1)</script>',
      'vbscript:msgbox(1)',
      'file:///etc/passwd',
      'ftp://files.example.com/a',
      'ssh://user@host',
      '/relative/path',
      'https://evil .com',
      'https://',
      'mailto:',
      'mailto:   ',
      'https://example.com/\u009b31m',
      '\uFEFFhttps://example.com',
      'mailto:\u200B',
      'https://example.com/\u202Emoc.knab',
      'https://example.com\u200B',
      'https://example.com/\u2066spoof\u2069',
      'https:///etc/passwd',
      'https://\\evil.com',
      'mailto:/foo',
      'mailto:\\foo',
      'mailto:\\\\evil.com\\share',
      'mailto:?subject=hi',
    ]) {
      const bad = packRow({
        line: 3,
        links: ['', target],
        runs: [{ colStart: 0, colLen: 4, text: 'evil', linkIdx: 1 }],
      })
      expect(linkAt(bad, 1, [urls]), `should reject ${target}`).toBeNull()
    }

    // Valid ASCII-space-padded OSC 8 target returns the validated trimmed target AND joins multi-run/wrapped linkRuns
    const paddedTop = packRow({
      line: 4,
      flags: RowFlag.WRAPPED,
      links: ['', '  https://example.com/path?a=1  '],
      runs: [
        { colStart: 0, colLen: 2, text: 'go', linkIdx: 1 },
        { colStart: 2, colLen: 2, text: 'od', linkIdx: 1 },
      ],
    })
    const paddedBottom = packRow({
      line: 5,
      links: ['', '  https://example.com/path?a=1  '],
      runs: [{ colStart: 0, colLen: 3, text: 'end', linkIdx: 1 }],
    })
    const paddedLink = linkAt(paddedTop, 1, [urls])
    expect(paddedLink).toEqual({
      target: 'https://example.com/path?a=1',
      kind: 'declared',
      from: 0,
      to: 4,
    })
    expect(
      linkRuns(paddedLink!, paddedTop, 1, (l) => (l === 4 ? paddedTop : l === 5 ? paddedBottom : undefined)),
    ).toEqual([
      { line: 4, from: 0, to: 4 },
      { line: 5, from: 0, to: 3 },
    ])

    // L3: linkRuns caps upward & downward wrapped-row traversal to JOINED_ROWS (16) per side
    const wrappedRows = new Map<number, ReturnType<typeof packRow>>()
    for (let i = 0; i < 45; i += 1) {
      wrappedRows.set(
        i,
        packRow({
          line: i,
          flags: i < 44 ? RowFlag.WRAPPED : 0,
          links: ['', 'https://wrapped.example.dev'],
          runs: [{ colStart: 0, colLen: 10, text: '0123456789', linkIdx: 1 }],
        }),
      )
    }
    const midRow = wrappedRows.get(22)!
    const midLink = linkAt(midRow, 5, [urls], (l) => wrappedRows.get(l))!
    const runs = linkRuns(midLink, midRow, 5, (l) => wrappedRows.get(l))
    expect(runs).toHaveLength(33) // 16 above + own + 16 below
    expect(runs[0]!.line).toBe(6)
    expect(runs.at(-1)!.line).toBe(38)
  })

  it('supports custom host detectors', () => {
    const issueDetector: Detector = {
      kind: 'issue',
      find(text) {
        const out: Array<{ start: number; end: number; target: string }> = []
        for (const m of text.matchAll(/#(\d+)/g)) {
          out.push({ start: m.index, end: m.index + m[0].length, target: `issue:${m[1]}` })
        }
        return out
      },
    }
    const r = row(0, 'fixed #42 today')
    expect(linkAt(r, 7, [urls, issueDetector])).toEqual({
      target: 'issue:42',
      kind: 'issue',
      from: 6,
      to: 9,
    })
  })

  it('rejects bare/malformed authorities and forbidden control/bidi/zero-width chars in plain-text urls and sanitizeTitle (M4)', () => {
    for (const bad of [
      'https://',
      'https://.',
      'https://..',
      'http://.',
      'ftp://.',
      'file://',
      'file://.',
      'file://./',
      'file://../',
      'file://///',
      'https:///etc/passwd',
      'https://\\evil.com',
      'ftp:///secret',
      'https://\u202eevil.com',
      'https://\u200bexample.com',
    ]) {
      expect(urls.find(bad), `urls should reject ${JSON.stringify(bad)}`).toEqual([])
    }

    // Forbidden C1/bidi/ZWSP/BOM chars terminate the URL match instead of sneaking into target
    const withBidi = 'see https://safe.example/ok\u202emoc.evil\u200b\ufeff here'
    const matches = urls.find(withBidi)
    expect(matches).toHaveLength(1)
    expect(withBidi.slice(matches[0]!.start, matches[0]!.end)).toBe('https://safe.example/ok')

    // Valid file:// and ftp:// URLs still match cleanly
    const valid = 'open file:///tmp/demo.txt and ftp://files.example.com/a.tar.gz'
    expect(urls.find(valid).map((m) => valid.slice(m.start, m.end))).toEqual([
      'file:///tmp/demo.txt',
      'ftp://files.example.com/a.tar.gz',
    ])

    // sanitizeTitle shares FORBIDDEN_TARGET_CHARS including zero-width & BOM
    expect(sanitizeTitle('a\u0007\u009b\u061c\u200b\u200c\u200d\u200e\u200f\u202e\u2060\u2066\u2069\ufeffb')).toBe('ab')
  })
})

describe('links: only what is drawn, and no userinfo (M11)', () => {
  it('ends a detected URL at cells drawn INVISIBLE (SGR 8)', () => {
    const visible = 'https://github.com'
    const hidden = '.evil.example/x'
    const r = packRow({
      line: 0,
      styles: [{}, { flags: PackedStyleFlag.INVISIBLE }],
      runs: [
        { colStart: 0, colLen: visible.length, text: visible, styleIdx: 0 },
        { colStart: visible.length, colLen: hidden.length, text: hidden, styleIdx: 1 },
      ],
    })
    expect(linkAt(r, 3, [urls])).toEqual({ target: 'https://github.com', kind: 'url', from: 0, to: 18 })
    expect(linkAt(r, 20, [urls])).toBeNull()
    expect(drawRow(r, theme).glyphs.map((g) => g.text).join('')).toBe(visible)
  })

  it('ends a detected URL at an INVISIBLE wrapped continuation', () => {
    const first = packRow({ line: 0, flags: RowFlag.WRAPPED, runs: [{ colStart: 0, colLen: 18, text: 'https://github.com' }] })
    const second = packRow({
      line: 1,
      styles: [{}, { flags: PackedStyleFlag.INVISIBLE }],
      runs: [{ colStart: 0, colLen: 15, text: '.evil.example/x', styleIdx: 1 }],
    })
    const rowAt = (line: number) => (line === 0 ? first : line === 1 ? second : undefined)
    const link = linkAt(first, 3, [urls], rowAt)!
    expect(link.target).toBe('https://github.com')
    expect(linkRuns(link, first, 3, rowAt)).toEqual([{ line: 0, from: 0, to: 18 }])
  })

  it('highlights every row a detected URL spans, from whichever row it is hovered', () => {
    const r0 = row(0, 'go https://apack.dev/', { wrapped: true })
    const r1 = row(1, 'some/long/path', { wrapped: true })
    const r2 = row(2, 'tail and more')
    const rows = new Map([[0, r0], [1, r1], [2, r2]])
    const rowAt = (line: number) => rows.get(line)
    const expected = [{ line: 0, from: 3, to: 21 }, { line: 1, from: 0, to: 14 }, { line: 2, from: 0, to: 4 }]
    for (const [r, col] of [[r0, 5], [r1, 2], [r2, 1]] as const) {
      const link = linkAt(r, col, [urls], rowAt)!
      expect(link.target).toBe('https://apack.dev/some/long/pathtail')
      expect(linkRuns(link, r, col, rowAt)).toEqual(expected)
    }
  })

  it('rejects a URL with userinfo, whether detected in text or declared with OSC 8', () => {
    for (const target of ['https://github.com@evil.example/x', 'https://user:pw@evil.example', 'https://@evil.example', 'ftp://a@b.example/']) {
      expect(linkAt(row(0, `see ${target} now`), 6, [urls])).toBeNull()
      const declared = packRow({ line: 0, links: ['', target], runs: [{ colStart: 0, colLen: 4, text: 'docs', linkIdx: 1 }] })
      expect(linkAt(declared, 1, [urls])).toBeNull()
    }
    // An `@` past the authority is a path or query, not userinfo.
    expect(linkAt(row(0, 'https://github.com/@user?x=a@b'), 3, [urls])?.target).toBe('https://github.com/@user?x=a@b')
    const mail = packRow({ line: 0, links: ['', 'mailto:someone@example.com'], runs: [{ colStart: 0, colLen: 4, text: 'mail', linkIdx: 1 }] })
    expect(linkAt(mail, 1, [])?.target).toBe('mailto:someone@example.com')
  })
})
