// Where a link ends: at what cannot be part of a URL, never at the edge of what happens to be loaded or drawn, and
// never on another computer's files.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { linkAt, linkRuns, urls, type Detector, type PackedRow } from '../src/index.ts'
import { MAX_JOINED_CELLS, findLink, hostUnlikeWritten } from '../src/links.ts'
import { previewOf } from '../src/view-types.ts'
import { LINK_DWELL_MS } from '../src/view-pointer.ts'
import { TestClock } from './_clock.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

/** `text` wrapped at `columns`, the first row on line `first` */
function wrapped(text: string, columns: number, first = 0): PackedRow[] {
  const parts = text.match(new RegExp(`.{1,${columns}}`, 'g'))!
  return parts.map((part, index) => row(first + index, part, { wrapped: index < parts.length - 1 }))
}

const found = (text: string) => urls.find(text).map(({ start, end }) => text.slice(start, end))

describe('a link on a wrapped line', () => {
  const url = 'https://example.com/a/long/path/to/sign/in'
  const rows = wrapped(url, 10, 5)
  const all = new Map(rows.map((r) => [r.line, r]))
  const known = (from: number, to: number) => (line: number) =>
    line >= from && line <= to ? all.get(line) : line < 5 || line > 9 ? null : undefined

  it.each([5, 6, 7, 8, 9])('is whole from row %i', (line) => {
    const link = linkAt(all.get(line)!, 1, [urls], known(5, 9), 10)
    expect(link?.target).toBe(url)
    expect(linkRuns(link!, all.get(line)!, 1, known(5, 9), 10)).toHaveLength(5)
  })

  it('is not offered while a row it goes on into is unknown, which is the row to ask for', () => {
    expect(linkAt(all.get(6)!, 1, [urls], known(5, 8), 10)).toBeNull()
    expect(findLink(all.get(6)!, 1, [urls], known(5, 8), 10)).toBe(9)
    expect(findLink(all.get(5)!, 1, [urls], known(5, 5), 10)).toBe(6)
    // Nothing on the later rows says that they are of a link, so nothing is asked for them.
    expect(findLink(all.get(7)!, 1, [urls], known(6, 9), 10)).toBeNull()
  })

  it('is not offered when the row it may have started on is unknown', () => {
    const middle = row(6, 'https://a.example')
    expect(findLink(middle, 1, [urls], (line) => (line === 6 ? middle : undefined), 20)).toBe(5)
    expect(findLink(middle, 1, [urls], (line) => (line === 6 ? middle : null), 20)).toMatchObject({ target: 'https://a.example' })
    expect(findLink(middle, 1, [urls], (line) => (line === 5 ? row(5, 'x') : undefined), 20)).toMatchObject({ from: 0, to: 17 })
  })

  it('is offered when a blank ends it before the rows that are unknown', () => {
    const r = row(6, 'and https://a.example so on', { wrapped: true })
    expect(findLink(r, 6, [urls], () => undefined, 27)).toMatchObject({ target: 'https://a.example' })
    // Cells left blank at the end of a row are blanks too, whether or not they were written.
    const short = row(6, 'and https://a.example', { wrapped: true })
    expect(findLink(short, 6, [urls], (line) => (line < 6 ? null : undefined), 27)).toMatchObject({ target: 'https://a.example' })
    expect(findLink(short, 6, [urls], (line) => (line < 6 ? null : undefined), 21)).toBe(7)
  })

  it('is not offered when only what is trimmed off its end reaches the unknown row', () => {
    const r = row(0, 'https://a.example/b.', { wrapped: true })
    expect(findLink(r, 1, [urls], () => undefined, 20)).toBe(1)
  })

  it('is whole however many rows it takes, up to a bound past which it is not offered', () => {
    const long = (cells: number) => {
      const target = `https://example.com/${'a'.repeat(cells - 20)}`
      const parts = wrapped(target, 40)
      const rowAt = (line: number) => parts[line] ?? null
      return { target, parts, rowAt }
    }
    const token = long(1845)
    for (const index of [0, 5, 20, token.parts.length - 1]) {
      expect(linkAt(token.parts[index]!, 1, [urls], token.rowAt, 40)?.target).toBe(token.target)
    }
    const most = long(MAX_JOINED_CELLS + 40)
    expect(linkAt(most.parts[0]!, 1, [urls], most.rowAt, 40)?.target).toBe(most.target)
    const over = long(MAX_JOINED_CELLS + 80)
    expect(linkAt(over.parts[0]!, 1, [urls], over.rowAt, 40)).toBeNull()
    expect(linkAt(over.parts.at(-1)!, 1, [urls], over.rowAt, 40)).toBeNull()
  })

  describe('longer than is read of it', () => {
    const url = 'https://example.com/some/path'
    const list = (join: string, count: number) => wrapped(Array<string>(count).fill(url).join(join), 100)
    const middle = (parts: readonly PackedRow[], detectors: readonly Detector[], known = parts) => {
      const own = parts[parts.length >> 1]!
      const column = own.text.indexOf('example')
      expect(column).toBeGreaterThan(0)
      return { found: findLink(own, column, detectors, (line) => known[line], 100), own }
    }
    /** As `urls` is, but not known to end at a quote */
    const other: Detector = { kind: 'other', find: (text) => urls.find(text) }

    it.each(['","', '\u201d', '<br>'])('is offered where %j ends it, with no blank on the line', (join) => {
      const parts = list(join, 1_000)
      expect(parts.length * 100).toBeGreaterThan(3 * MAX_JOINED_CELLS)
      expect(middle(parts, [urls]).found).toMatchObject({ target: url, kind: 'url' })
      expect(middle(parts, [other]).found).toMatchObject({ target: url, kind: 'other' })
    })

    it('is offered though the rows beyond the quotes are not loaded, which another detector waits for', () => {
      const parts = list('","', 1_000)
      const { own } = middle(parts, [urls])
      const near = parts.map((part) => (Math.abs(part.line - own.line) <= 2 ? part : undefined)) as PackedRow[]
      expect(middle(parts, [urls], near).found).toMatchObject({ target: url })
      expect(middle(parts, [other], near).found).toBe(own.line - 3)
    })

    it('is not offered where nothing ends it, and no row is asked for in vain', () => {
      const parts = list('/', 1_000)
      const { own } = middle(parts, [urls])
      expect(middle(parts, [urls]).found).toBeNull()
      expect(middle(parts, [other]).found).toBeNull()
      // The row above could be asked for, and the match would still go on too far below.
      const below = parts.map((part) => (part.line >= own.line ? part : undefined)) as PackedRow[]
      expect(middle(parts, [urls], below).found).toBeNull()
    })
  })

  it('is cut nowhere by a caller that gives no rows, who is told of no link instead', () => {
    expect(linkAt(rows[0]!, 1, [urls])).toBeNull()
    expect(linkAt(row(9, 'https://a.example'), 1, [urls])?.target).toBe('https://a.example')
  })
})

describe('a link that leaves the screen', () => {
  beforeEach(() => installFrames())

  const url = 'https://example.com/a/long/path/to/sign/in/with?token=abcdef'

  /** Twenty lines of history and a screen of three, `url` wrapped over lines 9, 10 and 11 */
  function scrolled(from: number, loaded: readonly number[], options: Parameters<typeof mountedView>[0] = {}) {
    const clock = new TestClock()
    const source = new FakeSource()
    for (const part of wrapped(url, 20, 9)) source.history.set(part.line, part)
    const opened: string[] = []
    const made = mountedView({ clock, onLink: (link) => { opened.push(link.target) }, ...options }, source)
    source.send(frame({
      size: { cols: 20, rows: 3 }, firstActiveLine: 20, scrollbackLines: 20,
      rows: [row(20, 'a'), row(21, 'b'), row(22, 'c')],
    }))
    made.view.store.absorb(1, from, 3, [from, from + 1, from + 2].map((line) => source.history.get(line) ?? row(line, 'other')))
    for (const line of loaded) made.view.store.absorb(1, line, 1, [source.history.get(line) ?? row(line, 'other')])
    made.view.scrollTo(from)
    runFrames()
    const click = (column: number, line: number) => {
      made.point('pointerdown', column, line, { metaKey: true })
      made.point('pointerup', column, line, { metaKey: true })
    }
    return { ...made, clock, opened, click }
  }

  it.each([['above', 10, 0], ['below', 7, 2]])('opens whole when the rest is loaded %s it', (_, top, line) => {
    const { opened, click, point } = scrolled(top, [8, 9, 10, 11, 12])
    point('pointermove', 3, line)
    click(3, line)
    expect(opened).toEqual([url])
  })

  it('is asked for when it is not loaded, and offered once it is', async () => {
    const { view, source, opened, click, point, clock } = scrolled(8, [])
    source.fetched.length = 0
    point('pointermove', 3, 2)
    expect(view.element.style.cursor).toBe('text')
    click(3, 2)
    expect(opened).toEqual([])
    await settled()
    runFrames()
    expect(view.element.style.cursor).toBe('pointer')
    clock.advance(LINK_DWELL_MS)
    click(3, 2)
    expect(opened).toEqual([url])
  })

  it('is asked for though the view follows the screen, where nearby rows are not', () => {
    const { source, point } = mountedView()
    source.send(frame({
      size: { cols: 20, rows: 2 }, firstActiveLine: 11, scrollbackLines: 11,
      rows: [row(11, 'http://b.example/c'), row(12, '$')],
    }))
    runFrames()
    expect(source.fetched).toEqual([])
    point('pointermove', 3, 0)
    expect(source.fetched).toEqual([{ epoch: 1, fromLine: 0, count: 11 }])
  })

  it('is read through a fold', () => {
    const { view, opened, click, point } = scrolled(8, [9, 10, 11, 12])
    view.setFolds([{ first: 10, last: 12 }])
    runFrames()
    point('pointermove', 3, 1)
    click(3, 1)
    expect(opened).toEqual([url])
  })

  it('is not offered once the session has ended with part of it never loaded', () => {
    const { view, source, opened, click, point } = scrolled(8, [])
    source.pushEvent({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    runFrames()
    source.fetched.length = 0
    point('pointermove', 3, 2)
    click(3, 2)
    expect(view.element.style.cursor).toBe('text')
    expect(opened).toEqual([])
    expect(source.fetched).toEqual([])
  })

  it('is offered on the top row of a live screen under a row that scrolled off unwrapped', () => {
    const source = new FakeSource()
    const { view, point } = mountedView({}, source)
    source.send(frame({ size: { cols: 20, rows: 2 }, rows: [row(0, 'before'), row(1, 'https://a.example')] }))
    source.send(frame({
      seq: 2, size: { cols: 20, rows: 2 }, firstActiveLine: 1, scrollbackLines: 1, scrollDelta: 1, fullSync: false,
      rows: [row(2, '$')],
    }))
    runFrames()
    point('pointermove', 3, 0)
    expect(view.element.style.cursor).toBe('pointer')
    expect(source.fetched).toEqual([])
  })
})

describe('what ends a URL', () => {
  const url = 'https://example.com/a'

  it.each([...'。，、：；！？）】」』》〉｝］～｡､“”„‟«»‹›│┃║─━╮▌█<>"\'`'])('%s right after it', (end) => {
    expect(found(`详见${url}${end}谢谢`)).toEqual([url])
    expect(found(`${end}${url}${end}`)).toEqual([url])
  })

  it.each([...'’‘….,;:!?)]}'])('%s where nothing follows', (end) => {
    expect(found(`(${url}${end}`)).toEqual([url])
    expect(found(`${url}${end}${end} so`)).toEqual([url])
  })

  it('and not what a path can hold', () => {
    const paths = [`${url}/it’s…more`, `${url}/日本語/ページ`, `${url}/é-ü`, `${url}/x(y)[z]`]
    expect(paths.map((path) => found(`${path} so`))).toEqual(paths.map((path) => [path]))
  })
})

describe('a file on another computer', () => {
  const remote = [
    'file://attacker.example/share/x', 'FILE://attacker.example/share', 'file:////attacker.example/share',
    'file:///\\attacker.example\\share', 'file:///%5c%5cattacker.example/share', 'file:///%2Fattacker.example/share',
    'file://127.0.0.1/share', 'file:///./\\attacker.example/share', 'file:///x/..//attacker.example/share',
  ]

  it('is never a link, printed or found by a detector', () => {
    for (const target of remote) {
      expect(urls.find(target.replace('FILE', 'file')), target).toEqual([])
      const detector: Detector = { kind: 'custom', find: () => [{ start: 0, end: 4, target }] }
      expect(linkAt(row(0, 'here'), 1, [detector]), target).toBeNull()
    }
  })

  it('is told from one on this', () => {
    for (const target of ['file:///tmp/a', 'file://localhost/tmp/a', 'file:///C:/a', 'file:///a//b']) {
      expect(found(target)).toEqual([target])
      const detector: Detector = { kind: 'custom', find: () => [{ start: 0, end: 4, target }] }
      expect(linkAt(row(0, 'here'), 1, [detector])?.target).toBe(target)
    }
  })

  it('leaves the other matches of a detector', () => {
    const detector: Detector = { kind: 'custom', find: () => [
      { start: 0, end: 9, target: remote[0]! }, { start: 0, end: 4, target: 'issue:1' },
    ] }
    expect(linkAt(row(0, 'here'), 1, [detector])?.target).toBe('issue:1')
  })
})

describe('a detector that throws', () => {
  beforeEach(() => installFrames())

  it('finds nothing, is reported once, and leaves the others and the paint alone', () => {
    const report = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      const broken: Detector = { kind: 'broken', find: () => { throw new Error('bad pattern') } }
      const lazy: Detector = { kind: 'lazy', find: function* () { throw new Error('later') } as unknown as Detector['find'] }
      const { view, source, painted, point } = mountedView({ detectors: [broken, lazy] })
      source.send(frame({ size: { cols: 40, rows: 1 }, rows: [row(0, 'words https://a.example')] }))
      painted()
      point('pointermove', 1, 0)
      source.send(frame({ seq: 2, size: { cols: 40, rows: 1 }, rows: [row(0, 'words https://b.example')] }))
      expect(painted().rows[0]!.glyphs[0]!.text).toContain('b.example')
      point('pointermove', 10, 0)
      expect(view.element.style.cursor).toBe('pointer')
      expect(report.mock.calls.map(([message]) => message)).toEqual(['link detector "broken" threw', 'link detector "lazy" threw'])
    } finally {
      report.mockRestore()
    }
  })
})

describe('the preview of a link', () => {
  it('adds the host that will be opened when the target writes it another way', () => {
    expect(hostUnlikeWritten('https://github.com\u2044login\u2044x.evil.example/')).toBe('github.xn--comloginx-sn0ef.evil.example')
    expect(previewOf('https://github.com\u2044login\u2044x.evil.example/')).toBe(
      'https://github.com\u2044login\u2044x.evil.example/ (github.xn--comloginx-sn0ef.evil.example)',
    )
    expect(hostUnlikeWritten('https://münchen.example/a')).toBe('xn--mnchen-3ya.example')
    expect(hostUnlikeWritten('http://0x7f.1/')).toBe('127.0.0.1')
  })

  it('is the target alone when it does not', () => {
    for (const target of [
      'https://example.com/ä', 'HTTPS://Example.COM', 'https://example.com:8080/x', 'http://[::1]:80/', 'mailto:a@b.example',
      'file://localhost/tmp', 'file:///tmp', 'issue:1', 'not a url',
    ]) {
      expect(previewOf(target)).toBe(target)
    }
  })

  it('is what a view shows on hover, and when previews are turned on', () => {
    installFrames()
    const { view, source, painted, point } = mountedView({ linkPreview: 'all' })
    source.send(frame({ size: { cols: 40, rows: 1 }, rows: [row(0, 'https://münchen.example')] }))
    painted()
    point('pointermove', 3, 0)
    expect(view.element.title).toBe('https://münchen.example (xn--mnchen-3ya.example)')
    view.setLinkPreview('off')
    expect(view.element.title).toBe('')
    view.setLinkPreview('all')
    expect(view.element.title).toBe('https://münchen.example (xn--mnchen-3ya.example)')
  })
})
