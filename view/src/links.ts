/**
 * What on a row can be opened.
 *
 * Two kinds of thing are a link: an explicit OSC 8 hyperlink declared by the program (`row.links` +
 * `linkIdx` in `PackedRow.runs`), or text matched by a `Detector` (such as `urls`) across wrapped
 * rows.
 */
import { PackedStyleFlag, RowFlag, RunFlag, type PackedRow } from './source.ts'

/** A run of cells on one row that opens something */
export interface Link {
  /** What to open: a URL a program declared, or the text a detector matched */
  readonly target: string
  /** `declared` by the program, or the name of the detector that found it */
  readonly kind: string
  /** The cells it covers, `from` up to but not including `to` */
  readonly from: number
  readonly to: number
}

/** Finds things to open in a row's text. Offsets are into the text it is given */
export interface Detector {
  readonly kind: string
  find(text: string): ReadonlyArray<{ readonly start: number; readonly end: number; readonly target?: string }>
}

/** Explicit allow-list of URI schemes permitted for declared OSC 8 hyperlinks */
const ALLOWED_SCHEME = /^(?:https?:\/\/|mailto:)/i

/** Reject malformed extra leading slashes/backslashes in http(s)/ftp authority (e.g. `https:///etc/passwd`) */
const BAD_AUTHORITY = /^(?:https?|ftp):\/\/[/\\]/i

/**
 * C0/DEL/C1 controls, bidi overrides/isolates, and zero-width/BOM invisible chars forbidden in
 * hyperlink targets and tooltip previews.
 */
export const FORBIDDEN_TARGET_CHARS =
  /[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/

/** The authority of a `scheme://` URL as written: up to the first `/`, `\\`, `?` or `#`. */
const WRITTEN_AUTHORITY = /^[a-z][a-z0-9+.-]*:\/\/([^/\\?#]*)/i

/**
 * Shared authority & forbidden-char validator for both declared OSC 8 and plain-text URLs. Any userinfo
 * (`https://github.com@evil.example`) is refused: it puts a name a person reads as the host in front of the
 * host the URL opens.
 */
function validateUrlAuthority(candidate: string): boolean {
  if (FORBIDDEN_TARGET_CHARS.test(candidate)) return false
  if (BAD_AUTHORITY.test(candidate)) return false
  if (WRITTEN_AUTHORITY.exec(candidate)?.[1]?.includes('@')) return false
  let parsed: URL
  try {
    parsed = new URL(candidate)
  } catch {
    return false
  }
  if (parsed.protocol === 'http:' || parsed.protocol === 'https:' || parsed.protocol === 'ftp:') {
    return parsed.hostname.length > 0 && !/^\.+$/.test(parsed.hostname)
  }
  if (parsed.protocol === 'file:') {
    if (parsed.hostname.length > 0) return !/^\.+$/.test(parsed.hostname)
    return candidate.length > 'file://'.length && /[^/]/.test(parsed.pathname)
  }
  return false
}

/**
 * Validates and normalizes a declared OSC 8 hyperlink target, returning the ASCII-space-trimmed
 * target when it uses an allowed scheme (`http:`, `https:`, `mailto:`) with a non-empty host or
 * mailto recipient and zero control, bidi, zero-width, or whitespace characters, or `null` otherwise.
 */
function safeDeclaredTarget(target: string): string | null {
  if (FORBIDDEN_TARGET_CHARS.test(target)) return null
  const trimmed = target.replace(/^ +| +$/g, '')
  if (trimmed.length === 0 || /\s/.test(trimmed)) return null
  if (!ALLOWED_SCHEME.test(trimmed)) return null
  if (/^mailto:/i.test(trimmed)) {
    let parsed: URL
    try {
      parsed = new URL(trimmed)
    } catch {
      return null
    }
    if (parsed.protocol !== 'mailto:') return null
    const recipient = parsed.pathname.trim()
    return recipient.length > 0 && !/^[/\\]/.test(recipient) ? trimmed : null
  }
  return validateUrlAuthority(trimmed) ? trimmed : null
}

const URL_CANDIDATE = new RegExp(
  `\\b(?:https?|ftp|file):\\/\\/[^\\s<>"'\`${FORBIDDEN_TARGET_CHARS.source.slice(1, -1)}]+`,
  'g',
)

/**
 * URLs with a scheme a person would recognise. What may follow one in prose — a full stop, a bracket that
 * closes one opened before it — is not part of it; a bracket that closes one the URL itself opened is.
 */
export const urls: Detector = {
  kind: 'url',
  find(text) {
    const found: Array<{ start: number; end: number }> = []
    for (const match of text.matchAll(URL_CANDIDATE)) {
      const raw = match[0]
      let openParen = 0
      let closeParen = 0
      let openBracket = 0
      let closeBracket = 0
      let openBrace = 0
      let closeBrace = 0
      for (let i = 0; i < raw.length; i += 1) {
        switch (raw[i]) {
          case '(': openParen += 1; break
          case ')': closeParen += 1; break
          case '[': openBracket += 1; break
          case ']': closeBracket += 1; break
          case '{': openBrace += 1; break
          case '}': closeBrace += 1; break
        }
      }
      let end = raw.length
      while (end > 0) {
        const last = raw[end - 1]!
        if (last === ')') {
          if (closeParen <= openParen) break
          closeParen -= 1
        } else if (last === ']') {
          if (closeBracket <= openBracket) break
          closeBracket -= 1
        } else if (last === '}') {
          if (closeBrace <= openBrace) break
          closeBrace -= 1
        } else if (!'.,;:!?'.includes(last)) {
          break
        }
        end -= 1
      }
      if (end > 0) {
        const candidate = raw.slice(0, end)
        if (validateUrlAuthority(candidate)) {
          found.push({ start: match.index, end: match.index + end })
        }
      }
    }
    return found
  },
}

/** How many rows of a wrapped line are read on each side of the one asked about */
const JOINED_ROWS = 16

interface CellInfo {
  readonly col: number
  readonly width: number
  /** What the cell draws: a cell drawn INVISIBLE (SGR 8) reads as spaces, so a detector stops at it */
  readonly text: string
}

function rowCells(row: PackedRow): CellInfo[] {
  const out: CellInfo[] = []
  const { runs, text, styles } = row
  for (let i = 0; i < runs.length; i += 4) {
    const colWord = runs[i]!
    const txtWord = runs[i + 1]!
    const metaWord = runs[i + 2]!
    const runFlags = runs[i + 3]!
    const colStart = colWord & 0xffff
    const colLen = colWord >>> 16
    const u16Off = txtWord & 0xffff
    const u16Len = txtWord >>> 16
    const styleFlags = styles[(metaWord & 0xffff) * 4 + 3] ?? 0
    const slice = text.slice(u16Off, u16Off + u16Len)
    const shown = (cell: string) => ((styleFlags & PackedStyleFlag.INVISIBLE) !== 0 ? ' '.repeat(cell.length) : cell)

    if ((runFlags & RunFlag.PER_CELL) !== 0) {
      // Ghostty emits one PER_CELL run per cell (wide char or multi-codepoint grapheme cluster).
      out.push({ col: colStart, width: colLen, text: shown(slice) })
    } else if (slice.length === colLen) {
      for (let k = 0; k < colLen; k += 1) {
        out.push({ col: colStart + k, width: 1, text: shown(slice[k]!) })
      }
    } else {
      // Narrow non-BMP codepoints (e.g. Nerd Font PUA-A/B surrogate pairs): 1 codepoint per column.
      const cps = Array.from(slice)
      for (let k = 0; k < cps.length && k < colLen; k += 1) {
        out.push({ col: colStart + k, width: 1, text: shown(cps[k]!) })
      }
    }
  }
  return out
}

/** The cells of every detector link, on every row it spans, kept for `linkRuns` by the `Link` `linkAt` made. */
const detectedRuns = new WeakMap<Link, LinkRun[]>()

function isWrapped(row: PackedRow): boolean {
  return (row.flags & RowFlag.WRAPPED) !== 0
}

function targetOf(row: PackedRow, linkIdx: number): string | undefined {
  return linkIdx === 0 ? undefined : row.links[linkIdx]
}

function runIndexAt(row: PackedRow, column: number): number {
  const { runs } = row
  for (let i = 0; i < runs.length; i += 4) {
    const colWord = runs[i]!
    const start = colWord & 0xffff
    const len = colWord >>> 16
    if (column >= start && column < start + len) return i
    if (start > column) break
  }
  return -1
}

function runTarget(row: PackedRow, runByteIndex: number): string | undefined {
  const linkIdx = row.runs[runByteIndex + 2]! >>> 16
  return targetOf(row, linkIdx)
}

function runsContiguous(row: PackedRow, leftIdx: number, rightIdx: number): boolean {
  const leftCol = row.runs[leftIdx]!
  const rightCol = row.runs[rightIdx]!
  return (leftCol & 0xffff) + (leftCol >>> 16) === (rightCol & 0xffff)
}

/**
 * The link at a cell of a `PackedRow`, if there is one.
 *
 * `rowAt` gives the rows above and below, by line, so wrapped URLs are detected whole across rows.
 */
export function linkAt(
  row: PackedRow,
  column: number,
  detectors: readonly Detector[],
  rowAt?: (line: number) => PackedRow | undefined,
  columns?: number,
): Link | null {
  const rIdx = runIndexAt(row, column)
  if (rIdx === -1) return null

  // 1. Declared OSC 8 link takes precedence
  const target = runTarget(row, rIdx)
  if (target !== undefined && target !== '') {
    const safeTarget = safeDeclaredTarget(target)
    if (safeTarget === null) return null
    let first = rIdx
    let last = rIdx
    while (first >= 4 && runTarget(row, first - 4) === target && runsContiguous(row, first - 4, first)) {
      first -= 4
    }
    while (last + 4 < row.runs.length && runTarget(row, last + 4) === target && runsContiguous(row, last, last + 4)) {
      last += 4
    }
    const firstWord = row.runs[first]!
    const lastWord = row.runs[last]!
    return {
      target: safeTarget,
      kind: 'declared',
      from: firstWord & 0xffff,
      to: (lastWord & 0xffff) + (lastWord >>> 16),
    }
  }

  if (detectors.length === 0) return null

  // 2. Join wrapped logical line across up to JOINED_ROWS on each side
  const joined: PackedRow[] = [row]
  if (rowAt) {
    for (let line = row.line - 1; joined.length <= JOINED_ROWS; line -= 1) {
      const above = rowAt(line)
      if (!above || !isWrapped(above)) break
      joined.unshift(above)
    }
    const before = joined.length - 1
    for (let below = row; isWrapped(below) && joined.length <= before + JOINED_ROWS; ) {
      const next = rowAt(below.line + 1)
      if (!next) break
      joined.push(next)
      below = next
    }
  }

  let text = ''
  const targetCells = rowCells(row)
  let targetCellIdx = -1
  for (let i = 0; i < targetCells.length; i += 1) {
    const c = targetCells[i]!
    if (column >= c.col && column < c.col + c.width) {
      targetCellIdx = i
      break
    }
  }
  if (targetCellIdx === -1) return null

  /** Each joined row's cells, with where each cell's text starts in `text` */
  const parts: Array<{ readonly row: PackedRow; readonly cells: CellInfo[]; readonly starts: number[] }> = []
  for (let pIdx = 0; pIdx < joined.length; pIdx += 1) {
    const part = joined[pIdx]!
    const cells = part === row ? targetCells : rowCells(part)
    const starts: number[] = []
    const skipWrapSpacer =
      columns !== undefined && pIdx + 1 < joined.length && isWrapped(part) && (part.flags & RowFlag.WRAP_SPACER) !== 0
    const maxCol = columns !== undefined ? columns - 1 : -1
    let col = 0
    for (let i = 0; i < cells.length; i += 1) {
      const c = cells[i]!
      if (skipWrapSpacer && c.col === maxCol) {
        starts.push(-1)
        continue
      }
      if (c.col > col) text += ' '.repeat(c.col - col)
      starts.push(text.length)
      text += c.text
      col = c.col + c.width
    }
    // Pad omitted trailing cells (e.g., blank cells or unresolved Kitty placeholders) on wrapped
    // rows up to `columns` so plain-text URLs cannot be spliced across invisible gaps (`B4`),
    // while excluding an authoritative `RowFlag.WRAP_SPACER` cell at `columns - 1`.
    if (columns !== undefined && pIdx + 1 < joined.length && isWrapped(part)) {
      const padCols = skipWrapSpacer ? columns - 1 : columns
      if (col < padCols) text += ' '.repeat(padCols - col)
    }
    parts.push({ row: part, cells, starts })
  }
  const own = parts.find((part) => part.row === row)!

  const offset = own.starts[targetCellIdx]!
  for (const detector of detectors) {
    for (const match of detector.find(text)) {
      if (offset < match.start || offset >= match.end) continue
      // The cells whose text starts inside the match, on each row it spans.
      const runs: LinkRun[] = []
      let ownRun: LinkRun | undefined
      for (const { row: part, cells, starts } of parts) {
        const first = starts.findIndex((start) => start >= match.start && start < match.end)
        if (first === -1) continue
        let last = first
        while (last + 1 < starts.length && starts[last + 1]! < match.end) last += 1
        const run = { line: part.line, from: cells[first]!.col, to: cells[last]!.col + cells[last]!.width }
        runs.push(run)
        if (part === row) ownRun = run
      }
      const link: Link = {
        target: match.target ?? text.slice(match.start, match.end),
        kind: detector.kind,
        from: ownRun!.from,
        to: ownRun!.to,
      }
      detectedRuns.set(link, runs)
      return link
    }
  }
  return null
}

/** The cells one link covers on one row, `from` up to but not including `to` */
export interface LinkRun {
  readonly line: number
  readonly from: number
  readonly to: number
}

function linkRunOf(row: PackedRow, firstIdx: number, lastIdx: number): LinkRun {
  const firstWord = row.runs[firstIdx]!
  const lastWord = row.runs[lastIdx]!
  return {
    line: row.line,
    from: firstWord & 0xffff,
    to: (lastWord & 0xffff) + (lastWord >>> 16),
  }
}

/**
 * Every run of cells the link at `column` of `row` covers, across wrapped rows: for a declared OSC 8 link,
 * the rows its target continues on; for one `linkAt` detected, every row its match spans.
 */
export function linkRuns(
  link: Link,
  row: PackedRow,
  column: number,
  rowAt: (line: number) => PackedRow | undefined,
  columns?: number,
): LinkRun[] {
  const own: LinkRun = { line: row.line, from: link.from, to: link.to }
  if (link.kind !== 'declared') return detectedRuns.get(link) ?? [own]
  const at = runIndexAt(row, column)
  if (at === -1) return [own]

  const target = runTarget(row, at)
  if (target === undefined || target === '') return [own]
  let first = at
  let last = at
  while (first >= 4 && runTarget(row, first - 4) === target && runsContiguous(row, first - 4, first)) {
    first -= 4
  }
  while (last + 4 < row.runs.length && runTarget(row, last + 4) === target && runsContiguous(row, last, last + 4)) {
    last += 4
  }

  const reachesRightEdge = (r: PackedRow, runIdx: number): boolean => {
    if (columns === undefined) return true
    const word = r.runs[runIdx]!
    const endCol = (word & 0xffff) + (word >>> 16)
    return endCol >= columns || (endCol === columns - 1 && (r.flags & RowFlag.WRAP_SPACER) !== 0)
  }

  const above: LinkRun[] = []
  let top = row
  let start = first
  while (above.length < JOINED_ROWS && start === 0 && top.runs.length > 0 && (top.runs[0]! & 0xffff) === 0) {
    const previous = rowAt(top.line - 1)
    if (!previous || !isWrapped(previous) || previous.runs.length === 0) break
    const end = previous.runs.length - 4
    if (runTarget(previous, end) !== target || !reachesRightEdge(previous, end)) break
    let begin = end
    while (begin >= 4 && runTarget(previous, begin - 4) === target && runsContiguous(previous, begin - 4, begin)) {
      begin -= 4
    }
    above.unshift(linkRunOf(previous, begin, end))
    top = previous
    start = begin
  }

  const below: LinkRun[] = []
  let bottom = row
  let stop = last
  while (below.length < JOINED_ROWS && stop === bottom.runs.length - 4 && isWrapped(bottom)) {
    const next = rowAt(bottom.line + 1)
    if (
      !next
      || next.runs.length === 0
      || (next.runs[0]! & 0xffff) !== 0
      || runTarget(next, 0) !== target
      || !reachesRightEdge(bottom, stop)
    ) {
      break
    }
    let end = 0
    while (end + 4 < next.runs.length && runTarget(next, end + 4) === target && runsContiguous(next, end, end + 4)) {
      end += 4
    }
    below.push(linkRunOf(next, 0, end))
    bottom = next
    stop = end
  }

  return [...above, linkRunOf(row, first, last), ...below]
}
