import type { CellSpan, SearchPatch } from './source.ts'
import { MAX_SEARCH_MATCHES } from './wire/constants.ts'

export function sortMatchesNewestFirst(spans: readonly CellSpan[]): CellSpan[] {
  return [...spans].sort((a, b) => b.start.line - a.start.line || b.start.col - a.start.col)
}

// A patch replaces every match touching its half-open range. Keep the newest
// matches on overflow, both in the view and in the broker's final result.
export function mergeSearchMatches(matches: readonly CellSpan[], patch: SearchPatch) {
  const kept = patch.fromLine >= patch.toLine
    ? matches
    : matches.filter((m) => m.end.line < patch.fromLine || m.start.line >= patch.toLine)
  const merged = [...kept, ...patch.added]
  if (merged.length <= MAX_SEARCH_MATCHES) return { matches: merged, clipped: false }
  return { matches: sortMatchesNewestFirst(merged).slice(0, MAX_SEARCH_MATCHES), clipped: true }
}
