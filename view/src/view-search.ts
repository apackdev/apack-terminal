import { type CellSpan, type SearchPatch, type SearchSnapshot, type TerminalSource } from './source.ts'
import { MATCH_HIGHLIGHTS, sortMatchesNewestFirst } from './view-types.ts'

export interface SearchHost {
  readonly source: TerminalSource
  isDisposed(): boolean
  epoch(): number
  columns(): number
  onFound(found: { current: number; total: number; more: boolean }): void
  showMatch(match: CellSpan | undefined): void
  schedule(): void
}

/**
 * Incremental server-side `SearchWatch` state (zero client-side polling).
 */
export class SearchController {
  private state: 'idle' | 'syncing' | 'active' = 'idle'
  private brokerWatchActive = false
  private inFlightNonEmpty = 0
  private needle = ''
  private matchCase = false
  private matches: CellSpan[] = []
  private moreMatches = false
  private clientTruncated = false
  private currentMatch = -1
  private finding = 0
  private pausedAt = -1
  private notifyOnResume = false
  private matchVersion = 0
  /** Wire-ordered reply snapshot delivered via `onSearchMatches(..., true)` during `'syncing'`. */
  private syncReplySnapshot: SearchSnapshot | null = null

  constructor(private readonly host: SearchHost) {}

  get version(): number {
    return this.matchVersion
  }

  get hasMatches(): boolean {
    return this.matches.length > 0
  }

  get found(): { current: number; total: number; more: boolean } {
    return { current: this.currentMatch + 1, total: this.matches.length, more: this.moreMatches }
  }

  find(needle: string, options: { matchCase?: boolean } = {}): Promise<number> {
    return this.install(needle, options.matchCase ?? false, true)
  }

  /** The old mount's request can still install or reject a watch, but must no longer update the view. */
  pause(): void {
    this.pausedAt = this.finding
  }

  /** Report a rejected search even if the session exited while detached. Only live sessions have a watch to renew. */
  resume(ended: boolean): void {
    if (this.notifyOnResume) {
      this.notifyOnResume = false
      this.host.onFound(this.found)
    } else if (!ended) {
      this.resync()
    }
  }

  /**
   * Installs the active needle again, for when pushes may have been missed: an epoch reset (the broker's
   * pushes for the new epoch can outrun its frame) or a remount (nothing was subscribed in between).
   * Leaves the viewport where it is.
   */
  resync(): void {
    if (this.state === 'idle' || this.needle === '' || this.host.isDisposed()) return
    void this.install(this.needle, this.matchCase, false)
  }

  /**
   * Installs `needle` as the stream's `SearchWatch`. A source that keeps its contract delivers the reply
   * to the sink in wire order, followed by the watch's pushes, before this continues; for one that does
   * not, the reply is applied here.
   */
  private async install(needle: string, matchCase: boolean, reveal: boolean): Promise<number> {
    if (this.host.isDisposed()) return 0
    const asked = (this.finding += 1)
    this.notifyOnResume = false
    if (needle === '') {
      this.needle = ''
      this.matchCase = matchCase
      this.state = 'idle'
      this.brokerWatchActive = false
      // Emit wire teardown BEFORE `this.clear()` fires `host.onFound()` so any re-entrant `find()`
      // inside `onFound()` serializes strictly after this teardown on the wire.
      void this.host.source.setSearch('', this.matchCase).catch(() => {})
      this.clear()
      return 0
    }
    const mayHaveBrokerWatch = this.brokerWatchActive || this.inFlightNonEmpty > 0
    this.needle = needle
    this.matchCase = matchCase
    this.state = 'syncing'
    this.syncReplySnapshot = null
    this.inFlightNonEmpty += 1
    try {
      const snapshot = await this.host.source.setSearch(needle, this.matchCase)
      if (this.host.isDisposed() || asked !== this.finding) return this.matches.length
      const alreadyCommitted = this.syncReplySnapshot === snapshot
      this.syncReplySnapshot = null
      this.brokerWatchActive = true
      this.state = 'active'
      if (asked === this.pausedAt) return this.matches.length
      if (!alreadyCommitted) {
        this.commitSnapshot(snapshot)
        // A fallback reply can synchronously unmount the view or start another search via onFound.
        if (this.host.isDisposed() || asked !== this.finding || asked === this.pausedAt) return this.matches.length
      }
      const epoch = this.host.epoch()
      if (epoch >= 0 && snapshot.epoch !== epoch) {
        // The broker's epoch is ahead of the frames shown: what is held belongs to the needle before this
        // one. The frame for that epoch resets the matches and resyncs.
        this.clear()
        return 0
      }
      if (reveal) this.reveal()
      return this.matches.length
    } catch {
      if (!this.host.isDisposed() && asked === this.finding) {
        this.needle = ''
        this.state = 'idle'
        // Emit wire teardown BEFORE `this.clear()` invokes `host.onFound()` (wire-before-callback law).
        if (mayHaveBrokerWatch) {
          this.brokerWatchActive = false
          void this.host.source.setSearch('', false).catch(() => {})
        }
        this.clear()
      }
      return 0
    } finally {
      this.inFlightNonEmpty = Math.max(0, this.inFlightNonEmpty - 1)
    }
  }

  private clear(): void {
    const hadMatches = this.resetForEpochSilent()
    if (this.finding === this.pausedAt) {
      this.notifyOnResume = hadMatches
      return
    }
    this.host.onFound(this.found)
    this.host.schedule()
  }

  /** Makes the newest match current and shows it. */
  private reveal(): void {
    const before = this.found
    this.currentMatch = this.matches.length > 0 ? 0 : -1
    this.matchVersion += 1
    this.host.showMatch(this.matches[this.currentMatch])
    const after = this.found
    if (after.current !== before.current) this.host.onFound(after)
  }

  findNext(direction: -1 | 1 = 1): void {
    if (this.matches.length === 0) return
    this.currentMatch = (this.currentMatch + direction + this.matches.length) % this.matches.length
    this.matchVersion += 1
    this.host.showMatch(this.matches[this.currentMatch])
    this.host.onFound(this.found)
  }

  applySnapshot(snapshot: SearchSnapshot, isReply = false): void {
    if (this.state === 'syncing') {
      if (!isReply && this.syncReplySnapshot === null) return
      if (isReply) this.syncReplySnapshot = snapshot
    }
    this.commitSnapshot(snapshot)
  }

  private commitSnapshot(snapshot: SearchSnapshot): void {
    if (this.state === 'idle' || this.needle === '') return
    const epoch = this.host.epoch()
    if (epoch >= 0 && snapshot.epoch !== epoch) return
    const sorted = sortMatchesNewestFirst(snapshot.matches)
    this.clientTruncated = sorted.length > MATCH_HIGHLIGHTS
    this.replace(sorted.slice(0, MATCH_HIGHLIGHTS), snapshot.truncated || this.clientTruncated)
  }

  applyDelta(patch: SearchPatch): void {
    if (this.state === 'idle' || (this.state === 'syncing' && this.syncReplySnapshot === null) || this.needle === '') return
    const epoch = this.host.epoch()
    if (epoch >= 0 && patch.epoch !== epoch) return
    if (patch.fromLine >= patch.toLine && patch.added.length === 0) {
      const more = patch.truncated || this.clientTruncated
      if (more !== this.moreMatches) this.replace(this.matches, more)
      return
    }
    const kept = patch.fromLine >= patch.toLine
      ? this.matches
      : this.matches.filter((m) => m.end.line < patch.fromLine || m.start.line >= patch.toLine)
    const merged = sortMatchesNewestFirst([...kept, ...patch.added])
    this.clientTruncated = merged.length > MATCH_HIGHLIGHTS
    this.replace(merged.slice(0, MATCH_HIGHLIGHTS), patch.truncated || this.clientTruncated)
  }

  /** Replaces the held matches, keeping the current one current when it is still there. */
  private replace(held: CellSpan[], more: boolean): void {
    const prev = this.matches[this.currentMatch]
    let current: number
    if (held.length === 0) {
      current = -1
    } else {
      const still = prev
        ? held.findIndex((m) => m.start.line === prev.start.line && m.start.col === prev.start.col)
        : -1
      current = still !== -1 ? still : Math.max(0, Math.min(this.currentMatch, held.length - 1))
    }
    const before = this.found
    this.matches = held
    this.moreMatches = more
    this.currentMatch = current
    this.matchVersion += 1
    const after = this.found
    if (after.current !== before.current || after.total !== before.total || after.more !== before.more) {
      this.host.onFound(after)
    }
    this.host.schedule()
  }

  /** Clears matches on an epoch move without invoking `onFound`; returns whether matches were cleared. */
  resetForEpochSilent(): boolean {
    const hadMatches = this.matches.length > 0 || this.moreMatches
    this.syncReplySnapshot = null
    // Keep `this.needle` across epoch resets: the broker preserves the active SearchWatch and
    // immediately pushes a fresh `SearchMatches` for the new epoch.
    this.matches = []
    this.moreMatches = false
    this.clientTruncated = false
    this.currentMatch = -1
    this.matchVersion += 1
    return hadMatches
  }

  resetForEpoch(): void {
    if (this.resetForEpochSilent()) this.host.onFound(this.found)
  }

  matchesOn(line: number): Array<{ from: number; to: number; current: boolean }> {
    const matches = this.matches
    let low = 0
    let high = matches.length
    while (low < high) {
      const middle = (low + high) >> 1
      if (matches[middle]!.start.line > line) low = middle + 1
      else high = middle
    }
    const cols = this.host.columns()
    const on: Array<{ from: number; to: number; current: boolean }> = []
    let current: (typeof on)[number] | undefined
    for (let index = low; index < matches.length; index += 1) {
      const match = matches[index]!
      if (match.end.line < line) break
      const highlight = {
        from: line === match.start.line ? match.start.col : 0,
        to: line === match.end.line ? match.end.col + 1 : cols,
        current: index === this.currentMatch,
      }
      if (highlight.current) current = highlight
      else on.push(highlight)
    }
    // Matches can overlap. Both painters and contrast calculation use the last highlight on a cell.
    if (current) on.push(current)
    return on
  }
}
