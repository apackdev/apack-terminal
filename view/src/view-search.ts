import { BrokerError } from './broker/client.ts'
import { type CellSpan, type SearchPatch, type SearchSnapshot, type TerminalSource } from './source.ts'
import { MATCH_HIGHLIGHTS } from './view-types.ts'
import { mergeSearchMatches, sortMatchesNewestFirst } from './search-results.ts'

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
  /** A request that crossed an unmount must never reveal, even if it settles after remount. */
  private pausedAt = -1
  private deferred: { pending?: boolean; cleared?: boolean } | null = {}
  private lastReply: SearchSnapshot | null = null
  private owner?: symbol
  private renewAfterReply = false
  private matchVersion = 0
  /** Wire-ordered reply snapshot delivered via `onSearchMatches(..., true)` during `'syncing'`. */
  private syncReplySnapshot: SearchSnapshot | null = null

  constructor(private readonly host: SearchHost) {}

  // A peer can replace the stream's watch without calling this view's find().
  // This view still receives live results, but cannot renew or clear the old query.
  private get searchStatus() {
    return this.owner && this.host.source.searchStatus?.(this.owner)
  }

  private ownsSearch(): boolean {
    return this.searchStatus?.current !== false
  }

  private followPeer(): boolean {
    const status = this.searchStatus
    if (!status || status.current || this.state === 'idle') return false
    // We may have missed the entire replacement while unmounted. Resume from
    // the stream's accumulated result before accepting any more deltas.
    this.state = 'active'
    this.syncReplySnapshot = null
    if (status.latest) this.finishReply(status.latest)
    else this.replace([], false)
    return true
  }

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
    // Even an explicit repeat starts a new search. Only an automatic renewal
    // may recover the previous watch if the session ends before the reply.
    this.lastReply = null
    return this.install(needle, options.matchCase ?? false, true)
  }

  /** The old mount's request can still install or reject a watch, but must no longer update the view. */
  pause(): void {
    this.pausedAt = this.finding
    this.deferred ??= {}
  }

  /** Live sessions renew the watch. An ended session has only the last reply to restore. */
  resume(ended: boolean): void {
    const deferred = this.deferred
    this.deferred = null
    if (deferred?.cleared) {
      const asked = this.finding
      this.host.onFound(this.found)
      if (this.host.isDisposed() || this.deferred || asked !== this.finding) return
    }
    if (!ended) return this.resync()
    if (this.followPeer()) return
    const final = this.lastReply && this.host.source.finalSearchFor?.(this.lastReply)
    if (final) this.finishReply(final)
    else if (deferred?.pending && this.lastReply) this.finishReply(this.lastReply)
    // An unanswered replacement or a refused renewal has no final result.
    // Clear the previous count before onEnded, ahead of the promise rejection.
    else if (this.state === 'syncing' && this.host.source.finalSearchFor) this.replace([], false)
  }

  /**
   * Installs the active needle again, for when pushes may have been missed: an epoch reset (the broker's
   * pushes for the new epoch can outrun its frame) or a remount (nothing was subscribed in between).
   * Leaves the viewport where it is.
   */
  resync(): void {
    // A remount can replay buffered frames before the terminal event. Let resume() decide once.
    if (this.deferred || this.state === 'idle' || this.needle === '' || this.host.isDisposed()) return
    if (this.followPeer()) return
    if (this.state === 'syncing') {
      // Coalesce renewals until the pending reply has installed its identity.
      // Superseding it could discard the last watch the broker ever answers.
      this.renewAfterReply = true
      return
    }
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
    this.owner = undefined
    this.renewAfterReply = false
    if (this.deferred) this.deferred.pending = false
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
      // A synchronous reply can let a peer replace us before setSearch returns.
      const owner = Symbol()
      this.owner = owner
      const snapshot = await this.host.source.setSearch(needle, this.matchCase, (reply) => {
        // Remember the identity only. The sink or promise still owns visible delivery.
        if (asked === this.finding && !this.host.isDisposed()) this.lastReply = reply
      }, { owner, renew: this.lastReply ?? undefined })
      if (this.host.isDisposed() || asked !== this.finding || !this.ownsSearch()) return this.matches.length
      const alreadyCommitted = this.syncReplySnapshot === snapshot
      this.syncReplySnapshot = null
      this.brokerWatchActive = true
      this.state = 'active'
      this.lastReply = snapshot
      const final = this.host.source.finalSearchFor?.(snapshot)
      if (this.renewAfterReply) {
        if (final) return this.finishReply(final)
        this.resync()
        return this.matches.length
      }
      const count = this.finishReply(final ?? snapshot, alreadyCommitted && !final)
      // A fallback reply can synchronously unmount the view or start another search via onFound.
      if (reveal && !this.deferred && count > 0 && !this.host.isDisposed()
        && asked === this.finding && asked !== this.pausedAt && this.ownsSearch()) {
        this.reveal()
      }
      return count
    } catch (error) {
      if (!this.host.isDisposed() && asked === this.finding && this.ownsSearch()) {
        if (!reveal && this.lastReply && this.host.source.finalSearchFor) {
          const final = this.host.source.finalSearchFor(this.lastReply)
          if (final) {
            this.state = 'active'
            return this.finishReply(final)
          }
          // A renewal can reach the broker after it retired this stream. Stay
          // syncing until the terminal event restores the last queued result.
          if (error instanceof BrokerError && error.code === 'noSuchStream') return this.matches.length
        }
        this.needle = ''
        this.state = 'idle'
        // Emit wire teardown BEFORE `this.clear()` invokes `host.onFound()` (wire-before-callback law).
        if (mayHaveBrokerWatch) {
          this.brokerWatchActive = false
          void this.host.source.setSearch('', false).catch(() => {})
        }
        if (this.hasMatches || this.moreMatches) this.clear()
      }
      return 0
    } finally {
      this.inFlightNonEmpty = Math.max(0, this.inFlightNonEmpty - 1)
    }
  }

  private finishReply(snapshot: SearchSnapshot, alreadyCommitted = false): number {
    const epoch = this.host.epoch()
    const matchesEpoch = epoch < 0 || snapshot.epoch === epoch
    // A delta may have followed an ordered reply before its promise settled.
    if (alreadyCommitted && matchesEpoch) return this.matches.length
    if (this.deferred && (this.finding === this.pausedAt || epoch < 0 || !matchesEpoch)) {
      // The final frame may still be buffered. Check its epoch again after subscribing.
      this.deferred.pending = true
      return matchesEpoch ? Math.min(snapshot.matches.length, MATCH_HIGHLIGHTS) : 0
    }
    if (!matchesEpoch) {
      // The old matches belong to the previous needle. A live epoch change renews the watch.
      this.replace([], false)
      return 0
    }
    this.commitSnapshot(snapshot)
    return this.matches.length
  }

  private clear(): void {
    const hadMatches = this.resetForEpochSilent()
    if (this.deferred && this.finding === this.pausedAt) {
      this.deferred.cleared ||= hadMatches
      return
    }
    if (this.finding === this.pausedAt && !hadMatches) return
    if (this.deferred) this.deferred.cleared = false
    this.host.schedule()
    this.host.onFound(this.found)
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
    if (isReply && this.state !== 'idle') {
      this.lastReply = snapshot
      if (!this.ownsSearch()) this.state = 'active'
    }
    if (this.state === 'syncing') {
      if (!isReply && this.syncReplySnapshot === null) return
      if (isReply) {
        // A frame in the same read can start a renewal before the promise settles.
        this.syncReplySnapshot = snapshot
      }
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
    const merged = mergeSearchMatches(this.matches, patch)
    this.clientTruncated = merged.clipped
    this.replace(sortMatchesNewestFirst(merged.matches), patch.truncated || merged.clipped)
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
    this.host.schedule()
    if (this.deferred?.cleared || after.current !== before.current || after.total !== before.total || after.more !== before.more) {
      if (this.deferred) this.deferred.cleared = false
      this.host.onFound(after)
    }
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
