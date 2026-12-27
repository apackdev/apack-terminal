import { drawRow, type RowDrawing, type Theme } from './draw.ts'
import { type Scene } from './painter.ts'
import { type CellSpan, type CommandRecord, type PackedRow } from './source.ts'
import { type Viewport } from './viewport.ts'
import { buildFoldRow, firstAfter, markColor, type Fold } from './view-types.ts'
import { MAX_COMMANDS } from './wire/constants.ts'

interface CommandLine {
  readonly line: number
  readonly command: CommandRecord
}

function sameCommand(a: CommandRecord, b: CommandRecord): boolean {
  if (a === b) return true
  if (a.id !== b.id || a.command !== b.command || a.cwd !== b.cwd
    || a.promptLine !== b.promptLine || a.outputLine !== b.outputLine || a.endLine !== b.endLine
    || a.startedMs !== b.startedMs || a.finishedMs !== b.finishedMs || a.outcome.kind !== b.outcome.kind) return false
  if ('code' in a.outcome) return 'code' in b.outcome && a.outcome.code === b.outcome.code
  if (a.outcome.kind === 'unknown') return b.outcome.kind === 'unknown' && a.outcome.reason === b.outcome.reason
  return true
}

/**
 * What a command printed on its last line when it ended that with no newline, so the shell's prompt follows on the
 * same row: what `output`, all it printed, has after `lines`, the text of the rows before that one.
 */
export function unendedLine(output: string, lines: string): string {
  if (!output.startsWith(lines)) return ''
  const rest = output.slice(lines.length).replace(/^\n+/, '')
  return rest.includes('\n') ? '' : rest
}

/**
 * Owns shell command prompt indexing/navigation and folded-line header synthesis/caching.
 */
export class CommandFoldController {
  private commandList: CommandRecord[] = []
  private commandStarts: readonly CommandLine[] = []
  private commandPrompts: readonly CommandLine[] = []
  private pendingLive: CommandRecord[] = []
  private fetchingCommands = false

  private foldList: readonly Fold[] = []
  private readonly foldRows = new Map<string, PackedRow>()
  private readonly foldDrawings = new Map<PackedRow, RowDrawing>()

  constructor(
    private readonly viewport: Viewport,
    private readonly gutter: number,
    private readonly onCommands?: (commands: readonly CommandRecord[]) => void,
  ) {}

  get commands(): readonly CommandRecord[] {
    return this.commandList
  }

  setFolds(folds: readonly Fold[]): void {
    const sorted = folds
      .filter(
        (fold) =>
          Number.isSafeInteger(fold.first)
          && Number.isSafeInteger(fold.last)
          && fold.first >= 0
          && fold.last > fold.first
          && fold.last < Number.MAX_SAFE_INTEGER,
      )
      .sort((a, b) => a.first - b.first)
    for (let index = 1; index < sorted.length; index += 1) {
      if (sorted[index]!.first <= sorted[index - 1]!.last) throw new RangeError('folds overlap')
    }
    this.foldList = sorted
    this.viewport.setFolds(sorted)
    this.foldRows.clear()
    this.foldDrawings.clear()
  }

  clearFolds(): void {
    this.foldList = []
    this.viewport.setFolds([])
    this.foldRows.clear()
    this.foldDrawings.clear()
  }

  clearFoldDrawings(): void {
    this.foldDrawings.clear()
  }

  foldStartingAt(line: number): Fold | undefined {
    let lo = 0
    let hi = this.foldList.length - 1
    while (lo <= hi) {
      const mid = (lo + hi) >>> 1
      const fold = this.foldList[mid]!
      if (fold.first === line) return fold
      if (fold.first < line) lo = mid + 1
      else hi = mid - 1
    }
    return undefined
  }

  hiddenIn(line: number): Fold | undefined {
    return this.viewport.hiddenIn(line)
  }

  layout(): { first: number; lines: number[] } {
    const [top, count] = this.viewport.visible
    const hidden = this.hiddenIn(top)
    const first = hidden ? hidden.first : top
    const lines: number[] = []
    let line = first
    while (lines.length < count) {
      const fold = this.hiddenIn(line)
      if (fold) {
        const next = fold.last + 1
        if (!(next > line)) break
        line = next
      } else {
        lines.push(line)
        const next = line + 1
        if (!(next > line)) break
        line = next
      }
    }
    return { first, lines }
  }

  foldRow(fold: Fold): PackedRow {
    const label = `▸ ${fold.label ?? `${fold.last - fold.first} lines folded`}`
    const key = `${fold.first}:${fold.last}:${label}`
    const known = this.foldRows.get(key)
    if (known) return known
    const row = buildFoldRow(fold)
    this.foldRows.set(key, row)
    return row
  }

  foldDrawing(fold: Fold, theme: Theme): RowDrawing {
    const row = this.foldRow(fold)
    let drawing = this.foldDrawings.get(row)
    if (!drawing) {
      drawing = drawRow(row, theme)
      this.foldDrawings.set(row, drawing)
    }
    return drawing
  }

  /** Resets indexes before callbacks. Returns whether to publish a changed command list. */
  resetForFrameSilent(firstFrame: boolean, epoch: number, initialCommandEpoch?: number): boolean {
    this.cancelCommandsFetch()
    if (firstFrame && this.commandList.length > 0) {
      // A command may be all we receive before exit. Keep its history, but
      // never point a prompt at a line on a different screen.
      if (initialCommandEpoch === undefined || initialCommandEpoch === epoch) return false
      if (!this.commandList.some((c) => c.promptLine !== null || c.outputLine !== null || c.endLine !== null)) return false
      this.commandList = this.commandList.map((c) => ({ ...c, promptLine: null, outputLine: null, endLine: null }))
    } else {
      this.commandList = []
    }
    this.commandStarts = []
    this.commandPrompts = []
    return true
  }

  beginCommandsFetch(): void {
    this.pendingLive = []
    this.fetchingCommands = true
  }

  cancelCommandsFetch(): void {
    this.pendingLive = []
    this.fetchingCommands = false
  }

  /**
   * Applies an authoritative wire-ordered `CommandsReply` delivered synchronously via
   * `SourceSink.onCommandsSnapshot` (same FIFO `Event` lane as `commandStarted` / `commandFinished`).
   * Atomically supersedes all pre-snapshot events so delayed pre-epoch or evicted-burst pushes
   * cannot corrupt or resurrect commands.
   */
  applyCommandsSnapshot(commands: readonly CommandRecord[]): void {
    this.replaceCommands(commands)
    this.onCommands?.(this.commandList)
  }

  /**
   * Completes `source.commands()`. If the source already delivered the reply synchronously via
   * `onCommandsSnapshot`, this is a no-op (preserving any post-snapshot pushes); otherwise falls
   * back to reconciling with `pendingLive`.
   */
  finishCommandsFetch(snapshot: readonly CommandRecord[]): void {
    // Any delivered snapshot completes the fetch, including a newer reader's
    // reply. Only promise-only sources still need reconciliation.
    if (this.fetchingCommands) this.mergeCommands(snapshot)
  }

  /** Commit before any end callbacks. A view that saw the same records needs no notification. */
  finalizeSilent(commands: readonly CommandRecord[]): boolean {
    if (commands.length === this.commandList.length && commands.every((c, i) => sameCommand(c, this.commandList[i]!))) {
      this.cancelCommandsFetch()
      return false
    }
    this.replaceCommands(commands)
    return true
  }

  private replaceCommands(commands: readonly CommandRecord[]): void {
    this.cancelCommandsFetch()
    this.commandList =
      commands.length > MAX_COMMANDS ? commands.slice(commands.length - MAX_COMMANDS) : [...commands]
    this.rebuildCommandIndex()
  }

  /**
   * Fallback reconciliation for non-ordering `TerminalSource` implementations that resolve
   * `commands()` without invoking `onCommandsSnapshot`. Preserves chronological order while never
   * letting a stale pre-epoch push overwrite epoch-invalidated `null` coordinates.
   */
  mergeCommands(snapshot: readonly CommandRecord[]): void {
    const merged = [...snapshot]
    const livePushes = this.pendingLive
    this.pendingLive = []
    this.fetchingCommands = false
    for (const live of livePushes) {
      const idx = merged.findIndex((c) => c.id === live.id)
      if (idx !== -1) {
        const snap = merged[idx]!
        const liveIsOlderRunning = snap.outcome.kind !== 'running' && live.outcome.kind === 'running'
        const snapEpochInvalidated =
          snap.outcome.kind !== 'running'
          && snap.outcome.kind === live.outcome.kind
          && snap.promptLine === null
          && snap.outputLine === null
          && snap.endLine === null
          && (live.promptLine !== null || live.outputLine !== null || live.endLine !== null)
        if (!liveIsOlderRunning && !snapEpochInvalidated) {
          merged[idx] = live
        }
      } else {
        merged.push(live)
      }
    }
    this.commandList = merged.length > MAX_COMMANDS ? merged.slice(merged.length - MAX_COMMANDS) : merged
    this.rebuildCommandIndex()
    this.onCommands?.(this.commandList)
  }

  upsertCommand(record: CommandRecord): void {
    if (this.fetchingCommands) {
      const pIdx = this.pendingLive.findIndex((c) => c.id === record.id)
      if (pIdx === -1) {
        this.pendingLive.push(record)
        if (this.pendingLive.length > MAX_COMMANDS) {
          this.pendingLive.splice(0, this.pendingLive.length - MAX_COMMANDS)
        }
      } else {
        this.pendingLive[pIdx] = record
      }
    }
    const idx = this.commandList.findIndex((c) => c.id === record.id)
    if (idx === -1) {
      this.commandList.push(record)
      if (this.commandList.length > MAX_COMMANDS) {
        this.commandList.splice(0, this.commandList.length - MAX_COMMANDS)
      }
    } else {
      this.commandList[idx] = record
    }
    this.rebuildCommandIndex()
    this.onCommands?.(this.commandList)
  }

  private rebuildCommandIndex(): void {
    const starts: CommandLine[] = []
    const prompts: CommandLine[] = []
    for (const command of this.commandList) {
      const begins = command.promptLine ?? command.outputLine
      if (begins !== null) starts.push({ line: begins, command })
      if (command.promptLine !== null) prompts.push({ line: command.promptLine, command })
    }
    starts.sort((a, b) => a.line - b.line)
    prompts.sort((a, b) => a.line - b.line)
    this.commandStarts = starts
    this.commandPrompts = prompts
  }

  commandAt(line: number): CommandRecord | null {
    return this.commandStarts[firstAfter(this.commandStarts, line) - 1]?.command ?? null
  }

  outputOf(command: CommandRecord, hasFrame: boolean, firstActive: number, rows: number, columns: number): CellSpan | null {
    if (command.outputLine === null || !hasFrame) return null
    const last = command.endLine !== null ? command.endLine - 1 : firstActive + rows - 1
    if (last < command.outputLine) return null
    return {
      start: { line: command.outputLine, col: 0 },
      end: { line: last, col: Math.max(0, columns - 1) },
    }
  }

  scrollTarget(direction: -1 | 1): number | 'follow' | null {
    const top = Math.floor(this.viewport.top)
    const prompts = this.commandPrompts
    const target = direction === -1
      ? prompts[firstAfter(prompts, top - 1) - 1]
      : prompts[firstAfter(prompts, top)]
    if (target !== undefined) return target.line
    if (direction === 1) return 'follow'
    return null
  }

  marksIn(first: number, lines: number[], theme: Theme): NonNullable<Scene['marks']> {
    if (this.gutter === 0 || lines.length === 0) return []
    const prompts = this.commandPrompts
    const last = lines[lines.length - 1]!
    const marks: Array<{ row: number; color: number }> = []
    for (let index = firstAfter(prompts, first - 1); index < prompts.length && prompts[index]!.line <= last; index += 1) {
      const { line, command } = prompts[index]!
      if (this.hiddenIn(line)) continue
      marks.push({
        row: this.viewport.rowsBetween(first, line),
        color: theme.palette[markColor(command)] ?? theme.foreground,
      })
    }
    return marks
  }
}
