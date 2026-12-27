import { CanvasPainter } from './canvas-painter.ts'
import { systemClock } from './clock.ts'
import { sessionTheme, type Theme } from './draw.ts'
import { ImageCache } from './images.ts'
import { Input } from './input.ts'
import { urls, type Detector } from './links.ts'
import { columnAfter } from './local-query.ts'
import { fontOf, type Font, type Painter } from './painter.ts'
import { RowStore } from './row-store.ts'
import { Selection } from './selection.ts'
import {
  Modifier, type CellSpan, type CommandRecord, type CursorShape,
  type FrameUpdate, type PaletteOverrides, type SessionEvent, type TerminalSource,
} from './source.ts'
import { Viewport } from './viewport.ts'
import { CommandFoldController, unendedLine } from './view-commands.ts'
import { BlinkController, DisplayController, copySelection, copyWhenKnown, createViewElements } from './view-display.ts'
import { PointerController } from './view-pointer.ts'
import { ViewRenderer } from './view-render.ts'
import { SearchController } from './view-search.ts'
import {
  BLINK_MS, MATCH_HIGHLIGHTS, MIRROR_DEBOUNCE_MS, hex,
  type Fold, type LinkPreview, type ViewOptions,
} from './view-types.ts'

export { BLINK_MS, MATCH_HIGHLIGHTS, MIRROR_DEBOUNCE_MS, type Fold, type LinkPreview, type ViewOptions }

/** Clean-room `@apackdev/terminal-view` rendering authoritative `FrameUpdate`s from a `TerminalSource`. */
export class TerminalView {
  readonly element: HTMLDivElement
  readonly store = new RowStore()
  readonly viewport = new Viewport(this.store)
  readonly selection: Selection

  private readonly painter: Painter
  private readonly imageCache: ImageCache
  private readonly ownsImageCache: boolean
  private readonly unsubImageEvict: () => void
  private readonly gutter: number
  private readonly mac: boolean
  private readonly detectors: readonly Detector[]
  private readonly input: Input
  private readonly mirror: HTMLDivElement
  private readonly thumb: HTMLDivElement
  private readonly search: SearchController
  private readonly commandFolds: CommandFoldController
  private readonly display: DisplayController
  private readonly pointer: PointerController
  private readonly renderer: ViewRenderer

  private font: Font
  private theme: Theme
  private hostTheme: Theme
  private paletteOverrides: PaletteOverrides | null = null
  private reverseVideo = false
  private frame: FrameUpdate | null = null
  private columns = 0
  private rows = 0
  private unacknowledgedSeq: number | null = null
  private unsubscribe: (() => void) | null = null
  private listening = false
  private listenGen = 0
  private visible = true
  private completion: { reason: string | undefined } | 'notified' | null = null
  private get ended(): boolean { return this.completion !== null }
  private commandsSeq = 0
  private finalCommandsPending = false
  private scheduled: number | null = null

  private readonly blink: BlinkController
  private focused = false
  private wasFollowing = true
  private disposed = false
  /** Set for the whole of `dispose()`, so a callback it fires cannot re-enter it or see an event */
  private disposing = false
  private wasSelected = false
  private copyOnSelect: boolean
  private cursorInactive: CursorShape
  private linkPreview: LinkPreview

  constructor(private readonly source: TerminalSource, private readonly options: ViewOptions) {
    const clock = options.clock ?? systemClock
    this.mac = options.mac ?? /Mac|iPhone|iPad/.test(navigator.platform)
    this.gutter = options.gutter ?? 0
    this.copyOnSelect = options.copyOnSelect ?? false
    this.cursorInactive = options.cursorInactive ?? 'hollow'
    this.linkPreview = options.linkPreview ?? 'osc8'
    this.font = options.font
    this.theme = options.theme
    this.hostTheme = options.theme
    this.detectors = [urls, ...(options.detectors ?? [])]

    this.imageCache = options.imageCache ?? new ImageCache(options.imageCacheOptions)
    this.ownsImageCache = !options.imageCache

    this.painter = (options.painter ?? ((font) => new CanvasPainter(font)))(options.font)
    this.painter.whenCleared?.(() => this.schedule())
    this.unsubImageEvict = this.imageCache.onEvict((key) => this.painter.releaseImage?.(key))
    const { element, mirror, thumb } = createViewElements(this.painter.canvas)
    this.element = element
    this.mirror = mirror
    this.thumb = thumb

    this.selection = new Selection(source, this.store, () => {
      const selected = this.selection.span !== null
      if (selected !== this.wasSelected) {
        this.wasSelected = selected
        this.options.onSelectionChange?.(selected)
      }
      this.schedule()
    })

    this.input = new Input(source, {
      mac: this.mac,
      optionIsAlt: options.optionIsAlt,
      intercept: (event) => this.shortcut(event) || (options.onKey?.(event) ?? false),
      paste: (text) => {
        const gen = this.listenGen
        void this.paste(text).catch((error: unknown) => {
          if (this.sameGeneration(gen)) this.options.onPasteError?.(error)
        })
      },
      copy: () => { void this.copy() },
      focused: (focused) => this.setFocused(focused),
      typed: () => this.typed(),
      compositionStarted: () => this.selection.clear(),
      clock,
    })
    this.element.append(this.input.field, this.mirror, this.thumb)

    this.commandFolds = new CommandFoldController(this.viewport, this.gutter, (commands) => {
      // The indexes have committed. Queue their paint before the host can throw or remount.
      this.schedule()
      options.onCommands?.(commands)
    })
    this.search = new SearchController({
      source,
      isDisposed: () => this.disposed || this.disposing,
      epoch: () => this.store.epoch,
      columns: () => this.columns,
      onFound: (found) => this.options.onFound?.(found),
      showMatch: (match) => this.showMatch(match),
      schedule: () => this.schedule(),
    })
    this.display = new DisplayController({
      element: this.element,
      painter: this.painter,
      source,
      gutter: this.gutter,
      font: () => this.font,
      columns: () => this.columns,
      rows: () => this.rows,
      isListening: () => this.listening,
      isDisposed: () => this.disposed,
      isEnded: () => this.ended,
      isVisible: () => this.visible,
      isFocused: () => this.focused,
      onFit: (fit) => this.options.onFit?.(fit),
      refreshBox: () => this.pointer.refreshBox(),
      schedule: () => this.schedule(),
    })
    this.pointer = new PointerController({
      element: this.element,
      thumb: this.thumb,
      painter: this.painter,
      source,
      store: this.store,
      viewport: this.viewport,
      selection: this.selection,
      gutter: () => this.display.gutter,
      mac: this.mac,
      detectors: this.detectors,
      clock,
      frame: () => this.frame,
      columns: () => this.columns,
      rows: () => this.rows,
      height: () => this.display.height,
      layout: () => this.commandFolds.layout(),
      copyOnSelect: () => this.copyOnSelect,
      linkPreview: () => this.linkPreview,
      onLink: (link, event) => this.options.onLink?.(link, event),
      focus: () => this.focus(),
      copy: () => this.copy(),
      scrollBy: (rows) => this.scrollBy(rows),
      scrollToPosition: (position) => this.scrollToPosition(position),
      load: (line) => this.renderer.load(line),
      schedule: () => this.schedule(),
    })
    this.blink = new BlinkController(
      {
        isActive: () => this.isActive(),
        isFocused: () => this.focused,
        cursorBlinks: () => this.cursorBlinks(),
        schedule: () => this.schedule(),
      },
      clock,
    )
    this.renderer = new ViewRenderer(
      {
        element: this.element,
        mirror: this.mirror,
        painter: this.painter,
        imageCache: this.imageCache,
        input: this.input,
        source,
        store: this.store,
        viewport: this.viewport,
        selection: this.selection,
        search: this.search,
        commands: this.commandFolds,
        pointer: this.pointer,
        gutter: () => this.display.gutter,
        theme: () => this.theme,
        isDisposed: () => this.disposed,
        isEnded: () => this.ended,
        isListening: () => this.listening,
        isFocused: () => this.focused,
        isCursorShown: () => this.blink.cursorShown,
        isTextShown: () => this.blink.textShown,
        cursorInactive: () => this.cursorInactive,
        blinkText: (inView) => this.blink.setTextBlinking(inView),
        schedule: () => this.schedule(),
      },
      clock,
    )
    this.themed()
  }

  setCopyOnSelect(on: boolean): void {
    this.copyOnSelect = on
  }

  setCursorInactive(style: CursorShape): void {
    this.cursorInactive = style
    this.schedule()
  }

  setLinkPreview(mode: LinkPreview): void {
    this.linkPreview = mode
    this.pointer.updateLinkPreviewTitle()
  }

  /**
   * Controls whether this view is visible (e.g. active tab vs background tab). Setting `visible: false`
   * sends a declarative `ViewportHint` that pauses broker frame delivery (`maxFrames = 0`) without
   * dropping the session attachment.
   */
  setVisible(visible: boolean): void {
    if (this.visible === visible) return
    this.visible = visible
    if (!visible) {
      if (this.scheduled !== null) {
        cancelAnimationFrame(this.scheduled)
        this.scheduled = null
      }
      this.pointer.stopDragScroll()
      this.renderer.cancelMirrorTimer()
    }
    this.blink.syncActive()
    try {
      this.display.pushViewportHint()
    } finally {
      if (!visible) this.flushAck()
      else this.schedule()
    }
  }

  setTheme(theme: Theme): void {
    this.hostTheme = { ...theme, palette: [...theme.palette] }
    this.recolour()
  }

  private recolour(): void {
    const theme = sessionTheme(this.hostTheme, this.paletteOverrides, this.reverseVideo)
    if (theme === this.theme) return
    this.theme = theme
    this.themed()
    this.renderer.clearDrawings()
    this.commandFolds.clearFoldDrawings()
    this.schedule()
  }

  setFont(font: Font): void {
    const before = this.painter.metrics
    this.font = font
    this.painter.setFont(font)
    this.themed()
    const { cellWidth, cellHeight } = this.painter.metrics
    if (cellWidth !== before.cellWidth || cellHeight !== before.cellHeight) this.fit()
    this.schedule()
  }

  private themed(): void {
    const { background, foreground } = this.theme
    this.element.style.background = hex(background)
    this.thumb.style.color = hex(foreground)
    this.input.appearance({
      font: fontOf(this.font, false, false),
      color: hex(foreground),
      background: hex(background),
    })
  }

  selectAll(): void {
    if (!this.frame || this.rows <= 0 || this.columns <= 0) return
    const endLine = this.store.firstActive + this.rows - 1
    if (endLine < this.store.oldest) return
    this.selection.select({
      start: { line: this.store.oldest, col: 0 },
      end: { line: endLine, col: Math.max(0, this.columns - 1) },
    })
  }

  /** Installs or clears (`needle === ''`) an incremental server-side `SearchWatch`. */
  async find(needle: string, options: { matchCase?: boolean } = {}): Promise<number> {
    return this.search.find(needle, options)
  }

  get found(): { current: number; total: number; more: boolean } { return this.search.found }
  findNext(direction: -1 | 1 = 1): void { this.search.findNext(direction) }

  private showMatch(match: CellSpan | undefined): void {
    if (match) {
      const { lines } = this.commandFolds.layout()
      const target = this.commandFolds.hiddenIn(match.start.line)?.first ?? match.start.line
      if (!lines.includes(target)) {
        this.scrollTo(this.viewport.stepRows(target, -Math.floor(this.rows / 2)))
      }
    }
    this.schedule()
  }

  get commands(): readonly CommandRecord[] { return this.commandFolds.commands }

  setFolds(folds: readonly Fold[]): void {
    this.commandFolds.setFolds(folds)
    this.renderer.clearDrawings()
    this.followingMayHaveChanged()
    this.schedule()
  }

  commandAt(line: number): CommandRecord | null { return this.commandFolds.commandAt(line) }

  /** The whole rows `command` printed. A last line it did not end is not among them: the prompt is on its row. */
  outputOf(command: CommandRecord): CellSpan | null {
    return this.commandFolds.outputOf(command, this.frame !== null, this.store.firstActive, this.rows, this.columns)
  }

  /**
   * Selects what `command` printed, answering whether it printed anything. Whole rows are selected at once, and a
   * last line it did not end once the source has said how far that goes.
   */
  async selectOutput(command: CommandRecord): Promise<boolean> {
    const rows = this.selectRows(command)
    const text = this.textOfRows(rows)
    return this.selectUnendedLine(command, rows, command.endLine === null ? null : this.printedBy(command), text)
  }

  private selectRows(command: CommandRecord): CellSpan | null {
    const rows = this.outputOf(command)
    if (rows) this.selection.select(rows)
    return rows
  }

  /** The text of `rows`, which have just been selected, as far as the history still holds them. */
  private async textOfRows(rows: CellSpan | null): Promise<string | null> {
    try {
      return rows ? await this.selection.text() : ''
    } catch {
      return null
    }
  }

  /** The text `command` printed, or `null` when the source has no way to say or no longer knows. */
  private async printedBy(command: CommandRecord): Promise<string | null> {
    try {
      return (await this.source.commandOutput?.(command.id)) ?? null
    } catch {
      return null
    }
  }

  private async selectUnendedLine(
    command: CommandRecord,
    rows: CellSpan | null,
    printed: Promise<string | null> | null,
    text: Promise<string | null>,
  ): Promise<boolean> {
    const { outputLine, endLine } = command
    const { epoch } = this.store
    const { version } = this.selection
    const [output, lines] = await Promise.all([printed, text])
    const rest = output === null || lines === null ? '' : unendedLine(output, lines)
    if (rest === '' || outputLine === null || endLine === null) return rows !== null
    const row = this.store.row(endLine)
      ?? (await this.source.fetchRows(epoch, endLine, 1).catch(() => []))[0]
    // The person has gone on to select something else, or the screen to be another.
    if (!row || epoch !== this.store.epoch || version !== this.selection.version || this.disposed) return rows !== null
    this.selection.select({
      start: { line: outputLine, col: 0 },
      end: { line: endLine, col: columnAfter(row, rest) - 1 },
    })
    return true
  }

  scrollToCommand(direction: -1 | 1): void {
    const target = this.commandFolds.scrollTarget(direction)
    if (target === 'follow') this.follow()
    else if (target !== null) this.scrollTo(target)
  }

  private shortcut(event: KeyboardEvent): boolean {
    const held = this.mac ? event.metaKey && !event.ctrlKey : event.ctrlKey && event.shiftKey
    if (!held || event.altKey || (event.code !== 'ArrowUp' && event.code !== 'ArrowDown')) return false
    this.scrollToCommand(event.code === 'ArrowUp' ? -1 : 1)
    return true
  }

  clear(): void {
    if (this.disposed) return
    this.source.sendKey({
      action: 'press', code: 'KeyL', modifiers: Modifier.ctrl, text: '', unshiftedCodepoint: 108, composed: false,
    })
  }

  focus(): void { this.input.field.focus({ preventScroll: true }) }
  /**
   * Selects what `command` printed and copies it, to its last character. Where the source no longer knows all of it,
   * since its first lines have left the history, the rows that are left are copied.
   */
  async copyCommand(command: CommandRecord): Promise<boolean> {
    const rows = this.selectRows(command)
    if (!this.source.commandOutput) return rows !== null && this.copy()
    const text = this.textOfRows(rows)
    const printed = this.printedBy(command)
    void this.selectUnendedLine(command, rows, printed, text)
    return copyWhenKnown(
      printed.then(async (output) => output ?? (await text) ?? ''),
      this.options.onCopy,
      () => this.disposed || this.disposing,
    )
  }
  typeText(text: string): void {
    if (this.disposed || this.disposing) return
    const gen = this.listenGen
    this.source.sendText(text)
    if (this.sameGeneration(gen)) this.typed()
  }

  /**
   * Pastes `text`, asking `confirmPaste` first when the broker calls it unsafe. Rejects when it cannot be sent, or
   * is unsafe with nobody to ask; `onPasteError` is told only of pastes this view started from its own field.
   */
  async paste(text: string): Promise<void> {
    if (this.disposed || this.disposing) return
    const gen = this.listenGen
    let outcome = await this.source.paste(text, false)
    if (!this.sameGeneration(gen)) return
    if (outcome === 'unsafe') {
      const { confirmPaste } = this.options
      if (!confirmPaste) {
        throw new Error('paste refused: the program could run part of it as commands, with no confirmPaste to ask')
      }
      if (!(await confirmPaste(text)) || !this.sameGeneration(gen)) return
      outcome = await this.source.paste(text, true)
    }
    if (this.sameGeneration(gen) && outcome === 'pasted') this.typed()
  }

  /** Copies selected text (0 ms when cached in `RowStore`, async broker RPC fallback otherwise). */
  async copy(): Promise<boolean> { return copySelection(this.selection, this.options.onCopy, () => this.disposed || this.disposing) }

  mount(host: HTMLElement): void {
    if (this.disposed || this.disposing) return
    if (this.display.mounted) {
      if (this.element.parentElement === host) return
      this.unmount()
      if (this.disposed || this.disposing || this.display.mounted) return
    }
    // Even the initial fit can mount this view elsewhere, before subscription starts.
    const gen = ++this.listenGen
    let sized = false
    try {
      host.appendChild(this.element)
      if (!this.sameGeneration(gen)) return
      sized = this.display.attach(host)
      if (!this.sameGeneration(gen) || !this.display.mounted) return
      this.resume(gen)
    } catch (err) {
      try {
        if (this.sameGeneration(gen)) this.unmount()
      } finally {
        throw err
      }
    }
    if (sized && this.isCurrent(gen)) this.schedule()
  }

  unmount(): void {
    // A release, focus change or ack can synchronously reparent the view.
    // Only the teardown that still owns this generation may continue.
    const gen = ++this.listenGen
    this.input.reset()
    try {
      this.pointer.releaseOnUnmount()
    } finally {
      try {
        if (this.listenGen === gen) this.setFocused(false)
      } finally {
        try {
          if (this.listenGen === gen) this.pause(gen)
        } finally {
          if (this.listenGen === gen) {
            this.display.detach()
            this.element.remove()
          }
        }
      }
    }
  }

  fit(): void { this.display.fit() }

  setFocused(focused: boolean): void {
    if (focused === this.focused) return
    this.focused = focused
    this.blink.resetCursor()
    if (!this.ended && !this.disposed) this.source.sendFocus(focused)
    this.display.pushViewportHint()
    this.schedule()
  }

  scrollBy(rows: number): void { this.viewport.scrollBy(rows); this.scrolled() }
  private scrollToPosition(position: number): void { this.viewport.scrollToPosition(position); this.scrolled() }
  scrollTo(line: number): void { this.viewport.scrollTo(line); this.scrolled() }
  follow(): void { this.viewport.follow(); this.scrolled() }
  redraw(): void { this.schedule() }
  /** Synchronously flushes any pending lazy DOM mirror updates (useful for a11y/tests). */
  flushMirror(): void { this.renderer.flushMirror() }

  dispose(): void {
    if (this.disposed || this.disposing) return
    this.disposing = true
    try {
      this.unmount()
    } finally {
      this.disposed = true
      this.unsubImageEvict()
      this.pointer.dispose()
      if (this.ownsImageCache) this.imageCache.dispose()
      this.input.dispose()
      this.painter.dispose()
    }
  }

  // Host input may start while detached. Its effects belong to the generation that sent it.
  private sameGeneration(gen: number): boolean { return !this.disposed && !this.disposing && gen === this.listenGen }

  private isCurrent(gen: number): boolean { return this.listening && this.sameGeneration(gen) }

  private emitIfCurrent(gen: number, fn: () => void): boolean {
    if (!this.isCurrent(gen)) return false
    fn()
    return this.isCurrent(gen)
  }

  // A listener failure must not hide later notifications for this event.
  // A new mount, however, must never receive the old mount's remaining callbacks.
  private notifyCurrent(gen: number, ...callbacks: Array<() => void>): void {
    let failure: { error: unknown } | undefined
    for (const callback of callbacks) {
      if (!this.isCurrent(gen)) break
      try {
        callback()
      } catch (error) {
        failure ??= { error }
      }
    }
    if (failure) throw failure.error
  }

  // Keep unfinished final state for remount. Only the original delivery
  // includes the raw terminal event.
  private resumeEnded(gen: number, event?: SessionEvent): void {
    this.notifyCurrent(gen,
      () => this.search.resume(true),
      () => this.publishFinalCommands(),
      () => {
        const end = this.completion
        if (end && end !== 'notified') {
          this.completion = 'notified'
          this.options.onEnded?.(end.reason)
        }
      },
      () => { if (event) this.options.onEvent?.(event) },
    )
  }

  private resume(gen: number): void {
    if (this.listening || this.disposed) return
    this.listening = true
    if (this.ended) {
      this.resumeEnded(gen)
      if (!this.isCurrent(gen)) return
      if (!this.emitIfCurrent(gen, () => this.followingMayHaveChanged())) return
      this.blink.resetCursor()
      this.schedule()
      return
    }
    const unsub = this.source.subscribe(
      {
        onFrame: (frame) => {
          try {
            this.take(frame)
          } catch (error) {
            // A host notification can throw after the frame was committed.
            // Keep its paint, but release credit now as the source does on failure.
            if (this.isCurrent(gen) && this.unacknowledgedSeq === frame.seq) {
              this.schedule()
              this.flushAck()
            }
            throw error
          }
        },
        onSearchMatches: (snapshot, isReply) => { if (!this.disposed && !this.disposing && this.listening) this.search.applySnapshot(snapshot, isReply) },
        onSearchDelta: (patch) => { if (!this.disposed && !this.disposing && this.listening) this.search.applyDelta(patch) },
        onCommandsSnapshot: (commands) => {
          if (!this.disposed && !this.disposing && this.listening) this.commandFolds.applyCommandsSnapshot(commands)
        },
        onEvent: (event) => this.handleEvent(event),
      },
      {
        manualAck: true,
        onSubscribed: (u) => {
          if (!this.isCurrent(gen)) u()
          else this.unsubscribe = u
        },
      },
    )
    if (!this.isCurrent(gen)) {
      unsub()
      if (this.unsubscribe === unsub) this.unsubscribe = null
      return
    }
    this.unsubscribe = unsub
    const live = () => this.isCurrent(gen) && !this.ended
    if (live()) this.display.pushViewportHint()
    if (live() && this.focused) this.source.sendFocus(true)
    if (live()) this.fetchCommands()
    if (live() && this.frame) this.renderer.syncFrameImages(this.frame)
    if (live()) this.renderer.wantPicturesInView()
    if (live() && !this.emitIfCurrent(gen, () => this.search.resume(false))) return
    if (!this.emitIfCurrent(gen, () => this.followingMayHaveChanged())) return
    this.blink.resetCursor()
    this.schedule()
  }

  private pause(gen: number): void {
    this.commandsSeq += 1
    this.commandFolds.cancelCommandsFetch()
    try {
      // A view that is off the page has no say in the session's size, and wants no frames.
      this.display.pushViewportHint(false)
    } finally {
      try {
        if (this.listenGen === gen) this.flushAck()
      } finally {
        // A synchronous ack can deliver a new epoch and start another search before it returns.
        if (this.listenGen === gen) this.stopListening(gen)
      }
    }
  }

  private stopListening(gen: number): void {
    this.search.pause()
    const unsub = this.unsubscribe
    this.unsubscribe = null
    this.listening = false
    try {
      unsub?.()
    } finally {
      if (this.listenGen === gen) {
        this.renderer.cancelMirrorTimer()
        this.renderer.releasePictures()
        if (this.scheduled !== null) cancelAnimationFrame(this.scheduled)
        this.scheduled = null
        this.pointer.stopDragScroll()
        this.blink.resetCursor()
        this.blink.setTextBlinking(false)
      }
    }
  }

  private handleEvent(event: SessionEvent): void {
    if (this.disposed || this.disposing || !this.listening) return
    const gen = this.listenGen
    switch (event.kind) {
      case 'commandStarted':
      case 'commandFinished':
        return this.notifyCurrent(gen,
          () => this.commandFolds.upsertCommand(event.record),
          () => this.options.onEvent?.(event),
        )
      case 'exited':
      case 'streamClosed':
        if (!this.ended) {
          const reason = event.kind === 'streamClosed'
            ? event.reason
            : event.signal ?? (event.exitCode !== null ? `exited (${event.exitCode})` : undefined)
          this.completion = { reason }
          this.store.finalize()
          this.blink.resetCursor()
          this.schedule()
          this.finalizeCommands()
          return this.resumeEnded(gen, event)
        }
        break
      default:
        break
    }
    this.options.onEvent?.(event)
  }

  private finalizeCommands(): void {
    const commands = this.source.finalCommands?.()
    if (commands === undefined) return
    // The promise continuation of an earlier snapshot must not undo later wire events.
    this.commandsSeq += 1
    this.finalCommandsPending = this.commandFolds.finalizeSilent(commands)
    if (this.finalCommandsPending) this.schedule()
  }

  private publishFinalCommands(): void {
    if (!this.finalCommandsPending) return
    this.finalCommandsPending = false
    this.options.onCommands?.(this.commandFolds.commands)
  }

  private fetchCommands(): void {
    if (this.disposed || this.ended) return
    const epoch = this.store.epoch
    const seq = ++this.commandsSeq
    this.commandFolds.beginCommandsFetch()
    void this.source.commands().then((commands) => {
      if (this.disposed || !this.listening || seq !== this.commandsSeq || (epoch >= 0 && epoch !== this.store.epoch)) return
      this.commandFolds.finishCommandsFetch(commands)
    }, () => {
      if (seq === this.commandsSeq) this.commandFolds.cancelCommandsFetch()
    })
  }

  private take(frame: FrameUpdate): void {
    if (this.disposed || this.disposing || !this.listening) return
    const gen = this.listenGen
    // Phase 1: Pure internal state commit (zero synchronous host callbacks).
    const moved = frame.epoch !== this.store.epoch
    const firstFrame = this.store.epoch < 0
    const after = moved ? this.viewport.acrossReset() : undefined
    const near = moved || this.viewport.following ? frame.firstActiveLine : this.viewport.top
    const { reset, changed } = this.store.apply(frame, near)
    if (reset) this.commandFolds.clearFolds()
    after?.()
    this.viewport.settle()
    const resized = frame.size.cols !== this.columns || frame.size.rows !== this.rows
    this.columns = frame.size.cols
    this.rows = frame.size.rows
    const metricsChanged = resized ? this.display.size() : false
    this.frame = frame
    this.unacknowledgedSeq = frame.seq
    if (frame.palette !== null || frame.modes.reverseVideo !== this.reverseVideo) {
      if (frame.palette !== null) this.paletteOverrides = frame.palette
      this.reverseVideo = frame.modes.reverseVideo
      this.recolour()
    }
    let selectionCleared = false
    let notifyCommands = false
    let searchCleared = false
    if (reset) {
      this.commandsSeq += 1
      this.renderer.resetForEpoch()
      this.pointer.resetHover(false)
      selectionCleared = this.selection.resetSilent()
      notifyCommands = this.commandFolds.resetForFrameSilent(firstFrame, frame.epoch, this.source.initialCommandEpoch)
      searchCleared = this.search.resetForEpochSilent()
    } else {
      for (const line of changed) this.renderer.deleteDrawing(line)
    }
    this.blink.resetCursor()

    // Finish this screen's requests even if a reset listener throws. A callback
    // that removes this mount still cuts off the rest of its work immediately.
    let failure: { error: unknown } | undefined
    try {
      if (reset) {
        const notify = (fn: () => void) => {
          try {
            return this.emitIfCurrent(gen, fn)
          } catch (error) {
            failure ??= { error }
            return this.isCurrent(gen)
          }
        }
        if (selectionCleared && this.wasSelected) {
          if (!notify(() => {
            this.wasSelected = false
            this.options.onSelectionChange?.(false)
          })) return
        }
        if (notifyCommands && !notify(() => this.options.onCommands?.(this.commandFolds.commands))) return
        if (searchCleared && !notify(() => this.options.onFound?.(this.search.found))) return
        if (!this.ended) this.fetchCommands()
        if (!this.isCurrent(gen)) return
        if (!this.ended) this.search.resync()
        if (!this.isCurrent(gen)) return
      }
      if (!this.ended) this.renderer.syncFrameImages(frame)
      if (!this.isCurrent(gen)) return
      if (resized) {
        if (metricsChanged && !this.emitIfCurrent(gen, () => this.fit())) return
        this.pointer.refreshBox()
      }
      if (!this.emitIfCurrent(gen, () => this.followingMayHaveChanged())) return
      this.schedule()
    } finally {
      if (failure) throw failure.error
    }
  }

  private cursorBlinks(): boolean {
    const cursor = this.frame?.cursor
    return !this.ended && cursor !== undefined && !cursor.hidden && cursor.blinking
  }

  private typed(): void {
    if ((this.options.followOnInput ?? true) && !this.viewport.following) this.follow()
    this.blink.resetCursor()
  }

  private scrolled(): void {
    this.followingMayHaveChanged()
    this.schedule()
  }

  private followingMayHaveChanged(): void {
    const following = this.viewport.following
    if (following === this.wasFollowing) return
    this.wasFollowing = following
    this.options.onFollowingChange?.(following)
  }

  private isActive(): boolean {
    return this.visible && this.listening && !this.disposed
  }

  private schedule(): void {
    if (this.scheduled !== null || !this.frame || !this.isActive()) return
    this.scheduled = requestAnimationFrame(() => {
      this.scheduled = null
      this.paint()
    })
  }

  private flushAck(): void {
    const seq = this.unacknowledgedSeq
    this.unacknowledgedSeq = null
    if (seq !== null && !this.ended) this.source.ackFrame?.(seq)
  }

  private paint(): void {
    const frame = this.frame
    if (!frame) return
    try {
      this.renderer.paint(frame)
    } finally {
      this.flushAck()
    }
  }
}
