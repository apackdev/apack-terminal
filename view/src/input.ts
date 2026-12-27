/**
 * The keyboard, as a view hears it.
 *
 * **A key is sent as what the keyboard said, not as bytes.** What an arrow, a function key or a letter
 * with control held sends a program depends on modes the program set, which only the terminal's owner
 * knows — so this reports the physical key, the modifiers and the text it typed, and the source encodes.
 *
 * **Text that did not come from a key goes another way.** An input method composes several keys into a
 * character, an emoji picker inserts one with no key at all; both arrive as text in a hidden field, which
 * is here to receive exactly that and to give the page something that can hold focus.
 */
import { Timer, systemClock, type Clock } from './clock.ts'
import { Modifier, type KeyInput, type TerminalSource } from './source.ts'

/** What each key types with no modifier on a US keyboard, for a browser that cannot say what this one's types */
const US_LAYOUT: Record<string, string> = {
  Backquote: '`', Minus: '-', Equal: '=', BracketLeft: '[', BracketRight: ']', Backslash: '\\',
  Semicolon: ';', Quote: "'", Comma: ',', Period: '.', Slash: '/', Space: ' ', IntlBackslash: '\\',
}

/** The browser's map from a physical key to what it types unshifted, where the browser has one */
type LayoutMap = { get(code: string): string | undefined }

export interface InputOptions {
  /** A Mac's command key belongs to the app, and its option key composes characters */
  readonly mac: boolean
  /**
   * The option key is alt, as a person who set their terminal that way expects: it composes nothing, and a
   * key held with it is sent as the character the key types without it. Only a Mac has the choice.
   */
  readonly optionIsAlt?: boolean
  /**
   * A key the host wants for itself — a shortcut. Answering `true` keeps it from the program. Asked before
   * anything else, for every key.
   */
  readonly intercept?: (event: KeyboardEvent) => boolean
  /** Text arrived to be pasted */
  readonly paste: (text: string) => void
  /** The person asked to copy: a shortcut, or the page's own copy command */
  readonly copy: () => void
  readonly focused: (focused: boolean) => void
  /** The person typed something the program was sent: a key that is more than a modifier, or text */
  readonly typed?: () => void
  /** An input method began composing: what is selected is cleared, so the composition is not drawn over it */
  readonly compositionStarted?: () => void
  /** Timer source for deferred key-text dedupe cleanup. Left out, uses `setTimeout`/`clearTimeout`. */
  readonly clock?: Clock
}

/** The keys that only change what another key means */
const MODIFIER_KEYS = new Set(['Shift', 'Control', 'Alt', 'AltGraph', 'Meta', 'CapsLock', 'NumLock', 'ScrollLock', 'Fn', 'Hyper', 'Super'])

/** How the field that shows a composition is drawn, so what is being composed looks like what it will become */
export interface FieldAppearance {
  /** A CSS font shorthand */
  readonly font: string
  readonly color: string
  readonly background: string
}

/** Matches any C0 or C1 control character (rejected in `isPrintableKey` and direct `sendText`). */
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f-\x9f]/

/**
 * `InputEvent.inputType` values permitted to send directly via `sendText` when free of control
 * characters; all other insertion types (`insertFromDrop`, `insertFromPaste`, `insertFromYank`,
 * `insertReplacementText`, etc.) fail closed through `options.paste`.
 */
const DIRECT_INPUT_TYPES = new Set(['', 'insertText', 'insertCompositionText', 'insertFromComposition'])

/** Matches W3C UI Events named keys (ASCII multi-character identifiers starting with `[A-Z]`, e.g. `Enter`, `ArrowUp`, `F12`). */
const NAMED_KEY_RE = /^[A-Z][A-Za-z0-9]+$/

/**
 * The letter a shortcut is pressed with: the one the key types, which on a layout like Dvorak is not the one it is
 * named for. Where a layout types no Latin letters, it is the one in that place on a US keyboard.
 */
function shortcutLetter(event: KeyboardEvent): string {
  if (/^[\x20-\x7e\p{Script=Latin}]$/u.test(event.key)) return event.key.toLowerCase()
  return /^Key([A-Z])$/.exec(event.code)?.[1]?.toLowerCase() ?? ''
}

/**
 * Whether `event.key` is printable text typed by a key press — including multi-codepoint outputs
 * from non-Latin layouts (Arabic `لا`, Indic conjuncts `ज्ञ`/`क्ष`) and emoji/VS16 sequences —
 * while excluding W3C named keys and any string containing C0/C1 control characters.
 */
function isPrintableKey(key: string): boolean {
  return key !== '' && !NAMED_KEY_RE.test(key) && !CONTROL_CHARS_RE.test(key)
}

/**
 * What a key types with at most shift held, from what it types with nothing held: itself, or for a letter
 * its capital. Empty where that cannot be known — a key with nothing known of it, or the shifted character
 * of a key that is not a letter, which is the layout's to say — and the owner encodes from the key itself.
 */
function withShift(unshifted: number, shift: boolean): string {
  if (unshifted === 0) return ''
  const plain = String.fromCodePoint(unshifted)
  if (!shift) return plain
  const capital = plain.toUpperCase()
  return capital !== plain && [...capital].length === 1 ? capital : ''
}

function modifiersOf(event: KeyboardEvent | MouseEvent): number {
  return (event.shiftKey ? Modifier.shift : 0)
    | (event.ctrlKey ? Modifier.ctrl : 0)
    | (event.altKey ? Modifier.alt : 0)
    | (event.metaKey ? Modifier.super : 0)
    | (event.getModifierState?.('CapsLock') ? Modifier.caps : 0)
    | (event.getModifierState?.('NumLock') ? Modifier.num : 0)
}

export { modifiersOf }

export class Input {
  /** Where text that is not a key arrives, and what holds the keyboard's focus */
  readonly field: HTMLTextAreaElement
  private layout: LayoutMap | null = null
  private composing = false
  private resetGeneration = 0
  /**
   * Where the composition's text lies in the field: from `start` to the end less `suffix` characters. Text
   * before `start` was in the field before composition and is never sent; so is the `suffix` after the caret.
   */
  private held = { start: 0, suffix: 0 }
  /** The text the last key sent, which an input event for the same text would otherwise send a second time */
  private keyText: string | null = null
  private readonly keyTextTimer: Timer
  /** The keys the source was told went down and has not been told came up */
  private readonly down = new Set<string>()
  private lastX = Number.NaN
  private lastY = Number.NaN
  private lastHeight = Number.NaN
  private lastFont = ''
  private lastColor = ''
  private lastBackground = ''

  constructor(private readonly source: TerminalSource, private readonly options: InputOptions) {
    this.keyTextTimer = new Timer(options.clock ?? systemClock)
    const field = document.createElement('textarea')
    field.setAttribute('aria-label', 'Terminal input')
    field.setAttribute('autocapitalize', 'off')
    field.setAttribute('autocomplete', 'off')
    field.setAttribute('autocorrect', 'off')
    field.spellcheck = false
    field.tabIndex = 0
    // On the page and focusable, and not seen: an input method draws its own window beside it
    field.style.cssText = 'position:absolute;left:0;top:0;width:1px;height:1px;padding:0;border:0;margin:0;'
      + 'opacity:0;resize:none;overflow:hidden;white-space:pre;outline:none;caret-color:transparent;z-index:1'
    this.field = field

    field.addEventListener('keydown', this.keyDown)
    field.addEventListener('keyup', this.keyUp)
    field.addEventListener('compositionstart', this.compositionStart)
    field.addEventListener('compositionend', this.compositionEnd)
    field.addEventListener('input', this.inserted)
    field.addEventListener('paste', this.pasted)
    field.addEventListener('drop', this.dropped)
    field.addEventListener('copy', this.copied)
    field.addEventListener('focus', this.focus)
    field.addEventListener('blur', this.blur)

    // What each key types unshifted on *this* keyboard, which a key event itself does not say
    const keyboard = (navigator as Navigator & { keyboard?: { getLayoutMap?: () => Promise<LayoutMap> } }).keyboard
    void keyboard?.getLayoutMap?.().then((layout) => { this.layout = layout }, () => {})
  }

  /**
   * Puts the field where the cursor is, so an input method's window opens beside what is being typed.
   * In pixels from the corner of the element the field is in, and one row high. Dirty-checked so
   * repeated frames with an unchanged cursor touch zero DOM style properties.
   */
  moveTo(x: number, y: number, height: number): void {
    const size = Math.max(1, height)
    if (x !== this.lastX) {
      this.lastX = x
      this.field.style.left = `${x}px`
    }
    if (y !== this.lastY) {
      this.lastY = y
      this.field.style.top = `${y}px`
    }
    if (size !== this.lastHeight) {
      this.lastHeight = size
      this.field.style.height = `${size}px`
      this.field.style.lineHeight = `${size}px`
    }
  }

  /** What a composition is drawn in: the terminal's own font and colours, over the cells it will replace */
  appearance(appearance: FieldAppearance): void {
    if (appearance.font !== this.lastFont) {
      this.lastFont = appearance.font
      this.field.style.font = appearance.font
    }
    if (appearance.color !== this.lastColor) {
      this.lastColor = appearance.color
      this.field.style.color = appearance.color
    }
    if (appearance.background !== this.lastBackground) {
      this.lastBackground = appearance.background
      this.field.style.background = appearance.background
    }
  }

  dispose(): void {
    this.field.removeEventListener('keydown', this.keyDown)
    this.field.removeEventListener('keyup', this.keyUp)
    this.field.removeEventListener('compositionstart', this.compositionStart)
    this.field.removeEventListener('compositionend', this.compositionEnd)
    this.field.removeEventListener('input', this.inserted)
    this.field.removeEventListener('paste', this.pasted)
    this.field.removeEventListener('drop', this.dropped)
    this.field.removeEventListener('copy', this.copied)
    this.field.removeEventListener('focus', this.focus)
    this.field.removeEventListener('blur', this.blur)
    this.reset()
    this.field.remove()
  }

  /** Clears any deferred key-text dedupe timer (e.g. on unmount or dispose). */
  clearKeyText(): void {
    this.keyText = null
    this.keyTextTimer.cancel()
  }

  private unshifted(code: string): number {
    const typed = this.layout?.get(code)
      ?? (/^Key[A-Z]$/.test(code) ? code.slice(3).toLowerCase() : /^Digit\d$/.test(code) ? code.slice(5) : US_LAYOUT[code])
    return typed?.codePointAt(0) ?? 0
  }

  /** The key as the source is told it, or `null` for one that is the input method's or the app's */
  private read(event: KeyboardEvent, action: KeyInput['action']): KeyInput | null {
    // The command key is the app's on a Mac: a program never hears it
    if (this.options.mac && event.metaKey) return null
    const unshifted = this.unshifted(event.code)
    // An option key that is alt composes nothing, the accents it would otherwise start included: option
    // and E is alt and `e`, not the beginning of an `é`
    const optionAsAlt = this.options.mac && this.options.optionIsAlt === true && event.altKey && !event.ctrlKey
    if (optionAsAlt && !this.composing && !event.isComposing) {
      const release = action === 'release'
      return { action, code: event.code, modifiers: modifiersOf(event), text: release ? '' : withShift(unshifted, event.shiftKey), unshiftedCodepoint: unshifted, composed: false }
    }
    // A key the input method is in the middle of, or one that only starts an accent
    if (this.composing || event.isComposing || event.key === 'Dead' || event.key === 'Process' || event.keyCode === 229) return null
    // Printable text typed by the key (single or multi-codepoint), excluding W3C named keys & controls
    const character = isPrintableKey(event.key)
    let modifiers = modifiersOf(event)
    let text = ''
    let composed = false
    if (character && event.getModifierState?.('AltGraph') === true) {
      // The key that reaches a keyboard's third level — `@`, `{`, `\` on most European layouts — is reported
      // by Windows as control and alt together. Those two are how the character was typed, not held with it
      modifiers &= ~(Modifier.ctrl | Modifier.alt)
      text = event.key
    } else if (this.options.mac && event.altKey && !event.ctrlKey) {
      // A Mac's option key is its third level, and the system has already typed the character by the time
      // a page hears the key. Alt stays among the modifiers: `composed` is what says it typed the character
      if (character) {
        text = event.key
        composed = event.key !== withShift(unshifted, false) && event.key !== withShift(unshifted, true)
      }
    } else if (character && !event.ctrlKey && !event.metaKey) {
      text = event.key
    }
    const release = action === 'release'
    return { action, code: event.code, modifiers, text: release ? '' : text, unshiftedCodepoint: unshifted, composed: !release && composed }
  }

  private readonly keyDown = (event: KeyboardEvent) => {
    // A host shortcut may blur, unmount or dispose the view before returning.
    const generation = this.resetGeneration
    if (this.options.intercept?.(event) || generation !== this.resetGeneration) {
      event.preventDefault()
      return
    }
    this.clearKeyText()
    // While an input method is composing, Enter (and every other key) belongs to the IME to confirm or
    // edit the composition; `read` returns `null` so `compositionend` commits the final text naturally.
    // Copy and paste where the command key is not there to ask with: control and shift together
    if (!this.options.mac && event.ctrlKey && event.shiftKey && !event.altKey) {
      if (shortcutLetter(event) === 'c') {
        event.preventDefault()
        return this.options.copy()
      }
      // The browser's own paste follows, and brings the text with it
      if (shortcutLetter(event) === 'v') return
    }
    if (this.options.mac && event.metaKey && !event.shiftKey && !event.altKey && !event.ctrlKey && shortcutLetter(event) === 'c') {
      event.preventDefault()
      return this.options.copy()
    }
    const key = this.read(event, event.repeat ? 'repeat' : 'press')
    if (!key) return
    // Sent as a key, so it must not also arrive as text typed into the field
    event.preventDefault()
    this.down.add(event.code)
    if (key.text !== '') {
      this.keyText = key.text
      this.keyTextTimer.arm(0, () => {
        this.keyText = null
      })
    }
    this.source.sendKey(key)
    // A synchronous transport can deliver a host event that resets the field during the send.
    if (generation === this.resetGeneration && !MODIFIER_KEYS.has(event.key)) this.options.typed?.()
  }

  /** A release is sent for a key whose press was: one the host kept, or the app's, never went down for the program */
  private readonly keyUp = (event: KeyboardEvent) => {
    if (!this.down.delete(event.code)) return
    const key = this.read(event, 'release') ?? {
      action: 'release' as const,
      code: event.code,
      modifiers: modifiersOf(event),
      text: '',
      unshiftedCodepoint: this.unshifted(event.code),
      composed: false,
    }
    this.source.sendKey(key)
  }

  private readonly compositionStart = () => {
    this.composing = true
    // The caret is where the composition inserts, and what lies after it is text the composition keeps
    const caret = this.field.selectionStart ?? this.field.value.length
    this.held = { start: caret, suffix: this.field.value.length - caret }
    // What is being composed is shown where it will go, in the field itself
    this.field.style.opacity = '1'
    this.field.style.width = '20em'
    this.options.compositionStarted?.()
  }

  private readonly compositionEnd = () => {
    this.composing = false
    this.field.style.opacity = '0'
    this.field.style.width = '1px'
    this.sendComposed(true)
  }

  /**
   * Routes non-typing insertions and any text carrying C0/C1 control characters (`\x00-\x1f`,
   * `\x7f-\x9f`, including `\r`, `\n`, `\x1b`, C1 CSI `\u009b`, etc.) through `options.paste` so
   * bracketed paste and `confirmPaste` can never be bypassed via raw `sendText` (`Audit-10 #12`).
   */
  private sendOrPaste(text: string, forcePaste = false): void {
    if (forcePaste || CONTROL_CHARS_RE.test(text)) {
      this.options.paste(text)
      return
    }
    const generation = this.resetGeneration
    this.source.sendText(text)
    if (generation === this.resetGeneration) this.options.typed?.()
  }

  /**
   * Sends what the composition has put in the field since it began, by position: the text between the start
   * and what follows the caret. The field is cleared only once composition has ended, since an input method
   * loses its composition when the field's value is set under it.
   */
  private sendComposed(ended = false): void {
    const { start, suffix } = this.held
    const end = Math.max(start, this.field.value.length - suffix)
    const text = this.field.value.slice(start, end)
    if (ended) {
      this.field.value = ''
      this.held = { start: 0, suffix: 0 }
    } else {
      this.held = { start: end, suffix: suffix }
    }
    if (text === '') return
    this.sendOrPaste(text)
  }

  /** Text put in the field by something other than a key or a composition: a picker, dictation, drop */
  private readonly inserted = (event: Event) => {
    if (this.composing || (event as InputEvent).isComposing) return
    const text = this.field.value
    this.field.value = ''
    // A key has already sent this text, and an input event for it is the same character arriving twice
    const sent = text === this.keyText ? '' : text
    this.clearKeyText()
    if (sent === '') return
    const inputType = (event as InputEvent).inputType ?? ''
    const forcePaste = !DIRECT_INPUT_TYPES.has(inputType)
    this.sendOrPaste(sent, forcePaste)
  }

  private readonly dropped = (event: DragEvent) => {
    event.preventDefault()
    const text = event.dataTransfer?.getData('text/plain') ?? ''
    if (text !== '') this.options.paste(text)
  }

  private readonly pasted = (event: ClipboardEvent) => {
    event.preventDefault()
    const text = event.clipboardData?.getData('text/plain') ?? ''
    if (text !== '') this.options.paste(text)
  }

  private readonly copied = (event: ClipboardEvent) => {
    event.preventDefault()
    this.options.copy()
  }

  /** Clears all transient keyboard/IME state (used on blur and unmount so remounting starts clean). */
  reset(): void {
    this.resetGeneration += 1
    this.down.clear()
    this.clearKeyText()
    if (this.composing) {
      this.composing = false
      this.field.style.opacity = '0'
      this.field.style.width = '1px'
    }
    this.field.value = ''
    this.held = { start: 0, suffix: 0 }
  }

  private readonly focus = () => this.options.focused(true)
  private readonly blur = () => {
    // Keys let go while something else has the keyboard are never heard of again
    this.reset()
    this.options.focused(false)
  }
}
