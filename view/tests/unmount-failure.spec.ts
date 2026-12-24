// What unmounting holds to when a call it makes on the way out throws: the view still stops listening,
// gives up focus and leaves the page, so mounting it again subscribes afresh. The error is not swallowed.
import { beforeEach, describe, expect, it } from 'vitest'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView } from './_view.ts'

beforeEach(() => installFrames())

describe('unmount, when a call on the way out throws', () => {
  it('still unsubscribes when acknowledging the last frame throws, and mounts again', () => {
    const source = new FakeSource()
    const { view, host, painted } = mountedView({}, source)
    // Taken and not yet painted: unmounting owes the broker its ack
    source.send(frame({ seq: 1, size: { cols: 20, rows: 2 }, rows: [row(0, 'hello')] }))
    source.ackFrame = () => {
      throw new Error('ack failed')
    }
    expect(() => view.unmount()).toThrow('ack failed')
    expect(source.sink).toBeNull()
    expect(view.element.isConnected).toBe(false)

    source.ackFrame = (seq) => {
      source.acknowledged.push(seq)
    }
    const before = source.subscribed
    view.mount(host)
    expect(source.subscribed).toBe(before + 1)
    source.send(frame({ seq: 2, size: { cols: 20, rows: 2 }, rows: [row(0, 'again')] }))
    expect(JSON.stringify(painted().rows[0])).toContain('again')
  })

  it('still stops listening and leaves the page when releasing a reported button throws', () => {
    const source = new FakeSource()
    const { view, host, painted, point, field } = mountedView({}, source)
    const mouse = { altScreen: false, mouse: true, reverseVideo: false, bracketedPaste: false }
    source.send(frame({ seq: 1, size: { cols: 20, rows: 2 }, modes: mouse, rows: [row(0, 'mouse app')] }))
    painted()
    field.focus()
    view.setFocused(true)
    point('pointerdown', 3, 1, { button: 0, at: 2000 })
    expect(source.pointers.map((p) => p.action)).toEqual(['press'])
    source.sendPointer = () => {
      throw new Error('send failed')
    }
    expect(() => view.unmount()).toThrow('send failed')
    expect(source.sink).toBeNull()
    expect(source.focus_.at(-1)).toBe(false)
    expect(view.element.isConnected).toBe(false)

    const before = source.subscribed
    view.mount(host)
    expect(source.subscribed).toBe(before + 1)
  })

  it('still cancels its pending paint when unsubscribing throws', () => {
    const source = new FakeSource()
    const subscribe = source.subscribe.bind(source)
    source.subscribe = (sink, options) => {
      const unsub = subscribe(sink, options)
      return () => {
        unsub()
        throw new Error('unsubscribe failed')
      }
    }
    const { view, painter } = mountedView({}, source)
    source.send(frame({ seq: 1, size: { cols: 20, rows: 2 }, rows: [row(0, 'hello')] }))
    const painted = painter.scenes.length
    expect(() => view.unmount()).toThrow('unsubscribe failed')
    runFrames()
    expect(painter.scenes.length).toBe(painted)
    expect(view.element.isConnected).toBe(false)
  })

  it('still unsubscribes and leaves the page when sendFocus(false) throws during unmount', () => {
    const source = new FakeSource()
    const { view, host } = mountedView({}, source)
    view.setFocused(true)
    source.sendFocus = () => {
      throw new Error('focus failed')
    }
    expect(() => view.unmount()).toThrow('focus failed')
    expect(source.sink).toBeNull()
    expect(view.element.isConnected).toBe(false)

    source.sendFocus = (focused) => {
      source.focus_.push(focused)
    }
    const before = source.subscribed
    view.mount(host)
    expect(source.subscribed).toBe(before + 1)
  })

  it('ignores synchronous frames, events, and search pushes delivered during dispose() before listening turns false', () => {
    const source = new FakeSource()
    let onEventCalls = 0
    let onFoundCalls = 0
    let commandFetches = 0
    const origCommands = source.commands.bind(source)
    source.commands = () => {
      commandFetches += 1
      return origCommands()
    }
    const { view } = mountedView(
      {
        onEvent: () => { onEventCalls += 1 },
        onFound: () => { onFoundCalls += 1 },
      },
      source,
    )
    source.send(frame({ seq: 1, epoch: 1, size: { cols: 20, rows: 2 }, rows: [row(0, 'hello')] }))
    void view.find('hello')
    const fetchesBeforeDispose = commandFetches
    const foundBeforeDispose = onFoundCalls
    // During dispose() -> unmount() -> pause() -> flushAck(), ackFrame synchronously feeds an
    // epoch-resetting frame, an event, and search pushes while `this.listening` is still true.
    source.ackFrame = () => {
      source.send(frame({ seq: 2, epoch: 2, size: { cols: 20, rows: 2 }, rows: [row(0, 'late')] }))
      source.pushEvent({ kind: 'title', title: 'late' })
      source.sink?.onSearchMatches?.({
        epoch: 1,
        matches: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 4 } }],
        truncated: false,
      })
      source.sink?.onSearchDelta?.({
        epoch: 1,
        fromLine: 0,
        toLine: 1,
        added: [{ start: { line: 0, col: 0 }, end: { line: 0, col: 4 } }],
        truncated: false,
      })
    }
    view.dispose()
    expect(onEventCalls).toBe(0)
    expect(commandFetches).toBe(fetchesBeforeDispose)
    expect(onFoundCalls).toBe(foundBeforeDispose)
    expect(view.element.textContent).not.toContain('late')
  })
})
