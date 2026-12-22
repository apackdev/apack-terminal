// Lifecycle edges of a TerminalView: a dispose re-entered from a callback, a subscribe that throws, and
// input after dispose.
import { beforeEach, describe, expect, it } from 'vitest'
import { installFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { RecordingPainter, mountedView, settled, theme } from './_view.ts'
import { PUSH_REQ_ID, TerminalView, type BrokerMsg } from '../src/index.ts'
import { connected, frame as brokerFrame } from './_pipe.ts'

beforeEach(() => installFrames())

class CountingPainter extends RecordingPainter {
  disposed = 0
  override dispose(): void { this.disposed += 1 }
}

describe('TerminalView lifecycle edges', () => {
  for (const end of ['exited', 'streamClosed'] as const) {
    it.each(['remount', 'detach', 'throw', 'dispose'])(
      `delivers ${end} once when the final onFound callback does %s, unless disposed`,
      async (mode) => {
        const { client, pipe, errors } = await connected()
        const source = await client.attachSession(1)
        const host = document.createElement('div')
        const ended: Array<[string | undefined, number]> = []
        const totals: number[] = []
        const failure = new Error('final search callback')
        const view = new TerminalView(source, {
          theme, font: { family: 'monospace', size: 14 }, mac: true, painter: () => new RecordingPainter(),
          onFound: ({ total }) => {
            totals.push(total)
            if (total !== 2) return
            if (mode === 'throw') throw failure
            if (mode === 'dispose') return view.dispose()
            view.unmount()
            if (mode === 'remount') view.mount(host)
          },
          onEnded: (reason) => {
            ended.push([reason, view.found.total])
            if (ended.length === 1) {
              view.unmount()
              view.mount(host)
            }
          },
        })
        try {
          const send = (msg: BrokerMsg) => pipe.push(source.streamId, PUSH_REQ_ID, msg)
          view.mount(host)
          send({ kind: 'frame', frame: brokerFrame(1) })
          const pending = view.find('hi')
          const hit = (line: number) => ({ start: { line, col: 0 }, end: { line, col: 1 } })
          pipe.push(source.streamId, pipe.lastReqId('setSearch'), {
            kind: 'searchMatches', epoch: 1, matches: [hit(0)], truncated: false,
          })
          expect(await pending).toBe(1)
          send({ kind: 'frame', frame: { ...brokerFrame(2), epoch: 2, fullSync: true } })
          send({ kind: 'searchMatches', epoch: 2, matches: [hit(0), hit(1)], truncated: false })
          send(end === 'exited'
            ? { kind: 'exited', exitCode: 7, signal: null, survivors: [] }
            : { kind: 'streamClosed', reason: 'disconnected' })
          if (mode === 'detach') {
            expect(ended).toEqual([])
            await settled()
            view.mount(host)
          }
          await settled()
          if (mode !== 'dispose') {
            view.unmount()
            view.mount(host)
          }
          expect(totals).toEqual([1, 0, 2])
          expect(errors).toEqual(mode === 'throw' ? [failure] : [])
          expect(ended).toEqual(mode === 'dispose' ? [] : [[end === 'exited' ? 'exited (7)' : 'disconnected', 2]])
        } finally {
          view.dispose()
          client.close()
        }
      },
    )
  }

  it('disposes once when a callback fired during dispose calls dispose again, and fires no events meanwhile', () => {
    const source = new FakeSource()
    const painter = new CountingPainter()
    let view!: ReturnType<typeof mountedView>['view']
    const ended: Array<string | undefined> = []
    // A synchronous broker answers the FrameAck sent while pausing with the session's exit.
    source.ackFrame = (seq) => {
      source.acknowledged.push(seq)
      source.pushEvent({ kind: 'exited', exitCode: 0, signal: null })
    }
    ;({ view } = mountedView({
      painter: () => painter,
      onEnded: (reason) => {
        ended.push(reason)
        view.dispose()
      },
    }, source))
    source.send(frame({ seq: 1, rows: [row(0, 'x')] }))

    view.dispose()

    expect(painter.disposed).toBe(1)
    expect(ended).toEqual([])
    expect(source.acknowledged).toEqual([1])
  })

  it('disposes once when the source re-enters dispose from a call dispose makes', () => {
    const source = new FakeSource()
    const painter = new CountingPainter()
    const { view } = mountedView({ painter: () => painter }, source)
    source.send(frame({ seq: 1, rows: [row(0, 'x')] }))
    view.setFocused(true)
    source.sendFocus = (focused) => {
      source.focus_.push(focused)
      view.dispose()
    }

    view.dispose()

    expect(painter.disposed).toBe(1)
    expect(source.focus_.at(-1)).toBe(false)
  })

  it('does not dispose twice when onEnded disposes during an unmount', () => {
    const source = new FakeSource()
    const painter = new CountingPainter()
    let view!: ReturnType<typeof mountedView>['view']
    source.ackFrame = (seq) => {
      source.acknowledged.push(seq)
      source.pushEvent({ kind: 'exited', exitCode: 0, signal: null })
    }
    ;({ view } = mountedView({ painter: () => painter, onEnded: () => view.dispose() }, source))
    source.send(frame({ seq: 1, rows: [row(0, 'x')] }))

    view.unmount()
    view.dispose()

    expect(painter.disposed).toBe(1)
    expect(view.element.isConnected).toBe(false)
  })

  it('leaves a view unmounted, not listening, when subscribing throws, so the host can mount it again', () => {
    const source = new FakeSource()
    const subscribe = source.subscribe.bind(source)
    let fail = false
    source.subscribe = ((sink, options) => {
      if (fail) throw new Error('subscribe failed')
      return subscribe(sink, options)
    }) as typeof source.subscribe
    const { view, host } = mountedView({}, source)
    view.unmount()

    fail = true
    expect(() => view.mount(host)).toThrow('subscribe failed')
    expect(view.element.isConnected).toBe(false)

    fail = false
    view.mount(host)
    expect(source.subscribed).toBe(2)
    expect(source.sink).not.toBeNull()
    expect(view.element.parentElement).toBe(host)
    source.send(frame({ seq: 1, rows: [row(0, 'x')] }))
    expect(view.store.row(0)).toBeDefined()
  })

  it('sends no input after dispose', () => {
    const { view, source } = mountedView()
    view.dispose()
    view.typeText('rm -rf x\n')
    view.clear()
    expect(source.texts).toEqual([])
    expect(source.keys).toEqual([])
  })
})
