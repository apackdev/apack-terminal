// Lifecycle edges of a TerminalView: a dispose re-entered from a callback, a subscribe that throws, and
// input after dispose.
import { beforeEach, describe, expect, it } from 'vitest'
import { installFrames, runFrames } from './_frames.ts'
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
  it.each(['none', 'onCommands', 'onFound'])('refreshes a live screen after a reset notification throws (%s)', async (mode) => {
    const { client, pipe, errors } = await connected()
    const source = await client.attachSession(1)
    const failure = new Error('reset notification')
    const totals: number[] = []
    let resetting = false
    const view = new TerminalView(source, {
      theme, font: { family: 'monospace', size: 14 }, mac: true, painter: () => new RecordingPainter(),
      onCommands: () => {
        if (resetting && mode === 'onCommands') throw failure
      },
      onFound: ({ total }) => {
        totals.push(total)
        if (resetting && mode === 'onFound') throw failure
      },
    })
    try {
      const send = (msg: BrokerMsg, id = PUSH_REQ_ID) => pipe.push(source.streamId, id, msg)
      const command = {
        id: 1, command: 'echo hi', cwd: null, promptLine: 0, outputLine: 1, endLine: 2,
        startedMs: 1, finishedMs: 2, outcome: { kind: 'claimed', code: 0 },
      } as const
      const hit = (line: number) => ({ start: { line, col: 0 }, end: { line, col: 1 } })
      view.mount(document.createElement('div'))
      send({ kind: 'commandsReply', commands: [] }, pipe.lastReqId('commands'))
      send({ kind: 'frame', frame: brokerFrame(1) })
      send({ kind: 'commandsReply', commands: [command] }, pipe.lastReqId('commands'))
      const pending = view.find('hi')
      send({ kind: 'searchMatches', epoch: 1, matches: [hit(0)], truncated: false }, pipe.lastReqId('setSearch'))
      expect(await pending).toBe(1)
      expect(view.commands).toEqual([command])
      runFrames()

      // The watch update can arrive before the new screen. The view has to renew it
      // after the reset, even if a host callback failed and no further output arrives.
      const next: BrokerMsg = { kind: 'searchMatches', epoch: 2, matches: [hit(0), hit(1)], truncated: false }
      const previous = { ...command, promptLine: null, outputLine: null, endLine: null }
      const before = pipe.sent.length
      resetting = true
      send(next)
      send({ kind: 'frame', frame: { ...brokerFrame(2), epoch: 2, fullSync: true, rows: [row(0, 'hi'), row(1, 'hi')] } })
      resetting = false
      const requests = pipe.sent.slice(before)
      for (const { reqId, msg } of requests) {
        if (msg.kind === 'setSearch') send(next, reqId)
        if (msg.kind === 'commands') send({ kind: 'commandsReply', commands: [previous] }, reqId)
        if (msg.kind === 'images') send({ kind: 'imagesReply', imagesGen: 0, placements: [] }, reqId)
      }
      await settled()
      runFrames()
      expect(errors).toEqual(mode === 'none' ? [] : [failure])
      expect({
        commands: view.commands,
        matches: view.found.total,
        totals,
        images: requests.filter(({ msg }) => msg.kind === 'images').length,
      }).toEqual({ commands: [previous], matches: 2, totals: [1, 0, 2], images: 1 })
      expect(pipe.sent.flatMap(({ msg }) => msg.kind === 'frameAck' ? [msg.seq] : [])).toEqual([1, 2])
    } finally {
      view.dispose()
      client.close()
    }
  })

  it.each(['live', 'exit', 'unmount', 'dispose'])(
    'paints the committed screen after a reset callback throws while still mounted (%s)',
    async (mode) => {
      const { client, pipe, errors } = await connected()
      const source = await client.attachSession(1)
      const painter = new RecordingPainter()
      const failure = new Error('reset callback')
      let fail = false
      const view = new TerminalView(source, {
        theme, font: { family: 'monospace', size: 14 }, mac: true, painter: () => painter,
        onCommands: () => {
          if (!fail) return
          if (mode === 'unmount') view.unmount()
          if (mode === 'dispose') view.dispose()
          throw failure
        },
      })
      try {
        const send = (msg: BrokerMsg) => pipe.push(source.streamId, PUSH_REQ_ID, msg)
        view.mount(document.createElement('div'))
        send({ kind: 'frame', frame: brokerFrame(1) })
        runFrames()
        fail = true
        send({ kind: 'frame', frame: { ...brokerFrame(2), epoch: 2, fullSync: true, rows: [row(0, 'bye')] } })
        if (mode === 'exit') send({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
        await settled()
        runFrames()
        expect(errors).toEqual([failure])
        const painted = painter.scenes.map((scene) => scene.rows[0]!.glyphs.map((g) => g.text).join(''))
        expect(painted).toEqual(mode === 'live' || mode === 'exit' ? ['hi', 'bye'] : ['hi'])
        expect(pipe.sent.flatMap(({ msg }) => msg.kind === 'frameAck' ? [msg.seq] : [])).toEqual([1, 2])
      } finally {
        view.dispose()
        client.close()
      }
    },
  )

  it.each(['focus', 'frameAck'])('keeps the mount made by onEnded during a failed %s write', async (trigger) => {
    const { client, pipe, errors } = await connected()
    const source = await client.attachSession(1)
    const first = document.createElement('div')
    const second = document.createElement('div')
    const painter = new RecordingPainter()
    const ended: Array<string | undefined> = []
    const view = new TerminalView(source, {
      theme, font: { family: 'monospace', size: 14 }, mac: true, painter: () => painter,
      onEnded: (reason) => {
        ended.push(reason)
        view.mount(second)
      },
    })
    try {
      view.mount(first)
      if (trigger === 'focus') view.setFocused(true)
      pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: brokerFrame(1) })
      pipe.failWrites = true
      view.unmount()
      expect(errors).toEqual([])
      expect(view.element.parentElement).toBe(second)
      runFrames()
      expect(painter.scenes).toHaveLength(1)
      view.unmount()
      view.mount(first)
      expect(ended).toEqual(['EPIPE'])
    } finally {
      view.dispose()
      client.close()
    }
  })

  it('keeps the newer subscription if an ack during unmount causes a live remount', () => {
    const source = new FakeSource()
    const subscribe = source.subscribe.bind(source)
    let releases = 0
    source.subscribe = (sink, options) => {
      const unsubscribe = subscribe(sink, options)
      return () => {
        releases++
        unsubscribe()
      }
    }
    const second = document.createElement('div')
    const events: string[] = []
    const { view } = mountedView({
      onEvent: (event) => {
        events.push(event.kind)
        if (event.kind === 'title') view.mount(second)
      },
    }, source)
    source.ackFrame = () => source.pushEvent({ kind: 'title', title: 'move' })
    source.send(frame({ seq: 1, rows: [row(0, 'first')] }))
    view.unmount()
    source.pushEvent({ kind: 'bell' })
    expect(events).toEqual(['title', 'bell'])
    expect(view.element.parentElement).toBe(second)
    expect(source.subscribed).toBe(2)
    expect(releases).toBe(1)
    view.unmount()
    expect(releases).toBe(2)
    expect(source.sink).toBeNull()
  })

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
