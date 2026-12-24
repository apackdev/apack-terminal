import { beforeEach, describe, expect, it, onTestFinished } from 'vitest'
import { encodeBrokerFrame, PUSH_REQ_ID, TerminalView, type BrokerMsg, type CommandRecord } from '../src/index.ts'
import { MAX_COMMANDS } from '../src/wire/constants.ts'
import { installFrames } from './_frames.ts'
import { connected, frame } from './_pipe.ts'
import { RecordingPainter, settled, theme } from './_view.ts'

beforeEach(() => installFrames())

const finished: CommandRecord = {
  id: 1, command: 'echo hi', cwd: null, promptLine: 0, outputLine: 1, endLine: 2,
  startedMs: 1, finishedMs: 2, outcome: { kind: 'claimed', code: 0 },
}
const running: CommandRecord = { ...finished, endLine: null, finishedMs: null, outcome: { kind: 'running' } }
const previousScreen = { ...finished, promptLine: null, outputLine: null, endLine: null }
const exit = { kind: 'exited', exitCode: 0, signal: null, survivors: [] } as const

// Commands requests remain unanswered unless the test explicitly delivers the snapshot.
async function attached(onCommands?: (view: TerminalView, host: HTMLElement) => void) {
  const { pipe, client, errors } = await connected()
  const source = await client.attachSession(1)
  const host = document.createElement('div')
  document.body.appendChild(host)
  const events: string[] = []
  const changes: CommandRecord[][] = []
  const ended: CommandRecord[][] = []
  const view = new TerminalView(source, {
    font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(), mac: true,
    onEvent: (e) => events.push(e.kind),
    onCommands: (commands) => {
      changes.push([...commands])
      onCommands?.(view, host)
    },
    onEnded: () => ended.push([...view.commands]),
  })
  onTestFinished(() => {
    view.dispose()
    host.remove()
    client.close()
    expect(errors).toEqual([])
  })
  const push = (msg: BrokerMsg) => pipe.push(source.streamId, PUSH_REQ_ID, msg)
  const screen = (seq: number, epoch: number) => push({ kind: 'frame', frame: { ...frame(seq), epoch, fullSync: true } })
  const reply = (commands: readonly CommandRecord[], reqId = pipe.lastReqId('commands')) =>
    pipe.push(source.streamId, reqId, { kind: 'commandsReply', commands })
  return { view, host, pipe, source, errors, events, changes, ended, push, screen, reply }
}

describe('wire-ordered command history', () => {
  it('reports listener errors on the first reply while another reader is waiting', async () => {
    const failure = new Error('listener')
    const { view, host, pipe, source, errors, screen, reply, push } = await attached((v) => {
      if (v.commands[0]?.outcome.kind === 'running') throw failure
    })
    view.mount(host)
    reply([])
    screen(1, 1)
    const first = pipe.lastReqId('commands')
    const reader = source.commands()
    reply([running], first)
    await settled()
    const reported = errors.shift()
    push({ kind: 'commandFinished', record: finished })
    reply([finished])
    expect(await reader).toEqual([finished])
    expect(reported).toBe(failure)
    expect(view.commands).toEqual([finished])
  })

  it('does not merge evicted events back into a snapshot between replies', async () => {
    const { view, host, pipe, source, screen, reply, push } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    const first = pipe.lastReqId('commands')
    const reader = source.commands()
    push({ kind: 'commandFinished', record: finished })
    const ring = Array.from({ length: MAX_COMMANDS }, (_, i) => ({ ...finished, id: i + 2 }))
    reply(ring, first)
    const immediate = view.commands.map((c) => c.id)
    await settled()
    const between = view.commands.map((c) => c.id)
    reply([])
    expect(await reader).toEqual([])
    expect(between).toEqual(ring.map((c) => c.id))
    expect(immediate).toEqual(between)
    expect(view.commands).toEqual([])
  })

  it.each(['reader', 'view', 'throwing listener'])('ignores an older continuation after a snapshot (%s)', async (mode) => {
    const failure = new Error('listener')
    const { view, host, pipe, source, reply, screen, errors } = await attached((v) => {
      if (mode === 'throwing listener' && v.commands[0]?.outcome.kind === 'running') throw failure
    })
    view.mount(host)
    reply([])
    screen(1, 1)
    const first = pipe.lastReqId('commands')
    const peer = mode === 'view' ? new TerminalView(source, {
      font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(),
    }) : null
    peer?.mount(host)
    onTestFinished(() => peer?.dispose())
    const reader = mode === 'reader' ? source.commands() : null
    const encode = (id: number, message: BrokerMsg) => encodeBrokerFrame(source.streamId, id, message)
    const frames = [
      encode(first, { kind: 'commandsReply', commands: [running] }),
      encode(PUSH_REQ_ID, { kind: 'commandFinished', record: finished }),
    ]
    if (reader || peer) frames.push(encode(pipe.lastReqId('commands'), { kind: 'commandsReply', commands: [finished] }))
    pipe.raw(Buffer.concat(frames))
    await settled()
    if (reader) expect(await reader).toEqual([finished])
    if (peer) expect(peer.commands).toEqual([finished])
    if (mode === 'throwing listener') expect(errors.shift()).toBe(failure)
    expect(view.commands).toEqual([finished])
  })
})

describe('final command history', () => {
  it.each(['rate limit', 'switch', 'crossing', 'empty'])('installs the exit snapshot before onEnded (%s)', async (mode) => {
    const { view, host, push, screen, reply, ended } = await attached()
    view.mount(host)
    screen(1, 1)
    push({ kind: 'commandStarted', record: running })
    if (mode !== 'rate limit') {
      push({ kind: 'commandFinished', record: finished })
      screen(2, 2)
    }
    const expected = mode === 'empty' ? [] : [mode === 'crossing' ? { ...previousScreen, endLine: 1 } : finished]
    reply(expected, PUSH_REQ_ID)
    reply([running], 999) // stray RPC, never a final snapshot
    push(exit)
    await settled()
    expect(ended).toEqual([expected])
    expect(view.commands).toEqual(expected)
  })

  it('tracks the attachment epoch before attachSession resolves', async () => {
    const { pipe, client } = await connected()
    onTestFinished(() => client.close())
    const pending = client.attachSession(1)
    const attach = pipe.sent.at(-1)!.msg
    if (attach.kind !== 'attach') throw new Error('missing attach request')
    pipe.push(attach.streamId, PUSH_REQ_ID, { kind: 'commandFinished', record: finished })
    pipe.push(attach.streamId, PUSH_REQ_ID, { kind: 'frame', frame: { ...frame(1), epoch: 2 } })
    pipe.push(attach.streamId, PUSH_REQ_ID, exit)
    const source = await pending
    expect(source.finalCommands()).toEqual([previousScreen])
  })

  it.each([1, 2])('updates a running command missed while unmounted, without replaying events (epoch %i)', async (epoch) => {
    const { view, host, events, changes, ended, push, screen } = await attached()
    view.mount(host)
    screen(1, 1)
    push({ kind: 'commandStarted', record: running })
    view.unmount()
    push({ kind: 'commandFinished', record: finished })
    push({ kind: 'bell' })
    screen(2, epoch)
    push(exit)
    view.mount(host)
    const expected = epoch === 1 ? finished : previousScreen
    expect(ended).toEqual([[expected]])
    expect(view.commands).toEqual([expected])
    expect(view.commandAt(0)).toEqual(epoch === 1 ? finished : null)
    expect(changes.filter((rows) => rows[0]?.finishedMs === 2)).toEqual([[expected]])
    expect(events).toEqual(['commandStarted', 'exited'])
  })

  it.each(['early', 'late'])('keeps completed commands across the last screen switch (%s mount)', async (mount) => {
    const { view, host, ended, push, screen } = await attached()
    if (mount === 'early') view.mount(host)
    screen(1, 1)
    push({ kind: 'commandFinished', record: finished })
    screen(2, 2)
    const second = { ...finished, id: 2 }
    push({ kind: 'commandFinished', record: second })
    push(exit)
    if (mount === 'late') view.mount(host)
    expect(ended).toEqual([[previousScreen, second]])
    expect(view.commands).toEqual([previousScreen, second])
    expect(view.commandAt(0)).toEqual(second)
  })

  it.each([true, false])('keeps only coordinates from the new screen when a finish is overtaken (%s)', async (overtaken) => {
    const { view, host, ended, push, screen } = await attached()
    view.mount(host)
    screen(1, 1)
    push({ kind: 'commandStarted', record: running })
    screen(2, 2)
    // A genuine finish on the new screen has only an end line. A delayed one
    // still names the old prompt and output, so even its end line is stale.
    const current = { ...previousScreen, endLine: 5 }
    push({ kind: 'commandFinished', record: overtaken ? finished : current })
    const expected = overtaken ? previousScreen : current
    expect(view.commands).toEqual([expected])
    screen(3, 2)
    push(exit)
    expect(ended).toEqual([[expected]])
    expect(view.commands).toEqual([expected])
  })

  it('publishes the final commands once if onCommands immediately remounts the view', async () => {
    let remounts = 0
    const { view, host, ended, push, changes } = await attached((current, element) => {
      if (current.commands[0]?.finishedMs !== 2 || remounts > 0) return
      remounts++
      current.unmount()
      current.mount(element)
    })
    view.mount(host)
    push({ kind: 'commandStarted', record: running })
    view.unmount()
    push({ kind: 'commandFinished', record: finished })
    push(exit)
    view.mount(host)
    expect(remounts).toBe(1)
    expect(changes).toEqual([[running], [finished]])
    expect(ended).toEqual([[finished]])
  })

  it('lets the first snapshot replace buffered pushes before a late mount', async () => {
    const { view, host, source, ended, push, screen, reply } = await attached()
    screen(1, 1)
    push({ kind: 'commandStarted', record: running })
    const pending = source.commands()
    const second = { ...finished, id: 2 }
    reply([second])
    const third = { ...finished, id: 3 }
    push({ kind: 'commandFinished', record: third })
    push(exit)
    view.mount(host)
    await pending
    expect(ended).toEqual([[second, third]])
    expect(view.commands).toEqual([second, third])
  })

  it('clears coordinates when a higher-priority screen change overtakes a history reply', async () => {
    const { view, host, pipe, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    const prior = pipe.lastReqId('commands')
    screen(2, 2)
    reply([finished], prior)
    push(exit)
    expect(ended).toEqual([[previousScreen]])
    expect(view.commandAt(0)).toBeNull()
  })

  it('uses a reply received while detached, followed by newer pushes', async () => {
    const { view, host, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    push({ kind: 'commandStarted', record: running })
    view.unmount()
    const second = { ...finished, id: 2 }
    reply([second])
    const third = { ...finished, id: 3 }
    push({ kind: 'commandFinished', record: third })
    push(exit)
    view.mount(host)
    await settled()
    expect(ended).toEqual([[second, third]])
    expect(view.commands).toEqual([second, third])
  })

  it('respects an authoritative empty history even if a later request cannot be answered', async () => {
    const { view, host, pipe, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    push({ kind: 'commandFinished', record: finished })
    const prior = pipe.lastReqId('commands')
    view.unmount()
    view.mount(host)
    expect(pipe.lastReqId('commands')).not.toBe(prior)
    reply([], prior)
    push(exit)
    await settled()
    expect(ended).toEqual([[]])
    expect(view.commands).toEqual([])
  })

  it('never lets a reply promise undo newer pushes or repeat notifications after exit', async () => {
    const { view, host, changes, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    reply([running])
    push({ kind: 'commandFinished', record: finished })
    push(exit)
    await settled()
    expect(ended).toEqual([[finished]])
    expect(view.commands).toEqual([finished])
    expect(changes.filter((rows) => rows.length > 0)).toEqual([[running], [finished]])
  })

  it('does not restore pre-seek history on a playback stream close', async () => {
    const { view, host, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    reply([finished])
    expect(view.commands).toEqual([finished])
    screen(2, 2)
    push({ kind: 'streamClosed', reason: 'session closed' })
    await settled()
    expect(ended).toEqual([[]])
    expect(view.commands).toEqual([])
  })

  it('ignores a pre-seek reply after the current request is refused on a closing replay', async () => {
    const { view, host, source, pipe, ended, push, screen, reply } = await attached()
    view.mount(host)
    reply([])
    screen(1, 1)
    const prior = pipe.lastReqId('commands')
    screen(2, 2)
    pipe.push(source.streamId, pipe.lastReqId('commands'), { kind: 'error', code: 'noSuchStream', message: 'retired' })
    reply([finished], prior)
    push({ kind: 'streamClosed', reason: 'session closed' })
    await settled()
    expect(ended).toEqual([[]])
    expect(view.commands).toEqual([])
  })

  it('retains only the last bounded ring of commands across an unmount', async () => {
    const { view, host, events, push } = await attached()
    view.mount(host)
    view.unmount()
    for (let id = 1; id <= MAX_COMMANDS + 2; id++) {
      push({ kind: 'commandFinished', record: { ...finished, id } })
    }
    push(exit)
    view.mount(host)
    expect(view.commands.map((c) => c.id)).toEqual(Array.from({ length: MAX_COMMANDS }, (_, i) => i + 3))
    expect(events).toEqual(['exited'])
  })
})
