// What one attached session reports: its recording, its end, its command history and its images.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { webcrypto } from 'node:crypto'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  BULK_CHUNK_BYTES, DEFAULT_WORD_DELIMITERS, PUSH_REQ_ID, TerminalView, sha256,
  type CommandRecord, type SessionEvent,
} from '../src/index.ts'
import { installFrames } from './_frames.ts'
import { connected, frame } from './_pipe.ts'
import { RecordingPainter, theme } from './_view.ts'

const quiet = { onFrame: () => {}, onSearchMatches: () => {}, onSearchDelta: () => {} }

async function attached() {
  const { pipe, client } = await connected()
  return { pipe, source: await client.attachSession(1) }
}

describe('the recording of a session', () => {
  it('is unknown until the broker says, then whatever it said last, with an event each time', async () => {
    const { pipe, source } = await attached()
    const events: SessionEvent[] = []
    expect(source.recording).toBeUndefined()
    source.subscribe({ ...quiet, onEvent: (event) => events.push(event) })
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'recording', state: 'failed' })
    expect(source.recording).toBe('failed')
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'recording', state: 'active' })
    expect(source.recording).toBe('active')
    expect(events).toEqual([{ kind: 'recording', state: 'failed' }, { kind: 'recording', state: 'active' }])
  })

  it('reaches the first subscriber when it changed before there was one', async () => {
    const { pipe, source } = await attached()
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'recording', state: 'failed' })
    expect(source.recording).toBe('failed')
    const events: SessionEvent[] = []
    source.subscribe({ ...quiet, onEvent: (event) => events.push(event) })
    expect(events).toEqual([{ kind: 'recording', state: 'failed' }])
  })
})

it('an exit names the processes still running', async () => {
  const { pipe, source } = await attached()
  const survivors: number[] = []
  source.subscribe({ ...quiet, onEvent: (event) => { if (event.kind === 'exited') survivors.push(...event.survivors) } })
  pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'exited', exitCode: null, signal: 'SIGHUP', survivors: [41, 42] })
  expect(survivors).toEqual([41, 42])
})

it('the default word delimiters are the broker\'s', () => {
  const lib = readFileSync(join(import.meta.dirname, '../../crates/apack-core/src/lib.rs'), 'utf8')
  const literal = /DEFAULT_WORD_DELIMITERS: &str = (".*");/.exec(lib)![1]!
  // The Rust literal differs from a JSON one only in what it need not escape
  expect(DEFAULT_WORD_DELIMITERS).toBe(JSON.parse(literal.replaceAll("\\'", "'")))
})

describe('what a program says of the clipboard and its directory', () => {
  const said: SessionEvent[] = [
    { kind: 'clipboard', selection: 'c', data: 'text' },
    { kind: 'clipboard', selection: 'c', data: '' },
    { kind: 'cwdChanged', cwd: '/tmp' },
    { kind: 'cwdChanged', cwd: 'file://elsewhere/tmp' },
    { kind: 'cwdChanged', cwd: '' },
  ]

  it.each(['before', 'after'])('reaches the host of a view as it came, sent %s it is mounted', async (when) => {
    installFrames()
    const { pipe, source } = await attached()
    const events: SessionEvent[] = []
    const view = new TerminalView(source, {
      font: { family: 'monospace', size: 14 }, theme, painter: () => new RecordingPainter(),
      onEvent: (event) => events.push(event),
    })
    const send = () => { for (const event of said) pipe.push(source.streamId, PUSH_REQ_ID, event) }
    if (when === 'before') send()
    view.mount(document.createElement('div'))
    if (when === 'after') send()
    expect(events).toEqual(said)
    view.dispose()
  })
})

describe('the command history', () => {
  const record: CommandRecord = {
    id: 1, command: 'ls', cwd: '/tmp', startedMs: 1, finishedMs: 2, outcome: { kind: 'exited', code: 0 },
    promptLine: 3, outputLine: 4, endLine: 5,
  }
  const unplaced = { ...record, promptLine: null, outputLine: null, endLine: null }
  const newScreen = { ...frame(2), epoch: 2, fullSync: true }

  it('keeps its lines while the screen they count on is the current one', async () => {
    const { pipe, source } = await attached()
    source.subscribe(quiet)
    const commands = source.commands()
    pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: frame(1) })
    pipe.push(source.streamId, pipe.lastReqId('commands'), { kind: 'commandsReply', commands: [record] })
    expect(await commands).toEqual([record])
  })

  it.each(['before', 'after'])('has none when the screen changed just %s the reply', async (when) => {
    const { pipe, source } = await attached()
    source.subscribe(quiet)
    const commands = source.commands()
    const change = () => pipe.push(source.streamId, PUSH_REQ_ID, { kind: 'frame', frame: newScreen })
    if (when === 'before') change()
    pipe.push(source.streamId, pipe.lastReqId('commands'), { kind: 'commandsReply', commands: [record] })
    if (when === 'after') change()
    expect(await commands).toEqual([unplaced])
  })
})

describe('an image', () => {
  afterEach(() => { vi.unstubAllGlobals() })

  const bytes = Uint8Array.from({ length: BULK_CHUNK_BYTES + 10 }, (_, i) => i % 251)

  /** A source whose broker sends `image` for whatever blob it is asked for. */
  async function sending(image: Uint8Array) {
    const { pipe, source } = await attached()
    pipe.answer = (streamId, reqId, msg) => {
      if (msg.kind !== 'getImageBlob') return false
      pipe.push(streamId, reqId, {
        kind: 'imageBlobChunk', blob: msg.blob, encoding: 'png', totalBytes: image.length, offset: msg.offset,
        data: image.slice(msg.offset, msg.offset + msg.maxBytes),
      })
      return true
    }
    return source
  }

  it.each([['nothing', 0], ['one chunk', 100], ['several chunks', bytes.length]])('of %s is checked against its hash by WebCrypto, off the page\'s thread', async (_, length) => {
    const digest = vi.fn((name: string, data: Uint8Array<ArrayBuffer>) => webcrypto.subtle.digest(name, data))
    const image = bytes.slice(0, length)
    const source = await sending(image)
    vi.stubGlobal('crypto', { subtle: { digest } })
    expect((await source.getImageBlob(sha256(image))).bytes).toEqual(image)
    expect(digest).toHaveBeenCalledTimes(1)
    await expect(source.getImageBlob(sha256(new Uint8Array([1])))).rejects.toThrow('SHA-256 mismatch')
  })

  it.each([['no crypto', undefined], ['an insecure page', { getRandomValues: () => {} }]])('is checked here with %s', async (_, crypto) => {
    const source = await sending(bytes)
    vi.stubGlobal('crypto', crypto)
    expect((await source.getImageBlob(sha256(bytes))).bytes).toEqual(bytes)
    await expect(source.getImageBlob(sha256(new Uint8Array([1])))).rejects.toThrow('SHA-256 mismatch')
  })
})
