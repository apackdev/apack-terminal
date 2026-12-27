// Text the broker sends in pages: whole or not at all.
import { describe, expect, it } from 'vitest'
import { BrokerError, MAX_TEXT_LENGTH, type BrokerMsg, type ClientMsg } from '../src/index.ts'
import { connected } from './_pipe.ts'

type Ask = Extract<ClientMsg, { kind: 'textOf' | 'textOfRect' | 'commandOutput' }>

/** A source whose broker answers each text request with the next of `replies`, and what it was asked. */
async function paged(...replies: BrokerMsg[]) {
  const { pipe, client } = await connected()
  const source = await client.attachSession(1)
  const asked: Ask[] = []
  pipe.answer = (streamId, reqId, msg) => {
    if (msg.kind !== 'textOf' && msg.kind !== 'textOfRect' && msg.kind !== 'commandOutput') return false
    asked.push(msg)
    const reply = replies.shift()
    if (reply) pipe.push(streamId, reqId, reply)
    return true
  }
  return { pipe, source, asked }
}

const at = (line: number, col: number) => ({ line, col })
const stale: BrokerMsg = { kind: 'error', code: 'staleEpoch', message: 'stale epoch' }

describe('a span\'s text', () => {
  const span = { start: at(2, 3), end: at(90, 7) }

  it('is every page, each asked for from where the last one ended', async () => {
    const { source, asked } = await paged(
      { kind: 'textReply', text: 'one\n', next: at(30, 0) },
      { kind: 'textReply', text: 'two, ', next: at(30, 6) },
      { kind: 'textReply', text: 'three', next: null },
    )
    expect(await source.textOf(4, span)).toBe('one\ntwo, three')
    expect(asked).toEqual([
      { kind: 'textOf', epoch: 4, span },
      { kind: 'textOf', epoch: 4, span: { start: at(30, 0), end: at(90, 7) } },
      { kind: 'textOf', epoch: 4, span: { start: at(30, 6), end: at(90, 7) } },
    ])
  })

  it('keeps the columns of a block from page to page', async () => {
    const { source, asked } = await paged(
      { kind: 'textReply', text: 'ab\n', next: at(40, 3) },
      { kind: 'textReply', text: 'cd', next: null },
    )
    expect(await source.textOfRect(4, span)).toBe('ab\ncd')
    expect(asked).toEqual([
      { kind: 'textOfRect', epoch: 4, span },
      { kind: 'textOfRect', epoch: 4, span: { start: at(40, 3), end: at(90, 7) } },
    ])
  })

  it('is an error when the screen changes between two pages', async () => {
    const { source } = await paged({ kind: 'textReply', text: 'one\n', next: at(30, 0) }, stale)
    await expect(source.textOf(4, span)).rejects.toBeInstanceOf(BrokerError)
  })

  it.each([['the same place', at(2, 3)], ['an earlier column', at(2, 2)], ['an earlier line', at(1, 9)]])('is an error when the next page starts at %s', async (_, next) => {
    const { source, asked } = await paged({ kind: 'textReply', text: '', next })
    await expect(source.textOf(4, span)).rejects.toThrow('made no progress')
    expect(asked).toHaveLength(1)
  })

  it('is an error when a block\'s next page starts on the same line', async () => {
    const { source } = await paged({ kind: 'textReply', text: '', next: at(2, 5) })
    await expect(source.textOfRect(4, span)).rejects.toThrow('made no progress')
  })

  it('is an error when the source is disposed between two pages', async () => {
    const { source, asked } = await paged({ kind: 'textReply', text: 'one', next: at(30, 0) })
    const text = source.textOf(4, span)
    source.dispose()
    await expect(text).rejects.toThrow()
    expect(asked).toHaveLength(1)
  })

  it('may be as long as the limit and no longer', async () => {
    // Replies as the broker client would hand them over, without putting 64 MiB through the wire codec
    const page = 'x'.repeat(MAX_TEXT_LENGTH / 2)
    const whole = async (...texts: string[]) => {
      const { source } = await paged()
      let line = 10
      Object.assign(Reflect.get(source, 'client'), {
        request: async () => ({ kind: 'textReply', text: texts.shift()!, next: texts.length > 0 ? at(line++, 0) : null }),
      })
      return source.textOf(4, span)
    }
    expect(await whole(page, page)).toHaveLength(MAX_TEXT_LENGTH)
    await expect(whole(page, page, 'x')).rejects.toMatchObject({ kind: 'LimitExceeded' })
  })
})

describe('a command\'s output', () => {
  it('is every page, following the cursor the broker gave', async () => {
    const next = { epoch: 4, pos: at(30, 0) }
    const later = { epoch: 4, pos: at(30, 8) }
    const { source, asked } = await paged(
      { kind: 'commandOutputReply', text: 'one\n', next },
      { kind: 'commandOutputReply', text: 'two', next: later },
      { kind: 'commandOutputReply', text: ' three', next: null },
    )
    expect(await source.commandOutput(9)).toBe('one\ntwo three')
    expect(asked).toEqual([null, next, later].map((from) => ({ kind: 'commandOutput', commandId: 9, from })))
  })

  it('is null for a command that is not known, and empty for one that printed nothing', async () => {
    const { source } = await paged(
      { kind: 'commandOutputReply', text: null, next: null },
      { kind: 'commandOutputReply', text: '', next: null },
    )
    expect(await source.commandOutput(9)).toBeNull()
    expect(await source.commandOutput(10)).toBe('')
  })

  const first: BrokerMsg = { kind: 'commandOutputReply', text: 'one', next: { epoch: 4, pos: at(30, 2) } }
  it.each<[string, BrokerMsg, string]>([
    ['the screen changes', stale, 'stale epoch'],
    ['the command is forgotten', { kind: 'commandOutputReply', text: null, next: null }, 'went away'],
    ['a page does not go on', { kind: 'commandOutputReply', text: '', next: { epoch: 4, pos: at(30, 2) } }, 'made no progress'],
    ['a page goes on in another screen', { kind: 'commandOutputReply', text: '', next: { epoch: 5, pos: at(31, 0) } }, 'made no progress'],
  ])('is an error when %s between two pages', async (_, second, reason) => {
    const { source } = await paged(first, second)
    await expect(source.commandOutput(9)).rejects.toThrow(reason)
  })
})
