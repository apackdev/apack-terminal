// How a connection and an attachment start when the broker refuses, says nothing or says nonsense.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import {
  BrokerError, CONTROL_STREAM_ID, DisconnectedError, MsgType, PROTOCOL_VERSION, PUSH_REQ_ID, TerminalClient,
  encodeFrame,
} from '../src/index.ts'
import { Pipe, connected } from './_pipe.ts'

describe('the handshake', () => {
  it.each([['the request', 1], ['nothing', PUSH_REQ_ID]])('rejects with the broker\'s own reason when its error answers %s', async (_, reqId) => {
    const pipe = new Pipe()
    pipe.answer = (streamId, _reqId, msg) => {
      if (msg.kind === 'hello') pipe.push(streamId, reqId, { kind: 'error', code: 'malformed', message: 'malformed wire frame' })
      return true
    }
    const failure = await TerminalClient.connect(pipe.stream).catch((err: unknown) => err)
    expect(failure).toBeInstanceOf(BrokerError)
    expect(failure).toMatchObject({ code: 'malformed', message: 'malformed: malformed wire frame' })
    expect(pipe.closed).toBe(true)
  })

  it('does not take a reply on another stream, or one that answers nothing, for the broker\'s', async () => {
    const helloOk = {
      kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, serverNonce: new Uint8Array(32),
      authRequired: false, capabilities: 0, wordDelimiters: ' ',
    } as const
    for (const [streamId, reqId, msg] of [
      [5, 1, { kind: 'error', code: 'malformed', message: 'not for the connection' }],
      [CONTROL_STREAM_ID, PUSH_REQ_ID, helloOk],
    ] as const) {
      const pipe = new Pipe()
      pipe.answer = () => {
        pipe.push(streamId, reqId, msg)
        return true
      }
      await expect(TerminalClient.connect(pipe.stream)).rejects.toThrow('unexpected handshake header')
    }
  })

  it('keeps the word delimiters the broker reports, none included', async () => {
    const pipe = new Pipe()
    pipe.answer = (streamId, reqId, msg) => {
      if (msg.kind !== 'hello') return false
      pipe.push(streamId, reqId, {
        kind: 'helloOk', protocolVersion: PROTOCOL_VERSION, serverNonce: new Uint8Array(32),
        authRequired: false, capabilities: 0, wordDelimiters: '',
      })
      return true
    }
    expect((await TerminalClient.connect(pipe.stream)).wordDelimiters).toBe('')
  })

  describe('with a broker that never answers', () => {
    beforeEach(() => { vi.useFakeTimers() })
    afterEach(() => { vi.useRealTimers() })

    it.each([[undefined, 10_000], [250, 250]])('with a limit of %s gives up after %i ms and closes the transport', async (handshakeTimeoutMs, after) => {
      const pipe = new Pipe()
      pipe.answer = () => true
      const failed = vi.fn()
      void TerminalClient.connect(pipe.stream, { handshakeTimeoutMs }).catch(failed)
      await vi.advanceTimersByTimeAsync(after - 1)
      expect(failed).not.toHaveBeenCalled()
      expect(pipe.closed).toBe(false)
      await vi.advanceTimersByTimeAsync(1)
      expect(failed).toHaveBeenCalledWith(expect.any(DisconnectedError))
      expect(failed.mock.calls[0]![0]).toMatchObject({ message: `broker did not complete the handshake within ${after} ms` })
      expect(pipe.closed).toBe(true)
      expect(vi.getTimerCount()).toBe(0)
    })

    it('waits for as long as it is told to, however long that is', async () => {
      const pipe = new Pipe()
      pipe.answer = () => true
      const failed = vi.fn()
      void TerminalClient.connect(pipe.stream, { handshakeTimeoutMs: Infinity }).catch(failed)
      expect(vi.getTimerCount()).toBe(1)
      await vi.advanceTimersByTimeAsync(24 * 60 * 60 * 1_000)
      expect(failed).not.toHaveBeenCalled()
      expect(pipe.closed).toBe(false)
    })

    it('leaves no timer behind a handshake that completed or failed', async () => {
      const { client } = await connected()
      expect(vi.getTimerCount()).toBe(0)
      await vi.advanceTimersByTimeAsync(60_000)
      expect(client.isClosed).toBe(false)
      const pipe = new Pipe()
      pipe.failWrites = true
      await expect(TerminalClient.connect(pipe.stream)).rejects.toThrow('EPIPE')
      expect(vi.getTimerCount()).toBe(0)
    })
  })
})

describe('attaching', () => {
  it('detaches the stream when the reply does not decode, because the broker did attach it', async () => {
    const { pipe, client } = await connected()
    pipe.answer = (streamId, reqId, msg) => {
      if (msg.kind !== 'attach') return false
      pipe.raw(encodeFrame(streamId, MsgType.ATTACHED, reqId, new Uint8Array([0xff])))
      return true
    }
    await expect(client.attachSession(7)).rejects.toThrow()
    const attach = pipe.sent.flatMap(({ msg }) => (msg.kind === 'attach' ? [msg.streamId] : []))
    const detach = pipe.sent.flatMap(({ msg }) => (msg.kind === 'detach' ? [msg.streamId] : []))
    expect(attach).toHaveLength(1)
    expect(detach).toEqual(attach)
    expect(client.isClosed).toBe(false)
  })

  it('has nothing to detach when the broker refused', async () => {
    const { pipe, client } = await connected()
    pipe.answer = (streamId, reqId, msg) => {
      if (msg.kind !== 'attach') return false
      pipe.push(streamId, reqId, { kind: 'error', code: 'noSuchSession', message: 'no such session' })
      return true
    }
    await expect(client.attachSession(7)).rejects.toThrow(BrokerError)
    expect(pipe.sent.some(({ msg }) => msg.kind === 'detach')).toBe(false)
  })
})
