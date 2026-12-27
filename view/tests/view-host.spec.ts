// What a view asks of the page and of its host: the room it has, whether a paste may go, and images again.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { IMAGES_RETRY_MS } from '../src/view-render.ts'
import { TestClock } from './_clock.ts'
import { installFrames, runFrames } from './_frames.ts'
import { FakeSource } from './_source.ts'
import { frame, row } from './_support.ts'
import { mountedView, settled } from './_view.ts'

beforeEach(() => installFrames())

describe('the grid a view asks for', () => {
  function fitted(style: string, options: { gutter?: number } = {}) {
    const fits: Array<{ columns: number; rows: number }> = []
    const { view, host } = mountedView({ ...options, onFit: ({ columns, rows }) => { fits.push({ columns, rows }) } })
    host.style.cssText = style
    Object.defineProperty(host, 'clientWidth', { value: 200 })
    Object.defineProperty(host, 'clientHeight', { value: 100 })
    view.fit()
    return fits
  }

  it('fills the box its host has inside its padding', () => {
    expect(fitted('')).toEqual([{ columns: 20, rows: 5 }])
    expect(fitted('padding: 0')).toEqual([{ columns: 20, rows: 5 }])
    expect(fitted('padding: 1px 0 0 1px')).toEqual([{ columns: 19, rows: 4 }])
    expect(fitted('padding: 0 1px 1px 0')).toEqual([{ columns: 19, rows: 4 }])
    expect(fitted('padding: 10px 15px')).toEqual([{ columns: 17, rows: 4 }])
    expect(fitted('padding: 10px 15px', { gutter: 10 })).toEqual([{ columns: 16, rows: 4 }])
  })

  it('is not asked for when the padding leaves no room', () => {
    expect(fitted('padding: 50px 0')).toEqual([])
    expect(fitted('padding: 0 100px')).toEqual([])
  })
})

describe('a paste the broker calls unsafe', () => {
  function pasting(options: Parameters<typeof mountedView>[0] = {}) {
    const errors: unknown[] = []
    const source = new FakeSource()
    source.pasteOutcome = 'unsafe'
    const made = mountedView({ onPasteError: (error) => { errors.push(error) }, ...options }, source)
    const paste = async (text: string) => {
      const event = new Event('paste', { bubbles: true, cancelable: true })
      Object.defineProperty(event, 'clipboardData', { value: { getData: () => text } })
      made.field.dispatchEvent(event)
      await settled()
    }
    return { ...made, source, errors, paste }
  }

  it('is refused out loud when the host gave nobody to ask', async () => {
    const { view, source, errors, paste } = pasting()
    await paste('rm -rf x\n')
    expect(errors).toEqual([expect.objectContaining({ message: expect.stringContaining('confirmPaste') })])
    expect(source.pastes).toEqual([{ text: 'rm -rf x\n', allowUnsafe: false }])
    await expect(view.paste('two\n')).rejects.toThrow('confirmPaste')
    expect(errors).toHaveLength(1)
  })

  it('is dropped without a word when the person said no', async () => {
    const confirmPaste = vi.fn(async () => false)
    const { source, errors, paste } = pasting({ confirmPaste })
    await paste('line\n')
    expect(confirmPaste).toHaveBeenCalledWith('line\n')
    expect(errors).toEqual([])
    expect(source.pastes).toHaveLength(1)
  })

  it('is sent as it is when they said yes', async () => {
    const { source, errors, paste } = pasting({ confirmPaste: async () => true })
    await paste('line\n')
    expect(errors).toEqual([])
    expect(source.pastes.map((sent) => sent.allowUnsafe)).toEqual([false, true])
  })
})

describe('an image list that could not be had', () => {
  async function failing() {
    const clock = new TestClock()
    const source = new FakeSource()
    const answers: Array<() => ReturnType<FakeSource['images']>> = []
    source.images = async () => {
      source.imagesAsked += 1
      const answer = answers.shift()
      if (answer) return answer()
      throw new Error('busy')
    }
    const made = mountedView({ clock }, source)
    source.send(frame({ seq: 1, imagesGen: 1, rows: [row(0, 'idle')] }))
    runFrames()
    await settled()
    expect(source.imagesAsked).toBe(1)
    return { ...made, clock, source, answers }
  }

  it('is asked for once more after a while, with no frame to bring it on, and then left', async () => {
    const { clock, source } = await failing()
    await clock.advanceAsync(IMAGES_RETRY_MS - 1)
    expect(source.imagesAsked).toBe(1)
    await clock.advanceAsync(1)
    expect(source.imagesAsked).toBe(2)
    await settled()
    await clock.advanceAsync(10 * IMAGES_RETRY_MS)
    expect(source.imagesAsked).toBe(2)
  })

  it('is taken and drawn from the second answer', async () => {
    const { clock, source, painter, answers } = await failing()
    answers.push(async () => ({ imagesGen: 1, placements: [] }))
    runFrames()
    const painted = painter.scenes.length
    await clock.advanceAsync(IMAGES_RETRY_MS)
    await settled()
    runFrames()
    expect(painter.scenes.length).toBeGreaterThan(painted)
    source.send(frame({ seq: 2, imagesGen: 1, rows: [row(0, 'more')] }))
    expect(source.imagesAsked).toBe(2)
  })

  it('is asked for by the next frame instead when one comes first', async () => {
    const { clock, source, answers } = await failing()
    answers.push(async () => ({ imagesGen: 2, placements: [] }))
    source.send(frame({ seq: 2, imagesGen: 2, rows: [row(0, 'more')] }))
    expect(source.imagesAsked).toBe(2)
    await settled()
    await clock.advanceAsync(IMAGES_RETRY_MS)
    expect(source.imagesAsked).toBe(2)
  })

  it.each(['unmounted', 'exited', 'on another screen'])('is not asked for again once the view is %s', async (how) => {
    const { clock, source, view, answers } = await failing()
    if (how === 'unmounted') view.unmount()
    else if (how === 'exited') source.pushEvent({ kind: 'exited', exitCode: 0, signal: null, survivors: [] })
    else {
      answers.push(async () => ({ imagesGen: 1, placements: [] }))
      source.send(frame({ seq: 2, epoch: 2, imagesGen: 1, rows: [row(0, 'alt')] }))
      source.imagesAsked = 1
    }
    await clock.advanceAsync(IMAGES_RETRY_MS)
    expect(source.imagesAsked).toBe(1)
  })
})
