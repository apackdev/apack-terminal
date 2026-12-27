import { describe, expect, it } from 'vitest'
import {
  DEFAULT_WORD_DELIMITERS,
  RowFlag,
  RowStore,
  RunFlag,
  localLineAt,
  localTextOf,
  localTextOfRect,
  localWordAt,
  packRow,
} from '../src/index.ts'
import { frame, row } from './_support.ts'

describe('0 ms local selection & text queries over cached RowStore', () => {
  it('resolves wrapped logical lines synchronously and returns null across uncached boundaries', () => {
    const store = new RowStore()
    store.apply(
      frame({
        firstActiveLine: 10,
        scrollbackLines: 10,
        size: { cols: 10, rows: 4 },
        rows: [
          row(10, '0123456789', { wrapped: true }),
          row(11, 'abcdefghij', { wrapped: true }),
          row(12, 'end', { wrapped: false }),
          row(13, 'next', { wrapped: false }),
        ],
      }),
    )

    // Line 10 sits right after uncached line 9, so localLineAt(10) cannot prove line 9 wasn't wrapped -> null!
    expect(localLineAt(store, 10)).toBeNull()
    expect(localLineAt(store, 11)).toBeNull()

    // Once line 9 is cached as non-wrapped, lines 10..12 resolve synchronously!
    store.absorb(1, 9, 1, [row(9, 'above', { wrapped: false })])
    expect(localLineAt(store, 10)).toEqual({ start: { line: 10, col: 0 }, end: { line: 12, col: 9 } })
    expect(localLineAt(store, 11)).toEqual({ start: { line: 10, col: 0 }, end: { line: 12, col: 9 } })
    expect(localLineAt(store, 12)).toEqual({ start: { line: 10, col: 0 }, end: { line: 12, col: 9 } })
    expect(localLineAt(store, 13)).toEqual({ start: { line: 13, col: 0 }, end: { line: 13, col: 9 } })
  })

  it('resolves word boundaries across wrapped rows using broker-supplied wordDelimiters', () => {
    const store = new RowStore()
    store.apply(
      frame({
        firstActiveLine: 0,
        scrollbackLines: 0,
        size: { cols: 10, rows: 3 },
        rows: [
          row(0, 'echo hello', { wrapped: true }),
          row(1, '_world(ok)', { wrapped: false }),
          row(2, '日本語 test', { wrapped: false }),
        ],
      }),
    )

    // "hello_world" wraps across line 0..1
    expect(localWordAt(store, { line: 0, col: 7 }, DEFAULT_WORD_DELIMITERS)).toEqual({
      start: { line: 0, col: 5 },
      end: { line: 1, col: 5 },
    })

    // Custom delimiter '_' splits hello and world
    expect(localWordAt(store, { line: 0, col: 7 }, `${DEFAULT_WORD_DELIMITERS}_`)).toEqual({
      start: { line: 0, col: 5 },
      end: { line: 0, col: 9 },
    })

    // Clicking on spaces selects the space run
    expect(localWordAt(store, { line: 0, col: 4 }, DEFAULT_WORD_DELIMITERS)).toEqual({
      start: { line: 0, col: 4 },
      end: { line: 0, col: 4 },
    })

    // CJK wide word spans columns 0..5 (3 wide glyphs * 2 cells)
    expect(localWordAt(store, { line: 2, col: 3 }, DEFAULT_WORD_DELIMITERS)).toEqual({
      start: { line: 2, col: 0 },
      end: { line: 2, col: 5 },
    })
  })

  it('extracts linear and rectangular block text joining wrapped lines and trimming trailing spaces', () => {
    const store = new RowStore()
    store.apply(
      frame({
        firstActiveLine: 0,
        scrollbackLines: 0,
        size: { cols: 10, rows: 4 },
        rows: [
          row(0, '0123456789', { wrapped: true }),
          row(1, 'abcdefgh  ', { wrapped: false }),
          row(2, 'row-two   ', { wrapped: false }),
          row(3, 'row-three ', { wrapped: false }),
        ],
      }),
    )

    expect(
      localTextOf(store, { start: { line: 0, col: 8 }, end: { line: 2, col: 9 } }),
    ).toBe('89abcdefgh\nrow-two')

    expect(
      localTextOfRect(store, { start: { line: 0, col: 2 }, end: { line: 3, col: 5 } }),
    ).toBe('2345\ncdef\nw-tw\nw-th')

    // Spaces at the end of a wrapped row are kept where the selection reaches it, as the broker keeps them
    const padded = new RowStore()
    padded.apply(
      frame({
        size: { cols: 10, rows: 3 },
        rows: [row(0, 'FIRST'), row(1, 'dddd', { wrapped: true }), row(2, 'eeee      ')],
      }),
    )
    expect(localTextOf(padded, { start: { line: 0, col: 0 }, end: { line: 1, col: 9 } })).toBe('FIRST\ndddd      ')
    expect(localTextOf(padded, { start: { line: 0, col: 0 }, end: { line: 1, col: 8 } })).toBe('FIRST\ndddd')
    expect(localTextOf(padded, { start: { line: 1, col: 0 }, end: { line: 2, col: 9 } })).toBe('dddd      eeee')

    // Missing line inside span returns null to trigger single broker RPC fallback
    const sparse = new RowStore()
    sparse.apply(
      frame({
        firstActiveLine: 5,
        scrollbackLines: 5,
        size: { cols: 10, rows: 2 },
        rows: [row(5, 'five'), row(6, 'six')],
      }),
    )
    expect(localTextOf(sparse, { start: { line: 3, col: 0 }, end: { line: 6, col: 2 } })).toBeNull()
    expect(localTextOfRect(sparse, { start: { line: 3, col: 0 }, end: { line: 6, col: 2 } })).toBeNull()
  })

  it('handles omitted blank active rows, PER_CELL grapheme clusters, narrow non-BMP runs, and single-delimiter selection', () => {
    const store = new RowStore()
    store.apply(
      frame({
        firstActiveLine: 0,
        scrollbackLines: 0,
        size: { cols: 12, rows: 4 },
        fullSync: true,
        rows: [
          row(0, 'foo()/bar'),
          // line 1 intentionally omitted (blank active screen row after fullSync)
          packRow({
            line: 2,
            runs: [
              { colStart: 0, colLen: 2, text: '👨‍👩‍👧‍👦', flags: RunFlag.PER_CELL },
              { colStart: 2, colLen: 1, text: '𝕏', flags: 0 },
              { colStart: 3, colLen: 3, text: ' ok', flags: 0 },
            ],
          }),
          row(3, 'end'),
        ],
      }),
    )

    // Omitted blank active row resolves synchronously as empty line
    expect(localLineAt(store, 1)).toEqual({ start: { line: 1, col: 0 }, end: { line: 1, col: 11 } })
    expect(localTextOf(store, { start: { line: 0, col: 0 }, end: { line: 3, col: 2 } })).toBe('foo()/bar\n\n👨‍👩‍👧‍👦𝕏 ok\nend')

    // Distinct delimiters '(' and ')' do not merge together
    expect(localWordAt(store, { line: 0, col: 3 }, DEFAULT_WORD_DELIMITERS)).toEqual({
      start: { line: 0, col: 3 },
      end: { line: 0, col: 3 },
    })
  })

  it('returns null for doubted rows so selection and copy fall back to authoritative broker RPCs (M5)', () => {
    const store = new RowStore()
    // Seed a pictured history row at line 0 and active rows at 1..2
    store.apply(
      frame({
        seq: 1,
        epoch: 1,
        imagesGen: 1,
        firstActiveLine: 1,
        scrollbackLines: 1,
        size: { cols: 10, rows: 2 },
        rows: [row(1, 'active1'), row(2, 'active2')],
      }),
    )
    store.absorb(1, 0, 1, [
      row(0, 'pictured', {
        pieces: [{ blob: new Uint8Array(32).fill(1), colStart: 0, colLen: 2, srcRect: [0, 0, 8, 8], dstPx: [8, 8] }],
      }),
    ])
    expect(store.isDoubted(0)).toBe(false)
    expect(localLineAt(store, 0)).toEqual({ start: { line: 0, col: 0 }, end: { line: 0, col: 9 } })
    expect(localTextOf(store, { start: { line: 0, col: 0 }, end: { line: 0, col: 7 } })).toBe('pictured')

    // Bump imagesGen -> RowStore marks pictured history row 0 as doubted!
    store.apply(
      frame({
        seq: 2,
        epoch: 1,
        imagesGen: 2,
        firstActiveLine: 1,
        scrollbackLines: 1,
        size: { cols: 10, rows: 2 },
        rows: [row(1, 'active1'), row(2, 'active2')],
      }),
    )
    expect(store.isDoubted(0)).toBe(true)
    expect(localLineAt(store, 0)).toBeNull()
    expect(localWordAt(store, { line: 0, col: 2 }, DEFAULT_WORD_DELIMITERS)).toBeNull()
    expect(localTextOf(store, { start: { line: 0, col: 0 }, end: { line: 0, col: 7 } })).toBeNull()
    expect(localTextOfRect(store, { start: { line: 0, col: 0 }, end: { line: 0, col: 7 } })).toBeNull()
    // Non-doubted active row 2 (whose predecessor row 1 is also non-doubted & non-wrapped) resolves locally without RPC!
    expect(store.isDoubted(2)).toBe(false)
    expect(localLineAt(store, 2)).toEqual({ start: { line: 2, col: 0 }, end: { line: 2, col: 9 } })
  })

  it('excludes trailing wide-char SPACER_HEAD even when preceded by omitted blank cells or styled (Audit-16)', () => {
    const store = new RowStore()
    store.apply(
      frame({
        firstActiveLine: 0,
        scrollbackLines: 0,
        size: { cols: 10, rows: 4 },
        rows: [
          // 7 chars at cols 0..6, 2 omitted default blank cells at cols 7..8, SPACER_HEAD at col 9, WRAPPED
          packRow({
            line: 0,
            flags: RowFlag.WRAPPED | RowFlag.WRAP_SPACER,
            runs: [{ colStart: 0, colLen: 7, text: 'abcdefg', flags: 0 }],
          }),
          // Wide CJK glyph at col 0..1 on the continuation row
          packRow({
            line: 1,
            flags: 0,
            runs: [{ colStart: 0, colLen: 2, text: '界', flags: RunFlag.PER_CELL }],
          }),
          // Styled SPACER_HEAD (non-default bg): `rows.rs` emits an explicit `' '` at col 9 for painting
          // alongside `RowFlag.WRAP_SPACER`; localTextOf and localWordAt must still omit col 9!
          packRow({
            line: 2,
            flags: RowFlag.WRAPPED | RowFlag.WRAP_SPACER,
            runs: [
              { colStart: 0, colLen: 9, text: 'abcdefghi', styleIdx: 1, flags: 0 },
              { colStart: 9, colLen: 1, text: ' ', styleIdx: 1, flags: 0 },
            ],
            styles: [{}, { bg: 5 }],
          }),
          packRow({
            line: 3,
            flags: 0,
            runs: [{ colStart: 0, colLen: 2, text: '界', styleIdx: 1, flags: RunFlag.PER_CELL }],
            styles: [{}, { bg: 5 }],
          }),
        ],
      }),
    )

    // Exactly 2 spaces for cols 7..8, NOT 3 spaces (col 9 is SPACER_HEAD).
    expect(localTextOf(store, { start: { line: 0, col: 0 }, end: { line: 1, col: 1 } })).toBe('abcdefg  界')
    // Styled SPACER_HEAD at col 9 must NOT inject a spurious space or split the wrapped word!
    expect(localTextOf(store, { start: { line: 2, col: 0 }, end: { line: 3, col: 1 } })).toBe('abcdefghi界')
    expect(localWordAt(store, { line: 2, col: 4 }, ' ()[]{}')).toEqual({
      start: { line: 2, col: 0 },
      end: { line: 3, col: 1 },
    })
  })
})
