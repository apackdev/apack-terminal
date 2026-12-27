/**
 * A monospace TrueType font made here, for what no font on every machine has: ligatures. Every character is a box
 * that stands on the baseline, half a cell wide, and the pairs of `LIGATURES` are drawn as one bar two cells wide,
 * through the features that coding fonts use. A pair that ligates therefore covers the gap between its two boxes.
 */

const EM = 1000
const ADVANCE = 600
const ASCENT = 800
const DESCENT = 200
/** Where a character's box starts and ends in its cell */
const BOX_LEFT = 150
const BOX_RIGHT = 450

/** A pair for each OpenType feature a browser turns on by itself */
export const LIGATURES = [
  { feature: 'calt', pair: '->' },
  { feature: 'clig', pair: '!=' },
  { feature: 'liga', pair: 'fi' },
] as const

const u16 = (...values: number[]) => values.flatMap((value) => [(value >> 8) & 0xff, value & 0xff])
const u32 = (...values: number[]) => values.flatMap((value) => u16(value >>> 16, value & 0xffff))
const tag = (name: string) => [...name].map((character) => character.charCodeAt(0))

const FIRST = 0x20
const LAST = 0x7e
/** Glyph 0 stands for a missing one, and the printable ASCII characters follow, then the ligatures. */
const glyphOf = (character: string) => character.charCodeAt(0) - FIRST + 1
const LIGATURE_GLYPH = LAST - FIRST + 2

/** A filled rectangle from the baseline up to 500 units, or nothing for a blank */
function box(from: number, to: number): number[] {
  return [
    ...u16(1, from, 0, to, 500), // one contour, and its bounds
    ...u16(3, 0), // its last point, and no instructions
    1, 1, 1, 1, // four points on the curve, each with two-byte offsets
    ...u16(from, 0, to - from, 0),
    ...u16(0, 500, 0, -500),
  ]
}

function substitutions(): number[] {
  const lookups = LIGATURES.map(({ pair }, index) => [
    ...u16(4, 0, 1, 8), // a ligature lookup with one subtable
    ...u16(1, 8, 1, 14), // which covers one first glyph, and has one set of ligatures
    ...u16(1, 1, glyphOf(pair[0]!)),
    ...u16(1, 4, LIGATURE_GLYPH + index, 2, glyphOf(pair[1]!)),
  ])
  const list = (items: number[][], header: number, record: (offset: number, index: number) => number[]) => {
    let offset = header + items.length * record(0, 0).length
    const records = items.map((item, index) => {
      const at = offset
      offset += item.length
      return record(at, index)
    })
    return [...u16(items.length), ...records.flat(), ...items.flat()]
  }
  const features = list(LIGATURES.map((_, index) => u16(0, 1, index)), 2, (offset, index) => [
    ...tag(LIGATURES[index]!.feature), ...u16(offset),
  ])
  const script = [...u16(4, 0), ...u16(0, 0xffff, LIGATURES.length, ...LIGATURES.map((_, index) => index))]
  const scripts = list([script, script], 2, (offset, index) => [...tag(index === 0 ? 'DFLT' : 'latn'), ...u16(offset)])
  const lookupList = list(lookups, 2, (offset) => u16(offset))
  const header = 10
  return [
    ...u16(1, 0, header, header + scripts.length, header + scripts.length + features.length),
    ...scripts, ...features, ...lookupList,
  ]
}

/** The font file, to be handed to a page as a `FontFace` */
export function ligatureFont(): Buffer {
  const glyphs = [
    [],
    ...Array.from({ length: LAST - FIRST + 1 }, (_, index) => (index === 0 ? [] : box(BOX_LEFT, BOX_RIGHT))),
    ...LIGATURES.map(() => box(BOX_LEFT, ADVANCE + BOX_RIGHT)),
  ]
  const loca = [0]
  for (const glyph of glyphs) loca.push(loca.at(-1)! + glyph.length)
  // How wide each glyph is, and where its outline starts, which has to be what `box` was given
  const advances = glyphs.flatMap((glyph, index) =>
    u16(index >= LIGATURE_GLYPH ? ADVANCE * 2 : ADVANCE, glyph.length === 0 ? 0 : BOX_LEFT))
  const cmap = [
    ...u16(0, 1, 3, 1), ...u32(12), // one table, of Unicode as Windows has it, which every browser reads
    ...u16(4, 32, 0, 4, 4, 1, 0), // two segments
    ...u16(LAST, 0xffff, 0, FIRST, 0xffff, 1 - FIRST, 1, 0, 0),
  ]
  const names = ['Ligature Test', 'Regular', 'Ligature Test', 'Ligature Test', '1', 'LigatureTest']
  const strings = names.map((name) => [...name].flatMap((character) => u16(character.charCodeAt(0))))
  let at = 0
  const records = strings.flatMap((string, index) => {
    const record = u16(3, 1, 0x409, index + 1, string.length, at)
    at += string.length
    return record
  })
  const tables: Array<readonly [string, number[]]> = [
    ['GSUB', substitutions()],
    ['OS/2', [
      ...u16(4, ADVANCE, 400, 5, 0, 650, 700, 0, 140, 650, 700, 0, 480, 50, 250, 0), ...new Array<number>(10).fill(0),
      ...u32(1, 0, 0, 0), ...tag('TEST'), ...u16(0x40, FIRST, LAST, ASCENT, -DESCENT, 0, ASCENT, DESCENT),
      ...u32(1, 0), ...u16(500, 500, 0, FIRST, 2),
    ]],
    ['cmap', cmap],
    ['glyf', glyphs.flat()],
    ['head', [
      ...u32(0x10000, 0x10000, 0, 0x5f0f3cf5), ...u16(3, EM), ...u32(0, 0, 0, 0),
      ...u16(0, 0, ADVANCE * 2, 500, 0, 8, 2, 1, 0),
    ]],
    ['hhea', [
      ...u32(0x10000),
      ...u16(ASCENT, -DESCENT, 0, ADVANCE * 2, 0, 0, ADVANCE * 2, 1, 0, 0, 0, 0, 0, 0, 0, glyphs.length),
    ]],
    ['hmtx', advances],
    ['loca', loca.flatMap((offset) => u32(offset))],
    ['maxp', [...u32(0x10000), ...u16(glyphs.length, 4, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0)]],
    ['name', [...u16(0, names.length, 6 + 12 * names.length), ...records, ...strings.flat()]],
    ['post', [...u32(0x30000, 0), ...u16(-100, 50), ...u32(1, 0, 0, 0, 0)]],
  ]
  const sum = (bytes: readonly number[]) => {
    let total = 0
    for (let i = 0; i < bytes.length; i += 1) total = (total + (bytes[i]! << (24 - 8 * (i % 4)))) >>> 0
    return total
  }
  let offset = 12 + 16 * tables.length
  const directory: number[] = [...u32(0x10000), ...u16(tables.length, 128, 3, tables.length * 16 - 128)]
  const body: number[] = []
  for (const [name, bytes] of tables) {
    directory.push(...tag(name), ...u32(sum(bytes), offset, bytes.length))
    const padded = [...bytes, ...new Array<number>((4 - (bytes.length % 4)) % 4).fill(0)]
    body.push(...padded)
    offset += padded.length
  }
  return Buffer.from([...directory, ...body])
}
