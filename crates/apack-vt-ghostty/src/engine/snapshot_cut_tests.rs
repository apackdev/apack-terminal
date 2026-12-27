//! What [`GhosttyEngine::export_keyframe`] leaves out, and that what it keeps restores.

use std::sync::{Arc, Mutex, PoisonError};

use apack_core::vt::VtEngine;
use apack_proto::types::{BlobHash, CellPx, GridSize, ImageEncoding, ImagePlacement, PackedRow};

use super::snapshot::KittyTrailer;
use super::snapshot_cut::{
    ElidedPixels, MAX_PUT_BACK_BYTES, MIN_HISTORY_ROWS, Record, ScreenImages, SnapshotCut, SnapshotSource, TAG_FINISH,
    TAG_HISTORY, TAG_IMAGES, TAG_PAGE, TAG_PINNED, TAG_PIXELS, TAG_READY, records_of,
};
use super::{GhosttyConfig, GhosttyEngine};
use crate::image_store::{ImageStore, encode_png_pixels};
use crate::tests::base64_encode;

const MIB: usize = 1 << 20;
const WHOLE: usize = 512 * MIB;
/// Bytes kept free for the end of a table of left out pixels, whether there is one or not.
const TABLE_END: usize = 12;

fn config() -> GhosttyConfig {
    GhosttyConfig {
        cell_px: CellPx { width: 10, height: 20 },
        scrollback_lines: 100_000,
        ..GhosttyConfig::new(GridSize::new(80, 24).unwrap())
    }
}

fn engine() -> GhosttyEngine {
    GhosttyEngine::new(config()).unwrap()
}

fn feed(vt: &mut GhosttyEngine, bytes: impl AsRef<[u8]>) {
    vt.feed(bytes.as_ref(), &mut Vec::new());
}

/// Pixels that differ between images, rows and columns.
fn pixels(seed: u8, width: usize, height: usize, channels: usize) -> Vec<u8> {
    (0..width * height * channels).map(|i| seed.wrapping_add((i / 97) as u8).wrapping_mul(i as u8 | 1)).collect()
}

fn image(keys: &str, pixels: &[u8]) -> String {
    format!("\x1b_Gq=2,{keys};{}\x1b\\", base64_encode(pixels))
}

fn rgba(id: u32, seed: u8, width: usize, height: usize) -> String {
    image(&format!("a=T,f=32,i={id},s={width},v={height}"), &pixels(seed, width, height, 4))
}

fn all_rows(vt: &GhosttyEngine) -> Vec<PackedRow> {
    let (meta, mut rows) = (vt.meta(), Vec::new());
    let count = u32::try_from(meta.total_lines() - meta.oldest_line()).unwrap();
    assert!(!vt.extract_history_rows(meta.oldest_line(), count, usize::MAX, &mut rows));
    rows
}

fn texts(rows: &[PackedRow]) -> Vec<&str> {
    rows.iter().map(|row| row.text.as_str()).collect()
}

/// Restores `snapshot` in a new engine whose store holds the blobs `from` has of `blobs`, no others.
fn restore(from: &GhosttyEngine, snapshot: &[u8], blobs: &[BlobHash]) -> GhosttyEngine {
    let mut vt = engine();
    let mut store = from.image_store().lock().unwrap_or_else(PoisonError::into_inner);
    for &blob in blobs {
        let (encoding, bytes) = store.get_blob(blob).expect("an exported blob is in the store");
        assert_eq!(vt.image_store().lock().unwrap().insert_encoded(encoding, bytes), Some(blob));
    }
    vt.restore_snapshot(snapshot).unwrap();
    vt
}

/// `vt`'s whole snapshot as the library would write it for a terminal restored from its own.
fn normal(vt: &GhosttyEngine) -> Vec<u8> {
    let mut again = engine();
    again.restore_snapshot(&vt.export_snapshot(WHOLE).unwrap()).unwrap();
    again.export_snapshot(WHOLE).unwrap()
}

/// Splits a keyframe's snapshot into the library's records and the pixels left out of it.
fn split(snapshot: &[u8]) -> (Vec<Record>, Vec<ElidedPixels>) {
    let (library, elided) = ElidedPixels::split(KittyTrailer::split(snapshot).0);
    (records_of(library), elided)
}

fn count(records: &[Record], tag: u16) -> usize {
    records.iter().filter(|r| r.tag() == tag).count()
}

#[test]
fn two_large_images_and_colours_survive_a_snapshot_smaller_than_them() {
    let mut vt = engine();
    feed(&mut vt, "\x1b[31mRED\x1b[0m\r\n");
    feed(&mut vt, rgba(1, 3, 1200, 1200));
    feed(&mut vt, "\r\n");
    feed(&mut vt, rgba(2, 90, 1200, 1200));
    assert!(vt.export_snapshot(8 * MIB).is_err(), "the whole snapshot is over the size");

    let export = vt.export_keyframe(8 * MIB);
    let snapshot = export.snapshot.expect("a snapshot under the size");
    assert!(snapshot.len() <= 8 * MIB);
    assert!(!export.transfer_dropped && export.primary.is_none());
    let (records, elided) = split(&snapshot);
    assert_eq!((count(&records, TAG_PIXELS), elided.len(), export.blobs.len()), (1, 1, 1), "one image still fits");

    let restored = restore(&vt, &snapshot, &export.blobs);
    assert_eq!(all_rows(&restored), all_rows(&vt));
    assert_eq!(restored.images(), vt.images());
    assert_eq!(restored.images().len(), 2);
    assert!(normal(&restored) == normal(&vt), "pixel for pixel");
}

#[test]
fn an_image_whose_blob_is_gone_is_not_drawn_and_nothing_else_is_lost() {
    let mut vt = engine();
    feed(&mut vt, "text\r\n");
    feed(&mut vt, rgba(1, 3, 200, 200));
    feed(&mut vt, rgba(2, 5, 200, 200));
    let export = vt.export_keyframe(200 * 200 * 4 + 8192);
    let snapshot = export.snapshot.unwrap();
    assert_eq!(export.blobs.len(), 1);

    let restored = restore(&vt, &snapshot, &[]);
    assert_eq!(all_rows(&restored), all_rows(&vt));
    let kept: Vec<ImagePlacement> = vt.images().into_iter().filter(|i| i.blob != export.blobs[0]).collect();
    assert_eq!((kept.len(), restored.images()), (1, kept));

    // It goes on being recorded without the image.
    let again = restored.export_keyframe(8 * MIB).snapshot.unwrap();
    assert_eq!(all_rows(&restore(&restored, &again, &[])), all_rows(&vt));

    // A blob that is something else than what was stored counts as gone.
    let wrong = encode_png_pixels(7, 7, 4, &[9; 7 * 7 * 4]).unwrap();
    let mut store = ImageStore::default();
    let hash = store.insert_encoded(ImageEncoding::Png, wrong).unwrap();
    let (library, _) = ElidedPixels::split(KittyTrailer::split(&snapshot).0);
    let mut table = library.to_vec();
    let from = snapshot[library.len()..].to_vec();
    table.extend_from_slice(&from[..28]);
    table.extend_from_slice(&hash.0);
    table.extend_from_slice(&from[60..]);
    let mut other =
        GhosttyEngine::new(GhosttyConfig { image_store: Some(Arc::new(Mutex::new(store))), ..config() }).unwrap();
    other.restore_snapshot(&table).unwrap();
    assert_eq!(other.images().len(), 1);
}

#[test]
fn a_long_coloured_history_loses_its_oldest_lines_only() {
    let mut vt = GhosttyEngine::new(GhosttyConfig { scrollback_lines: 50_000, ..config() }).unwrap();
    let mut out = String::new();
    for i in 0..50_000u32 {
        let (r, g, b) = (i & 255, (i >> 8) & 255, (i * 7) & 255);
        out.push_str(&format!("\x1b[38;2;{r};{g};{b}mline {i} \x1b[48;5;{}mof many\x1b[0m\r\n", i % 256));
    }
    feed(&mut vt, out);
    assert!(vt.export_snapshot(8 * MIB).is_err());

    let export = vt.export_keyframe(8 * MIB);
    let snapshot = export.snapshot.unwrap();
    assert!((7 * MIB..=8 * MIB).contains(&snapshot.len()), "{} bytes", snapshot.len());
    assert_eq!(export.blobs, []);
    let restored = restore(&vt, &snapshot, &[]);
    let (kept, all) = (all_rows(&restored), all_rows(&vt));
    assert!(kept.len() > 10_000, "{} rows", kept.len());
    let same = |a: &PackedRow, b: &PackedRow| PackedRow { line: 0, ..a.clone() } == PackedRow { line: 0, ..b.clone() };
    assert!(kept.iter().rev().zip(all.iter().rev()).all(|(a, b)| same(a, b)));
}

#[test]
fn an_image_without_transparency_survives_a_snapshot_smaller_than_it() {
    let mut vt = engine();
    feed(&mut vt, image("a=T,f=24,i=1,s=300,v=200", &pixels(3, 300, 200, 3)));
    let export = vt.export_keyframe(100_000);
    let snapshot = export.snapshot.unwrap();
    assert_eq!((split(&snapshot).1.len(), export.blobs.len()), (1, 1));

    let restored = restore(&vt, &snapshot, &export.blobs);
    assert_eq!(restored.images().len(), 1);
    assert_eq!(restored.images(), vt.images());
    assert!(normal(&restored) == normal(&vt), "pixel for pixel");
}

/// Both screens, history, images in history, on screen and on the primary screen behind the
/// alternate one, unplaced ones and an animation.
fn everything() -> GhosttyEngine {
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 60, 60));
    for i in 0..3_000 {
        feed(&mut vt, format!("\x1b[3{}mhistory {i}\x1b[0m\r\n", i % 8));
    }
    feed(&mut vt, rgba(2, 2, 50, 70));
    feed(&mut vt, image("a=T,f=24,i=3,s=40,v=30", &pixels(9, 40, 30, 3)));
    feed(&mut vt, image("a=t,f=32,i=4,s=20,v=20", &pixels(11, 20, 20, 4)));
    feed(&mut vt, image("a=f,f=32,i=3,s=40,v=30,z=40", &pixels(12, 40, 30, 4)));
    feed(&mut vt, "\r\n\x1b[1;4mprimary\x1b[0m\x1b[?1049h\x1b[H\x1b[7malternate\x1b[0m");
    feed(&mut vt, rgba(5, 14, 80, 40));
    vt
}

#[test]
fn a_snapshot_is_cut_to_whatever_size_it_is_given() {
    let vt = everything();
    let whole = vt.export_keyframe(WHOLE);
    let whole_snapshot = whole.snapshot.unwrap();
    assert_eq!(whole.blobs, []);
    let (records, elided) = split(&whole_snapshot);
    assert_eq!((count(&records, TAG_PIXELS), elided.len()), (6, 0));
    let reference = vt.export_snapshot(WHOLE).unwrap();
    assert_eq!(reference.len(), whole_snapshot.len(), "nothing is added to a snapshot that fits");
    let screens = |vt: &GhosttyEngine| {
        let mut rows = Vec::new();
        vt.extract_viewport_rows(&(0..24).collect::<Vec<_>>(), &mut rows);
        (rows, vt.images(), vt.meta().cursor)
    };
    assert!(normal(&restore(&vt, &whole_snapshot, &[])) == normal(&vt));

    let (mut smallest, mut had_room) = (None, true);
    let sizes = (0..100).map(|step| whole_snapshot.len() + TABLE_END - step * whole_snapshot.len() / 100);
    for (step, max) in sizes.enumerate() {
        let export = vt.export_keyframe(max);
        assert!(export.primary.is_some());
        let Some(snapshot) = export.snapshot else {
            had_room = false;
            continue;
        };
        assert!(had_room, "a smaller size fits what a larger one does not");
        assert!(snapshot.len() <= max, "{} bytes of {max}", snapshot.len());
        assert_eq!(snapshot == whole_snapshot, step == 0);
        smallest = Some(snapshot.len());
        let (records, elided) = split(&snapshot);
        assert_eq!(elided.iter().map(|e| e.blob).collect::<Vec<_>>(), export.blobs);
        if step % 10 == 0 || snapshot.len() < 40_000 {
            let restored = restore(&vt, &snapshot, &export.blobs);
            if count(&records, TAG_PIXELS) + elided.len() == 6 {
                assert_eq!(screens(&restored), screens(&vt), "size {max}");
            }
            assert_eq!(texts(&all_rows(&restored)), texts(&all_rows(&vt)));
        }
    }
    assert!(!had_room && smallest.unwrap() < whole_snapshot.len() / 4);
    assert_eq!(
        vt.export_keyframe(whole_snapshot.len() + TABLE_END - 1).snapshot.map(|s| s == whole_snapshot),
        Some(false)
    );
}

#[test]
fn recent_history_goes_before_pixels_and_older_history_after_them() {
    let mut vt = engine();
    for i in 0..6_000 {
        feed(&mut vt, format!("history {i}\r\n"));
    }
    feed(&mut vt, rgba(1, 1, 100, 100));
    let rows_in = |records: &[Record]| -> u64 {
        records
            .iter()
            .skip_while(|r| r.tag() != TAG_HISTORY)
            .filter(|r| r.tag() == TAG_PAGE)
            .map(|r| u64::from(u16::from_le_bytes([r.payload()[2], r.payload()[3]])))
            .sum()
    };
    let (records, _) = split(&vt.export_keyframe(WHOLE).snapshot.unwrap());
    let all = rows_in(&records);
    let size = |tag| records.iter().filter(|r| r.tag() == tag).map(|r| r.payload().len()).max().unwrap();
    let (page, picture) = (size(TAG_PAGE), size(TAG_PIXELS));
    assert!(all > 4 * MIN_HISTORY_ROWS);

    let mut seen = [false; 3];
    let (mut last_rows, mut max) = (0, 0);
    while last_rows != all || !seen[2] {
        max += page.min(picture) / 4;
        let Some(snapshot) = vt.export_keyframe(max).snapshot else {
            continue;
        };
        let (records, elided) = split(&snapshot);
        let rows = rows_in(&records);
        let whole = count(&records, TAG_PIXELS) == 1;
        assert!(rows >= last_rows || whole, "more room keeps no less history, but for the pixels");
        if !whole {
            assert!(max - snapshot.len() < picture + 200, "{max}: the pixels would have fit");
            seen[usize::from(rows >= MIN_HISTORY_ROWS)] |= !elided.is_empty();
        } else {
            assert!(rows >= MIN_HISTORY_ROWS, "{max}: pixels took the place of recent history");
            seen[2] |= rows == all;
        }
        last_rows = rows;
    }
    assert_eq!(seen, [true; 3]);
}

#[test]
fn the_primary_screen_is_exported_from_behind_the_alternate_one() {
    let vt = everything();
    let primary = vt.export_keyframe(8 * MIB).primary.expect("the alternate screen is in use");
    let mut left = restore(&vt, &vt.export_snapshot(WHOLE).unwrap(), &[]);
    feed(&mut left, "\x1b[?1049l");
    assert!(!primary.meta().modes.alt_screen);
    assert_eq!(primary.meta().cursor, left.meta().cursor);
    let same = |a: &PackedRow, b: &PackedRow| PackedRow { line: 0, ..a.clone() } == PackedRow { line: 0, ..b.clone() };
    let (kept, all) = (all_rows(&primary), all_rows(&left));
    assert!(kept.len() as u64 >= MIN_HISTORY_ROWS && kept.len() < all.len(), "{} rows", kept.len());
    assert!(kept.iter().rev().zip(all.iter().rev()).all(|(a, b)| same(a, b)));
    let on_screen = |vt: &GhosttyEngine| -> Vec<(BlobHash, u64, i32, [u32; 2])> {
        let first = vt.meta().first_active_line;
        let shown = vt.images().into_iter().filter(|i| i.line >= first);
        shown.map(|i| (i.blob, i.line - first, i.col, i.pixel_size)).collect()
    };
    assert_eq!(on_screen(&primary), on_screen(&left));
    assert_eq!(on_screen(&primary).len(), 2);

    // Small enough that no pixels are held whole, the images are the same ones.
    let small = vt.export_keyframe(4096);
    assert!(small.snapshot.is_none());
    assert_eq!(on_screen(&small.primary.unwrap()), on_screen(&left));
    let mut out = engine();
    feed(&mut out, "not alternate");
    assert!(out.export_keyframe(8 * MIB).primary.is_none());
}

#[test]
fn an_image_still_being_sent_is_kept_whole_or_left_out_whole() {
    let raw = pixels(1, 200, 200, 4);
    let (first, second) = raw.split_at(120_000);
    let mut vt = engine();
    feed(&mut vt, "before\r\n");
    feed(&mut vt, image("a=T,f=32,i=8,s=200,v=200,m=1", first));
    assert!(vt.kitty_transfer_open());
    let mut finished = engine();
    feed(&mut finished, "before\r\n");
    feed(&mut finished, image("a=T,f=32,i=8,s=200,v=200", &raw));
    assert_eq!(finished.images().len(), 1);

    let export = vt.export_keyframe(MIB);
    assert!(!export.transfer_dropped);
    let mut kept = restore(&vt, &export.snapshot.unwrap(), &[]);
    assert!(kept.kitty_transfer_open());
    feed(&mut kept, image("m=0", second));
    assert_eq!(kept.images(), finished.images());

    (vt.kitty.abort_pending[0], vt.kitty.chunked_saw_frame[0]) = (true, true);
    let export = vt.export_keyframe(100_000);
    (vt.kitty.abort_pending[0], vt.kitty.chunked_saw_frame[0]) = (false, false);
    assert!(export.transfer_dropped);
    let snapshot = export.snapshot.unwrap();
    let trailer = KittyTrailer::split(&snapshot).1;
    assert_eq!(trailer.abort_pending, [false; 2]);
    assert_eq!((trailer.bytes, trailer.active_transmit_id), ([0; 2], [0; 2]));
    assert_eq!((trailer.in_chunked_transmit, trailer.chunked_saw_frame), ([false; 2], [false; 2]));
    let mut dropped = restore(&vt, &snapshot, &[]);
    assert!(!dropped.kitty_transfer_open());
    assert_eq!(all_rows(&dropped), all_rows(&vt));
    feed(&mut dropped, image("m=0", second));
    assert_eq!(dropped.images(), []);
    feed(&mut dropped, image("a=T,f=32,i=8,s=200,v=200", &raw));
    assert_eq!(dropped.images().len(), 1, "a later image is not taken for the rest of the one left out");

    // One left out on one screen does not end the other screen's.
    feed(&mut vt, "\x1b[?1049h");
    feed(&mut vt, image("a=T,f=32,i=9,s=200,v=200,m=1", &first[..3_000]));
    let export = vt.export_keyframe(100_000);
    assert!(export.transfer_dropped);
    let trailer = KittyTrailer::split(&export.snapshot.unwrap()).1;
    assert_eq!((trailer.in_chunked_transmit, trailer.active_transmit_id), ([false, true], [0, 9]));
    assert!(trailer.bytes[0] == 0 && trailer.bytes[1] > 0);
    let alternate = restore(&vt, &vt.export_keyframe(100_000).snapshot.unwrap(), &[]);
    assert!(alternate.kitty_transfer_open());
}

#[test]
fn pixels_left_out_again_are_not_encoded_again() {
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 200, 200));
    let first = vt.export_keyframe(20_000);
    assert_eq!((first.blobs.len(), vt.elided_blobs.borrow().len()), (1, 1));

    // Another blob under the same record is taken as it is.
    let other = vt.image_store().lock().unwrap().insert_encoded(ImageEncoding::Png, b"other".to_vec()).unwrap();
    vt.elided_blobs.borrow_mut().values_mut().for_each(|blob| *blob = other);
    assert_eq!(vt.export_keyframe(20_000).blobs, [other]);
    // One the store no longer has is not.
    vt.elided_blobs.borrow_mut().values_mut().for_each(|blob| *blob = BlobHash([7; 32]));
    assert_eq!(vt.export_keyframe(20_000).blobs, first.blobs);
    // Nor is what a keyframe did not leave out kept.
    assert_eq!(vt.export_keyframe(WHOLE).blobs, []);
    assert!(vt.elided_blobs.borrow().is_empty());
}

fn record(tag: u16, payload: &[u8]) -> Vec<u8> {
    Record::new(tag, payload).unwrap().bytes().to_vec()
}

/// Feeds `records` after the file header to a cut of `max` bytes, `chunk` bytes at a time.
fn cut_of(max: usize, records: &[Vec<u8>], chunk: usize) -> (bool, SnapshotCut) {
    let mut cut = SnapshotCut::new(max);
    let bytes = [&b"GHOSTSNP\x01\0"[..], &records.concat()].concat();
    let taken = bytes.chunks(chunk).all(|data| cut.write(data, &mut |_, _, _| None));
    (taken, cut)
}

#[test]
fn a_snapshot_that_is_not_understood_is_not_cut() {
    let vt = everything();
    let library = vt.export_snapshot(WHOLE).unwrap();
    let records: Vec<Vec<u8>> =
        records_of(KittyTrailer::split(&library).0).iter().map(|r| r.bytes().to_vec()).collect();
    for chunk in [1usize, 4096, usize::MAX] {
        let (taken, cut) = cut_of(WHOLE, &records, chunk);
        assert!(taken && cut.finish(0, &mut |_, _, _| None).is_some());
    }
    let refused = |records: &[Vec<u8>]| {
        let (_, cut) = cut_of(WHOLE, records, 4096);
        cut.screens_only(&mut |_, _, _| None).is_none() && cut.finish(0, &mut |_, _, _| None).is_none()
    };
    assert!(!refused(&records));
    assert!(refused(&records[..records.len() - 1]), "no FINISH");
    assert!(refused(&[&records[..], &[record(TAG_HISTORY, &[0; 6])]].concat()), "a record after FINISH");
    let ready = records.iter().position(|r| r[0] == TAG_READY as u8).unwrap();
    let with = |tag, payload: &[u8], at: usize| {
        let mut other = records.clone();
        other.insert(at, record(tag, payload));
        other
    };
    assert!(refused(&with(77, &[], ready + 1)), "an unknown record after READY");
    assert!(!refused(&with(77, &[], ready)), "one of a screen's is passed on");
    assert!(refused(&with(TAG_READY, &[], ready + 1)), "a second READY");
    let no_images = [0; 19];
    assert!(!refused(&with(TAG_IMAGES, &no_images, ready)));
    assert!(refused(&with(TAG_IMAGES, &no_images, ready + 1)), "images after READY");
    assert!(refused(&with(TAG_IMAGES, &[0; 18], ready)), "images cut short");
    assert!(refused(&with(TAG_PAGE, &[0; 8], ready + 1)), "a page of no history");
    assert!(refused(&with(TAG_PINNED, &[0; 8], ready + 1)), "placements of no history");
    let history = records.iter().position(|r| r[0] == TAG_HISTORY as u8).unwrap();
    assert!(refused(&with(TAG_PINNED, &[0; 8], history + 1)), "placements of no page");

    let mut header = SnapshotCut::new(WHOLE);
    assert!(!header.write(b"GHOSTSNP\x02\0", &mut |_, _, _| None), "another format version");
    assert!(!header.write(&records.concat(), &mut |_, _, _| None));
    assert!(header.finish(0, &mut |_, _, _| None).is_none());
}

#[test]
fn an_images_record_is_read_to_its_end_or_not_at_all() {
    let vt = everything();
    let records = records_of(KittyTrailer::split(&vt.export_snapshot(WHOLE).unwrap()).0);
    let of = |records: &[Record]| -> Vec<Vec<u8>> {
        records.iter().filter(|r| r.tag() == TAG_IMAGES).map(|r| r.payload().to_vec()).collect()
    };
    let images = of(&records);
    let mut parsed: Vec<ScreenImages> = images.iter().map(|p| ScreenImages::parse(p).unwrap()).collect();
    parsed.iter_mut().for_each(|p| p.sizes.sort_unstable());
    parsed.sort_unstable_by_key(|p| p.screen);
    let primary = vec![(1, (60, 60)), (2, (50, 70)), (3, (40, 30)), (4, (20, 20))];
    assert_eq!(
        parsed,
        [
            ScreenImages { screen: 0, sizes: primary, transfer_at: None },
            ScreenImages { screen: 1, sizes: vec![(5, (80, 40))], transfer_at: None },
        ]
    );
    for payload in &images {
        for cut in 0..payload.len() {
            assert_eq!(ScreenImages::parse(&payload[..cut]), None);
        }
        assert_eq!(ScreenImages::parse(&[&payload[..], &[0]].concat()), None, "bytes after the placements");
        let with = |at: usize, value: u8| {
            let mut other = payload.clone();
            other[at] = value;
            ScreenImages::parse(&other)
        };
        assert_eq!(with(18, 1), None, "an image being sent that is not there");
        assert_eq!(with(18, 2), None);
        assert_eq!(with(19 + 26, 2), None, "neither animated nor not");
        assert_eq!(with(17, 255), None, "more placements than bytes");
    }

    let mut sending = engine();
    feed(&mut sending, image("a=T,f=32,i=8,s=200,v=200,m=1", &pixels(1, 30, 30, 4)));
    let payload = &of(&records_of(KittyTrailer::split(&sending.export_snapshot(WHOLE).unwrap()).0))[0];
    let at = ScreenImages::parse(payload).unwrap().transfer_at.expect("an image being sent");
    assert_eq!(at, 19);
    assert!(payload.len() > at + 30 * 30 * 4);
}

#[test]
fn a_table_of_left_out_pixels_is_whole_or_the_library_s() {
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 200, 200));
    feed(&mut vt, rgba(2, 2, 200, 200));
    let snapshot = vt.export_keyframe(20_000).snapshot.unwrap();
    let with_table = KittyTrailer::split(&snapshot).0;
    let (library, elided) = ElidedPixels::split(with_table);
    assert_eq!((elided.len(), with_table.len() - library.len()), (2, 2 * 60 + 12));
    assert_eq!(library.last_chunk::<10>().unwrap()[..2], TAG_FINISH.to_le_bytes());

    let end = with_table.len();
    let untouched = |bytes: &[u8]| ElidedPixels::split(bytes) == (bytes, Vec::new());
    assert!(untouched(library) && untouched(&with_table[..end - 1]) && untouched(&with_table[end - 8..]));
    let mut more = with_table.to_vec();
    more[end - 12..end - 8].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(untouched(&more));
    assert_eq!(ElidedPixels::split(&with_table[library.len()..]).0, b"", "a table of its own");
    assert!(untouched(&with_table[library.len() + 1..]));

    // The library is handed the same bytes however little it reads at a time.
    let read = |step: usize| {
        let mut source = SnapshotSource::new(library, elided.clone(), Arc::clone(vt.image_store()));
        let (mut out, mut buf) = (Vec::new(), vec![0; step]);
        loop {
            match source.read(&mut buf) {
                0 => return out,
                n => out.extend_from_slice(&buf[..n]),
            }
        }
    };
    let all = read(1 << 20);
    assert_eq!(read(1013), all);
    let records = records_of(&all);
    assert_eq!((count(&records, TAG_PIXELS), records.last().unwrap().tag()), (2, TAG_FINISH));
}

#[test]
fn a_table_naming_the_same_pixels_twice_is_no_table() {
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 200, 200));
    let snapshot = vt.export_keyframe(20_000).snapshot.unwrap();
    let with_table = KittyTrailer::split(&snapshot).0;
    let library = ElidedPixels::split(with_table).0;
    let entry = &with_table[library.len()..library.len() + 60];
    let hostile = [library, entry, entry, &2u32.to_le_bytes(), b"APKBLOB1"].concat();
    assert_eq!(ElidedPixels::split(&hostile), (&hostile[..], Vec::new()));
    vt.restore_snapshot(&hostile).unwrap();
    assert_eq!(vt.images(), [], "the library reads no further than its FINISH");
}

/// What it takes to put pixels back is bounded, however often a table names an image.
#[test]
fn a_table_costs_no_more_than_the_pixels_two_screens_can_hold() {
    assert_eq!(MAX_PUT_BACK_BYTES, 256 << 20);
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 200, 200));
    let snapshot = vt.export_keyframe(20_000).snapshot.unwrap();
    let with_table = KittyTrailer::split(&snapshot).0;
    let library = ElidedPixels::split(with_table).0;
    let entry = with_table[library.len()..library.len() + 60].to_vec();
    // The same image under three IDs.
    let named = |id: u8| [&entry[..12], &[id], &entry[13..]].concat();
    let hostile = [library, &named(1), &named(2), &named(3), &3u32.to_le_bytes(), b"APKBLOB1"].concat();
    let (library, elided) = ElidedPixels::split(&hostile);
    assert_eq!(elided.len(), 3);
    let png = vt.image_store().lock().unwrap().get_blob(elided[0].blob).unwrap().1.len();
    let cost = 200 * 200 * 4 + png;
    // How many are put back, and what is left of the allowance.
    let put_back = |elided: Vec<ElidedPixels>, allowance: usize| {
        let mut source = SnapshotSource::new(library, elided, Arc::clone(vt.image_store()));
        assert_eq!(source.allowance, MAX_PUT_BACK_BYTES);
        source.allowance = allowance;
        let (mut out, mut buf) = (Vec::new(), vec![0; 1 << 20]);
        while let n @ 1.. = source.read(&mut buf) {
            out.extend_from_slice(&buf[..n]);
        }
        (count(&records_of(&out), TAG_PIXELS), source.allowance)
    };
    assert_eq!(put_back(elided.clone(), 3 * cost), (3, 0));
    assert_eq!(put_back(elided.clone(), 3 * cost - 1), (2, cost - 1));
    // One that lies about its length is not even decoded.
    let mut lying = hostile.clone();
    lying[library.len() + 2] ^= 1;
    assert_eq!(put_back(ElidedPixels::split(&lying).1, 3 * cost), (2, cost));
}

#[test]
fn each_part_of_a_snapshot_is_kept_down_to_the_last_size_it_fits_in() {
    let whole = |vt: &GhosttyEngine| vt.export_keyframe(WHOLE).snapshot.unwrap();

    let mut sending = engine();
    feed(&mut sending, image("a=T,f=32,i=8,s=50,v=50,m=1", &pixels(1, 50, 30, 4)));
    let fits = whole(&sending).len() + TABLE_END;
    assert!(!sending.export_keyframe(fits).transfer_dropped && sending.export_keyframe(fits - 1).transfer_dropped);

    // What an image being sent takes is not there for the pixels of another.
    let mut both = engine();
    feed(&mut both, rgba(1, 1, 50, 50));
    feed(&mut both, image("a=T,f=32,i=8,s=50,v=50,m=1", &pixels(1, 50, 30, 4)));
    let blobs = |max: usize| {
        let export = both.export_keyframe(max);
        assert!(!export.transfer_dropped && export.snapshot.unwrap().len() <= max);
        export.blobs.len()
    };
    let fits = whole(&both).len() + TABLE_END;
    assert_eq!((blobs(fits), blobs(fits - 1)), (0, 1));

    let mut shown = engine();
    feed(&mut shown, rgba(1, 1, 50, 50));
    let snapshot = whole(&shown);
    let fits = snapshot.len() + TABLE_END;
    assert_eq!(shown.export_keyframe(fits).blobs, []);
    assert_eq!(shown.export_keyframe(fits - 1).blobs.len(), 1);
    // Without the pixels, there has to be room for what names them.
    let without = snapshot.len() - (28 + 50 * 50 * 4);
    let export = shown.export_keyframe(without + 60 + TABLE_END);
    assert_eq!((export.blobs.len(), export.snapshot.unwrap().len()), (1, without + 60 + TABLE_END));
    let export = shown.export_keyframe(without + 60 + TABLE_END - 1);
    assert_eq!((export.blobs.len(), export.snapshot.unwrap().len()), (0, without));

    for id in 2..=3 {
        feed(&mut shown, rgba(id, id as u8, 50, 50));
    }
    let without = whole(&shown).len() - 3 * (28 + 50 * 50 * 4);
    assert_eq!(shown.export_keyframe(without + 3 * 60 + TABLE_END).blobs.len(), 3);
    assert_eq!(shown.export_keyframe(without + 3 * 60 + TABLE_END - 1).blobs.len(), 2);
}

/// What cannot fit is not even held until the end, but anything that could is.
#[test]
fn a_cut_holds_no_more_of_history_or_pixels_than_its_size() {
    let mut vt = engine();
    feed(&mut vt, rgba(1, 1, 50, 50));
    feed(&mut vt, rgba(2, 2, 50, 50));
    let library = vt.export_snapshot(WHOLE).unwrap();
    let records: Vec<Vec<u8>> =
        records_of(KittyTrailer::split(&library).0).iter().map(|r| r.bytes().to_vec()).collect();
    let size = 28 + 50 * 50 * 4;
    let pixels = records.iter().filter(|r| r[..2] == TAG_PIXELS.to_le_bytes() && r.len() == size);
    assert_eq!(pixels.count(), 2);
    for (max, images) in [(2 * size, 2), (2 * size - 1, 1), (size, 1), (size - 1, 0)] {
        // Nothing can be stored until the snapshot is over.
        let screens = cut_of(max, &records, 4096).1.screens_only(&mut |_, _, _| Some(BlobHash([7; 32]))).unwrap();
        assert_eq!(screens.images.len(), images);
        assert!(screens.images.iter().all(|&(_, _, size)| size == (50, 50)));
    }

    let page = record(TAG_PAGE, &[0, 0, 5, 0, 1, 2, 3, 4]);
    let placed = record(TAG_PINNED, &[9; 30]);
    let history = [
        record(TAG_READY, &[]),
        record(TAG_HISTORY, &[0, 0, 3, 0, 0, 0]),
        page.clone(),
        placed.clone(),
        page.clone(),
        placed.clone(),
        record(TAG_PAGE, &[0, 0, 5, 0]),
        record(TAG_FINISH, &[]),
    ];
    let first = page.len() + placed.len();
    for (max, pages) in [(page.len() - 1, 0), (page.len(), 1), (first + page.len() - 1, 1), (first + page.len(), 2)] {
        let screens = cut_of(max, &history, 4096).1.screens_only(&mut |_, _, _| None).unwrap();
        let kept = records_of(&screens.bytes);
        assert_eq!(
            (count(&kept, TAG_PAGE), count(&kept, TAG_PINNED)),
            (pages, pages),
            "older pages are not taken either"
        );
    }
}

#[test]
fn an_entry_whose_record_would_not_be_whole_is_left_out() {
    let mut vt = engine();
    feed(&mut vt, "text");
    feed(&mut vt, rgba(1, 1, 200, 200));
    let mut snapshot = vt.export_keyframe(20_000).snapshot.unwrap();
    let library = ElidedPixels::split(KittyTrailer::split(&snapshot).0).0.len();
    // The record's length, one more than its pixels.
    snapshot[library + 2] += 1;
    let restored = restore(&vt, &snapshot, &vt.export_keyframe(20_000).blobs);
    assert_eq!(restored.images(), []);
    assert_eq!(texts(&all_rows(&restored)), texts(&all_rows(&vt)));
}
