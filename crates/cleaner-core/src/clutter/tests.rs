//! Tests for 3-stage dedup, hardlink collapsing, APFS clone annotation, keep-one invariant,
//! BK-tree similar-photo clustering, `.photoslibrary` exclusion, and Large & Old buckets.

use std::fs;
use std::path::Path;

use image::{Rgb, RgbImage};
use tokio_util::sync::CancellationToken;

use super::duplicates::{DupConfig, KeepStrategy, find_duplicates};
use super::large_old::{AgeBucket, FileCategory, MtimeOnlyProbe, find_large_old, parse_size_arg};
use super::photos::{RustImageDecoder, find_similar_photos};
use crate::model::ActionKind;
use crate::safety::{SafetyGuard, Violation};
use crate::scanner::EventSink;
use crate::space_lens::{ApfsMeta, ApfsProbe, NoopApfsProbe};
use crate::walker::WalkConfig;

struct MockCloneProbe;
impl ApfsProbe for MockCloneProbe {
    fn probe(&self, path: &Path) -> ApfsMeta {
        if path.to_string_lossy().contains("clone") {
            ApfsMeta {
                private_size: Some(0),
                may_share_blocks: true,
                dataless: false,
            }
        } else {
            ApfsMeta::default()
        }
    }
}

#[test]
fn dedup_3stage_corpus_hardlinks_clones_and_keep_one_invariant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // 1. Identical pair + hardlink to one of them (hardlink must be collapsed, NOT a 3rd dup).
    let payload_a = vec![0x11u8; 40_000];
    fs::write(root.join("dup_a.bin"), &payload_a).unwrap();
    fs::write(root.join("dup_b_clone.bin"), &payload_a).unwrap();
    fs::hard_link(root.join("dup_a.bin"), root.join("dup_a_hardlink.bin")).unwrap();

    // 2. Same size, different first bytes.
    let mut diff_head = payload_a.clone();
    diff_head[0] = 0x99;
    fs::write(root.join("diff_head.bin"), &diff_head).unwrap();

    // 3. Same size & same first 16 KiB, different tail.
    let mut diff_tail = payload_a.clone();
    diff_tail[39_999] = 0xEE;
    fs::write(root.join("diff_tail.bin"), &diff_tail).unwrap();

    // 4. Same size, same head AND same tail, different middle (caught by Stage 3 full blake3!).
    let mut diff_mid = payload_a.clone();
    diff_mid[20_000] = 0x77;
    fs::write(root.join("diff_mid.bin"), &diff_mid).unwrap();

    // 5. Tiny 0-byte and <1 KiB duplicates (must be skipped by default min_size = 1024).
    fs::write(root.join("tiny1.bin"), b"abc").unwrap();
    fs::write(root.join("tiny2.bin"), b"abc").unwrap();

    let report = find_duplicates(
        root,
        &DupConfig::default(),
        &MockCloneProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );

    assert_eq!(report.hardlinks_collapsed, 1);
    assert_eq!(report.groups.len(), 1);
    let group = &report.groups[0];
    assert_eq!(group.files.len(), 2);

    // APFS clone annotation check.
    let clone_file = group
        .files
        .iter()
        .find(|f| f.path.ends_with("dup_b_clone.bin"))
        .unwrap();
    assert!(clone_file.is_clone);
    assert_eq!(
        clone_file.clone_note.as_deref(),
        Some("clone, reclaims ~0 B")
    );
    assert_eq!(clone_file.reclaimable, 0);

    // Keep-at-least-one invariant across all auto-select strategies.
    for strategy in [
        KeepStrategy::Newest,
        KeepStrategy::Oldest,
        KeepStrategy::ShortestPath,
        KeepStrategy::PreferFolder(root.to_path_buf()),
    ] {
        let sel = group.auto_select(&strategy);
        assert_eq!(sel.len(), 1);
        assert!(group.keeps_at_least_one(&sel));
    }
    let all_selected = group.files.iter().map(|f| f.path.clone()).collect();
    assert!(!group.keeps_at_least_one(&all_selected));
}

#[test]
fn similar_photos_clusters_resized_recompressed_and_skips_photoslibrary() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let pics = home.join("Pictures");
    fs::create_dir_all(&pics).unwrap();

    // Create a textured gradient photo (256x256 PNG) and a resized JPEG recompression of it.
    let mut img1 = RgbImage::new(256, 256);
    for y in 0..256 {
        for x in 0..256 {
            let r = ((x * 255) / 255) as u8;
            let g = ((y * 255) / 255) as u8;
            let b = (((x + y) / 2) % 256) as u8;
            img1.put_pixel(x, y, Rgb([r, g, b]));
        }
    }
    let high_res = pics.join("sunset_orig.png");
    img1.save(&high_res).unwrap();

    let low_res = pics.join("sunset_small.jpg");
    image::DynamicImage::ImageRgb8(img1)
        .resize(128, 128, image::imageops::FilterType::Triangle)
        .save(&low_res)
        .unwrap();

    // Create a visually completely different checkerboard image (should NOT cluster with sunset).
    let mut img2 = RgbImage::new(128, 128);
    for y in 0..128 {
        for x in 0..128 {
            let v = if ((x / 16) + (y / 16)) % 2 == 0 {
                255
            } else {
                0
            };
            img2.put_pixel(x, y, Rgb([v, 255 - v, v]));
        }
    }
    img2.save(pics.join("checkerboard.png")).unwrap();

    // Put a copy inside a .photoslibrary — must be excluded from scanning AND deny-listed!
    let plib = pics.join("Photos Library.photoslibrary");
    fs::create_dir_all(plib.join("originals")).unwrap();
    fs::copy(&high_res, plib.join("originals/in_lib.png")).unwrap();

    let report = find_similar_photos(
        &pics,
        8,
        None,
        &RustImageDecoder,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );

    assert_eq!(report.photos_scanned, 3);
    assert_eq!(report.photos_libraries_skipped, vec![plib.clone()]);
    assert_eq!(report.clusters.len(), 1);
    let cluster = &report.clusters[0];
    assert_eq!(cluster.photos.len(), 2);
    assert_eq!(cluster.photos[cluster.best_shot_index].path, high_res);

    // SafetyGuard strictly denies deleting the .photoslibrary.
    let guard = SafetyGuard::builder(&home)
        .jail(&jail_path)
        .build()
        .unwrap();
    assert!(matches!(
        guard.check(&plib, ActionKind::Trash, std::slice::from_ref(&pics)),
        Err(Violation::DenyListed { .. })
    ));
}

#[test]
fn large_old_categorizes_and_parses_size_args() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("movie.mp4"), vec![0u8; 20_000]).unwrap();
    fs::write(dir.path().join("backup.zip"), vec![0u8; 15_000]).unwrap();
    fs::write(dir.path().join("small.txt"), b"tiny").unwrap();

    let rep = find_large_old(
        dir.path(),
        10_000,
        &MtimeOnlyProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    assert_eq!(rep.items.len(), 2);
    assert_eq!(rep.items[0].category, FileCategory::Video);
    assert_eq!(rep.items[1].category, FileCategory::Archive);
    assert_eq!(rep.items[0].bucket, AgeBucket::Under1Month);

    assert_eq!(parse_size_arg("100M").unwrap(), 100 * 1024 * 1024);
    assert_eq!(parse_size_arg("2GB").unwrap(), 2 * 1024 * 1024 * 1024);
    assert_eq!(parse_size_arg("4096").unwrap(), 4096);
    assert!(NoopApfsProbe.probe(dir.path()).private_size.is_none());
}

#[test]
fn duplicates_emits_three_stage_progress_and_counts() {
    use std::sync::{Arc, Mutex};

    use crate::scanner::ScanEvent;

    let dir = tempfile::TempDir::new().unwrap();
    let payload = vec![0x42u8; 4096];
    fs::write(dir.path().join("a.bin"), &payload).unwrap();
    fs::write(dir.path().join("b.bin"), &payload).unwrap();
    fs::write(dir.path().join("unique.bin"), vec![0x11u8; 2048]).unwrap();

    let stages = Arc::new(Mutex::new(Vec::<String>::new()));
    let stages_clone = Arc::clone(&stages);
    let sink = EventSink::new(move |ev| {
        if let ScanEvent::Progress { module, .. } = ev {
            stages_clone.lock().unwrap().push(module.0);
        }
    });

    let rep = find_duplicates(
        dir.path(),
        &DupConfig::default(),
        &NoopApfsProbe,
        &WalkConfig::default(),
        &sink,
        &CancellationToken::new(),
    );

    assert_eq!(rep.files_scanned, 3);
    assert_eq!(rep.groups.len(), 1);
    let seen = stages.lock().unwrap();
    assert!(seen.iter().any(|s| s == "clutter.duplicates.stage1"));
    assert!(seen.iter().any(|s| s == "clutter.duplicates.stage2"));
    assert!(seen.iter().any(|s| s == "clutter.duplicates.stage3"));
}
