//! Unit & integration tests for Space Lens accounting, Top-K collapse, layouts, and
//! `.photoslibrary` safety enforcement inside `RUSTYCLEAN_JAIL`.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};

use tokio_util::sync::CancellationToken;

use super::layout::{compute_bubble_layout, compute_treemap_layout};
use super::*;
use crate::model::ActionKind;
use crate::safety::{SafetyGuard, Violation};
use crate::scanner::EventSink;
use crate::walker::WalkConfig;

#[test]
fn hardlink_pair_is_counted_once() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a.bin");
    let b = dir.path().join("b.bin");
    fs::write(&a, vec![1u8; 8192]).unwrap();
    fs::hard_link(&a, &b).unwrap();

    let tree = SpaceTree::scan(
        dir.path(),
        DEFAULT_TOP_K,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    assert_eq!(tree.root_node().logical, 8192);
    assert!(tree.root_node().allocated <= 8192);
}

#[test]
fn sparse_file_has_allocated_less_than_logical() {
    let dir = tempfile::tempdir().unwrap();
    let sparse = dir.path().join("sparse.raw");
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&sparse)
        .unwrap();
    // Seek to 16 MiB and write 1 byte → logical ≈ 16 MiB, allocated ≈ 1 block (4 KiB).
    f.seek(SeekFrom::Start(16 * 1024 * 1024)).unwrap();
    f.write_all(&[1u8]).unwrap();
    drop(f);

    let tree = SpaceTree::scan(
        dir.path(),
        DEFAULT_TOP_K,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    assert!(tree.root_node().logical >= 16 * 1024 * 1024);
    assert!(
        tree.root_node().allocated < tree.root_node().logical,
        "expected allocated ({}) < logical ({})",
        tree.root_node().allocated,
        tree.root_node().logical
    );
}

#[test]
fn top_k_collapse_groups_tail_into_synthetic_node() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..12 {
        fs::write(dir.path().join(format!("f_{i:02}.dat")), vec![0u8; 4096]).unwrap();
    }

    let tree = SpaceTree::scan(
        dir.path(),
        5,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    let children = tree.children_of(0);
    // 5 kept + 1 synthetic collapsed node = 6
    assert_eq!(children.len(), 6);
    let last = &tree.nodes[*children.last().unwrap() as usize];
    assert_eq!(last.kind, NodeKind::Collapsed);
    assert_eq!(last.collapsed_count, 7);
    assert!(
        tree.name_of(*children.last().unwrap())
            .contains("7 smaller items")
    );
}

#[test]
fn photoslibrary_is_leaf_in_space_lens_and_denylisted_by_guard() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let pics = home.join("Pictures");
    let lib = pics.join("My.photoslibrary");
    fs::create_dir_all(lib.join("originals")).unwrap();
    fs::write(lib.join("originals/img.heic"), vec![9u8; 8192]).unwrap();

    let tree = SpaceTree::scan(
        &pics,
        DEFAULT_TOP_K,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    let children = tree.children_of(0);
    assert_eq!(children.len(), 1);
    let bundle = &tree.nodes[children[0] as usize];
    assert_eq!(bundle.kind, NodeKind::PackageBundle);
    assert_eq!(bundle.logical, 8192);
    assert!(tree.children_of(children[0]).is_empty());

    // SafetyGuard must strictly refuse deleting the .photoslibrary or anything inside it.
    let guard = SafetyGuard::builder(&home)
        .jail(&jail_path)
        .build()
        .unwrap();
    for action in ActionKind::ALL {
        assert!(matches!(
            guard.check(&lib, action, std::slice::from_ref(&pics)),
            Err(Violation::DenyListed { .. })
        ));
    }
}

#[test]
fn bubble_and_treemap_layouts_hit_test_accurately() {
    let dir = tempfile::tempdir().unwrap();
    for i in 0..8 {
        fs::write(
            dir.path().join(format!("item_{i}.bin")),
            vec![1u8; (i + 1) * 4096],
        )
        .unwrap();
    }

    let tree = SpaceTree::scan(
        dir.path(),
        DEFAULT_TOP_K,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );

    let bubbles = compute_bubble_layout(&tree, 0, 800.0, 600.0);
    assert_eq!(bubbles.items.len(), 8);
    for b in &bubbles.items {
        assert_eq!(bubbles.hit_test(b.x, b.y), Some(b.node_id));
    }

    let tm = compute_treemap_layout(&tree, 0, 800.0, 600.0);
    assert_eq!(tm.items.len(), 8);
    for r in &tm.items {
        assert_eq!(
            tm.hit_test(r.x + r.w * 0.5, r.y + r.h * 0.5),
            Some(r.node_id)
        );
    }
}

#[test]
fn prune_paths_updates_ancestors_and_unlinks_top_down() {
    let dir = tempfile::tempdir().unwrap();
    let keep = dir.path().join("keep");
    let drop_dir = dir.path().join("models").join("manifests-v2");
    fs::create_dir_all(&keep).unwrap();
    fs::create_dir_all(&drop_dir).unwrap();
    fs::write(keep.join("a.bin"), vec![1u8; 4096]).unwrap();
    fs::write(drop_dir.join("m.json"), vec![2u8; 2048]).unwrap();

    let mut tree = SpaceTree::scan(
        dir.path(),
        DEFAULT_TOP_K,
        &NoopApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    assert_eq!(tree.root_node().logical, 4096 + 2048);
    assert!(tree.find_node_by_path(&drop_dir).is_some());

    let pruned = tree.prune_paths(&[drop_dir.clone()]);
    assert_eq!(pruned, 1);
    assert_eq!(tree.root_node().logical, 4096);
    assert!(tree.find_node_by_path(&drop_dir).is_none());
    assert!(tree.find_node_by_path(&keep).is_some());
}
