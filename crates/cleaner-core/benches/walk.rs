//! Criterion benchmark measuring warm directory walk throughput (target: ≥ 150k entries/s).

use std::fs;
use std::path::Path;

use cleaner_core::model::ModuleId;
use cleaner_core::scanner::EventSink;
use cleaner_core::walker::{WalkConfig, build_walker_pool, walk_dir};
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio_util::sync::CancellationToken;

fn create_synthetic_tree(root: &Path, dirs: usize, files_per_dir: usize) -> u64 {
    let mut total = 1u64; // root itself
    for d in 0..dirs {
        let sub = root.join(format!("dir_{d:04}"));
        fs::create_dir_all(&sub).unwrap();
        total += 1;
        for f in 0..files_per_dir {
            fs::write(sub.join(format!("f_{f:03}.dat")), b"x").unwrap();
            total += 1;
        }
    }
    total
}

fn bench_walk(c: &mut Criterion) {
    let tmp = tempfile::tempdir().unwrap();
    // 50 dirs × 100 files = 5,051 entries (fast to set up, representative warm cache walk).
    let entry_count = create_synthetic_tree(tmp.path(), 50, 100);
    let cfg = WalkConfig::default();
    let pool = build_walker_pool(cfg.threads).unwrap();
    let module = ModuleId("bench".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    // Warm the OS dentry/vnode cache once.
    let warm = walk_dir(
        tmp.path(),
        &module,
        &cfg,
        Some(pool.clone()),
        &sink,
        &cancel,
    );
    assert_eq!(warm.entries.len() as u64, entry_count);

    let mut group = c.benchmark_group("walk");
    group.throughput(Throughput::Elements(entry_count));
    group.bench_function("warm_jwalk_5k_entries", |b| {
        b.iter(|| {
            let out = walk_dir(
                tmp.path(),
                &module,
                &cfg,
                Some(pool.clone()),
                &sink,
                &cancel,
            );
            std::hint::black_box(out.entries.len())
        });
    });

    #[cfg(target_os = "macos")]
    group.bench_function("warm_getattrlistbulk_5k_entries", |b| {
        use cleaner_core::walker::DirWalker;
        let fast = cleaner_macos::MacFastWalker;
        b.iter(|| {
            let out = fast.walk(
                tmp.path(),
                &module,
                &cfg,
                Some(pool.clone()),
                &sink,
                &cancel,
            );
            std::hint::black_box(out.entries.len())
        });
    });

    group.finish();
}

criterion_group!(benches, bench_walk);
criterion_main!(benches);
