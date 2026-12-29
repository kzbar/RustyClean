//! Criterion benchmark for the 3-stage `blake3` exact duplicate pipeline.

use std::fs;
use std::path::Path;

use cleaner_core::clutter::duplicates::{DupConfig, find_duplicates};
use cleaner_core::scanner::EventSink;
use cleaner_core::space_lens::NoopApfsProbe;
use cleaner_core::walker::WalkConfig;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use tokio_util::sync::CancellationToken;

fn create_corpus(root: &Path) -> u64 {
    let mut total_bytes = 0u64;
    // 20 duplicate pairs of 256 KiB each + 20 unique 256 KiB files = ~15 MiB corpus.
    for i in 0u8..20 {
        let mut buf = vec![i.wrapping_mul(37); 256 * 1024];
        buf[0] = i;
        buf[256 * 1024 - 1] = i ^ 0xAA;
        fs::write(root.join(format!("dup_{i:02}_a.bin")), &buf).unwrap();
        fs::write(root.join(format!("dup_{i:02}_b.bin")), &buf).unwrap();
        total_bytes += (buf.len() as u64) * 2;

        buf[256 * 1024 - 1] ^= 0xFF;
        fs::write(root.join(format!("uniq_{i:02}.bin")), &buf).unwrap();
        total_bytes += buf.len() as u64;
    }
    total_bytes
}

fn bench_dedup(c: &mut Criterion) {
    let tmp = tempfile::tempdir().unwrap();
    let total_bytes = create_corpus(tmp.path());
    let cfg = DupConfig::default();
    let walk_cfg = WalkConfig::default();
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    let mut group = c.benchmark_group("dedup");
    group.throughput(Throughput::Bytes(total_bytes));
    group.bench_function("3stage_blake3_15mib_corpus", |b| {
        b.iter(|| {
            let report =
                find_duplicates(tmp.path(), &cfg, &NoopApfsProbe, &walk_cfg, &sink, &cancel);
            std::hint::black_box(report.groups.len())
        });
    });
    group.finish();
}

criterion_group!(benches, bench_dedup);
criterion_main!(benches);
