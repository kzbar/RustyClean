//! 3-stage exact duplicate finder:
//! 1. Size grouping (skip 0-byte & `< min_size`, collapse hardlinks by `(dev, ino)` first).
//! 2. Partial `blake3` hash (first/last 16 KiB + size; 64 KiB windows for files `> 1 GiB`).
//! 3. Full `blake3` hash (`mmap` + `update_rayon` for files `≥ 128 MiB`).

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::is_inside_photos_library;
use crate::model::ModuleId;
use crate::scanner::{EventSink, ScanEvent, SkipReason};
use crate::space_lens::ApfsProbe;
use crate::walker::{WalkConfig, WalkEntry, walk_dir};

/// Default minimum file size for duplicate scanning (1 KiB).
pub const DEFAULT_DUP_MIN_SIZE: u64 = 1024;

/// Partial hash window for files ≤ 1 GiB (16 KiB head + 16 KiB tail).
const PARTIAL_WINDOW_SMALL: u64 = 16 * 1024;
/// Partial hash window for files > 1 GiB (64 KiB head + 64 KiB tail).
const PARTIAL_WINDOW_LARGE: u64 = 64 * 1024;
/// Threshold above which the 64 KiB partial hash window is used (1 GiB).
const LARGE_PARTIAL_THRESHOLD: u64 = 1024 * 1024 * 1024;
/// Threshold above which `blake3` uses `mmap` + `update_rayon` (128 MiB).
const MMAP_RAYON_THRESHOLD: u64 = 128 * 1024 * 1024;

/// Configuration for [`find_duplicates`].
#[derive(Debug, Clone)]
pub struct DupConfig {
    /// Minimum logical file size in bytes (default 1 KiB; 0-byte files are always skipped).
    pub min_size: u64,
}

impl Default for DupConfig {
    fn default() -> Self {
        Self {
            min_size: DEFAULT_DUP_MIN_SIZE,
        }
    }
}

/// Auto-selection strategy deciding which single file to KEEP in each duplicate group.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum KeepStrategy {
    /// Keep the most recently modified file.
    #[default]
    Newest,
    /// Keep the oldest modified file.
    Oldest,
    /// Keep the file with the shortest path length.
    ShortestPath,
    /// Prefer keeping a file inside this folder (falling back to newest).
    PreferFolder(PathBuf),
}

/// One file inside a [`DuplicateGroup`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateFile {
    /// File path.
    pub path: PathBuf,
    /// Logical file size.
    pub size: u64,
    /// Allocated disk size (`st_blocks * 512`).
    pub allocated: u64,
    /// APFS reclaimable size (`ATTR_CMNEXT_PRIVATESIZE`).
    pub reclaimable: u64,
    /// `true` if this file is an APFS copy-on-write clone (`reclaimable ≪ size`).
    pub is_clone: bool,
    /// Human-readable clone annotation when `is_clone` is true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clone_note: Option<String>,
    /// Modification time in Unix seconds.
    pub mtime_secs: i64,
}

/// A group of 2 or more byte-identical files (excluding hardlink aliases).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DuplicateGroup {
    /// Full `blake3` hex digest.
    pub hash_hex: String,
    /// Logical size of each file in the group.
    pub file_size: u64,
    /// Identical files (always `len() >= 2`).
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    /// Returns the index of the file to KEEP according to `strategy`.
    pub fn keep_index(&self, strategy: &KeepStrategy) -> usize {
        if self.files.is_empty() {
            return 0;
        }
        match strategy {
            KeepStrategy::Newest => self
                .files
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    a.mtime_secs
                        .cmp(&b.mtime_secs)
                        .then_with(|| b.path.cmp(&a.path))
                })
                .map_or(0, |(i, _)| i),
            KeepStrategy::Oldest => self
                .files
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.mtime_secs
                        .cmp(&b.mtime_secs)
                        .then_with(|| a.path.cmp(&b.path))
                })
                .map_or(0, |(i, _)| i),
            KeepStrategy::ShortestPath => self
                .files
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| {
                    a.path
                        .as_os_str()
                        .len()
                        .cmp(&b.path.as_os_str().len())
                        .then_with(|| a.path.cmp(&b.path))
                })
                .map_or(0, |(i, _)| i),
            KeepStrategy::PreferFolder(folder) => self
                .files
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    let a_in = a.path.starts_with(folder);
                    let b_in = b.path.starts_with(folder);
                    a_in.cmp(&b_in)
                        .then_with(|| a.mtime_secs.cmp(&b.mtime_secs))
                })
                .map_or(0, |(i, _)| i),
        }
    }

    /// Returns the set of duplicate file paths to mark for removal, guaranteeing at least
    /// one file (the kept file) is NOT in the returned set.
    pub fn auto_select(&self, strategy: &KeepStrategy) -> HashSet<PathBuf> {
        let keep = self.keep_index(strategy);
        self.files
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != keep)
            .map(|(_, f)| f.path.clone())
            .collect()
    }

    /// Enforces the keep-at-least-one invariant: returns `true` iff at least one file in
    /// this group is NOT selected for deletion.
    pub fn keeps_at_least_one(&self, selected: &HashSet<PathBuf>) -> bool {
        self.files.iter().any(|f| !selected.contains(&f.path))
    }
}

/// Output of [`find_duplicates`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicateReport {
    /// Root path scanned.
    pub root: PathBuf,
    /// Duplicate groups sorted by reclaimable waste descending.
    pub groups: Vec<DuplicateGroup>,
    /// Total redundant allocated bytes (all copies minus one per group).
    pub redundant_allocated_bytes: u64,
    /// Total redundant APFS reclaimable bytes.
    pub redundant_reclaimable_bytes: u64,
    /// Number of regular files examined during Stage 1.
    #[serde(default)]
    pub files_scanned: u64,
    /// Total number of skipped paths during traversal.
    #[serde(default)]
    pub skipped_total: u64,
    /// Number of paths skipped specifically due to TCC / Full Disk Access.
    #[serde(default)]
    pub skipped_tcc: u64,
    /// Number of hardlink aliases collapsed before grouping.
    pub hardlinks_collapsed: u64,
    /// Number of Photos libraries skipped for safety.
    pub photos_libraries_skipped: u64,
    /// `true` if cancelled before completion.
    pub cancelled: bool,
}

/// Runs the 3-stage `blake3` exact duplicate pipeline on `root`.
pub fn find_duplicates(
    root: &Path,
    config: &DupConfig,
    apfs: &dyn ApfsProbe,
    walk_config: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> DuplicateReport {
    let min_size = config.min_size.max(1);
    let stage1_mod = ModuleId("clutter.duplicates.stage1".into());
    let stage2_mod = ModuleId("clutter.duplicates.stage2".into());
    let stage3_mod = ModuleId("clutter.duplicates.stage3".into());

    sink.emit(ScanEvent::Progress {
        module: stage1_mod.clone(),
        items: 0,
        bytes: 0,
        current: Some(root.to_path_buf()),
    });
    let walk = walk_dir(root, &stage1_mod, walk_config, None, sink, cancel);
    let skipped_total = walk.skipped.len() as u64;
    let skipped_tcc = walk
        .skipped
        .iter()
        .filter(|s| matches!(s.reason, SkipReason::TccDenied))
        .count() as u64;

    // Stage 1: Group regular files by size, collapsing hardlinks by (dev, ino) first.
    let mut by_size: HashMap<u64, Vec<WalkEntry>> = HashMap::new();
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::new();
    let mut hardlinks_collapsed = 0u64;
    let mut files_scanned = 0u64;
    let mut skipped_photos: HashSet<PathBuf> = HashSet::new();

    for entry in walk.entries {
        if cancel.is_cancelled() {
            return DuplicateReport {
                root: root.to_path_buf(),
                files_scanned,
                skipped_total,
                skipped_tcc,
                hardlinks_collapsed,
                photos_libraries_skipped: skipped_photos.len() as u64,
                cancelled: true,
                ..DuplicateReport::default()
            };
        }
        if is_inside_photos_library(&entry.path) {
            if entry.is_dir {
                skipped_photos.insert(entry.path);
            }
            continue;
        }
        if entry.is_dir || entry.is_symlink || entry.sizes.logical < min_size {
            continue;
        }
        files_scanned += 1;
        if entry.nlink > 1 && !seen_inodes.insert((entry.dev, entry.ino)) {
            hardlinks_collapsed += 1;
            continue;
        }
        by_size.entry(entry.sizes.logical).or_default().push(entry);
    }

    let stage1_candidates: Vec<WalkEntry> = by_size
        .into_values()
        .filter(|g| g.len() >= 2)
        .flatten()
        .collect();

    // Stage 2: Partial blake3 hash (first/last 16 KiB or 64 KiB + size).
    if !stage1_candidates.is_empty() && !cancel.is_cancelled() {
        sink.emit(ScanEvent::Progress {
            module: stage2_mod.clone(),
            items: 0,
            bytes: 0,
            current: stage1_candidates.first().map(|e| e.path.clone()),
        });
    }
    let partial_hashed: Vec<((u64, [u8; 32]), WalkEntry)> = stage1_candidates
        .into_par_iter()
        .filter_map(|entry| {
            if cancel.is_cancelled() {
                return None;
            }
            sink.record_progress(
                &stage2_mod,
                1,
                entry.sizes.logical,
                Some(entry.path.clone()),
            );
            let digest = partial_blake3(&entry.path, entry.sizes.logical).ok()?;
            Some(((entry.sizes.logical, digest), entry))
        })
        .collect();

    if cancel.is_cancelled() {
        return DuplicateReport {
            root: root.to_path_buf(),
            files_scanned,
            skipped_total,
            skipped_tcc,
            hardlinks_collapsed,
            photos_libraries_skipped: skipped_photos.len() as u64,
            cancelled: true,
            ..DuplicateReport::default()
        };
    }

    let mut by_partial: HashMap<(u64, [u8; 32]), Vec<WalkEntry>> = HashMap::new();
    for (key, entry) in partial_hashed {
        by_partial.entry(key).or_default().push(entry);
    }

    let stage2_candidates: Vec<WalkEntry> = by_partial
        .into_values()
        .filter(|g| g.len() >= 2)
        .flatten()
        .collect();

    // Stage 3: Full blake3 hash (mmap + update_rayon for >= 128 MiB).
    if !stage2_candidates.is_empty() && !cancel.is_cancelled() {
        sink.emit(ScanEvent::Progress {
            module: stage3_mod.clone(),
            items: 0,
            bytes: 0,
            current: stage2_candidates.first().map(|e| e.path.clone()),
        });
    }
    let full_hashed: Vec<((u64, [u8; 32]), WalkEntry)> = stage2_candidates
        .into_par_iter()
        .filter_map(|entry| {
            if cancel.is_cancelled() {
                return None;
            }
            sink.record_progress(
                &stage3_mod,
                1,
                entry.sizes.logical,
                Some(entry.path.clone()),
            );
            let digest = full_blake3(&entry.path, entry.sizes.logical).ok()?;
            Some(((entry.sizes.logical, digest), entry))
        })
        .collect();

    let mut by_full: HashMap<(u64, [u8; 32]), Vec<WalkEntry>> = HashMap::new();
    for (key, entry) in full_hashed {
        by_full.entry(key).or_default().push(entry);
    }

    let mut groups = Vec::new();
    let mut redundant_allocated = 0u64;
    let mut redundant_reclaimable = 0u64;

    for ((size, digest), entries) in by_full {
        if entries.len() < 2 {
            continue;
        }
        let mut files: Vec<DuplicateFile> = entries
            .into_iter()
            .map(|e| {
                let meta = apfs.probe(&e.path);
                let allocated = e.sizes.allocated;
                let reclaimable = match meta.private_size {
                    Some(p) => p.min(allocated),
                    None => allocated,
                };
                let is_clone = meta.may_share_blocks
                    || (allocated > 0 && meta.private_size.is_some_and(|p| p < allocated / 4));
                let clone_note = if is_clone {
                    Some("clone, reclaims ~0 B".to_string())
                } else {
                    None
                };
                DuplicateFile {
                    path: e.path,
                    size,
                    allocated,
                    reclaimable,
                    is_clone,
                    clone_note,
                    mtime_secs: e.mtime_secs,
                }
            })
            .collect();
        files.sort_by(|a, b| a.path.cmp(&b.path));

        // Redundant bytes = sum of all copies minus the first copy.
        for f in files.iter().skip(1) {
            redundant_allocated = redundant_allocated.saturating_add(f.allocated);
            redundant_reclaimable = redundant_reclaimable.saturating_add(f.reclaimable);
        }

        groups.push(DuplicateGroup {
            hash_hex: blake3::Hash::from_bytes(digest).to_hex().to_string(),
            file_size: size,
            files,
        });
    }

    groups.sort_by_key(|g| std::cmp::Reverse(g.file_size * (g.files.len() as u64 - 1)));

    DuplicateReport {
        root: root.to_path_buf(),
        groups,
        redundant_allocated_bytes: redundant_allocated,
        redundant_reclaimable_bytes: redundant_reclaimable,
        files_scanned,
        skipped_total,
        skipped_tcc,
        hardlinks_collapsed,
        photos_libraries_skipped: skipped_photos.len() as u64,
        cancelled: walk.cancelled || cancel.is_cancelled(),
    }
}

/// Computes the Stage-2 partial `blake3` digest (first window + last window + file size).
pub fn partial_blake3(path: &Path, size: u64) -> io::Result<[u8; 32]> {
    let window = if size > LARGE_PARTIAL_THRESHOLD {
        PARTIAL_WINDOW_LARGE
    } else {
        PARTIAL_WINDOW_SMALL
    };
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let head_len = size.min(window) as usize;
    let mut buf = vec![0u8; head_len];
    file.read_exact(&mut buf)?;
    hasher.update(&buf);

    if size > window {
        let tail_start = size.saturating_sub(window);
        let tail_len = (size - tail_start) as usize;
        file.seek(SeekFrom::Start(tail_start))?;
        buf.resize(tail_len, 0);
        file.read_exact(&mut buf)?;
        hasher.update(&buf);
    }

    Ok(*hasher.finalize().as_bytes())
}

/// Computes the Stage-3 full `blake3` digest (`mmap` + `update_rayon` for files ≥ 128 MiB).
pub fn full_blake3(path: &Path, size: u64) -> io::Result<[u8; 32]> {
    let mut hasher = blake3::Hasher::new();
    if size >= MMAP_RAYON_THRESHOLD {
        hasher.update_mmap_rayon(path)?;
    } else {
        let mut file = File::open(path)?;
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
    }
    Ok(*hasher.finalize().as_bytes())
}
