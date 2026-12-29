//! Large & Old Files analyzer: configurable min size (default 100 MiB), age buckets
//! (`< 1 month`, `1–6 months`, `6–12 months`, `> 1 year` via Spotlight `kMDItemLastUsedDate`
//! with `mtime` fallback), and file-type grouping.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::is_inside_photos_library;
use crate::model::ModuleId;
use crate::scanner::EventSink;
use crate::walker::{WalkConfig, walk_dir};

/// Default minimum size for Large & Old files (100 MiB).
pub const DEFAULT_LARGE_MIN_SIZE: u64 = 100 * 1024 * 1024;

/// Age bucket classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgeBucket {
    /// Accessed/modified within the last 30 days.
    Under1Month,
    /// 30 to 180 days ago.
    OneToSixMonths,
    /// 180 to 365 days ago.
    SixToTwelveMonths,
    /// More than 365 days ago.
    Over1Year,
}

impl AgeBucket {
    /// Classifies an age in days.
    pub fn from_days(days: u64) -> Self {
        if days < 30 {
            AgeBucket::Under1Month
        } else if days < 180 {
            AgeBucket::OneToSixMonths
        } else if days < 365 {
            AgeBucket::SixToTwelveMonths
        } else {
            AgeBucket::Over1Year
        }
    }

    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            AgeBucket::Under1Month => "< 1 month",
            AgeBucket::OneToSixMonths => "1–6 months",
            AgeBucket::SixToTwelveMonths => "6–12 months",
            AgeBucket::Over1Year => "> 1 year",
        }
    }
}

/// High-level file type category derived from UTI / extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCategory {
    Video,
    Audio,
    Image,
    Archive,
    DiskImage,
    Document,
    Code,
    Other,
}

impl FileCategory {
    /// Classifies a path by extension.
    pub fn from_path(path: &Path) -> Self {
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            return FileCategory::Other;
        };
        match ext.to_ascii_lowercase().as_str() {
            "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" => FileCategory::Video,
            "mp3" | "wav" | "flac" | "aac" | "m4a" | "aiff" => FileCategory::Audio,
            "jpg" | "jpeg" | "png" | "heic" | "dng" | "cr2" | "nef" | "psd" | "tif" | "tiff"
            | "webp" => FileCategory::Image,
            "zip" | "tar" | "gz" | "tgz" | "bz2" | "xz" | "7z" | "rar" | "zst" => {
                FileCategory::Archive
            }
            "dmg" | "iso" | "img" | "sparseimage" | "sparsebundle" | "vmdk" | "raw" => {
                FileCategory::DiskImage
            }
            "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "pages" | "key" | "csv" => {
                FileCategory::Document
            }
            "rs" | "py" | "ts" | "js" | "c" | "cpp" | "swift" | "go" | "java" | "json"
            | "sqlite" => FileCategory::Code,
            _ => FileCategory::Other,
        }
    }
}

/// Platform hook for Spotlight `kMDItemLastUsedDate` lookup.
pub trait LastUsedProbe: Send + Sync {
    /// Returns the last-used Unix timestamp in seconds, or `None` to fall back to `mtime`.
    fn last_used_secs(&self, path: &Path) -> Option<i64>;
}

/// No-op probe that always falls back to `mtime`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MtimeOnlyProbe;

impl LastUsedProbe for MtimeOnlyProbe {
    fn last_used_secs(&self, _path: &Path) -> Option<i64> {
        None
    }
}

/// One large file item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeOldFile {
    /// File path.
    pub path: PathBuf,
    /// Logical file size.
    pub logical: u64,
    /// Allocated disk size.
    pub allocated: u64,
    /// Age in days (from `kMDItemLastUsedDate` when available, else `mtime`).
    pub age_days: u64,
    /// Age bucket.
    pub bucket: AgeBucket,
    /// File category.
    pub category: FileCategory,
}

/// Output of [`find_large_old`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LargeOldReport {
    /// Root path scanned.
    pub root: PathBuf,
    /// Minimum size threshold used.
    pub min_size: u64,
    /// Matching files sorted by allocated size descending.
    pub items: Vec<LargeOldFile>,
    /// Total allocated bytes per age bucket.
    pub bytes_by_bucket: BTreeMap<AgeBucket, u64>,
    /// Total allocated bytes per file category.
    pub bytes_by_category: BTreeMap<FileCategory, u64>,
    /// Total allocated bytes across all matching items.
    pub total_allocated: u64,
    /// `true` if cancelled.
    pub cancelled: bool,
}

/// Scans `root` for regular files with allocated or logical size `>= min_size`.
pub fn find_large_old(
    root: &Path,
    min_size: u64,
    last_used: &dyn LastUsedProbe,
    walk_config: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> LargeOldReport {
    let module = ModuleId("clutter.large_old".into());
    let walk = walk_dir(root, &module, walk_config, None, sink, cancel);
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut report = LargeOldReport {
        root: root.to_path_buf(),
        min_size,
        cancelled: walk.cancelled || cancel.is_cancelled(),
        ..LargeOldReport::default()
    };

    for entry in walk.entries {
        if entry.is_dir
            || entry.is_symlink
            || is_inside_photos_library(&entry.path)
            || entry.sizes.allocated.max(entry.sizes.logical) < min_size
        {
            continue;
        }
        let ts = last_used
            .last_used_secs(&entry.path)
            .unwrap_or(entry.mtime_secs);
        let age_days = (now_secs.saturating_sub(ts).max(0) as u64) / 86_400;
        let bucket = AgeBucket::from_days(age_days);
        let category = FileCategory::from_path(&entry.path);

        *report.bytes_by_bucket.entry(bucket).or_insert(0) += entry.sizes.allocated;
        *report.bytes_by_category.entry(category).or_insert(0) += entry.sizes.allocated;
        report.total_allocated = report.total_allocated.saturating_add(entry.sizes.allocated);

        report.items.push(LargeOldFile {
            path: entry.path,
            logical: entry.sizes.logical,
            allocated: entry.sizes.allocated,
            age_days,
            bucket,
            category,
        });
    }

    report.items.sort_by_key(|f| std::cmp::Reverse(f.allocated));
    report
}

/// Parses human-friendly byte size strings (`100M`, `1G`, `500K`, or plain bytes).
pub fn parse_size_arg(s: &str) -> Result<u64, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("empty size".into());
    }
    let upper = trimmed.to_ascii_uppercase();
    let (num_str, mult) =
        if let Some(n) = upper.strip_suffix("GB").or_else(|| upper.strip_suffix('G')) {
            (n, 1024u64 * 1024 * 1024)
        } else if let Some(n) = upper.strip_suffix("MB").or_else(|| upper.strip_suffix('M')) {
            (n, 1024u64 * 1024)
        } else if let Some(n) = upper.strip_suffix("KB").or_else(|| upper.strip_suffix('K')) {
            (n, 1024u64)
        } else if let Some(n) = upper.strip_suffix('B') {
            (n, 1u64)
        } else {
            (upper.as_str(), 1u64)
        };
    let n: u64 = num_str
        .trim()
        .parse()
        .map_err(|e| format!("invalid size '{s}': {e}"))?;
    Ok(n.saturating_mul(mult))
}
