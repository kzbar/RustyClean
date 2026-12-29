//! Similar Photo Finder: 256 px thumbnail decoding (ImageIO + pure-Rust `image` fallback),
//! 64-bit `image_hasher` DoubleGradient perceptual hashing, BK-tree clustering, and
//! best-shot suggestion (resolution → file size → Laplacian sharpness).

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use image::{DynamicImage, RgbImage};
use image_hasher::{HashAlg, HasherConfig};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::is_inside_photos_library;
use crate::model::ModuleId;
use crate::scanner::EventSink;
use crate::walker::{WalkConfig, walk_dir};

/// Default maximum Hamming distance for similar photo clustering.
pub const DEFAULT_MAX_HAMMING_DISTANCE: u32 = 8;

/// Decoded 256 px RGB thumbnail plus original image dimensions.
#[derive(Debug, Clone)]
pub struct DecodedThumbnail {
    /// Thumbnail width (≤ 256).
    pub width: u32,
    /// Thumbnail height (≤ 256).
    pub height: u32,
    /// Original full-resolution width.
    pub orig_width: u32,
    /// Original full-resolution height.
    pub orig_height: u32,
    /// Packed RGB8 pixels (`width * height * 3` bytes).
    pub rgb: Vec<u8>,
}

/// Platform hook for decoding 256 px thumbnails (respecting EXIF orientation).
pub trait ThumbnailDecoder: Send + Sync {
    /// Decodes a ≤ 256 px RGB thumbnail for `path`, or returns `None` if unsupported/corrupt.
    fn decode_256(&self, path: &Path) -> Option<DecodedThumbnail>;
}

/// Pure-Rust fallback decoder using the `image` crate (JPEG, PNG, TIFF, WebP).
#[derive(Debug, Clone, Copy, Default)]
pub struct RustImageDecoder;

impl ThumbnailDecoder for RustImageDecoder {
    fn decode_256(&self, path: &Path) -> Option<DecodedThumbnail> {
        let img = image::open(path).ok()?;
        let orig_width = img.width();
        let orig_height = img.height();
        let thumb = img.thumbnail(256, 256).to_rgb8();
        let (width, height) = thumb.dimensions();
        Some(DecodedThumbnail {
            width,
            height,
            orig_width,
            orig_height,
            rgb: thumb.into_raw(),
        })
    }
}

/// Computes a 64-bit DoubleGradient perceptual hash using `image_hasher`.
pub fn perceptual_hash(thumb: &DecodedThumbnail) -> Option<u64> {
    let rgb = RgbImage::from_raw(thumb.width, thumb.height, thumb.rgb.clone())?;
    let dyn_img = DynamicImage::ImageRgb8(rgb);
    let hasher = HasherConfig::new()
        .hash_alg(HashAlg::DoubleGradient)
        .hash_size(8, 8)
        .to_hasher();
    let hash = hasher.hash_image(&dyn_img);
    let bytes = hash.as_bytes();
    let mut arr = [0u8; 8];
    let n = bytes.len().min(8);
    arr[..n].copy_from_slice(&bytes[..n]);
    Some(u64::from_be_bytes(arr))
}

/// Computes grayscale 3×3 Laplacian variance on the thumbnail as a sharpness metric.
pub fn laplacian_sharpness(thumb: &DecodedThumbnail) -> f64 {
    let w = thumb.width as usize;
    let h = thumb.height as usize;
    if w < 3 || h < 3 || thumb.rgb.len() < w * h * 3 {
        return 0.0;
    }
    let gray: Vec<f64> = thumb
        .rgb
        .as_chunks::<3>()
        .0
        .iter()
        .map(|p| 0.299 * f64::from(p[0]) + 0.587 * f64::from(p[1]) + 0.114 * f64::from(p[2]))
        .collect();

    let mut sum = 0.0f64;
    let mut sum_sq = 0.0f64;
    let mut count = 0u64;
    for y in 1..(h - 1) {
        for x in 1..(w - 1) {
            let idx = y * w + x;
            let lap =
                gray[idx - w] + gray[idx + w] + gray[idx - 1] + gray[idx + 1] - 4.0 * gray[idx];
            sum += lap;
            sum_sq += lap * lap;
            count += 1;
        }
    }
    if count == 0 {
        return 0.0;
    }
    let mean = sum / count as f64;
    (sum_sq / count as f64 - mean * mean).max(0.0)
}

/// Burkhard-Keller tree for fast Hamming-distance neighbor search over 64-bit hashes.
#[derive(Debug, Default)]
pub struct BkTree {
    nodes: Vec<BkNode>,
}

#[derive(Debug)]
struct BkNode {
    hash: u64,
    items: Vec<usize>,
    children: Vec<(u32, usize)>,
}

impl BkTree {
    /// Inserts `(hash, item_idx)` into the tree.
    pub fn insert(&mut self, hash: u64, item_idx: usize) {
        if self.nodes.is_empty() {
            self.nodes.push(BkNode {
                hash,
                items: vec![item_idx],
                children: Vec::new(),
            });
            return;
        }
        let mut cur = 0usize;
        loop {
            let d = (self.nodes[cur].hash ^ hash).count_ones();
            if d == 0 {
                self.nodes[cur].items.push(item_idx);
                return;
            }
            if let Some(&(_, next)) = self.nodes[cur].children.iter().find(|&&(cd, _)| cd == d) {
                cur = next;
            } else {
                let new_idx = self.nodes.len();
                self.nodes.push(BkNode {
                    hash,
                    items: vec![item_idx],
                    children: Vec::new(),
                });
                self.nodes[cur].children.push((d, new_idx));
                return;
            }
        }
    }

    /// Returns all item indices whose hash is within Hamming distance `<= max_dist` of `query`.
    pub fn search(&self, query: u64, max_dist: u32) -> Vec<usize> {
        let mut out = Vec::new();
        if self.nodes.is_empty() {
            return out;
        }
        let mut stack = vec![0usize];
        while let Some(idx) = stack.pop() {
            let node = &self.nodes[idx];
            let d = (node.hash ^ query).count_ones();
            if d <= max_dist {
                out.extend_from_slice(&node.items);
            }
            let lo = d.saturating_sub(max_dist);
            let hi = d.saturating_add(max_dist);
            for &(cd, child_idx) in &node.children {
                if cd >= lo && cd <= hi {
                    stack.push(child_idx);
                }
            }
        }
        out
    }
}

/// One photo inside a [`SimilarPhotoCluster`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhotoItem {
    /// File path.
    pub path: PathBuf,
    /// Original resolution width.
    pub width: u32,
    /// Original resolution height.
    pub height: u32,
    /// Logical file size.
    pub size: u64,
    /// Allocated disk size.
    pub allocated: u64,
    /// Modification time in Unix seconds.
    pub mtime_secs: i64,
    /// 64-bit perceptual hash.
    pub phash: u64,
    /// Laplacian sharpness score on thumbnail.
    pub sharpness: f64,
    /// `true` for the suggested best shot in the cluster.
    pub is_best_shot: bool,
}

/// A cluster of visually similar photos (`len() >= 2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimilarPhotoCluster {
    /// Index of the suggested best shot in `photos`.
    pub best_shot_index: usize,
    /// Photos in this cluster.
    pub photos: Vec<PhotoItem>,
}

/// Output of [`find_similar_photos`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SimilarPhotosReport {
    /// Root path scanned.
    pub root: PathBuf,
    /// Visually similar clusters.
    pub clusters: Vec<SimilarPhotoCluster>,
    /// Total photos successfully hashed.
    pub photos_scanned: u64,
    /// Photos Libraries skipped for safety (UI advises managing them in Photos.app).
    pub photos_libraries_skipped: Vec<PathBuf>,
    /// `true` if cancelled.
    pub cancelled: bool,
}

/// Supported image extensions (HEIC/RAW handled by ImageIO on macOS; JPEG/PNG/TIFF/WebP also
/// supported by pure-Rust fallback).
pub fn is_photo_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "heic"
            | "heif"
            | "webp"
            | "tif"
            | "tiff"
            | "dng"
            | "cr2"
            | "cr3"
            | "nef"
            | "arw"
            | "raf"
            | "orf"
    )
}

/// Scans `root` for visually similar photos using `decoder`, `image_hasher`, and a [`BkTree`].
pub fn find_similar_photos(
    root: &Path,
    max_distance: u32,
    max_time_delta_secs: Option<u64>,
    decoder: &dyn ThumbnailDecoder,
    walk_config: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> SimilarPhotosReport {
    let module = ModuleId("clutter.photos".into());
    let walk = walk_dir(root, &module, walk_config, None, sink, cancel);

    let mut photo_entries = Vec::new();
    let mut skipped_libs: HashSet<PathBuf> = HashSet::new();

    for entry in walk.entries {
        if is_inside_photos_library(&entry.path) {
            if entry.is_dir
                && entry
                    .path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| {
                        e.eq_ignore_ascii_case("photoslibrary")
                            || e.eq_ignore_ascii_case("photolibrary")
                    })
            {
                skipped_libs.insert(entry.path);
            }
            continue;
        }
        if !entry.is_dir && !entry.is_symlink && is_photo_extension(&entry.path) {
            photo_entries.push(entry);
        }
    }

    let mut items: Vec<PhotoItem> = photo_entries
        .into_par_iter()
        .filter_map(|e| {
            if cancel.is_cancelled() {
                return None;
            }
            let thumb = decoder.decode_256(&e.path)?;
            let phash = perceptual_hash(&thumb)?;
            let sharpness = laplacian_sharpness(&thumb);
            Some(PhotoItem {
                path: e.path,
                width: thumb.orig_width,
                height: thumb.orig_height,
                size: e.sizes.logical,
                allocated: e.sizes.allocated,
                mtime_secs: e.mtime_secs,
                phash,
                sharpness,
                is_best_shot: false,
            })
        })
        .collect();
    items.sort_by(|a, b| a.path.cmp(&b.path));

    let photos_scanned = items.len() as u64;
    let mut tree = BkTree::default();
    for (i, item) in items.iter().enumerate() {
        tree.insert(item.phash, i);
    }

    // Connected-component clustering via BK-tree neighborhood queries.
    let mut visited = vec![false; items.len()];
    let mut clusters = Vec::new();

    for start in 0..items.len() {
        if visited[start] {
            continue;
        }
        visited[start] = true;
        let mut comp = vec![start];
        let mut queue = vec![start];
        while let Some(u) = queue.pop() {
            for v in tree.search(items[u].phash, max_distance) {
                if visited[v] {
                    continue;
                }
                if let Some(max_dt) = max_time_delta_secs
                    && items[u].mtime_secs.abs_diff(items[v].mtime_secs) > max_dt
                {
                    continue;
                }
                visited[v] = true;
                comp.push(v);
                queue.push(v);
            }
        }
        if comp.len() >= 2 {
            let mut photos: Vec<PhotoItem> = comp.into_iter().map(|i| items[i].clone()).collect();
            let best_idx = pick_best_shot(&photos);
            photos[best_idx].is_best_shot = true;
            clusters.push(SimilarPhotoCluster {
                best_shot_index: best_idx,
                photos,
            });
        }
    }

    let mut photos_libraries_skipped: Vec<PathBuf> = skipped_libs.into_iter().collect();
    photos_libraries_skipped.sort();

    SimilarPhotosReport {
        root: root.to_path_buf(),
        clusters,
        photos_scanned,
        photos_libraries_skipped,
        cancelled: walk.cancelled || cancel.is_cancelled(),
    }
}

/// Best shot heuristic: highest pixel resolution → largest file size → highest Laplacian sharpness.
fn pick_best_shot(photos: &[PhotoItem]) -> usize {
    photos
        .iter()
        .enumerate()
        .max_by(|(_, a), (_, b)| {
            let res_a = u64::from(a.width).saturating_mul(u64::from(a.height));
            let res_b = u64::from(b.width).saturating_mul(u64::from(b.height));
            res_a
                .cmp(&res_b)
                .then_with(|| a.size.cmp(&b.size))
                .then_with(|| a.sharpness.total_cmp(&b.sharpness))
        })
        .map_or(0, |(i, _)| i)
}
