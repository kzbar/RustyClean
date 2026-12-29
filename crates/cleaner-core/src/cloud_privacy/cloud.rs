//! Cloud Storage inspector & evict-only protocol.
//!
//! Guarantees:
//! * Cloud-synced items are **never deleted** — only evicted (`ActionKind::Evict`), freeing
//!   the local copy while keeping the file in the cloud.
//! * Items that are **not uploaded** or have an **uploading error** are **never actionable**.
//! * Cloud client caches (`com.google.drivefs`, Dropbox, OneDrive) may only be trashed when
//!   the owning client process is not running.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::{ActionKind, ModuleId, Sizes};
use crate::safety::{GuardedPath, SafetyGuard};
use crate::scanner::{EventSink, SkipReason};
use crate::walker::{WalkConfig, classify_io_error, dir_usage, walk_dir};

/// Supported cloud storage providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudProvider {
    ICloudDrive,
    GoogleDrive,
    OneDrive,
    Dropbox,
}

impl CloudProvider {
    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            CloudProvider::ICloudDrive => "iCloud Drive",
            CloudProvider::GoogleDrive => "Google Drive",
            CloudProvider::OneDrive => "OneDrive",
            CloudProvider::Dropbox => "Dropbox",
        }
    }
}

/// Sync state of a cloud-backed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloudSyncStatus {
    /// Local copy is present and uploaded to the cloud (safe to evict).
    LocalSynced,
    /// Cloud-only placeholder (`SF_DATALESS`, 0 local allocated bytes).
    CloudOnly,
    /// Currently uploading / not yet uploaded (strictly non-actionable).
    NotUploaded,
    /// Upload error present (strictly non-actionable).
    UploadError,
}

impl CloudSyncStatus {
    /// Display badge text.
    pub fn label(self) -> &'static str {
        match self {
            CloudSyncStatus::LocalSynced => "Local (Synced)",
            CloudSyncStatus::CloudOnly => "Cloud-only",
            CloudSyncStatus::NotUploaded => "Not Uploaded (Locked)",
            CloudSyncStatus::UploadError => "Upload Error (Locked)",
        }
    }
}

/// Raw ubiquitous/dataless status probed by the platform layer (`cleaner-macos`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloudFileStatus {
    /// `st_flags & SF_DATALESS != 0`.
    pub dataless: bool,
    /// `NSURLUbiquitousItemIsUploadedKey` (`false` if unknown/not uploaded — fail-safe!).
    pub is_uploaded: bool,
    /// `NSURLUbiquitousItemUploadingErrorKey != nil`.
    pub has_upload_error: bool,
    /// `NSURLUbiquitousItemDownloadingStatusKey` indicates local copy is present.
    pub is_downloaded: bool,
}

impl CloudFileStatus {
    /// Classifies raw probe flags into a [`CloudSyncStatus`].
    pub fn classify(self) -> CloudSyncStatus {
        if self.dataless {
            CloudSyncStatus::CloudOnly
        } else if self.has_upload_error {
            CloudSyncStatus::UploadError
        } else if !self.is_uploaded {
            CloudSyncStatus::NotUploaded
        } else {
            CloudSyncStatus::LocalSynced
        }
    }

    /// **Strict invariant:** only local, uploaded, error-free items may be evicted.
    pub fn can_evict(self) -> bool {
        !self.dataless && self.is_uploaded && !self.has_upload_error
    }
}

/// Result of attempting to evict a local cloud copy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvictOutcome {
    /// Local copy was evicted; file remains in the cloud.
    Evicted,
    /// Provider does not support programmatic eviction; advise Reveal in Finder → Remove Download.
    FallbackRevealInFinder(String),
}

/// Platform hook for inspecting ubiquitous sync status and evicting local copies.
pub trait CloudProbe: Send + Sync {
    /// Inspects `SF_DATALESS` + `NSURLUbiquitousItem*` resource keys for `path`.
    fn probe(&self, path: &Path) -> CloudFileStatus;
    /// Evicts the local copy of `path` (keeping it in the cloud).
    fn evict(&self, path: &Path) -> io::Result<EvictOutcome>;
}

/// One discovered cloud file item.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudItem {
    /// Owning provider.
    pub provider: CloudProvider,
    /// Root cloud folder containing this item.
    pub root: PathBuf,
    /// Full file path.
    pub path: PathBuf,
    /// Logical & allocated sizes (`allocated == 0` for cloud-only placeholders).
    pub sizes: Sizes,
    /// Sync status.
    pub status: CloudSyncStatus,
    /// `true` iff local copy is uploaded and error-free (strict invariant).
    pub actionable_evict: bool,
}

/// One cloud sync client cache directory (cleanable via Trash only when client is closed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudClientCache {
    /// Provider.
    pub provider: CloudProvider,
    /// Client app display name.
    pub client_name: String,
    /// Bundle IDs of the owning client process.
    pub bundle_ids: Vec<String>,
    /// Path to cache directory.
    pub path: PathBuf,
    /// Logical & allocated sizes.
    pub sizes: Sizes,
    /// `true` if the owning client is currently running (blocks cleanup).
    pub client_running: bool,
}

/// Output of [`scan_cloud`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloudReport {
    /// Discovered cloud roots on this machine.
    pub roots: Vec<(CloudProvider, PathBuf)>,
    /// Cloud files (largest local copies first).
    pub items: Vec<CloudItem>,
    /// Cloud client caches.
    pub client_caches: Vec<CloudClientCache>,
    /// Total local allocated bytes across evictable items.
    pub evictable_bytes: u64,
    /// Number of items locked because they are not uploaded / have upload errors.
    pub locked_unsynced_count: u64,
    /// Count of TCC-denied locations skipped.
    pub skipped_tcc: u64,
    /// Count of other skipped locations.
    pub skipped_other: u64,
}

/// Dynamically discovers local cloud storage roots under `home`.
pub fn discover_cloud_roots(home: &Path) -> Vec<(CloudProvider, PathBuf)> {
    let mut roots = Vec::new();
    let icloud = home.join("Library/Mobile Documents");
    if icloud.is_dir() {
        roots.push((CloudProvider::ICloudDrive, icloud));
    }

    let cloud_storage = home.join("Library/CloudStorage");
    if let Ok(rd) = fs::read_dir(&cloud_storage) {
        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("googledrive") {
                roots.push((CloudProvider::GoogleDrive, path));
            } else if lower.starts_with("onedrive") {
                roots.push((CloudProvider::OneDrive, path));
            } else if lower.starts_with("dropbox") {
                roots.push((CloudProvider::Dropbox, path));
            }
        }
    }

    let legacy_dropbox = home.join("Dropbox");
    if legacy_dropbox.is_dir() {
        roots.push((CloudProvider::Dropbox, legacy_dropbox));
    }
    roots
}

/// Scans discovered cloud roots and cloud client caches (read-only).
pub fn scan_cloud(
    home: &Path,
    probe: &dyn CloudProbe,
    running_bundles: &HashSet<String>,
    max_items_per_root: usize,
) -> CloudReport {
    let roots = discover_cloud_roots(home);
    let mut report = CloudReport {
        roots: roots.clone(),
        ..CloudReport::default()
    };

    let walk_cfg = WalkConfig {
        max_depth: 12,
        ..WalkConfig::default()
    };
    let module = ModuleId("cloud".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    for (provider, root) in &roots {
        let walk = walk_dir(root, &module, &walk_cfg, None, &sink, &cancel);
        for skip in &walk.skipped {
            if skip.reason == SkipReason::TccDenied {
                report.skipped_tcc += 1;
            } else {
                report.skipped_other += 1;
            }
        }

        let mut root_items = Vec::new();
        for entry in walk.entries {
            if entry.is_dir || entry.is_symlink {
                continue;
            }
            let raw_status = probe.probe(&entry.path);
            let status = raw_status.classify();
            let actionable = raw_status.can_evict();
            let allocated = if raw_status.dataless {
                0
            } else {
                entry.sizes.allocated
            };
            if actionable {
                report.evictable_bytes = report.evictable_bytes.saturating_add(allocated);
            } else if matches!(
                status,
                CloudSyncStatus::NotUploaded | CloudSyncStatus::UploadError
            ) {
                report.locked_unsynced_count += 1;
            }
            root_items.push(CloudItem {
                provider: *provider,
                root: root.clone(),
                path: entry.path,
                sizes: Sizes {
                    logical: entry.sizes.logical,
                    allocated,
                },
                status,
                actionable_evict: actionable,
            });
        }

        root_items.sort_by_key(|i| std::cmp::Reverse(i.sizes.allocated));
        root_items.truncate(max_items_per_root);
        report.items.extend(root_items);
    }

    report
        .items
        .sort_by_key(|i| std::cmp::Reverse(i.sizes.allocated));
    report.client_caches = discover_client_caches(home, running_bundles, &module, &walk_cfg);
    report
}

fn discover_client_caches(
    home: &Path,
    running_bundles: &HashSet<String>,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
) -> Vec<CloudClientCache> {
    let mut caches = Vec::new();
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    // 1. Google Drive for Desktop (`com.google.drivefs`) content_cache.
    let drivefs = home.join("Library/Application Support/Google/DriveFS");
    if let Ok(rd) = fs::read_dir(&drivefs) {
        for entry in rd.filter_map(Result::ok) {
            let cc = entry.path().join("content_cache");
            if cc.is_dir() {
                let bids = vec!["com.google.drivefs".to_string()];
                let running = bids.iter().any(|b| running_bundles.contains(b));
                let sizes = dir_usage(&cc, module, walk_cfg, None, &sink, &cancel).sizes;
                caches.push(CloudClientCache {
                    provider: CloudProvider::GoogleDrive,
                    client_name: "Google Drive".into(),
                    bundle_ids: bids,
                    path: cc,
                    sizes,
                    client_running: running,
                });
            }
        }
    }

    // 2. Dropbox `.dropbox.cache`.
    let db_cache = home.join("Dropbox/.dropbox.cache");
    if db_cache.is_dir() {
        let bids = vec!["com.getdropbox.dropbox".to_string()];
        let running = bids.iter().any(|b| running_bundles.contains(b));
        let sizes = dir_usage(&db_cache, module, walk_cfg, None, &sink, &cancel).sizes;
        caches.push(CloudClientCache {
            provider: CloudProvider::Dropbox,
            client_name: "Dropbox".into(),
            bundle_ids: bids,
            path: db_cache,
            sizes,
            client_running: running,
        });
    }

    // 3. OneDrive container caches.
    let containers = home.join("Library/Containers");
    if let Ok(rd) = fs::read_dir(&containers) {
        for entry in rd.filter_map(Result::ok) {
            let name = entry.file_name();
            let Some(ns) = name.to_str() else {
                continue;
            };
            if ns.starts_with("com.microsoft.OneDrive") {
                let cc = entry.path().join("Data/Library/Caches");
                if cc.is_dir() {
                    let bids = vec![
                        "com.microsoft.OneDrive".to_string(),
                        "com.microsoft.OneDrive-mac".to_string(),
                    ];
                    let running = bids.iter().any(|b| running_bundles.contains(b));
                    let sizes = dir_usage(&cc, module, walk_cfg, None, &sink, &cancel).sizes;
                    caches.push(CloudClientCache {
                        provider: CloudProvider::OneDrive,
                        client_name: "OneDrive".into(),
                        bundle_ids: bids,
                        path: cc,
                        sizes,
                        client_running: running,
                    });
                }
            }
        }
    }

    caches
}

/// Validates that `path` is safe to evict (strictly uploaded, no error, local copy present,
/// and authorized by [`SafetyGuard`] for [`ActionKind::Evict`] inside `allow_roots`).
pub fn authorize_evict(
    path: &Path,
    probe: &dyn CloudProbe,
    guard: &SafetyGuard,
    allow_roots: &[PathBuf],
) -> Result<GuardedPath, String> {
    let status = probe.probe(path);
    if !status.can_evict() {
        return Err(format!(
            "refusing to evict {}: status is {} (must be local and uploaded with no errors)",
            path.display(),
            status.classify().label()
        ));
    }
    guard
        .check(path, ActionKind::Evict, allow_roots)
        .map_err(|v| v.to_string())
}

/// Helper to read `st_flags` on macOS for cloud tests/inspection.
pub fn file_allocated_bytes(path: &Path) -> Result<u64, SkipReason> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(m.blocks().saturating_mul(512)),
        Err(e) => Err(classify_io_error(path, &e)),
    }
}
