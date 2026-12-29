//! File-level Browser Privacy Cleaner (100% pure Rust, no bundled SQLite C).
//!
//! Dynamically discovers profiles for Chromium-family browsers (`Local State` JSON),
//! Firefox (`profiles.ini`), and Safari (`~/Library/Safari`, gracefully handling missing FDA).
//! Blocks cleaning any browser whose process is currently running (never force-kills).

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::{ModuleId, Risk, Sizes};
use crate::scanner::{EventSink, SkipReason};
use crate::walker::{WalkConfig, classify_io_error, dir_usage};

/// Supported macOS browsers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserKind {
    Safari,
    Chrome,
    Brave,
    Arc,
    Edge,
    Vivaldi,
    Firefox,
}

impl BrowserKind {
    /// Display name.
    pub fn display_name(self) -> &'static str {
        match self {
            BrowserKind::Safari => "Safari",
            BrowserKind::Chrome => "Google Chrome",
            BrowserKind::Brave => "Brave",
            BrowserKind::Arc => "Arc",
            BrowserKind::Edge => "Microsoft Edge",
            BrowserKind::Vivaldi => "Vivaldi",
            BrowserKind::Firefox => "Firefox",
        }
    }

    /// CLI slug.
    pub fn slug(self) -> &'static str {
        match self {
            BrowserKind::Safari => "safari",
            BrowserKind::Chrome => "chrome",
            BrowserKind::Brave => "brave",
            BrowserKind::Arc => "arc",
            BrowserKind::Edge => "edge",
            BrowserKind::Vivaldi => "vivaldi",
            BrowserKind::Firefox => "firefox",
        }
    }

    /// macOS bundle identifier (used for running-process detection).
    pub fn bundle_id(self) -> &'static str {
        match self {
            BrowserKind::Safari => "com.apple.Safari",
            BrowserKind::Chrome => "com.google.Chrome",
            BrowserKind::Brave => "com.brave.Browser",
            BrowserKind::Arc => "company.thebrowser.Browser",
            BrowserKind::Edge => "com.microsoft.edgemac",
            BrowserKind::Vivaldi => "com.vivaldi.Vivaldi",
            BrowserKind::Firefox => "org.mozilla.firefox",
        }
    }

    /// Parses a CLI browser filter slug.
    pub fn from_slug(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "safari" => Some(Self::Safari),
            "chrome" | "google-chrome" => Some(Self::Chrome),
            "brave" => Some(Self::Brave),
            "arc" => Some(Self::Arc),
            "edge" => Some(Self::Edge),
            "vivaldi" => Some(Self::Vivaldi),
            "firefox" => Some(Self::Firefox),
            _ => None,
        }
    }
}

/// File-level privacy artifact category.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyCategory {
    /// Browser disk cache (`Risk::Safe`).
    Cache,
    /// Cookies database (`Risk::Review`).
    Cookies,
    /// Browsing history database (`Risk::Review`).
    History,
    /// Downloads list (`Risk::Review`).
    DownloadsList,
    /// Local Storage / IndexedDB (`Risk::Review`).
    LocalStorage,
}

impl PrivacyCategory {
    /// Risk rating (`Cache` = `Safe`, all others = `Review`, never preselected).
    pub fn risk(self) -> Risk {
        match self {
            PrivacyCategory::Cache => Risk::Safe,
            _ => Risk::Review,
        }
    }

    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            PrivacyCategory::Cache => "Cache",
            PrivacyCategory::Cookies => "Cookies",
            PrivacyCategory::History => "History",
            PrivacyCategory::DownloadsList => "Downloads List",
            PrivacyCategory::LocalStorage => "Local Storage / IndexedDB",
        }
    }
}

/// One discovered browser privacy item (file or directory).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserPrivacyItem {
    /// Owning browser.
    pub browser: BrowserKind,
    /// Profile directory name (e.g. `Default`, `Profile 1`, `default-release`).
    pub profile: String,
    /// Artifact category.
    pub category: PrivacyCategory,
    /// Full path to the file or directory.
    pub path: PathBuf,
    /// Logical & allocated sizes.
    pub sizes: Sizes,
    /// Risk rating (`Cache` = Safe, others = Review).
    pub risk: Risk,
    /// `true` if the owning browser is currently running (item is blocked with a quit prompt).
    pub browser_running: bool,
}

/// Output of [`scan_browser_privacy`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserPrivacyReport {
    /// Browsers with at least one discovered item.
    pub browsers_found: Vec<BrowserKind>,
    /// Currently running browsers that must be quit before cleaning.
    pub running_browsers: Vec<BrowserKind>,
    /// Discovered file-level privacy items.
    pub items: Vec<BrowserPrivacyItem>,
    /// Total allocated bytes across all discovered items.
    pub total_allocated: u64,
    /// TCC-denied paths skipped (e.g. Safari without Full Disk Access).
    pub skipped_tcc: u64,
    /// Other non-fatal skips.
    pub skipped_other: u64,
}

/// Parses Chromium `Local State` JSON (`profile.info_cache`) to enumerate profile folder names.
pub fn parse_chromium_local_state(json: &str) -> Vec<String> {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(json) else {
        return Vec::new();
    };
    let Some(obj) = val
        .get("profile")
        .and_then(|p| p.get("info_cache"))
        .and_then(serde_json::Value::as_object)
    else {
        return Vec::new();
    };
    let mut profiles: Vec<String> = obj.keys().cloned().collect();
    profiles.sort();
    profiles
}

/// Parses Firefox `profiles.ini` and returns resolved profile directory paths.
pub fn parse_firefox_profiles_ini(ini: &str, base_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut out = Vec::new();
    let mut cur_path: Option<String> = None;
    let mut cur_rel = true;

    let flush = |out: &mut Vec<(String, PathBuf)>, p: &mut Option<String>, rel: &mut bool| {
        if let Some(raw) = p.take() {
            let full = if *rel {
                base_dir.join(&raw)
            } else {
                PathBuf::from(&raw)
            };
            let name = full
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(&raw)
                .to_string();
            out.push((name, full));
        }
        *rel = true;
    };

    for raw in ini.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            flush(&mut out, &mut cur_path, &mut cur_rel);
            continue;
        }
        if let Some(v) = line.strip_prefix("Path=") {
            cur_path = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("IsRelative=") {
            cur_rel = v.trim() != "0";
        }
    }
    flush(&mut out, &mut cur_path, &mut cur_rel);
    out
}

/// Scans all supported browsers under `home`, checking `running_bundles` to flag active
/// browsers (never force-killing).
pub fn scan_browser_privacy(
    home: &Path,
    running_bundles: &HashSet<String>,
    browser_filter: Option<BrowserKind>,
) -> BrowserPrivacyReport {
    let mut report = BrowserPrivacyReport::default();
    let walk_cfg = WalkConfig::default();
    let module = ModuleId("privacy".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    let chromium_specs: &[(BrowserKind, &str, &str)] = &[
        (
            BrowserKind::Chrome,
            "Library/Application Support/Google/Chrome",
            "Library/Caches/Google/Chrome",
        ),
        (
            BrowserKind::Brave,
            "Library/Application Support/BraveSoftware/Brave-Browser",
            "Library/Caches/BraveSoftware/Brave-Browser",
        ),
        (
            BrowserKind::Arc,
            "Library/Application Support/Arc/User Data",
            "Library/Caches/Arc",
        ),
        (
            BrowserKind::Edge,
            "Library/Application Support/Microsoft Edge",
            "Library/Caches/Microsoft Edge",
        ),
        (
            BrowserKind::Vivaldi,
            "Library/Application Support/Vivaldi",
            "Library/Caches/Vivaldi",
        ),
    ];

    for &(kind, data_rel, cache_rel) in chromium_specs {
        if browser_filter.is_some_and(|f| f != kind) {
            continue;
        }
        scan_chromium_browser(
            home,
            kind,
            data_rel,
            cache_rel,
            running_bundles.contains(kind.bundle_id()),
            &module,
            &walk_cfg,
            &sink,
            &cancel,
            &mut report,
        );
    }

    if browser_filter.is_none_or(|f| f == BrowserKind::Firefox) {
        scan_firefox(
            home,
            running_bundles.contains(BrowserKind::Firefox.bundle_id()),
            &module,
            &walk_cfg,
            &sink,
            &cancel,
            &mut report,
        );
    }

    if browser_filter.is_none_or(|f| f == BrowserKind::Safari) {
        scan_safari(
            home,
            running_bundles.contains(BrowserKind::Safari.bundle_id()),
            &module,
            &walk_cfg,
            &sink,
            &cancel,
            &mut report,
        );
    }

    let mut found: BTreeMap<BrowserKind, bool> = BTreeMap::new();
    for item in &report.items {
        found.insert(item.browser, item.browser_running);
        report.total_allocated = report.total_allocated.saturating_add(item.sizes.allocated);
    }
    report.browsers_found = found.keys().copied().collect();
    report.running_browsers = found
        .into_iter()
        .filter_map(|(b, run)| run.then_some(b))
        .collect();
    report
}

#[allow(clippy::too_many_arguments)]
fn scan_chromium_browser(
    home: &Path,
    kind: BrowserKind,
    data_rel: &str,
    cache_rel: &str,
    running: bool,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
    report: &mut BrowserPrivacyReport,
) {
    let data_root = home.join(data_rel);
    if !data_root.is_dir() {
        return;
    }
    let cache_root = home.join(cache_rel);

    let mut profiles = fs::read_to_string(data_root.join("Local State"))
        .map(|s| parse_chromium_local_state(&s))
        .unwrap_or_default();
    if profiles.is_empty() && data_root.join("Default").is_dir() {
        profiles.push("Default".to_string());
    }

    for profile in profiles {
        let pdir = data_root.join(&profile);
        let cdir = cache_root.join(&profile);

        let candidates: &[(PrivacyCategory, PathBuf)] = &[
            (PrivacyCategory::Cache, cdir.join("Cache")),
            (PrivacyCategory::Cache, cdir.join("Code Cache")),
            (PrivacyCategory::Cookies, pdir.join("Cookies")),
            (PrivacyCategory::Cookies, pdir.join("Network/Cookies")),
            (PrivacyCategory::History, pdir.join("History")),
            (PrivacyCategory::LocalStorage, pdir.join("Local Storage")),
            (PrivacyCategory::LocalStorage, pdir.join("IndexedDB")),
        ];

        for (cat, path) in candidates {
            push_if_exists(
                kind, &profile, *cat, path, running, module, walk_cfg, sink, cancel, report,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_firefox(
    home: &Path,
    running: bool,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
    report: &mut BrowserPrivacyReport,
) {
    let base = home.join("Library/Application Support/Firefox");
    let ini_path = base.join("profiles.ini");
    let Ok(ini) = fs::read_to_string(&ini_path) else {
        return;
    };
    let cache_base = home.join("Library/Caches/Firefox/Profiles");

    for (name, pdir) in parse_firefox_profiles_ini(&ini, &base) {
        let candidates: &[(PrivacyCategory, PathBuf)] = &[
            (
                PrivacyCategory::Cache,
                cache_base.join(&name).join("cache2"),
            ),
            (PrivacyCategory::Cookies, pdir.join("cookies.sqlite")),
            (PrivacyCategory::History, pdir.join("places.sqlite")),
            (PrivacyCategory::LocalStorage, pdir.join("storage")),
        ];
        for (cat, path) in candidates {
            push_if_exists(
                BrowserKind::Firefox,
                &name,
                *cat,
                path,
                running,
                module,
                walk_cfg,
                sink,
                cancel,
                report,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_safari(
    home: &Path,
    running: bool,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
    report: &mut BrowserPrivacyReport,
) {
    let safari_dir = home.join("Library/Safari");
    let cache_dir =
        home.join("Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari");

    // Probe Safari directory first to record TCC denial cleanly if FDA is not granted.
    if let Err(e) = fs::read_dir(&safari_dir) {
        match classify_io_error(&safari_dir, &e) {
            SkipReason::TccDenied => report.skipped_tcc += 1,
            SkipReason::Vanished => {}
            _ => report.skipped_other += 1,
        }
    }

    let candidates: &[(PrivacyCategory, PathBuf)] = &[
        (PrivacyCategory::Cache, cache_dir),
        (PrivacyCategory::History, safari_dir.join("History.db")),
        (
            PrivacyCategory::DownloadsList,
            safari_dir.join("Downloads.plist"),
        ),
        (
            PrivacyCategory::LocalStorage,
            safari_dir.join("LocalStorage"),
        ),
    ];

    for (cat, path) in candidates {
        push_if_exists(
            BrowserKind::Safari,
            "Default",
            *cat,
            path,
            running,
            module,
            walk_cfg,
            sink,
            cancel,
            report,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_if_exists(
    browser: BrowserKind,
    profile: &str,
    category: PrivacyCategory,
    path: &Path,
    browser_running: bool,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
    report: &mut BrowserPrivacyReport,
) {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let sizes = if meta.file_type().is_dir() {
                let u = dir_usage(path, module, walk_cfg, None, sink, cancel);
                for s in &u.skipped {
                    if s.reason == SkipReason::TccDenied {
                        report.skipped_tcc += 1;
                    } else {
                        report.skipped_other += 1;
                    }
                }
                u.sizes
            } else {
                Sizes {
                    logical: meta.size(),
                    allocated: meta.blocks().saturating_mul(512),
                }
            };
            report.items.push(BrowserPrivacyItem {
                browser,
                profile: profile.to_string(),
                category,
                path: path.to_path_buf(),
                sizes,
                risk: category.risk(),
                browser_running,
            });
        }
        Err(e) => match classify_io_error(path, &e) {
            SkipReason::TccDenied => report.skipped_tcc += 1,
            SkipReason::Vanished => {}
            _ => report.skipped_other += 1,
        },
    }
}

/// Returns all Library root directories permitted as `allow_roots` for browser privacy cleanup.
pub fn browser_allow_roots(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("Library/Application Support"),
        home.join("Library/Caches"),
        home.join("Library/Safari"),
        home.join("Library/Containers/com.apple.Safari/Data/Library/Caches"),
    ]
}
