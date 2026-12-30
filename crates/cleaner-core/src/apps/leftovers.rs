//! Leftover discovery, High/Medium/Low confidence scoring, shared-prefix demotion,
//! `com.apple.*` exclusion, and orphaned leftover detection.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::{AppEntry, AppPlatform};
use crate::fs_meta;
use crate::model::{Confidence, ModuleId, Sizes};
use crate::scanner::EventSink;
use crate::walker::{WalkConfig, dir_usage};

/// Default minimum age in days for orphaned leftover detection.
pub const DEFAULT_ORPHAN_MIN_AGE_DAYS: u64 = 30;

/// User-level Library directories inspected for app leftovers.
pub const USER_LIBRARY_DIRS: &[&str] = &[
    "Library/Application Support",
    "Library/Caches",
    "Library/Preferences",
    "Library/Containers",
    "Library/Group Containers",
    "Library/Saved Application State",
    "Library/Logs",
    "Library/WebKit",
    "Library/HTTPStorages",
    "Library/LaunchAgents",
    "Library/Cookies",
    "Library/Application Scripts",
];

/// System-level Library directories inspected for app leftovers.
pub const SYSTEM_LIBRARY_DIRS: &[&str] = &[
    "/Library/Application Support",
    "/Library/Caches",
    "/Library/Preferences",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/PrivilegedHelperTools",
];

/// One discovered leftover item belonging to an application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftoverItem {
    /// Absolute path to the leftover file or directory.
    pub path: PathBuf,
    /// Library category (e.g. `Library/Caches`, `Library/Preferences`).
    pub category: String,
    /// Ownership confidence (`High`, `Medium`, `Low`).
    pub confidence: Confidence,
    /// Human-readable reason for the confidence score.
    pub reason: String,
    /// Logical and allocated sizes.
    pub sizes: Sizes,
    /// `true` if this is a LaunchAgent plist that must be `bootout`'d before trashing.
    pub is_launch_agent: bool,
}

/// One orphaned leftover whose owning app is no longer installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrphanItem {
    /// Inferred bundle identifier.
    pub bundle_id: String,
    /// Path to the orphaned item.
    pub path: PathBuf,
    /// Library category.
    pub category: String,
    /// Ownership confidence (default filter keeps `High` only).
    pub confidence: Confidence,
    /// Age in days based on `mtime`.
    pub age_days: u64,
    /// Logical and allocated sizes.
    pub sizes: Sizes,
}

/// Discovers leftovers for `app` across user and system Library directories plus pkg
/// receipts, applying confidence scoring, shared-prefix/group demotion, and `com.apple.*`
/// exclusion.
pub fn discover_leftovers(
    app: &AppEntry,
    installed: &[AppEntry],
    home: &Path,
    include_system_library: bool,
    platform: &dyn AppPlatform,
) -> Vec<LeftoverItem> {
    if is_apple_bundle_id(&app.bundle_id) || app.is_system {
        return Vec::new();
    }

    let bid_lower = app.bundle_id.to_ascii_lowercase();
    let vendor_prefix = vendor_prefix_of(&bid_lower);
    let name_lower = app.name.to_ascii_lowercase();
    let norm_name = normalize_name(&app.name);

    // Other installed apps (used for demotion & shared group exclusion).
    let other_apps: Vec<&AppEntry> = installed
        .iter()
        .filter(|other| other.bundle_id != app.bundle_id)
        .collect();

    let shared_groups: HashSet<String> = other_apps
        .iter()
        .flat_map(|o| o.app_groups.iter().map(|g| g.to_ascii_lowercase()))
        .collect();

    let own_groups: HashSet<String> = app
        .app_groups
        .iter()
        .map(|g| g.to_ascii_lowercase())
        .filter(|g| !shared_groups.contains(g))
        .collect();

    let other_shares_vendor = vendor_prefix.as_deref().is_some_and(|vp| {
        other_apps
            .iter()
            .any(|o| vendor_prefix_of(&o.bundle_id.to_ascii_lowercase()).as_deref() == Some(vp))
    });

    let mut search_dirs: Vec<(PathBuf, String)> = USER_LIBRARY_DIRS
        .iter()
        .map(|rel| (home.join(rel), (*rel).to_string()))
        .collect();
    if include_system_library {
        for sys in SYSTEM_LIBRARY_DIRS {
            search_dirs.push((PathBuf::from(sys), (*sys).to_string()));
        }
    }

    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out = Vec::new();
    let walk_cfg = WalkConfig::default();
    let module = ModuleId("applications".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    for (dir, category) in search_dirs {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        let is_group_container = category.ends_with("Group Containers");
        let is_launch_dir =
            category.ends_with("LaunchAgents") || category.ends_with("LaunchDaemons");
        let is_app_support = category.ends_with("Application Support");

        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            if !seen.insert(path.clone()) {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let fname_lower = fname.to_ascii_lowercase();

            // Never touch com.apple.* items.
            if fname_lower.starts_with("com.apple.") {
                continue;
            }

            let scored = score_entry(
                &path,
                &fname_lower,
                &bid_lower,
                vendor_prefix.as_deref(),
                &name_lower,
                &norm_name,
                &own_groups,
                &shared_groups,
                other_shares_vendor,
                is_group_container,
                is_launch_dir,
                is_app_support,
                &app.path,
            );

            if let Some((confidence, reason)) = scored {
                let sizes = path_sizes(&path, &module, &walk_cfg, &sink, &cancel);
                out.push(LeftoverItem {
                    path,
                    category: category.clone(),
                    confidence,
                    reason,
                    sizes,
                    is_launch_agent: category.ends_with("LaunchAgents"),
                });
            }
        }
    }

    // Also include files from `/private/var/db/receipts/<bundle_id>.bom` via `pkgutil --files`.
    for pkg_path in platform.pkg_receipt_files(&app.bundle_id) {
        if pkg_path == app.path || pkg_path.starts_with(&app.path) || !pkg_path.exists() {
            continue;
        }
        if !seen.insert(pkg_path.clone()) {
            continue;
        }
        let sizes = path_sizes(&pkg_path, &module, &walk_cfg, &sink, &cancel);
        out.push(LeftoverItem {
            path: pkg_path,
            category: "pkg receipt".into(),
            confidence: Confidence::High,
            reason: "listed in package installer receipt (pkgutil)".into(),
            sizes,
            is_launch_agent: false,
        });
    }

    out.sort_by(|a, b| {
        a.confidence
            .cmp(&b.confidence)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

#[allow(clippy::too_many_arguments)]
fn score_entry(
    path: &Path,
    fname_lower: &str,
    bid_lower: &str,
    vendor_prefix: Option<&str>,
    name_lower: &str,
    norm_name: &str,
    own_groups: &HashSet<String>,
    shared_groups: &HashSet<String>,
    other_shares_vendor: bool,
    is_group_container: bool,
    is_launch_dir: bool,
    is_app_support: bool,
    bundle_path: &Path,
) -> Option<(Confidence, String)> {
    // 1. Group Containers: match strictly against unshared app-group entitlements.
    if is_group_container {
        if shared_groups.contains(fname_lower) {
            return None;
        }
        if own_groups.contains(fname_lower) {
            return Some((
                Confidence::High,
                "unshared app-group container from entitlements".into(),
            ));
        }
    }

    // 2. LaunchAgents / LaunchDaemons: check if plist Program/ProgramArguments points inside bundle.
    if is_launch_dir && launchd_points_into_bundle(path, bundle_path) {
        return Some((
            Confidence::High,
            "launchd plist executes binary inside app bundle".into(),
        ));
    }

    // 3. Exact bundle-ID match (including `.plist`, `.savedState`, `.binarycookies`, `.LSSharedFileList.plist`).
    if is_exact_bundle_match(fname_lower, bid_lower) {
        return Some((Confidence::High, "exact bundle identifier match".into()));
    }

    // 4. Bundle-ID prefix match (e.g. `com.foo.Bar.helper`).
    if fname_lower.starts_with(&format!("{bid_lower}.")) {
        return Some((Confidence::Medium, "bundle identifier prefix match".into()));
    }

    // 5. Exact `Application Support/<CFBundleName>`.
    if is_app_support && !name_lower.is_empty() && fname_lower == name_lower {
        let conf = if other_shares_vendor {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        return Some((conf, "Application Support folder matches app name".into()));
    }

    // 6. Vendor-prefix match (demoted to Low if another installed app shares the vendor prefix).
    if let Some(vp) = vendor_prefix
        && fname_lower.starts_with(&format!("{vp}."))
        && fname_lower.contains(name_lower)
    {
        let conf = if other_shares_vendor {
            Confidence::Low
        } else {
            Confidence::Medium
        };
        return Some((conf, "vendor prefix + app name match".into()));
    }

    // 7. Fuzzy normalized name match (always Low, never preselected).
    if norm_name.len() >= 4 {
        let entry_norm = normalize_name(fname_lower);
        if entry_norm == norm_name {
            return Some((Confidence::Low, "normalized app name match".into()));
        }
    }

    None
}

fn is_exact_bundle_match(fname_lower: &str, bid_lower: &str) -> bool {
    fname_lower == bid_lower
        || fname_lower == format!("{bid_lower}.plist")
        || fname_lower == format!("{bid_lower}.savedstate")
        || fname_lower == format!("{bid_lower}.binarycookies")
        || fname_lower == format!("{bid_lower}.lssharedfilelist.plist")
}

fn launchd_points_into_bundle(plist_path: &Path, bundle_path: &Path) -> bool {
    let Some(dict) = plist::Value::from_file(plist_path)
        .ok()
        .and_then(|v| v.into_dictionary())
    else {
        return false;
    };
    let bundle_str = bundle_path.to_string_lossy();
    if let Some(prog) = dict.get("Program").and_then(plist::Value::as_string)
        && prog.starts_with(bundle_str.as_ref())
    {
        return true;
    }
    if let Some(args) = dict
        .get("ProgramArguments")
        .and_then(plist::Value::as_array)
        && let Some(first) = args.first().and_then(plist::Value::as_string)
        && first.starts_with(bundle_str.as_ref())
    {
        return true;
    }
    false
}

/// Detects orphaned Library items belonging to apps that are no longer installed.
///
/// Defaults to High-confidence reverse-DNS bundle-ID items aged ≥ `min_age_days` (30d),
/// excluding `com.apple.*`, shared `group.*` containers, installed apps, LaunchServices
/// registered apps, and currently running bundles.
pub fn find_orphans(
    home: &Path,
    installed: &[AppEntry],
    platform: &dyn AppPlatform,
    running_bundles: &HashSet<String>,
    min_age_days: u64,
) -> Vec<OrphanItem> {
    let installed_ids: HashSet<String> = installed
        .iter()
        .map(|a| a.bundle_id.to_ascii_lowercase())
        .collect();
    let running_lower: HashSet<String> = running_bundles
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let mut ls_cache: HashMap<String, bool> = HashMap::new();
    let mut out = Vec::new();
    let walk_cfg = WalkConfig::default();
    let module = ModuleId("applications".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    for rel in USER_LIBRARY_DIRS {
        // Never treat Group Containers as single-app orphans (often shared across suites).
        if *rel == "Library/Group Containers" {
            continue;
        }
        let dir = home.join(rel);
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let Some(bid) = extract_bundle_id_from_name(fname) else {
                continue;
            };
            let bid_lower = bid.to_ascii_lowercase();
            if is_apple_bundle_id(&bid_lower)
                || bid_lower.starts_with("group.")
                || installed_ids.contains(&bid_lower)
                || running_lower.contains(&bid_lower)
            {
                continue;
            }
            let registered = *ls_cache
                .entry(bid_lower.clone())
                .or_insert_with(|| !platform.urls_for_bundle_id(&bid).is_empty());
            if registered {
                continue;
            }

            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let age_secs = now_secs.saturating_sub(fs_meta::mtime(&meta)).max(0) as u64;
            let age_days = age_secs / 86_400;
            if age_days < min_age_days {
                continue;
            }

            let sizes = path_sizes(&path, &module, &walk_cfg, &sink, &cancel);
            out.push(OrphanItem {
                bundle_id: bid,
                path,
                category: (*rel).to_string(),
                confidence: Confidence::High,
                age_days,
                sizes,
            });
        }
    }

    out.sort_by(|a, b| {
        b.sizes
            .allocated
            .cmp(&a.sizes.allocated)
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

/// Extracts a reverse-DNS bundle identifier from a Library filename when unambiguous.
pub fn extract_bundle_id_from_name(fname: &str) -> Option<String> {
    let trimmed = fname
        .strip_suffix(".savedState")
        .or_else(|| fname.strip_suffix(".binarycookies"))
        .or_else(|| fname.strip_suffix(".LSSharedFileList.plist"))
        .or_else(|| fname.strip_suffix(".plist"))
        .unwrap_or(fname);
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() < 3 {
        return None;
    }
    let tld = parts[0].to_ascii_lowercase();
    if !matches!(
        tld.as_str(),
        "com" | "org" | "net" | "io" | "dev" | "app" | "co" | "ai" | "me" | "us" | "uk" | "de"
    ) {
        return None;
    }
    if parts.iter().all(|p| {
        !p.is_empty()
            && p.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    }) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn is_apple_bundle_id(bid: &str) -> bool {
    bid.to_ascii_lowercase().starts_with("com.apple.")
}

fn vendor_prefix_of(bid_lower: &str) -> Option<String> {
    let mut parts = bid_lower.split('.');
    let p0 = parts.next()?;
    let p1 = parts.next()?;
    let _p2 = parts.next()?;
    Some(format!("{p0}.{p1}"))
}

fn normalize_name(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn path_sizes(
    path: &Path,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> Sizes {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_dir() => {
            dir_usage(path, module, walk_cfg, None, sink, cancel).sizes
        }
        Ok(m) => Sizes {
            logical: fs_meta::size(&m),
            allocated: fs_meta::allocated_bytes(&m),
        },
        Err(_) => Sizes::default(),
    }
}
