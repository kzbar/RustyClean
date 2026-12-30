//! Applications module: bundle inventory, Mach-O slice inspection, leftover discovery
//! with High/Medium/Low confidence scoring, orphan detection, and Homebrew/Sparkle updater.

pub mod leftovers;
pub mod updater;

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use object::macho::{
    CPU_TYPE_ARM64, CPU_TYPE_X86_64, FAT_CIGAM, FAT_CIGAM_64, FAT_MAGIC, FAT_MAGIC_64, MH_CIGAM_64,
    MH_MAGIC_64,
};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::model::ModuleId;
use crate::scanner::EventSink;
use crate::walker::{WalkConfig, dir_usage};

/// Architecture slices detected in a Mach-O executable (without executing it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchSlices {
    /// Contains an `x86_64` slice.
    pub x86_64: bool,
    /// Contains an `arm64` slice.
    pub arm64: bool,
}

impl ArchSlices {
    /// Human-readable label (`Universal`, `Apple Silicon`, `Intel`, or `Unknown`).
    pub fn label(self) -> &'static str {
        match (self.x86_64, self.arm64) {
            (true, true) => "Universal",
            (false, true) => "Apple Silicon",
            (true, false) => "Intel",
            (false, false) => "Unknown",
        }
    }
}

/// Inspects a Mach-O binary or Universal Fat binary header in pure Rust via `object`.
pub fn inspect_macho_slices(path: &Path) -> ArchSlices {
    let Ok(bytes) = fs::read(path) else {
        return ArchSlices::default();
    };
    inspect_macho_bytes(&bytes)
}

/// Inspects raw Mach-O header bytes (testable without disk I/O).
pub fn inspect_macho_bytes(bytes: &[u8]) -> ArchSlices {
    if bytes.len() < 8 {
        return ArchSlices::default();
    }
    let magic_be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let magic_le = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);

    let mut slices = ArchSlices::default();
    if magic_be == FAT_MAGIC || magic_be == FAT_CIGAM {
        if let Ok(fat) = MachOFatFile32::parse(bytes) {
            for arch in fat.arches() {
                match arch.cputype() {
                    CPU_TYPE_X86_64 => slices.x86_64 = true,
                    CPU_TYPE_ARM64 => slices.arm64 = true,
                    _ => {}
                }
            }
        }
        return slices;
    }
    if magic_be == FAT_MAGIC_64 || magic_be == FAT_CIGAM_64 {
        if let Ok(fat) = MachOFatFile64::parse(bytes) {
            for arch in fat.arches() {
                match arch.cputype() {
                    CPU_TYPE_X86_64 => slices.x86_64 = true,
                    CPU_TYPE_ARM64 => slices.arm64 = true,
                    _ => {}
                }
            }
        }
        return slices;
    }
    if magic_le == MH_MAGIC_64 || magic_be == MH_CIGAM_64 {
        let cputype = if magic_le == MH_MAGIC_64 {
            u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        } else {
            u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
        };
        match cputype {
            CPU_TYPE_X86_64 => slices.x86_64 = true,
            CPU_TYPE_ARM64 => slices.arm64 = true,
            _ => {}
        }
    }
    slices
}

/// Code-signing metadata extracted from an app bundle (`SecStaticCode`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeSignInfo {
    /// Apple Developer Team ID (`kSecCodeInfoTeamIdentifier`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// Entitlement `com.apple.security.application-groups`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_groups: Vec<String>,
}

/// Platform hooks for app inspection, graceful termination, and `launchctl` bootout.
pub trait AppPlatform: Send + Sync {
    /// Extracts Team ID and app-group entitlements for `bundle`.
    fn code_sign_info(&self, bundle: &Path) -> CodeSignInfo;
    /// Returns all application URLs known to LaunchServices for `bundle_id`.
    fn urls_for_bundle_id(&self, bundle_id: &str) -> Vec<PathBuf>;
    /// Lists files installed by a `.pkg` receipt for `bundle_id` (`pkgutil --files`).
    fn pkg_receipt_files(&self, bundle_id: &str) -> Vec<PathBuf>;
    /// Requests graceful termination (`NSRunningApplication::terminate`). Never force-kills.
    fn terminate_app(&self, bundle_id: &str) -> io::Result<bool>;
    /// Runs `launchctl bootout gui/<uid> <plist>` before trashing a LaunchAgent.
    fn bootout_launch_agent(&self, plist_path: &Path, uid: u32) -> io::Result<()>;
}

/// No-op [`AppPlatform`] for unit tests.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAppPlatform;

impl AppPlatform for NoopAppPlatform {
    fn code_sign_info(&self, _bundle: &Path) -> CodeSignInfo {
        CodeSignInfo::default()
    }
    fn urls_for_bundle_id(&self, _bundle_id: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    fn pkg_receipt_files(&self, _bundle_id: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    fn terminate_app(&self, _bundle_id: &str) -> io::Result<bool> {
        Ok(false)
    }
    fn bootout_launch_agent(&self, _plist_path: &Path, _uid: u32) -> io::Result<()> {
        Ok(())
    }
}

/// One installed macOS application bundle discovered during inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppEntry {
    /// Display name (`CFBundleDisplayName` / `CFBundleName` / stem).
    pub name: String,
    /// `CFBundleIdentifier`.
    pub bundle_id: String,
    /// Path to the `.app` bundle.
    pub path: PathBuf,
    /// `CFBundleShortVersionString`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `CFBundleVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_version: Option<String>,
    /// `LSMinimumSystemVersion`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    /// `SUFeedURL` (Sparkle appcast, if present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sparkle_feed_url: Option<String>,
    /// Executable Mach-O architecture slices.
    pub slices: ArchSlices,
    /// `true` if `Contents/_MASReceipt/receipt` exists (Mac App Store).
    pub is_mas: bool,
    /// `true` if located under `/System/Applications` (read-only, never uninstallable).
    pub is_system: bool,
    /// Code-signing Team ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// App-group entitlements (`com.apple.security.application-groups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_groups: Vec<String>,
    /// Allocated disk usage of the `.app` bundle.
    pub size_allocated: u64,
    /// `true` if currently running.
    pub running: bool,
    /// Registered interactive uninstaller command (Windows `UninstallString`), if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uninstall_command: Option<String>,
}

/// Default application directories scanned on macOS.
pub fn default_app_roots(home: &Path) -> Vec<PathBuf> {
    vec![
        PathBuf::from("/Applications"),
        home.join("Applications"),
        PathBuf::from("/Applications/Utilities"),
        PathBuf::from("/System/Applications"),
    ]
}

/// Scans `roots` for `.app` bundles, parsing `Info.plist`, Mach-O slices, `_MASReceipt`,
/// and `CodeSignInfo`.
pub fn scan_installed_apps(
    roots: &[PathBuf],
    platform: &dyn AppPlatform,
    running_bundles: &HashSet<String>,
    compute_sizes: bool,
) -> Vec<AppEntry> {
    let mut apps = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    let walk_cfg = WalkConfig::default();
    let module = ModuleId("applications".into());
    let sink = EventSink::noop();
    let cancel = CancellationToken::new();

    for root in roots {
        let Ok(rd) = fs::read_dir(root) else {
            continue;
        };
        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("app") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_dir() || !seen_paths.insert(path.clone()) {
                continue;
            }
            if let Some(app) = inspect_app_bundle(
                &path,
                platform,
                running_bundles,
                compute_sizes,
                &module,
                &walk_cfg,
                &sink,
                &cancel,
            ) {
                apps.push(app);
            }
        }
    }

    apps.sort_by_key(|a| a.name.to_lowercase());
    apps
}

#[allow(clippy::too_many_arguments)]
fn inspect_app_bundle(
    bundle: &Path,
    platform: &dyn AppPlatform,
    running_bundles: &HashSet<String>,
    compute_sizes: bool,
    module: &ModuleId,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> Option<AppEntry> {
    let info_plist = bundle.join("Contents/Info.plist");
    let dict = plist::Value::from_file(&info_plist)
        .ok()
        .and_then(|v| v.into_dictionary())?;

    let str_key = |k: &str| -> Option<String> {
        dict.get(k)
            .and_then(plist::Value::as_string)
            .map(ToString::to_string)
            .filter(|s| !s.is_empty())
    };

    let bundle_id = str_key("CFBundleIdentifier")?;
    let fallback_name = bundle
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(&bundle_id)
        .to_string();
    let name = str_key("CFBundleDisplayName")
        .or_else(|| str_key("CFBundleName"))
        .unwrap_or(fallback_name);

    let slices = str_key("CFBundleExecutable")
        .map(|exe| inspect_macho_slices(&bundle.join("Contents/MacOS").join(exe)))
        .unwrap_or_default();

    let is_mas = bundle.join("Contents/_MASReceipt/receipt").is_file();
    let is_system = bundle.starts_with("/System/Applications");
    let sign = platform.code_sign_info(bundle);
    let size_allocated = if compute_sizes {
        dir_usage(bundle, module, walk_cfg, None, sink, cancel)
            .sizes
            .allocated
    } else {
        0
    };
    let running = running_bundles.contains(&bundle_id);

    Some(AppEntry {
        name,
        bundle_id,
        path: bundle.to_path_buf(),
        version: str_key("CFBundleShortVersionString"),
        build_version: str_key("CFBundleVersion"),
        min_os: str_key("LSMinimumSystemVersion"),
        sparkle_feed_url: str_key("SUFeedURL"),
        slices,
        is_mas,
        is_system,
        team_id: sign.team_id,
        app_groups: sign.app_groups,
        size_allocated,
        running,
        uninstall_command: None,
    })
}
