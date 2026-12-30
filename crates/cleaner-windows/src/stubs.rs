//! Clean typed stubs for deferred/macOS-only platform adapters on Windows.

use std::io;
use std::path::{Path, PathBuf};

use cleaner_core::apps::updater::BrewOutdatedReport;
use cleaner_core::apps::{AppPlatform, CodeSignInfo};
use cleaner_core::cloud_privacy::cloud::{CloudFileStatus, CloudProbe, EvictOutcome};
use cleaner_core::clutter::large_old::LastUsedProbe;
use cleaner_core::clutter::photos::{DecodedThumbnail, RustImageDecoder, ThumbnailDecoder};
use cleaner_core::maintenance::startup::{LaunchController, LaunchItem, LaunchctlSnapshot};
use cleaner_core::platform_types::{FdaProbe, FdaStatus, LoginItemStatus, SoundEffect};
use cleaner_core::space_lens::{ApfsMeta, ApfsProbe};

/// Placeholder settings URL (macOS Full Disk Access does not apply on Windows).
pub const FULL_DISK_ACCESS_SETTINGS_URL: &str = "";

fn unsupported(feature: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        format!("{feature} is not supported on Windows yet"),
    )
}

/// Windows has no macOS TCC/FDA gate; reports `Granted` with empty evidence.
pub fn probe_fda(_home: &Path) -> FdaProbe {
    FdaProbe {
        status: FdaStatus::Granted,
        evidence: Vec::new(),
    }
}

/// macOS `lsregister` (not applicable on Windows).
pub fn resolve_lsregister() -> Option<PathBuf> {
    None
}

/// macOS `/usr/sbin/periodic` (not applicable on Windows).
pub fn periodic_available() -> bool {
    false
}

/// macOS `launchctl` snapshots (not applicable on Windows).
pub fn live_launchctl_snapshots(_uid: u32) -> (LaunchctlSnapshot, LaunchctlSnapshot) {
    (LaunchctlSnapshot::default(), LaunchctlSnapshot::default())
}

/// Homebrew outdated check (macOS-only; winget/scoop deferred).
pub fn brew_outdated(_brew_prefix: &Path, _greedy: bool) -> io::Result<BrewOutdatedReport> {
    Err(unsupported("Homebrew"))
}

/// Homebrew upgrade (macOS-only).
pub fn brew_upgrade(_brew_prefix: &Path, _names: &[String]) -> io::Result<String> {
    Err(unsupported("Homebrew upgrade"))
}

/// Sparkle appcast feed fetch (macOS-only).
pub fn fetch_sparkle_feed(_url: &str) -> io::Result<String> {
    Err(unsupported("Sparkle feed"))
}

/// Opens an external URL in the default browser (deferred).
pub fn open_external_url(_url: &str) -> io::Result<()> {
    Err(unsupported("Open external URL"))
}

/// Opens macOS Full Disk Access settings (not applicable on Windows).
pub fn open_full_disk_access_settings() -> io::Result<()> {
    Err(unsupported("Full Disk Access settings"))
}

/// Opens Windows Settings → Apps → Startup (`ms-settings:startupapps`).
pub fn open_login_items_settings() -> io::Result<()> {
    std::process::Command::new("explorer.exe")
        .arg("ms-settings:startupapps")
        .spawn()
        .map(|_| ())
}

/// Reveals `path` in Windows File Explorer (`explorer.exe /select,<path>`).
pub fn reveal_in_finder(path: &Path) -> io::Result<()> {
    let mut arg = std::ffi::OsString::from("/select,");
    arg.push(path.as_os_str());
    std::process::Command::new("explorer.exe")
        .arg(arg)
        .spawn()
        .map(|_| ())
}

/// System sound feedback (no-op on Windows for now).
pub fn play_system_sound(_kind: SoundEffect) {}

/// Menu bar login item status (macOS-only).
pub fn login_item_status(_identifier: &str) -> LoginItemStatus {
    LoginItemStatus::NotFound
}

/// Menu bar login item registration (macOS-only).
pub fn register_login_item(_identifier: &str) -> io::Result<()> {
    Err(unsupported("Login item registration"))
}

/// Menu bar login item unregistration (macOS-only).
pub fn unregister_login_item(_identifier: &str) -> io::Result<()> {
    Err(unsupported("Login item unregistration"))
}

/// Bundled macOS menu bar launcher (not applicable on Windows).
pub fn launch_bundled_menubar() -> Result<bool, String> {
    Err("Menu bar companion is only supported on macOS".to_string())
}

/// No-op APFS probe on Windows (NTFS has no APFS clone/dataless metadata).
#[derive(Debug, Clone, Copy, Default)]
pub struct WinApfsProbe;

impl ApfsProbe for WinApfsProbe {
    fn probe(&self, _path: &Path) -> ApfsMeta {
        ApfsMeta::default()
    }
}

/// Deferred Windows app platform adapter.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinAppPlatform;

impl WinAppPlatform {
    /// Authenticode inspection (deferred).
    pub fn inspect_code_sign(_bundle: &Path) -> CodeSignInfo {
        CodeSignInfo::default()
    }

    /// Binary signature inspection (deferred).
    pub fn inspect_binary_signature(_path: &Path) -> (bool, Option<String>, bool) {
        (false, None, false)
    }

    /// User crontab (macOS/Unix-only; Windows Task Scheduler deferred).
    pub fn read_user_crontab() -> Vec<String> {
        Vec::new()
    }
}

impl AppPlatform for WinAppPlatform {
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
        Err(unsupported("App termination"))
    }

    fn bootout_launch_agent(&self, _plist_path: &Path, _uid: u32) -> io::Result<()> {
        Err(unsupported("LaunchAgent bootout"))
    }
}

/// Deferred cloud storage probe (OneDrive Files On-Demand deferred).
#[derive(Debug, Clone, Copy, Default)]
pub struct WinCloudProbe;

impl CloudProbe for WinCloudProbe {
    fn probe(&self, _path: &Path) -> CloudFileStatus {
        CloudFileStatus::default()
    }

    fn evict(&self, _path: &Path) -> io::Result<EvictOutcome> {
        Err(unsupported("Cloud eviction"))
    }
}

/// Pure-Rust thumbnail decoder backed by `cleaner_core::clutter::photos::RustImageDecoder`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinImageDecoder;

impl ThumbnailDecoder for WinImageDecoder {
    fn decode_256(&self, path: &Path) -> Option<DecodedThumbnail> {
        RustImageDecoder.decode_256(path)
    }
}

/// Deferred Windows startup item controller (Registry Run / Startup folder deferred).
#[derive(Debug, Clone, Copy, Default)]
pub struct WinLaunchController;

impl LaunchController for WinLaunchController {
    fn disable_item(
        &self,
        _item: &LaunchItem,
        _uid: u32,
        _dry_run: bool,
    ) -> io::Result<Vec<String>> {
        Err(unsupported("Startup item control"))
    }

    fn enable_item(
        &self,
        _item: &LaunchItem,
        _uid: u32,
        _dry_run: bool,
    ) -> io::Result<Vec<String>> {
        Err(unsupported("Startup item control"))
    }
}

/// No-op last-used probe on Windows (falls back to `mtime`).
#[derive(Debug, Clone, Copy, Default)]
pub struct WinSpotlightProbe;

impl LastUsedProbe for WinSpotlightProbe {
    fn last_used_secs(&self, _path: &Path) -> Option<i64> {
        None
    }
}
