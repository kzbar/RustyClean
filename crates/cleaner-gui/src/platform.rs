//! Platform facade for `cleaner-gui` (`cleaner-macos` on macOS; `cleaner-windows` on Windows).

#[cfg(target_os = "macos")]
pub use cleaner_macos::{
    FdaProbe, FdaStatus, LoginItemStatus, MacApfsProbe, MacAppPlatform, MacCloudProbe,
    MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe, MacTrasher,
    SafePermanentDeleter, SoundEffect, fetch_sparkle_feed, host_info, is_low_power_mode_enabled,
    launch_bundled_menubar, live_launchctl_snapshots, login_item_status, memory_pressure,
    open_external_url, open_full_disk_access_settings, open_login_items_settings,
    play_system_sound, probe_fda, read_btm_login_items, register_login_item, reveal_in_finder,
    run_maintenance_task, unregister_login_item, volume_capacity_for_path,
};

#[cfg(target_os = "macos")]
pub fn scan_apps(
    home: &std::path::Path,
    running: &std::collections::HashSet<String>,
) -> Vec<cleaner_core::apps::AppEntry> {
    let roots = cleaner_core::apps::default_app_roots(home);
    cleaner_core::apps::scan_installed_apps(&roots, &MacAppPlatform, running, true)
}

#[cfg(target_os = "macos")]
pub fn maintenance_tasks() -> Vec<cleaner_core::maintenance::MaintenanceTaskSpec> {
    let lsreg = resolve_lsregister();
    cleaner_core::maintenance::maintenance_catalog(lsreg.as_deref(), periodic_available())
}

#[cfg(target_os = "macos")]
pub fn launch_uninstaller(_cmd: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Interactive UninstallString is Windows-only",
    ))
}

#[cfg(target_os = "macos")]
pub fn check_app_updates(
    brew_prefix: Option<&std::path::Path>,
    greedy: bool,
) -> std::io::Result<cleaner_core::apps::updater::BrewOutdatedReport> {
    let prefix = brew_prefix
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "Homebrew not found"))?;
    brew_outdated(prefix, greedy)
}

#[cfg(target_os = "macos")]
pub fn upgrade_app_packages_streaming<F>(
    brew_prefix: Option<&std::path::Path>,
    names: &[String],
    cancel: &std::sync::atomic::AtomicBool,
    on_event: F,
) -> std::io::Result<String>
where
    F: FnMut(cleaner_core::apps::updater::UpgradeStreamEvent),
{
    let prefix = brew_prefix
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "Homebrew not found"))?;
    cleaner_macos::brew_upgrade_streaming(prefix, names, cancel, on_event)
}

#[cfg(target_os = "windows")]
pub fn scan_apps(
    _home: &std::path::Path,
    running: &std::collections::HashSet<String>,
) -> Vec<cleaner_core::apps::AppEntry> {
    cleaner_windows::apps::scan_installed_apps(running)
}

#[cfg(target_os = "windows")]
pub fn maintenance_tasks() -> Vec<cleaner_core::maintenance::MaintenanceTaskSpec> {
    cleaner_windows::windows_maintenance_catalog()
}

#[cfg(target_os = "windows")]
pub fn launch_uninstaller(cmd: &str) -> std::io::Result<()> {
    cleaner_windows::launch_uninstaller(cmd)
}

#[cfg(target_os = "windows")]
pub fn check_app_updates(
    _brew_prefix: Option<&std::path::Path>,
    _greedy: bool,
) -> std::io::Result<cleaner_core::apps::updater::BrewOutdatedReport> {
    cleaner_windows::winget_outdated()
}

#[cfg(target_os = "windows")]
pub fn upgrade_app_packages_streaming<F>(
    _brew_prefix: Option<&std::path::Path>,
    names: &[String],
    cancel: &std::sync::atomic::AtomicBool,
    on_event: F,
) -> std::io::Result<String>
where
    F: FnMut(cleaner_core::apps::updater::UpgradeStreamEvent),
{
    cleaner_windows::winget_upgrade_streaming(names, cancel, on_event)
}

#[cfg(target_os = "windows")]
pub use cleaner_windows::tray::{TrayCommand, spawn_tray};

#[cfg(target_os = "windows")]
pub use cleaner_windows::{
    FdaProbe, FdaStatus, LoginItemStatus, SafePermanentDeleter, SoundEffect,
    WinApfsProbe as MacApfsProbe, WinAppPlatform as MacAppPlatform, WinCloudProbe as MacCloudProbe,
    WinImageDecoder as MacImageIoDecoder, WinLaunchController as MacLaunchController,
    WinProcessInspector as MacProcessInspector, WinSpotlightProbe as MacSpotlightProbe,
    WinTrasher as MacTrasher, fetch_sparkle_feed, host_info, is_low_power_mode_enabled,
    launch_bundled_menubar, live_launchctl_snapshots, login_item_status, memory_pressure,
    open_external_url, open_full_disk_access_settings, open_login_items_settings,
    play_system_sound, probe_fda, read_btm_login_items, register_login_item, reveal_in_finder,
    run_maintenance_task, unregister_login_item, volume_capacity_for_path,
};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub {
    use std::collections::{BTreeMap, HashSet};
    use std::io;
    use std::path::{Path, PathBuf};

    use cleaner_core::apps::{AppPlatform, CodeSignInfo};
    use cleaner_core::cloud_privacy::cloud::{CloudFileStatus, CloudProbe, EvictOutcome};
    use cleaner_core::clutter::large_old::LastUsedProbe;
    use cleaner_core::clutter::photos::{DecodedThumbnail, RustImageDecoder, ThumbnailDecoder};
    use cleaner_core::env::{CAPTURED_ENV_VARS, HostInfo};
    use cleaner_core::executor::{PermanentDeleter, ProcessInspector, Trasher};
    use cleaner_core::maintenance::startup::{
        BtmLoginItem, LaunchController, LaunchItem, LaunchctlSnapshot,
    };
    use cleaner_core::maintenance::{MaintenanceTaskId, MemoryPressure, PrivilegedResult};
    pub use cleaner_core::platform_types::{
        FdaProbe, FdaStatus, HostArch, LoginItemStatus, SoundEffect, VolumeCapacity,
    };
    use cleaner_core::space_lens::{ApfsMeta, ApfsProbe};

    fn unsupported(feature: &str) -> io::Error {
        io::Error::new(
            io::ErrorKind::Unsupported,
            format!("{feature} is not yet implemented on this OS (pending Phase 5 backend)"),
        )
    }

    pub fn host_info() -> io::Result<HostInfo> {
        let home = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "home directory not set"))?;
        let user = std::env::var("USERNAME")
            .or_else(|_| std::env::var("USER"))
            .unwrap_or_else(|_| "user".to_string());
        let env: BTreeMap<String, String> = CAPTURED_ENV_VARS
            .iter()
            .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_string(), v)))
            .collect();
        Ok(HostInfo {
            home,
            uid: 0,
            user,
            tmpdir: std::env::temp_dir(),
            native_arch: HostArch::compiled(),
            env,
        })
    }

    pub fn probe_fda(_home: &Path) -> FdaProbe {
        FdaProbe {
            status: FdaStatus::Granted,
            evidence: Vec::new(),
        }
    }

    pub fn volume_capacity_for_path(_path: &Path) -> io::Result<VolumeCapacity> {
        Err(unsupported("VolumeCapacity"))
    }

    pub fn is_low_power_mode_enabled() -> bool {
        false
    }

    pub fn memory_pressure() -> MemoryPressure {
        MemoryPressure::Unknown
    }

    pub fn run_maintenance_task(
        _task: MaintenanceTaskId,
        _dry_run: bool,
    ) -> io::Result<PrivilegedResult> {
        Err(unsupported("Maintenance tasks"))
    }

    pub fn live_launchctl_snapshots(_uid: u32) -> (LaunchctlSnapshot, LaunchctlSnapshot) {
        (LaunchctlSnapshot::default(), LaunchctlSnapshot::default())
    }

    pub fn read_btm_login_items() -> Vec<BtmLoginItem> {
        Vec::new()
    }

    pub fn fetch_sparkle_feed(_url: &str) -> io::Result<String> {
        Err(unsupported("Sparkle feed"))
    }

    pub fn open_external_url(_url: &str) -> io::Result<()> {
        Err(unsupported("Open external URL"))
    }

    pub fn open_full_disk_access_settings() -> io::Result<()> {
        Err(unsupported("Full Disk Access settings"))
    }

    pub fn open_login_items_settings() -> io::Result<()> {
        Err(unsupported("Login Items settings"))
    }

    pub fn reveal_in_finder(_path: &Path) -> io::Result<()> {
        Err(unsupported("Reveal in file manager"))
    }

    pub fn play_system_sound(_kind: SoundEffect) {}

    pub fn login_item_status(_identifier: &str) -> LoginItemStatus {
        LoginItemStatus::NotFound
    }

    pub fn register_login_item(_identifier: &str) -> io::Result<()> {
        Err(unsupported("Login item registration"))
    }

    pub fn unregister_login_item(_identifier: &str) -> io::Result<()> {
        Err(unsupported("Login item unregistration"))
    }

    pub fn launch_bundled_menubar() -> Result<bool, String> {
        Err("Menu bar companion is only supported on macOS".to_string())
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacApfsProbe;
    impl ApfsProbe for MacApfsProbe {
        fn probe(&self, _path: &Path) -> ApfsMeta {
            ApfsMeta::default()
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacAppPlatform;
    impl MacAppPlatform {
        pub fn inspect_code_sign(_bundle: &Path) -> CodeSignInfo {
            CodeSignInfo::default()
        }
        pub fn inspect_binary_signature(_path: &Path) -> (bool, Option<String>, bool) {
            (false, None, false)
        }
        pub fn read_user_crontab() -> Vec<String> {
            Vec::new()
        }
    }
    impl AppPlatform for MacAppPlatform {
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

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacCloudProbe;
    impl CloudProbe for MacCloudProbe {
        fn probe(&self, _path: &Path) -> CloudFileStatus {
            CloudFileStatus::default()
        }
        fn evict(&self, _path: &Path) -> io::Result<EvictOutcome> {
            Err(unsupported("Cloud eviction"))
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacImageIoDecoder;
    impl ThumbnailDecoder for MacImageIoDecoder {
        fn decode_256(&self, path: &Path) -> Option<DecodedThumbnail> {
            RustImageDecoder.decode_256(path)
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacLaunchController;
    impl LaunchController for MacLaunchController {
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

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacProcessInspector;
    impl ProcessInspector for MacProcessInspector {
        fn pids_using_path(&self, _path: &Path) -> Vec<u32> {
            Vec::new()
        }
        fn running_bundle_ids(&self) -> HashSet<String> {
            HashSet::new()
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacSpotlightProbe;
    impl LastUsedProbe for MacSpotlightProbe {
        fn last_used_secs(&self, _path: &Path) -> Option<i64> {
            None
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct MacTrasher;
    impl Trasher for MacTrasher {
        fn trash(&self, _path: &Path) -> io::Result<PathBuf> {
            Err(unsupported("Trash / Recycle Bin"))
        }
    }

    #[derive(Debug, Clone, Copy, Default)]
    pub struct SafePermanentDeleter;
    impl PermanentDeleter for SafePermanentDeleter {
        fn delete_tree(&self, _path: &Path) -> io::Result<()> {
            Err(unsupported("Permanent delete"))
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn scan_apps(
    _home: &std::path::Path,
    _running: &std::collections::HashSet<String>,
) -> Vec<cleaner_core::apps::AppEntry> {
    Vec::new()
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn maintenance_tasks() -> Vec<cleaner_core::maintenance::MaintenanceTaskSpec> {
    cleaner_core::maintenance::maintenance_catalog(None, false)
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn launch_uninstaller(_cmd: &str) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Uninstaller launch is not supported on this OS",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn check_app_updates(
    _brew_prefix: Option<&std::path::Path>,
    _greedy: bool,
) -> std::io::Result<cleaner_core::apps::updater::BrewOutdatedReport> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Package updates are not supported on this OS",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub fn upgrade_app_packages_streaming<F>(
    _brew_prefix: Option<&std::path::Path>,
    _names: &[String],
    _cancel: &std::sync::atomic::AtomicBool,
    _on_event: F,
) -> std::io::Result<String>
where
    F: FnMut(cleaner_core::apps::updater::UpgradeStreamEvent),
{
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Package upgrades are not supported on this OS",
    ))
}

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
pub use stub::{
    FdaProbe, FdaStatus, LoginItemStatus, MacApfsProbe, MacAppPlatform, MacCloudProbe,
    MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe, MacTrasher,
    SafePermanentDeleter, SoundEffect, fetch_sparkle_feed, host_info, is_low_power_mode_enabled,
    launch_bundled_menubar, live_launchctl_snapshots, login_item_status, memory_pressure,
    open_external_url, open_full_disk_access_settings, open_login_items_settings,
    play_system_sound, probe_fda, read_btm_login_items, register_login_item, reveal_in_finder,
    run_maintenance_task, unregister_login_item, volume_capacity_for_path,
};
