//! Platform facade for `cleaner-cli` (`cleaner-macos` on macOS; `cleaner-windows` on Windows).

#[cfg(target_os = "macos")]
pub use cleaner_macos::{
    FULL_DISK_ACCESS_SETTINGS_URL, FdaProbe, FdaStatus, HostArch, MacApfsProbe, MacAppPlatform,
    MacCloudProbe, MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe,
    MacTrasher, SafePermanentDeleter, VolumeCapacity, brew_outdated, detect_host_arch, host_info,
    is_low_power_mode_enabled, live_launchctl_snapshots, memory_pressure, periodic_available,
    probe_fda, read_btm_login_items, resolve_lsregister, run_maintenance_task,
    volume_capacity_for_path,
};

#[cfg(target_os = "macos")]
pub fn os_version() -> String {
    cleaner_macos::sysctl::string("kern.osproductversion").unwrap_or_default()
}

#[cfg(target_os = "windows")]
pub use cleaner_windows::{
    FULL_DISK_ACCESS_SETTINGS_URL, FdaProbe, FdaStatus, HostArch, SafePermanentDeleter,
    VolumeCapacity, WinApfsProbe as MacApfsProbe, WinAppPlatform as MacAppPlatform,
    WinCloudProbe as MacCloudProbe, WinImageDecoder as MacImageIoDecoder,
    WinLaunchController as MacLaunchController, WinProcessInspector as MacProcessInspector,
    WinSpotlightProbe as MacSpotlightProbe, WinTrasher as MacTrasher, brew_outdated,
    detect_host_arch, host_info, is_low_power_mode_enabled, live_launchctl_snapshots,
    memory_pressure, os_version, periodic_available, probe_fda, read_btm_login_items,
    resolve_lsregister, run_maintenance_task, volume_capacity_for_path,
};

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
mod stub {
    use std::collections::{BTreeMap, HashSet};
    use std::io;
    use std::path::{Path, PathBuf};

    use cleaner_core::apps::updater::BrewOutdatedReport;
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
    pub use cleaner_core::platform_types::{FdaProbe, FdaStatus, HostArch, VolumeCapacity};
    use cleaner_core::space_lens::{ApfsMeta, ApfsProbe};

    pub const FULL_DISK_ACCESS_SETTINGS_URL: &str = "";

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

    pub fn detect_host_arch() -> io::Result<HostArch> {
        let arch = HostArch::compiled();
        Ok(HostArch {
            native: arch,
            process: arch,
            translated: false,
            page_size: 4096,
        })
    }

    pub fn os_version() -> String {
        std::env::consts::OS.to_string()
    }

    pub fn probe_fda(_home: &Path) -> FdaProbe {
        FdaProbe {
            status: FdaStatus::Undetermined,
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

    pub fn resolve_lsregister() -> Option<PathBuf> {
        None
    }

    pub fn periodic_available() -> bool {
        false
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

    pub fn brew_outdated(_brew_prefix: &Path, _greedy: bool) -> io::Result<BrewOutdatedReport> {
        Err(unsupported("Homebrew"))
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
pub use stub::{
    FULL_DISK_ACCESS_SETTINGS_URL, FdaProbe, FdaStatus, HostArch, MacApfsProbe, MacAppPlatform,
    MacCloudProbe, MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe,
    MacTrasher, SafePermanentDeleter, VolumeCapacity, brew_outdated, detect_host_arch, host_info,
    is_low_power_mode_enabled, live_launchctl_snapshots, memory_pressure, os_version,
    periodic_available, probe_fda, read_btm_login_items, resolve_lsregister, run_maintenance_task,
    volume_capacity_for_path,
};
