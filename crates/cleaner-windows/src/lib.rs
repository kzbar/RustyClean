//! # cleaner-windows
//!
//! Safe Rust wrappers around Win32 APIs for RustyClean on Windows
//! (`x86_64-pc-windows-msvc` and `x86_64-pc-windows-gnu`).
//! Every `unsafe` block carries a `// SAFETY:` justification.

#[cfg(not(target_os = "windows"))]
compile_error!("cleaner-windows only supports Windows targets");

pub mod apps;
pub mod delete;
pub mod host;
pub mod maintenance;
pub mod monitor;
pub mod process;
pub mod startup;
pub mod stubs;
pub mod trash;
pub mod tray;
pub mod volume;

pub use apps::{
    WinInstalledApp, launch_uninstaller, list_installed_apps, winget_outdated, winget_upgrade,
    winget_upgrade_streaming,
};
pub use cleaner_core::platform_types::{
    BatteryInfo, CoreTicks, FdaProbe, FdaStatus, HostArch, LoginItemStatus, ProbeOutcome,
    RawCpuSample, RawIoCounters, RawVmSample, SoundEffect, ThermalState, VolumeCapacity,
};
pub use delete::SafePermanentDeleter;
pub use host::{detect_host_arch, host_info, is_low_power_mode_enabled, os_version};
pub use maintenance::{run_maintenance_task, windows_maintenance_catalog};
pub use monitor::memory_pressure;
pub use process::WinProcessInspector;
pub use startup::{WinStartupItem, list_startup_items, read_btm_login_items};
pub use stubs::{
    FULL_DISK_ACCESS_SETTINGS_URL, WinApfsProbe, WinAppPlatform, WinCloudProbe, WinImageDecoder,
    WinLaunchController, WinSpotlightProbe, brew_outdated, brew_upgrade, fetch_sparkle_feed,
    launch_bundled_menubar, live_launchctl_snapshots, login_item_status, open_external_url,
    open_full_disk_access_settings, open_login_items_settings, periodic_available,
    play_system_sound, probe_fda, register_login_item, resolve_lsregister, reveal_in_finder,
    unregister_login_item,
};
pub use trash::WinTrasher;
pub use volume::volume_capacity_for_path;
