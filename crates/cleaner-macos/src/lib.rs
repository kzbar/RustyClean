//! # cleaner-macos
//!
//! Safe wrappers around macOS APIs (sysctl, passwd database, TCC probes, ...). This is the
//! **only** RustyClean crate permitted to use `unsafe`; every `unsafe` block carries a
//! `// SAFETY:` justification (enforced by `clippy::undocumented_unsafe_blocks`).
//!
//! Phase 0 scope: runtime architecture detection (Rosetta-aware), host/user info, and
//! Full Disk Access detection. Objective-C framework bindings (`objc2-*`) arrive in Phase 1+.

#[cfg(not(target_os = "macos"))]
compile_error!("cleaner-macos only supports macOS targets");

pub mod apfs;
pub mod apps;
pub mod arch;
pub mod cloud;
pub mod delete;
pub mod fast_walk;
pub mod fda;
pub mod host;
pub mod maintenance;
pub mod monitor;
pub mod photos;
pub mod popover;
pub mod process;
pub mod sound;
pub mod sysctl;
pub mod trash;

pub use apfs::{MacApfsProbe, VolumeCapacity, reveal_in_finder, volume_capacity_for_path};
pub use apps::{
    MacAppPlatform, brew_outdated, brew_upgrade, brew_upgrade_streaming, fetch_sparkle_feed,
    open_external_url,
};
pub use arch::{HostArch, detect_host_arch};
pub use cloud::MacCloudProbe;
pub use delete::SafePermanentDeleter;
pub use fast_walk::{MacFastWalker, walk_dir_fast};
pub use fda::{
    FULL_DISK_ACCESS_SETTINGS_URL, FdaProbe, FdaStatus, open_full_disk_access_settings, probe_fda,
};
pub use host::{host_info, is_low_power_mode_enabled};
pub use maintenance::{
    MacLaunchController, OsascriptRunner, live_launchctl_snapshots, memory_pressure,
    open_login_items_settings, periodic_available, read_btm_login_items, resolve_lsregister,
    run_maintenance_task,
};
pub use monitor::{
    LoginItemStatus, launch_bundled_menubar, login_item_status, register_login_item,
    unregister_login_item,
};
pub use photos::{MacImageIoDecoder, MacSpotlightProbe};
pub use popover::{
    DASHBOARD_HEIGHT, FOOTER_HEIGHT, POPOVER_HEIGHT, POPOVER_WIDTH, PopoverAction,
    StatusBarPopover, TextOverlay,
};
pub use process::MacProcessInspector;
pub use sound::{SoundEffect, play_system_sound};
pub use trash::MacTrasher;
