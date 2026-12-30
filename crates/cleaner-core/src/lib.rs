//! # cleaner-core
//!
//! Platform-neutral domain logic for RustyClean. This crate contains **no `unsafe`**;
//! every OS-specific capability is provided by `cleaner-macos` through plain data
//! (e.g. [`env::HostInfo`]) or traits (e.g. [`env::PathProbe`]).
//!
//! Safety model (see [`safety`]): a path may only be acted upon if it
//! 1. is strictly inside an allow-listed root declared by the rule that produced it,
//! 2. is not matched by the immutable built-in deny-list (or user/dynamic additions),
//! 3. is inside the `RUSTYCLEAN_JAIL` directory when one is configured (always in tests),
//! 4. still matches the fingerprint captured at scan time (TOCTOU protection).
#![forbid(unsafe_code)]

pub mod apps;
pub mod audit;
pub mod cloud_privacy;
pub mod clutter;
pub mod env;
pub mod executor;
pub mod fs_meta;
pub mod maintenance;
pub mod model;
pub mod path;
pub mod plan;
pub mod platform_types;
pub mod rules;
pub mod safety;
pub mod scanner;
pub mod smart_care;
pub mod space_lens;
pub mod walker;

/// Name of the environment variable that confines every destructive operation to a directory.
pub const JAIL_ENV_VAR: &str = "RUSTYCLEAN_JAIL";

/// Reverse-DNS identifiers for the RustyClean bundles.
pub mod bundle_ids {
    /// Main GUI application.
    pub const APP: &str = "com.rustyclean.app";
    /// Menu bar login item.
    pub const MENUBAR: &str = "com.rustyclean.menubar";
    /// Optional privileged helper (Phase 10).
    pub const HELPER: &str = "com.rustyclean.helper";
}
