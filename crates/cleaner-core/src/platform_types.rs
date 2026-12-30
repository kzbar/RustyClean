//! OS-agnostic platform DTOs shared across `cleaner-core`, `cleaner-monitor`,
//! `cleaner-cli`, `cleaner-gui`, and platform backends (`cleaner-macos`, future `cleaner-windows`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::env::Arch;
use crate::maintenance::MemoryPressure;

/// Volume capacity, purgeable space, and local snapshot summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeCapacity {
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// Immediately available bytes.
    pub available_bytes: u64,
    /// Available bytes including purgeable space (equals `available_bytes` when unsupported).
    pub important_available_bytes: u64,
    /// Estimated purgeable space (`important_available_bytes - available_bytes`).
    pub purgeable_bytes: u64,
    /// Local snapshots on this volume (e.g. Time Machine snapshots on macOS).
    pub local_snapshots: Vec<String>,
}

/// Architecture facts about the running host and process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HostArch {
    /// The machine's native CPU architecture.
    pub native: Arch,
    /// Architecture of the running binary slice.
    pub process: Arch,
    /// `true` if this process runs under translation (e.g. Rosetta 2).
    pub translated: bool,
    /// VM page size in bytes (e.g. 4 KiB on x86_64, 16 KiB on Apple Silicon).
    pub page_size: u64,
}

impl HostArch {
    /// Architecture this binary slice was compiled for.
    pub const fn compiled() -> Arch {
        if cfg!(target_arch = "aarch64") {
            Arch::Aarch64
        } else {
            Arch::X86_64
        }
    }
}

/// Overall Full Disk Access (or OS-equivalent privacy permission) verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FdaStatus {
    /// Access granted (or not gated on this OS).
    Granted,
    /// OS privacy layer denied access to a protected target.
    Denied,
    /// No probe target exists (cannot tell).
    Undetermined,
}

/// Result of a single FDA probe target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// Opened successfully.
    Readable,
    /// Denied (`EPERM` / `EACCES`).
    Denied,
    /// File does not exist.
    Missing,
    /// Any other error.
    Error,
}

/// FDA verdict with the evidence used to reach it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FdaProbe {
    /// Verdict.
    pub status: FdaStatus,
    /// Per-path outcomes.
    pub evidence: Vec<(PathBuf, ProbeOutcome)>,
}

/// Registration status for the background menu-bar / tray login item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LoginItemStatus {
    /// Not registered with the OS login-item service.
    #[default]
    NotRegistered,
    /// Enabled and registered.
    Enabled,
    /// Registered, awaiting user approval in OS settings.
    RequiresApproval,
    /// Target helper bundle/binary not found.
    NotFound,
}

/// Semantic UI sound cues.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SoundEffect {
    /// Subtle chime when a scan completes.
    ScanComplete,
    /// Completion cue when a cleanup finishes.
    CleanComplete,
    /// Alert cue on error or warning.
    WarningOrError,
}

impl SoundEffect {
    /// Built-in macOS system sound name.
    pub fn macos_name(self) -> &'static str {
        match self {
            SoundEffect::ScanComplete => "Glass",
            SoundEffect::CleanComplete => "Hero",
            SoundEffect::WarningOrError => "Basso",
        }
    }
}

/// Raw per-core CPU tick counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CoreTicks {
    /// User-mode ticks.
    pub user: u64,
    /// Kernel/system-mode ticks.
    pub system: u64,
    /// Idle ticks.
    pub idle: u64,
    /// Nice/low-priority user ticks.
    pub nice: u64,
}

/// Raw CPU tick snapshot plus optional P/E core counts.
#[derive(Debug, Clone, Default)]
pub struct RawCpuSample {
    /// Per-logical-core tick counters.
    pub cores: Vec<CoreTicks>,
    /// Performance core count (if heterogeneous CPU).
    pub perf_cores: Option<u32>,
    /// Efficiency core count (if heterogeneous CPU).
    pub eff_cores: Option<u32>,
}

/// Raw VM page counters + runtime page size.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawVmSample {
    /// OS virtual memory page size in bytes.
    pub page_size: u64,
    /// Total physical RAM in bytes.
    pub total_ram: u64,
    /// Free pages.
    pub free_pages: u64,
    /// Active pages.
    pub active_pages: u64,
    /// Inactive pages.
    pub inactive_pages: u64,
    /// Wired / non-paged kernel pages.
    pub wired_pages: u64,
    /// Compressed pages.
    pub compressed_pages: u64,
    /// Speculative pages.
    pub speculative_pages: u64,
    /// Total swap/pagefile bytes.
    pub swap_total: u64,
    /// Used swap/pagefile bytes.
    pub swap_used: u64,
    /// Memory pressure classification.
    pub pressure: MemoryPressure,
}

/// Cumulative disk and network byte counters.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawIoCounters {
    /// Total disk bytes read since boot.
    pub disk_read_bytes: u64,
    /// Total disk bytes written since boot.
    pub disk_write_bytes: u64,
    /// Total network bytes received since boot.
    pub net_rx_bytes: u64,
    /// Total network bytes transmitted since boot.
    pub net_tx_bytes: u64,
}

/// Battery telemetry snapshot.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatteryInfo {
    /// `true` if a battery is present (laptops).
    pub present: bool,
    /// Current charge percentage (`0.0..=100.0`).
    pub charge_percent: f32,
    /// Battery health percentage (`max_capacity / design_capacity * 100`).
    pub health_percent: f32,
    /// Charge cycle count.
    pub cycle_count: u32,
    /// Design capacity (mAh).
    pub design_capacity: u64,
    /// Current maximum capacity (mAh).
    pub max_capacity: u64,
    /// Temperature in Celsius, if reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature_c: Option<f32>,
    /// `true` if currently charging.
    pub is_charging: bool,
    /// `true` if plugged into AC power.
    pub external_connected: bool,
}

/// Thermal state classification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThermalState {
    /// Normal thermal operating range.
    #[default]
    Nominal,
    /// Slightly elevated temperature.
    Fair,
    /// High temperature; performance may be throttled.
    Serious,
    /// Critical thermal throttling.
    Critical,
}

impl ThermalState {
    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            ThermalState::Nominal => "Nominal",
            ThermalState::Fair => "Fair",
            ThermalState::Serious => "Serious",
            ThermalState::Critical => "Critical",
        }
    }
}
