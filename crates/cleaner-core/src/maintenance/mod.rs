//! Performance & Maintenance: closed [`PrivilegedOp`] enum with POSIX escaping,
//! safe macOS maintenance tasks, memory pressure classification, and Startup/Background
//! LaunchAgent/LaunchDaemon + BTM Login Items inspection.

pub mod startup;

#[cfg(test)]
mod tests;

use std::fmt;
use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::safety::GuardedPath;

/// Validated reverse-DNS launchd label (rejects `com.apple.*` and any shell metacharacters).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LaunchLabel(String);

impl LaunchLabel {
    /// Validates a non-Apple launchd label.
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if s.is_empty() || s.len() > 256 {
            return Err("launchd label must be 1..=256 characters".into());
        }
        if s.to_ascii_lowercase().starts_with("com.apple.") {
            return Err(format!("refusing to modify Apple system service: {s}"));
        }
        if !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return Err(format!(
                "invalid characters in launchd label (allowed: [A-Za-z0-9._-]): {s}"
            ));
        }
        if s.contains("..") {
            return Err(format!("invalid '..' in launchd label: {s}"));
        }
        Ok(Self(s))
    }

    /// Raw validated label string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LaunchLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Validated mount volume path (`/` or `/Volumes/<single-name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct VolumePath(String);

impl VolumePath {
    /// Root volume `/`.
    pub fn root() -> Self {
        Self("/".to_string())
    }

    /// Validates a volume path (`/` or `/Volumes/<name>` without NUL or traversal).
    pub fn new(raw: impl Into<String>) -> Result<Self, String> {
        let s = raw.into();
        if s == "/" {
            return Ok(Self(s));
        }
        let Some(rest) = s.strip_prefix("/Volumes/") else {
            return Err(format!("volume must be '/' or '/Volumes/<name>': {s}"));
        };
        if rest.is_empty()
            || rest.contains('/')
            || rest.contains('\0')
            || rest == "."
            || rest == ".."
        {
            return Err(format!("invalid volume name: {s}"));
        }
        Ok(Self(s))
    }

    /// Raw validated path string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Strictly closed set of privileged operations accepted by [`PrivilegedRunner`].
///
/// Free-form shell strings are never accepted. Every path inside `TrashSystemPaths` must
/// already have been authorized by [`crate::safety::SafetyGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegedOp {
    /// Flush macOS DNS cache (`dscacheutil -flushcache` + `killall -HUP mDNSResponder`).
    FlushDns,
    /// Purge inactive disk cache / RAM (`purge`).
    PurgeRam,
    /// Erase and rebuild Spotlight index on `VolumePath` (`mdutil -E <vol>`).
    MdutilReindex(VolumePath),
    /// Thin local Time Machine snapshots (`tmutil thinlocalsnapshots <vol> <bytes> 4`).
    ThinSnapshots {
        /// Target volume.
        volume: VolumePath,
        /// Bytes to request thinning.
        bytes: u64,
    },
    /// Unload a system LaunchDaemon (`launchctl bootout system/<label>`).
    BootoutDaemon(LaunchLabel),
    /// Persist-disable a system LaunchDaemon (`launchctl disable system/<label>`).
    DisableDaemon(LaunchLabel),
    /// Re-enable a previously disabled system LaunchDaemon (`launchctl enable system/<label>`).
    EnableDaemon(LaunchLabel),
    /// Run macOS periodic scripts (only when `/usr/sbin/periodic` exists on this OS).
    RunPeriodic,
    /// Move already-guarded system paths into a root-safe Trash/removal action.
    TrashSystemPaths(Vec<GuardedPath>),
}

/// Escapes `s` as a POSIX single-quoted literal (`'` → `'\''`). Rejects embedded NULs.
pub fn posix_single_quote(s: &str) -> Result<String, io::Error> {
    if s.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "argument contains NUL byte",
        ));
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    Ok(out)
}

/// Renders one closed [`PrivilegedOp`] into a shell-safe command string.
pub fn render_privileged_op(op: &PrivilegedOp) -> Result<String, io::Error> {
    match op {
        PrivilegedOp::FlushDns => {
            Ok("/usr/bin/dscacheutil -flushcache && /usr/bin/killall -HUP mDNSResponder".into())
        }
        PrivilegedOp::PurgeRam => Ok("/usr/sbin/purge".into()),
        PrivilegedOp::MdutilReindex(vol) => Ok(format!(
            "/usr/bin/mdutil -E {}",
            posix_single_quote(vol.as_str())?
        )),
        PrivilegedOp::ThinSnapshots { volume, bytes } => Ok(format!(
            "/usr/bin/tmutil thinlocalsnapshots {} {bytes} 4",
            posix_single_quote(volume.as_str())?
        )),
        PrivilegedOp::BootoutDaemon(label) => Ok(format!(
            "/bin/launchctl bootout {}",
            posix_single_quote(&format!("system/{}", label.as_str()))?
        )),
        PrivilegedOp::DisableDaemon(label) => Ok(format!(
            "/bin/launchctl disable {}",
            posix_single_quote(&format!("system/{}", label.as_str()))?
        )),
        PrivilegedOp::EnableDaemon(label) => Ok(format!(
            "/bin/launchctl enable {}",
            posix_single_quote(&format!("system/{}", label.as_str()))?
        )),
        PrivilegedOp::RunPeriodic => Ok("/usr/sbin/periodic daily weekly monthly".into()),
        PrivilegedOp::TrashSystemPaths(paths) => {
            if paths.is_empty() {
                return Ok(":".into());
            }
            let mut cmds = Vec::with_capacity(paths.len());
            for gp in paths {
                let p = gp.resolved().to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "non-UTF-8 guarded path")
                })?;
                cmds.push(format!("/bin/rm -rf -- {}", posix_single_quote(p)?));
            }
            Ok(cmds.join(" && "))
        }
    }
}

/// Renders a batch of [`PrivilegedOp`]s into a single shell command (one admin prompt).
pub fn render_batched_script(ops: &[PrivilegedOp]) -> Result<String, io::Error> {
    let mut parts = Vec::with_capacity(ops.len());
    for op in ops {
        parts.push(render_privileged_op(op)?);
    }
    Ok(parts.join(" && "))
}

/// Output of [`PrivilegedRunner::run_batch`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivilegedResult {
    /// Exact commands rendered from the closed [`PrivilegedOp`] list.
    pub commands: Vec<String>,
    /// `true` if simulated without executing or prompting.
    pub dry_run: bool,
    /// Captured stdout (empty on dry-run).
    pub stdout: String,
}

/// Executes a batch of closed [`PrivilegedOp`]s with administrator privileges.
pub trait PrivilegedRunner: Send + Sync {
    /// Runs `ops` in a single elevation prompt (or returns rendered commands on `dry_run`).
    fn run_batch(&self, ops: &[PrivilegedOp], dry_run: bool) -> io::Result<PrivilegedResult>;
}

/// macOS VM memory pressure (`kern.memorystatus_vm_pressure_level`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryPressure {
    /// Normal (`1`).
    Normal,
    /// Warning (`2`).
    Warn,
    /// Critical (`4`).
    Critical,
    /// Unavailable / unknown.
    #[default]
    Unknown,
}

impl MemoryPressure {
    /// Converts the raw sysctl integer into [`MemoryPressure`].
    pub fn from_sysctl(val: Option<i64>) -> Self {
        match val {
            Some(1) => MemoryPressure::Normal,
            Some(2) => MemoryPressure::Warn,
            Some(4) => MemoryPressure::Critical,
            _ => MemoryPressure::Unknown,
        }
    }

    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            MemoryPressure::Normal => "Normal",
            MemoryPressure::Warn => "Warning",
            MemoryPressure::Critical => "Critical",
            MemoryPressure::Unknown => "Unknown",
        }
    }
}

/// Supported maintenance task identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MaintenanceTaskId {
    FlushDns,
    PurgeRam,
    ReindexSpotlight,
    RebuildLaunchServices,
    ThinSnapshots,
    VerifyDisk,
    PeriodicScripts,
}

impl MaintenanceTaskId {
    /// Parses a CLI task slug (e.g. `flush-dns`, `verify-disk`).
    pub fn from_slug(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "flush-dns" | "dns" => Some(Self::FlushDns),
            "purge-ram" | "purge" => Some(Self::PurgeRam),
            "reindex-spotlight" | "spotlight" => Some(Self::ReindexSpotlight),
            "rebuild-launch-services" | "launch-services" => Some(Self::RebuildLaunchServices),
            "thin-snapshots" | "snapshots" => Some(Self::ThinSnapshots),
            "verify-disk" | "disk" => Some(Self::VerifyDisk),
            "periodic" | "periodic-scripts" => Some(Self::PeriodicScripts),
            _ => None,
        }
    }

    /// Canonical CLI slug.
    pub fn slug(self) -> &'static str {
        match self {
            Self::FlushDns => "flush-dns",
            Self::PurgeRam => "purge-ram",
            Self::ReindexSpotlight => "reindex-spotlight",
            Self::RebuildLaunchServices => "rebuild-launch-services",
            Self::ThinSnapshots => "thin-snapshots",
            Self::VerifyDisk => "verify-disk",
            Self::PeriodicScripts => "periodic-scripts",
        }
    }
}

/// Descriptive metadata for one maintenance task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MaintenanceTaskSpec {
    /// Task identifier.
    pub id: MaintenanceTaskId,
    /// CLI slug.
    pub slug: String,
    /// Display title.
    pub title: String,
    /// Explanation of what the task does.
    pub description: String,
    /// Whether administrator privileges are required.
    pub requires_admin: bool,
    /// Whether this task is available on the current macOS version.
    pub available: bool,
    /// Optional caveat or note (e.g. limited benefit of `purge`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Exact commands that will be executed.
    pub preview_commands: Vec<String>,
}

/// Builds the catalog of maintenance tasks for the current host.
pub fn maintenance_catalog(
    lsregister_path: Option<&Path>,
    periodic_available: bool,
) -> Vec<MaintenanceTaskSpec> {
    let lsreg_cmd = lsregister_path
        .map(|p| {
            format!(
                "{} -r -domain local -domain system -domain user",
                p.display()
            )
        })
        .unwrap_or_else(|| "lsregister (not found)".into());

    vec![
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::FlushDns,
            slug: MaintenanceTaskId::FlushDns.slug().into(),
            title: "Flush DNS Cache".into(),
            description: "Clears macOS DNS resolver cache and reloads mDNSResponder.".into(),
            requires_admin: true,
            available: true,
            note: None,
            preview_commands: vec![render_privileged_op(&PrivilegedOp::FlushDns).unwrap_or_default()],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::PurgeRam,
            slug: MaintenanceTaskId::PurgeRam.slug().into(),
            title: "Free Inactive RAM (purge)".into(),
            description: "Forces disk cache eviction via `/usr/sbin/purge`.".into(),
            requires_admin: true,
            available: true,
            note: Some(
                "macOS manages inactive RAM automatically; `purge` provides only temporary relief and may briefly slow app launches."
                    .into(),
            ),
            preview_commands: vec![render_privileged_op(&PrivilegedOp::PurgeRam).unwrap_or_default()],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::ReindexSpotlight,
            slug: MaintenanceTaskId::ReindexSpotlight.slug().into(),
            title: "Reindex Spotlight".into(),
            description: "Erases and rebuilds the Spotlight metadata index on `/`.".into(),
            requires_admin: true,
            available: true,
            note: Some("Reindexing runs in the background; check status with `mdutil -s /`.".into()),
            preview_commands: vec![
                render_privileged_op(&PrivilegedOp::MdutilReindex(VolumePath::root()))
                    .unwrap_or_default(),
            ],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::RebuildLaunchServices,
            slug: MaintenanceTaskId::RebuildLaunchServices.slug().into(),
            title: "Rebuild Launch Services".into(),
            description: "Fixes duplicate 'Open With' entries and stale app associations.".into(),
            requires_admin: false,
            available: lsregister_path.is_some(),
            note: None,
            preview_commands: vec![lsreg_cmd],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::ThinSnapshots,
            slug: MaintenanceTaskId::ThinSnapshots.slug().into(),
            title: "Thin Local Time Machine Snapshots".into(),
            description: "Requests macOS to thin local APFS Time Machine snapshots (up to 10 GB, urgency 4).".into(),
            requires_admin: true,
            available: true,
            note: None,
            preview_commands: vec![
                render_privileged_op(&PrivilegedOp::ThinSnapshots {
                    volume: VolumePath::root(),
                    bytes: 10 * 1024 * 1024 * 1024,
                })
                .unwrap_or_default(),
            ],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::VerifyDisk,
            slug: MaintenanceTaskId::VerifyDisk.slug().into(),
            title: "Verify Startup Disk (Read-Only)".into(),
            description: "Runs `diskutil verifyVolume /` to check APFS volume integrity.".into(),
            requires_admin: false,
            available: true,
            note: Some(
                "Disk permission repair was removed by Apple in OS X 10.11 (SIP) and is intentionally not offered."
                    .into(),
            ),
            preview_commands: vec!["/usr/sbin/diskutil verifyVolume /".into()],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::PeriodicScripts,
            slug: MaintenanceTaskId::PeriodicScripts.slug().into(),
            title: "Run Periodic Maintenance Scripts".into(),
            description: "Runs legacy daily/weekly/monthly periodic scripts if present on this macOS version.".into(),
            requires_admin: true,
            available: periodic_available,
            note: if periodic_available {
                None
            } else {
                Some("`/usr/sbin/periodic` is not present on this macOS version.".into())
            },
            preview_commands: vec![
                render_privileged_op(&PrivilegedOp::RunPeriodic).unwrap_or_default(),
            ],
        },
    ]
}
