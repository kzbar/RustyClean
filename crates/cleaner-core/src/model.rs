//! Core domain types shared by scanners, planners, executors and UIs.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::fs_meta;

/// How dangerous an action on a candidate is. Drives default pre-selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Risk {
    /// Regenerable data; may be pre-selected.
    Safe,
    /// Requires the user to look before acting.
    Review,
    /// Potentially destructive or modifies third-party bundles; never pre-selected.
    High,
}

/// How confident we are that an item belongs to what we claim (apps / leftovers).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Exact identifier match.
    High,
    /// Prefix / bundle-name match.
    Medium,
    /// Fuzzy match; never pre-selected.
    Low,
}

/// Path-based actions that the [`crate::safety::SafetyGuard`] must authorize.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Move to the macOS Trash (default).
    Trash,
    /// Permanently delete (explicit opt-in only).
    Delete,
    /// Evict the local copy of a cloud file, keeping it in the cloud.
    Evict,
    /// Strip non-host slices from a universal Mach-O binary.
    ThinBinary,
}

impl ActionKind {
    /// Every action kind, for exhaustive table tests.
    pub const ALL: [ActionKind; 4] = [
        ActionKind::Trash,
        ActionKind::Delete,
        ActionKind::Evict,
        ActionKind::ThinBinary,
    ];
}

/// Identifier of a feature module (e.g. `system`, `developer`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ModuleId(pub String);

/// Identifier of a declarative cleanup rule (e.g. `dev.xcode.derived_data`).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RuleId(pub String);

impl fmt::Display for RuleId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Identity + change detector of a filesystem object captured at scan time.
///
/// For regular files every field must still match before acting. For directories only
/// `(dev, ino, kind)` are compared because their size/mtime legitimately change as
/// caches are written to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Fingerprint {
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// `st_size`.
    pub size: u64,
    /// Modification time in nanoseconds since the epoch.
    pub mtime_ns: i64,
    /// Status-change time in nanoseconds since the epoch.
    pub ctime_ns: i64,
    /// Whether the object was a directory (symlinks are never directories here: `lstat`).
    pub is_dir: bool,
}

impl Fingerprint {
    /// Captures the fingerprint with `lstat` semantics (symlinks are not followed).
    pub fn capture(path: &Path) -> io::Result<Self> {
        let m = std::fs::symlink_metadata(path)?;
        Ok(Self {
            dev: fs_meta::dev(&m),
            ino: fs_meta::ino(&m),
            size: fs_meta::size(&m),
            mtime_ns: fs_meta::mtime(&m)
                .saturating_mul(1_000_000_000)
                .saturating_add(fs_meta::mtime_nsec(&m)),
            ctime_ns: fs_meta::ctime(&m)
                .saturating_mul(1_000_000_000)
                .saturating_add(fs_meta::ctime_nsec(&m)),
            is_dir: m.file_type().is_dir(),
        })
    }

    /// Returns `true` when `current` describes the same, unmodified object.
    pub fn matches(&self, current: &Fingerprint) -> bool {
        let same_identity =
            self.dev == current.dev && self.ino == current.ino && self.is_dir == current.is_dir;
        if self.is_dir {
            same_identity
        } else {
            same_identity
                && self.size == current.size
                && self.mtime_ns == current.mtime_ns
                && self.ctime_ns == current.ctime_ns
        }
    }
}

/// Size accounting for a candidate.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sizes {
    /// Apparent size (`st_size`).
    pub logical: u64,
    /// Bytes actually allocated on disk (`st_blocks * 512`), correct for sparse files.
    pub allocated: u64,
}

impl Sizes {
    /// Sizes of a single object with `lstat` semantics.
    pub fn of(path: &Path) -> io::Result<Self> {
        let m = std::fs::symlink_metadata(path)?;
        Ok(Self {
            logical: fs_meta::size(&m),
            allocated: fs_meta::allocated_bytes(&m),
        })
    }
}

/// An item proposed for an action by a scanner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// Unique (per scan) identifier.
    pub id: u64,
    /// Producing module.
    pub module: ModuleId,
    /// Producing rule; determines the allow-listed roots.
    pub rule_id: RuleId,
    /// Absolute path as discovered by the scanner.
    pub path: PathBuf,
    /// State at scan time.
    pub fingerprint: Fingerprint,
    /// Size accounting.
    pub sizes: Sizes,
    /// Risk rating.
    pub risk: Risk,
    /// Ownership confidence.
    pub confidence: Confidence,
    /// Requested action.
    pub action: ActionKind,
    /// Human-readable justification.
    pub reason: String,
    /// Bundle IDs of apps that should be closed before cleaning this candidate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires_closed: Vec<String>,
    /// If `true`, the item is surfaced for inspection only and can never be approved for deletion.
    #[serde(default)]
    pub report_only: bool,
}

/// Identifier grouping all actions of one user-approved run (used by audit + restore).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub String);

impl SessionId {
    /// Generates a new, process-unique, time-ordered session id.
    pub fn generate() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or_default();
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed) & 0xffff;
        Self(format!("{nanos:016x}-{:08x}-{seq:04x}", std::process::id()))
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_detects_file_modification() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"hello").unwrap();
        let before = Fingerprint::capture(&f).unwrap();
        assert!(before.matches(&Fingerprint::capture(&f).unwrap()));
        std::fs::write(&f, b"hello world").unwrap();
        assert!(!before.matches(&Fingerprint::capture(&f).unwrap()));
    }

    #[test]
    fn fingerprint_detects_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("a.bin");
        std::fs::write(&f, b"x").unwrap();
        let before = Fingerprint::capture(&f).unwrap();
        let tmp = dir.path().join("b.bin");
        std::fs::write(&tmp, b"x").unwrap();
        std::fs::rename(&tmp, &f).unwrap();
        assert!(!before.matches(&Fingerprint::capture(&f).unwrap()));
    }

    #[test]
    fn directory_fingerprint_tolerates_content_changes() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().join("cache");
        std::fs::create_dir(&d).unwrap();
        let before = Fingerprint::capture(&d).unwrap();
        std::fs::write(d.join("new"), b"1").unwrap();
        assert!(before.matches(&Fingerprint::capture(&d).unwrap()));
    }

    #[test]
    fn session_ids_are_unique() {
        assert_ne!(SessionId::generate(), SessionId::generate());
    }
}
