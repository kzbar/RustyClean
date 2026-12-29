//! Full Disk Access (TCC) detection.
//!
//! macOS exposes no public "do I have FDA?" API. We probe a few files that are readable
//! only with FDA, using non-blocking `open(2)`: `EPERM` (os error 1) means TCC denied us.
//! Probes never read content, never retry, and never trigger a consent prompt (the probed
//! locations are FDA-class, not prompt-class like Desktop/Documents).

use std::fs::OpenOptions;
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use objc2_app_kit::NSWorkspace;
use objc2_foundation::{NSString, NSURL};
use serde::Serialize;

/// Deep link to System Settings → Privacy & Security → Full Disk Access.
pub const FULL_DISK_ACCESS_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";

/// Opens System Settings directly to the Full Disk Access pane via `NSWorkspace`.
pub fn open_full_disk_access_settings() -> io::Result<()> {
    let url_str = NSString::from_str(FULL_DISK_ACCESS_SETTINGS_URL);
    let url = NSURL::URLWithString(&url_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid settings URL"))?;
    let opened = NSWorkspace::sharedWorkspace().openURL(&url);
    if opened {
        Ok(())
    } else {
        Err(io::Error::other(
            "NSWorkspace failed to open Full Disk Access settings",
        ))
    }
}

/// Overall FDA verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FdaStatus {
    /// At least one FDA-protected file was opened.
    Granted,
    /// TCC denied access to an FDA-protected file that exists.
    Denied,
    /// No probe target exists (cannot tell).
    Undetermined,
}

/// Result of a single probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    /// Opened successfully.
    Readable,
    /// `EPERM` / `EACCES`.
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

/// FDA-protected probe targets, most reliable first.
pub fn probe_targets(home: &Path) -> Vec<PathBuf> {
    vec![
        home.join("Library/Application Support/com.apple.TCC/TCC.db"),
        home.join("Library/Safari/Bookmarks.plist"),
        home.join("Library/Safari/History.db"),
        PathBuf::from("/Library/Application Support/com.apple.TCC/TCC.db"),
    ]
}

fn probe_one(path: &Path) -> ProbeOutcome {
    let result = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
        .open(path);
    match result {
        Ok(_) => ProbeOutcome::Readable,
        Err(e) => classify_error(&e),
    }
}

fn classify_error(e: &io::Error) -> ProbeOutcome {
    match e.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => ProbeOutcome::Denied,
        Some(libc::ENOENT | libc::ENOTDIR) => ProbeOutcome::Missing,
        _ => ProbeOutcome::Error,
    }
}

/// Combines probe outcomes: any readable → granted; else any denied → denied.
pub fn verdict(outcomes: &[ProbeOutcome]) -> FdaStatus {
    if outcomes.contains(&ProbeOutcome::Readable) {
        FdaStatus::Granted
    } else if outcomes.contains(&ProbeOutcome::Denied) {
        FdaStatus::Denied
    } else {
        FdaStatus::Undetermined
    }
}

impl FdaProbe {
    /// Probes FDA for the user whose home directory is `home`.
    pub fn run(home: &Path) -> Self {
        let evidence: Vec<(PathBuf, ProbeOutcome)> = probe_targets(home)
            .into_iter()
            .map(|p| {
                let outcome = probe_one(&p);
                (p, outcome)
            })
            .collect();
        let outcomes: Vec<ProbeOutcome> = evidence.iter().map(|(_, o)| *o).collect();
        Self {
            status: verdict(&outcomes),
            evidence,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProbeOutcome::*;

    #[test]
    fn verdict_logic() {
        assert_eq!(verdict(&[Denied, Readable]), FdaStatus::Granted);
        assert_eq!(verdict(&[Missing, Denied, Error]), FdaStatus::Denied);
        assert_eq!(verdict(&[Missing, Error]), FdaStatus::Undetermined);
        assert_eq!(verdict(&[]), FdaStatus::Undetermined);
    }

    #[test]
    fn error_classification() {
        assert_eq!(
            classify_error(&io::Error::from_raw_os_error(libc::EPERM)),
            Denied
        );
        assert_eq!(
            classify_error(&io::Error::from_raw_os_error(libc::EACCES)),
            Denied
        );
        assert_eq!(
            classify_error(&io::Error::from_raw_os_error(libc::ENOENT)),
            Missing
        );
        assert_eq!(
            classify_error(&io::Error::from_raw_os_error(libc::EIO)),
            Error
        );
    }

    #[test]
    fn probing_a_fake_home_never_panics_or_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let p = FdaProbe::run(dir.path());
        assert_eq!(p.evidence.len(), 4);
        // Home-relative probes are missing in an empty fake home.
        assert!(p.evidence[..3].iter().all(|(_, o)| *o == Missing));
    }

    #[test]
    fn unreadable_file_is_denied() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("locked");
        std::fs::write(&f, b"x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root bypasses permission bits; only assert when unprivileged.
        if crate::host::uid() != 0 {
            assert_eq!(probe_one(&f), Denied);
        }
    }
}
