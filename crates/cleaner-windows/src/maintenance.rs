//! Safe, closed Windows maintenance tasks (`ipconfig /flushdns`, read-only `chkdsk`).

use std::io;
use std::os::windows::process::CommandExt;
use std::process::Command;

use cleaner_core::maintenance::{MaintenanceTaskId, MaintenanceTaskSpec, PrivilegedResult};

/// Win32 process creation flag to prevent flashing a console window from GUI builds.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn system_drive() -> String {
    let raw = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string());
    let trimmed = raw.trim();
    if trimmed.len() == 2
        && trimmed.as_bytes()[0].is_ascii_alphabetic()
        && trimmed.as_bytes()[1] == b':'
    {
        trimmed.to_ascii_uppercase()
    } else {
        "C:".to_string()
    }
}

/// Builds the catalog of safe maintenance tasks supported on Windows.
pub fn windows_maintenance_catalog() -> Vec<MaintenanceTaskSpec> {
    let drive = system_drive();
    vec![
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::FlushDns,
            slug: MaintenanceTaskId::FlushDns.slug().into(),
            title: "Flush DNS Cache".into(),
            description: "Clears the Windows DNS resolver cache via `ipconfig /flushdns`.".into(),
            requires_admin: false,
            available: true,
            note: Some("Safe, instant, and reversible; Windows rebuilds DNS cache entries automatically.".into()),
            preview_commands: vec!["ipconfig /flushdns".into()],
        },
        MaintenanceTaskSpec {
            id: MaintenanceTaskId::VerifyDisk,
            slug: MaintenanceTaskId::VerifyDisk.slug().into(),
            title: format!("Verify System Drive ({drive}) (Read-Only)"),
            description: format!(
                "Runs read-only `chkdsk {drive}` to check NTFS volume integrity without modifying files."
            ),
            requires_admin: true,
            available: true,
            note: Some(
                "Strictly read-only (no `/f` or `/r` flags). If access is denied, run RustyClean as Administrator."
                    .into(),
            ),
            preview_commands: vec![format!("chkdsk {drive}")],
        },
    ]
}

/// Executes a supported Windows maintenance task (or returns the preview command on `dry_run`).
pub fn run_maintenance_task(
    task: MaintenanceTaskId,
    dry_run: bool,
) -> io::Result<PrivilegedResult> {
    match task {
        MaintenanceTaskId::FlushDns => {
            let cmd_label = "ipconfig /flushdns".to_string();
            if dry_run {
                return Ok(PrivilegedResult {
                    commands: vec![cmd_label],
                    dry_run: true,
                    stdout: String::new(),
                });
            }
            let out = Command::new("ipconfig.exe")
                .arg("/flushdns")
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !out.status.success() {
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(io::Error::other(format!(
                    "ipconfig /flushdns failed ({}): {detail}",
                    out.status
                )));
            }
            Ok(PrivilegedResult {
                commands: vec![cmd_label],
                dry_run: false,
                stdout,
            })
        }
        MaintenanceTaskId::VerifyDisk => {
            let drive = system_drive();
            let cmd_label = format!("chkdsk {drive}");
            if dry_run {
                return Ok(PrivilegedResult {
                    commands: vec![cmd_label],
                    dry_run: true,
                    stdout: String::new(),
                });
            }
            let out = Command::new("chkdsk.exe")
                .arg(&drive)
                .creation_flags(CREATE_NO_WINDOW)
                .output()?;
            let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            if !out.status.success() {
                let detail = if !stderr.is_empty() { stderr } else { stdout };
                return Err(io::Error::other(format!(
                    "chkdsk {drive} failed ({}) — run RustyClean as Administrator if access was denied: {detail}",
                    out.status
                )));
            }
            Ok(PrivilegedResult {
                commands: vec![cmd_label],
                dry_run: false,
                stdout,
            })
        }
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!(
                "Maintenance task '{}' is macOS-only and not applicable on Windows",
                other.slug()
            ),
        )),
    }
}
