//! macOS maintenance execution (`OsascriptRunner` behind `PrivilegedRunner`), memory
//! pressure inspection, `lsregister`/`periodic` feature detection, `launchctl` controller,
//! and BTM Login Items (`sfltool dumpbtm`).

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use cleaner_core::maintenance::startup::{
    BtmLoginItem, LOGIN_ITEMS_SETTINGS_URL, LaunchController, LaunchDomain, LaunchItem,
    LaunchctlSnapshot, parse_launchctl_print, parse_sfltool_dumpbtm, validate_toggle_target,
};
use cleaner_core::maintenance::{
    MaintenanceTaskId, MemoryPressure, PrivilegedOp, PrivilegedResult, PrivilegedRunner,
    VolumePath, render_batched_script, render_privileged_op,
};

use crate::apps::open_external_url;
use crate::sysctl;

/// Privileged runner using AppleScript `do shell script ... with administrator privileges`.
///
/// Only accepts the closed [`PrivilegedOp`] enum; arguments are POSIX single-quoted and
/// multiple ops are batched into a single elevation prompt.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsascriptRunner;

impl PrivilegedRunner for OsascriptRunner {
    fn run_batch(&self, ops: &[PrivilegedOp], dry_run: bool) -> io::Result<PrivilegedResult> {
        let mut commands = Vec::with_capacity(ops.len());
        for op in ops {
            commands.push(render_privileged_op(op)?);
        }
        if dry_run || ops.is_empty() {
            return Ok(PrivilegedResult {
                commands,
                dry_run: true,
                stdout: String::new(),
            });
        }
        let script = render_batched_script(ops)?;
        let escaped_for_as = script.replace('\\', "\\\\").replace('"', "\\\"");
        let apple_script =
            format!("do shell script \"{escaped_for_as}\" with administrator privileges");
        let out = Command::new("/usr/bin/osascript")
            .arg("-e")
            .arg(&apple_script)
            .output()?;
        if out.status.success() {
            Ok(PrivilegedResult {
                commands,
                dry_run: false,
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            })
        } else {
            Err(io::Error::other(
                String::from_utf8_lossy(&out.stderr).trim().to_string(),
            ))
        }
    }
}

/// Reads live macOS memory pressure (`kern.memorystatus_vm_pressure_level`).
pub fn memory_pressure() -> MemoryPressure {
    MemoryPressure::from_sysctl(
        sysctl::int_opt("kern.memorystatus_vm_pressure_level")
            .ok()
            .flatten(),
    )
}

/// Resolves macOS `lsregister` dynamically under CoreServices.
pub fn resolve_lsregister() -> Option<PathBuf> {
    let p = PathBuf::from(
        "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister",
    );
    p.is_file().then_some(p)
}

/// Feature-detects whether `/usr/sbin/periodic` exists on this macOS version.
pub fn periodic_available() -> bool {
    Path::new("/usr/sbin/periodic").is_file()
}

/// Runs one maintenance task (user-level directly, root-level via [`OsascriptRunner`]).
/// On `dry_run = true`, returns exact commands without executing or prompting.
pub fn run_maintenance_task(
    task: MaintenanceTaskId,
    dry_run: bool,
) -> io::Result<PrivilegedResult> {
    match task {
        MaintenanceTaskId::FlushDns => {
            OsascriptRunner.run_batch(&[PrivilegedOp::FlushDns], dry_run)
        }
        MaintenanceTaskId::PurgeRam => {
            OsascriptRunner.run_batch(&[PrivilegedOp::PurgeRam], dry_run)
        }
        MaintenanceTaskId::ReindexSpotlight => {
            OsascriptRunner.run_batch(&[PrivilegedOp::MdutilReindex(VolumePath::root())], dry_run)
        }
        MaintenanceTaskId::ThinSnapshots => OsascriptRunner.run_batch(
            &[PrivilegedOp::ThinSnapshots {
                volume: VolumePath::root(),
                bytes: 10 * 1024 * 1024 * 1024,
            }],
            dry_run,
        ),
        MaintenanceTaskId::PeriodicScripts => {
            if !periodic_available() {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "/usr/sbin/periodic is not available on this macOS version",
                ));
            }
            OsascriptRunner.run_batch(&[PrivilegedOp::RunPeriodic], dry_run)
        }
        MaintenanceTaskId::RebuildLaunchServices => {
            let lsreg = resolve_lsregister().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotFound, "lsregister binary not found")
            })?;
            let cmd_str = format!(
                "{} -r -domain local -domain system -domain user",
                lsreg.display()
            );
            if dry_run {
                return Ok(PrivilegedResult {
                    commands: vec![cmd_str],
                    dry_run: true,
                    stdout: String::new(),
                });
            }
            let out = Command::new(&lsreg)
                .args([
                    "-r", "-domain", "local", "-domain", "system", "-domain", "user",
                ])
                .output()?;
            if out.status.success() {
                Ok(PrivilegedResult {
                    commands: vec![cmd_str],
                    dry_run: false,
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                })
            } else {
                Err(io::Error::other(
                    String::from_utf8_lossy(&out.stderr).trim().to_string(),
                ))
            }
        }
        MaintenanceTaskId::VerifyDisk => {
            let cmd_str = "/usr/sbin/diskutil verifyVolume /".to_string();
            if dry_run {
                return Ok(PrivilegedResult {
                    commands: vec![cmd_str],
                    dry_run: true,
                    stdout: String::new(),
                });
            }
            let out = Command::new("/usr/sbin/diskutil")
                .args(["verifyVolume", "/"])
                .output()?;
            Ok(PrivilegedResult {
                commands: vec![cmd_str],
                dry_run: false,
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            })
        }
    }
}

/// Reads live `launchctl print gui/<uid>` and `launchctl print system` snapshots.
pub fn live_launchctl_snapshots(uid: u32) -> (LaunchctlSnapshot, LaunchctlSnapshot) {
    let read = |target: &str| -> LaunchctlSnapshot {
        Command::new("/bin/launchctl")
            .args(["print", target])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| parse_launchctl_print(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default()
    };
    (read(&format!("gui/{uid}")), read("system"))
}

/// Best-effort read-only BTM Login Items list via `sfltool dumpbtm` (returns empty if admin
/// is not granted — never prompts).
pub fn read_btm_login_items() -> Vec<BtmLoginItem> {
    Command::new("/usr/bin/sfltool")
        .arg("dumpbtm")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| parse_sfltool_dumpbtm(&String::from_utf8_lossy(&o.stdout)))
        .unwrap_or_default()
}

/// Opens System Settings → General → Login Items & Extensions.
pub fn open_login_items_settings() -> io::Result<()> {
    open_external_url(LOGIN_ITEMS_SETTINGS_URL)
}

/// macOS [`LaunchController`] using reversible `launchctl disable` / `enable` + `bootout`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacLaunchController;

impl LaunchController for MacLaunchController {
    fn disable_item(&self, item: &LaunchItem, uid: u32, dry_run: bool) -> io::Result<Vec<String>> {
        let label = validate_toggle_target(item)?;
        match item.domain {
            LaunchDomain::GlobalDaemon => {
                let mut ops = vec![PrivilegedOp::DisableDaemon(label.clone())];
                if item.loaded {
                    ops.push(PrivilegedOp::BootoutDaemon(label));
                }
                let res = OsascriptRunner.run_batch(&ops, dry_run)?;
                Ok(res.commands)
            }
            LaunchDomain::UserAgent | LaunchDomain::GlobalAgent => {
                let target = format!("gui/{uid}/{}", label.as_str());
                let mut cmds = vec![format!("/bin/launchctl disable {target}")];
                if item.loaded {
                    cmds.push(format!("/bin/launchctl bootout {target}"));
                }
                if dry_run {
                    return Ok(cmds);
                }
                let st = Command::new("/bin/launchctl")
                    .args(["disable", &target])
                    .status()?;
                if !st.success() {
                    return Err(io::Error::other(format!("launchctl disable failed: {st}")));
                }
                if item.loaded {
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &target])
                        .status();
                }
                Ok(cmds)
            }
        }
    }

    fn enable_item(&self, item: &LaunchItem, uid: u32, dry_run: bool) -> io::Result<Vec<String>> {
        let label = validate_toggle_target(item)?;
        match item.domain {
            LaunchDomain::GlobalDaemon => {
                let res =
                    OsascriptRunner.run_batch(&[PrivilegedOp::EnableDaemon(label)], dry_run)?;
                Ok(res.commands)
            }
            LaunchDomain::UserAgent | LaunchDomain::GlobalAgent => {
                let target = format!("gui/{uid}/{}", label.as_str());
                let cmd = format!("/bin/launchctl enable {target}");
                if dry_run {
                    return Ok(vec![cmd]);
                }
                let st = Command::new("/bin/launchctl")
                    .args(["enable", &target])
                    .status()?;
                if !st.success() {
                    return Err(io::Error::other(format!("launchctl enable failed: {st}")));
                }
                Ok(vec![cmd])
            }
        }
    }
}
