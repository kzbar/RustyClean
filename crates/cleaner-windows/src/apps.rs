//! Windows installed applications discovery (Uninstall registry hives + Microsoft Store / MSIX),
//! interactive uninstaller launcher, and `winget` update checks.

use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use cleaner_core::apps::updater::{
    BrewOutdatedFormula, BrewOutdatedReport, UpgradeStage, UpgradeStreamEvent,
};
use cleaner_core::apps::{AppEntry, ArchSlices};
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW,
};

/// Win32 process creation flag to avoid flashing a console window in GUI builds.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// One installed Windows application discovered from Registry or Microsoft Store (AppX/MSIX).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinInstalledApp {
    /// Human-readable application name (`DisplayName`).
    pub display_name: String,
    /// Installed version string (`DisplayVersion`), if present.
    pub display_version: Option<String>,
    /// Vendor / publisher (`Publisher`), if present.
    pub publisher: Option<String>,
    /// Installation directory (`InstallLocation`), if present.
    pub install_location: Option<String>,
    /// Uninstaller command (`UninstallString`), if present.
    pub uninstall_string: Option<String>,
    /// Source label (`"Registry (HKCU)"`, `"Registry (HKLM)"`, `"Registry (WOW6432)"`, or `"Microsoft Store"`).
    pub scope: String,
    /// Whether this entry is a system/non-removable component.
    pub is_system: bool,
}

struct OwnedHkey(HKEY);

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid registry key handle owned exclusively by this guard.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

fn encode_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn query_reg_string(hkey: HKEY, value_name: &str) -> Option<String> {
    let name_w = encode_wide_nul(value_name);
    let mut reg_type: u32 = 0;
    let mut buf = [0u8; 2048];
    let mut buf_len: u32 = buf.len() as u32;

    // SAFETY: `hkey` is open, `name_w` is NUL-terminated, and `buf` is valid writable storage.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr(),
            &mut buf_len,
        )
    };
    if rc != ERROR_SUCCESS || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }

    let u16_count = (buf_len as usize) / 2;
    let mut wide = Vec::with_capacity(u16_count);
    for &chunk in buf[..u16_count * 2].as_chunks::<2>().0 {
        wide.push(u16::from_le_bytes(chunk));
    }
    let nul_pos = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    let s = String::from_utf16_lossy(&wide[..nul_pos])
        .trim()
        .to_string();
    if s.is_empty() { None } else { Some(s) }
}

fn query_reg_dword(hkey: HKEY, value_name: &str) -> Option<u32> {
    let name_w = encode_wide_nul(value_name);
    let mut reg_type: u32 = 0;
    let mut val: u32 = 0;
    let mut buf_len: u32 = 4;

    // SAFETY: `hkey` is open, `name_w` is NUL-terminated, and `&mut val` is 4 bytes writable.
    let rc = unsafe {
        RegQueryValueExW(
            hkey,
            name_w.as_ptr(),
            ptr::null(),
            &mut reg_type,
            (&mut val as *mut u32).cast::<u8>(),
            &mut buf_len,
        )
    };
    if rc == ERROR_SUCCESS && reg_type == REG_DWORD {
        Some(val)
    } else {
        None
    }
}

fn is_registry_system_app(scope: &str, name: &str, publisher: Option<&str>) -> bool {
    if !scope.contains("HKLM") {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("microsoft visual c++")
        || lower.starts_with("microsoft .net")
        || lower.starts_with("windows software development kit")
        || lower.starts_with("update for ")
        || lower.starts_with("security update for ")
    {
        return true;
    }
    publisher.is_some_and(|p| {
        p.eq_ignore_ascii_case("Microsoft Corporation")
            && (lower.contains("runtime") || lower.contains("redistributable"))
    })
}

fn scan_uninstall_hive(root: HKEY, subkey: &str, scope: &str) -> Vec<WinInstalledApp> {
    let subkey_w = encode_wide_nul(subkey);
    let mut parent: HKEY = ptr::null_mut();

    // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `parent` is a valid writable handle slot.
    let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut parent) };
    if rc != ERROR_SUCCESS || parent.is_null() {
        return Vec::new();
    }
    let _parent_guard = OwnedHkey(parent);

    let mut apps = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut child_name = [0u16; 512];
        let mut child_len: u32 = child_name.len() as u32;

        // SAFETY: `parent` is open and `child_name` is writable for `child_len` u16 elements.
        let rc = unsafe {
            RegEnumKeyExW(
                parent,
                index,
                child_name.as_mut_ptr(),
                &mut child_len,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        index += 1;

        let mut child_key: HKEY = ptr::null_mut();
        // SAFETY: `parent` is open and `child_name` is NUL-terminated by `RegEnumKeyExW`.
        let open_rc =
            unsafe { RegOpenKeyExW(parent, child_name.as_ptr(), 0, KEY_READ, &mut child_key) };
        if open_rc != ERROR_SUCCESS || child_key.is_null() {
            continue;
        }
        let _child_guard = OwnedHkey(child_key);

        // Skip Windows system components and updates without user-facing DisplayName.
        if query_reg_dword(child_key, "SystemComponent") == Some(1) {
            continue;
        }
        let Some(display_name) = query_reg_string(child_key, "DisplayName") else {
            continue;
        };
        let publisher = query_reg_string(child_key, "Publisher");
        let is_system = is_registry_system_app(scope, &display_name, publisher.as_deref());

        apps.push(WinInstalledApp {
            display_name,
            display_version: query_reg_string(child_key, "DisplayVersion"),
            publisher,
            install_location: query_reg_string(child_key, "InstallLocation"),
            uninstall_string: query_reg_string(child_key, "UninstallString"),
            scope: scope.to_string(),
            is_system,
        });
    }

    apps
}

/// Enumerates user-installed Microsoft Store / MSIX / AppX packages (read-only),
/// skipping framework and resource-only packages.
fn list_appx_apps() -> Vec<WinInstalledApp> {
    const SCRIPT: &str = "Get-AppxPackage | Where-Object { -not $_.IsFramework -and -not $_.IsResourcePackage } | ForEach-Object { \"$($_.Name)`t$($_.Version)`t$($_.Publisher)`t$($_.InstallLocation)`t$($_.SignatureKind)`t$($_.NonRemovable)\" }";

    let Ok(out) = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut apps = Vec::new();
    for line in stdout.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 6 {
            continue;
        }
        let raw_name = cols[0].trim();
        if raw_name.is_empty() {
            continue;
        }
        let version = cols[1].trim();
        let raw_pub = cols[2].trim();
        let loc = cols[3].trim();
        let sig_kind = cols[4].trim();
        let non_removable = cols[5].trim().eq_ignore_ascii_case("true");

        // Extract `CN=...` publisher label if present.
        let publisher = raw_pub
            .split(',')
            .find_map(|part| part.trim().strip_prefix("CN="))
            .map(|s| s.trim_matches('"').trim().to_string())
            .filter(|s| !s.is_empty());

        let is_system = non_removable || sig_kind.eq_ignore_ascii_case("System");

        apps.push(WinInstalledApp {
            display_name: raw_name.to_string(),
            display_version: (!version.is_empty()).then(|| version.to_string()),
            publisher,
            install_location: (!loc.is_empty()).then(|| loc.to_string()),
            uninstall_string: None,
            scope: "Microsoft Store".to_string(),
            is_system,
        });
    }
    apps
}

fn normalize_app_key(s: &str) -> String {
    s.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

fn metadata_richness(app: &WinInstalledApp) -> u8 {
    let mut score = 0u8;
    if let Some(loc) = &app.install_location {
        let trimmed = loc.trim_matches('"').trim();
        if !trimmed.is_empty() {
            score += 2;
            if Path::new(trimmed).exists() {
                score += 2;
            }
        }
    }
    if app.uninstall_string.is_some() {
        score += 3;
    }
    if app.display_version.is_some() {
        score += 1;
    }
    if app.publisher.is_some() {
        score += 1;
    }
    if app.scope == "Registry (HKCU)" || app.scope == "Registry (HKLM)" {
        score += 1;
    }
    score
}

/// Enumerates installed Windows applications across HKCU, HKLM, HKLM WOW6432 Uninstall hives,
/// and Microsoft Store / MSIX packages, deduplicating and preferring richer metadata.
pub fn list_installed_apps() -> Vec<WinInstalledApp> {
    const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
    const WOW64_UNINSTALL_KEY: &str =
        r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    let mut raw = scan_uninstall_hive(HKEY_CURRENT_USER, UNINSTALL_KEY, "Registry (HKCU)");
    raw.extend(scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        UNINSTALL_KEY,
        "Registry (HKLM)",
    ));
    raw.extend(scan_uninstall_hive(
        HKEY_LOCAL_MACHINE,
        WOW64_UNINSTALL_KEY,
        "Registry (WOW6432)",
    ));
    raw.extend(list_appx_apps());

    // Deduplicate by normalized DisplayName, merging richer metadata when duplicates exist
    // across HKCU/HKLM/WOW6432 or Store.
    let mut by_name: HashMap<String, WinInstalledApp> = HashMap::with_capacity(raw.len());
    for candidate in raw {
        let key = normalize_app_key(&candidate.display_name);
        if key.is_empty() {
            continue;
        }
        match by_name.get_mut(&key) {
            None => {
                by_name.insert(key, candidate);
            }
            Some(existing) => {
                if metadata_richness(&candidate) > metadata_richness(existing) {
                    let prev = std::mem::replace(existing, candidate);
                    if existing.install_location.is_none() {
                        existing.install_location = prev.install_location;
                    }
                    if existing.uninstall_string.is_none() {
                        existing.uninstall_string = prev.uninstall_string;
                    }
                    if existing.display_version.is_none() {
                        existing.display_version = prev.display_version;
                    }
                    if existing.publisher.is_none() {
                        existing.publisher = prev.publisher;
                    }
                } else {
                    if existing.install_location.is_none() {
                        existing.install_location = candidate.install_location;
                    }
                    if existing.uninstall_string.is_none() {
                        existing.uninstall_string = candidate.uninstall_string;
                    }
                    if existing.display_version.is_none() {
                        existing.display_version = candidate.display_version;
                    }
                    if existing.publisher.is_none() {
                        existing.publisher = candidate.publisher;
                    }
                }
            }
        }
    }

    let mut all: Vec<WinInstalledApp> = by_name.into_values().collect();
    all.sort_by_key(|a| a.display_name.to_lowercase());
    all
}

fn is_generic_vendor_word(w: &str) -> bool {
    matches!(
        w,
        "microsoft"
            | "windows"
            | "asus"
            | "aura"
            | "intel"
            | "nvidia"
            | "amd"
            | "realtek"
            | "google"
            | "adobe"
            | "apple"
            | "update"
            | "runtime"
            | "driver"
            | "service"
            | "app"
    )
}

fn is_windows_app_running(app: &WinInstalledApp, running: &HashSet<String>) -> bool {
    if running.is_empty() {
        return false;
    }
    let name_norm: String = app
        .display_name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if !name_norm.is_empty() && running.contains(&name_norm) {
        return true;
    }
    if let Some(first_word) = app.display_name.split_whitespace().next() {
        let w = first_word.to_ascii_lowercase();
        if w.len() >= 4 && !is_generic_vendor_word(&w) && running.contains(&w) {
            return true;
        }
    }
    if let Some(loc) = &app.install_location
        && let Some(folder) = PathBuf::from(loc.trim_matches('"').trim())
            .file_name()
            .and_then(|n| n.to_str())
            .map(str::to_ascii_lowercase)
        && folder.len() >= 3
        && !is_generic_vendor_word(&folder)
        && running.contains(&folder)
    {
        return true;
    }
    false
}

/// Scans installed Windows applications and maps them into `cleaner_core::apps::AppEntry`
/// for the shared CLI/GUI Applications views.
pub fn scan_installed_apps(running: &HashSet<String>) -> Vec<AppEntry> {
    list_installed_apps()
        .into_iter()
        .map(|app| {
            let is_running = is_windows_app_running(&app, running);
            let is_store = app.scope == "Microsoft Store";
            let path = app
                .install_location
                .as_deref()
                .map(|s| s.trim_matches('"').trim())
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .unwrap_or_default();
            let publisher_or_scope = app.publisher.clone().unwrap_or_else(|| app.scope.clone());

            AppEntry {
                name: app.display_name,
                bundle_id: publisher_or_scope,
                path,
                version: app.display_version,
                build_version: Some(app.scope),
                min_os: None,
                sparkle_feed_url: None,
                slices: ArchSlices {
                    x86_64: true,
                    arm64: false,
                },
                is_mas: is_store,
                is_system: app.is_system,
                team_id: app.publisher,
                app_groups: Vec::new(),
                size_allocated: 0,
                running: is_running,
                uninstall_command: app.uninstall_string,
            }
        })
        .collect()
}

/// Splits a Windows command line (like `UninstallString`) into `(executable, args)`,
/// honoring double-quoted paths with spaces.
fn split_win_cmdline(raw: &str) -> Option<(String, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    let (exe, rest) = if let Some(after_open) = trimmed.strip_prefix('"') {
        let close = after_open.find('"')?;
        (&after_open[..close], after_open[close + 1..].trim())
    } else if let Some(idx) = trimmed.find(char::is_whitespace) {
        (&trimmed[..idx], trimmed[idx..].trim())
    } else {
        (trimmed, "")
    };

    if exe.is_empty() {
        return None;
    }

    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in rest.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }

    Some((exe.to_string(), args))
}

/// Launches a Windows application's registered interactive uninstaller (`UninstallString`).
pub fn launch_uninstaller(uninstall_cmd: &str) -> io::Result<()> {
    let (exe, args) = split_win_cmdline(uninstall_cmd).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid or empty UninstallString",
        )
    })?;
    Command::new(&exe).args(&args).spawn().map(|_| ())
}

/// Checks for outdated Windows packages via `winget upgrade` (read-only).
pub fn winget_outdated() -> io::Result<BrewOutdatedReport> {
    let out = Command::new("winget.exe")
        .args(["upgrade", "--include-unknown", "--accept-source-agreements"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    "winget is not installed on this Windows machine (install App Installer from Microsoft Store).",
                )
            } else {
                e
            }
        })?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    Ok(parse_winget_upgrade_table(&stdout))
}

fn parse_winget_upgrade_table(output: &str) -> BrewOutdatedReport {
    let mut report = BrewOutdatedReport::default();
    let mut in_table = false;

    for raw_line in output.lines() {
        // winget emits progress spinner frames separated by `\r`; keep only the final segment.
        let line = raw_line.rsplit('\r').next().unwrap_or(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("---") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        // Stop at the trailing summary line (e.g. "5 upgrades available." or "The following packages...").
        if line.ends_with("upgrades available.")
            || line.ends_with("upgrade available.")
            || line.starts_with("The following packages")
            || line.starts_with("No installed package")
        {
            break;
        }

        // Split by runs of 2+ spaces to preserve multi-word package names while isolating Id / Version / Available.
        let cols: Vec<&str> = split_columns(line);
        if cols.len() >= 4 {
            let id = cols[1].trim();
            let installed = cols[2].trim();
            let available = cols[3].trim();
            if !id.is_empty() && !available.is_empty() && id != "Id" {
                report.formulae.push(BrewOutdatedFormula {
                    name: id.to_string(),
                    installed_versions: vec![installed.to_string()],
                    current_version: available.to_string(),
                    pinned: false,
                });
            }
        }
    }

    report
}

fn split_columns(line: &str) -> Vec<&str> {
    let mut cols = Vec::new();
    let bytes = line.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b' ' {
            let mut j = i;
            while j < bytes.len() && bytes[j] == b' ' {
                j += 1;
            }
            if j - i >= 2 {
                let seg = line[start..i].trim();
                if !seg.is_empty() {
                    cols.push(seg);
                }
                start = j;
            }
            i = j;
        } else {
            i += 1;
        }
    }
    let tail = line[start..].trim();
    if !tail.is_empty() {
        cols.push(tail);
    }
    cols
}

/// Upgrades the given `winget` package IDs via `winget upgrade --id <id> --exact`.
pub fn winget_upgrade(ids: &[String]) -> io::Result<String> {
    if ids.is_empty() {
        return Ok(String::new());
    }
    let mut combined = String::new();
    for id in ids {
        let out = Command::new("winget.exe")
            .args([
                "upgrade",
                "--id",
                id,
                "--exact",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            let detail = if !stderr.trim().is_empty() {
                stderr.trim()
            } else {
                stdout.trim()
            };
            return Err(io::Error::other(format!(
                "winget upgrade {id} failed ({}): {detail}",
                out.status
            )));
        }
        if !stdout.trim().is_empty() {
            combined.push_str(stdout.trim());
            combined.push('\n');
        }
    }
    Ok(combined)
}

fn infer_winget_stage(line: &str) -> Option<UpgradeStage> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("successfully installed") || lower.contains("verifying") {
        Some(UpgradeStage::Verifying)
    } else if lower.contains("starting package install") || lower.contains("installing") {
        Some(UpgradeStage::Installing)
    } else if lower.contains("downloading")
        || lower.contains("found ")
        || lower.contains("fetching")
    {
        Some(UpgradeStage::Downloading)
    } else {
        None
    }
}

fn sanitize_stream_line(raw: &str) -> Option<String> {
    let seg = raw.rsplit('\r').next().unwrap_or(raw).trim();
    if seg.is_empty()
        || matches!(seg, "-" | "\\" | "|" | "/")
        || seg
            .chars()
            .all(|c| matches!(c, '█' | '▒' | '░' | '▓' | ' ' | '-' | '\\' | '|' | '/'))
    {
        return None;
    }
    Some(seg.to_string())
}

/// Streams live progress and log output while upgrading `winget` packages one-by-one,
/// honoring `cancel` between queued packages so no installer is killed mid-write.
pub fn winget_upgrade_streaming<F>(
    ids: &[String],
    cancel: &AtomicBool,
    mut on_event: F,
) -> io::Result<String>
where
    F: FnMut(UpgradeStreamEvent),
{
    if ids.is_empty() {
        return Ok(String::new());
    }

    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut cancelled = false;

    for id in ids {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        on_event(UpgradeStreamEvent::Started(id.clone()));
        on_event(UpgradeStreamEvent::Stage(
            id.clone(),
            UpgradeStage::Downloading,
        ));
        on_event(UpgradeStreamEvent::LogLine(format!(
            "==> winget upgrade --id {id} --exact"
        )));

        let mut child = Command::new("winget.exe")
            .args([
                "upgrade",
                "--id",
                id,
                "--exact",
                "--accept-package-agreements",
                "--accept-source-agreements",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        "winget is not installed on this Windows machine.",
                    )
                } else {
                    e
                }
            })?;

        let mut last_line = String::new();
        if let Some(stdout) = child.stdout.take() {
            let reader = BufReader::new(stdout);
            for line_res in reader.lines() {
                let Ok(raw) = line_res else {
                    break;
                };
                if let Some(clean) = sanitize_stream_line(&raw) {
                    if let Some(stage) = infer_winget_stage(&clean) {
                        on_event(UpgradeStreamEvent::Stage(id.clone(), stage));
                    }
                    last_line = clean.clone();
                    on_event(UpgradeStreamEvent::LogLine(clean));
                }
            }
        }

        let mut stderr_tail = String::new();
        if let Some(stderr) = child.stderr.take() {
            let reader = BufReader::new(stderr);
            for line_res in reader.lines() {
                let Ok(raw) = line_res else {
                    break;
                };
                if let Some(clean) = sanitize_stream_line(&raw) {
                    stderr_tail = clean.clone();
                    on_event(UpgradeStreamEvent::LogLine(format!("[stderr] {clean}")));
                }
            }
        }

        let status = child.wait()?;
        if status.success() {
            succeeded += 1;
            on_event(UpgradeStreamEvent::Stage(
                id.clone(),
                UpgradeStage::Completed,
            ));
        } else {
            failed += 1;
            let detail = if !stderr_tail.is_empty() {
                stderr_tail
            } else if !last_line.is_empty() {
                last_line
            } else {
                format!("exit status {status}")
            };
            on_event(UpgradeStreamEvent::Stage(
                id.clone(),
                UpgradeStage::Failed(detail),
            ));
        }
    }

    if cancelled {
        Ok(format!(
            "winget upgrade queue cancelled ({succeeded} updated, {failed} failed)."
        ))
    } else if failed > 0 && succeeded == 0 {
        Err(io::Error::other(format!(
            "winget upgrade failed for {failed} package(s) — expand log for details."
        )))
    } else if failed > 0 {
        Ok(format!(
            "winget upgrade finished: {succeeded} updated, {failed} failed."
        ))
    } else {
        Ok(format!(
            "winget upgrade complete: {succeeded} package(s) updated."
        ))
    }
}
