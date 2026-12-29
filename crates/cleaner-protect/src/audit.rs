//! Persistence & suspicious item audit: LaunchAgents/LaunchDaemons code-signature & target
//! checks, read-only cron & shell startup inspection, and read-only Chromium/Firefox browser
//! extension inventory (zero SQLite C, gracefully skipping TCC-protected Safari).

use std::fs;
use std::path::{Path, PathBuf};

use cleaner_core::maintenance::startup::{LaunchDomain, LaunchItem};
use serde::{Deserialize, Serialize};

/// Severity rating for a persistence or security audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingSeverity {
    /// Informational or minor hygiene issue (e.g. broken target path).
    Low,
    /// Worth reviewing (e.g. unsigned third-party launch item, broad extension permissions).
    Medium,
    /// High-risk indicator (e.g. launchd binary in `/tmp` or hidden dot-directory, obfuscated shell pipe).
    High,
}

impl FindingSeverity {
    /// Short display label.
    pub fn label(self) -> &'static str {
        match self {
            FindingSeverity::Low => "Low",
            FindingSeverity::Medium => "Medium",
            FindingSeverity::High => "High",
        }
    }
}

/// Source category of an audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditCategory {
    LaunchAgent,
    LaunchDaemon,
    Cron,
    ShellStartup,
}

impl AuditCategory {
    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            AuditCategory::LaunchAgent => "LaunchAgent",
            AuditCategory::LaunchDaemon => "LaunchDaemon",
            AuditCategory::Cron => "Cron",
            AuditCategory::ShellStartup => "Shell Startup",
        }
    }
}

/// Code-signature summary supplied by `cleaner-macos` (`SecStaticCode`) or a mock in tests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodeSignSummary {
    /// `true` if `SecStaticCodeCheckValidity` succeeded with a valid signature.
    pub valid: bool,
    /// Apple Developer Team ID, if signed with a Developer ID / App Store certificate.
    pub team_id: Option<String>,
    /// `true` if the binary is signed only with an ad-hoc signature (`-`).
    pub ad_hoc: bool,
}

/// One finding emitted by [`run_persistence_audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFinding {
    /// Category (`LaunchAgent`, `LaunchDaemon`, `Cron`, `ShellStartup`).
    pub category: AuditCategory,
    /// Severity level.
    pub severity: FindingSeverity,
    /// Short title or launchd label.
    pub title: String,
    /// Primary file path associated with the finding (plist, shell rc, or target binary).
    pub path: PathBuf,
    /// Optional target executable path for launch items.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_binary: Option<PathBuf>,
    /// Detailed explanation of why this item was flagged.
    pub reason: String,
}

/// Read-only browser extension inventory entry (no SQLite C).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserExtensionEntry {
    /// Browser display name (e.g. `"Google Chrome"`, `"Brave"`, `"Firefox"`).
    pub browser: String,
    /// Profile name.
    pub profile: String,
    /// Extension identifier.
    pub id: String,
    /// Extension display name from `manifest.json` or `extensions.json`.
    pub name: String,
    /// Extension version.
    pub version: String,
    /// Notable broad permissions detected (e.g. `<all_urls>`, `cookies`, `nativeMessaging`).
    pub broad_permissions: Vec<String>,
}

/// Complete persistence & browser extension audit report.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PersistenceAuditReport {
    /// Total launchd items inspected.
    pub launch_items_checked: usize,
    /// Total shell startup files inspected.
    pub shell_files_checked: usize,
    /// Total cron entries inspected.
    pub cron_entries_checked: usize,
    /// Suspicious or noteworthy findings.
    pub findings: Vec<AuditFinding>,
    /// Read-only browser extensions discovered.
    pub browser_extensions: Vec<BrowserExtensionEntry>,
    /// Number of TCC-protected locations gracefully skipped (e.g. Safari extensions).
    pub tcc_skipped: usize,
}

/// Returns `true` if `path` points into `/tmp`, `/private/tmp`, `/var/tmp`, or a hidden
/// dot-directory inside the user's home directory (e.g. `~/.cache/...`, `~/.hidden/...`).
pub fn is_suspicious_exec_location(path: &Path, home: &Path) -> bool {
    let s = path.to_string_lossy();
    if s.starts_with("/tmp/") || s.starts_with("/private/tmp/") || s.starts_with("/var/tmp/") {
        return true;
    }
    if let Ok(rel) = path.strip_prefix(home)
        && let Some(first) = rel.components().next()
    {
        let name = first.as_os_str().to_string_lossy();
        // Exclude well-known developer toolchains under home (`~/.cargo`, `~/.rustup`, `~/.nvm`, `~/.local`).
        let allowed_dot = matches!(
            name.as_ref(),
            ".cargo" | ".rustup" | ".nvm" | ".pyenv" | ".rbenv" | ".local" | ".nix-profile"
        );
        if name.starts_with('.') && !allowed_dot {
            return true;
        }
    }
    false
}

/// Audits `launch_items`, shell startup files, cron text, and browser extensions (all read-only).
pub fn run_persistence_audit(
    home: &Path,
    launch_items: &[LaunchItem],
    cron_lines: &[String],
    inspect_sign: impl Fn(&Path) -> CodeSignSummary,
) -> PersistenceAuditReport {
    let mut findings = Vec::new();

    for item in launch_items {
        if item.is_apple {
            continue;
        }
        let category = match item.domain {
            LaunchDomain::GlobalDaemon => AuditCategory::LaunchDaemon,
            LaunchDomain::UserAgent | LaunchDomain::GlobalAgent => AuditCategory::LaunchAgent,
        };

        let Some(prog_str) = &item.program else {
            findings.push(AuditFinding {
                category,
                severity: FindingSeverity::Low,
                title: item.label.clone(),
                path: item.plist_path.clone(),
                target_binary: None,
                reason: "Launch plist has no Program or ProgramArguments entry.".into(),
            });
            continue;
        };

        let prog = PathBuf::from(prog_str);
        if is_suspicious_exec_location(&prog, home) {
            findings.push(AuditFinding {
                category,
                severity: FindingSeverity::High,
                title: item.label.clone(),
                path: item.plist_path.clone(),
                target_binary: Some(prog.clone()),
                reason: format!(
                    "Target binary resides in a temporary or hidden directory ({}).",
                    prog.display()
                ),
            });
        }

        if !prog.exists() {
            findings.push(AuditFinding {
                category,
                severity: FindingSeverity::Low,
                title: item.label.clone(),
                path: item.plist_path.clone(),
                target_binary: Some(prog.clone()),
                reason: format!("Broken launch target: {} does not exist.", prog.display()),
            });
            continue;
        }

        let sig = inspect_sign(&prog);
        if !sig.valid {
            findings.push(AuditFinding {
                category,
                severity: FindingSeverity::Medium,
                title: item.label.clone(),
                path: item.plist_path.clone(),
                target_binary: Some(prog),
                reason: "Target binary is unsigned or has an invalid code signature.".into(),
            });
        } else if sig.ad_hoc && sig.team_id.is_none() {
            findings.push(AuditFinding {
                category,
                severity: FindingSeverity::Medium,
                title: item.label.clone(),
                path: item.plist_path.clone(),
                target_binary: Some(prog),
                reason: "Target binary uses an ad-hoc signature with no Developer Team ID.".into(),
            });
        }
    }

    // Shell startup files audit (read-only).
    let shell_files = [
        home.join(".zshrc"),
        home.join(".zprofile"),
        home.join(".bash_profile"),
        home.join(".bashrc"),
    ];
    let mut shell_files_checked = 0usize;
    for rc in &shell_files {
        let Ok(content) = fs::read_to_string(rc) else {
            continue;
        };
        shell_files_checked += 1;
        for (line_no, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(reason) = detect_suspicious_shell_line(line) {
                findings.push(AuditFinding {
                    category: AuditCategory::ShellStartup,
                    severity: FindingSeverity::High,
                    title: format!(
                        "{}:{}",
                        rc.file_name().unwrap_or_default().to_string_lossy(),
                        line_no + 1
                    ),
                    path: rc.clone(),
                    target_binary: None,
                    reason,
                });
            }
        }
    }

    // Cron entries audit (read-only).
    let mut cron_entries_checked = 0usize;
    for line in cron_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        cron_entries_checked += 1;
        if let Some(reason) = detect_suspicious_shell_line(trimmed) {
            findings.push(AuditFinding {
                category: AuditCategory::Cron,
                severity: FindingSeverity::High,
                title: "User crontab entry".into(),
                path: PathBuf::from("/var/at/tabs"),
                target_binary: None,
                reason,
            });
        }
    }

    // Read-only browser extensions inventory.
    let (browser_extensions, tcc_skipped) = discover_browser_extensions(home);

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.title.cmp(&b.title))
    });

    PersistenceAuditReport {
        launch_items_checked: launch_items.len(),
        shell_files_checked,
        cron_entries_checked,
        findings,
        browser_extensions,
        tcc_skipped,
    }
}

fn detect_suspicious_shell_line(line: &str) -> Option<String> {
    let lower = line.to_ascii_lowercase();
    if (lower.contains("curl ") || lower.contains("wget "))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh"))
    {
        return Some("Downloads and pipes remote script directly into a shell.".into());
    }
    if (lower.contains("base64 -d") || lower.contains("base64 -D".to_ascii_lowercase().as_str()))
        && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh"))
    {
        return Some("Decodes obfuscated base64 payload directly into a shell.".into());
    }
    if lower.contains("/tmp/.")
        && (lower.contains("sh ") || lower.contains("python") || lower.contains("osascript"))
    {
        return Some("Executes a hidden payload located under /tmp/.".into());
    }
    None
}

/// Discovers installed Chromium & Firefox extensions purely from JSON manifests (no SQLite C).
/// Gracefully counts Safari as `tcc_skipped` if `~/Library/Safari/Extensions` returns `EPERM`.
pub fn discover_browser_extensions(home: &Path) -> (Vec<BrowserExtensionEntry>, usize) {
    let mut out = Vec::new();
    let mut tcc_skipped = 0usize;

    let chromium_roots = [
        (
            "Google Chrome",
            home.join("Library/Application Support/Google/Chrome"),
        ),
        (
            "Brave",
            home.join("Library/Application Support/BraveSoftware/Brave-Browser"),
        ),
        (
            "Arc",
            home.join("Library/Application Support/Arc/User Data"),
        ),
        (
            "Microsoft Edge",
            home.join("Library/Application Support/Microsoft Edge"),
        ),
        ("Vivaldi", home.join("Library/Application Support/Vivaldi")),
    ];

    for (browser, root) in chromium_roots {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let prof_path = entry.path();
            if !prof_path.is_dir() {
                continue;
            }
            let ext_dir = prof_path.join("Extensions");
            if !ext_dir.is_dir() {
                continue;
            }
            let profile_name = entry.file_name().to_string_lossy().to_string();
            let Ok(ext_ids) = fs::read_dir(&ext_dir) else {
                continue;
            };
            for ext_id_entry in ext_ids.flatten() {
                let ext_id_path = ext_id_entry.path();
                if !ext_id_path.is_dir() {
                    continue;
                }
                let ext_id = ext_id_entry.file_name().to_string_lossy().to_string();
                let Ok(versions) = fs::read_dir(&ext_id_path) else {
                    continue;
                };
                // Pick the latest version directory that contains manifest.json.
                let mut ver_dirs: Vec<PathBuf> = versions
                    .flatten()
                    .map(|v| v.path())
                    .filter(|p| p.is_dir())
                    .collect();
                ver_dirs.sort();
                if let Some(latest) = ver_dirs.last() {
                    let manifest_path = latest.join("manifest.json");
                    if let Ok(raw) = fs::read_to_string(&manifest_path)
                        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                    {
                        let name = val
                            .get("name")
                            .and_then(|v| v.as_str())
                            .unwrap_or(&ext_id)
                            .to_string();
                        let version = val
                            .get("version")
                            .and_then(|v| v.as_str())
                            .unwrap_or("?")
                            .to_string();
                        let mut broad = Vec::new();
                        for key in ["permissions", "host_permissions"] {
                            if let Some(arr) = val.get(key).and_then(|v| v.as_array()) {
                                for p in arr.iter().filter_map(|x| x.as_str()) {
                                    if matches!(
                                        p,
                                        "<all_urls>"
                                            | "*://*/*"
                                            | "http://*/*"
                                            | "https://*/*"
                                            | "cookies"
                                            | "webRequest"
                                            | "webRequestBlocking"
                                            | "nativeMessaging"
                                            | "debugger"
                                    ) && !broad.contains(&p.to_string())
                                    {
                                        broad.push(p.to_string());
                                    }
                                }
                            }
                        }
                        out.push(BrowserExtensionEntry {
                            browser: browser.to_string(),
                            profile: profile_name.clone(),
                            id: ext_id,
                            name,
                            version,
                            broad_permissions: broad,
                        });
                    }
                }
            }
        }
    }

    // Firefox extensions.json (read-only).
    let ff_profiles = home.join("Library/Application Support/Firefox/Profiles");
    if let Ok(rd) = fs::read_dir(&ff_profiles) {
        for entry in rd.flatten() {
            let p = entry.path();
            let ext_json = p.join("extensions.json");
            if let Ok(raw) = fs::read_to_string(&ext_json)
                && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(addons) = val.get("addons").and_then(|a| a.as_array())
            {
                let profile = entry.file_name().to_string_lossy().to_string();
                for addon in addons {
                    if addon.get("type").and_then(|t| t.as_str()) != Some("extension") {
                        continue;
                    }
                    let id = addon
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let name = addon
                        .get("defaultLocale")
                        .and_then(|l| l.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(&id)
                        .to_string();
                    let version = addon
                        .get("version")
                        .and_then(|v| v.as_str())
                        .unwrap_or("?")
                        .to_string();
                    out.push(BrowserExtensionEntry {
                        browser: "Firefox".to_string(),
                        profile: profile.clone(),
                        id,
                        name,
                        version,
                        broad_permissions: Vec::new(),
                    });
                }
            }
        }
    }

    // Safari TCC check (graceful skip).
    let safari_ext = home.join("Library/Safari/Extensions");
    if let Err(e) = fs::read_dir(&safari_ext)
        && matches!(e.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES))
    {
        tcc_skipped += 1;
    }

    out.sort_by(|a, b| a.browser.cmp(&b.browser).then_with(|| a.name.cmp(&b.name)));
    (out, tcc_skipped)
}
