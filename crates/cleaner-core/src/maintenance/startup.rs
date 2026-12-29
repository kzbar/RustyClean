//! Startup & Background Manager: LaunchAgents / LaunchDaemons plist parsing,
//! live `launchctl print` join, reversible `disable`/`enable` (never deleting plists,
//! never touching `com.apple.*`), and read-only BTM Login Items (`sfltool dumpbtm`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::LaunchLabel;

/// Deep link to System Settings → General → Login Items & Extensions (macOS 13+).
pub const LOGIN_ITEMS_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.LoginItems-Settings.extension";

/// launchd domain of a background item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchDomain {
    /// `~/Library/LaunchAgents` (`gui/<uid>`).
    UserAgent,
    /// `/Library/LaunchAgents` (`gui/<uid>`).
    GlobalAgent,
    /// `/Library/LaunchDaemons` (`system`).
    GlobalDaemon,
}

impl LaunchDomain {
    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            LaunchDomain::UserAgent => "User LaunchAgent",
            LaunchDomain::GlobalAgent => "Global LaunchAgent",
            LaunchDomain::GlobalDaemon => "System LaunchDaemon",
        }
    }
}

/// One discovered LaunchAgent or LaunchDaemon item.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchItem {
    /// `Label` key from the plist.
    pub label: String,
    /// launchd domain.
    pub domain: LaunchDomain,
    /// Path to the `.plist` file.
    pub plist_path: PathBuf,
    /// Executable path from `Program` or `ProgramArguments[0]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// Signer Team ID (via `SecStaticCode` on `program`), if signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub team_id: Option<String>,
    /// `true` if currently loaded in launchd.
    pub loaded: bool,
    /// `true` if currently running (has active PID in launchd).
    pub running: bool,
    /// `true` if disabled in `launchctl` disabled overrides or plist `Disabled = true`.
    pub disabled: bool,
    /// `true` if the backing `.plist` exists on disk.
    pub plist_exists: bool,
    /// `true` if `label` starts with `com.apple.` (strictly protected, never toggleable).
    pub is_apple: bool,
    /// `true` if RustyClean permits toggling this item.
    pub toggleable: bool,
}

/// Parsed subset of `launchctl print gui/<uid>` or `launchctl print system`.
#[derive(Debug, Clone, Default)]
pub struct LaunchctlSnapshot {
    /// Disabled override map (`label -> disabled`).
    pub disabled_overrides: HashMap<String, bool>,
    /// Currently loaded service labels.
    pub loaded_labels: HashSet<String>,
    /// Currently running (non-zero PID) service labels.
    pub running_labels: HashSet<String>,
}

/// Parses `launchctl print` output for `disabled services = { ... }` and `services = { ... }`.
pub fn parse_launchctl_print(output: &str) -> LaunchctlSnapshot {
    let mut snap = LaunchctlSnapshot::default();
    let mut section: Option<&str> = None;

    for raw in output.lines() {
        let line = raw.trim();
        if line == "disabled services = {" {
            section = Some("disabled");
            continue;
        }
        if line == "services = {" {
            section = Some("services");
            continue;
        }
        if line == "}" {
            section = None;
            continue;
        }

        match section {
            Some("disabled") => {
                // Format: `"com.example.agent" => enabled` or `=> disabled` or `=> true`/`false`
                if let Some((lhs, rhs)) = line.split_once("=>") {
                    let label = lhs.trim().trim_matches('"').to_string();
                    let val = rhs.trim();
                    let is_disabled = matches!(val, "disabled" | "true");
                    if !label.is_empty() {
                        snap.disabled_overrides.insert(label, is_disabled);
                    }
                }
            }
            Some("services") => {
                // Format: `<pid> <last_exit> <label>` (e.g. `1234 0 com.example.agent` or `0 - com.example.idle`)
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 3 {
                    let pid: i64 = parts[0].parse().unwrap_or(0);
                    let label = parts[2..].join(" ");
                    snap.loaded_labels.insert(label.clone());
                    if pid > 0 {
                        snap.running_labels.insert(label);
                    }
                }
            }
            _ => {}
        }
    }

    snap
}

/// Default launchd plist directories on macOS.
pub fn default_launch_dirs(home: &Path) -> Vec<(PathBuf, LaunchDomain)> {
    vec![
        (home.join("Library/LaunchAgents"), LaunchDomain::UserAgent),
        (
            PathBuf::from("/Library/LaunchAgents"),
            LaunchDomain::GlobalAgent,
        ),
        (
            PathBuf::from("/Library/LaunchDaemons"),
            LaunchDomain::GlobalDaemon,
        ),
    ]
}

/// Scans `dirs` for `.plist` launchd definitions, joins with live `launchctl` snapshots,
/// and resolves signer Team IDs via `signer_for_program`.
pub fn discover_launch_items(
    dirs: &[(PathBuf, LaunchDomain)],
    gui_live: &LaunchctlSnapshot,
    sys_live: &LaunchctlSnapshot,
    signer_for_program: impl Fn(&Path) -> Option<String>,
) -> Vec<LaunchItem> {
    let mut items = Vec::new();
    for (dir, domain) in dirs {
        let Ok(rd) = fs::read_dir(dir) else {
            continue;
        };
        let live = match domain {
            LaunchDomain::GlobalDaemon => sys_live,
            LaunchDomain::UserAgent | LaunchDomain::GlobalAgent => gui_live,
        };
        for entry in rd.filter_map(Result::ok) {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("plist") {
                continue;
            }
            let Some(dict) = plist::Value::from_file(&path)
                .ok()
                .and_then(|v| v.into_dictionary())
            else {
                continue;
            };
            let Some(label) = dict
                .get("Label")
                .and_then(plist::Value::as_string)
                .map(ToString::to_string)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let program = dict
                .get("Program")
                .and_then(plist::Value::as_string)
                .map(ToString::to_string)
                .or_else(|| {
                    dict.get("ProgramArguments")
                        .and_then(plist::Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(plist::Value::as_string)
                        .map(ToString::to_string)
                });
            let plist_disabled = dict
                .get("Disabled")
                .and_then(plist::Value::as_boolean)
                .unwrap_or(false);
            let disabled = live
                .disabled_overrides
                .get(&label)
                .copied()
                .unwrap_or(plist_disabled);
            let loaded = live.loaded_labels.contains(&label);
            let running = live.running_labels.contains(&label);
            let team_id = program
                .as_deref()
                .and_then(|p| signer_for_program(Path::new(p)));
            let is_apple = label.to_ascii_lowercase().starts_with("com.apple.");
            let toggleable = !is_apple && LaunchLabel::new(label.clone()).is_ok();

            items.push(LaunchItem {
                label,
                domain: *domain,
                plist_path: path,
                program,
                team_id,
                loaded,
                running,
                disabled,
                plist_exists: true,
                is_apple,
                toggleable,
            });
        }
    }

    items.sort_by_key(|a| a.label.to_lowercase());
    items
}

/// One read-only Background Task Management (BTM) Login Item parsed from `sfltool dumpbtm`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtmLoginItem {
    /// Display name or bundle identifier.
    pub name: String,
    /// Item type (e.g. `login item`, `agent`, `daemon`).
    pub kind: String,
    /// Disposition / status string.
    pub disposition: String,
}

/// Best-effort read-only parser for `sfltool dumpbtm` output (macOS 13+).
pub fn parse_sfltool_dumpbtm(output: &str) -> Vec<BtmLoginItem> {
    let mut items = Vec::new();
    let mut cur_name: Option<String> = None;
    let mut cur_kind: Option<String> = None;
    let mut cur_disp: Option<String> = None;

    let flush = |items: &mut Vec<BtmLoginItem>,
                 name: &mut Option<String>,
                 kind: &mut Option<String>,
                 disp: &mut Option<String>| {
        if let Some(n) = name.take() {
            items.push(BtmLoginItem {
                name: n,
                kind: kind.take().unwrap_or_else(|| "item".into()),
                disposition: disp.take().unwrap_or_else(|| "unknown".into()),
            });
        }
    };

    for raw in output.lines() {
        let line = raw.trim();
        if line.starts_with('#') && line.contains(':') {
            flush(&mut items, &mut cur_name, &mut cur_kind, &mut cur_disp);
            continue;
        }
        if let Some(v) = line.strip_prefix("Name:") {
            cur_name = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Identifier:") {
            if cur_name.is_none() {
                cur_name = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("Type:") {
            cur_kind = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("Disposition:") {
            cur_disp = Some(v.trim().to_string());
        }
    }
    flush(&mut items, &mut cur_name, &mut cur_kind, &mut cur_disp);
    items
}

/// Safe reversible controller for enabling/disabling launchd items (never deletes plists,
/// always refuses `com.apple.*`).
pub trait LaunchController: Send + Sync {
    /// Persistently disables (and boots out if loaded) `item`.
    fn disable_item(&self, item: &LaunchItem, uid: u32, dry_run: bool) -> io::Result<Vec<String>>;
    /// Re-enables `item`.
    fn enable_item(&self, item: &LaunchItem, uid: u32, dry_run: bool) -> io::Result<Vec<String>>;
}

/// Validates that `item` is allowed to be toggled, returning a validated [`LaunchLabel`].
pub fn validate_toggle_target(item: &LaunchItem) -> io::Result<LaunchLabel> {
    if item.is_apple || !item.toggleable {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("refusing to toggle protected item: {}", item.label),
        ));
    }
    LaunchLabel::new(item.label.clone()).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}
