//! Homebrew (`brew outdated --json=v2`) and opt-in Sparkle appcast XML parsers.

use serde::{Deserialize, Serialize};

/// One outdated Homebrew formula.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrewOutdatedFormula {
    /// Formula name.
    pub name: String,
    /// Installed versions.
    #[serde(default)]
    pub installed_versions: Vec<String>,
    /// Latest available version.
    #[serde(default)]
    pub current_version: String,
    /// Whether the formula is pinned.
    #[serde(default)]
    pub pinned: bool,
}

/// One outdated Homebrew cask.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrewOutdatedCask {
    /// Cask token.
    pub name: String,
    /// Installed versions.
    #[serde(default)]
    pub installed_versions: Vec<String>,
    /// Latest available version.
    #[serde(default)]
    pub current_version: String,
}

/// Parsed output of `brew outdated --json=v2`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrewOutdatedReport {
    /// Outdated formulae.
    #[serde(default)]
    pub formulae: Vec<BrewOutdatedFormula>,
    /// Outdated casks.
    #[serde(default)]
    pub casks: Vec<BrewOutdatedCask>,
}

impl BrewOutdatedReport {
    /// Total outdated items (formulae + casks).
    pub fn total(&self) -> usize {
        self.formulae.len() + self.casks.len()
    }
}

/// Live lifecycle stage for a package being upgraded (`winget` or `brew`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpgradeStage {
    /// Waiting in the upgrade queue.
    Queued,
    /// Downloading or fetching the installer / bottle.
    Downloading,
    /// Running the package installer or pouring the bottle.
    Installing,
    /// Verifying post-install state.
    Verifying,
    /// Successfully upgraded.
    Completed,
    /// Upgrade failed with an error summary.
    Failed(String),
}

impl UpgradeStage {
    /// Short display label for UI badges.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Queued => "Queued",
            Self::Downloading => "Downloading…",
            Self::Installing => "Installing…",
            Self::Verifying => "Verifying…",
            Self::Completed => "✓ Updated",
            Self::Failed(_) => "▲ Failed",
        }
    }
}

/// Incremental progress event emitted while upgrading one or more packages.
#[derive(Debug, Clone)]
pub enum UpgradeStreamEvent {
    /// Started upgrading the package with this identifier.
    Started(String),
    /// Stage transition for a specific package identifier.
    Stage(String, UpgradeStage),
    /// One sanitized output line from `winget` or `brew`.
    LogLine(String),
    /// Entire upgrade queue finished (or cancelled).
    Finished(Result<String, String>),
}

/// Parses JSON produced by `brew outdated --json=v2`.
pub fn parse_brew_outdated_json(json: &str) -> Result<BrewOutdatedReport, serde_json::Error> {
    serde_json::from_str(json)
}

/// One Sparkle update discovered from an opt-in user-initiated appcast fetch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SparkleUpdate {
    /// App bundle identifier.
    pub bundle_id: String,
    /// App display name.
    pub app_name: String,
    /// Installed version.
    pub current_version: String,
    /// Latest version advertised in the Sparkle feed.
    pub latest_version: String,
    /// Download URL (opened in browser — no silent installs).
    pub download_url: String,
}

/// Minimal pure-Rust parser for Sparkle RSS `<enclosure>` elements.
/// Returns `(latest_version, download_url)` of the first enclosure with a version and URL.
pub fn parse_sparkle_appcast_xml(xml: &str) -> Option<(String, String)> {
    let mut rest = xml;
    while let Some(idx) = rest.find("<enclosure") {
        let after = &rest[idx..];
        let end = after.find('>')?;
        let tag = &after[..=end];
        let version = extract_xml_attr(tag, "sparkle:shortVersionString")
            .or_else(|| extract_xml_attr(tag, "sparkle:version"));
        let url = extract_xml_attr(tag, "url");
        if let (Some(v), Some(u)) = (version, url) {
            return Some((v, u));
        }
        rest = &after[end + 1..];
    }
    None
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let needle = format!("{attr}=\"");
    let start = tag.find(&needle)? + needle.len();
    let tail = &tag[start..];
    let end = tail.find('"')?;
    let val = tail[..end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

/// Compares dotted numeric version strings (`"2.10.0"` > `"2.9.4"`).
pub fn version_is_newer(latest: &str, current: &str) -> bool {
    let parse = |s: &str| -> Vec<u64> {
        s.trim_start_matches('v')
            .split(|c: char| !c.is_ascii_digit())
            .filter(|p| !p.is_empty())
            .filter_map(|p| p.parse::<u64>().ok())
            .collect()
    };
    let a = parse(latest);
    let b = parse(current);
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    false
}
