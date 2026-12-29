//! GUI navigation, persisted settings, toast notifications, and per-module state machines
//! (`Idle → Scanning → Review → Executing → Done`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use cleaner_core::executor::ExecReport;
use cleaner_core::model::{Candidate, Risk};
use serde::{Deserialize, Serialize};

use crate::review::{ReviewSort, build_review_groups};

/// Sidebar navigation items covering the full parity roadmap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavSection {
    SmartCare,
    Cleanup,
    SpaceLens,
    Applications,
    MyClutter,
    Performance,
    CloudPrivacy,
    Protection,
    AuditLog,
    Settings,
}

impl NavSection {
    /// Display label.
    pub fn label(self) -> &'static str {
        match self {
            NavSection::SmartCare => "Smart Care",
            NavSection::Cleanup => "System & Dev Cleanup",
            NavSection::SpaceLens => "Space Lens",
            NavSection::Applications => "Applications",
            NavSection::MyClutter => "My Clutter",
            NavSection::Performance => "Performance",
            NavSection::CloudPrivacy => "Cloud & Privacy",
            NavSection::Protection => "Protection",
            NavSection::AuditLog => "Audit Log",
            NavSection::Settings => "Settings",
        }
    }
}

/// Persisted GUI preferences stored in `~/Library/Application Support/RustyClean/settings.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuiSettings {
    /// Play subtle native macOS sounds on scan/clean completion or errors (default: `true`).
    #[serde(default = "default_true")]
    pub sound_effects: bool,
    /// Automatically launch `RustyClean Menu.app` when `RustyClean.app` starts (default: `true`).
    #[serde(default = "default_true")]
    pub show_menubar: bool,
    /// Register `com.rustyclean.menubar` as a macOS `SMAppService` Login Item (default: `true`).
    #[serde(default = "default_true")]
    pub launch_menubar_at_login: bool,
}

fn default_true() -> bool {
    true
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            sound_effects: true,
            show_menubar: true,
            launch_menubar_at_login: true,
        }
    }
}

impl GuiSettings {
    /// Loads settings from `path`, falling back to [`GuiSettings::default`] if missing/invalid.
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default()
    }

    /// Saves settings atomically-enough to `path` (creates parent dirs if needed).
    pub fn save(&self, path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let _ = fs::write(path, json);
        }
    }
}

/// Non-blocking toast notification shown at the bottom-right and auto-dismissed after ~4 s.
#[derive(Debug, Clone)]
pub struct ToastNotification {
    pub id: u64,
    pub message: String,
    pub is_error: bool,
}

/// Active module state machine: `Idle → Scanning → Review → Executing → Done` (+ `Error`).
#[derive(Debug, Clone, Default)]
pub enum ModuleState {
    #[default]
    Idle,
    Scanning {
        items: u64,
        bytes: u64,
        current: Option<PathBuf>,
    },
    Review(ReviewData),
    Executing {
        dry_run: bool,
        permanent: bool,
        completed_items: u64,
        total_items: u64,
        bytes_processed: u64,
        total_bytes: u64,
        current_path: Option<PathBuf>,
        current_phase: String,
    },
    Done {
        report: ExecReport,
        guard_rejected: usize,
    },
    Error(String),
}

/// Review state holding scan candidates, selection set, collapse/sort/filter state, and skips.
#[derive(Debug, Clone, Default)]
pub struct ReviewData {
    pub candidates: Vec<Candidate>,
    pub selected: HashSet<u64>,
    pub skipped_total: u64,
    pub tcc_denied: u64,
    pub incomplete: bool,
    pub section_errors: Vec<String>,
    /// Rule IDs currently expanded in the Review list (default: largest group only).
    pub expanded_groups: HashSet<String>,
    /// Current group sort order (default: `SizeDesc`).
    pub sort: ReviewSort,
    /// Live search filter string.
    pub filter: String,
}

impl ReviewData {
    /// Expands only the single largest group by allocated size; keeps all other groups collapsed.
    pub fn init_default_expansion(&mut self) {
        self.expanded_groups.clear();
        let groups = build_review_groups(&self.candidates, "", ReviewSort::SizeDesc);
        if let Some(largest) = groups.first() {
            self.expanded_groups.insert(largest.rule_id.clone());
        }
    }

    /// Toggles a single rule group between collapsed and expanded.
    pub fn toggle_group_expanded(&mut self, rule_id: &str) {
        if !self.expanded_groups.remove(rule_id) {
            self.expanded_groups.insert(rule_id.to_string());
        }
    }

    /// Expands all rule groups present in `candidates`.
    pub fn expand_all(&mut self) {
        for c in &self.candidates {
            self.expanded_groups.insert(c.rule_id.0.clone());
        }
    }

    /// Collapses all rule groups.
    pub fn collapse_all(&mut self) {
        self.expanded_groups.clear();
    }

    /// Selects only `Risk::Safe` actionable candidates.
    pub fn select_safe_only(&mut self) {
        self.selected = self
            .candidates
            .iter()
            .filter(|c| !c.report_only && c.risk == Risk::Safe)
            .map(|c| c.id)
            .collect();
    }

    /// Clears all selected candidates.
    pub fn clear_selection(&mut self) {
        self.selected.clear();
    }

    /// Total allocated bytes across currently selected actionable candidates.
    pub fn selected_bytes(&self) -> u64 {
        self.candidates
            .iter()
            .filter(|c| self.selected.contains(&c.id))
            .map(|c| c.sizes.allocated)
            .sum()
    }

    /// Number of currently selected candidates.
    pub fn selected_count(&self) -> usize {
        self.selected.len()
    }
}

/// Explicit confirmation modal state before executing any real (non-dry-run) cleanup.
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub module: NavSection,
    pub item_count: usize,
    pub allocated_bytes: u64,
    pub permanent_enabled: bool,
}
