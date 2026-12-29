//! Scan event streaming, coalescing, skip classification, and summary reports.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::model::{Candidate, ModuleId, Sizes};

/// Why a path was skipped during scanning or execution.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    /// Denied by macOS TCC / Full Disk Access (`EPERM` on a TCC-class path).
    TccDenied,
    /// Denied by POSIX permissions (`EACCES`).
    PermissionDenied,
    /// Protected by System Integrity Protection (`SF_RESTRICTED` or `/System`).
    SipProtected,
    /// Blocked by RustyClean's built-in or dynamic deny-list.
    DenyListed,
    /// Crossed a filesystem / volume mount boundary (`st_dev` changed).
    CrossDevice,
    /// Directory symlink was not followed.
    Symlink,
    /// Directory `(dev, ino)` was already visited (cycle / bind alias).
    LoopDetected,
    /// Currently open or owned by a running application.
    InUse(Vec<u32>),
    /// Cloud-only placeholder (`SF_DATALESS`).
    Dataless,
    /// Entry disappeared mid-scan (`ENOENT`).
    Vanished,
    /// Any other non-fatal I/O error.
    Other(String),
}

impl SkipReason {
    /// Short grouping key for summary tables.
    pub fn category(&self) -> &'static str {
        match self {
            SkipReason::TccDenied => "tcc_denied",
            SkipReason::PermissionDenied => "permission_denied",
            SkipReason::SipProtected => "sip_protected",
            SkipReason::DenyListed => "deny_listed",
            SkipReason::CrossDevice => "cross_device",
            SkipReason::Symlink => "symlink",
            SkipReason::LoopDetected => "loop_detected",
            SkipReason::InUse(_) => "in_use",
            SkipReason::Dataless => "dataless",
            SkipReason::Vanished => "vanished",
            SkipReason::Other(_) => "other",
        }
    }
}

/// One skipped path with its reason.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkipEntry {
    /// Path that was skipped.
    pub path: PathBuf,
    /// Why it was skipped.
    pub reason: SkipReason,
}

/// Real-time events emitted while scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ScanEvent {
    /// A module began scanning.
    Started {
        /// Module identifier.
        module: ModuleId,
    },
    /// Coalesced progress update (at most 10 Hz or every 1,000 items).
    Progress {
        /// Module identifier.
        module: ModuleId,
        /// Items examined so far.
        items: u64,
        /// Allocated bytes examined so far.
        bytes: u64,
        /// Representative current path.
        current: Option<PathBuf>,
    },
    /// Batch of discovered candidates.
    Found {
        /// Discovered candidates.
        candidates: Vec<Candidate>,
    },
    /// A path was skipped (non-fatal).
    Skipped {
        /// Skipped path.
        path: PathBuf,
        /// Skip reason.
        reason: SkipReason,
    },
    /// A module finished scanning.
    Finished {
        /// Module identifier.
        module: ModuleId,
        /// Summary totals.
        totals: ScanTotals,
        /// `true` if cancelled before completion.
        cancelled: bool,
    },
}

/// Aggregated counters for a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanTotals {
    /// Number of actionable candidates found.
    pub candidates: u64,
    /// Number of report-only candidates found.
    pub report_only: u64,
    /// Total logical bytes across actionable candidates.
    pub logical_bytes: u64,
    /// Total allocated bytes across actionable candidates.
    pub allocated_bytes: u64,
    /// Total logical bytes across report-only candidates.
    pub report_only_logical_bytes: u64,
    /// Total allocated bytes across report-only candidates.
    pub report_only_allocated_bytes: u64,
    /// Count of skipped paths grouped by category.
    pub skipped_by_reason: BTreeMap<String, u64>,
    /// Total skipped paths.
    pub skipped_total: u64,
    /// Convenience count of TCC-denied paths (`EPERM` on TCC-protected locations).
    pub tcc_denied: u64,
}

impl ScanTotals {
    /// Accumulates one candidate into the totals.
    pub fn add_candidate(&mut self, c: &Candidate) {
        if c.report_only {
            self.report_only += 1;
            self.report_only_logical_bytes = self
                .report_only_logical_bytes
                .saturating_add(c.sizes.logical);
            self.report_only_allocated_bytes = self
                .report_only_allocated_bytes
                .saturating_add(c.sizes.allocated);
        } else {
            self.candidates += 1;
            self.logical_bytes = self.logical_bytes.saturating_add(c.sizes.logical);
            self.allocated_bytes = self.allocated_bytes.saturating_add(c.sizes.allocated);
        }
    }

    /// Accumulates one skip entry into the totals.
    pub fn add_skip(&mut self, reason: &SkipReason) {
        self.skipped_total += 1;
        *self
            .skipped_by_reason
            .entry(reason.category().to_string())
            .or_insert(0) += 1;
        if matches!(reason, SkipReason::TccDenied) {
            self.tcc_denied += 1;
        }
    }

    /// Merges another totals summary into `self`.
    pub fn merge(&mut self, other: &ScanTotals) {
        self.candidates += other.candidates;
        self.report_only += other.report_only;
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.report_only_logical_bytes = self
            .report_only_logical_bytes
            .saturating_add(other.report_only_logical_bytes);
        self.report_only_allocated_bytes = self
            .report_only_allocated_bytes
            .saturating_add(other.report_only_allocated_bytes);
        self.skipped_total += other.skipped_total;
        self.tcc_denied += other.tcc_denied;
        for (k, v) in &other.skipped_by_reason {
            *self.skipped_by_reason.entry(k.clone()).or_insert(0) += *v;
        }
    }
}

/// Complete output of a scan across one or more modules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanReport {
    /// Modules included in this scan.
    pub modules: Vec<ModuleId>,
    /// All discovered candidates.
    pub candidates: Vec<Candidate>,
    /// Recorded skips (capped or full depending on caller).
    pub skipped: Vec<SkipEntry>,
    /// Aggregated totals.
    pub totals: ScanTotals,
    /// `true` if the scan was cancelled before completion.
    pub cancelled: bool,
}

impl ScanReport {
    /// Adds a candidate and updates totals.
    pub fn push_candidate(&mut self, candidate: Candidate) {
        self.totals.add_candidate(&candidate);
        self.candidates.push(candidate);
    }

    /// Adds a skip entry and updates totals.
    pub fn push_skip(&mut self, entry: SkipEntry) {
        self.totals.add_skip(&entry.reason);
        self.skipped.push(entry);
    }

    /// Total sizes across actionable candidates.
    pub fn actionable_sizes(&self) -> Sizes {
        Sizes {
            logical: self.totals.logical_bytes,
            allocated: self.totals.allocated_bytes,
        }
    }
}

const PROGRESS_INTERVAL: Duration = Duration::from_millis(100); // ≤ 10 Hz
const PROGRESS_ITEM_BATCH: u64 = 1_000;

struct ProgressState {
    last_emit: Instant,
    items_since_emit: u64,
    total_items: u64,
    total_bytes: u64,
}

/// Thread-safe event sink that coalesces `Progress` events to ≤ 10 Hz or every 1,000 items.
#[derive(Clone)]
pub struct EventSink {
    handler: Arc<dyn Fn(ScanEvent) + Send + Sync>,
    progress: Arc<Mutex<ProgressState>>,
}

impl std::fmt::Debug for EventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EventSink").finish_non_exhaustive()
    }
}

impl EventSink {
    /// Creates a sink forwarding events to `handler`.
    pub fn new(handler: impl Fn(ScanEvent) + Send + Sync + 'static) -> Self {
        Self {
            handler: Arc::new(handler),
            progress: Arc::new(Mutex::new(ProgressState {
                last_emit: Instant::now() - PROGRESS_INTERVAL,
                items_since_emit: 0,
                total_items: 0,
                total_bytes: 0,
            })),
        }
    }

    /// A no-op sink that drops all events.
    pub fn noop() -> Self {
        Self::new(|_| {})
    }

    /// Emits a non-progress event immediately.
    pub fn emit(&self, event: ScanEvent) {
        (self.handler)(event);
    }

    /// Records progress and emits a [`ScanEvent::Progress`] if either ≥ 100 ms or
    /// ≥ 1,000 items have elapsed since the previous progress event.
    pub fn record_progress(
        &self,
        module: &ModuleId,
        items_delta: u64,
        bytes_delta: u64,
        current: Option<PathBuf>,
    ) {
        let emit_payload = {
            let mut state = self.progress.lock().unwrap_or_else(|e| e.into_inner());
            state.total_items = state.total_items.saturating_add(items_delta);
            state.total_bytes = state.total_bytes.saturating_add(bytes_delta);
            state.items_since_emit = state.items_since_emit.saturating_add(items_delta);
            let now = Instant::now();
            if state.items_since_emit >= PROGRESS_ITEM_BATCH
                || now.duration_since(state.last_emit) >= PROGRESS_INTERVAL
            {
                state.last_emit = now;
                state.items_since_emit = 0;
                Some((state.total_items, state.total_bytes))
            } else {
                None
            }
        };
        if let Some((items, bytes)) = emit_payload {
            self.emit(ScanEvent::Progress {
                module: module.clone(),
                items,
                bytes,
                current,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_sink_coalesces_rapid_progress() {
        let events = Arc::new(Mutex::new(Vec::new()));
        let captured = Arc::clone(&events);
        let sink = EventSink::new(move |e| captured.lock().unwrap().push(e));
        let module = ModuleId("system".into());
        for _ in 0..2_500 {
            sink.record_progress(&module, 1, 10, None);
        }
        let count = events.lock().unwrap().len();
        // First call emits immediately (initial last_emit is in the past), then at +1000 and +2000.
        assert!(
            (2..=5).contains(&count),
            "expected coalesced count, got {count}"
        );
    }
}
