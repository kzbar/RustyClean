//! Safe execution of [`ApprovedPlan`]s and session restore from the [`AuditLog`].
//!
//! Executors never accept raw [`PathBuf`]s — only an [`ApprovedPlan`] whose items already
//! passed [`SafetyGuard`], and each item's scan-time [`crate::model::Fingerprint`] is
//! re-verified immediately before acting (TOCTOU protection).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::audit::{AuditLog, AuditRecord, AuditResult};
use crate::model::{ActionKind, Risk, SessionId};
use crate::plan::{ApprovedItem, ApprovedPlan};
use crate::safety::SafetyGuard;

/// Moves a file or directory to the macOS Trash and returns the exact resulting path in
/// Trash (for audit + restore).
pub trait Trasher: Send + Sync {
    /// Moves `path` to Trash and returns the resulting trashed path.
    fn trash(&self, path: &Path) -> io::Result<PathBuf>;
}

/// Permanently deletes a file, symlink, or directory tree without following symlinks.
pub trait PermanentDeleter: Send + Sync {
    /// Permanently deletes `path` (recursively if directory, never following symlinks).
    fn delete_tree(&self, path: &Path) -> io::Result<()>;
}

/// Inspects running applications and processes holding open descriptors on a path.
pub trait ProcessInspector: Send + Sync {
    /// PIDs currently holding `path` open (excluding the current process).
    fn pids_using_path(&self, path: &Path) -> Vec<u32>;
    /// Bundle identifiers of currently running GUI applications.
    fn running_bundle_ids(&self) -> HashSet<String>;
}

/// No-op process inspector for tests that do not care about running apps.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopProcessInspector;

impl ProcessInspector for NoopProcessInspector {
    fn pids_using_path(&self, _path: &Path) -> Vec<u32> {
        Vec::new()
    }

    fn running_bundle_ids(&self) -> HashSet<String> {
        HashSet::new()
    }
}

/// Execution options.
#[derive(Debug, Clone, Copy)]
pub struct ExecOptions {
    /// If `true`, perform all checks and record audit entries with `dry_run: true`,
    /// without mutating the filesystem.
    pub dry_run: bool,
    /// Permanent deletion is only permitted when explicitly enabled (`--permanent`).
    /// Otherwise [`ActionKind::Delete`] items are refused as skipped.
    pub allow_permanent: bool,
    /// When `true` (together with `allow_permanent: true`), upgrades [`ActionKind::Trash`]
    /// items to permanent deletion via [`PermanentDeleter`] (bypassing macOS Trash) and
    /// records `ActionKind::Delete` in the audit log. Always `false` by default.
    pub force_permanent: bool,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            allow_permanent: false,
            force_permanent: false,
        }
    }
}

/// Coalesced live progress snapshot emitted during [`execute_plan_with_progress`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecProgress {
    /// Number of items processed so far (succeeded + skipped + failed).
    pub completed_items: u64,
    /// Total items in the approved plan.
    pub total_items: u64,
    /// Allocated bytes processed so far.
    pub bytes_processed: u64,
    /// Total allocated bytes across the approved plan.
    pub total_bytes: u64,
    /// Currently active path being processed.
    pub current_path: Option<PathBuf>,
    /// Human-readable phase label (e.g. `"Moving to Trash"`, `"Deleting permanently"`, `"Simulating (dry-run)"`).
    pub current_phase: String,
}

/// Summary of executing an [`ApprovedPlan`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExecReport {
    /// Session identifier recorded in the audit log.
    pub session_id: String,
    /// `true` if run in simulation mode.
    pub dry_run: bool,
    /// Number of items successfully acted on.
    pub succeeded: u64,
    /// Number of items skipped (TOCTOU, in use, permanent not allowed, ...).
    pub skipped: u64,
    /// Number of items that failed with an I/O error.
    pub failed: u64,
    /// Logical bytes freed (or simulated).
    pub bytes_logical: u64,
    /// Allocated bytes freed (or simulated).
    pub bytes_allocated: u64,
    /// `true` if cancelled before finishing all items.
    pub cancelled: bool,
    /// All audit records produced during this execution.
    pub records: Vec<AuditRecord>,
}

/// Executes an [`ApprovedPlan`] item by item, recording every outcome in `audit`.
pub fn execute_plan(
    plan: ApprovedPlan,
    options: ExecOptions,
    trasher: &dyn Trasher,
    deleter: &dyn PermanentDeleter,
    processes: &dyn ProcessInspector,
    audit: Option<&AuditLog>,
    cancel: &CancellationToken,
) -> io::Result<ExecReport> {
    execute_plan_with_progress(
        plan,
        options,
        trasher,
        deleter,
        processes,
        audit,
        cancel,
        |_| {},
    )
}

/// Executes an [`ApprovedPlan`] item by item with coalesced [`ExecProgress`] updates,
/// hoisted running-app inspection, cancellation between items, and a single batched
/// `AuditLog::append` + `sync_data()` flush at completion (or cancellation).
#[allow(clippy::too_many_arguments)]
pub fn execute_plan_with_progress(
    plan: ApprovedPlan,
    options: ExecOptions,
    trasher: &dyn Trasher,
    deleter: &dyn PermanentDeleter,
    processes: &dyn ProcessInspector,
    audit: Option<&AuditLog>,
    cancel: &CancellationToken,
    mut on_progress: impl FnMut(ExecProgress),
) -> io::Result<ExecReport> {
    let session = plan.session().clone();
    let mut report = ExecReport {
        session_id: session.to_string(),
        dry_run: options.dry_run,
        ..ExecReport::default()
    };

    let items = plan.items();
    let total_items = items.len() as u64;
    let total_bytes: u64 = items
        .iter()
        .map(|i| i.candidate().sizes.allocated)
        .fold(0u64, u64::saturating_add);
    let phase = if options.dry_run {
        "Simulating (dry-run)"
    } else if options.force_permanent && options.allow_permanent {
        "Deleting permanently"
    } else {
        "Moving to Trash"
    };

    // Hoist running GUI app bundle IDs once for the entire batch.
    let running_bundles = processes.running_bundle_ids();
    let self_pid = std::process::id();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let emit_interval = Duration::from_millis(50);
    let mut last_emit = Instant::now() - emit_interval;
    let mut completed_items = 0u64;
    let mut bytes_processed = 0u64;

    if total_items > 0 {
        on_progress(ExecProgress {
            completed_items: 0,
            total_items,
            bytes_processed: 0,
            total_bytes,
            current_path: Some(items[0].guarded().resolved().to_path_buf()),
            current_phase: phase.to_string(),
        });
    }

    for item in items {
        if cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }
        let item_path = item.guarded().resolved().to_path_buf();
        let item_bytes = item.candidate().sizes.allocated;
        let record = execute_one(
            &session,
            item,
            options,
            trasher,
            deleter,
            processes,
            &running_bundles,
            self_pid,
            now_secs,
        );
        match record.result {
            AuditResult::Success => {
                report.succeeded += 1;
                report.bytes_logical = report.bytes_logical.saturating_add(record.bytes_logical);
                report.bytes_allocated = report
                    .bytes_allocated
                    .saturating_add(record.bytes_allocated);
            }
            AuditResult::Skipped => report.skipped += 1,
            AuditResult::Failed => report.failed += 1,
        }
        report.records.push(record);
        completed_items += 1;
        bytes_processed = bytes_processed.saturating_add(item_bytes);

        let now = Instant::now();
        if completed_items == total_items || now.duration_since(last_emit) >= emit_interval {
            last_emit = now;
            on_progress(ExecProgress {
                completed_items,
                total_items,
                bytes_processed,
                total_bytes,
                current_path: Some(item_path),
                current_phase: phase.to_string(),
            });
        }
    }

    // Single batched write + sync_data() for the entire execution (including partial cancel).
    if let Some(log) = audit
        && !report.records.is_empty()
    {
        log.append(&report.records)?;
    }

    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn execute_one(
    session: &SessionId,
    item: &ApprovedItem,
    options: ExecOptions,
    trasher: &dyn Trasher,
    deleter: &dyn PermanentDeleter,
    processes: &dyn ProcessInspector,
    running_bundles: &HashSet<String>,
    self_pid: u32,
    now_secs: i64,
) -> AuditRecord {
    let c = item.candidate();
    let resolved = item.guarded().resolved();
    let effective_action =
        if options.force_permanent && options.allow_permanent && c.action == ActionKind::Trash {
            ActionKind::Delete
        } else {
            c.action
        };
    let base = |result, trash_path, error| AuditRecord {
        ts: Timestamp::now(),
        session_id: session.clone(),
        module: c.module.0.clone(),
        rule_id: c.rule_id.0.clone(),
        action: effective_action,
        path: resolved.to_path_buf(),
        trash_path,
        bytes_logical: c.sizes.logical,
        bytes_allocated: c.sizes.allocated,
        dev: c.fingerprint.dev,
        ino: c.fingerprint.ino,
        result,
        error,
        dry_run: options.dry_run,
    };

    // 1. TOCTOU re-verification right before acting.
    if let Err(v) = item.recheck() {
        return base(AuditResult::Skipped, None, Some(v.to_string()));
    }

    // 2. Check running apps that own this candidate (using hoisted snapshot).
    let blocking_apps: Vec<&str> = c
        .requires_closed
        .iter()
        .filter(|b| running_bundles.contains(b.as_str()))
        .map(String::as_str)
        .collect();
    if !blocking_apps.is_empty() {
        return base(
            AuditResult::Skipped,
            None,
            Some(format!(
                "owning app is running: {}",
                blocking_apps.join(", ")
            )),
        );
    }

    // 3. Targeted open-file check: always check Review/High items, items with `requires_closed`,
    //    or recently modified files (< 10 min); skip redundant full-table `proc_listpidspath`
    //    kernel scans on stale `Risk::Safe` cache/log files with no owning app.
    let mtime_secs = c.fingerprint.mtime_ns / 1_000_000_000;
    let recently_modified = now_secs.saturating_sub(mtime_secs) < 600;
    let check_open_fds = !c.fingerprint.is_dir
        && (c.risk != Risk::Safe || !c.requires_closed.is_empty() || recently_modified);
    if check_open_fds {
        let open_pids: Vec<u32> = processes
            .pids_using_path(resolved)
            .into_iter()
            .filter(|&pid| pid != self_pid)
            .collect();
        if !open_pids.is_empty() {
            return base(
                AuditResult::Skipped,
                None,
                Some(format!("in use by pids: {open_pids:?}")),
            );
        }
    }

    // 4. Enforce explicit permanent-delete opt-in.
    if effective_action == ActionKind::Delete && !options.allow_permanent {
        return base(
            AuditResult::Skipped,
            None,
            Some("permanent deletion requires explicit --permanent opt-in".to_string()),
        );
    }

    // 5. Dry-run never mutates the filesystem.
    if options.dry_run {
        return base(AuditResult::Success, None, None);
    }

    // 6. Perform the action.
    match effective_action {
        ActionKind::Trash => match trasher.trash(resolved) {
            Ok(trash_path) => base(AuditResult::Success, Some(trash_path), None),
            Err(e) => base(AuditResult::Failed, None, Some(e.to_string())),
        },
        ActionKind::Delete => match deleter.delete_tree(resolved) {
            Ok(()) => base(AuditResult::Success, None, None),
            Err(e) => base(AuditResult::Failed, None, Some(e.to_string())),
        },
        ActionKind::Evict | ActionKind::ThinBinary => base(
            AuditResult::Skipped,
            None,
            Some(format!(
                "action {:?} is not supported in executor",
                effective_action
            )),
        ),
    }
}

/// Summary of restoring trashed items from a recorded session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Restored session id.
    pub session_id: String,
    /// Items moved back to their original path.
    pub restored: u64,
    /// Items skipped (e.g. target already exists, not a trashed item, dry-run record).
    pub skipped: u64,
    /// Items that failed to move back.
    pub failed: u64,
    /// Per-item details.
    pub details: Vec<RestoreEntry>,
}

/// Outcome for one item during [`restore_session`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreEntry {
    /// Original destination path.
    pub original_path: PathBuf,
    /// Source path inside Trash.
    pub trash_path: PathBuf,
    /// Outcome.
    pub result: AuditResult,
    /// Optional skip/error message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Restores all trashed items from `session` in `audit`, moving each `trash_path` back to
/// its original `path` if the destination does not already exist.
///
/// When `guard` has an active jail (`RUSTYCLEAN_JAIL`), both `trash_path` and
/// `original_path` must lie inside the jail.
pub fn restore_session(
    audit: &AuditLog,
    session: &SessionId,
    guard: &SafetyGuard,
    dry_run: bool,
) -> io::Result<RestoreReport> {
    let records = audit.session(session)?;
    let mut report = RestoreReport {
        session_id: session.to_string(),
        ..RestoreReport::default()
    };

    for rec in records {
        if rec.dry_run || rec.result != AuditResult::Success || rec.action != ActionKind::Trash {
            continue;
        }
        let Some(trash_path) = rec.trash_path else {
            report.skipped += 1;
            continue;
        };

        if let Some(jail) = guard.jail()
            && (!trash_path.starts_with(jail) || !rec.path.starts_with(jail))
        {
            report.skipped += 1;
            report.details.push(RestoreEntry {
                original_path: rec.path,
                trash_path,
                result: AuditResult::Skipped,
                message: Some(format!("path outside active jail {}", jail.display())),
            });
            continue;
        }

        if fs::symlink_metadata(&trash_path).is_err() {
            report.skipped += 1;
            report.details.push(RestoreEntry {
                original_path: rec.path,
                trash_path,
                result: AuditResult::Skipped,
                message: Some("item no longer exists in Trash".into()),
            });
            continue;
        }

        if fs::symlink_metadata(&rec.path).is_ok() {
            report.skipped += 1;
            report.details.push(RestoreEntry {
                original_path: rec.path,
                trash_path,
                result: AuditResult::Skipped,
                message: Some("destination already exists; refusing to overwrite".into()),
            });
            continue;
        }

        if dry_run {
            report.restored += 1;
            report.details.push(RestoreEntry {
                original_path: rec.path,
                trash_path,
                result: AuditResult::Success,
                message: Some("dry-run".into()),
            });
            continue;
        }

        if let Some(parent) = rec.path.parent()
            && let Err(e) = fs::create_dir_all(parent)
        {
            report.failed += 1;
            report.details.push(RestoreEntry {
                original_path: rec.path,
                trash_path,
                result: AuditResult::Failed,
                message: Some(e.to_string()),
            });
            continue;
        }

        match fs::rename(&trash_path, &rec.path) {
            Ok(()) => {
                report.restored += 1;
                report.details.push(RestoreEntry {
                    original_path: rec.path,
                    trash_path,
                    result: AuditResult::Success,
                    message: None,
                });
            }
            Err(e) => {
                report.failed += 1;
                report.details.push(RestoreEntry {
                    original_path: rec.path,
                    trash_path,
                    result: AuditResult::Failed,
                    message: Some(e.to_string()),
                });
            }
        }
    }

    Ok(report)
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;
    use crate::model::{Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, Sizes};
    use crate::plan::CleanupPlan;

    struct FakeTrasher {
        trash_dir: PathBuf,
    }

    impl Trasher for FakeTrasher {
        fn trash(&self, path: &Path) -> io::Result<PathBuf> {
            fs::create_dir_all(&self.trash_dir)?;
            let name = path
                .file_name()
                .ok_or_else(|| io::Error::other("no name"))?;
            let dst = self.trash_dir.join(name);
            fs::rename(path, &dst)?;
            Ok(dst)
        }
    }

    struct UnusedDeleter;
    impl PermanentDeleter for UnusedDeleter {
        fn delete_tree(&self, _path: &Path) -> io::Result<()> {
            Err(io::Error::other("unexpected permanent delete"))
        }
    }

    #[test]
    fn toctou_mutation_between_approval_and_execution_is_skipped() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("item.bin");
        fs::write(&target, b"original").unwrap();

        let cand = Candidate {
            id: 1,
            module: ModuleId("system".into()),
            rule_id: RuleId("sys.user_caches".into()),
            path: target.clone(),
            fingerprint: Fingerprint::capture(&target).unwrap(),
            sizes: Sizes::of(&target).unwrap(),
            risk: Risk::Safe,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "cache".into(),
            requires_closed: vec![],
            report_only: false,
        };

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("sys.user_caches".into()), vec![root]);

        let outcome = CleanupPlan::new(vec![cand], |_| true).approve(&guard, &roots);
        assert_eq!(outcome.approved.items().len(), 1);

        // Mutate the file AFTER approval but BEFORE execution!
        fs::write(&target, b"mutated after approval!").unwrap();

        let audit = AuditLog::open(jail_path.join("audit")).unwrap();
        let trasher = FakeTrasher {
            trash_dir: jail_path.join("fake_trash"),
        };
        let report = execute_plan(
            outcome.approved,
            ExecOptions {
                dry_run: false,
                allow_permanent: false,
                force_permanent: false,
            },
            &trasher,
            &UnusedDeleter,
            &NoopProcessInspector,
            Some(&audit),
            &CancellationToken::new(),
        )
        .unwrap();

        assert_eq!(report.succeeded, 0);
        assert_eq!(report.skipped, 1);
        assert!(target.exists(), "mutated file must not be trashed");
    }

    #[test]
    fn trash_and_restore_round_trip_inside_jail() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("cache_entry.dat");
        fs::write(&target, b"restorable-payload").unwrap();

        let cand = Candidate {
            id: 1,
            module: ModuleId("system".into()),
            rule_id: RuleId("sys.user_caches".into()),
            path: target.clone(),
            fingerprint: Fingerprint::capture(&target).unwrap(),
            sizes: Sizes::of(&target).unwrap(),
            risk: Risk::Safe,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "cache".into(),
            requires_closed: vec![],
            report_only: false,
        };

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("sys.user_caches".into()), vec![root]);

        let outcome = CleanupPlan::new(vec![cand], |_| true).approve(&guard, &roots);
        let session = outcome.approved.session().clone();
        let audit = AuditLog::open(jail_path.join("audit")).unwrap();
        let trasher = FakeTrasher {
            trash_dir: jail_path.join("fake_trash"),
        };

        let exec = execute_plan(
            outcome.approved,
            ExecOptions {
                dry_run: false,
                allow_permanent: false,
                force_permanent: false,
            },
            &trasher,
            &UnusedDeleter,
            &NoopProcessInspector,
            Some(&audit),
            &CancellationToken::new(),
        )
        .unwrap();
        assert_eq!(exec.succeeded, 1);
        assert!(!target.exists());

        let restored = restore_session(&audit, &session, &guard, false).unwrap();
        assert_eq!(restored.restored, 1);
        assert_eq!(restored.failed, 0);
        assert_eq!(fs::read(&target).unwrap(), b"restorable-payload");
    }

    struct RecordingDeleter;
    impl PermanentDeleter for RecordingDeleter {
        fn delete_tree(&self, path: &Path) -> io::Result<()> {
            if path.is_dir() {
                fs::remove_dir_all(path)
            } else {
                fs::remove_file(path)
            }
        }
    }

    #[test]
    fn execution_progress_and_mid_batch_cancel_preserves_completed_audit_records() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        fs::create_dir_all(&root).unwrap();

        let mut candidates = Vec::new();
        for i in 0..5u64 {
            let p = root.join(format!("item_{i}.dat"));
            fs::write(&p, vec![b'a'; 1024]).unwrap();
            candidates.push(Candidate {
                id: i + 1,
                module: ModuleId("system".into()),
                rule_id: RuleId("sys.user_caches".into()),
                path: p.clone(),
                fingerprint: Fingerprint::capture(&p).unwrap(),
                sizes: Sizes::of(&p).unwrap(),
                risk: Risk::Safe,
                confidence: Confidence::High,
                action: ActionKind::Trash,
                reason: "cache".into(),
                requires_closed: vec![],
                report_only: false,
            });
        }

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("sys.user_caches".into()), vec![root]);
        let outcome = CleanupPlan::new(candidates, |_| true).approve(&guard, &roots);
        let session = outcome.approved.session().clone();

        let audit = AuditLog::open(jail_path.join("audit")).unwrap();
        let trasher = FakeTrasher {
            trash_dir: jail_path.join("fake_trash"),
        };
        let cancel = CancellationToken::new();
        let cancel_clone = cancel.clone();
        let mut updates = Vec::new();

        let report = execute_plan_with_progress(
            outcome.approved,
            ExecOptions {
                dry_run: false,
                allow_permanent: false,
                force_permanent: false,
            },
            &trasher,
            &UnusedDeleter,
            &NoopProcessInspector,
            Some(&audit),
            &cancel,
            |prog| {
                updates.push(prog.clone());
                if prog.completed_items >= 1 {
                    cancel_clone.cancel();
                }
            },
        )
        .unwrap();

        assert!(report.cancelled);
        assert!(!updates.is_empty());
        assert!(report.succeeded >= 1 && report.succeeded < 5);
        // Completed items must be durably flushed to AuditLog even after mid-batch cancel.
        let persisted = audit.session(&session).unwrap();
        assert_eq!(persisted.len() as u64, report.succeeded);
    }

    #[test]
    fn permanent_delete_opt_in_bypasses_trash_and_records_delete_action() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        fs::create_dir_all(&root).unwrap();
        let target = root.join("perm_me.dat");
        fs::write(&target, b"gone-forever").unwrap();

        let cand = Candidate {
            id: 1,
            module: ModuleId("system".into()),
            rule_id: RuleId("sys.user_caches".into()),
            path: target.clone(),
            fingerprint: Fingerprint::capture(&target).unwrap(),
            sizes: Sizes::of(&target).unwrap(),
            risk: Risk::Safe,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "cache".into(),
            requires_closed: vec![],
            report_only: false,
        };

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("sys.user_caches".into()), vec![root]);
        let outcome = CleanupPlan::new(vec![cand], |_| true).approve(&guard, &roots);
        let session = outcome.approved.session().clone();

        let audit = AuditLog::open(jail_path.join("audit")).unwrap();
        let trasher = FakeTrasher {
            trash_dir: jail_path.join("fake_trash"),
        };

        let report = execute_plan(
            outcome.approved,
            ExecOptions {
                dry_run: false,
                allow_permanent: true,
                force_permanent: true,
            },
            &trasher,
            &RecordingDeleter,
            &NoopProcessInspector,
            Some(&audit),
            &CancellationToken::new(),
        )
        .unwrap();

        assert_eq!(report.succeeded, 1);
        assert!(!target.exists());
        assert!(!jail_path.join("fake_trash").exists(), "must bypass Trash");
        let persisted = audit.session(&session).unwrap();
        assert_eq!(persisted.len(), 1);
        assert_eq!(persisted[0].action, ActionKind::Delete);
        assert!(persisted[0].trash_path.is_none());
    }

    struct CountingProcessInspector {
        bundle_calls: std::sync::atomic::AtomicUsize,
        pid_calls: std::sync::atomic::AtomicUsize,
    }

    impl ProcessInspector for CountingProcessInspector {
        fn pids_using_path(&self, _path: &Path) -> Vec<u32> {
            self.pid_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Vec::new()
        }

        fn running_bundle_ids(&self) -> HashSet<String> {
            self.bundle_calls
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            HashSet::new()
        }
    }

    #[test]
    fn batched_audit_flush_and_hoisted_process_snapshot_200_files() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        fs::create_dir_all(&root).unwrap();

        let mut candidates = Vec::with_capacity(200);
        for i in 0..200u64 {
            let p = root.join(format!("f_{i:03}.cache"));
            fs::write(&p, vec![b'x'; 512]).unwrap();
            candidates.push(Candidate {
                id: i + 1,
                module: ModuleId("system".into()),
                rule_id: RuleId("sys.user_caches".into()),
                path: p.clone(),
                fingerprint: Fingerprint::capture(&p).unwrap(),
                sizes: Sizes::of(&p).unwrap(),
                risk: Risk::Safe,
                confidence: Confidence::High,
                action: ActionKind::Trash,
                reason: "cache".into(),
                requires_closed: vec![],
                report_only: false,
            });
        }

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("sys.user_caches".into()), vec![root]);
        let outcome = CleanupPlan::new(candidates, |_| true).approve(&guard, &roots);
        let session = outcome.approved.session().clone();

        let audit = AuditLog::open(jail_path.join("audit")).unwrap();
        let trasher = FakeTrasher {
            trash_dir: jail_path.join("fake_trash"),
        };
        let proc_insp = CountingProcessInspector {
            bundle_calls: std::sync::atomic::AtomicUsize::new(0),
            pid_calls: std::sync::atomic::AtomicUsize::new(0),
        };

        let start = Instant::now();
        let report = execute_plan_with_progress(
            outcome.approved,
            ExecOptions {
                dry_run: false,
                allow_permanent: false,
                force_permanent: false,
            },
            &trasher,
            &UnusedDeleter,
            &proc_insp,
            Some(&audit),
            &CancellationToken::new(),
            |_| {},
        )
        .unwrap();
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        eprintln!("200-file batched trash + single fsync: {elapsed_ms:.2} ms");

        assert_eq!(report.succeeded, 200);
        assert_eq!(
            proc_insp
                .bundle_calls
                .load(std::sync::atomic::Ordering::Relaxed),
            1,
            "running_bundle_ids must be hoisted once per batch"
        );
        let persisted = audit.session(&session).unwrap();
        assert_eq!(persisted.len(), 200);
    }
}
