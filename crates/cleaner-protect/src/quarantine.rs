//! Safe, reversible quarantine storage (`0700` directory) with `SafetyGuard` enforcement
//! and `AuditLog` traceability. Never auto-quarantines without an `ApprovedPlan`.

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use cleaner_core::audit::{AuditLog, AuditRecord, AuditResult};
use cleaner_core::model::{ActionKind, SessionId};
use cleaner_core::plan::ApprovedPlan;
use cleaner_core::safety::SafetyGuard;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::yara_scan::ProtectError;

/// One quarantined file recorded in a session manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineItem {
    /// Original path before quarantine.
    pub original_path: PathBuf,
    /// Stored path inside the `0700` quarantine directory.
    pub quarantined_path: PathBuf,
    /// Size in bytes at quarantine time.
    pub size_bytes: u64,
    /// Reason the item was quarantined (e.g. YARA rule or audit finding).
    pub reason: String,
    /// ISO-8601 timestamp when quarantined.
    pub quarantined_at: String,
}

/// A quarantine session manifest written alongside quarantined files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineSession {
    /// Unique session ID (matches AuditLog session ID when provided).
    pub session_id: String,
    /// ISO-8601 creation timestamp.
    pub created_at: String,
    /// Quarantined items in this session.
    pub items: Vec<QuarantineItem>,
}

/// Summary of a quarantine restore operation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreSummary {
    /// Session ID restored.
    pub session_id: String,
    /// Number of items restored back to their original paths.
    pub restored: usize,
    /// Errors encountered (e.g. destination already exists).
    pub errors: Vec<String>,
}

/// Ensures `quarantine_dir` exists with strict `0700` permissions (on Unix).
pub fn ensure_quarantine_dir(quarantine_dir: &Path) -> Result<(), ProtectError> {
    fs::create_dir_all(quarantine_dir)?;
    #[cfg(unix)]
    fs::set_permissions(quarantine_dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Moves every item in an already-approved [`ApprovedPlan`] into a `0700` quarantine session
/// directory, writing a manifest and appending an [`AuditEntry`] to `audit` if provided.
pub fn quarantine_approved(
    approved: ApprovedPlan,
    quarantine_dir: &Path,
    audit: Option<&AuditLog>,
) -> Result<QuarantineSession, ProtectError> {
    ensure_quarantine_dir(quarantine_dir)?;
    let now = Timestamp::now();
    let now_str = now.to_string();
    let session_id = approved.session().0.clone();
    let session_dir = quarantine_dir.join(&session_id);
    fs::create_dir_all(&session_dir)?;
    #[cfg(unix)]
    fs::set_permissions(&session_dir, fs::Permissions::from_mode(0o700))?;

    let mut items = Vec::new();
    let mut audit_records = Vec::new();
    for (idx, item) in approved.items().iter().enumerate() {
        item.recheck()
            .map_err(|e| ProtectError::Safety(format!("TOCTOU check failed: {e}")))?;
        let src = item.guarded().resolved();
        let file_name = src
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "item".to_string());
        let dest = session_dir.join(format!("{idx:03}_{file_name}"));

        // Move atomically via rename (or copy+remove across filesystems).
        if fs::rename(src, &dest).is_err() {
            fs::copy(src, &dest)?;
            fs::remove_file(src)?;
        }
        // Strip execute bits on Unix so a quarantined binary/script cannot accidentally execute.
        #[cfg(unix)]
        if let Ok(meta) = fs::symlink_metadata(&dest)
            && meta.is_file()
        {
            let _ = fs::set_permissions(&dest, fs::Permissions::from_mode(0o600));
        }

        let q_item = QuarantineItem {
            original_path: src.to_path_buf(),
            quarantined_path: dest.clone(),
            size_bytes: item.candidate().sizes.allocated,
            reason: item.candidate().reason.clone(),
            quarantined_at: now_str.clone(),
        };
        audit_records.push(AuditRecord {
            ts: Timestamp::now(),
            session_id: SessionId(session_id.clone()),
            module: item.candidate().module.0.clone(),
            rule_id: item.candidate().rule_id.0.clone(),
            action: ActionKind::Trash,
            path: src.to_path_buf(),
            trash_path: Some(dest),
            bytes_logical: item.candidate().sizes.logical,
            bytes_allocated: item.candidate().sizes.allocated,
            dev: item.candidate().fingerprint.dev,
            ino: item.candidate().fingerprint.ino,
            result: AuditResult::Success,
            error: None,
            dry_run: false,
        });
        items.push(q_item);
    }

    if let Some(log) = audit
        && !audit_records.is_empty()
    {
        let _ = log.append(&audit_records);
    }

    let session = QuarantineSession {
        session_id: session_id.clone(),
        created_at: now_str,
        items,
    };
    let manifest_path = quarantine_dir.join(format!("{session_id}.json"));
    let json = serde_json::to_string_pretty(&session)
        .map_err(|e| ProtectError::Safety(format!("serialize manifest: {e}")))?;
    fs::write(&manifest_path, json)?;
    #[cfg(unix)]
    fs::set_permissions(&manifest_path, fs::Permissions::from_mode(0o600))?;

    Ok(session)
}

/// Lists all quarantine sessions currently stored in `quarantine_dir`.
pub fn list_quarantined(quarantine_dir: &Path) -> Result<Vec<QuarantineSession>, ProtectError> {
    if !quarantine_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut sessions = Vec::new();
    for entry in fs::read_dir(quarantine_dir)?.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) == Some("json")
            && let Ok(raw) = fs::read_to_string(&p)
            && let Ok(sess) = serde_json::from_str::<QuarantineSession>(&raw)
        {
            sessions.push(sess);
        }
    }
    sessions.sort_by(|a, b| b.created_at.cmp(&a.created_at));
    Ok(sessions)
}

/// Restores all items from quarantine session `session_id` back to their original paths.
///
/// Validates that the restore destination passes `guard` jail boundaries (when jailed) and
/// refuses to overwrite an already-existing file at the original path.
pub fn restore_quarantine_session(
    quarantine_dir: &Path,
    session_id: &str,
    guard: &SafetyGuard,
    audit: Option<&AuditLog>,
) -> Result<RestoreSummary, ProtectError> {
    let manifest_path = quarantine_dir.join(format!("{session_id}.json"));
    if !manifest_path.is_file() {
        return Err(ProtectError::Safety(format!(
            "quarantine session '{session_id}' not found"
        )));
    }
    let raw = fs::read_to_string(&manifest_path)?;
    let session: QuarantineSession = serde_json::from_str(&raw)
        .map_err(|e| ProtectError::Safety(format!("invalid quarantine manifest: {e}")))?;

    let mut summary = RestoreSummary {
        session_id: session_id.to_string(),
        restored: 0,
        errors: Vec::new(),
    };

    for item in &session.items {
        if let Some(jail) = guard.jail()
            && !item.original_path.starts_with(jail)
        {
            summary.errors.push(format!(
                "{}: outside active RUSTYCLEAN_JAIL",
                item.original_path.display()
            ));
            continue;
        }
        if item.original_path.exists() {
            summary.errors.push(format!(
                "{}: destination already exists; refusing to overwrite",
                item.original_path.display()
            ));
            continue;
        }
        if let Some(parent) = item.original_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let move_res = fs::rename(&item.quarantined_path, &item.original_path).or_else(|_| {
            fs::copy(&item.quarantined_path, &item.original_path)?;
            fs::remove_file(&item.quarantined_path)
        });
        match move_res {
            Ok(()) => {
                summary.restored += 1;
                if let Some(log) = audit {
                    let _ = log.append(&[AuditRecord {
                        ts: Timestamp::now(),
                        session_id: SessionId(session_id.to_string()),
                        module: "protect.quarantine".into(),
                        rule_id: "protect.restore".into(),
                        action: ActionKind::Trash,
                        path: item.original_path.clone(),
                        trash_path: Some(item.quarantined_path.clone()),
                        bytes_logical: item.size_bytes,
                        bytes_allocated: item.size_bytes,
                        dev: 0,
                        ino: 0,
                        result: AuditResult::Success,
                        error: Some(format!("restored from quarantine session {session_id}")),
                        dry_run: false,
                    }]);
                }
            }
            Err(e) => summary
                .errors
                .push(format!("{}: {e}", item.original_path.display())),
        }
    }

    if summary.errors.is_empty() {
        let _ = fs::remove_file(&manifest_path);
        let _ = fs::remove_dir_all(quarantine_dir.join(session_id));
    }

    Ok(summary)
}
