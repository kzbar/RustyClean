//! Append-only JSONL operation audit log (`~/Library/Logs/RustyClean/audit-YYYY-MM.jsonl`).

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::model::{ActionKind, SessionId};

/// Outcome of one audited operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditResult {
    /// The action completed.
    Success,
    /// The action was skipped (guard violation, in use, changed, ...).
    Skipped,
    /// The action failed.
    Failed,
}

/// One line in the audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// When the action happened.
    pub ts: Timestamp,
    /// Session grouping (one approved plan).
    pub session_id: SessionId,
    /// Producing module.
    pub module: String,
    /// Producing rule.
    pub rule_id: String,
    /// Action performed.
    pub action: ActionKind,
    /// Original path.
    pub path: PathBuf,
    /// Where the item went in the Trash (enables restore).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trash_path: Option<PathBuf>,
    /// Apparent bytes.
    pub bytes_logical: u64,
    /// Allocated bytes.
    pub bytes_allocated: u64,
    /// `st_dev` at scan time.
    pub dev: u64,
    /// `st_ino` at scan time.
    pub ino: u64,
    /// Outcome.
    pub result: AuditResult,
    /// Error / skip reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Whether this was a simulation.
    pub dry_run: bool,
}

/// Summary of one recorded audit session (for GUI / CLI listing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSessionSummary {
    /// Session identifier.
    pub session_id: SessionId,
    /// Timestamp of the latest record in this session.
    pub latest_ts: Timestamp,
    /// Total records in this session.
    pub total_items: u64,
    /// Successful items.
    pub succeeded: u64,
    /// Items trashed with a recorded `trash_path` that can be restored.
    pub restorable: u64,
    /// Total allocated bytes across successful items.
    pub bytes_allocated: u64,
    /// `true` if all records in this session were dry-runs.
    pub dry_run: bool,
}

/// Writer/reader for monthly JSONL audit files inside one directory.
#[derive(Debug, Clone)]
pub struct AuditLog {
    dir: PathBuf,
}

impl AuditLog {
    /// Opens (creating with mode 0700 if needed) the audit directory.
    pub fn open(dir: impl Into<PathBuf>) -> io::Result<Self> {
        let dir = dir.into();
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)?;
        Ok(Self { dir })
    }

    /// Directory containing the log files.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// File that stores records whose timestamp falls in `ts`'s (UTC) month.
    pub fn file_for(&self, ts: Timestamp) -> PathBuf {
        self.dir
            .join(format!("audit-{}.jsonl", ts.strftime("%Y-%m")))
    }

    /// Appends a batch durably: one `write` + `fsync` per monthly file.
    pub fn append(&self, records: &[AuditRecord]) -> io::Result<()> {
        let mut by_file: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
        for record in records {
            let buf = by_file.entry(self.file_for(record.ts)).or_default();
            serde_json::to_writer(&mut *buf, record).map_err(io::Error::other)?;
            buf.push(b'\n');
        }
        for (path, buf) in by_file {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&path)?;
            file.write_all(&buf)?;
            file.sync_data()?;
        }
        Ok(())
    }

    /// Reads one audit file. Returns the parsed records and the number of malformed lines
    /// (e.g. a torn final line after a crash), which are skipped rather than fatal.
    pub fn read_file(path: &Path) -> io::Result<(Vec<AuditRecord>, usize)> {
        let reader = BufReader::new(fs::File::open(path)?);
        let mut records = Vec::new();
        let mut malformed = 0;
        for line in reader.lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str(&line) {
                Ok(r) => records.push(r),
                Err(_) => malformed += 1,
            }
        }
        Ok((records, malformed))
    }

    /// All records of one session across every audit file, in file order.
    pub fn session(&self, session: &SessionId) -> io::Result<Vec<AuditRecord>> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
            })
            .collect();
        files.sort();
        let mut out = Vec::new();
        for f in files {
            let (records, _) = Self::read_file(&f)?;
            out.extend(records.into_iter().filter(|r| &r.session_id == session));
        }
        Ok(out)
    }

    /// Lists all sessions across audit files, newest first.
    pub fn list_sessions(&self) -> io::Result<Vec<AuditSessionSummary>> {
        let mut files: Vec<PathBuf> = fs::read_dir(&self.dir)?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("audit-") && n.ends_with(".jsonl"))
            })
            .collect();
        files.sort();

        let mut by_session: BTreeMap<SessionId, AuditSessionSummary> = BTreeMap::new();
        for f in files {
            let (records, _) = Self::read_file(&f)?;
            for r in records {
                let entry =
                    by_session
                        .entry(r.session_id.clone())
                        .or_insert_with(|| AuditSessionSummary {
                            session_id: r.session_id.clone(),
                            latest_ts: r.ts,
                            total_items: 0,
                            succeeded: 0,
                            restorable: 0,
                            bytes_allocated: 0,
                            dry_run: true,
                        });
                if r.ts > entry.latest_ts {
                    entry.latest_ts = r.ts;
                }
                entry.total_items += 1;
                if !r.dry_run {
                    entry.dry_run = false;
                }
                if r.result == AuditResult::Success {
                    entry.succeeded += 1;
                    entry.bytes_allocated = entry.bytes_allocated.saturating_add(r.bytes_allocated);
                    if !r.dry_run && r.action == ActionKind::Trash && r.trash_path.is_some() {
                        entry.restorable += 1;
                    }
                }
            }
        }
        let mut sessions: Vec<AuditSessionSummary> = by_session.into_values().collect();
        sessions.sort_by_key(|s| std::cmp::Reverse(s.latest_ts));
        Ok(sessions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(ts: &str, session: &SessionId, path: &str) -> AuditRecord {
        AuditRecord {
            ts: ts.parse().unwrap(),
            session_id: session.clone(),
            module: "developer".into(),
            rule_id: "dev.xcode.derived_data".into(),
            action: ActionKind::Trash,
            path: path.into(),
            trash_path: Some("/Users/t/.Trash/x".into()),
            bytes_logical: 10,
            bytes_allocated: 4096,
            dev: 1,
            ino: 2,
            result: AuditResult::Success,
            error: None,
            dry_run: true,
        }
    }

    #[test]
    fn appends_and_reads_back_by_month_and_session() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path().join("logs")).unwrap();
        let s1 = SessionId::generate();
        let s2 = SessionId::generate();
        let records = vec![
            record("2026-11-30T23:59:59Z", &s1, "/a"),
            record("2026-12-01T00:00:01Z", &s1, "/b"),
            record("2026-12-02T10:00:00Z", &s2, "/c"),
        ];
        log.append(&records).unwrap();

        assert!(log.dir().join("audit-2026-11.jsonl").is_file());
        assert!(log.dir().join("audit-2026-12.jsonl").is_file());
        let got = log.session(&s1).unwrap();
        assert_eq!(got, records[..2].to_vec());
        assert_eq!(log.session(&s2).unwrap(), records[2..].to_vec());
    }

    #[test]
    fn torn_lines_are_counted_not_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path()).unwrap();
        let s = SessionId::generate();
        let r = record("2026-12-28T12:00:00Z", &s, "/a");
        log.append(std::slice::from_ref(&r)).unwrap();
        let file = log.file_for(r.ts);
        let mut f = OpenOptions::new().append(true).open(&file).unwrap();
        f.write_all(b"{\"ts\":\"2026-12-28T1").unwrap();
        let (records, malformed) = AuditLog::read_file(&file).unwrap();
        assert_eq!(records, vec![r]);
        assert_eq!(malformed, 1);
    }

    #[test]
    fn files_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog::open(dir.path().join("l")).unwrap();
        let r = record("2026-12-28T12:00:00Z", &SessionId::generate(), "/a");
        log.append(std::slice::from_ref(&r)).unwrap();
        let mode = fs::metadata(log.file_for(r.ts))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let dmode = fs::metadata(log.dir()).unwrap().permissions().mode();
        assert_eq!(dmode & 0o777, 0o700);
    }
}
