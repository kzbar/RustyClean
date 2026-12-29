//! Plan type-state: a [`CleanupPlan`] can only become an [`ApprovedPlan`] through the
//! [`SafetyGuard`]. Executors (Phase 1) accept nothing else.

use std::path::PathBuf;

use crate::model::{Candidate, Fingerprint, RuleId, SessionId};
use crate::safety::{GuardedPath, SafetyGuard, Violation};

/// Maps a rule to the roots it is allowed to act within.
pub trait RuleRoots {
    /// Allow-listed roots for `rule`, or `None` if the rule is unknown.
    fn allow_roots(&self, rule: &RuleId) -> Option<&[PathBuf]>;
}

impl RuleRoots for std::collections::HashMap<RuleId, Vec<PathBuf>> {
    fn allow_roots(&self, rule: &RuleId) -> Option<&[PathBuf]> {
        self.get(rule).map(Vec::as_slice)
    }
}

/// A user-reviewable list of candidates with selection state.
#[derive(Debug, Clone, Default)]
pub struct CleanupPlan {
    items: Vec<(Candidate, bool)>,
}

impl CleanupPlan {
    /// Creates a plan; candidates start selected according to `preselect`.
    /// Report-only candidates are never pre-selected.
    pub fn new(candidates: Vec<Candidate>, preselect: impl Fn(&Candidate) -> bool) -> Self {
        let items = candidates
            .into_iter()
            .map(|c| {
                let selected = !c.report_only && preselect(&c);
                (c, selected)
            })
            .collect();
        Self { items }
    }

    /// Toggles selection of the candidate with `id`. Returns `false` if not found.
    pub fn set_selected(&mut self, id: u64, selected: bool) -> bool {
        match self.items.iter_mut().find(|(c, _)| c.id == id) {
            Some(item) => {
                item.1 = selected;
                true
            }
            None => false,
        }
    }

    /// All candidates with their selection state.
    pub fn items(&self) -> &[(Candidate, bool)] {
        &self.items
    }

    /// Runs every selected candidate through the guard and fingerprint check.
    pub fn approve(self, guard: &SafetyGuard, roots: &dyn RuleRoots) -> ApprovalOutcome {
        let mut approved = Vec::new();
        let mut rejected = Vec::new();
        for (candidate, selected) in self.items {
            if !selected {
                continue;
            }
            match authorize(&candidate, guard, roots) {
                Ok(guarded) => approved.push(ApprovedItem { candidate, guarded }),
                Err(violation) => rejected.push(Rejection {
                    candidate,
                    violation,
                }),
            }
        }
        ApprovalOutcome {
            approved: ApprovedPlan {
                session: SessionId::generate(),
                items: approved,
            },
            rejected,
        }
    }
}

fn authorize(
    candidate: &Candidate,
    guard: &SafetyGuard,
    roots: &dyn RuleRoots,
) -> Result<GuardedPath, Violation> {
    if candidate.report_only {
        return Err(Violation::ReportOnly {
            path: candidate.path.clone(),
        });
    }
    let allow = roots
        .allow_roots(&candidate.rule_id)
        .filter(|r| !r.is_empty())
        .ok_or_else(|| Violation::NoAllowRoots {
            rule: candidate.rule_id.to_string(),
        })?;
    let guarded = guard.check(&candidate.path, candidate.action, allow)?;
    verify_fingerprint(&candidate.fingerprint, &guarded)?;
    Ok(guarded)
}

fn verify_fingerprint(expected: &Fingerprint, guarded: &GuardedPath) -> Result<(), Violation> {
    let path = guarded.resolved().to_path_buf();
    match Fingerprint::capture(&path) {
        Ok(current) if expected.matches(&current) => Ok(()),
        Ok(_) => Err(Violation::Changed { path }),
        Err(_) => Err(Violation::NotFound { path }),
    }
}

/// One authorized item.
#[derive(Debug, Clone)]
pub struct ApprovedItem {
    candidate: Candidate,
    guarded: GuardedPath,
}

impl ApprovedItem {
    /// The original candidate.
    pub fn candidate(&self) -> &Candidate {
        &self.candidate
    }

    /// The guard authorization.
    pub fn guarded(&self) -> &GuardedPath {
        &self.guarded
    }

    /// Re-verifies the scan-time fingerprint immediately before acting (TOCTOU).
    pub fn recheck(&self) -> Result<(), Violation> {
        verify_fingerprint(&self.candidate.fingerprint, &self.guarded)
    }
}

/// A plan in which every item passed the guard. Has no public constructor.
#[derive(Debug, Clone)]
pub struct ApprovedPlan {
    session: SessionId,
    items: Vec<ApprovedItem>,
}

impl ApprovedPlan {
    /// Session identifier used for audit records and restore.
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// Authorized items.
    pub fn items(&self) -> &[ApprovedItem] {
        &self.items
    }
}

/// A candidate refused by the guard.
#[derive(Debug, Clone)]
pub struct Rejection {
    /// The refused candidate.
    pub candidate: Candidate,
    /// Why.
    pub violation: Violation,
}

/// Result of [`CleanupPlan::approve`].
#[derive(Debug, Clone)]
pub struct ApprovalOutcome {
    /// Items that may be executed.
    pub approved: ApprovedPlan,
    /// Items that were refused.
    pub rejected: Vec<Rejection>,
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use super::*;
    use crate::model::{ActionKind, Confidence, ModuleId, Risk, Sizes};

    fn candidate(id: u64, rule: &str, path: &Path) -> Candidate {
        Candidate {
            id,
            module: ModuleId("test".into()),
            rule_id: RuleId(rule.into()),
            path: path.to_path_buf(),
            fingerprint: Fingerprint::capture(path).unwrap_or(Fingerprint {
                dev: 0,
                ino: 0,
                size: 0,
                mtime_ns: 0,
                ctime_ns: 0,
                is_dir: false,
            }),
            sizes: Sizes::of(path).unwrap_or_default(),
            risk: Risk::Safe,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "test".into(),
            requires_closed: Vec::new(),
            report_only: false,
        }
    }

    #[test]
    fn approval_filters_unselected_unknown_changed_and_outside() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = std::fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let root = home.join("Library/Caches");
        std::fs::create_dir_all(&root).unwrap();
        let ok = root.join("ok.bin");
        let changed = root.join("changed.bin");
        let unselected = root.join("unselected.bin");
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        let other = home.join("Documents/other.bin");
        for p in [&ok, &changed, &unselected, &other] {
            std::fs::write(p, b"1").unwrap();
        }

        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let mut roots = HashMap::new();
        roots.insert(RuleId("r".into()), vec![root.clone()]);

        let mut plan = CleanupPlan::new(
            vec![
                candidate(1, "r", &ok),
                candidate(2, "r", &changed),
                candidate(3, "r", &unselected),
                candidate(4, "unknown", &ok),
                candidate(5, "r", &other),
            ],
            |_| true,
        );
        assert!(plan.set_selected(3, false));
        std::fs::write(&changed, b"modified after scan").unwrap();

        let outcome = plan.approve(&guard, &roots);
        let approved: Vec<u64> = outcome
            .approved
            .items()
            .iter()
            .map(|i| i.candidate().id)
            .collect();
        assert_eq!(approved, vec![1]);
        let rejected: Vec<(u64, &Violation)> = outcome
            .rejected
            .iter()
            .map(|r| (r.candidate.id, &r.violation))
            .collect();
        assert!(matches!(rejected[0], (2, Violation::Changed { .. })));
        assert!(matches!(rejected[1], (4, Violation::NoAllowRoots { .. })));
        assert!(matches!(rejected[2], (5, Violation::NotInAllowList { .. })));

        // TOCTOU: modification after approval is caught by recheck.
        let item = &outcome.approved.items()[0];
        assert!(item.recheck().is_ok());
        std::fs::write(&ok, b"changed again").unwrap();
        assert!(matches!(item.recheck(), Err(Violation::Changed { .. })));
    }
}
