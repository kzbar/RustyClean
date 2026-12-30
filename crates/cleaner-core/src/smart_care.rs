//! Smart Care unified async orchestrator.
//!
//! Runs independent safe scan sections concurrently on a `tokio::task::JoinSet` with
//! parent/child [`CancellationToken`]s, tolerates individual section failures, preserves
//! partial results on cancellation (marking them `incomplete`), and scales down walker
//! parallelism when macOS Low Power Mode is enabled.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::model::{Candidate, Confidence, ModuleId, Risk};
use crate::plan::CleanupPlan;
use crate::rules::{CompiledRule, RuleRegistry, scan_rules};
use crate::safety::SafetyGuard;
use crate::scanner::{EventSink, ScanReport, ScanTotals};
use crate::walker::WalkConfig;

/// Maximum walker threads per section when macOS Low Power Mode is active.
pub const LOW_POWER_MAX_THREADS: usize = 2;

/// Configuration for [`SmartCare::scan`].
#[derive(Debug, Clone, Default)]
pub struct SmartCareConfig {
    /// When `true` (e.g. `NSProcessInfo.isLowPowerModeEnabled`), lower walker parallelism.
    pub low_power_mode: bool,
    /// Base walker configuration.
    pub walk_config: WalkConfig,
}

impl SmartCareConfig {
    /// Effective [`WalkConfig`] after applying low-power throttling.
    pub fn effective_walk_config(&self) -> WalkConfig {
        let mut cfg = self.walk_config.clone();
        if self.low_power_mode {
            cfg.threads = cfg.threads.clamp(1, LOW_POWER_MAX_THREADS);
        }
        cfg
    }
}

/// One section of a [`SmartCarePlan`] (e.g. System Junk, Trash, Developer Junk).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartCareSection {
    /// Stable machine identifier (`system_junk`, `trash`, `developer_junk`).
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Underlying scan report (may contain partial results if cancelled).
    pub report: ScanReport,
    /// Non-fatal error if this section failed (other sections still complete).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// `true` if this section was cancelled before completion.
    pub incomplete: bool,
}

/// Unified output of [`SmartCare::scan`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SmartCarePlan {
    /// Per-section results in deterministic display order.
    pub sections: Vec<SmartCareSection>,
    /// Combined totals across all sections.
    pub totals: ScanTotals,
    /// `true` if any section was cancelled before completion.
    pub incomplete: bool,
    /// Effective walker thread budget used for this run.
    pub walker_threads: usize,
}

impl SmartCarePlan {
    /// All candidates across every section with unique sequential IDs.
    pub fn all_candidates(&self) -> Vec<Candidate> {
        let mut out = Vec::new();
        let mut id = 1u64;
        for section in &self.sections {
            for c in &section.report.candidates {
                let mut cloned = c.clone();
                cloned.id = id;
                id += 1;
                out.push(cloned);
            }
        }
        out
    }

    /// Converts the Smart Care scan into a reviewable [`CleanupPlan`] where **only**
    /// `Risk::Safe` + `Confidence::High` + non-report-only candidates are preselected.
    pub fn to_cleanup_plan(&self) -> CleanupPlan {
        CleanupPlan::new(self.all_candidates(), is_smart_care_preselected)
    }
}

/// Smart Care preselection predicate: strictly `Safe` + `High` confidence + actionable.
pub fn is_smart_care_preselected(c: &Candidate) -> bool {
    !c.report_only && c.risk == Risk::Safe && c.confidence == Confidence::High
}

/// Specification for one concurrent Smart Care task.
struct SectionJob {
    order: usize,
    id: &'static str,
    title: &'static str,
    modules: Vec<String>,
    rule_filter: Option<String>,
    safe_only: bool,
}

/// Smart Care orchestrator.
#[derive(Debug, Clone, Copy, Default)]
pub struct SmartCare;

impl SmartCare {
    /// Runs Smart Care sections concurrently using a `tokio::task::JoinSet` and
    /// parent/child [`CancellationToken`]s.
    pub async fn scan(
        registry: Arc<RuleRegistry>,
        guard: Arc<SafetyGuard>,
        config: SmartCareConfig,
        sink: EventSink,
        cancel: CancellationToken,
    ) -> SmartCarePlan {
        let walk_cfg = config.effective_walk_config();
        let jobs = default_jobs();
        let mut set: JoinSet<(usize, SmartCareSection)> = JoinSet::new();

        for job in jobs {
            let child_cancel = cancel.child_token();
            let reg = Arc::clone(&registry);
            let g = Arc::clone(&guard);
            let cfg = walk_cfg.clone();
            let s = sink.clone();

            set.spawn_blocking(move || {
                let section = run_section(&job, &reg, &g, &cfg, &s, &child_cancel);
                (job.order, section)
            });
        }

        let mut indexed: Vec<(usize, SmartCareSection)> = Vec::new();
        while let Some(res) = set.join_next().await {
            match res {
                Ok(pair) => indexed.push(pair),
                Err(join_err) => {
                    indexed.push((
                        usize::MAX,
                        SmartCareSection {
                            id: "unknown".into(),
                            title: "Smart Care Section".into(),
                            report: ScanReport::default(),
                            error: Some(format!("section task failed: {join_err}")),
                            incomplete: true,
                        },
                    ));
                }
            }
        }

        assemble_plan(indexed, walk_cfg.threads, cancel.is_cancelled())
    }

    /// Runs custom async section tasks concurrently (used internally and in fault-injection tests).
    #[doc(hidden)]
    pub async fn run_custom_sections<F>(
        tasks: Vec<(usize, String, String, F)>,
        walker_threads: usize,
        cancel: CancellationToken,
    ) -> SmartCarePlan
    where
        F: FnOnce(CancellationToken) -> Result<ScanReport, String> + Send + 'static,
    {
        let mut set: JoinSet<(usize, SmartCareSection)> = JoinSet::new();
        for (order, id, title, f) in tasks {
            let child = cancel.child_token();
            set.spawn_blocking(move || {
                let section = match f(child.clone()) {
                    Ok(report) => {
                        let incomplete = report.cancelled || child.is_cancelled();
                        SmartCareSection {
                            id,
                            title,
                            report,
                            error: None,
                            incomplete,
                        }
                    }
                    Err(err) => SmartCareSection {
                        id,
                        title,
                        report: ScanReport::default(),
                        error: Some(err),
                        incomplete: child.is_cancelled(),
                    },
                };
                (order, section)
            });
        }

        let mut indexed = Vec::new();
        while let Some(res) = set.join_next().await {
            match res {
                Ok(pair) => indexed.push(pair),
                Err(e) => indexed.push((
                    usize::MAX,
                    SmartCareSection {
                        id: "failed".into(),
                        title: "Failed Section".into(),
                        report: ScanReport::default(),
                        error: Some(e.to_string()),
                        incomplete: true,
                    },
                )),
            }
        }
        assemble_plan(indexed, walker_threads, cancel.is_cancelled())
    }
}

fn default_jobs() -> Vec<SectionJob> {
    vec![
        SectionJob {
            order: 0,
            id: "system_junk",
            title: "System Junk",
            modules: vec!["system".into()],
            rule_filter: None,
            safe_only: true,
        },
        SectionJob {
            order: 1,
            id: "trash",
            title: "Trash Bins",
            modules: vec!["system".into()],
            rule_filter: Some("sys.trash".into()),
            safe_only: false,
        },
        SectionJob {
            order: 2,
            id: "developer_junk",
            title: "Developer Caches",
            modules: vec!["developer".into()],
            rule_filter: None,
            safe_only: true,
        },
    ]
}

fn run_section(
    job: &SectionJob,
    registry: &RuleRegistry,
    guard: &SafetyGuard,
    walk_cfg: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> SmartCareSection {
    let mut report = scan_rules(
        registry,
        &job.modules,
        job.rule_filter.as_deref(),
        guard,
        walk_cfg,
        sink,
        cancel,
    );

    if job.safe_only {
        // Keep only Safe rules for Smart Care's System/Developer sections.
        let safe_rules: std::collections::HashSet<&str> = registry
            .rules()
            .iter()
            .filter(|r: &&CompiledRule| r.spec.risk == Risk::Safe && r.spec.id != "sys.trash")
            .map(|r| r.spec.id.as_str())
            .collect();
        let filtered: Vec<Candidate> = report
            .candidates
            .into_iter()
            .filter(|c| safe_rules.contains(c.rule_id.0.as_str()))
            .collect();
        let mut rebuilt = ScanReport {
            modules: vec![ModuleId(job.id.into())],
            skipped: report.skipped,
            cancelled: report.cancelled,
            ..ScanReport::default()
        };
        rebuilt.totals.skipped_by_reason = report.totals.skipped_by_reason;
        rebuilt.totals.skipped_total = report.totals.skipped_total;
        rebuilt.totals.tcc_denied = report.totals.tcc_denied;
        for c in filtered {
            rebuilt.push_candidate(c);
        }
        report = rebuilt;
    }

    let incomplete = report.cancelled || cancel.is_cancelled();
    SmartCareSection {
        id: job.id.into(),
        title: job.title.into(),
        report,
        error: None,
        incomplete,
    }
}

fn assemble_plan(
    mut indexed: Vec<(usize, SmartCareSection)>,
    walker_threads: usize,
    parent_cancelled: bool,
) -> SmartCarePlan {
    indexed.sort_by_key(|(order, _)| *order);
    let mut totals = ScanTotals::default();
    let mut incomplete = parent_cancelled;
    let mut sections = Vec::with_capacity(indexed.len());
    for (_, section) in indexed {
        totals.merge(&section.report.totals);
        if section.incomplete {
            incomplete = true;
        }
        sections.push(section);
    }
    SmartCarePlan {
        sections,
        totals,
        incomplete,
        walker_threads,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use super::*;
    use crate::env::{Arch, EnvResolver, HostInfo, RealFs};

    fn fake_host(home: &Path) -> HostInfo {
        HostInfo {
            home: home.to_path_buf(),
            uid: 501,
            user: "tester".into(),
            tmpdir: home.join("tmp"),
            native_arch: Arch::X86_64,
            env: BTreeMap::new(),
        }
    }

    #[tokio::test]
    async fn parallel_scan_discovers_sections_and_preselects_only_safe_high() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");

        // Create Safe system cache, Review trash item, and Safe developer DerivedData.
        let sys_cache = home.join("Library/Caches/com.example.cache");
        let trash_item = home.join(".Trash/old.zip");
        let derived = home.join("Library/Developer/Xcode/DerivedData/App-123");
        fs::create_dir_all(&sys_cache).unwrap();
        fs::create_dir_all(trash_item.parent().unwrap()).unwrap();
        fs::create_dir_all(&derived).unwrap();
        fs::write(sys_cache.join("a.bin"), vec![1u8; 4096]).unwrap();
        fs::write(&trash_item, vec![2u8; 8192]).unwrap();
        fs::write(derived.join("b.o"), vec![3u8; 4096]).unwrap();

        let resolver = EnvResolver::new(&fake_host(&home), &RealFs);
        let registry =
            Arc::new(RuleRegistry::load_default_for_os(&resolver, None, "macos").unwrap());
        let guard = Arc::new(
            SafetyGuard::builder(&home)
                .jail(&jail_path)
                .build()
                .unwrap(),
        );

        let plan = SmartCare::scan(
            registry,
            guard,
            SmartCareConfig::default(),
            EventSink::noop(),
            CancellationToken::new(),
        )
        .await;

        assert!(!plan.incomplete);
        assert_eq!(plan.sections.len(), 3);
        assert_eq!(plan.sections[0].id, "system_junk");
        assert_eq!(plan.sections[1].id, "trash");
        assert_eq!(plan.sections[2].id, "developer_junk");
        assert_eq!(plan.totals.candidates, 3);

        // Preselection: sys_cache (Safe) + derived (Safe) selected; trash_item (Review) NOT preselected!
        let cleanup = plan.to_cleanup_plan();
        let selected_count = cleanup.items().iter().filter(|(_, sel)| *sel).count();
        assert_eq!(selected_count, 2);
        assert!(
            cleanup
                .items()
                .iter()
                .filter(|(_, sel)| *sel)
                .all(|(c, _)| c.risk == Risk::Safe && c.confidence == Confidence::High)
        );
    }

    type TestSectionFn = Box<dyn FnOnce(CancellationToken) -> Result<ScanReport, String> + Send>;

    #[tokio::test]
    async fn partial_failure_preserves_other_sections() {
        let cancel = CancellationToken::new();
        let tasks: Vec<(usize, String, String, TestSectionFn)> = vec![
            (
                0,
                "ok_section".into(),
                "OK".into(),
                Box::new(|_| Ok(ScanReport::default())),
            ),
            (
                1,
                "bad_section".into(),
                "Broken".into(),
                Box::new(|_| Err("simulated module error".into())),
            ),
        ];

        let plan = SmartCare::run_custom_sections(tasks, 4, cancel).await;
        assert_eq!(plan.sections.len(), 2);
        assert!(plan.sections[0].error.is_none());
        assert_eq!(
            plan.sections[1].error.as_deref(),
            Some("simulated module error")
        );
        assert!(!plan.incomplete);
    }

    #[tokio::test]
    async fn cancellation_preserves_partial_results_and_marks_incomplete() {
        let cancel = CancellationToken::new();
        let cancel_trigger = cancel.clone();

        let tasks: Vec<(usize, String, String, TestSectionFn)> = vec![
            (
                0,
                "fast".into(),
                "Fast".into(),
                Box::new(move |_| {
                    let mut r = ScanReport::default();
                    r.totals.candidates = 1;
                    cancel_trigger.cancel();
                    Ok(r)
                }),
            ),
            (
                1,
                "slow".into(),
                "Slow".into(),
                Box::new(|child| {
                    for _ in 0..50 {
                        if child.is_cancelled() {
                            return Ok(ScanReport {
                                cancelled: true,
                                ..ScanReport::default()
                            });
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Ok(ScanReport::default())
                }),
            ),
        ];

        let plan = SmartCare::run_custom_sections(tasks, 4, cancel).await;
        assert!(plan.incomplete);
        assert_eq!(plan.sections[0].report.totals.candidates, 1);
        assert!(plan.sections[1].incomplete);
    }

    #[test]
    fn low_power_mode_caps_walker_threads() {
        let cfg = SmartCareConfig {
            low_power_mode: true,
            walk_config: WalkConfig {
                threads: 8,
                ..WalkConfig::default()
            },
        };
        assert_eq!(cfg.effective_walk_config().threads, LOW_POWER_MAX_THREADS);
    }
}
