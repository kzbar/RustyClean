//! Declarative TOML cleanup rule engine, embedded rule packs, and `CACHEDIR.TAG` detection.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use globset::{Glob, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use crate::env::EnvResolver;
use crate::fs_meta;
use crate::model::{ActionKind, Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, Sizes};
use crate::path::PathKey;
use crate::plan::RuleRoots;
use crate::safety::SafetyGuard;
use crate::scanner::{EventSink, ScanEvent, ScanReport, SkipEntry, SkipReason};
use crate::walker::{WalkConfig, build_walker_pool, classify_io_error, dir_usage, walk_dir};

/// Embedded System cleanup rule pack.
pub const BUILTIN_SYSTEM_TOML: &str = include_str!("../../../rules/system.toml");

/// Embedded Developer cleanup rule pack.
pub const BUILTIN_DEVELOPER_TOML: &str = include_str!("../../../rules/developer.toml");

/// Standard Cache Directory Tagging Specification signature (43 bytes).
pub const CACHEDIR_TAG_SIGNATURE: &[u8] = b"Signature: 8a477f597d28d172789f06886806bc55";

/// How a rule selects candidates inside its resolved `roots`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchMode {
    /// Direct children of each root directory.
    Children,
    /// Direct children matching any pattern in `globs`.
    Glob,
    /// Subdirectories containing a valid `CACHEDIR.TAG` file (optionally requiring a
    /// `sibling_file` in the parent directory, e.g. `Cargo.toml`).
    CachedirTag,
}

fn default_true() -> bool {
    true
}

/// One declarative cleanup rule as authored in TOML.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    /// Unique rule identifier (e.g. `dev.xcode.derived_data`).
    pub id: String,
    /// Owning module (e.g. `system`, `developer`).
    pub module: String,
    /// Human-readable description.
    #[serde(default)]
    pub description: String,
    /// Path templates (may contain `${HOME}`, `${BREW_CACHE}`, ...).
    pub roots: Vec<String>,
    /// Matching strategy.
    #[serde(rename = "match")]
    pub match_mode: MatchMode,
    /// Glob patterns (used when `match_mode == MatchMode::Glob`).
    #[serde(default)]
    pub globs: Vec<String>,
    /// Optional sibling filename required in the parent of a `CACHEDIR.TAG` dir (e.g. `Cargo.toml`).
    #[serde(default)]
    pub sibling_file: Option<String>,
    /// Minimum age in days (based on `mtime`) before an item qualifies.
    #[serde(default)]
    pub min_age_days: u64,
    /// Optional maximum traversal depth (for `cachedir_tag` scans).
    #[serde(default)]
    pub max_depth: Option<usize>,
    /// Risk rating.
    pub risk: Risk,
    /// Default action.
    pub action: ActionKind,
    /// Bundle IDs of apps that should be closed before cleaning.
    #[serde(default)]
    pub requires_closed: Vec<String>,
    /// If `true`, items are surfaced for inspection only and can never be deleted.
    #[serde(default)]
    pub report_only: bool,
    /// Set to `false` in a user override file to disable a built-in rule.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Optional list of target operating systems (e.g. `["macos"]`, `["windows"]`).
    /// Empty means cross-platform (matches every OS).
    #[serde(default)]
    pub os: Vec<String>,
}

impl RuleSpec {
    /// Returns `true` if this rule applies to `target_os` (or is cross-platform when `os` is empty).
    pub fn matches_os(&self, target_os: &str) -> bool {
        self.os.is_empty()
            || self
                .os
                .iter()
                .any(|allowed| allowed.eq_ignore_ascii_case(target_os))
    }

    /// Returns `true` if this rule applies to the current host OS (`std::env::consts::OS`).
    pub fn matches_current_os(&self) -> bool {
        self.matches_os(std::env::consts::OS)
    }
}

/// Deserialization container for a TOML rule pack (`[[rule]]`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RulePack {
    /// Rules defined in the pack.
    #[serde(default, rename = "rule")]
    pub rules: Vec<RuleSpec>,
}

/// Errors loading or compiling rule packs.
#[derive(Debug, thiserror::Error)]
pub enum RuleError {
    /// TOML syntax or schema error.
    #[error("failed to parse rule pack {source_name}: {error}")]
    Parse {
        /// Pack name or path.
        source_name: String,
        /// Underlying TOML error.
        error: toml::de::Error,
    },
    /// Invalid glob pattern in a rule.
    #[error("invalid glob in rule {rule}: {error}")]
    Glob {
        /// Rule id.
        rule: String,
        /// Underlying globset error.
        error: globset::Error,
    },
    /// I/O error reading a user rule file.
    #[error("failed to read user rule pack {path:?}: {error}")]
    Io {
        /// File path.
        path: PathBuf,
        /// Underlying I/O error.
        error: io::Error,
    },
}

/// A compiled rule with its allow-listed roots already expanded for the current host.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    /// Original specification.
    pub spec: RuleSpec,
    /// Expanded, normalized allow-listed roots for this machine.
    pub resolved_roots: Vec<PathBuf>,
    /// Compiled glob matcher (when `match_mode == MatchMode::Glob`).
    globset: Option<GlobSet>,
}

impl CompiledRule {
    /// Rule identifier.
    pub fn id(&self) -> RuleId {
        RuleId(self.spec.id.clone())
    }

    /// Module identifier.
    pub fn module(&self) -> ModuleId {
        ModuleId(self.spec.module.clone())
    }
}

/// Registry of all active compiled rules, implementing [`RuleRoots`] for [`crate::plan::CleanupPlan::approve`].
#[derive(Debug, Clone, Default)]
pub struct RuleRegistry {
    rules: Vec<CompiledRule>,
    roots_index: HashMap<RuleId, Vec<PathBuf>>,
}

impl RuleRegistry {
    /// Parses a TOML string into a [`RulePack`].
    pub fn parse_pack(source_name: &str, toml_str: &str) -> Result<RulePack, RuleError> {
        toml::from_str(toml_str).map_err(|error| RuleError::Parse {
            source_name: source_name.to_string(),
            error,
        })
    }

    /// Loads the built-in System and Developer packs for the current OS, then overlays any
    /// `*.toml` files in `user_rules_dir` (if the directory exists).
    pub fn load_default(
        resolver: &EnvResolver,
        user_rules_dir: Option<&Path>,
    ) -> Result<Self, RuleError> {
        Self::load_default_for_os(resolver, user_rules_dir, std::env::consts::OS)
    }

    /// Loads the built-in System and Developer packs filtered for `target_os`, then overlays
    /// any `*.toml` files in `user_rules_dir` (if the directory exists).
    pub fn load_default_for_os(
        resolver: &EnvResolver,
        user_rules_dir: Option<&Path>,
        target_os: &str,
    ) -> Result<Self, RuleError> {
        let mut specs: BTreeMap<String, RuleSpec> = BTreeMap::new();
        for (name, src) in [
            ("builtin:system.toml", BUILTIN_SYSTEM_TOML),
            ("builtin:developer.toml", BUILTIN_DEVELOPER_TOML),
        ] {
            for rule in Self::parse_pack(name, src)?.rules {
                specs.insert(rule.id.clone(), rule);
            }
        }
        if let Some(dir) = user_rules_dir
            && dir.is_dir()
        {
            let mut files: Vec<PathBuf> = fs::read_dir(dir)
                .map_err(|error| RuleError::Io {
                    path: dir.to_path_buf(),
                    error,
                })?
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("toml"))
                .collect();
            files.sort();
            for file in files {
                let text = fs::read_to_string(&file).map_err(|error| RuleError::Io {
                    path: file.clone(),
                    error,
                })?;
                let pack = Self::parse_pack(&file.display().to_string(), &text)?;
                for rule in pack.rules {
                    specs.insert(rule.id.clone(), rule);
                }
            }
        }
        Self::compile_for_os(specs.into_values().collect(), resolver, target_os)
    }

    /// Compiles a list of rule specs against `resolver` for the current OS. Disabled rules
    /// and rules targeting other operating systems are dropped; unresolved tokens (e.g.
    /// `${BREW_PREFIX}` when Homebrew is absent) silently omit that root rather than failing
    /// the whole registry.
    pub fn compile(specs: Vec<RuleSpec>, resolver: &EnvResolver) -> Result<Self, RuleError> {
        Self::compile_for_os(specs, resolver, std::env::consts::OS)
    }

    /// Compiles a list of rule specs against `resolver`, keeping only enabled rules matching
    /// `target_os` (or rules with an empty `os` list).
    pub fn compile_for_os(
        specs: Vec<RuleSpec>,
        resolver: &EnvResolver,
        target_os: &str,
    ) -> Result<Self, RuleError> {
        let mut rules = Vec::new();
        let mut roots_index = HashMap::new();
        for spec in specs {
            if !spec.enabled || !spec.matches_os(target_os) {
                continue;
            }
            let mut seen_roots = std::collections::HashSet::new();
            let resolved_roots: Vec<PathBuf> = spec
                .roots
                .iter()
                .filter_map(|tpl| resolver.expand(tpl).ok())
                .filter(|p| PathKey::new(p).is_ok_and(|k| seen_roots.insert(k)))
                .collect();
            let globset = if spec.match_mode == MatchMode::Glob {
                let mut builder = GlobSetBuilder::new();
                for pat in &spec.globs {
                    let g = Glob::new(pat).map_err(|error| RuleError::Glob {
                        rule: spec.id.clone(),
                        error,
                    })?;
                    builder.add(g);
                }
                Some(builder.build().map_err(|error| RuleError::Glob {
                    rule: spec.id.clone(),
                    error,
                })?)
            } else {
                None
            };
            let id = RuleId(spec.id.clone());
            roots_index.insert(id, resolved_roots.clone());
            rules.push(CompiledRule {
                spec,
                resolved_roots,
                globset,
            });
        }
        Ok(Self { rules, roots_index })
    }

    /// All compiled (enabled) rules.
    pub fn rules(&self) -> &[CompiledRule] {
        &self.rules
    }

    /// Rules belonging to any of `modules`, optionally restricted to `rule_filter`.
    pub fn select(&self, modules: &[String], rule_filter: Option<&str>) -> Vec<&CompiledRule> {
        self.rules
            .iter()
            .filter(|r| modules.is_empty() || modules.iter().any(|m| m == &r.spec.module))
            .filter(|r| rule_filter.is_none_or(|id| r.spec.id == id))
            .collect()
    }
}

impl RuleRoots for RuleRegistry {
    fn allow_roots(&self, rule: &RuleId) -> Option<&[PathBuf]> {
        self.roots_index.get(rule).map(Vec::as_slice)
    }
}

/// Checks whether `dir` contains a valid `CACHEDIR.TAG` file per the Cache Directory Tagging
/// Specification (`Signature: 8a477f597d28d172789f06886806bc55`).
pub fn is_cachedir_tag_dir(dir: &Path) -> bool {
    let tag_path = dir.join("CACHEDIR.TAG");
    let Ok(meta) = fs::symlink_metadata(&tag_path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let Ok(mut file) = File::open(&tag_path) else {
        return false;
    };
    let mut buf = [0u8; 43];
    if file.read_exact(&mut buf).is_err() {
        return false;
    }
    buf == CACHEDIR_TAG_SIGNATURE
}

/// Scans all selected rules in `registry`, filtering through `guard`'s deny-list and
/// producing a [`ScanReport`]. Completely read-only.
pub fn scan_rules(
    registry: &RuleRegistry,
    modules: &[String],
    rule_filter: Option<&str>,
    guard: &SafetyGuard,
    walk_config: &WalkConfig,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> ScanReport {
    let selected = registry.select(modules, rule_filter);
    let mut report = ScanReport {
        modules: modules.iter().cloned().map(ModuleId).collect(),
        ..ScanReport::default()
    };

    let pool = build_walker_pool(walk_config.threads).ok();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut next_id: u64 = 1;

    for m in &report.modules {
        sink.emit(ScanEvent::Started { module: m.clone() });
    }

    for rule in selected {
        if cancel.is_cancelled() {
            report.cancelled = true;
            break;
        }
        scan_one_rule(
            rule,
            guard,
            walk_config,
            pool.as_ref(),
            now_secs,
            &mut next_id,
            &mut report,
            sink,
            cancel,
        );
    }

    for m in &report.modules {
        sink.emit(ScanEvent::Finished {
            module: m.clone(),
            totals: report.totals.clone(),
            cancelled: report.cancelled,
        });
    }

    report
}

#[allow(clippy::too_many_arguments)]
fn scan_one_rule(
    rule: &CompiledRule,
    guard: &SafetyGuard,
    walk_config: &WalkConfig,
    pool: Option<&Arc<rayon::ThreadPool>>,
    now_secs: i64,
    next_id: &mut u64,
    report: &mut ScanReport,
    sink: &EventSink,
    cancel: &CancellationToken,
) {
    let module = rule.module();
    let min_age_secs = (rule.spec.min_age_days as i64).saturating_mul(86_400);

    for root in &rule.resolved_roots {
        if cancel.is_cancelled() {
            report.cancelled = true;
            return;
        }
        match rule.spec.match_mode {
            MatchMode::Children | MatchMode::Glob => {
                let entries = match fs::read_dir(root) {
                    Ok(rd) => rd,
                    Err(e) => {
                        let reason = classify_io_error(root, &e);
                        if !matches!(reason, SkipReason::Vanished) {
                            let skip = SkipEntry {
                                path: root.clone(),
                                reason: reason.clone(),
                            };
                            report.push_skip(skip);
                            sink.emit(ScanEvent::Skipped {
                                path: root.clone(),
                                reason,
                            });
                        }
                        continue;
                    }
                };

                for entry_res in entries {
                    if cancel.is_cancelled() {
                        report.cancelled = true;
                        return;
                    }
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(e) => {
                            let reason = classify_io_error(root, &e);
                            report.push_skip(SkipEntry {
                                path: root.clone(),
                                reason: reason.clone(),
                            });
                            sink.emit(ScanEvent::Skipped {
                                path: root.clone(),
                                reason,
                            });
                            continue;
                        }
                    };
                    let path = entry.path();
                    if let Some(gs) = &rule.globset {
                        let Some(name) = path.file_name() else {
                            continue;
                        };
                        if !gs.is_match(name) {
                            continue;
                        }
                    }
                    consider_candidate(
                        rule,
                        &module,
                        &path,
                        guard,
                        walk_config,
                        pool,
                        now_secs,
                        min_age_secs,
                        next_id,
                        report,
                        sink,
                        cancel,
                    );
                }
            }
            MatchMode::CachedirTag => {
                if !root.is_dir() {
                    continue;
                }
                let mut cfg = walk_config.clone();
                if let Some(depth) = rule.spec.max_depth {
                    cfg.max_depth = depth;
                }
                let walk = walk_dir(root, &module, &cfg, pool.cloned(), sink, cancel);
                if walk.cancelled {
                    report.cancelled = true;
                    return;
                }
                for skip in walk.skipped {
                    report.push_skip(skip);
                }
                for entry in walk.entries {
                    if cancel.is_cancelled() {
                        report.cancelled = true;
                        return;
                    }
                    if !entry.is_dir || entry.depth == 0 {
                        continue;
                    }
                    if !is_cachedir_tag_dir(&entry.path) {
                        continue;
                    }
                    if let Some(sibling) = &rule.spec.sibling_file {
                        let Some(parent) = entry.path.parent() else {
                            continue;
                        };
                        if !parent.join(sibling).is_file() {
                            continue;
                        }
                    }
                    consider_candidate(
                        rule,
                        &module,
                        &entry.path,
                        guard,
                        walk_config,
                        pool,
                        now_secs,
                        min_age_secs,
                        next_id,
                        report,
                        sink,
                        cancel,
                    );
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn consider_candidate(
    rule: &CompiledRule,
    module: &ModuleId,
    path: &Path,
    guard: &SafetyGuard,
    walk_config: &WalkConfig,
    pool: Option<&Arc<rayon::ThreadPool>>,
    now_secs: i64,
    min_age_secs: i64,
    next_id: &mut u64,
    report: &mut ScanReport,
    sink: &EventSink,
    cancel: &CancellationToken,
) {
    // Skip built-in or dynamic deny-listed paths right away during scan.
    if let Ok(key) = PathKey::new(path)
        && guard.deny_list().matches(&key, rule.spec.action).is_some()
    {
        report.push_skip(SkipEntry {
            path: path.to_path_buf(),
            reason: SkipReason::DenyListed,
        });
        return;
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => {
            let reason = classify_io_error(path, &e);
            report.push_skip(SkipEntry {
                path: path.to_path_buf(),
                reason: reason.clone(),
            });
            sink.emit(ScanEvent::Skipped {
                path: path.to_path_buf(),
                reason,
            });
            return;
        }
    };

    if min_age_secs > 0 && now_secs.saturating_sub(fs_meta::mtime(&meta)) < min_age_secs {
        return;
    }

    let fingerprint = match Fingerprint::capture(path) {
        Ok(fp) => fp,
        Err(e) => {
            let reason = classify_io_error(path, &e);
            report.push_skip(SkipEntry {
                path: path.to_path_buf(),
                reason,
            });
            return;
        }
    };

    let sizes = if meta.file_type().is_dir() {
        let usage = dir_usage(path, module, walk_config, pool.cloned(), sink, cancel);
        for skip in usage.skipped {
            report.push_skip(skip);
        }
        if usage.cancelled {
            report.cancelled = true;
            return;
        }
        usage.sizes
    } else {
        Sizes {
            logical: fs_meta::size(&meta),
            allocated: fs_meta::allocated_bytes(&meta),
        }
    };

    let candidate = Candidate {
        id: *next_id,
        module: module.clone(),
        rule_id: rule.id(),
        path: path.to_path_buf(),
        fingerprint,
        sizes,
        risk: rule.spec.risk,
        confidence: Confidence::High,
        action: rule.spec.action,
        reason: rule.spec.description.clone(),
        requires_closed: rule.spec.requires_closed.clone(),
        report_only: rule.spec.report_only,
    };
    *next_id += 1;
    sink.emit(ScanEvent::Found {
        candidates: vec![candidate.clone()],
    });
    report.push_candidate(candidate);
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::env::{Arch, HostInfo, RealFs};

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

    #[test]
    fn builtin_packs_parse_and_compile_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let resolver = EnvResolver::new(&fake_host(dir.path()), &RealFs);
        let mac_reg = RuleRegistry::load_default_for_os(&resolver, None, "macos").unwrap();
        assert!(
            mac_reg
                .rules()
                .iter()
                .any(|r| r.spec.id == "sys.user_caches")
        );
        assert!(
            mac_reg
                .rules()
                .iter()
                .any(|r| r.spec.id == "dev.xcode.derived_data")
        );
        let docker = mac_reg
            .rules()
            .iter()
            .find(|r| r.spec.id == "dev.docker.raw")
            .unwrap();
        assert!(docker.spec.report_only);

        let win_reg = RuleRegistry::load_default_for_os(&resolver, None, "windows").unwrap();
        assert!(
            !win_reg
                .rules()
                .iter()
                .any(|r| r.spec.id == "dev.xcode.derived_data")
        );
        assert!(
            !win_reg
                .rules()
                .iter()
                .any(|r| r.spec.id == "sys.mail_downloads")
        );
        assert!(
            win_reg
                .rules()
                .iter()
                .any(|r| r.spec.id == "dev.cargo.registry_cache")
        );
    }

    #[test]
    fn cachedir_tag_detects_rust_target_only_with_valid_signature_and_cargo_toml() {
        let jail = tempfile::tempdir().unwrap();
        let jail_path = fs::canonicalize(jail.path()).unwrap();
        let home = jail_path.join("home");
        let proj = home.join("Development/mycrate");
        let target = proj.join("target");
        fs::create_dir_all(&target).unwrap();
        fs::write(proj.join("Cargo.toml"), b"[package]\nname = \"x\"\n").unwrap();
        fs::write(
            target.join("CACHEDIR.TAG"),
            b"Signature: 8a477f597d28d172789f06886806bc55\n# created by cargo\n",
        )
        .unwrap();
        fs::write(target.join("artifact.rlib"), vec![0u8; 4096]).unwrap();

        // A second dir with invalid CACHEDIR.TAG should NOT match.
        let fake_proj = home.join("Development/notrust");
        let fake_target = fake_proj.join("target");
        fs::create_dir_all(&fake_target).unwrap();
        fs::write(fake_proj.join("Cargo.toml"), b"").unwrap();
        fs::write(fake_target.join("CACHEDIR.TAG"), b"not a valid signature").unwrap();

        let resolver = EnvResolver::new(&fake_host(&home), &RealFs);
        let spec = RuleSpec {
            id: "dev.cargo.target_dirs".into(),
            module: "developer".into(),
            description: "target".into(),
            roots: vec!["${HOME}/Development".into()],
            match_mode: MatchMode::CachedirTag,
            globs: vec![],
            sibling_file: Some("Cargo.toml".into()),
            min_age_days: 0,
            max_depth: Some(4),
            risk: Risk::Review,
            action: ActionKind::Trash,
            requires_closed: vec![],
            report_only: false,
            enabled: true,
            os: vec![],
        };
        let reg = RuleRegistry::compile(vec![spec], &resolver).unwrap();
        let guard = SafetyGuard::builder(&home)
            .jail(&jail_path)
            .build()
            .unwrap();
        let report = scan_rules(
            &reg,
            &["developer".into()],
            None,
            &guard,
            &WalkConfig::default(),
            &EventSink::noop(),
            &CancellationToken::new(),
        );
        assert_eq!(report.candidates.len(), 1);
        assert_eq!(report.candidates[0].path, target);
    }

    #[test]
    fn user_rules_override_and_disable_builtins() {
        let dir = tempfile::tempdir().unwrap();
        let rules_d = dir.path().join("rules.d");
        fs::create_dir_all(&rules_d).unwrap();
        fs::write(
            rules_d.join("override.toml"),
            r#"
[[rule]]
id = "sys.user_caches"
module = "system"
roots = ["${HOME}/Library/Caches"]
match = "children"
risk = "safe"
action = "trash"
enabled = false
"#,
        )
        .unwrap();
        let resolver = EnvResolver::new(&fake_host(dir.path()), &RealFs);
        let reg = RuleRegistry::load_default_for_os(&resolver, Some(&rules_d), "macos").unwrap();
        assert!(!reg.rules().iter().any(|r| r.spec.id == "sys.user_caches"));
    }
}
