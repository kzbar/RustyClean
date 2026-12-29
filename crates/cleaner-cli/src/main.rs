//! `rustyclean` CLI: host probe, rule-based scan, safe clean (Trash default), and restore.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bytesize::ByteSize;
use clap::{Parser, Subcommand};
use cleaner_core::apps::leftovers::{
    DEFAULT_ORPHAN_MIN_AGE_DAYS, discover_leftovers, find_orphans,
};
use cleaner_core::apps::{default_app_roots, scan_installed_apps};
use cleaner_core::audit::AuditLog;
use cleaner_core::cloud_privacy::cloud::{
    CloudProbe, authorize_evict, discover_cloud_roots, scan_cloud,
};
use cleaner_core::cloud_privacy::privacy::{
    BrowserKind, browser_allow_roots, scan_browser_privacy,
};
use cleaner_core::clutter::duplicates::{DEFAULT_DUP_MIN_SIZE, DupConfig, find_duplicates};
use cleaner_core::clutter::large_old::{find_large_old, parse_size_arg};
use cleaner_core::clutter::photos::{DEFAULT_MAX_HAMMING_DISTANCE, find_similar_photos};
use cleaner_core::env::{EnvResolver, RealFs};
use cleaner_core::executor::{ExecOptions, ProcessInspector, execute_plan, restore_session};
use cleaner_core::maintenance::startup::{
    LaunchController, default_launch_dirs, discover_launch_items,
};
use cleaner_core::maintenance::{MaintenanceTaskId, maintenance_catalog};
use cleaner_core::model::{
    ActionKind, Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, SessionId,
};
use cleaner_core::plan::CleanupPlan;
use cleaner_core::rules::{RuleRegistry, scan_rules};
use cleaner_core::safety::SafetyGuard;
use cleaner_core::scanner::EventSink;
use cleaner_core::smart_care::{SmartCare, SmartCareConfig};
use cleaner_core::space_lens::{DEFAULT_TOP_K, SpaceTree};
use cleaner_core::walker::WalkConfig;
use cleaner_macos::{
    FULL_DISK_ACCESS_SETTINGS_URL, FdaProbe, FdaStatus, HostArch, MacApfsProbe, MacAppPlatform,
    MacCloudProbe, MacImageIoDecoder, MacLaunchController, MacProcessInspector, MacSpotlightProbe,
    MacTrasher, SafePermanentDeleter, VolumeCapacity, brew_outdated, is_low_power_mode_enabled,
    live_launchctl_snapshots, memory_pressure, periodic_available, read_btm_login_items,
    resolve_lsregister, run_maintenance_task,
};
use cleaner_protect::audit::{CodeSignSummary, run_persistence_audit};
use cleaner_protect::quarantine::{list_quarantined, restore_quarantine_session};
use cleaner_protect::yara_scan::{YaraScanConfig, scan_yara};
use cleaner_protect::{default_quarantine_dir, default_yara_rules_dir};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Parser)]
#[command(
    name = "rustyclean",
    version,
    about = "Pure-Rust native macOS system maintenance and cleanup CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect host architecture, macOS version, Full Disk Access, and resolved rule tokens.
    Probe {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run the unified parallel Smart Care scan across safe System, Trash, and Developer sections.
    SmartCare {
        /// Explicit read-only simulation flag (Smart Care scan is always read-only).
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect storage usage with Space Lens (APFS clone-aware, hardlink-deduplicated).
    SpaceLens {
        /// Directory to inspect (defaults to your home directory).
        path: Option<PathBuf>,
        /// Maximum children kept per directory before collapsing tail items.
        #[arg(long, default_value_t = DEFAULT_TOP_K)]
        top_k: usize,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect installed apps, discover leftovers, find orphans, and check updates.
    Apps {
        #[command(subcommand)]
        action: AppsCommand,
    },
    /// Find exact duplicates, similar photos, and large/old files.
    Clutter {
        #[command(subcommand)]
        action: ClutterCommand,
    },
    /// Inspect and run safe macOS maintenance tasks.
    Maintenance {
        #[command(subcommand)]
        action: MaintenanceCommand,
    },
    /// Inspect and safely toggle LaunchAgents, LaunchDaemons, and Login Items.
    Startup {
        #[command(subcommand)]
        action: StartupCommand,
    },
    /// Sample live system telemetry (CPU, RAM, Swap, Disk I/O, Network, Battery, Thermal).
    Monitor {
        /// Take a single live delta snapshot and exit.
        #[arg(long)]
        once: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect local cloud storage copies and safely evict synced files (never deletes unsynced files).
    Cloud {
        #[command(subcommand)]
        action: CloudCommand,
    },
    /// Inspect and clean file-level browser privacy artifacts (blocks running browsers).
    Privacy {
        #[command(subcommand)]
        action: PrivacyCommand,
    },
    /// Offline Protection: YARA-X scan, persistence audit, and reversible quarantine.
    Protect {
        #[command(subcommand)]
        action: ProtectCommand,
    },
    /// Scan selected modules and report cleanable candidates (always read-only).
    Scan {
        /// Modules to scan, comma-separated (e.g. `system,developer`).
        #[arg(long, value_delimiter = ',', default_values_t = vec!["system".to_string(), "developer".to_string()])]
        module: Vec<String>,
        /// Optional single rule id filter (e.g. `dev.xcode.derived_data`).
        #[arg(long)]
        rule: Option<String>,
        /// Explicit read-only simulation flag (scans are always read-only).
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Clean items discovered in selected modules (defaults to macOS Trash).
    Clean {
        /// Modules to clean, comma-separated (e.g. `system,developer`).
        #[arg(long, value_delimiter = ',', required = true)]
        module: Vec<String>,
        /// Restrict cleanup to a single rule id (e.g. `dev.xcode.derived_data`).
        #[arg(long)]
        rule: Option<String>,
        /// Simulate cleanup without touching the filesystem.
        #[arg(long)]
        dry_run: bool,
        /// Confirm execution (required unless `--dry-run` is passed).
        #[arg(long)]
        yes: bool,
        /// Allow permanent deletion for `delete`-action rules (never enabled by default).
        #[arg(long)]
        permanent: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Restore trashed items from a recorded audit session.
    Restore {
        /// Session id from a previous `clean` run or audit log.
        #[arg(long)]
        session: String,
        /// Preview which items would be restored without moving files.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AppsCommand {
    /// List installed macOS applications with Mach-O slices, Team ID, and MAS status.
    List {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Discover Library leftovers for a specific application bundle ID (read-only).
    Leftovers {
        /// Bundle identifier (e.g. `com.example.App`).
        #[arg(long)]
        bundle_id: String,
        /// Explicit read-only dry-run flag.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Detect orphaned Library leftovers belonging to uninstalled applications.
    Orphans {
        /// Minimum age in days (default 30).
        #[arg(long, default_value_t = DEFAULT_ORPHAN_MIN_AGE_DAYS)]
        min_age_days: u64,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check outdated Homebrew formulae and casks.
    Outdated {
        /// Include auto-updating casks (`brew outdated --greedy`).
        #[arg(long)]
        greedy: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ClutterCommand {
    /// Find byte-identical duplicates (3-stage blake3, hardlink-deduplicated, APFS clone-aware).
    Duplicates {
        /// Directory to scan (defaults to your home directory).
        path: Option<PathBuf>,
        /// Minimum file size in bytes (default 1024).
        #[arg(long, default_value_t = DEFAULT_DUP_MIN_SIZE)]
        min_size: u64,
        /// Explicit read-only dry-run flag.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Find visually similar photos (ImageIO 256px thumbnail + perceptual hash + BK-tree).
    Photos {
        /// Directory to scan (defaults to ~/Pictures).
        path: Option<PathBuf>,
        /// Maximum Hamming distance (default 8).
        #[arg(long, default_value_t = DEFAULT_MAX_HAMMING_DISTANCE)]
        distance: u32,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Find large and old files grouped by age bucket and category.
    Large {
        /// Directory to scan (defaults to your home directory).
        path: Option<PathBuf>,
        /// Minimum file size (e.g. `100M`, `1G`, `500K`).
        #[arg(long, default_value = "100M")]
        min_size: String,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum MaintenanceCommand {
    /// List available maintenance tasks and live memory pressure.
    List {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Run a maintenance task by slug (e.g. `flush-dns`, `verify-disk`).
    Run {
        /// Task slug (run `maintenance list` to see all slugs).
        task: String,
        /// Print exact commands without executing or prompting for admin.
        #[arg(long)]
        dry_run: bool,
        /// Confirm execution (required unless `--dry-run` is passed).
        #[arg(long)]
        yes: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum StartupCommand {
    /// List LaunchAgents, LaunchDaemons, and read-only BTM Login Items.
    List {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Persistently disable a third-party LaunchAgent/LaunchDaemon (never deletes plist).
    Disable {
        /// Reverse-DNS launchd label.
        label: String,
        /// Print exact launchctl commands without executing.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Re-enable a previously disabled third-party LaunchAgent/LaunchDaemon.
    Enable {
        /// Reverse-DNS launchd label.
        label: String,
        /// Print exact launchctl commands without executing.
        #[arg(long)]
        dry_run: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum CloudCommand {
    /// List discovered cloud storage roots, local copies, sync status, and client caches.
    List {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Evict the local copy of an uploaded cloud file (keeping it safely in the cloud).
    Evict {
        /// Path to the synced cloud file.
        path: PathBuf,
        /// Validate without evicting.
        #[arg(long)]
        dry_run: bool,
        /// Confirm eviction (required unless `--dry-run` is passed).
        #[arg(long)]
        yes: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum PrivacyCommand {
    /// List file-level browser caches, cookies, history, and storage.
    List {
        /// Optional browser filter (`safari`, `chrome`, `brave`, `arc`, `edge`, `vivaldi`, `firefox`).
        #[arg(long)]
        browser: Option<String>,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Clean closed-browser caches (defaults to Trash; running browsers are skipped).
    Clean {
        /// Optional browser filter.
        #[arg(long)]
        browser: Option<String>,
        /// Preview without touching disk.
        #[arg(long)]
        dry_run: bool,
        /// Confirm execution (required unless `--dry-run` is passed).
        #[arg(long)]
        yes: bool,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum ProtectCommand {
    /// Scan a file or directory offline with YARA-X baseline + optional user rules.
    Scan {
        /// Directory or file to scan (defaults to ~/Downloads).
        path: Option<PathBuf>,
        /// Optional directory of custom `.yar` / `.yara` rule files.
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Audit LaunchAgents, LaunchDaemons, cron, shell startup files, and browser extensions.
    Audit {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
    /// Inspect quarantined items.
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCommand,
    },
    /// Restore a quarantined session back to its original paths.
    Restore {
        /// Quarantine session ID.
        #[arg(long)]
        session: String,
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCommand {
    /// List quarantined sessions and items.
    List {
        /// Output structured JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Serialize)]
struct ProbeReport {
    version: &'static str,
    os_version: String,
    arch: HostArch,
    host: cleaner_core::env::HostInfo,
    full_disk_access: FdaProbe,
    tokens: BTreeMap<&'static str, String>,
    jail: Option<String>,
}

fn user_rules_dir(home: &Path) -> PathBuf {
    home.join("Library/Application Support/RustyClean/rules.d")
}

fn audit_log_dir(home: &Path, guard: &SafetyGuard) -> PathBuf {
    if let Some(jail) = guard.jail() {
        jail.join("rustyclean-audit")
    } else {
        home.join("Library/Logs/RustyClean")
    }
}

fn build_context() -> Result<(cleaner_core::env::HostInfo, SafetyGuard, RuleRegistry), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let guard = SafetyGuard::builder(&host.home)
        .build()
        .map_err(|e| format!("safety guard: {e}"))?;
    let resolver = EnvResolver::new(&host, &RealFs);
    let rules_dir = user_rules_dir(&host.home);
    let registry = RuleRegistry::load_default(&resolver, Some(&rules_dir))
        .map_err(|e| format!("rules: {e}"))?;
    Ok((host, guard, registry))
}

fn cmd_probe(json: bool) -> Result<(), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let arch = HostArch::detect().map_err(|e| format!("arch: {e}"))?;
    let os_version = cleaner_macos::sysctl::string("kern.osproductversion").unwrap_or_default();
    let fda = FdaProbe::run(&host.home);
    let tokens = EnvResolver::new(&host, &RealFs).tokens().clone();
    let report = ProbeReport {
        version: env!("CARGO_PKG_VERSION"),
        os_version,
        arch,
        host,
        full_disk_access: fda,
        tokens,
        jail: std::env::var(cleaner_core::JAIL_ENV_VAR).ok(),
    };

    if json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!("RustyClean {} — host probe", report.version);
    println!("  macOS            {}", report.os_version);
    println!(
        "  architecture     native={} process={} translated={} page_size={}",
        report.arch.native.lipo_name(),
        report.arch.process.lipo_name(),
        report.arch.translated,
        report.arch.page_size
    );
    println!(
        "  user             {} (uid {})",
        report.host.user, report.host.uid
    );
    println!("  full disk access {:?}", report.full_disk_access.status);
    if report.full_disk_access.status != FdaStatus::Granted {
        println!("    → grant it in System Settings › Privacy & Security › Full Disk Access");
        println!("      open \"{FULL_DISK_ACCESS_SETTINGS_URL}\"");
    }
    println!("  resolved tokens");
    for (k, v) in &report.tokens {
        println!("    ${{{k}}} = {v}");
    }
    if let Some(j) = &report.jail {
        println!("  jail             {j}");
    }
    Ok(())
}

fn cmd_smart_care(_dry_run: bool, json: bool) -> Result<(), String> {
    let (_host, guard, registry) = build_context()?;
    let low_power_mode = is_low_power_mode_enabled();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    let plan = rt.block_on(SmartCare::scan(
        std::sync::Arc::new(registry),
        std::sync::Arc::new(guard),
        SmartCareConfig {
            low_power_mode,
            walk_config: WalkConfig::default(),
        },
        EventSink::noop(),
        CancellationToken::new(),
    ));

    if json {
        let out = serde_json::to_string_pretty(&plan).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!(
        "Smart Care scan complete{} — {} items ({} allocated / {} logical), {} skipped ({} TCC)",
        if plan.incomplete { " [INCOMPLETE]" } else { "" },
        plan.totals.candidates,
        ByteSize::b(plan.totals.allocated_bytes),
        ByteSize::b(plan.totals.logical_bytes),
        plan.totals.skipped_total,
        plan.totals.tcc_denied,
    );
    for section in &plan.sections {
        println!(
            "  • {:<18} {:>4} items  {:>10}{}",
            section.title,
            section.report.totals.candidates,
            ByteSize::b(section.report.totals.allocated_bytes),
            section
                .error
                .as_deref()
                .map(|e| format!("  [error: {e}]"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

#[derive(Debug, Serialize)]
struct SpaceLensReport {
    volume: Option<VolumeCapacity>,
    summary: cleaner_core::space_lens::SpaceTreeSummary,
}

fn cmd_space_lens(path: Option<PathBuf>, top_k: usize, json: bool) -> Result<(), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let target = path.unwrap_or(host.home);
    let volume = VolumeCapacity::for_path(&target).ok();
    let tree = SpaceTree::scan(
        &target,
        top_k,
        &MacApfsProbe,
        &WalkConfig::default(),
        &EventSink::noop(),
        &CancellationToken::new(),
    );
    let summary = tree.summary(0);

    if json {
        let report = SpaceLensReport { volume, summary };
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!(
        "Space Lens — {} ({} allocated / {} reclaimable / {} logical, {} files, {} nodes)",
        summary.focus_path.display(),
        ByteSize::b(summary.allocated_bytes),
        ByteSize::b(summary.reclaimable_bytes),
        ByteSize::b(summary.logical_bytes),
        summary.files,
        summary.total_nodes,
    );
    if let Some(v) = &volume {
        println!(
            "  volume: {} total, {} free, {} purgeable, {} local snapshot(s)",
            ByteSize::b(v.total_bytes),
            ByteSize::b(v.available_bytes),
            ByteSize::b(v.purgeable_bytes),
            v.local_snapshots.len()
        );
    }
    if summary.skipped_tcc > 0 || summary.skipped_other > 0 {
        println!(
            "  skipped: {} TCC-denied, {} other",
            summary.skipped_tcc, summary.skipped_other
        );
    }
    for child in summary.children.iter().take(20) {
        println!(
            "  {:>10}  {:>10} reclaim  {}",
            ByteSize::b(child.sizes.allocated),
            ByteSize::b(child.reclaimable),
            child.name
        );
    }
    Ok(())
}

fn cmd_apps(action: AppsCommand) -> Result<(), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let roots = default_app_roots(&host.home);
    let running = MacProcessInspector.running_bundle_ids();

    match action {
        AppsCommand::List { json } => {
            let apps = scan_installed_apps(&roots, &MacAppPlatform, &running, false);
            if json {
                let out = serde_json::to_string_pretty(&apps).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!("Installed Applications ({}):", apps.len());
            for a in &apps {
                println!(
                    "  {:<28} {:<13} {:<12} {}",
                    a.name,
                    a.slices.label(),
                    a.team_id.as_deref().unwrap_or("-"),
                    a.bundle_id
                );
            }
            Ok(())
        }
        AppsCommand::Leftovers {
            bundle_id,
            dry_run: _,
            json,
        } => {
            let apps = scan_installed_apps(&roots, &MacAppPlatform, &running, false);
            let app = apps
                .iter()
                .find(|a| a.bundle_id.eq_ignore_ascii_case(&bundle_id))
                .ok_or_else(|| format!("application not found for bundle id {bundle_id}"))?;
            let leftovers = discover_leftovers(app, &apps, &host.home, true, &MacAppPlatform);
            if json {
                let out = serde_json::to_string_pretty(&leftovers).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Leftovers for {} ({}) — {} item(s):",
                app.name,
                app.bundle_id,
                leftovers.len()
            );
            for l in &leftovers {
                println!(
                    "  [{:?}] {:>10}  {}  ({})",
                    l.confidence,
                    ByteSize::b(l.sizes.allocated),
                    l.path.display(),
                    l.reason
                );
            }
            Ok(())
        }
        AppsCommand::Orphans { min_age_days, json } => {
            let apps = scan_installed_apps(&roots, &MacAppPlatform, &running, false);
            let orphans = find_orphans(&host.home, &apps, &MacAppPlatform, &running, min_age_days);
            if json {
                let out = serde_json::to_string_pretty(&orphans).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Orphaned Leftovers (aged ≥ {min_age_days}d): {} item(s)",
                orphans.len()
            );
            for o in &orphans {
                println!(
                    "  {:>10}  {:>4}d  {}  ({})",
                    ByteSize::b(o.sizes.allocated),
                    o.age_days,
                    o.bundle_id,
                    o.path.display()
                );
            }
            Ok(())
        }
        AppsCommand::Outdated { greedy, json } => {
            let resolver = EnvResolver::new(&host, &RealFs);
            let prefix = resolver
                .get("BREW_PREFIX")
                .map(PathBuf::from)
                .ok_or_else(|| "Homebrew not found on this machine".to_string())?;
            let report =
                brew_outdated(&prefix, greedy).map_err(|e| format!("brew outdated: {e}"))?;
            if json {
                let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Homebrew Outdated: {} formulae, {} casks",
                report.formulae.len(),
                report.casks.len()
            );
            for f in &report.formulae {
                println!(
                    "  [formula] {:<24} {} -> {}",
                    f.name,
                    f.installed_versions.join(", "),
                    f.current_version
                );
            }
            for c in &report.casks {
                println!(
                    "  [cask]    {:<24} {} -> {}",
                    c.name,
                    c.installed_versions.join(", "),
                    c.current_version
                );
            }
            Ok(())
        }
    }
}

fn cmd_clutter(action: ClutterCommand) -> Result<(), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let cancel = CancellationToken::new();

    match action {
        ClutterCommand::Duplicates {
            path,
            min_size,
            dry_run: _,
            json,
        } => {
            let target = path.unwrap_or(host.home);
            let rep = find_duplicates(
                &target,
                &DupConfig { min_size },
                &MacApfsProbe,
                &WalkConfig::default(),
                &EventSink::noop(),
                &cancel,
            );
            if json {
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Duplicates in {} — {} groups, {} redundant ({} reclaimable), {} hardlinks collapsed",
                rep.root.display(),
                rep.groups.len(),
                ByteSize::b(rep.redundant_allocated_bytes),
                ByteSize::b(rep.redundant_reclaimable_bytes),
                rep.hardlinks_collapsed,
            );
            for (i, g) in rep.groups.iter().take(20).enumerate() {
                println!(
                    "  Group #{}: {} files × {}",
                    i + 1,
                    g.files.len(),
                    ByteSize::b(g.file_size)
                );
                for f in &g.files {
                    println!(
                        "    - {}{}",
                        f.path.display(),
                        f.clone_note
                            .as_deref()
                            .map(|n| format!(" [{n}]"))
                            .unwrap_or_default()
                    );
                }
            }
            Ok(())
        }
        ClutterCommand::Photos {
            path,
            distance,
            json,
        } => {
            let target = path.unwrap_or_else(|| host.home.join("Pictures"));
            let rep = find_similar_photos(
                &target,
                distance,
                None,
                &MacImageIoDecoder,
                &WalkConfig::default(),
                &EventSink::noop(),
                &cancel,
            );
            if json {
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Similar Photos in {} — {} hashed, {} cluster(s), {} Photos libraries skipped",
                rep.root.display(),
                rep.photos_scanned,
                rep.clusters.len(),
                rep.photos_libraries_skipped.len(),
            );
            Ok(())
        }
        ClutterCommand::Large {
            path,
            min_size,
            json,
        } => {
            let target = path.unwrap_or(host.home);
            let min_bytes = parse_size_arg(&min_size)?;
            let rep = find_large_old(
                &target,
                min_bytes,
                &MacSpotlightProbe,
                &WalkConfig::default(),
                &EventSink::noop(),
                &cancel,
            );
            if json {
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Large & Old Files in {} (≥ {}) — {} items ({} allocated)",
                rep.root.display(),
                ByteSize::b(min_bytes),
                rep.items.len(),
                ByteSize::b(rep.total_allocated),
            );
            for f in rep.items.iter().take(20) {
                println!(
                    "  {:>10}  {:>12}  {:<10}  {}",
                    ByteSize::b(f.allocated),
                    f.bucket.label(),
                    format!("{:?}", f.category),
                    f.path.display()
                );
            }
            Ok(())
        }
    }
}

#[derive(Debug, Serialize)]
struct MaintenanceListReport {
    memory_pressure: cleaner_core::maintenance::MemoryPressure,
    tasks: Vec<cleaner_core::maintenance::MaintenanceTaskSpec>,
}

fn cmd_maintenance(action: MaintenanceCommand) -> Result<(), String> {
    match action {
        MaintenanceCommand::List { json } => {
            let lsreg = resolve_lsregister();
            let tasks = maintenance_catalog(lsreg.as_deref(), periodic_available());
            let pressure = memory_pressure();
            if json {
                let rep = MaintenanceListReport {
                    memory_pressure: pressure,
                    tasks,
                };
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!("Memory Pressure: {}", pressure.label());
            for t in &tasks {
                println!(
                    "  {:<24} [{}] {}",
                    t.slug,
                    if t.requires_admin { "admin" } else { "user " },
                    t.title
                );
            }
            Ok(())
        }
        MaintenanceCommand::Run {
            task,
            dry_run,
            yes,
            json,
        } => {
            if !dry_run && !yes {
                return Err(
                    "refusing to run maintenance task without confirmation: pass --dry-run or --yes"
                        .into(),
                );
            }
            let id = MaintenanceTaskId::from_slug(&task)
                .ok_or_else(|| format!("unknown maintenance task '{task}'"))?;
            let res = run_maintenance_task(id, dry_run).map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            let mode = if res.dry_run { "DRY-RUN" } else { "RUN" };
            println!("[{mode}] {task}");
            for c in &res.commands {
                println!("  $ {c}");
            }
            if !res.stdout.trim().is_empty() {
                println!("{}", res.stdout.trim());
            }
            Ok(())
        }
    }
}

#[derive(Debug, Serialize)]
struct StartupListReport {
    launch_items: Vec<cleaner_core::maintenance::startup::LaunchItem>,
    btm_login_items: Vec<cleaner_core::maintenance::startup::BtmLoginItem>,
}

fn cmd_startup(action: StartupCommand) -> Result<(), String> {
    let host = cleaner_macos::host_info().map_err(|e| format!("host info: {e}"))?;
    let dirs = default_launch_dirs(&host.home);
    let (gui_live, sys_live) = live_launchctl_snapshots(host.uid);
    let items = discover_launch_items(&dirs, &gui_live, &sys_live, |p| {
        MacAppPlatform::inspect_code_sign(p).team_id
    });

    match action {
        StartupCommand::List { json } => {
            let btm = read_btm_login_items();
            if json {
                let rep = StartupListReport {
                    launch_items: items,
                    btm_login_items: btm,
                };
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Startup Items: {} LaunchAgents/Daemons, {} BTM Login Items",
                items.len(),
                btm.len()
            );
            for i in &items {
                println!(
                    "  {:<42} [{:<19}] disabled={} loaded={}",
                    i.label,
                    i.domain.label(),
                    i.disabled,
                    i.loaded
                );
            }
            Ok(())
        }
        StartupCommand::Disable {
            label,
            dry_run,
            json,
        } => {
            let item = items
                .iter()
                .find(|i| i.label == label)
                .ok_or_else(|| format!("launch item not found: {label}"))?;
            let cmds = MacLaunchController
                .disable_item(item, host.uid, dry_run)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&cmds).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                for c in cmds {
                    println!("  $ {c}");
                }
            }
            Ok(())
        }
        StartupCommand::Enable {
            label,
            dry_run,
            json,
        } => {
            let item = items
                .iter()
                .find(|i| i.label == label)
                .ok_or_else(|| format!("launch item not found: {label}"))?;
            let cmds = MacLaunchController
                .enable_item(item, host.uid, dry_run)
                .map_err(|e| e.to_string())?;
            if json {
                let out = serde_json::to_string_pretty(&cmds).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                for c in cmds {
                    println!("  $ {c}");
                }
            }
            Ok(())
        }
    }
}

fn cmd_monitor(_once: bool, json: bool) -> Result<(), String> {
    let snap = cleaner_monitor::MonitorEngine::sample_once(std::time::Duration::from_millis(250))
        .map_err(|e| format!("monitor sample: {e}"))?;
    if json {
        let out = serde_json::to_string_pretty(&snap).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }
    println!(
        "CPU: {:.1}% ({} cores)",
        snap.cpu.total_percent,
        snap.cpu.per_core_percent.len()
    );
    println!(
        "RAM: {} used / {} total (page_size={} B | wired={} active={} inactive={} compressed={} free={})",
        ByteSize::b(snap.ram.used_bytes),
        ByteSize::b(snap.ram.total_bytes),
        snap.ram.page_size,
        ByteSize::b(snap.ram.wired_bytes),
        ByteSize::b(snap.ram.active_bytes),
        ByteSize::b(snap.ram.inactive_bytes),
        ByteSize::b(snap.ram.compressed_bytes),
        ByteSize::b(snap.ram.free_bytes),
    );
    println!(
        "Swap: {} / {} • Pressure: {} • Thermal: {}",
        ByteSize::b(snap.ram.swap_used_bytes),
        ByteSize::b(snap.ram.swap_total_bytes),
        snap.ram.pressure.label(),
        snap.thermal.label(),
    );
    println!(
        "I/O: Disk R {}/s W {}/s • Net ↓ {}/s ↑ {}/s",
        ByteSize::b(snap.io.disk_read_bps),
        ByteSize::b(snap.io.disk_write_bps),
        ByteSize::b(snap.io.net_rx_bps),
        ByteSize::b(snap.io.net_tx_bps),
    );
    if snap.battery.present {
        println!(
            "Battery: {:.0}%{} • Health {:.0}% ({} cycles)",
            snap.battery.charge_percent,
            if snap.battery.is_charging {
                " charging"
            } else {
                ""
            },
            snap.battery.health_percent,
            snap.battery.cycle_count,
        );
    }
    Ok(())
}

fn cmd_cloud(action: CloudCommand) -> Result<(), String> {
    let (host, guard, _reg) = build_context()?;
    let running = MacProcessInspector.running_bundle_ids();

    match action {
        CloudCommand::List { json } => {
            let rep = scan_cloud(&host.home, &MacCloudProbe, &running, 100);
            if json {
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Cloud Storage: {} root(s), {} items ({} evictable, {} locked unsynced), {} client caches, {} TCC skipped",
                rep.roots.len(),
                rep.items.len(),
                ByteSize::b(rep.evictable_bytes),
                rep.locked_unsynced_count,
                rep.client_caches.len(),
                rep.skipped_tcc,
            );
            Ok(())
        }
        CloudCommand::Evict {
            path,
            dry_run,
            yes,
            json,
        } => {
            if !dry_run && !yes {
                return Err(
                    "refusing to evict without confirmation: pass --dry-run or --yes".into(),
                );
            }
            let allow_roots: Vec<PathBuf> = discover_cloud_roots(&host.home)
                .into_iter()
                .map(|(_, p)| p)
                .collect();
            let guarded = authorize_evict(&path, &MacCloudProbe, &guard, &allow_roots)?;
            let outcome = if dry_run {
                cleaner_core::cloud_privacy::cloud::EvictOutcome::Evicted
            } else {
                MacCloudProbe
                    .evict(guarded.resolved())
                    .map_err(|e| e.to_string())?
            };
            if json {
                let out = serde_json::to_string_pretty(&serde_json::json!({
                    "path": guarded.resolved(),
                    "dry_run": dry_run,
                    "outcome": outcome,
                }))
                .map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "[{}] {} -> {:?}",
                    if dry_run { "DRY-RUN EVICT" } else { "EVICT" },
                    guarded.resolved().display(),
                    outcome
                );
            }
            Ok(())
        }
    }
}

fn cmd_privacy(action: PrivacyCommand) -> Result<(), String> {
    let (host, guard, _reg) = build_context()?;
    let running = MacProcessInspector.running_bundle_ids();

    match action {
        PrivacyCommand::List { browser, json } => {
            let filter = match browser {
                Some(b) => Some(
                    BrowserKind::from_slug(&b).ok_or_else(|| format!("unknown browser '{b}'"))?,
                ),
                None => None,
            };
            let rep = scan_browser_privacy(&host.home, &running, filter);
            if json {
                let out = serde_json::to_string_pretty(&rep).map_err(|e| e.to_string())?;
                println!("{out}");
                return Ok(());
            }
            println!(
                "Browser Privacy: {} items across {} browser(s) ({} allocated, {} running, {} TCC skipped)",
                rep.items.len(),
                rep.browsers_found.len(),
                ByteSize::b(rep.total_allocated),
                rep.running_browsers.len(),
                rep.skipped_tcc,
            );
            Ok(())
        }
        PrivacyCommand::Clean {
            browser,
            dry_run,
            yes,
            json,
        } => {
            if !dry_run && !yes {
                return Err(
                    "refusing to clean browser data without confirmation: pass --dry-run or --yes"
                        .into(),
                );
            }
            let filter = match browser {
                Some(b) => Some(
                    BrowserKind::from_slug(&b).ok_or_else(|| format!("unknown browser '{b}'"))?,
                ),
                None => None,
            };
            let rep = scan_browser_privacy(&host.home, &running, filter);
            let mut candidates = Vec::new();
            for (idx, item) in rep.items.into_iter().enumerate() {
                if item.browser_running || item.risk != Risk::Safe {
                    continue;
                }
                if let Ok(fp) = Fingerprint::capture(&item.path) {
                    candidates.push(Candidate {
                        id: (idx as u64) + 1,
                        module: ModuleId("privacy".into()),
                        rule_id: RuleId("privacy.browser".into()),
                        path: item.path,
                        fingerprint: fp,
                        sizes: item.sizes,
                        risk: item.risk,
                        confidence: Confidence::High,
                        action: ActionKind::Trash,
                        reason: format!(
                            "{} {} ({})",
                            item.browser.display_name(),
                            item.category.label(),
                            item.profile
                        ),
                        requires_closed: vec![item.browser.bundle_id().to_string()],
                        report_only: false,
                    });
                }
            }
            let mut roots = std::collections::HashMap::new();
            roots.insert(
                RuleId("privacy.browser".into()),
                browser_allow_roots(&host.home),
            );
            let outcome = CleanupPlan::new(candidates, |_| true).approve(&guard, &roots);
            let audit = if dry_run {
                None
            } else {
                Some(
                    AuditLog::open(audit_log_dir(&host.home, &guard))
                        .map_err(|e| format!("audit log: {e}"))?,
                )
            };
            let exec = execute_plan(
                outcome.approved,
                ExecOptions {
                    dry_run,
                    allow_permanent: false,
                    force_permanent: false,
                },
                &MacTrasher,
                &SafePermanentDeleter,
                &MacProcessInspector,
                audit.as_ref(),
                &CancellationToken::new(),
            )
            .map_err(|e| format!("execute: {e}"))?;
            if json {
                let out = serde_json::to_string_pretty(&exec).map_err(|e| e.to_string())?;
                println!("{out}");
            } else {
                println!(
                    "[{}] session={} succeeded={} skipped={} freed={}",
                    if dry_run { "DRY-RUN" } else { "PRIVACY CLEAN" },
                    exec.session_id,
                    exec.succeeded,
                    exec.skipped,
                    ByteSize::b(exec.bytes_allocated),
                );
            }
            Ok(())
        }
    }
}

fn cmd_scan(
    modules: Vec<String>,
    rule: Option<String>,
    _dry_run: bool,
    json: bool,
) -> Result<(), String> {
    let (_host, guard, registry) = build_context()?;
    let cancel = CancellationToken::new();
    let report = scan_rules(
        &registry,
        &modules,
        rule.as_deref(),
        &guard,
        &WalkConfig::default(),
        &EventSink::noop(),
        &cancel,
    );

    if json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    println!(
        "Scan complete ({}) — {} actionable items ({} allocated / {} logical), {} report-only",
        modules.join(", "),
        report.totals.candidates,
        ByteSize::b(report.totals.allocated_bytes),
        ByteSize::b(report.totals.logical_bytes),
        report.totals.report_only,
    );
    if report.totals.skipped_total > 0 {
        println!(
            "Skipped {} locations ({} TCC/Full Disk Access denied)",
            report.totals.skipped_total, report.totals.tcc_denied
        );
        if report.totals.tcc_denied > 0 {
            println!("  → Grant Full Disk Access: open \"{FULL_DISK_ACCESS_SETTINGS_URL}\"");
        }
    }
    for c in &report.candidates {
        let tag = if c.report_only {
            "report-only"
        } else {
            match c.risk {
                Risk::Safe => "safe",
                Risk::Review => "review",
                Risk::High => "high",
            }
        };
        println!(
            "  [{tag:11}] {:>10}  {}  ({})",
            ByteSize::b(c.sizes.allocated),
            c.path.display(),
            c.rule_id
        );
    }
    Ok(())
}

fn cmd_clean(
    modules: Vec<String>,
    rule: Option<String>,
    dry_run: bool,
    yes: bool,
    permanent: bool,
    json: bool,
) -> Result<(), String> {
    if !dry_run && !yes {
        return Err(
            "refusing to clean without confirmation: pass --dry-run to preview or --yes to execute"
                .into(),
        );
    }

    let (host, guard, registry) = build_context()?;
    let cancel = CancellationToken::new();
    let scan = scan_rules(
        &registry,
        &modules,
        rule.as_deref(),
        &guard,
        &WalkConfig::default(),
        &EventSink::noop(),
        &cancel,
    );

    let explicit_rule = rule.is_some();
    let plan = CleanupPlan::new(scan.candidates, |c| {
        if c.report_only {
            false
        } else if explicit_rule {
            true
        } else {
            c.risk == Risk::Safe && c.confidence == Confidence::High
        }
    });
    let outcome = plan.approve(&guard, &registry);

    let audit = if dry_run {
        None
    } else {
        Some(
            AuditLog::open(audit_log_dir(&host.home, &guard))
                .map_err(|e| format!("audit log: {e}"))?,
        )
    };

    let exec = execute_plan(
        outcome.approved,
        ExecOptions {
            dry_run,
            allow_permanent: permanent,
            force_permanent: false,
        },
        &MacTrasher,
        &SafePermanentDeleter,
        &MacProcessInspector,
        audit.as_ref(),
        &cancel,
    )
    .map_err(|e| format!("execute: {e}"))?;

    if json {
        let out = serde_json::to_string_pretty(&exec).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    let mode = if dry_run { "DRY-RUN" } else { "CLEAN" };
    println!(
        "[{mode}] session={} succeeded={} skipped={} failed={} guard_rejected={} freed={} allocated",
        exec.session_id,
        exec.succeeded,
        exec.skipped,
        exec.failed,
        outcome.rejected.len(),
        ByteSize::b(exec.bytes_allocated),
    );
    if !dry_run && exec.succeeded > 0 {
        println!(
            "To restore trashed items: rustyclean restore --session {}",
            exec.session_id
        );
    }
    Ok(())
}

fn cmd_restore(session: String, dry_run: bool, json: bool) -> Result<(), String> {
    let (host, guard, _registry) = build_context()?;
    let audit =
        AuditLog::open(audit_log_dir(&host.home, &guard)).map_err(|e| format!("audit log: {e}"))?;
    let report = restore_session(&audit, &SessionId(session), &guard, dry_run)
        .map_err(|e| format!("restore: {e}"))?;

    if json {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(());
    }

    let mode = if dry_run {
        "DRY-RUN RESTORE"
    } else {
        "RESTORE"
    };
    println!(
        "[{mode}] session={} restored={} skipped={} failed={}",
        report.session_id, report.restored, report.skipped, report.failed
    );
    for d in &report.details {
        println!(
            "  [{:?}] {} -> {}{}",
            d.result,
            d.trash_path.display(),
            d.original_path.display(),
            d.message
                .as_deref()
                .map(|m| format!(" ({m})"))
                .unwrap_or_default()
        );
    }
    Ok(())
}

fn cmd_protect(action: ProtectCommand) -> Result<(), String> {
    let (host, guard, _registry) = build_context()?;
    let q_dir = if let Some(jail) = guard.jail() {
        jail.join("rustyclean-quarantine")
    } else {
        default_quarantine_dir(&host.home)
    };
    match action {
        ProtectCommand::Scan { path, rules, json } => {
            let root = path.unwrap_or_else(|| host.home.join("Downloads"));
            let user_rules_dir = rules.or_else(|| Some(default_yara_rules_dir(&host.home)));
            let cfg = YaraScanConfig {
                user_rules_dir,
                ..YaraScanConfig::default()
            };
            let report = scan_yara(
                &root,
                &cfg,
                &WalkConfig::default(),
                &EventSink::noop(),
                &CancellationToken::new(),
            )
            .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            println!(
                "YARA-X scan of {} ({} rule sources): {} scanned, {} skipped, {} match(es)",
                report.root.display(),
                report.rule_sources_loaded,
                report.files_scanned,
                report.files_skipped,
                report.matches.len()
            );
            for m in &report.matches {
                println!(
                    "  [{}] {} — {} ({})",
                    m.severity.to_uppercase(),
                    m.path.display(),
                    m.rules.join(", "),
                    m.description
                );
            }
            Ok(())
        }
        ProtectCommand::Audit { json } => {
            let dirs = default_launch_dirs(&host.home);
            let (gui_live, sys_live) = live_launchctl_snapshots(host.uid);
            let launch_items = discover_launch_items(&dirs, &gui_live, &sys_live, |p| {
                MacAppPlatform::inspect_code_sign(p).team_id
            });
            let cron_lines = MacAppPlatform::read_user_crontab();
            let report = run_persistence_audit(&host.home, &launch_items, &cron_lines, |p| {
                let (valid, team_id, ad_hoc) = MacAppPlatform::inspect_binary_signature(p);
                CodeSignSummary {
                    valid,
                    team_id,
                    ad_hoc,
                }
            });
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            println!(
                "Persistence audit: {} launch items, {} shell files, {} cron entries → {} finding(s), {} browser extension(s) ({} TCC skipped)",
                report.launch_items_checked,
                report.shell_files_checked,
                report.cron_entries_checked,
                report.findings.len(),
                report.browser_extensions.len(),
                report.tcc_skipped
            );
            for f in &report.findings {
                println!(
                    "  [{}] [{}] {} — {} ({})",
                    f.severity.label(),
                    f.category.label(),
                    f.title,
                    f.reason,
                    f.path.display()
                );
            }
            Ok(())
        }
        ProtectCommand::Quarantine { action } => match action {
            QuarantineCommand::List { json } => {
                let sessions = list_quarantined(&q_dir).map_err(|e| e.to_string())?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&sessions).map_err(|e| e.to_string())?
                    );
                    return Ok(());
                }
                if sessions.is_empty() {
                    println!("Quarantine is empty ({}).", q_dir.display());
                    return Ok(());
                }
                for s in &sessions {
                    println!(
                        "Session {} ({}) — {} item(s)",
                        s.session_id,
                        s.created_at,
                        s.items.len()
                    );
                    for it in &s.items {
                        println!(
                            "  {} ({} • {})",
                            it.original_path.display(),
                            ByteSize::b(it.size_bytes),
                            it.reason
                        );
                    }
                }
                Ok(())
            }
        },
        ProtectCommand::Restore { session, json } => {
            let audit = AuditLog::open(audit_log_dir(&host.home, &guard))
                .map_err(|e| format!("audit log: {e}"))?;
            let summary = restore_quarantine_session(&q_dir, &session, &guard, Some(&audit))
                .map_err(|e| e.to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?
                );
                return Ok(());
            }
            println!(
                "Restored {} item(s) from quarantine session {} ({} error(s)).",
                summary.restored,
                summary.session_id,
                summary.errors.len()
            );
            for e in &summary.errors {
                eprintln!("  error: {e}");
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Probe { json } => cmd_probe(json),
        Commands::SmartCare { dry_run, json } => cmd_smart_care(dry_run, json),
        Commands::SpaceLens { path, top_k, json } => cmd_space_lens(path, top_k, json),
        Commands::Apps { action } => cmd_apps(action),
        Commands::Clutter { action } => cmd_clutter(action),
        Commands::Maintenance { action } => cmd_maintenance(action),
        Commands::Startup { action } => cmd_startup(action),
        Commands::Monitor { once, json } => cmd_monitor(once, json),
        Commands::Cloud { action } => cmd_cloud(action),
        Commands::Privacy { action } => cmd_privacy(action),
        Commands::Protect { action } => cmd_protect(action),
        Commands::Scan {
            module,
            rule,
            dry_run,
            json,
        } => cmd_scan(module, rule, dry_run, json),
        Commands::Clean {
            module,
            rule,
            dry_run,
            yes,
            permanent,
            json,
        } => cmd_clean(module, rule, dry_run, yes, permanent, json),
        Commands::Restore {
            session,
            dry_run,
            json,
        } => cmd_restore(session, dry_run, json),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
