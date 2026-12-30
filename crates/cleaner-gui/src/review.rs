//! Review screen grouping, descending size sorting, friendly rule labels, and compact path
//! formatting for Smart Care and System/Dev Cleanup.

use std::collections::HashMap;
use std::path::Path;

use cleaner_core::model::Candidate;

/// Sort order for Review category groups (items inside each group are always sorted by size ↓).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReviewSort {
    /// Largest total allocated size first (default).
    #[default]
    SizeDesc,
    /// Alphabetical by human-readable group name.
    NameAsc,
    /// Most items first.
    CountDesc,
}

/// One grouped category in a Review screen.
#[derive(Debug)]
pub struct ReviewGroup<'a> {
    /// Raw internal `rule_id` (e.g. `dev.gradle.caches`).
    pub rule_id: String,
    /// Human-readable display title (e.g. `Gradle Caches`).
    pub display_name: String,
    /// Candidates belonging to this group, sorted by allocated size descending.
    pub items: Vec<&'a Candidate>,
    /// Total allocated bytes across all items in this group.
    pub total_allocated: u64,
}

/// Maps internal rule IDs (e.g. `dev.gradle.caches`, `dev.cargo.registry_src`) to clean
/// human-readable titles, falling back to Title-Case conversion for user-defined rules.
pub fn friendly_rule_name(rule_id: &str) -> String {
    match rule_id {
        "sys.user_caches" => "User App Caches".into(),
        "sys.system_caches" => "System Caches".into(),
        "sys.user_logs" => "User Logs (≥ 7d)".into(),
        "sys.system_logs" => "System Logs (≥ 7d)".into(),
        "sys.mail_downloads" => "Mail Downloads".into(),
        "sys.trash" | "sys.user_trash" => if cfg!(target_os = "windows") {
            "Windows Recycle Bin"
        } else {
            "macOS Trash"
        }
        .into(),
        "dev.xcode.derived_data" => "Xcode DerivedData".into(),
        "dev.xcode.archives" => "Xcode Archives".into(),
        "dev.xcode.device_support" => "iOS DeviceSupport".into(),
        "dev.xcode.simulators" | "dev.xcode.simulator_caches" => "CoreSimulator Caches".into(),
        "dev.homebrew.cache" => "Homebrew Cache".into(),
        "dev.cargo.registry_src" => "Cargo Registry Sources".into(),
        "dev.cargo.registry_cache" => "Cargo Registry Archives".into(),
        "dev.cargo.git" => "Cargo Git Checkouts".into(),
        "dev.cargo.target" | "dev.cargo.targets" => "Cargo Project Targets".into(),
        "dev.gradle.caches" => "Gradle Caches".into(),
        "dev.npm.cache" => "npm Cache".into(),
        "dev.pnpm.store" => "pnpm Store".into(),
        "dev.yarn.cache" => "Yarn Cache".into(),
        "dev.docker.raw" | "dev.docker.disk_image" => "Docker Disk Image".into(),
        "dev.cocoapods.cache" => "CocoaPods Cache".into(),
        "dev.flutter.pub_cache" | "dev.dart.pub_cache" => "Flutter / Pub Cache".into(),
        "dev.go.build_cache" => "Go Build Cache".into(),
        other => {
            // Strip leading namespace prefix (`dev.` / `sys.`) and title-case tokens.
            let trimmed = other
                .strip_prefix("dev.")
                .or_else(|| other.strip_prefix("sys."))
                .unwrap_or(other);
            trimmed
                .split(['.', '_', '-'])
                .filter(|w| !w.is_empty())
                .map(|w| {
                    let mut chars = w.chars();
                    match chars.next() {
                        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                        None => String::new(),
                    }
                })
                .collect::<Vec<_>>()
                .join(" ")
        }
    }
}

/// Shortens `/Users/<user>/...` to `~/...` and cleanly middle-truncates long paths to fit
/// within `max_chars` characters while keeping the leading folder and filename readable.
pub fn compact_path(path: &Path, home: &Path, max_chars: usize) -> String {
    let display = if let Ok(rel) = path.strip_prefix(home) {
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~/{}", rel.display())
        }
    } else {
        path.display().to_string()
    };

    let chars: Vec<char> = display.chars().collect();
    if chars.len() <= max_chars || max_chars < 12 {
        return display;
    }

    let head_len = (max_chars - 1) * 4 / 10;
    let tail_len = (max_chars - 1) - head_len;
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

/// Groups, filters, and sorts review candidates.
///
/// * Items inside every group are ALWAYS sorted by `sizes.allocated` descending (tie-broken by path).
/// * Groups are sorted according to `sort` (default [`ReviewSort::SizeDesc`]: largest group first).
pub fn build_review_groups<'a>(
    candidates: &'a [Candidate],
    filter: &str,
    sort: ReviewSort,
) -> Vec<ReviewGroup<'a>> {
    let needle = filter.trim().to_ascii_lowercase();
    let mut by_rule: HashMap<String, Vec<&'a Candidate>> = HashMap::new();

    for c in candidates {
        if !needle.is_empty() {
            let rid = c.rule_id.0.to_ascii_lowercase();
            let friendly = friendly_rule_name(&c.rule_id.0).to_ascii_lowercase();
            let path_str = c.path.to_string_lossy().to_ascii_lowercase();
            if !rid.contains(&needle) && !friendly.contains(&needle) && !path_str.contains(&needle)
            {
                continue;
            }
        }
        by_rule.entry(c.rule_id.0.clone()).or_default().push(c);
    }

    let mut groups: Vec<ReviewGroup<'a>> = by_rule
        .into_iter()
        .map(|(rule_id, mut items)| {
            // Sort items inside every group by allocated size DESC, then logical DESC, then path ASC.
            items.sort_by(|a, b| {
                b.sizes
                    .allocated
                    .cmp(&a.sizes.allocated)
                    .then_with(|| b.sizes.logical.cmp(&a.sizes.logical))
                    .then_with(|| a.path.cmp(&b.path))
            });
            let total_allocated = items.iter().map(|c| c.sizes.allocated).sum();
            let display_name = friendly_rule_name(&rule_id);
            ReviewGroup {
                rule_id,
                display_name,
                items,
                total_allocated,
            }
        })
        .collect();

    match sort {
        ReviewSort::SizeDesc => groups.sort_by(|a, b| {
            b.total_allocated
                .cmp(&a.total_allocated)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        }),
        ReviewSort::NameAsc => groups.sort_by(|a, b| {
            a.display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase())
                .then_with(|| b.total_allocated.cmp(&a.total_allocated))
        }),
        ReviewSort::CountDesc => groups.sort_by(|a, b| {
            b.items
                .len()
                .cmp(&a.items.len())
                .then_with(|| b.total_allocated.cmp(&a.total_allocated))
        }),
    }

    groups
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use cleaner_core::model::{
        ActionKind, Candidate, Confidence, Fingerprint, ModuleId, Risk, RuleId, Sizes,
    };

    use super::*;
    use crate::state::ReviewData;

    fn make_cand(id: u64, rule: &str, path: &str, allocated: u64, risk: Risk) -> Candidate {
        Candidate {
            id,
            module: ModuleId("developer".into()),
            rule_id: RuleId(rule.into()),
            path: PathBuf::from(path),
            fingerprint: Fingerprint {
                dev: 1,
                ino: id,
                mtime_ns: 0,
                ctime_ns: 0,
                size: allocated,
                is_dir: false,
            },
            sizes: Sizes {
                logical: allocated,
                allocated,
            },
            risk,
            confidence: Confidence::High,
            action: ActionKind::Trash,
            reason: "test".into(),
            requires_closed: Vec::new(),
            report_only: false,
        }
    }

    #[test]
    fn groups_and_items_sort_descending_by_allocated_size() {
        let candidates = vec![
            make_cand(1, "dev.npm.cache", "/Users/u/.npm/tiny", 4096, Risk::Safe),
            make_cand(
                2,
                "dev.gradle.caches",
                "/Users/u/.gradle/zero",
                0,
                Risk::Safe,
            ),
            make_cand(
                3,
                "dev.gradle.caches",
                "/Users/u/.gradle/huge",
                4_100_000_000,
                Risk::Safe,
            ),
            make_cand(
                4,
                "dev.gradle.caches",
                "/Users/u/.gradle/small",
                4096,
                Risk::Safe,
            ),
            make_cand(
                5,
                "dev.cargo.registry_src",
                "/Users/u/.cargo/src",
                500_000_000,
                Risk::Safe,
            ),
        ];

        let groups = build_review_groups(&candidates, "", ReviewSort::SizeDesc);
        assert_eq!(groups.len(), 3);
        assert_eq!(groups[0].rule_id, "dev.gradle.caches");
        assert_eq!(groups[1].rule_id, "dev.cargo.registry_src");
        assert_eq!(groups[2].rule_id, "dev.npm.cache");

        // Inside `dev.gradle.caches`, largest (4.1 GB) must come before 4 KiB and 0 B.
        let gradle_sizes: Vec<u64> = groups[0].items.iter().map(|c| c.sizes.allocated).collect();
        assert_eq!(gradle_sizes, vec![4_100_000_000, 4096, 0]);
    }

    #[test]
    fn collapse_state_toggling_and_default_largest_expansion() {
        let mut review = ReviewData {
            candidates: vec![
                make_cand(1, "dev.npm.cache", "/a", 10_000, Risk::Safe),
                make_cand(2, "dev.gradle.caches", "/b", 9_000_000, Risk::Safe),
            ],
            ..ReviewData::default()
        };
        review.init_default_expansion();
        assert!(review.expanded_groups.contains("dev.gradle.caches"));
        assert!(!review.expanded_groups.contains("dev.npm.cache"));

        review.toggle_group_expanded("dev.gradle.caches");
        assert!(!review.expanded_groups.contains("dev.gradle.caches"));

        review.expand_all();
        assert_eq!(review.expanded_groups.len(), 2);

        review.collapse_all();
        assert!(review.expanded_groups.is_empty());
    }

    #[test]
    fn friendly_rule_name_maps_known_and_custom_ids() {
        assert_eq!(friendly_rule_name("dev.gradle.caches"), "Gradle Caches");
        assert_eq!(
            friendly_rule_name("dev.cargo.registry_src"),
            "Cargo Registry Sources"
        );
        assert_eq!(friendly_rule_name("sys.user_caches"), "User App Caches");
        assert_eq!(
            friendly_rule_name("dev.custom_tool.tmp_dir"),
            "Custom Tool Tmp Dir"
        );
    }

    #[test]
    fn compact_path_shortens_home_and_truncates_middle() {
        let home = Path::new("/Users/alice");
        assert_eq!(
            compact_path(Path::new("/Users/alice/Downloads/foo.dmg"), home, 60),
            "~/Downloads/foo.dmg"
        );
        let long = Path::new(
            "/Users/alice/Library/Caches/com.example.very.long.bundle.identifier/subdir/payload.bin",
        );
        let short = compact_path(long, home, 40);
        assert!(short.starts_with("~/Library/"));
        assert!(short.contains('…'));
        assert!(short.ends_with("payload.bin"));
        assert!(short.chars().count() <= 40);
    }
}
