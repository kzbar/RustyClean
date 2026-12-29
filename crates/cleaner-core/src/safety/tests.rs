//! Safety tests: deny-list tables, guard behaviour, and property-based escape tests.
//!
//! Run with `cargo nextest run -p cleaner-core safety::`.

use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use tempfile::TempDir;

use super::*;
use crate::model::ActionKind;
use crate::path::{PathKey, lexical_normalize};

const FAKE_HOME: &str = "/Users/tester";

fn builtin() -> DenyList {
    DenyList::builtin(Path::new(FAKE_HOME)).unwrap()
}

fn denied(list: &DenyList, path: &str, action: ActionKind) -> bool {
    list.matches(&PathKey::new(Path::new(path)).unwrap(), action)
        .is_some()
}

// ----------------------------------------------------------------------------------------
// Deny-list tables
// ----------------------------------------------------------------------------------------

/// Every built-in entry blocks a representative path for every action in its scope.
#[test]
fn every_builtin_entry_blocks_every_action() {
    let list = builtin();
    for entry in list.entries() {
        let samples: Vec<PathKey> = match &entry.rule {
            DenyRule::Subtree { root, .. } => {
                let mut deep = root.components().to_vec();
                deep.push("zz_sample".into());
                vec![root.clone(), key_from(&deep)]
            }
            DenyRule::Exact(p) => vec![p.clone()],
            DenyRule::ExactChildrenOf(p) => {
                let mut child = p.components().to_vec();
                child.push("zz_child".into());
                vec![key_from(&child)]
            }
            DenyRule::ComponentSuffix(sfx) => vec![
                key_from(&["users".into(), "tester".into(), format!("lib{sfx}")]),
                key_from(&[
                    "volumes".into(),
                    "x".into(),
                    format!("lib{sfx}"),
                    "inner".into(),
                ]),
            ],
        };
        for sample in samples {
            for action in ActionKind::ALL {
                let blocked = list.matches(&sample, action).is_some();
                let expect = match entry.scope {
                    DenyScope::All => true,
                    DenyScope::AllExceptEvict => action != ActionKind::Evict,
                };
                if expect {
                    assert!(
                        blocked,
                        "{sample:?} not blocked for {action:?} ({})",
                        entry.reason
                    );
                }
            }
        }
    }
}

fn key_from(components: &[String]) -> PathKey {
    let mut p = PathBuf::from("/");
    p.extend(components);
    PathKey::new(&p).unwrap()
}

#[test]
fn critical_paths_are_denied() {
    let list = builtin();
    for p in [
        "/",
        "/System",
        "/System/Library/CoreServices/Finder.app",
        "/System/Volumes/Data/Users/tester/Documents",
        "/bin/ls",
        "/sbin/launchd",
        "/usr",
        "/usr/bin/true",
        "/usr/lib/dyld",
        "/usr/local",
        "/usr/local/bin/brew",
        "/opt/homebrew/Cellar/foo",
        "/private/etc/hosts",
        "/etc/hosts",
        "/private/var/db/receipts",
        "/Library/Apple/System",
        "/Library/Keychains/System.keychain",
        "/Library",
        "/Library/Caches",
        "/Applications",
        "/Users",
        "/Users/tester",
        "/Users/someoneelse",
        "/Users/tester/Documents",
        "/Users/tester/Library",
        "/Users/tester/Library/Caches",
        "/Users/tester/Library/Keychains/login.keychain-db",
        "/Users/tester/.ssh/id_ed25519",
        "/Users/tester/Library/Mail/V10",
        "/Users/tester/Pictures/Photos Library.photoslibrary/database/Photos.sqlite",
        "/Volumes/Backup",
        "/Volumes/Backup/Backups.backupdb/mac/latest",
        "/Users/tester/Library/Application Support/RustyClean/config.toml",
        "/Users/tester/Library/Logs/RustyClean/audit-2026-12.jsonl",
    ] {
        for action in ActionKind::ALL {
            assert!(
                denied(&list, p, action),
                "{p} must be denied for {action:?}"
            );
        }
    }
}

#[test]
fn cleanable_paths_are_not_denylisted() {
    let list = builtin();
    for p in [
        "/Users/tester/Library/Caches/com.example.app",
        "/Users/tester/Library/Developer/Xcode/DerivedData/Foo-abc",
        "/Users/tester/Library/Logs/DiagnosticReports/x.ips",
        "/Users/tester/.Trash/old.zip",
        "/Library/Caches/com.example.daemon",
        "/usr/local/var/log/foo.log",
        "/Applications/Example.app",
        "/private/var/folders/ab/cd/C/com.example",
        "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/x.pdf",
    ] {
        assert!(!denied(&list, p, ActionKind::Trash), "{p} wrongly denied");
    }
}

#[test]
fn cloud_roots_allow_only_evict() {
    let list = builtin();
    for p in [
        "/Users/tester/Library/Mobile Documents/com~apple~CloudDocs/a.pdf",
        "/Users/tester/Library/CloudStorage/GoogleDrive-x/My Drive/b.mov",
    ] {
        assert!(denied(&list, p, ActionKind::Trash));
        assert!(denied(&list, p, ActionKind::Delete));
        assert!(denied(&list, p, ActionKind::ThinBinary));
        assert!(!denied(&list, p, ActionKind::Evict));
    }
}

#[test]
fn deny_matching_is_case_and_unicode_insensitive() {
    let list = builtin();
    assert!(denied(&list, "/sYsTeM/library", ActionKind::Trash));
    assert!(denied(
        &list,
        "/USERS/TESTER/.SSH/config",
        ActionKind::Trash
    ));
    // NFD-decomposed "Phötos" + upper-case suffix.
    assert!(denied(
        &list,
        "/Users/tester/Pictures/Pho\u{308}tos.PHOTOSLIBRARY/x",
        ActionKind::Trash
    ));
}

#[test]
fn deny_list_is_additive() {
    let mut list = builtin();
    let before = list.entries().len();
    list.add_subtree(Path::new("/Applications/Running.app"), "running")
        .unwrap();
    assert_eq!(list.entries().len(), before + 1);
    assert!(denied(
        &list,
        "/Applications/Running.app/Contents/MacOS/x",
        ActionKind::Trash
    ));
    assert!(list.entries()[..before].iter().all(|e| e.builtin));
}

// ----------------------------------------------------------------------------------------
// Guard fixtures
// ----------------------------------------------------------------------------------------

/// A jail containing a fake home with an allow-listed cache root and adversarial links.
struct Fixture {
    _jail: TempDir,
    _outside: TempDir,
    jail: PathBuf,
    home: PathBuf,
    allow_root: PathBuf,
    outside: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let jail_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let jail = std::fs::canonicalize(jail_dir.path()).unwrap();
        let outside = std::fs::canonicalize(outside_dir.path()).unwrap();
        let home = jail.join("home");
        let allow_root = home.join("Library/Caches");
        std::fs::create_dir_all(allow_root.join("a/b")).unwrap();
        std::fs::create_dir_all(home.join("Documents")).unwrap();
        std::fs::write(allow_root.join("a/f.bin"), b"data").unwrap();
        std::fs::write(home.join("Documents/secret.txt"), b"keep").unwrap();
        std::fs::write(outside.join("victim.txt"), b"keep").unwrap();
        // Adversarial links inside the allow root.
        symlink(&outside, allow_root.join("escape")).unwrap(); // dir symlink out of jail
        symlink("/System", allow_root.join("sys")).unwrap(); // dir symlink into the OS
        symlink("..", allow_root.join("up")).unwrap(); // relative dir symlink upward
        symlink(home.join("Documents"), allow_root.join("docs")).unwrap(); // sibling escape
        symlink("/etc/hosts", allow_root.join("hosts_link")).unwrap(); // leaf link to OS file
        Self {
            _jail: jail_dir,
            _outside: outside_dir,
            jail,
            home,
            allow_root,
            outside,
        }
    }

    fn guard(&self) -> SafetyGuard {
        SafetyGuard::builder(&self.home)
            .jail(&self.jail)
            .build()
            .unwrap()
    }

    fn roots(&self) -> Vec<PathBuf> {
        vec![self.allow_root.clone()]
    }
}

#[test]
fn guard_requires_jail_in_tests() {
    let err = SafetyGuard::builder("/Users/tester")
        .ignore_env_jail()
        .build()
        .unwrap_err();
    assert!(matches!(err, BuildError::JailRequired));
}

#[test]
fn guard_rejects_overly_broad_jail() {
    for jail in ["/", "/tmp"] {
        let err = SafetyGuard::builder("/Users/tester")
            .jail(jail)
            .build()
            .unwrap_err();
        assert!(matches!(err, BuildError::Jail { .. }), "{jail}: {err:?}");
    }
}

#[test]
fn guard_allows_regular_items_inside_allow_root() {
    let fx = Fixture::new();
    let guard = fx.guard();
    for rel in ["a", "a/b", "a/f.bin"] {
        let g = guard
            .check(&fx.allow_root.join(rel), ActionKind::Trash, &fx.roots())
            .unwrap();
        assert_eq!(g.resolved(), fx.allow_root.join(rel));
        assert_eq!(g.action(), ActionKind::Trash);
    }
}

#[test]
fn guard_rejects_allow_root_itself_and_outside_paths() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let roots = fx.roots();
    assert!(matches!(
        guard.check(&fx.allow_root, ActionKind::Trash, &roots),
        Err(Violation::DenyListed { .. } | Violation::NotInAllowList { .. })
    ));
    assert!(matches!(
        guard.check(
            &fx.home.join("Documents/secret.txt"),
            ActionKind::Trash,
            &roots
        ),
        Err(Violation::NotInAllowList { .. })
    ));
    assert!(matches!(
        guard.check(&fx.outside.join("victim.txt"), ActionKind::Trash, &roots),
        Err(Violation::OutsideJail { .. })
    ));
    assert!(matches!(
        guard.check(Path::new("/etc/hosts"), ActionKind::Trash, &roots),
        Err(Violation::DenyListed { .. })
    ));
}

#[test]
fn guard_never_follows_directory_symlinks_out() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let roots = fx.roots();
    assert!(matches!(
        guard.check(
            &fx.allow_root.join("escape/victim.txt"),
            ActionKind::Delete,
            &roots
        ),
        Err(Violation::OutsideJail { .. })
    ));
    assert!(matches!(
        guard.check(
            &fx.allow_root.join("sys/Library"),
            ActionKind::Delete,
            &roots
        ),
        Err(Violation::DenyListed { .. })
    ));
    assert!(matches!(
        guard.check(
            &fx.allow_root.join("docs/secret.txt"),
            ActionKind::Delete,
            &roots
        ),
        Err(Violation::NotInAllowList { .. })
    ));
}

#[test]
fn guard_targets_leaf_symlink_itself_not_its_target() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let link = fx.allow_root.join("hosts_link");
    let g = guard.check(&link, ActionKind::Trash, &fx.roots()).unwrap();
    assert_eq!(g.resolved(), link);
    assert!(
        std::fs::symlink_metadata(g.resolved())
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

#[test]
fn guard_reports_missing_and_invalid_paths() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let roots = fx.roots();
    assert!(matches!(
        guard.check(&fx.allow_root.join("nope"), ActionKind::Trash, &roots),
        Err(Violation::NotFound { .. })
    ));
    assert!(matches!(
        guard.check(&fx.allow_root.join("nodir/x"), ActionKind::Trash, &roots),
        Err(Violation::Unresolvable { .. })
    ));
    assert!(matches!(
        guard.check(Path::new("relative/path"), ActionKind::Trash, &roots),
        Err(Violation::InvalidPath(_))
    ));
    assert!(matches!(
        guard.check(Path::new("/../../etc"), ActionKind::Trash, &roots),
        Err(Violation::InvalidPath(_))
    ));
}

#[test]
fn guard_honours_dynamic_denies() {
    let fx = Fixture::new();
    let guard = SafetyGuard::builder(&fx.home)
        .jail(&fx.jail)
        .deny_subtree(fx.allow_root.join("a"), "owned by a running app")
        .build()
        .unwrap();
    assert!(matches!(
        guard.check(
            &fx.allow_root.join("a/f.bin"),
            ActionKind::Trash,
            &fx.roots()
        ),
        Err(Violation::DenyListed {
            reason: "owned by a running app",
            ..
        })
    ));
}

#[test]
fn sip_flag_is_detected_on_system_binaries() {
    // Read-only metadata probe; /usr/bin is SIP-restricted on every supported macOS.
    if cfg!(target_os = "macos") {
        assert!(guard::sip_flag_of(Path::new("/usr/bin")).unwrap());
    }
}

// ----------------------------------------------------------------------------------------
// Property tests
// ----------------------------------------------------------------------------------------

fn protected_anchor() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "/System",
        "/System/Library/CoreServices",
        "/System/Volumes/Data",
        "/bin",
        "/sbin",
        "/usr/bin",
        "/usr/lib",
        "/usr/libexec",
        "/usr/share",
        "/private/etc",
        "/etc",
        "/private/var/db",
        "/var/db",
        "/Library/Apple",
        "/Library/Keychains",
        "/usr/local/bin",
        "/opt/homebrew/Cellar",
        "/Users/tester/.ssh",
        "/Users/tester/.gnupg",
        "/Users/tester/Library/Keychains",
        "/Users/tester/Library/Mail",
        "/Users/tester/Pictures/Photos Library.photoslibrary",
        "/Volumes/Backup/Backups.backupdb",
        "/Users/tester/Library/Application Support/RustyClean",
    ])
}

fn name_component() -> impl Strategy<Value = String> {
    prop_oneof![
        "[A-Za-z0-9 _.-]{1,12}".prop_filter("not a dot segment", |s| s != "." && s != ".."),
        Just("Caf\u{e9}".to_string()),
        Just("Cafe\u{301}".to_string()),
        Just("\u{65e5}\u{672c}".to_string()),
    ]
}

/// Noise that is lexically neutral: `.` or `<name>/..`.
fn noise() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        Just(vec![]),
        Just(vec![".".to_string()]),
        name_component().prop_map(|n| vec![n, "..".to_string()]),
    ]
}

fn mutate_case(s: &str, seed: u64) -> String {
    s.chars()
        .enumerate()
        .map(|(i, c)| {
            if seed >> (i % 64) & 1 == 1 {
                c.to_uppercase().collect::<String>()
            } else {
                c.to_lowercase().collect::<String>()
            }
        })
        .collect()
}

/// 10 000 cases: any case-mutated protected anchor + random suffix + lexical noise is denied
/// for every action.
#[test]
fn prop_denylist_has_no_escapes() {
    let list = builtin();
    let mut runner = TestRunner::new(Config {
        cases: 10_000,
        ..Config::default()
    });
    let strategy = (
        protected_anchor(),
        any::<u64>(),
        prop::collection::vec((noise(), name_component()), 0..6),
    );
    runner
        .run(&strategy, |(anchor, seed, suffix)| {
            let mut path = mutate_case(anchor, seed);
            for (noise, name) in suffix {
                for n in noise {
                    path.push('/');
                    path.push_str(&n);
                }
                path.push('/');
                path.push_str(&name);
            }
            let key = PathKey::new(Path::new(&path)).unwrap();
            for action in ActionKind::ALL {
                prop_assert!(
                    list.matches(&key, action).is_some(),
                    "{path} escaped the deny-list for {action:?}"
                );
            }
            Ok(())
        })
        .unwrap();
}

fn walk_component() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "a",
        "b",
        "A",
        "f.bin",
        "escape",
        "sys",
        "up",
        "docs",
        "hosts_link",
        "..",
        ".",
        "nope",
        "Caches",
        "Library",
        "Documents",
        "secret.txt",
        "victim.txt",
    ])
}

/// Whatever path an attacker builds from the allow root (through `..`, dir symlinks out
/// of the jail, into `/System`, upward, sideways), an authorization implies the resolved
/// path is strictly inside the allow root and the jail, exists, contains no unresolved
/// directory symlink in its parent chain, and is not deny-listed.
#[test]
fn prop_guard_never_authorizes_outside_allow_root() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let roots = fx.roots();
    let allow_key = PathKey::new(&std::fs::canonicalize(&fx.allow_root).unwrap()).unwrap();
    let jail_key = PathKey::new(&fx.jail).unwrap();
    let list = guard.deny_list().clone();

    let mut runner = TestRunner::new(Config {
        cases: 4_000,
        ..Config::default()
    });
    let strategy = (
        prop::collection::vec(walk_component(), 0..7),
        prop::sample::select(ActionKind::ALL.to_vec()),
    );
    runner
        .run(&strategy, |(components, action)| {
            let mut path = fx.allow_root.clone();
            path.extend(components);
            if let Ok(g) = guard.check(&path, action, &roots) {
                let resolved = g.resolved();
                let key = PathKey::new(resolved).unwrap();
                prop_assert!(
                    key.is_strictly_under(&allow_key),
                    "{path:?} -> {resolved:?}"
                );
                prop_assert!(key.is_strictly_under(&jail_key), "{path:?} -> {resolved:?}");
                prop_assert!(list.matches(&key, action).is_none());
                prop_assert!(std::fs::symlink_metadata(resolved).is_ok());
                let parent = resolved.parent().unwrap();
                prop_assert_eq!(std::fs::canonicalize(parent).unwrap(), parent.to_path_buf());
                prop_assert_eq!(lexical_normalize(resolved).unwrap(), resolved.to_path_buf());
            }
            Ok(())
        })
        .unwrap();
}

/// Arbitrary absolute junk never panics the guard and is never authorized.
#[test]
fn prop_guard_rejects_arbitrary_paths() {
    let fx = Fixture::new();
    let guard = fx.guard();
    let roots = fx.roots();
    let mut runner = TestRunner::new(Config {
        cases: 4_000,
        ..Config::default()
    });
    runner
        .run(&"/[\\PC/.]{0,80}", |junk| {
            for action in ActionKind::ALL {
                prop_assert!(guard.check(Path::new(&junk), action, &roots).is_err());
            }
            Ok(())
        })
        .unwrap();
}
