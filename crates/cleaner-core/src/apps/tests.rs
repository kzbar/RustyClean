//! Tests for app inventory, Mach-O slice inspection, leftover confidence scoring
//! (with `insta` snapshots), shared-prefix demotion, `com.apple.*` exclusion,
//! orphan detection, and updater parsers inside `RUSTYCLEAN_JAIL`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::leftovers::{discover_leftovers, find_orphans};
use super::updater::{parse_brew_outdated_json, parse_sparkle_appcast_xml, version_is_newer};
use super::*;

struct MockPlatform {
    team_id: Option<String>,
    groups_by_bundle: std::collections::HashMap<PathBuf, Vec<String>>,
    ls_known: HashSet<String>,
}

impl AppPlatform for MockPlatform {
    fn code_sign_info(&self, bundle: &Path) -> CodeSignInfo {
        CodeSignInfo {
            team_id: self.team_id.clone(),
            app_groups: self
                .groups_by_bundle
                .get(bundle)
                .cloned()
                .unwrap_or_default(),
        }
    }
    fn urls_for_bundle_id(&self, bundle_id: &str) -> Vec<PathBuf> {
        if self.ls_known.contains(bundle_id) {
            vec![PathBuf::from("/Applications/Registered.app")]
        } else {
            Vec::new()
        }
    }
    fn pkg_receipt_files(&self, _bundle_id: &str) -> Vec<PathBuf> {
        Vec::new()
    }
    fn terminate_app(&self, _bundle_id: &str) -> io::Result<bool> {
        Ok(true)
    }
    fn bootout_launch_agent(&self, _plist_path: &Path, _uid: u32) -> io::Result<()> {
        Ok(())
    }
}

fn write_fake_app(
    dir: &Path,
    folder_name: &str,
    bundle_id: &str,
    app_name: &str,
    mas: bool,
) -> PathBuf {
    let app = dir.join(folder_name);
    fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
    let plist_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>{bundle_id}</string>
  <key>CFBundleName</key><string>{app_name}</string>
  <key>CFBundleShortVersionString</key><string>1.2.3</string>
  <key>CFBundleExecutable</key><string>{app_name}</string>
</dict></plist>"#
    );
    fs::write(app.join("Contents/Info.plist"), plist_xml).unwrap();
    // Write a minimal valid x86_64 64-bit Mach-O header (magic + cputype).
    let mut macho = vec![0u8; 32];
    macho[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    macho[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    fs::write(app.join("Contents/MacOS").join(app_name), macho).unwrap();
    if mas {
        fs::create_dir_all(app.join("Contents/_MASReceipt")).unwrap();
        fs::write(app.join("Contents/_MASReceipt/receipt"), b"mas").unwrap();
    }
    app
}

#[derive(Serialize)]
struct SnapshotLeftover {
    rel_path: String,
    category: String,
    confidence: crate::model::Confidence,
    reason: String,
    is_launch_agent: bool,
}

#[test]
fn leftover_confidence_scoring_demotion_and_apple_exclusion_snapshot() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let apps_dir = jail_path.join("Applications");
    fs::create_dir_all(&apps_dir).unwrap();

    // Two apps from the same vendor (`com.acme.*`) sharing one group container.
    let acme_draw = write_fake_app(
        &apps_dir,
        "AcmeDraw.app",
        "com.acme.Draw",
        "AcmeDraw",
        false,
    );
    let acme_note = write_fake_app(&apps_dir, "AcmeNote.app", "com.acme.Note", "AcmeNote", true);

    // Populate Library leftovers.
    fs::create_dir_all(home.join("Library/Caches/com.acme.Draw")).unwrap();
    fs::create_dir_all(home.join("Library/Caches/com.acme.Draw.helper")).unwrap();
    fs::create_dir_all(home.join("Library/Caches/com.apple.Safari")).unwrap();
    fs::create_dir_all(home.join("Library/Preferences")).unwrap();
    fs::write(home.join("Library/Preferences/com.acme.Draw.plist"), b"x").unwrap();
    fs::create_dir_all(home.join("Library/Application Support/AcmeDraw")).unwrap();
    fs::create_dir_all(home.join("Library/Group Containers/TEAM123.com.acme.shared")).unwrap();
    fs::create_dir_all(home.join("Library/Group Containers/TEAM123.com.acme.drawonly")).unwrap();
    fs::create_dir_all(home.join("Library/LaunchAgents")).unwrap();
    let la_plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.acme.draw.agent</string>
  <key>Program</key><string>{}/Contents/MacOS/AcmeDraw</string>
</dict></plist>"#,
        acme_draw.display()
    );
    fs::write(
        home.join("Library/LaunchAgents/com.acme.draw.agent.plist"),
        la_plist,
    )
    .unwrap();

    let mut groups = std::collections::HashMap::new();
    groups.insert(
        acme_draw.clone(),
        vec![
            "TEAM123.com.acme.shared".into(),
            "TEAM123.com.acme.drawonly".into(),
        ],
    );
    groups.insert(acme_note.clone(), vec!["TEAM123.com.acme.shared".into()]);

    let platform = MockPlatform {
        team_id: Some("TEAM123".into()),
        groups_by_bundle: groups,
        ls_known: HashSet::new(),
    };

    let installed = scan_installed_apps(&[apps_dir], &platform, &HashSet::new(), false);
    assert_eq!(installed.len(), 2);
    assert_eq!(installed[0].slices.label(), "Intel");
    assert!(!installed[0].is_mas);
    assert!(installed[1].is_mas);

    let leftovers = discover_leftovers(&installed[0], &installed, &home, false, &platform);
    // Ensure com.apple.Safari and the shared group container are strictly excluded.
    assert!(
        !leftovers
            .iter()
            .any(|l| l.path.to_string_lossy().contains("com.apple."))
    );
    assert!(
        !leftovers
            .iter()
            .any(|l| l.path.to_string_lossy().contains("com.acme.shared"))
    );

    let snap: Vec<SnapshotLeftover> = leftovers
        .into_iter()
        .map(|l| SnapshotLeftover {
            rel_path: l
                .path
                .strip_prefix(&home)
                .unwrap()
                .to_string_lossy()
                .into_owned(),
            category: l.category,
            confidence: l.confidence,
            reason: l.reason,
            is_launch_agent: l.is_launch_agent,
        })
        .collect();

    insta::assert_json_snapshot!(snap, @r###"
    [
      {
        "rel_path": "Library/Caches/com.acme.Draw",
        "category": "Library/Caches",
        "confidence": "high",
        "reason": "exact bundle identifier match",
        "is_launch_agent": false
      },
      {
        "rel_path": "Library/Group Containers/TEAM123.com.acme.drawonly",
        "category": "Library/Group Containers",
        "confidence": "high",
        "reason": "unshared app-group container from entitlements",
        "is_launch_agent": false
      },
      {
        "rel_path": "Library/LaunchAgents/com.acme.draw.agent.plist",
        "category": "Library/LaunchAgents",
        "confidence": "high",
        "reason": "launchd plist executes binary inside app bundle",
        "is_launch_agent": true
      },
      {
        "rel_path": "Library/Preferences/com.acme.Draw.plist",
        "category": "Library/Preferences",
        "confidence": "high",
        "reason": "exact bundle identifier match",
        "is_launch_agent": false
      },
      {
        "rel_path": "Library/Caches/com.acme.Draw.helper",
        "category": "Library/Caches",
        "confidence": "medium",
        "reason": "bundle identifier prefix match",
        "is_launch_agent": false
      },
      {
        "rel_path": "Library/Application Support/AcmeDraw",
        "category": "Library/Application Support",
        "confidence": "low",
        "reason": "Application Support folder matches app name",
        "is_launch_agent": false
      }
    ]
    "###);
}

#[test]
fn orphan_detection_excludes_installed_apple_and_ls_registered() {
    let jail = tempfile::tempdir().unwrap();
    let home = fs::canonicalize(jail.path()).unwrap().join("home");
    fs::create_dir_all(home.join("Library/Caches/com.deleted.OldApp")).unwrap();
    fs::create_dir_all(home.join("Library/Caches/com.apple.Finder")).unwrap();
    fs::create_dir_all(home.join("Library/Caches/com.registered.ViaLS")).unwrap();
    fs::create_dir_all(home.join("Library/Group Containers/group.com.shared.suite")).unwrap();

    let mut ls_known = HashSet::new();
    ls_known.insert("com.registered.ViaLS".into());
    let platform = MockPlatform {
        team_id: None,
        groups_by_bundle: std::collections::HashMap::new(),
        ls_known,
    };

    // min_age_days = 0 for synthetic freshly-created fixture.
    let orphans = find_orphans(&home, &[], &platform, &HashSet::new(), 0);
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].bundle_id, "com.deleted.OldApp");
}

#[test]
fn updater_parses_brew_json_and_sparkle_xml() {
    let brew_json = r#"{
        "formulae": [{"name": "ripgrep", "installed_versions": ["14.0.0"], "current_version": "14.1.1", "pinned": false}],
        "casks": [{"name": "raycast", "installed_versions": ["1.80.0"], "current_version": "1.85.2"}]
    }"#;
    let rep = parse_brew_outdated_json(brew_json).unwrap();
    assert_eq!(rep.total(), 2);
    assert_eq!(rep.formulae[0].name, "ripgrep");
    assert_eq!(rep.casks[0].name, "raycast");

    let xml = r#"<rss><channel><item>
      <enclosure url="https://example.com/App-2.10.0.dmg" sparkle:shortVersionString="2.10.0" />
    </item></channel></rss>"#;
    let (ver, url) = parse_sparkle_appcast_xml(xml).unwrap();
    assert_eq!(ver, "2.10.0");
    assert_eq!(url, "https://example.com/App-2.10.0.dmg");
    assert!(version_is_newer("2.10.0", "2.9.4"));
    assert!(!version_is_newer("2.9.4", "2.10.0"));
}
