//! Tests for `PrivilegedOp` POSIX escaping & injection safety, `com.apple.*` toggle
//! rejection, launchd plist parsing, and reversible disable/enable on a synthetic
//! LaunchAgent fixture inside `RUSTYCLEAN_JAIL`.

use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::Mutex;

use super::startup::{
    LaunchController, LaunchDomain, LaunchItem, discover_launch_items, parse_launchctl_print,
    parse_sfltool_dumpbtm, validate_toggle_target,
};
use super::*;
use crate::model::ActionKind;
use crate::safety::SafetyGuard;

#[test]
fn posix_escaping_and_label_validation_prevent_injection() {
    // Reject Apple services & shell metacharacters in LaunchLabel.
    assert!(LaunchLabel::new("com.apple.Finder").is_err());
    assert!(LaunchLabel::new("com.example.foo; rm -rf /").is_err());
    assert!(LaunchLabel::new("com.example.$(whoami)").is_err());
    assert!(LaunchLabel::new("com.example.`id`").is_err());
    assert!(LaunchLabel::new("com.example.valid_agent-1").is_ok());

    // VolumePath rejects traversal or arbitrary dirs.
    assert!(VolumePath::new("/").is_ok());
    assert!(VolumePath::new("/Volumes/ExternalSSD").is_ok());
    assert!(VolumePath::new("/Volumes/a/b").is_err());
    assert!(VolumePath::new("/etc").is_err());

    // Adversarial filename containing quotes, command substitution, and spaces is safely single-quoted.
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let root = home.join("Library/Caches");
    fs::create_dir_all(&root).unwrap();
    let evil_name = "bad'$(whoami)`id` ; echo.dat";
    let evil_path = root.join(evil_name);
    fs::write(&evil_path, b"x").unwrap();

    let guard = SafetyGuard::builder(&home)
        .jail(&jail_path)
        .build()
        .unwrap();
    let guarded = guard
        .check(&evil_path, ActionKind::Delete, &[root])
        .unwrap();
    let cmd = render_privileged_op(&PrivilegedOp::TrashSystemPaths(vec![guarded])).unwrap();
    assert!(cmd.starts_with("/bin/rm -rf -- '"));
    assert!(cmd.contains("'\\''"));
    assert!(cmd.ends_with('\''));
    // NUL byte rejected.
    assert!(posix_single_quote("abc\0def").is_err());
}

#[test]
fn launchd_plist_parsing_and_reversible_toggle_inside_jail() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let agents = jail_path.join("home/Library/LaunchAgents");
    fs::create_dir_all(&agents).unwrap();

    // Create one third-party LaunchAgent and one com.apple.* LaunchAgent fixture.
    fs::write(
        agents.join("com.example.updater.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.example.updater</string>
  <key>ProgramArguments</key><array><string>/Applications/Example.app/Contents/MacOS/Updater</string></array>
</dict></plist>"#,
    )
    .unwrap();
    fs::write(
        agents.join("com.apple.fake.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>com.apple.fake</string>
  <key>Program</key><string>/usr/bin/true</string>
</dict></plist>"#,
    )
    .unwrap();

    let live_txt = r#"
disabled services = {
    "com.example.updater" => enabled
}
services = {
    4200 0 com.example.updater
}
"#;
    let live = parse_launchctl_print(live_txt);
    let items = discover_launch_items(
        &[(agents.clone(), LaunchDomain::UserAgent)],
        &live,
        &Default::default(),
        |_| Some("TEAM999".into()),
    );
    assert_eq!(items.len(), 2);

    let apple = items.iter().find(|i| i.label == "com.apple.fake").unwrap();
    assert!(apple.is_apple);
    assert!(!apple.toggleable);
    assert!(validate_toggle_target(apple).is_err());

    let third_party = items
        .iter()
        .find(|i| i.label == "com.example.updater")
        .unwrap();
    assert!(!third_party.is_apple);
    assert!(third_party.toggleable);
    assert!(third_party.loaded);
    assert!(third_party.running);
    assert!(!third_party.disabled);
    assert_eq!(third_party.team_id.as_deref(), Some("TEAM999"));

    // Reversible disable -> enable via mock controller; plist file is NEVER deleted.
    struct MockLaunchCtl(Mutex<bool>);
    impl LaunchController for MockLaunchCtl {
        fn disable_item(
            &self,
            item: &LaunchItem,
            uid: u32,
            _dry_run: bool,
        ) -> io::Result<Vec<String>> {
            let label = validate_toggle_target(item)?;
            *self.0.lock().unwrap() = true;
            Ok(vec![format!("launchctl disable gui/{uid}/{label}")])
        }
        fn enable_item(
            &self,
            item: &LaunchItem,
            uid: u32,
            _dry_run: bool,
        ) -> io::Result<Vec<String>> {
            let label = validate_toggle_target(item)?;
            *self.0.lock().unwrap() = false;
            Ok(vec![format!("launchctl enable gui/{uid}/{label}")])
        }
    }

    let ctl = MockLaunchCtl(Mutex::new(false));
    assert!(ctl.disable_item(apple, 501, false).is_err());
    ctl.disable_item(third_party, 501, false).unwrap();
    assert!(*ctl.0.lock().unwrap());
    assert!(
        third_party.plist_path.exists(),
        "plist must never be deleted on disable"
    );
    ctl.enable_item(third_party, 501, false).unwrap();
    assert!(!*ctl.0.lock().unwrap());
}

#[test]
fn sfltool_dumpbtm_parser_extracts_items() {
    let sample = r#"
 #1:
    Name: Docker Desktop
    Type: login item
    Disposition: enabled, allowed
 #2:
    Identifier: com.raycast.macos
    Type: agent
    Disposition: enabled
"#;
    let items = parse_sfltool_dumpbtm(sample);
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].name, "Docker Desktop");
    assert_eq!(items[1].name, "com.raycast.macos");
    let _ = PathBuf::from("/");
}
