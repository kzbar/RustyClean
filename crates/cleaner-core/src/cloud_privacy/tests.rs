//! Tests for Cloud Storage evict-only protocol (`not uploaded` never actionable,
//! `Mobile Documents` denies Delete/Trash while allowing Evict) and Browser Privacy
//! (Chromium `Local State`, Firefox `profiles.ini`, mocked running-browser blocking)
//! inside `RUSTYCLEAN_JAIL`.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::Path;

use super::cloud::{
    CloudFileStatus, CloudProbe, CloudSyncStatus, EvictOutcome, authorize_evict, scan_cloud,
};
use super::privacy::{
    BrowserKind, PrivacyCategory, parse_chromium_local_state, parse_firefox_profiles_ini,
    scan_browser_privacy,
};
use crate::model::{ActionKind, Risk};
use crate::safety::{SafetyGuard, Violation};

struct MockCloudProbe;
impl CloudProbe for MockCloudProbe {
    fn probe(&self, path: &Path) -> CloudFileStatus {
        let name = path.to_string_lossy();
        if name.contains("unsynced") {
            CloudFileStatus {
                dataless: false,
                is_uploaded: false,
                has_upload_error: false,
                is_downloaded: true,
            }
        } else if name.contains("upload_err") {
            CloudFileStatus {
                dataless: false,
                is_uploaded: true,
                has_upload_error: true,
                is_downloaded: true,
            }
        } else if name.contains("cloud_only") {
            CloudFileStatus {
                dataless: true,
                is_uploaded: true,
                has_upload_error: false,
                is_downloaded: false,
            }
        } else {
            CloudFileStatus {
                dataless: false,
                is_uploaded: true,
                has_upload_error: false,
                is_downloaded: true,
            }
        }
    }

    fn evict(&self, _path: &Path) -> io::Result<EvictOutcome> {
        Ok(EvictOutcome::Evicted)
    }
}

#[test]
fn cloud_not_uploaded_is_never_actionable_and_mobile_docs_only_allows_evict() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs");
    fs::create_dir_all(&icloud).unwrap();

    let synced = icloud.join("synced.pdf");
    let unsynced = icloud.join("unsynced_draft.docx");
    let err_file = icloud.join("upload_err.mov");
    let placeholder = icloud.join("cloud_only.zip");
    for f in [&synced, &unsynced, &err_file, &placeholder] {
        fs::write(f, vec![1u8; 4096]).unwrap();
    }

    let report = scan_cloud(&home, &MockCloudProbe, &HashSet::new(), 100);
    assert_eq!(report.items.len(), 4);
    assert_eq!(report.locked_unsynced_count, 2);

    let by_name = |needle: &str| {
        report
            .items
            .iter()
            .find(|i| i.path.to_string_lossy().contains(needle))
            .unwrap()
    };
    assert!(by_name("synced.pdf").actionable_evict);
    assert_eq!(by_name("synced.pdf").status, CloudSyncStatus::LocalSynced);

    assert!(!by_name("unsynced_draft").actionable_evict);
    assert_eq!(
        by_name("unsynced_draft").status,
        CloudSyncStatus::NotUploaded
    );

    assert!(!by_name("upload_err").actionable_evict);
    assert_eq!(by_name("upload_err").status, CloudSyncStatus::UploadError);

    assert!(!by_name("cloud_only").actionable_evict);
    assert_eq!(by_name("cloud_only").status, CloudSyncStatus::CloudOnly);
    assert_eq!(by_name("cloud_only").sizes.allocated, 0);

    // SafetyGuard strictly denies Trash and Delete on Mobile Documents, while allowing Evict!
    let guard = SafetyGuard::builder(&home)
        .jail(&jail_path)
        .build()
        .unwrap();
    let roots = vec![home.join("Library/Mobile Documents")];
    assert!(matches!(
        guard.check(&synced, ActionKind::Delete, &roots),
        Err(Violation::DenyListed { .. })
    ));
    assert!(matches!(
        guard.check(&synced, ActionKind::Trash, &roots),
        Err(Violation::DenyListed { .. })
    ));
    assert!(authorize_evict(&synced, &MockCloudProbe, &guard, &roots).is_ok());
    // Unsynced and upload-error files are rejected even for Evict!
    assert!(authorize_evict(&unsynced, &MockCloudProbe, &guard, &roots).is_err());
    assert!(authorize_evict(&err_file, &MockCloudProbe, &guard, &roots).is_err());
}

#[test]
fn browser_dynamic_discovery_and_running_browser_blocking() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");

    // 1. Chromium Local State with 2 profiles (Default + Profile 1).
    let chrome_data = home.join("Library/Application Support/Google/Chrome");
    let chrome_cache = home.join("Library/Caches/Google/Chrome");
    fs::create_dir_all(chrome_data.join("Default")).unwrap();
    fs::create_dir_all(chrome_data.join("Profile 1")).unwrap();
    fs::create_dir_all(chrome_cache.join("Default/Cache")).unwrap();
    fs::write(
        chrome_data.join("Local State"),
        r#"{"profile":{"info_cache":{"Default":{"name":"Personal"},"Profile 1":{"name":"Work"}}}}"#,
    )
    .unwrap();
    fs::write(chrome_data.join("Default/History"), vec![0u8; 4096]).unwrap();
    fs::write(chrome_data.join("Profile 1/Cookies"), vec![0u8; 4096]).unwrap();
    fs::write(chrome_cache.join("Default/Cache/data_0"), vec![0u8; 8192]).unwrap();

    // 2. Firefox profiles.ini with 1 relative profile.
    let ff_base = home.join("Library/Application Support/Firefox");
    fs::create_dir_all(ff_base.join("Profiles/abc.default-release")).unwrap();
    fs::write(
        ff_base.join("profiles.ini"),
        "[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abc.default-release\n",
    )
    .unwrap();
    fs::write(
        ff_base.join("Profiles/abc.default-release/places.sqlite"),
        vec![0u8; 4096],
    )
    .unwrap();

    assert_eq!(
        parse_chromium_local_state(r#"{"profile":{"info_cache":{"Profile 1":{},"Default":{}}}}"#),
        vec!["Default", "Profile 1"]
    );
    assert_eq!(
        parse_firefox_profiles_ini(
            "[Profile0]\nIsRelative=1\nPath=Profiles/p1\n",
            Path::new("/tmp/ff")
        )
        .len(),
        1
    );

    // Mock Google Chrome as running, Firefox as closed.
    let mut running = HashSet::new();
    running.insert(BrowserKind::Chrome.bundle_id().to_string());

    let report = scan_browser_privacy(&home, &running, None);
    assert!(report.running_browsers.contains(&BrowserKind::Chrome));
    assert!(!report.running_browsers.contains(&BrowserKind::Firefox));

    let chrome_items: Vec<_> = report
        .items
        .iter()
        .filter(|i| i.browser == BrowserKind::Chrome)
        .collect();
    assert_eq!(chrome_items.len(), 3);
    assert!(chrome_items.iter().all(|i| i.browser_running));
    assert!(
        chrome_items
            .iter()
            .any(|i| i.category == PrivacyCategory::Cache && i.risk == Risk::Safe)
    );
    assert!(
        chrome_items
            .iter()
            .any(|i| i.category == PrivacyCategory::History && i.risk == Risk::Review)
    );

    let ff_items: Vec<_> = report
        .items
        .iter()
        .filter(|i| i.browser == BrowserKind::Firefox)
        .collect();
    assert_eq!(ff_items.len(), 1);
    assert!(!ff_items[0].browser_running);
}
