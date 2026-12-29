//! End-to-end CLI tests running inside `RUSTYCLEAN_JAIL`.

use std::fs;
use std::process::Command;

use cleaner_core::JAIL_ENV_VAR;
use cleaner_core::executor::ExecReport;
use cleaner_core::scanner::ScanReport;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rustyclean")
}

#[test]
fn cli_scan_and_dry_run_clean_inside_jail() {
    let jail = tempfile::tempdir().unwrap();
    let jail_path = fs::canonicalize(jail.path()).unwrap();
    let home = jail_path.join("home");
    let derived = home.join("Library/Developer/Xcode/DerivedData/MyApp-abc");
    fs::create_dir_all(&derived).unwrap();
    fs::write(derived.join("build.o"), vec![7u8; 8192]).unwrap();

    // 1. Scan JSON
    let out = Command::new(bin())
        .env("HOME", &home)
        .env(JAIL_ENV_VAR, &jail_path)
        .args([
            "scan",
            "--module",
            "developer",
            "--rule",
            "dev.xcode.derived_data",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report: ScanReport = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report.totals.candidates, 1);
    assert_eq!(report.candidates[0].path, derived);

    // 2. Clean without --yes or --dry-run must fail.
    let refused = Command::new(bin())
        .env("HOME", &home)
        .env(JAIL_ENV_VAR, &jail_path)
        .args([
            "clean",
            "--module",
            "developer",
            "--rule",
            "dev.xcode.derived_data",
        ])
        .output()
        .unwrap();
    assert!(!refused.status.success());

    // 3. Clean --dry-run --json succeeds and does NOT delete anything.
    let dry = Command::new(bin())
        .env("HOME", &home)
        .env(JAIL_ENV_VAR, &jail_path)
        .args([
            "clean",
            "--module",
            "developer",
            "--rule",
            "dev.xcode.derived_data",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        dry.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&dry.stderr)
    );
    let exec: ExecReport = serde_json::from_slice(&dry.stdout).unwrap();
    assert!(exec.dry_run);
    assert_eq!(exec.succeeded, 1);
    assert!(derived.exists(), "dry-run must never mutate the filesystem");
}
