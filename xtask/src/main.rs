//! Workspace automation (`cargo xtask ...`).
//!
//! Commands:
//! * `cargo xtask universal --bin <name> [--release | --release-fast] [--native]` — build
//!   `x86_64` + `aarch64` slices and merge via `lipo` (or host-only with `--native`).
//! * `cargo xtask bundle [--native] [--release | --release-fast] [--sign <identity>]` — build
//!   Universal (or host-only `--native`) binaries for `rustyclean-gui`, `rustyclean-menubar`,
//!   and `rustyclean`, assemble `dist/RustyClean.app` with nested
//!   `Contents/Library/LoginItems/RustyClean Menu.app`, sign inside-out, and verify with
//!   `lipo -info` and `codesign --verify --deep --strict`.
//! * `cargo xtask signing-check` — verify whether the local dev certificate exists in Keychain.
#![forbid(unsafe_code)]

use std::env;
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(all(unix, target_os = "macos"))]
use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "macos")]
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::process::ExitCode;

#[cfg(target_os = "macos")]
const TARGET_X86_64: &str = "x86_64-apple-darwin";
#[cfg(target_os = "macos")]
const TARGET_AARCH64: &str = "aarch64-apple-darwin";
#[cfg(target_os = "macos")]
const DEV_CERT_NAME: &str = "RustyClean Local Dev";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildProfile {
    Debug,
    ReleaseFast,
    Release,
}

impl BuildProfile {
    fn dir_name(self) -> &'static str {
        match self {
            BuildProfile::Debug => "debug",
            BuildProfile::ReleaseFast => "release-fast",
            BuildProfile::Release => "release",
        }
    }

    #[cfg(target_os = "macos")]
    fn apply_args(self, cmd: &mut Command) {
        match self {
            BuildProfile::Debug => {}
            BuildProfile::ReleaseFast => {
                cmd.args(["--profile", "release-fast"]);
            }
            BuildProfile::Release => {
                cmd.arg("--release");
            }
        }
    }
}

#[cfg(target_os = "macos")]
fn host_target() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        TARGET_AARCH64
    } else {
        TARGET_X86_64
    }
}

#[cfg(target_os = "macos")]
fn workspace_root() -> Result<PathBuf, String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate workspace root".to_string())
}

#[cfg(target_os = "macos")]
fn run(cmd: &mut Command) -> Result<(), String> {
    let desc = format!("{cmd:?}");
    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn {desc}: {e}"))?;
    if !status.success() {
        return Err(format!("command failed ({status}): {desc}"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn build_bins(
    bins: &[&str],
    profile: BuildProfile,
    native_only: bool,
) -> Result<Vec<(String, PathBuf)>, String> {
    let root = workspace_root()?;
    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let profile_dir = profile.dir_name();

    if native_only {
        let target = host_target();
        let mut cmd = Command::new(&cargo);
        cmd.current_dir(&root).args(["build", "--target", target]);
        for bin in bins {
            cmd.args(["--bin", bin]);
        }
        profile.apply_args(&mut cmd);
        run(&mut cmd)?;

        let outputs = bins
            .iter()
            .map(|bin| {
                let p = root.join("target").join(target).join(profile_dir).join(bin);
                ((*bin).to_string(), p)
            })
            .collect();
        return Ok(outputs);
    }

    for target in [TARGET_X86_64, TARGET_AARCH64] {
        let mut cmd = Command::new(&cargo);
        cmd.current_dir(&root).args(["build", "--target", target]);
        for bin in bins {
            cmd.args(["--bin", bin]);
        }
        profile.apply_args(&mut cmd);
        run(&mut cmd)?;
    }

    let dist_dir = root.join("dist/universal");
    fs::create_dir_all(&dist_dir).map_err(|e| format!("create {}: {e}", dist_dir.display()))?;

    let mut outputs = Vec::with_capacity(bins.len());
    for bin in bins {
        let x86_bin = root
            .join("target")
            .join(TARGET_X86_64)
            .join(profile_dir)
            .join(bin);
        let arm_bin = root
            .join("target")
            .join(TARGET_AARCH64)
            .join(profile_dir)
            .join(bin);
        let out_bin = dist_dir.join(bin);

        let mut lipo = Command::new("lipo");
        lipo.args(["-create", "-output"])
            .arg(&out_bin)
            .arg(&x86_bin)
            .arg(&arm_bin);
        run(&mut lipo)?;

        let mut info = Command::new("lipo");
        info.args(["-info"]).arg(&out_bin);
        run(&mut info)?;

        outputs.push(((*bin).to_string(), out_bin));
    }

    Ok(outputs)
}

#[cfg(target_os = "macos")]
fn build_universal(bin: &str, profile: BuildProfile, native_only: bool) -> Result<PathBuf, String> {
    let mut out = build_bins(&[bin], profile, native_only)?;
    Ok(out.remove(0).1)
}

#[cfg(target_os = "macos")]
fn app_info_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>RustyClean</string>
    <key>CFBundleExecutable</key>
    <string>rustyclean-gui</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.rustyclean.app</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>RustyClean</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLName</key>
            <string>com.rustyclean.url</string>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>rustyclean</string>
            </array>
        </dict>
    </array>
</dict>
</plist>
"#
}

#[cfg(target_os = "macos")]
fn menubar_info_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleDisplayName</key>
    <string>RustyClean Menu</string>
    <key>CFBundleExecutable</key>
    <string>rustyclean-menubar</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>com.rustyclean.menubar</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>RustyClean Menu</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.1.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>LSMinimumSystemVersion</key>
    <string>13.0</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
"#
}

#[cfg(target_os = "macos")]
fn copy_exec(src: &Path, dst: &Path) -> Result<(), String> {
    fs::copy(src, dst).map_err(|e| format!("copy {} -> {}: {e}", src.display(), dst.display()))?;
    #[cfg(unix)]
    fs::set_permissions(dst, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("chmod {}: {e}", dst.display()))?;
    Ok(())
}

#[cfg(target_os = "macos")]
fn jit_entitlements_plist() -> &'static str {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.cs.allow-jit</key>
    <true/>
    <key>com.apple.security.cs.allow-unsigned-executable-memory</key>
    <true/>
</dict>
</plist>
"#
}

#[cfg(target_os = "macos")]
fn codesign_target(
    target: &Path,
    identity: Option<&str>,
    entitlements: Option<&Path>,
) -> Result<(), String> {
    let mut cmd = Command::new("codesign");
    cmd.args(["--force"]);
    if let Some(id) = identity {
        cmd.args(["--options", "runtime", "--sign", id]);
        if let Some(ent) = entitlements {
            cmd.arg("--entitlements").arg(ent);
        }
    } else {
        cmd.args(["--sign", "-"]);
    }
    cmd.arg(target);
    run(&mut cmd)
}

#[cfg(target_os = "macos")]
fn build_bundle(
    profile: BuildProfile,
    native_only: bool,
    sign_identity: Option<&str>,
) -> Result<PathBuf, String> {
    let root = workspace_root()?;
    let bins = build_bins(
        &["rustyclean-gui", "rustyclean-menubar", "rustyclean"],
        profile,
        native_only,
    )?;
    let gui_src = &bins[0].1;
    let menu_src = &bins[1].1;
    let cli_src = &bins[2].1;

    let app_dir = root.join("dist/RustyClean.app");
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir).map_err(|e| format!("clean {}: {e}", app_dir.display()))?;
    }

    let app_contents = app_dir.join("Contents");
    let app_macos = app_contents.join("MacOS");
    let app_resources = app_contents.join("Resources");
    let login_items = app_contents.join("Library/LoginItems");
    let menu_app = login_items.join("RustyClean Menu.app");
    let menu_contents = menu_app.join("Contents");
    let menu_macos = menu_contents.join("MacOS");
    let menu_resources = menu_contents.join("Resources");

    for dir in [&app_macos, &app_resources, &menu_macos, &menu_resources] {
        fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    }

    let gui_dst = app_macos.join("rustyclean-gui");
    let cli_dst = app_macos.join("rustyclean");
    let menu_dst = menu_macos.join("rustyclean-menubar");

    copy_exec(gui_src, &gui_dst)?;
    copy_exec(cli_src, &cli_dst)?;
    copy_exec(menu_src, &menu_dst)?;

    let icns_src = root.join("assets/AppIcon.icns");
    if icns_src.is_file() {
        fs::copy(&icns_src, app_resources.join("AppIcon.icns"))
            .map_err(|e| format!("copy app AppIcon.icns: {e}"))?;
        fs::copy(&icns_src, menu_resources.join("AppIcon.icns"))
            .map_err(|e| format!("copy menubar AppIcon.icns: {e}"))?;
    } else {
        eprintln!(
            "WARNING: {} not found; app bundle will use default macOS icon.",
            icns_src.display()
        );
    }

    fs::write(app_contents.join("Info.plist"), app_info_plist())
        .map_err(|e| format!("write app Info.plist: {e}"))?;
    fs::write(menu_contents.join("Info.plist"), menubar_info_plist())
        .map_err(|e| format!("write menubar Info.plist: {e}"))?;

    if sign_identity.is_none() {
        eprintln!(
            "WARNING: Signing ad-hoc (`-`). macOS Full Disk Access will NOT persist across rebuilds.\n\
             Create a local Code Signing certificate (\"{DEV_CERT_NAME}\") per docs/dev-signing.md \
             and re-run with `--sign \"{DEV_CERT_NAME}\"`."
        );
    }

    let jit_entitlements_path = root.join("dist/rustyclean-jit.entitlements");
    fs::write(&jit_entitlements_path, jit_entitlements_plist())
        .map_err(|e| format!("write {}: {e}", jit_entitlements_path.display()))?;

    // Inside-out signing: embedded CLI & LoginItem first, outer .app last.
    // Both `rustyclean` and `rustyclean-gui` run `yara-x` (`wasmtime` JIT) and require
    // `com.apple.security.cs.allow-jit` under Hardened Runtime; `RustyClean Menu.app`
    // does not link `yara-x` and needs no JIT entitlement.
    codesign_target(&cli_dst, sign_identity, Some(&jit_entitlements_path))?;
    codesign_target(&menu_app, sign_identity, None)?;
    codesign_target(&app_dir, sign_identity, Some(&jit_entitlements_path))?;

    // Verify assembled bundle with lipo & codesign --verify --deep --strict.
    for bin in [&gui_dst, &cli_dst, &menu_dst] {
        let mut lipo = Command::new("lipo");
        lipo.args(["-info"]).arg(bin);
        run(&mut lipo)?;
    }

    let mut verify = Command::new("codesign");
    verify
        .args(["--verify", "--deep", "--strict", "--verbose=2"])
        .arg(&app_dir);
    run(&mut verify)?;

    Ok(app_dir)
}

#[cfg(target_os = "macos")]
fn signing_check() -> Result<(), String> {
    let output = Command::new("security")
        .args(["find-identity", "-v", "-p", "codesigning"])
        .output()
        .map_err(|e| format!("failed to run `security`: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`security find-identity` failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    if stdout.contains(DEV_CERT_NAME) {
        println!("Found trusted signing identity \"{DEV_CERT_NAME}\".");
        Ok(())
    } else {
        eprintln!(
            "Signing identity \"{DEV_CERT_NAME}\" was not found in the login keychain.\n\
             See docs/dev-signing.md for setup instructions so Full Disk Access persists across rebuilds."
        );
        Err("dev signing identity not configured".to_string())
    }
}

#[cfg(not(target_os = "macos"))]
fn build_universal(
    _bin: &str,
    _profile: BuildProfile,
    _native_only: bool,
) -> Result<std::path::PathBuf, String> {
    Err("`cargo xtask universal` is only supported on macOS (requires `lipo`).".to_string())
}

#[cfg(not(target_os = "macos"))]
fn build_bundle(
    _profile: BuildProfile,
    _native_only: bool,
    _sign_identity: Option<&str>,
) -> Result<std::path::PathBuf, String> {
    Err(
        "`cargo xtask bundle` assembles a macOS .app bundle and is only supported on macOS."
            .to_string(),
    )
}

#[cfg(not(target_os = "macos"))]
fn signing_check() -> Result<(), String> {
    Err(
        "`cargo xtask signing-check` inspects the macOS Keychain and is only supported on macOS."
            .to_string(),
    )
}

fn usage() {
    eprintln!(
        "RustyClean xtask\n\
         \n\
         USAGE:\n\
         \tcargo xtask universal --bin <name> [--native] [--release | --release-fast]\n\
         \tcargo xtask bundle [--native] [--release | --release-fast] [--sign <identity>]\n\
         \tcargo xtask signing-check\n"
    );
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("universal") => {
            let mut bin: Option<String> = None;
            let mut profile = BuildProfile::Debug;
            let mut native = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--bin" => {
                        i += 1;
                        bin = args.get(i).cloned();
                    }
                    "--release" => profile = BuildProfile::Release,
                    "--release-fast" => profile = BuildProfile::ReleaseFast,
                    "--native" => native = true,
                    other => {
                        eprintln!("unknown flag: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(bin) = bin else {
                eprintln!("missing --bin <name>");
                usage();
                return ExitCode::from(2);
            };
            match build_universal(&bin, profile, native) {
                Ok(out) => {
                    println!(
                        "Assembled {} binary: {}",
                        if native { "native" } else { "universal" },
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("bundle") => {
            let mut profile = BuildProfile::Debug;
            let mut native = false;
            let mut sign: Option<String> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--release" => profile = BuildProfile::Release,
                    "--release-fast" => profile = BuildProfile::ReleaseFast,
                    "--native" => native = true,
                    "--sign" => {
                        i += 1;
                        sign = args.get(i).cloned();
                    }
                    other => {
                        eprintln!("unknown flag: {other}");
                        usage();
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            match build_bundle(profile, native, sign.as_deref()) {
                Ok(app) => {
                    println!(
                        "Assembled and verified {} bundle ({}): {}",
                        if native { "native" } else { "universal" },
                        profile.dir_name(),
                        app.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some("signing-check") => match signing_check() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        },
        _ => {
            usage();
            ExitCode::from(2)
        }
    }
}
