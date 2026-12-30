//! macOS Applications bindings: `SecStaticCode` Team ID & entitlements, `NSWorkspace`
//! bundle lookup & graceful termination, `launchctl bootout`, `pkgutil`, Homebrew updater,
//! and opt-in Sparkle appcast fetch.

use std::ffi::c_void;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

use cleaner_core::apps::updater::{
    BrewOutdatedReport, UpgradeStage, UpgradeStreamEvent, parse_brew_outdated_json,
};
use cleaner_core::apps::{AppPlatform, CodeSignInfo};
use objc2_app_kit::NSWorkspace;
use objc2_foundation::{NSArray, NSDictionary, NSString, NSURL};

const K_SEC_CS_DEFAULT_FLAGS: u32 = 0;
const K_SEC_CS_SIGNING_INFORMATION: u32 = 1 << 1;

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecStaticCodeCreateWithPath(
        path: *const c_void,
        flags: u32,
        static_code: *mut *const c_void,
    ) -> i32;
    fn SecStaticCodeCheckValidity(
        static_code: *const c_void,
        flags: u32,
        requirement: *const c_void,
    ) -> i32;
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut *const c_void,
    ) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
}

/// RAII release guard for a raw `CFTypeRef`.
struct CfGuard(*const c_void);

impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CoreFoundation object returned by a `Create`/`Copy` API.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// macOS implementation of [`AppPlatform`].
#[derive(Debug, Clone, Copy, Default)]
pub struct MacAppPlatform;

impl MacAppPlatform {
    /// Extracts Team ID (`kSecCodeInfoTeamIdentifier`) and app-group entitlements
    /// (`com.apple.security.application-groups`) via `Security.framework` `SecStaticCode`.
    pub fn inspect_code_sign(bundle: &Path) -> CodeSignInfo {
        let Some(path_str) = bundle.to_str() else {
            return CodeSignInfo::default();
        };
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let url_ptr: *const c_void = (&*url as *const NSURL).cast();

        let mut static_code: *const c_void = std::ptr::null();
        // SAFETY: `url_ptr` is a valid toll-free-bridged CFURLRef; `static_code` is writable.
        let status = unsafe {
            SecStaticCodeCreateWithPath(url_ptr, K_SEC_CS_DEFAULT_FLAGS, &mut static_code)
        };
        if status != 0 || static_code.is_null() {
            return CodeSignInfo::default();
        }
        let _code_guard = CfGuard(static_code);

        let mut info_dict: *const c_void = std::ptr::null();
        // SAFETY: `static_code` is a valid SecStaticCodeRef; `info_dict` receives a CFDictionaryRef.
        let status = unsafe {
            SecCodeCopySigningInformation(static_code, K_SEC_CS_SIGNING_INFORMATION, &mut info_dict)
        };
        if status != 0 || info_dict.is_null() {
            return CodeSignInfo::default();
        }
        let _dict_guard = CfGuard(info_dict);

        // SAFETY: `info_dict` is a valid non-null CFDictionaryRef toll-free-bridged to NSDictionary
        // and kept alive by `_dict_guard` for the rest of this function.
        let dict: &NSDictionary = unsafe { &*info_dict.cast::<NSDictionary>() };

        let team_key = NSString::from_str("teamid");
        let team_id = dict
            .objectForKey(&team_key)
            .and_then(|obj| obj.downcast::<NSString>().ok())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty());

        let ent_key = NSString::from_str("entitlements-dict");
        let mut app_groups = Vec::new();
        if let Some(ent_obj) = dict.objectForKey(&ent_key)
            && let Ok(ent_dict) = ent_obj.downcast::<NSDictionary>()
        {
            let grp_key = NSString::from_str("com.apple.security.application-groups");
            if let Some(grp_obj) = ent_dict.objectForKey(&grp_key)
                && let Ok(arr) = grp_obj.downcast::<NSArray>()
            {
                for i in 0..arr.count() {
                    let elem = arr.objectAtIndex(i);
                    if let Ok(s) = elem.downcast::<NSString>() {
                        app_groups.push(s.to_string());
                    }
                }
            }
        }

        CodeSignInfo {
            team_id,
            app_groups,
        }
    }

    /// Checks whether a Mach-O binary or bundle has a valid signature, returning
    /// `(valid, team_id, is_ad_hoc)` via `Security.framework` `SecStaticCode`.
    pub fn inspect_binary_signature(path: &Path) -> (bool, Option<String>, bool) {
        let Some(path_str) = path.to_str() else {
            return (false, None, false);
        };
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let url_ptr: *const c_void = (&*url as *const NSURL).cast();

        let mut static_code: *const c_void = std::ptr::null();
        // SAFETY: `url_ptr` is a valid toll-free-bridged CFURLRef; `static_code` is writable.
        let status = unsafe {
            SecStaticCodeCreateWithPath(url_ptr, K_SEC_CS_DEFAULT_FLAGS, &mut static_code)
        };
        if status != 0 || static_code.is_null() {
            return (false, None, false);
        }
        let _code_guard = CfGuard(static_code);

        // SAFETY: `static_code` is a valid SecStaticCodeRef; null requirement checks basic validity.
        let valid = unsafe { SecStaticCodeCheckValidity(static_code, 0, std::ptr::null()) } == 0;
        let info = Self::inspect_code_sign(path);
        let ad_hoc = valid && info.team_id.is_none();
        (valid, info.team_id, ad_hoc)
    }

    /// Reads the current user's crontab lines read-only via `crontab -l` (empty if none).
    pub fn read_user_crontab() -> Vec<String> {
        Command::new("crontab")
            .arg("-l")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .lines()
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default()
    }
}

impl AppPlatform for MacAppPlatform {
    fn code_sign_info(&self, bundle: &Path) -> CodeSignInfo {
        Self::inspect_code_sign(bundle)
    }

    fn urls_for_bundle_id(&self, bundle_id: &str) -> Vec<PathBuf> {
        let ws = NSWorkspace::sharedWorkspace();
        let bid = NSString::from_str(bundle_id);
        let urls = ws.URLsForApplicationsWithBundleIdentifier(&bid);
        let mut out = Vec::new();
        for i in 0..urls.count() {
            let url = urls.objectAtIndex(i);
            if let Some(p) = url.path() {
                out.push(PathBuf::from(p.to_string()));
            }
        }
        out
    }

    fn pkg_receipt_files(&self, bundle_id: &str) -> Vec<PathBuf> {
        let Ok(out) = Command::new("/usr/sbin/pkgutil")
            .args(["--files", bundle_id])
            .output()
        else {
            return Vec::new();
        };
        if !out.status.success() {
            return Vec::new();
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(|rel| Path::new("/").join(rel))
            .collect()
    }

    fn terminate_app(&self, bundle_id: &str) -> io::Result<bool> {
        let ws = NSWorkspace::sharedWorkspace();
        let apps = ws.runningApplications();
        let mut requested = false;
        for i in 0..apps.count() {
            let app = apps.objectAtIndex(i);
            if app
                .bundleIdentifier()
                .is_some_and(|b| b.to_string() == bundle_id)
            {
                requested |= app.terminate();
            }
        }
        Ok(requested)
    }

    fn bootout_launch_agent(&self, plist_path: &Path, uid: u32) -> io::Result<()> {
        let status = Command::new("/bin/launchctl")
            .arg("bootout")
            .arg(format!("gui/{uid}"))
            .arg(plist_path)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "launchctl bootout exited with {status}"
            )))
        }
    }
}

/// Runs `brew outdated --json=v2 [--greedy]` using the resolved Homebrew prefix.
pub fn brew_outdated(brew_prefix: &Path, greedy: bool) -> io::Result<BrewOutdatedReport> {
    let brew = brew_prefix.join("bin/brew");
    let mut cmd = Command::new(&brew);
    cmd.args(["outdated", "--json=v2"]);
    if greedy {
        cmd.arg("--greedy");
    }
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "brew outdated failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    parse_brew_outdated_json(&String::from_utf8_lossy(&out.stdout))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Checks whether Homebrew's lock directory currently has active locks, then runs
/// `brew upgrade <names>`.
pub fn brew_upgrade(brew_prefix: &Path, names: &[String]) -> io::Result<String> {
    if names.is_empty() {
        return Ok(String::new());
    }
    let lock_dir = brew_prefix.join("var/homebrew/locks");
    if lock_dir.is_dir()
        && let Ok(mut rd) = std::fs::read_dir(&lock_dir)
        && rd.next().is_some()
    {
        return Err(io::Error::other(
            "Homebrew lock files detected (another brew process may be running)",
        ));
    }
    let brew = brew_prefix.join("bin/brew");
    let out = Command::new(&brew).arg("upgrade").args(names).output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

fn infer_brew_stage(line: &str) -> Option<UpgradeStage> {
    let lower = line.to_ascii_lowercase();
    if lower.contains("summary") || lower.contains("caveats") || lower.contains("🍺") {
        Some(UpgradeStage::Verifying)
    } else if lower.contains("pouring")
        || lower.contains("installing")
        || lower.contains("==> upgrading")
    {
        Some(UpgradeStage::Installing)
    } else if lower.contains("fetching") || lower.contains("downloading") {
        Some(UpgradeStage::Downloading)
    } else {
        None
    }
}

/// Streams live progress and log output while running `brew upgrade <name>` one package
/// at a time, honoring `cancel` between queued packages.
pub fn brew_upgrade_streaming<F>(
    brew_prefix: &Path,
    names: &[String],
    cancel: &AtomicBool,
    mut on_event: F,
) -> io::Result<String>
where
    F: FnMut(UpgradeStreamEvent),
{
    if names.is_empty() {
        return Ok(String::new());
    }
    let lock_dir = brew_prefix.join("var/homebrew/locks");
    if lock_dir.is_dir()
        && let Ok(mut rd) = std::fs::read_dir(&lock_dir)
        && rd.next().is_some()
    {
        return Err(io::Error::other(
            "Homebrew lock files detected (another brew process may be running)",
        ));
    }

    let brew = brew_prefix.join("bin/brew");
    let mut succeeded = 0usize;
    let mut failed = 0usize;
    let mut cancelled = false;

    for name in names {
        if cancel.load(Ordering::Relaxed) {
            cancelled = true;
            break;
        }

        on_event(UpgradeStreamEvent::Started(name.clone()));
        on_event(UpgradeStreamEvent::Stage(
            name.clone(),
            UpgradeStage::Downloading,
        ));
        on_event(UpgradeStreamEvent::LogLine(format!(
            "==> brew upgrade {name}"
        )));

        let mut child = Command::new(&brew)
            .arg("upgrade")
            .arg(name)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;

        let mut last_line = String::new();
        if let Some(stdout) = child.stdout.take() {
            let reader = BufReader::new(stdout);
            for line_res in reader.lines() {
                let Ok(raw) = line_res else {
                    break;
                };
                let clean = raw.trim();
                if !clean.is_empty() {
                    if let Some(stage) = infer_brew_stage(clean) {
                        on_event(UpgradeStreamEvent::Stage(name.clone(), stage));
                    }
                    last_line = clean.to_string();
                    on_event(UpgradeStreamEvent::LogLine(clean.to_string()));
                }
            }
        }

        let mut stderr_tail = String::new();
        if let Some(stderr) = child.stderr.take() {
            let reader = BufReader::new(stderr);
            for line_res in reader.lines() {
                let Ok(raw) = line_res else {
                    break;
                };
                let clean = raw.trim();
                if !clean.is_empty() {
                    stderr_tail = clean.to_string();
                    on_event(UpgradeStreamEvent::LogLine(format!("[stderr] {clean}")));
                }
            }
        }

        let status = child.wait()?;
        if status.success() {
            succeeded += 1;
            on_event(UpgradeStreamEvent::Stage(
                name.clone(),
                UpgradeStage::Completed,
            ));
        } else {
            failed += 1;
            let detail = if !stderr_tail.is_empty() {
                stderr_tail
            } else if !last_line.is_empty() {
                last_line
            } else {
                format!("exit status {status}")
            };
            on_event(UpgradeStreamEvent::Stage(
                name.clone(),
                UpgradeStage::Failed(detail),
            ));
        }
    }

    if cancelled {
        Ok(format!(
            "Homebrew upgrade queue cancelled ({succeeded} updated, {failed} failed)."
        ))
    } else if failed > 0 && succeeded == 0 {
        Err(io::Error::other(format!(
            "Homebrew upgrade failed for {failed} package(s) — expand log for details."
        )))
    } else if failed > 0 {
        Ok(format!(
            "Homebrew upgrade finished: {succeeded} updated, {failed} failed."
        ))
    } else {
        Ok(format!(
            "Homebrew upgrade complete: {succeeded} package(s) updated."
        ))
    }
}

/// Strictly opt-in, user-initiated HTTP GET for a Sparkle appcast XML feed (zero telemetry).
pub fn fetch_sparkle_feed(url: &str) -> io::Result<String> {
    if !url.starts_with("https://") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing non-HTTPS Sparkle feed URL",
        ));
    }
    let out = Command::new("/usr/bin/curl")
        .args([
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "--location",
            url,
        ])
        .output()?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(io::Error::other(
            String::from_utf8_lossy(&out.stderr).into_owned(),
        ))
    }
}

/// Opens an external HTTP(S) URL in the user's default browser via `NSWorkspace`.
pub fn open_external_url(url: &str) -> io::Result<()> {
    let ns_url = NSURL::URLWithString(&NSString::from_str(url))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid URL"))?;
    if NSWorkspace::sharedWorkspace().openURL(&ns_url) {
        Ok(())
    } else {
        Err(io::Error::other("NSWorkspace failed to open URL"))
    }
}
