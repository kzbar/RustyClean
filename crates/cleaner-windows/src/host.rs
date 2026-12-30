//! Windows host, user, environment, and architecture detection.

use std::collections::BTreeMap;
use std::io;
use std::mem::MaybeUninit;
use std::path::PathBuf;

use cleaner_core::env::{CAPTURED_ENV_VARS, HostInfo};
use cleaner_core::platform_types::HostArch;
use windows_sys::Win32::System::Power::{GetSystemPowerStatus, SYSTEM_POWER_STATUS};
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

/// Gathers [`HostInfo`] from standard Windows environment variables (`USERPROFILE`,
/// `LOCALAPPDATA`, `APPDATA`, `TEMP`/`TMP`, `USERNAME`) with clean fallbacks.
pub fn host_info() -> io::Result<HostInfo> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| {
            let drive = std::env::var_os("HOMEDRIVE")?;
            let path = std::env::var_os("HOMEPATH")?;
            let mut combined = drive;
            combined.push(path);
            Some(combined)
        })
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "cannot determine Windows home directory (USERPROFILE unset)",
            )
        })?;

    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "user".to_string());

    let tmpdir = std::env::var_os("TEMP")
        .or_else(|| std::env::var_os("TMP"))
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);

    let mut env: BTreeMap<String, String> = CAPTURED_ENV_VARS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_string(), v)))
        .collect();

    // Ensure TEMP is captured even if only TMP was set.
    if !env.contains_key("TEMP") {
        env.insert("TEMP".to_string(), tmpdir.to_string_lossy().into_owned());
    }

    let arch = detect_host_arch()?;

    Ok(HostInfo {
        home,
        uid: 0,
        user,
        tmpdir,
        native_arch: arch.native,
        env,
    })
}

/// Detects the Windows host architecture and runtime VM page size via `GetSystemInfo`.
pub fn detect_host_arch() -> io::Result<HostArch> {
    let process = HostArch::compiled();
    let mut info = MaybeUninit::<SYSTEM_INFO>::zeroed();
    // SAFETY: `info.as_mut_ptr()` points to valid writable `SYSTEM_INFO` storage.
    unsafe { GetSystemInfo(info.as_mut_ptr()) };
    // SAFETY: `GetSystemInfo` unconditionally initializes `SYSTEM_INFO`.
    let info = unsafe { info.assume_init() };
    let page_size = if info.dwPageSize > 0 {
        u64::from(info.dwPageSize)
    } else {
        4096
    };

    Ok(HostArch {
        native: process,
        process,
        translated: false,
        page_size,
    })
}

/// Returns a human-readable Windows OS identifier.
pub fn os_version() -> String {
    match std::env::var("OS") {
        Ok(os) if !os.is_empty() => os,
        _ => "Windows".to_string(),
    }
}

/// Detects Windows Battery Saver (`SYSTEM_POWER_STATUS::SystemStatusFlag == 1`).
pub fn is_low_power_mode_enabled() -> bool {
    let mut status = MaybeUninit::<SYSTEM_POWER_STATUS>::zeroed();
    // SAFETY: `status.as_mut_ptr()` points to valid writable `SYSTEM_POWER_STATUS` storage.
    let ok = unsafe { GetSystemPowerStatus(status.as_mut_ptr()) };
    if ok == 0 {
        return false;
    }
    // SAFETY: `GetSystemPowerStatus` succeeded and initialized `status`.
    let status = unsafe { status.assume_init() };
    status.SystemStatusFlag == 1
}
