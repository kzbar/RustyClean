//! Host and user information from the passwd database and environment.

use std::collections::BTreeMap;
use std::ffi::CStr;
use std::io;
use std::mem::MaybeUninit;
use std::path::PathBuf;

use cleaner_core::env::{CAPTURED_ENV_VARS, HostInfo};
use objc2_foundation::NSProcessInfo;

use crate::arch::detect_host_arch;

/// Returns `true` when macOS Low Power Mode is enabled (`NSProcessInfo.isLowPowerModeEnabled`).
pub fn is_low_power_mode_enabled() -> bool {
    NSProcessInfo::processInfo().isLowPowerModeEnabled()
}

/// Real user id of the current process.
pub fn uid() -> u32 {
    // SAFETY: getuid(2) has no preconditions and always succeeds.
    unsafe { libc::getuid() }
}

/// `(user name, home directory)` from the passwd database for `uid`.
pub fn passwd_entry(uid: u32) -> io::Result<(String, PathBuf)> {
    let mut buf_len = 4096usize;
    loop {
        let mut buf = vec![0 as libc::c_char; buf_len];
        let mut pwd = MaybeUninit::<libc::passwd>::uninit();
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        // SAFETY: all pointers reference live, writable storage owned by this frame;
        // `buf.len()` is the true buffer size.
        let rc = unsafe {
            libc::getpwuid_r(
                uid,
                pwd.as_mut_ptr(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf_len < (1 << 20) {
            buf_len *= 2;
            continue;
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no passwd entry for uid {uid}"),
            ));
        }
        // SAFETY: getpwuid_r succeeded with a non-null result, so `pwd` is initialized.
        let pwd = unsafe { pwd.assume_init() };
        // SAFETY: pw_name points to a NUL-terminated string inside `buf`, which is alive.
        let name = unsafe { CStr::from_ptr(pwd.pw_name) };
        // SAFETY: pw_dir points to a NUL-terminated string inside `buf`, which is alive.
        let dir = unsafe { CStr::from_ptr(pwd.pw_dir) };
        let name = name
            .to_str()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?
            .to_owned();
        let dir = dir
            .to_str()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        return Ok((name, PathBuf::from(dir)));
    }
}

/// Gathers [`HostInfo`] for the current user. `$HOME` wins when it is an absolute path
/// (matches shell behaviour); otherwise the passwd entry is used.
pub fn host_info() -> io::Result<HostInfo> {
    let uid = uid();
    let (user, pw_home) = passwd_entry(uid)?;
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(pw_home);
    let arch = detect_host_arch()?;
    let env: BTreeMap<String, String> = CAPTURED_ENV_VARS
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| ((*k).to_string(), v)))
        .collect();
    Ok(HostInfo {
        home,
        uid,
        user,
        tmpdir: std::env::temp_dir(),
        native_arch: arch.native,
        env,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_resolves() {
        let (name, home) = passwd_entry(uid()).unwrap();
        assert!(!name.is_empty());
        assert!(home.is_absolute());
        let info = host_info().unwrap();
        assert_eq!(info.uid, uid());
        assert!(info.home.is_absolute());
        assert!(info.tmpdir.is_absolute());
    }

    #[test]
    fn root_entry_exists() {
        let (name, home) = passwd_entry(0).unwrap();
        assert_eq!(name, "root");
        assert_eq!(home, PathBuf::from("/var/root"));
    }
}
