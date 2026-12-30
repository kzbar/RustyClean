//! Windows Recycle Bin integration via Win32 `SHFileOperationW`.

use std::fs;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use cleaner_core::executor::Trasher;
use windows_sys::Win32::UI::Shell::{
    FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHFILEOPSTRUCTW,
    SHFileOperationW,
};

/// Moves files and directories to the Windows Recycle Bin using `SHFileOperationW`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinTrasher;

#[allow(clippy::permissions_set_readonly_false)] // Windows-only: clears FILE_ATTRIBUTE_READONLY before shell move.
fn clear_readonly_if_needed(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

/// Maps Win32 / `SHFileOperationW` error codes to clear, actionable messages.
fn describe_shfileop_error(rc: i32) -> String {
    match rc {
        0x02 | 0x03 => "Path no longer exists".to_string(),
        0x05 | 0x78 => {
            "Access denied — close apps using this folder or run as Administrator".to_string()
        }
        0x20 | 0x21 => "File is in use by another process".to_string(),
        0x75 | 0x4C7 | 0x402 | 0xDE => {
            format!(
                "Too large for Windows Recycle Bin or aborted by shell (code 0x{rc:X}) — try Permanent Deletion"
            )
        }
        0x7C => "Invalid path for Recycle Bin (try Permanent Deletion)".to_string(),
        0xB7 => "Destination conflict in Recycle Bin (code 0xB7)".to_string(),
        _ => format!(
            "SHFileOperationW failed (code 0x{rc:X}) — item may exceed Recycle Bin size limit; try Permanent Deletion"
        ),
    }
}

impl WinTrasher {
    /// Moves `path` to the Windows Recycle Bin silently without confirmation dialogs.
    pub fn move_to_recycle_bin(path: &Path) -> io::Result<PathBuf> {
        if fs::symlink_metadata(path).is_err() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Path not found: {}", path.display()),
            ));
        }

        clear_readonly_if_needed(path);

        // `SHFileOperationW` rejects `\\?\` verbatim prefixes; strip if present.
        let clean_path: PathBuf = match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
            Some(stripped) => PathBuf::from(stripped),
            None => path.to_path_buf(),
        };

        // `SHFileOperationW` requires a double-NUL-terminated UTF-16 string list (`pFrom`).
        let wide: Vec<u16> = clean_path
            .as_os_str()
            .encode_wide()
            .chain([0u16, 0u16])
            .collect();

        let mut op = SHFILEOPSTRUCTW {
            hwnd: ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: wide.as_ptr(),
            pTo: ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: ptr::null_mut(),
            lpszProgressTitle: ptr::null(),
        };

        // SAFETY: `op` is a valid initialized `SHFILEOPSTRUCTW` whose `pFrom` points to a
        // double-NUL-terminated UTF-16 buffer that outlives this call.
        let rc = unsafe { SHFileOperationW(&mut op) };
        if rc != 0 {
            return Err(io::Error::other(describe_shfileop_error(rc)));
        }
        if op.fAnyOperationsAborted != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Recycle Bin operation aborted by Windows shell (item may exceed Recycle Bin size limit — try Permanent Deletion)",
            ));
        }

        // `SHFileOperationW` does not directly return the `$Recycle.Bin` mangled path;
        // record the original path so audit logs remain accurate.
        Ok(path.to_path_buf())
    }
}

impl Trasher for WinTrasher {
    fn trash(&self, path: &Path) -> io::Result<PathBuf> {
        Self::move_to_recycle_bin(path)
    }
}
