//! Open-file (`libproc::proc_listpidspath`) and running-application (`NSWorkspace`) checks.

use std::collections::HashSet;
use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use cleaner_core::executor::ProcessInspector;
use objc2_app_kit::NSWorkspace;

const PROC_ALL_PIDS: u32 = 1;
const PROC_LISTPIDSPATH_EXCLUDE_EVTONLY: u32 = 4;

unsafe extern "C" {
    fn proc_listpidspath(
        type_: u32,
        typeinfo: u32,
        path: *const libc::c_char,
        pathflags: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

/// macOS process inspector combining `libproc` and `NSWorkspace`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacProcessInspector;

impl MacProcessInspector {
    /// Returns PIDs currently holding open file descriptors on `path`.
    ///
    /// Uses a single 64-slot stack buffer to avoid the redundant two-pass kernel table walk
    /// in the common case, falling back to a dynamically sized buffer only if > 64 PIDs match.
    pub fn pids_for_path(path: &Path) -> Vec<u32> {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return Vec::new();
        };
        let elem_size = std::mem::size_of::<libc::pid_t>();
        let mut stack_buf: [libc::pid_t; 64] = [0; 64];
        let stack_bytes = (stack_buf.len() * elem_size) as libc::c_int;
        // SAFETY: `c_path` is NUL-terminated and `stack_buf` is a live writable buffer of `stack_bytes`.
        let written = unsafe {
            proc_listpidspath(
                PROC_ALL_PIDS,
                0,
                c_path.as_ptr(),
                PROC_LISTPIDSPATH_EXCLUDE_EVTONLY,
                stack_buf.as_mut_ptr().cast(),
                stack_bytes,
            )
        };
        if written <= 0 {
            return Vec::new();
        }
        if (written as usize) < stack_buf.len() * elem_size {
            let n = (written as usize / elem_size).min(stack_buf.len());
            return stack_buf[..n]
                .iter()
                .copied()
                .filter(|&p| p > 0)
                .map(|p| p as u32)
                .collect();
        }

        // Rare overflow path (> 64 PIDs holding the same file): query exact size and retry.
        // SAFETY: `c_path` is NUL-terminated; passing null buffer + 0 size queries needed bytes.
        let bytes_needed = unsafe {
            proc_listpidspath(
                PROC_ALL_PIDS,
                0,
                c_path.as_ptr(),
                PROC_LISTPIDSPATH_EXCLUDE_EVTONLY,
                std::ptr::null_mut(),
                0,
            )
        };
        if bytes_needed <= 0 {
            return Vec::new();
        }
        let count = (bytes_needed as usize / elem_size).saturating_add(16);
        let mut pids: Vec<libc::pid_t> = vec![0; count];
        let buf_bytes = (pids.len() * elem_size).min(libc::c_int::MAX as usize) as libc::c_int;
        // SAFETY: `pids` is a live writable buffer of `buf_bytes` bytes and `c_path` is NUL-terminated.
        let written = unsafe {
            proc_listpidspath(
                PROC_ALL_PIDS,
                0,
                c_path.as_ptr(),
                PROC_LISTPIDSPATH_EXCLUDE_EVTONLY,
                pids.as_mut_ptr().cast(),
                buf_bytes,
            )
        };
        if written <= 0 {
            return Vec::new();
        }
        let n = (written as usize / elem_size).min(pids.len());
        pids[..n]
            .iter()
            .copied()
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .collect()
    }

    /// Bundle identifiers of all currently running GUI applications.
    pub fn running_bundles() -> HashSet<String> {
        let ws = NSWorkspace::sharedWorkspace();
        let apps = ws.runningApplications();
        let mut out = HashSet::new();
        for i in 0..apps.count() {
            let app = apps.objectAtIndex(i);
            if let Some(bid) = app.bundleIdentifier() {
                out.insert(bid.to_string());
            }
        }
        out
    }
}

impl ProcessInspector for MacProcessInspector {
    fn pids_using_path(&self, path: &Path) -> Vec<u32> {
        Self::pids_for_path(path)
    }

    fn running_bundle_ids(&self) -> HashSet<String> {
        Self::running_bundles()
    }
}

#[cfg(test)]
mod tests {
    use std::fs::File;

    use super::*;

    #[test]
    fn detects_open_file_held_by_current_process() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open.lock");
        let _file = File::create(&path).unwrap();
        let pids = MacProcessInspector::pids_for_path(&path);
        assert!(
            pids.contains(&std::process::id()),
            "expected current pid {} in {pids:?}",
            std::process::id()
        );
    }

    #[test]
    fn running_bundles_succeeds_without_panicking() {
        let _bundles = MacProcessInspector::running_bundles();
    }
}
