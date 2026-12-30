//! Windows running-process inspection via ToolHelp32 (`CreateToolhelp32Snapshot`).

use std::collections::HashSet;
use std::mem::size_of;
use std::path::Path;

use cleaner_core::executor::ProcessInspector;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is a valid Win32 handle owned exclusively by this guard.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }
}

/// Inspects running Windows processes via `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS)`.
#[derive(Debug, Clone, Copy, Default)]
pub struct WinProcessInspector;

impl WinProcessInspector {
    /// Returns lower-cased executable names (both `foo.exe` and stem `foo`) of all
    /// currently running processes visible to the current user.
    pub fn running_executables() -> HashSet<String> {
        let mut names = HashSet::new();

        // SAFETY: `TH32CS_SNAPPROCESS` takes a system-wide process snapshot with no extra pointers.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return names;
        }
        let _guard = OwnedHandle(snapshot);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            cntUsage: 0,
            th32ProcessID: 0,
            th32DefaultHeapID: 0,
            th32ModuleID: 0,
            cntThreads: 0,
            th32ParentProcessID: 0,
            pcPriClassBase: 0,
            dwFlags: 0,
            szExeFile: [0u16; 260],
        };

        // SAFETY: `snapshot` is a valid snapshot handle and `entry.dwSize` is initialized.
        let mut has_entry = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
        while has_entry {
            let nul_pos = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]).to_ascii_lowercase();
            if !exe.is_empty() {
                if let Some(stem) = exe.strip_suffix(".exe") {
                    names.insert(stem.to_string());
                }
                names.insert(exe);
            }
            // SAFETY: `snapshot` is valid and `entry` is writable.
            has_entry = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
        }

        names
    }
}

impl ProcessInspector for WinProcessInspector {
    fn pids_using_path(&self, _path: &Path) -> Vec<u32> {
        // Restart Manager open-handle inspection is deferred to a later Windows iteration.
        Vec::new()
    }

    fn running_bundle_ids(&self) -> HashSet<String> {
        Self::running_executables()
    }
}
