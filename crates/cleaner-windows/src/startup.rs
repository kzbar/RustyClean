//! Read-only Windows startup items discovery:
//! * `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
//! * `HKLM\Software\Microsoft\Windows\CurrentVersion\Run` (best-effort, no elevation required)
//! * User Startup folder (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`)

use std::fs;
use std::path::PathBuf;
use std::ptr;

use cleaner_core::maintenance::startup::BtmLoginItem;
use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_EXPAND_SZ, REG_SZ, RegCloseKey,
    RegEnumValueW, RegOpenKeyExW,
};

/// One discovered Windows startup entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinStartupItem {
    /// Entry display name (registry value name or shortcut filename).
    pub name: String,
    /// Source location (`"HKCU Run"`, `"HKLM Run"`, or `"Startup Folder"`).
    pub source: String,
    /// Command line or target file path.
    pub target: String,
}

struct OwnedHkey(HKEY);

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is a valid registry key handle owned exclusively by this guard.
            let _ = unsafe { RegCloseKey(self.0) };
        }
    }
}

fn encode_wide_nul(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn read_run_key(root: HKEY, subkey: &str, source_label: &str) -> Vec<WinStartupItem> {
    let subkey_w = encode_wide_nul(subkey);
    let mut hkey: HKEY = ptr::null_mut();

    // SAFETY: `subkey_w` is NUL-terminated UTF-16 and `hkey` is a valid writable handle slot.
    let rc = unsafe { RegOpenKeyExW(root, subkey_w.as_ptr(), 0, KEY_READ, &mut hkey) };
    if rc != ERROR_SUCCESS || hkey.is_null() {
        return Vec::new();
    }
    let _guard = OwnedHkey(hkey);

    let mut items = Vec::new();
    let mut index: u32 = 0;

    loop {
        let mut name_buf = [0u16; 512];
        let mut name_len: u32 = name_buf.len() as u32;
        let mut data_buf = [0u8; 4096];
        let mut data_len: u32 = data_buf.len() as u32;
        let mut reg_type: u32 = 0;

        // SAFETY: `hkey` is a valid open handle; buffers and lengths are valid writable memory.
        let rc = unsafe {
            RegEnumValueW(
                hkey,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                &mut reg_type,
                data_buf.as_mut_ptr(),
                &mut data_len,
            )
        };
        if rc != ERROR_SUCCESS {
            break;
        }
        index += 1;

        if reg_type != REG_SZ && reg_type != REG_EXPAND_SZ {
            continue;
        }

        let name = String::from_utf16_lossy(&name_buf[..name_len as usize])
            .trim()
            .to_string();
        if name.is_empty() {
            continue;
        }

        let u16_count = (data_len as usize) / 2;
        let mut wide_val = Vec::with_capacity(u16_count);
        for &chunk in data_buf[..u16_count * 2].as_chunks::<2>().0 {
            wide_val.push(u16::from_le_bytes(chunk));
        }
        let nul_pos = wide_val
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(wide_val.len());
        let target = String::from_utf16_lossy(&wide_val[..nul_pos])
            .trim()
            .to_string();

        items.push(WinStartupItem {
            name,
            source: source_label.to_string(),
            target,
        });
    }

    items
}

fn read_startup_folder() -> Vec<WinStartupItem> {
    let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) else {
        return Vec::new();
    };
    let startup_dir = appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("Startup");

    let Ok(rd) = fs::read_dir(&startup_dir) else {
        return Vec::new();
    };

    let mut items = Vec::new();
    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        if !matches!(ext.as_deref(), Some("lnk" | "exe" | "bat" | "cmd")) {
            continue;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            continue;
        }
        items.push(WinStartupItem {
            name,
            source: "Startup Folder".to_string(),
            target: path.to_string_lossy().into_owned(),
        });
    }
    items
}

/// Lists all Windows startup items from `HKCU\...\Run`, `HKLM\...\Run`, and the user Startup folder.
pub fn list_startup_items() -> Vec<WinStartupItem> {
    const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
    let mut items = read_run_key(HKEY_CURRENT_USER, RUN_KEY, "HKCU Run");
    items.extend(read_run_key(HKEY_LOCAL_MACHINE, RUN_KEY, "HKLM Run"));
    items.extend(read_startup_folder());
    items.sort_by_key(|a| a.name.to_lowercase());
    items
}

/// Maps Windows startup items into [`BtmLoginItem`] for the shared CLI/GUI startup views.
pub fn read_btm_login_items() -> Vec<BtmLoginItem> {
    list_startup_items()
        .into_iter()
        .map(|item| BtmLoginItem {
            name: item.name,
            kind: item.source,
            disposition: item.target,
        })
        .collect()
}
