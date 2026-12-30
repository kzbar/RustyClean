//! Volume capacity lookup via Win32 `GetDiskFreeSpaceExW`.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;

use cleaner_core::platform_types::VolumeCapacity;
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

/// Queries total and available bytes for the volume containing `path` using `GetDiskFreeSpaceExW`.
pub fn volume_capacity_for_path(path: &Path) -> io::Result<VolumeCapacity> {
    let query_path = if path.is_dir() {
        path
    } else {
        path.parent().unwrap_or(path)
    };

    let wide: Vec<u16> = query_path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut free_bytes_available: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free_bytes: u64 = 0;

    // SAFETY: `wide` is NUL-terminated UTF-16 and all three output pointers are valid writable `u64`s.
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            wide.as_ptr(),
            &mut free_bytes_available,
            &mut total_bytes,
            &mut total_free_bytes,
        )
    };

    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(VolumeCapacity {
        total_bytes,
        available_bytes: free_bytes_available,
        important_available_bytes: free_bytes_available,
        purgeable_bytes: 0,
        local_snapshots: Vec::new(),
    })
}
