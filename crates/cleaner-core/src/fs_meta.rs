//! Cross-platform filesystem metadata and private file/directory creation helpers.
//!
//! On Unix (`#[cfg(unix)]`), all metadata queries delegate directly to
//! `std::os::unix::fs::MetadataExt` and private file/directory creation uses
//! `DirBuilderExt::mode` / `OpenOptionsExt::mode` with zero behavioral change.
//!
//! On Windows (`#[cfg(windows)]`), standard `std::fs::Metadata` methods are used
//! (`len`, `modified`, `created`) with safe placeholder defaults (`0` / `1`) for
//! Unix-only fields (`dev`, `ino`, `blocks`, `nlink`).

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::Path;
#[cfg(windows)]
use std::time::{SystemTime, UNIX_EPOCH};

/// Device ID (`st_dev` on Unix; `0` on Windows).
pub fn dev(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.dev()
    }
    #[cfg(windows)]
    {
        let _ = meta;
        0
    }
}

/// Inode number (`st_ino` on Unix; `0` on Windows).
pub fn ino(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ino()
    }
    #[cfg(windows)]
    {
        let _ = meta;
        0
    }
}

/// Apparent logical size in bytes (`st_size` on Unix; `Metadata::len` on Windows).
pub fn size(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.size()
    }
    #[cfg(windows)]
    {
        meta.len()
    }
}

/// Allocated 512-byte block count (`st_blocks` on Unix; `0` on Windows).
pub fn blocks(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.blocks()
    }
    #[cfg(windows)]
    {
        let _ = meta;
        0
    }
}

/// Allocated bytes on disk (`st_blocks * 512` on Unix; `Metadata::len` on Windows).
pub fn allocated_bytes(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        blocks(meta).saturating_mul(512)
    }
    #[cfg(windows)]
    {
        meta.len()
    }
}

/// Hard-link count (`st_nlink` on Unix; `1` on Windows).
pub fn nlink(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(windows)]
    {
        let _ = meta;
        1
    }
}

/// Last modification time in whole seconds since the Unix epoch.
pub fn mtime(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime()
    }
    #[cfg(windows)]
    {
        system_time_to_secs(meta.modified())
    }
}

/// Sub-second nanosecond component of the last modification time.
pub fn mtime_nsec(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.mtime_nsec()
    }
    #[cfg(windows)]
    {
        system_time_to_subsec_nanos(meta.modified())
    }
}

/// Status-change time (Unix `st_ctime`) or creation time (Windows) in whole seconds since epoch.
pub fn ctime(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ctime()
    }
    #[cfg(windows)]
    {
        system_time_to_secs(meta.created())
    }
}

/// Sub-second nanosecond component of `ctime`.
pub fn ctime_nsec(meta: &Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ctime_nsec()
    }
    #[cfg(windows)]
    {
        system_time_to_subsec_nanos(meta.created())
    }
}

/// Creates `path` and any missing parent directories, restricting permissions to `0o700` on Unix.
pub fn create_private_dir_all(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
    }
    #[cfg(windows)]
    {
        fs::create_dir_all(path)
    }
}

/// Opens `path` for append (creating if absent), restricting permissions to `0o600` on Unix.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        OpenOptions::new().create(true).append(true).open(path)
    }
}

#[cfg(windows)]
fn system_time_to_secs(res: io::Result<SystemTime>) -> i64 {
    let Ok(t) = res else {
        return 0;
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => {
            let d = e.duration();
            -(i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
        }
    }
}

#[cfg(windows)]
fn system_time_to_subsec_nanos(res: io::Result<SystemTime>) -> i64 {
    let Ok(t) = res else {
        return 0;
    };
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::from(d.subsec_nanos()),
        Err(_) => 0,
    }
}
