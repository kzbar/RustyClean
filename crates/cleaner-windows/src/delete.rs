//! Safe permanent deletion on Windows without following symlinks or directory junctions.

use std::fs;
use std::io;
use std::path::Path;

use cleaner_core::executor::PermanentDeleter;

/// Safe permanent deleter that inspects each node with `symlink_metadata` and never
/// follows symlinks or NTFS reparse points / directory junctions.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafePermanentDeleter;

impl SafePermanentDeleter {
    /// Permanently removes `path` (recursively if it is a real directory).
    /// Symlinks and directory junctions are unlinked themselves without touching their targets.
    pub fn delete(path: &Path) -> io::Result<()> {
        if path.parent().is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot delete filesystem root path",
            ));
        }
        delete_recursive(path)
    }
}

impl PermanentDeleter for SafePermanentDeleter {
    fn delete_tree(&self, path: &Path) -> io::Result<()> {
        Self::delete(path)
    }
}

#[allow(clippy::permissions_set_readonly_false)] // Windows-only: clears FILE_ATTRIBUTE_READONLY before unlink.
fn clear_readonly_if_needed(path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn delete_recursive(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let ft = meta.file_type();

    // Never follow symlinks (or NTFS directory junctions, which report `is_symlink()` on Windows).
    if ft.is_symlink() {
        clear_readonly_if_needed(path);
        return fs::remove_file(path).or_else(|_| fs::remove_dir(path));
    }

    if !ft.is_dir() {
        clear_readonly_if_needed(path);
        return fs::remove_file(path);
    }

    let entries: Vec<_> = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
    for entry in entries {
        delete_recursive(&entry.path())?;
    }

    clear_readonly_if_needed(path);
    fs::remove_dir(path)
}
