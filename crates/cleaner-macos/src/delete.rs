//! Safe permanent deletion using `openat(O_NOFOLLOW | O_DIRECTORY)` + `unlinkat`.
//!
//! Never uses `std::fs::remove_dir_all`, and never follows directory or leaf symlinks.

use std::ffi::{CStr, CString};
use std::io;
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use cleaner_core::executor::PermanentDeleter;

/// RAII wrapper around a POSIX file descriptor.
struct OwnedFd(libc::c_int);

impl Drop for OwnedFd {
    fn drop(&mut self) {
        // SAFETY: `self.0` is an open file descriptor owned exclusively by this wrapper.
        let _ = unsafe { libc::close(self.0) };
    }
}

/// Safe permanent deleter using `*at` syscalls with `O_NOFOLLOW`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafePermanentDeleter;

impl SafePermanentDeleter {
    /// Permanently removes `path` (recursively if it is a real directory).
    /// Symlinks are unlinked themselves without following their targets.
    pub fn delete(path: &Path) -> io::Result<()> {
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "cannot delete root path")
        })?;
        let leaf = path
            .file_name()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
        let parent_c = CString::new(parent.as_os_str().as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in parent path"))?;
        let leaf_c = CString::new(leaf.as_bytes())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in file name"))?;

        // SAFETY: `parent_c` is a valid NUL-terminated path; flags open a directory fd read-only.
        let parent_fd = unsafe {
            libc::open(
                parent_c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if parent_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let parent_fd = OwnedFd(parent_fd);
        delete_at(parent_fd.0, &leaf_c)
    }
}

impl PermanentDeleter for SafePermanentDeleter {
    fn delete_tree(&self, path: &Path) -> io::Result<()> {
        Self::delete(path)
    }
}

fn delete_at(dirfd: libc::c_int, name: &CStr) -> io::Result<()> {
    let mut st = MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `dirfd` is a valid directory fd, `name` is NUL-terminated, and `st` is writable.
    let rc = unsafe {
        libc::fstatat(
            dirfd,
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded so `st` is initialized.
    let st = unsafe { st.assume_init() };
    let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
    if !is_dir {
        // SAFETY: `dirfd` is a valid directory fd and `name` is NUL-terminated; unlinks file or symlink.
        let rc = unsafe { libc::unlinkat(dirfd, name.as_ptr(), 0) };
        return if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        };
    }

    // Open the child directory with O_NOFOLLOW | O_DIRECTORY so a symlink swap fails with ELOOP/ENOTDIR.
    // SAFETY: `dirfd` is valid and `name` is NUL-terminated.
    let child_fd = unsafe {
        libc::openat(
            dirfd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if child_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // `fdopendir` takes ownership of `child_fd` on success.
    // SAFETY: `child_fd` is a newly opened directory fd owned by this function.
    let dir_ptr = unsafe { libc::fdopendir(child_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `child_fd`.
        let _ = unsafe { libc::close(child_fd) };
        return Err(err);
    }

    // Collect child names first so we don't mutate the directory while iterating `readdir`.
    let mut children: Vec<CString> = Vec::new();
    let mut read_err: Option<io::Error> = None;
    loop {
        // SAFETY: `dir_ptr` is a valid open `DIR*`.
        let entry = unsafe { libc::readdir(dir_ptr) };
        if entry.is_null() {
            break;
        }
        // SAFETY: `entry` is non-null and valid until the next `readdir`/`closedir` call.
        let name_ptr = unsafe { (*entry).d_name.as_ptr() };
        // SAFETY: `d_name` in `libc::dirent` is NUL-terminated and lives as long as `entry`.
        let d_name = unsafe { CStr::from_ptr(name_ptr) };
        if d_name.to_bytes() == b"." || d_name.to_bytes() == b".." {
            continue;
        }
        children.push(d_name.to_owned());
    }

    for child in &children {
        if let Err(e) = delete_at(child_fd, child) {
            read_err = Some(e);
            break;
        }
    }

    // SAFETY: `dir_ptr` is owned by this function and closed exactly once (also closes `child_fd`).
    let _ = unsafe { libc::closedir(dir_ptr) };

    if let Some(e) = read_err {
        return Err(e);
    }

    // SAFETY: `dirfd` is valid and `name` is a now-empty directory; AT_REMOVEDIR removes it.
    let rc = unsafe { libc::unlinkat(dirfd, name.as_ptr(), libc::AT_REMOVEDIR) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn deletes_nested_tree_without_following_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let victim = outside.path().join("victim.txt");
        fs::write(&victim, b"must survive").unwrap();

        let target = dir.path().join("to_delete");
        fs::create_dir_all(target.join("nested")).unwrap();
        fs::write(target.join("nested/a.bin"), b"bye").unwrap();
        symlink(outside.path(), target.join("nested/outside_link")).unwrap();
        symlink(&victim, target.join("file_link")).unwrap();

        SafePermanentDeleter::delete(&target).unwrap();
        assert!(!target.exists());
        assert!(victim.exists(), "symlink target outside tree must survive");
        assert_eq!(fs::read(&victim).unwrap(), b"must survive");
    }
}
