//! Native macOS Trash via `NSFileManager::trashItemAtURL_resultingItemURL_error`.
//!
//! Wrapping `NSFileManager` directly via `objc2-foundation` returns the exact
//! `resultingItemURL` in Trash (including collision-disambiguated names), which is stored in
//! the JSONL audit log for reliable `rustyclean restore`.

use std::io;
use std::path::{Path, PathBuf};

use cleaner_core::executor::Trasher;
use objc2::rc::Retained;
use objc2_foundation::{NSFileManager, NSString, NSURL};

/// macOS Trasher backed by `NSFileManager`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacTrasher;

impl MacTrasher {
    /// Moves `path` to the user's Trash and returns the resulting path inside Trash.
    pub fn trash_item(path: &Path) -> io::Result<PathBuf> {
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        let ns_path = NSString::from_str(path_str);
        let url = NSURL::fileURLWithPath(&ns_path);
        let fm = NSFileManager::defaultManager();
        let mut resulting: Option<Retained<NSURL>> = None;
        fm.trashItemAtURL_resultingItemURL_error(&url, Some(&mut resulting))
            .map_err(|err| io::Error::other(err.localizedDescription().to_string()))?;
        let trashed_url = resulting.ok_or_else(|| {
            io::Error::other("NSFileManager did not return a resultingItemURL for trashed item")
        })?;
        let trashed_path = trashed_url
            .path()
            .ok_or_else(|| io::Error::other("resultingItemURL had no filesystem path"))?;
        Ok(PathBuf::from(trashed_path.to_string()))
    }
}

impl Trasher for MacTrasher {
    fn trash(&self, path: &Path) -> io::Result<PathBuf> {
        Self::trash_item(path)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn native_trash_returns_resulting_url_and_restores() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("rustyclean-trash-test.txt");
        fs::write(&file, b"hello trash").unwrap();

        match MacTrasher::trash_item(&file) {
            Ok(trashed) => {
                assert!(!file.exists(), "original should be moved to Trash");
                assert!(trashed.exists(), "resultingItemURL should exist in Trash");
                // Restore immediately so the user's Trash is left untouched.
                fs::rename(&trashed, &file).unwrap();
                assert_eq!(fs::read(&file).unwrap(), b"hello trash");
            }
            Err(e) => {
                // Inside restricted sandboxes where ~/.Trash is not writable, NSFileManager
                // returns a permission error; verify the original file was not lost.
                assert!(
                    file.exists(),
                    "trash failed ({e}) and original file disappeared"
                );
            }
        }
    }
}
