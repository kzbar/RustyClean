//! Path normalization and case/Unicode-insensitive comparison keys.
//!
//! APFS volumes are (by default) case-insensitive and normalization-insensitive, so two
//! byte-wise different strings may name the same file. All safety comparisons therefore
//! operate on [`PathKey`]s whose components are NFC-normalized and lower-cased.

#[cfg(windows)]
use std::path::Prefix;
use std::path::{Component, Path, PathBuf};

use unicode_normalization::UnicodeNormalization;

/// Errors produced while normalizing a path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// The path was empty.
    #[error("empty path")]
    Empty,
    /// Relative paths are rejected; callers must supply absolute paths.
    #[error("path is not absolute: {0}")]
    NotAbsolute(PathBuf),
    /// A `..` component would climb above `/` (fail-closed instead of clamping).
    #[error("path escapes the filesystem root: {0}")]
    EscapesRoot(PathBuf),
    /// APFS requires UTF-8 names; anything else is rejected.
    #[error("path is not valid UTF-8: {0:?}")]
    InvalidEncoding(PathBuf),
    /// Embedded NUL bytes are never valid in a path.
    #[error("path contains a NUL byte: {0:?}")]
    ContainsNul(PathBuf),
}

/// Lexically normalizes an absolute path without touching the filesystem:
/// removes `.` components and redundant separators, and resolves `..` against the
/// preceding component. A `..` that would climb above `/` is an error.
pub fn lexical_normalize(path: &Path) -> Result<PathBuf, PathError> {
    let s = path
        .to_str()
        .ok_or_else(|| PathError::InvalidEncoding(path.to_path_buf()))?;
    if s.is_empty() {
        return Err(PathError::Empty);
    }
    if s.contains('\0') {
        return Err(PathError::ContainsNul(path.to_path_buf()));
    }
    if !path.is_absolute() {
        return Err(PathError::NotAbsolute(path.to_path_buf()));
    }
    let mut parts: Vec<&str> = Vec::new();
    #[cfg(windows)]
    let mut prefix_root: Option<PathBuf> = None;

    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                if parts.pop().is_none() {
                    return Err(PathError::EscapesRoot(path.to_path_buf()));
                }
            }
            Component::Normal(name) => match name.to_str() {
                Some(name) => parts.push(name),
                None => return Err(PathError::InvalidEncoding(path.to_path_buf())),
            },
            #[cfg(not(windows))]
            Component::Prefix(_) => return Err(PathError::NotAbsolute(path.to_path_buf())),
            #[cfg(windows)]
            Component::Prefix(prefix) => {
                prefix_root = Some(normalize_windows_prefix(prefix.kind(), path)?);
            }
        }
    }

    #[cfg(not(windows))]
    let mut out = PathBuf::from("/");
    #[cfg(windows)]
    let mut out = prefix_root.ok_or_else(|| PathError::NotAbsolute(path.to_path_buf()))?;

    out.extend(parts);
    Ok(out)
}

#[cfg(windows)]
fn normalize_windows_prefix(kind: Prefix<'_>, full_path: &Path) -> Result<PathBuf, PathError> {
    match kind {
        Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
            let letter = (drive as char).to_ascii_uppercase();
            Ok(PathBuf::from(format!("{letter}:\\")))
        }
        Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
            let server = server
                .to_str()
                .ok_or_else(|| PathError::InvalidEncoding(full_path.to_path_buf()))?;
            let share = share
                .to_str()
                .ok_or_else(|| PathError::InvalidEncoding(full_path.to_path_buf()))?;
            Ok(PathBuf::from(format!("\\\\{server}\\{share}\\")))
        }
        Prefix::Verbatim(name) => {
            let name = name
                .to_str()
                .ok_or_else(|| PathError::InvalidEncoding(full_path.to_path_buf()))?;
            Ok(PathBuf::from(format!("\\\\?\\{name}\\")))
        }
        Prefix::DeviceNS(name) => {
            let name = name
                .to_str()
                .ok_or_else(|| PathError::InvalidEncoding(full_path.to_path_buf()))?;
            Ok(PathBuf::from(format!("\\\\.\\{name}\\")))
        }
    }
}

/// Normalizes a Windows-style drive or UNC prefix string (pure helper, testable on any OS).
#[cfg(any(windows, test))]
fn fold_windows_prefix_str(prefix: &str) -> String {
    let trimmed = prefix
        .strip_prefix(r"\\?\")
        .or_else(|| prefix.strip_prefix(r"\\.\"))
        .unwrap_or(prefix)
        .trim_end_matches(['\\', '/']);
    fold_component(trimmed)
}

/// Folds one path component for comparison: NFC → lower-case → NFC.
pub fn fold_component(component: &str) -> String {
    component.nfc().flat_map(char::to_lowercase).nfc().collect()
}

/// A case-folded, normalized, component-wise comparison key for an absolute path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathKey {
    components: Vec<String>,
}

impl PathKey {
    /// Builds a key from an arbitrary absolute path (normalizing it lexically first).
    pub fn new(path: &Path) -> Result<Self, PathError> {
        let normalized = lexical_normalize(path)?;
        Ok(Self::from_normalized(&normalized))
    }

    /// Builds a key from a path that has already been lexically normalized.
    fn from_normalized(path: &Path) -> Self {
        let components = path
            .components()
            .filter_map(|c| match c {
                #[cfg(windows)]
                Component::Prefix(prefix) => {
                    prefix.as_os_str().to_str().map(fold_windows_prefix_str)
                }
                Component::Normal(name) => name.to_str().map(fold_component),
                _ => None,
            })
            .collect();
        Self { components }
    }

    /// Folded components (empty for `/`).
    pub fn components(&self) -> &[String] {
        &self.components
    }

    /// Number of components below `/`.
    pub fn depth(&self) -> usize {
        self.components.len()
    }

    /// `true` if `self` equals `ancestor` or lies anywhere below it.
    pub fn starts_with(&self, ancestor: &PathKey) -> bool {
        self.components.len() >= ancestor.components.len()
            && self
                .components
                .iter()
                .zip(&ancestor.components)
                .all(|(a, b)| a == b)
    }

    /// `true` if `self` lies strictly below `ancestor` (never equal).
    pub fn is_strictly_under(&self, ancestor: &PathKey) -> bool {
        self.components.len() > ancestor.components.len() && self.starts_with(ancestor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(windows))]
    #[test]
    fn normalizes_dots_and_separators() {
        let p = lexical_normalize(Path::new("/a//b/./c/../d/")).unwrap();
        assert_eq!(p, PathBuf::from("/a/b/d"));
    }

    #[cfg(not(windows))]
    #[test]
    fn rejects_escape_relative_and_nul() {
        assert!(matches!(
            lexical_normalize(Path::new("/a/../../etc")),
            Err(PathError::EscapesRoot(_))
        ));
        assert!(matches!(
            lexical_normalize(Path::new("a/b")),
            Err(PathError::NotAbsolute(_))
        ));
        assert!(matches!(
            lexical_normalize(Path::new("/a\0b")),
            Err(PathError::ContainsNul(_))
        ));
        assert_eq!(lexical_normalize(Path::new("")), Err(PathError::Empty));
    }

    #[cfg(not(windows))]
    #[test]
    fn keys_are_case_and_normalization_insensitive() {
        let composed = PathKey::new(Path::new("/Users/X/Caf\u{e9}")).unwrap();
        let decomposed = PathKey::new(Path::new("/users/x/CAFE\u{301}")).unwrap();
        assert_eq!(composed, decomposed);
    }

    #[cfg(not(windows))]
    #[test]
    fn prefix_relations() {
        let root = PathKey::new(Path::new("/usr/local")).unwrap();
        let child = PathKey::new(Path::new("/USR/Local/var")).unwrap();
        let sibling = PathKey::new(Path::new("/usr/localx")).unwrap();
        assert!(child.is_strictly_under(&root));
        assert!(root.starts_with(&root));
        assert!(!root.is_strictly_under(&root));
        assert!(!sibling.starts_with(&root));
    }

    #[test]
    fn windows_prefix_folding_distinguishes_drives_and_unc() {
        assert_eq!(fold_windows_prefix_str(r"C:\"), "c:");
        assert_eq!(fold_windows_prefix_str(r"\\?\c:\"), "c:");
        assert_ne!(
            fold_windows_prefix_str(r"C:\"),
            fold_windows_prefix_str(r"D:\")
        );
        assert_eq!(
            fold_windows_prefix_str(r"\\Server\Share\"),
            fold_windows_prefix_str(r"\\SERVER\share")
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_lexical_normalize_and_keys() {
        let p = lexical_normalize(Path::new(r"c:\Users\Alice\.\AppData\..\Local")).unwrap();
        assert_eq!(p, PathBuf::from(r"C:\Users\Alice\Local"));

        let verbatim = lexical_normalize(Path::new(r"\\?\C:\Users\Alice")).unwrap();
        assert_eq!(verbatim, PathBuf::from(r"C:\Users\Alice"));

        let c_key = PathKey::new(Path::new(r"C:\foo")).unwrap();
        let d_key = PathKey::new(Path::new(r"D:\foo")).unwrap();
        assert_ne!(c_key, d_key);

        let root = PathKey::new(Path::new(r"C:\Users")).unwrap();
        let child = PathKey::new(Path::new(r"c:\users\alice")).unwrap();
        assert!(child.is_strictly_under(&root));
    }
}
