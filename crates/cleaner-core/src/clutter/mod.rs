//! My Clutter: 3-stage `blake3` Exact Duplicate Finder, perceptual-hash + BK-tree
//! Similar Photo Finder, and Large & Old Files analyzer.

pub mod duplicates;
pub mod large_old;
pub mod photos;

#[cfg(test)]
mod tests;

use std::path::Path;

/// Returns `true` if `path` is a Photos Library bundle or lies inside one.
/// Photos libraries are excluded from scanning by default and always deny-listed for deletion.
pub fn is_inside_photos_library(path: &Path) -> bool {
    path.components().any(|c| {
        c.as_os_str().to_str().is_some_and(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".photoslibrary") || lower.ends_with(".photolibrary")
        })
    })
}
