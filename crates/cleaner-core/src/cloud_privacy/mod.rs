//! Cloud Storage (evict-only protocol, never delete un-synced files) and file-level
//! Browser Privacy Cleaner (100% pure Rust, no bundled SQLite C).

pub mod cloud;
pub mod privacy;

#[cfg(test)]
mod tests;
