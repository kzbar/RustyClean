//! Shared safe parallel filesystem walker (`jwalk` on a bounded `rayon` pool).
//!
//! Guarantees:
//! * `lstat` only — never follows directory symlinks.
//! * Respects mount boundaries (`st_dev` change → [`SkipReason::CrossDevice`]) by default.
//! * Tracks visited directory `(dev, ino)` pairs to break bind/mount cycles.
//! * Enforces a maximum depth (default 512).
//! * Maps `EPERM` / `EACCES` / `ENOENT` to non-fatal [`SkipEntry`] records.
//! * Checks [`CancellationToken`] during traversal.
//! * Aware of macOS APFS firmlinks (`/usr/share/firmlinks`) to avoid double-counting
//!   `/System/Volumes/Data` aliases.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use jwalk::{Parallelism, WalkDirGeneric};
use tokio_util::sync::CancellationToken;

use crate::fs_meta;
use crate::model::{ModuleId, Sizes};
use crate::path::{PathKey, lexical_normalize};
#[cfg(target_os = "macos")]
use crate::safety::SF_RESTRICTED;
use crate::scanner::{EventSink, ScanEvent, SkipEntry, SkipReason};

/// Default maximum directory traversal depth.
pub const DEFAULT_MAX_DEPTH: usize = 512;

/// Maximum worker threads in the dedicated I/O walker pool.
pub const MAX_WALKER_THREADS: usize = 8;

/// Prefix of the APFS Data volume on macOS Catalina+.
const DATA_VOLUME_PREFIX: &str = "/System/Volumes/Data";

/// Parsed macOS firmlink table (`/usr/share/firmlinks`).
///
/// Each entry maps a user-visible path (e.g. `/Users`) to its backing path under
/// `/System/Volumes/Data` (e.g. `Users`).
#[derive(Debug, Clone, Default)]
pub struct FirmlinkMap {
    /// `(user_visible_root, data_volume_root)` pairs.
    pairs: Vec<(PathBuf, PathBuf)>,
}

impl FirmlinkMap {
    /// Parses the `/usr/share/firmlinks` format (`<user_path>\t<data_rel_path>`).
    pub fn parse(content: &str) -> Self {
        let mut pairs = Vec::new();
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split('\t');
            let Some(user_path) = parts.next() else {
                continue;
            };
            let Some(data_rel) = parts.next() else {
                continue;
            };
            let user = PathBuf::from(user_path);
            let data = Path::new(DATA_VOLUME_PREFIX).join(data_rel.trim_start_matches('/'));
            pairs.push((user, data));
        }
        // Longest prefix first so more specific firmlinks match before parents.
        pairs.sort_by_key(|a| std::cmp::Reverse(a.1.as_os_str().len()));
        Self { pairs }
    }

    /// Loads `/usr/share/firmlinks` when present; returns an empty map otherwise.
    pub fn load_system() -> Self {
        match std::fs::read_to_string("/usr/share/firmlinks") {
            Ok(text) => Self::parse(&text),
            Err(_) => Self::default(),
        }
    }

    /// Maps a `/System/Volumes/Data/...` path back to its user-visible firmlink path if one
    /// applies; otherwise returns the original path unchanged.
    pub fn to_user_visible(&self, path: &Path) -> PathBuf {
        for (user_root, data_root) in &self.pairs {
            if let Ok(rest) = path.strip_prefix(data_root) {
                return if rest.as_os_str().is_empty() {
                    user_root.clone()
                } else {
                    user_root.join(rest)
                };
            }
        }
        path.to_path_buf()
    }

    /// `true` if `path` is the `/System/Volumes/Data` root itself, which aliases firmlinked
    /// subtrees when walking `/`.
    pub fn is_data_volume_root(path: &Path) -> bool {
        lexical_normalize(path)
            .ok()
            .and_then(|p| PathKey::new(&p).ok())
            .zip(PathKey::new(Path::new(DATA_VOLUME_PREFIX)).ok())
            .is_some_and(|(a, b)| a == b)
    }
}

/// Configuration for [`walk_dir`] and [`dir_usage`].
#[derive(Debug, Clone)]
pub struct WalkConfig {
    /// Maximum recursion depth (default 512).
    pub max_depth: usize,
    /// When `true`, do not descend into directories on a different `st_dev`.
    pub stay_on_filesystem: bool,
    /// Dedicated rayon worker thread count (`min(available_parallelism, 8)` by default).
    pub threads: usize,
    /// Skip `/System/Volumes/Data` when walking `/` to prevent firmlink double-counting.
    pub skip_data_volume_alias: bool,
}

impl Default for WalkConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(4);
        Self {
            max_depth: DEFAULT_MAX_DEPTH,
            stay_on_filesystem: true,
            threads: cores.clamp(1, MAX_WALKER_THREADS),
            skip_data_volume_alias: true,
        }
    }
}

/// One filesystem entry yielded by [`walk_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkEntry {
    /// Entry path.
    pub path: PathBuf,
    /// Recursion depth relative to the walk root (`0` is the root itself).
    pub depth: usize,
    /// `lstat` sizes.
    pub sizes: Sizes,
    /// `st_dev`.
    pub dev: u64,
    /// `st_ino`.
    pub ino: u64,
    /// `st_nlink`.
    pub nlink: u64,
    /// `mtime` in seconds since Unix epoch.
    pub mtime_secs: i64,
    /// `true` if regular directory (never a symlink).
    pub is_dir: bool,
    /// `true` if symlink.
    pub is_symlink: bool,
}

/// Output of [`walk_dir`].
#[derive(Debug, Clone, Default)]
pub struct WalkOutput {
    /// All visited entries (lstat).
    pub entries: Vec<WalkEntry>,
    /// Non-fatal skips encountered.
    pub skipped: Vec<SkipEntry>,
    /// `true` if cancelled before completion.
    pub cancelled: bool,
}

/// Output of [`dir_usage`].
#[derive(Debug, Clone, Default)]
pub struct UsageSummary {
    /// Accumulated sizes (hardlinks with `nlink > 1` deduplicated by `(dev, ino)`).
    pub sizes: Sizes,
    /// Number of files counted.
    pub files: u64,
    /// Non-fatal skips encountered.
    pub skipped: Vec<SkipEntry>,
    /// `true` if cancelled before completion.
    pub cancelled: bool,
}

/// Classifies an I/O error on `path` into a non-fatal [`SkipReason`].
pub fn classify_io_error(path: &Path, err: &io::Error) -> SkipReason {
    #[cfg(target_os = "macos")]
    if err.raw_os_error() == Some(1) {
        // EPERM on macOS: SIP-protected location vs TCC / Full Disk Access.
        return if is_sip_path(path) {
            SkipReason::SipProtected
        } else {
            SkipReason::TccDenied
        };
    }

    #[cfg(not(target_os = "macos"))]
    let _ = path;

    match err.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => SkipReason::Vanished,
        io::ErrorKind::PermissionDenied => SkipReason::PermissionDenied,
        _ => SkipReason::Other(err.to_string()),
    }
}

#[cfg(target_os = "macos")]
fn is_sip_path(path: &Path) -> bool {
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && is_sip_restricted(&meta)
    {
        return true;
    }
    path.starts_with("/System")
        || path.starts_with("/usr/bin")
        || path.starts_with("/usr/sbin")
        || path.starts_with("/usr/lib")
        || path.starts_with("/Library/Apple")
}

#[cfg(target_os = "macos")]
fn is_sip_restricted(meta: &std::fs::Metadata) -> bool {
    use std::os::macos::fs::MetadataExt;
    meta.st_flags() & SF_RESTRICTED != 0
}

/// Builds a bounded rayon thread pool dedicated to filesystem walking.
pub fn build_walker_pool(threads: usize) -> io::Result<Arc<rayon::ThreadPool>> {
    let n = threads.clamp(1, MAX_WALKER_THREADS);
    rayon::ThreadPoolBuilder::new()
        .num_threads(n)
        .thread_name(|i| format!("rustyclean-walk-{i}"))
        .build()
        .map(Arc::new)
        .map_err(io::Error::other)
}

/// Pluggable directory walker backend (default [`JwalkWalker`]; macOS fast backend
/// `MacFastWalker` using `getattrlistbulk(2)` lives in `cleaner-macos`).
pub trait DirWalker: Send + Sync {
    /// Walks `root` and returns all visited entries plus non-fatal skips.
    fn walk(
        &self,
        root: &Path,
        module: &ModuleId,
        config: &WalkConfig,
        pool: Option<Arc<rayon::ThreadPool>>,
        sink: &EventSink,
        cancel: &CancellationToken,
    ) -> WalkOutput;
}

/// Default portable `jwalk` directory walker backend.
#[derive(Debug, Clone, Copy, Default)]
pub struct JwalkWalker;

impl DirWalker for JwalkWalker {
    fn walk(
        &self,
        root: &Path,
        module: &ModuleId,
        config: &WalkConfig,
        pool: Option<Arc<rayon::ThreadPool>>,
        sink: &EventSink,
        cancel: &CancellationToken,
    ) -> WalkOutput {
        walk_dir(root, module, config, pool, sink, cancel)
    }
}

/// Walks `root` in parallel using `jwalk` on a bounded rayon pool, enforcing all safety
/// invariants (no symlink traversal, cross-device boundary, `(dev, ino)` cycle guard,
/// max depth, non-fatal error classification, cancellation).
pub fn walk_dir(
    root: &Path,
    module: &ModuleId,
    config: &WalkConfig,
    pool: Option<Arc<rayon::ThreadPool>>,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> WalkOutput {
    let mut out = WalkOutput::default();
    if cancel.is_cancelled() {
        out.cancelled = true;
        return out;
    }

    let root_meta = match std::fs::symlink_metadata(root) {
        Ok(m) => m,
        Err(e) => {
            let reason = classify_io_error(root, &e);
            out.skipped.push(SkipEntry {
                path: root.to_path_buf(),
                reason: reason.clone(),
            });
            sink.emit(ScanEvent::Skipped {
                path: root.to_path_buf(),
                reason,
            });
            return out;
        }
    };

    // Never follow a symlink passed as the walk root.
    if root_meta.file_type().is_symlink() {
        out.entries
            .push(entry_from_meta(root.to_path_buf(), 0, &root_meta));
        return out;
    }

    if !root_meta.file_type().is_dir() {
        out.entries
            .push(entry_from_meta(root.to_path_buf(), 0, &root_meta));
        return out;
    }

    let root_dev = fs_meta::dev(&root_meta);
    let visited: Arc<Mutex<HashSet<(u64, u64)>>> = Arc::new(Mutex::new(HashSet::new()));

    let pool = match pool {
        Some(p) => p,
        None => match build_walker_pool(config.threads) {
            Ok(p) => p,
            Err(e) => {
                out.skipped.push(SkipEntry {
                    path: root.to_path_buf(),
                    reason: SkipReason::Other(e.to_string()),
                });
                return out;
            }
        },
    };

    let stay_on_fs = config.stay_on_filesystem;
    let skip_data_vol = config.skip_data_volume_alias;
    let visited_cb = Arc::clone(&visited);
    let skips_cb: Arc<Mutex<Vec<SkipEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let skips_inner = Arc::clone(&skips_cb);
    let cancel_cb = cancel.clone();

    let walker =
        WalkDirGeneric::<((), ())>::new(root)
            .follow_links(false)
            .skip_hidden(false)
            .max_depth(config.max_depth)
            .parallelism(Parallelism::RayonExistingPool {
                pool,
                busy_timeout: None,
            })
            .process_read_dir(move |_depth, _parent, _state, children| {
                if cancel_cb.is_cancelled() {
                    children.clear();
                    return;
                }
                for child_res in children.iter_mut() {
                    let Ok(child) = child_res else {
                        continue;
                    };
                    if !child.file_type.is_dir() {
                        continue;
                    }
                    let child_path = child.path();
                    if skip_data_vol && FirmlinkMap::is_data_volume_root(&child_path) {
                        child.read_children_path = None;
                        continue;
                    }
                    match std::fs::symlink_metadata(&child_path) {
                        Ok(meta) => {
                            if meta.file_type().is_symlink() {
                                child.read_children_path = None;
                                skips_inner.lock().unwrap_or_else(|e| e.into_inner()).push(
                                    SkipEntry {
                                        path: child_path,
                                        reason: SkipReason::Symlink,
                                    },
                                );
                                continue;
                            }
                            let dev = fs_meta::dev(&meta);
                            let ino = fs_meta::ino(&meta);
                            if stay_on_fs && dev != root_dev {
                                child.read_children_path = None;
                                skips_inner.lock().unwrap_or_else(|e| e.into_inner()).push(
                                    SkipEntry {
                                        path: child_path,
                                        reason: SkipReason::CrossDevice,
                                    },
                                );
                                continue;
                            }
                            if (dev, ino) != (0, 0) {
                                let mut seen = visited_cb.lock().unwrap_or_else(|e| e.into_inner());
                                if !seen.insert((dev, ino)) {
                                    child.read_children_path = None;
                                    skips_inner.lock().unwrap_or_else(|e| e.into_inner()).push(
                                        SkipEntry {
                                            path: child_path,
                                            reason: SkipReason::LoopDetected,
                                        },
                                    );
                                }
                            }
                        }
                        Err(e) => {
                            child.read_children_path = None;
                            skips_inner
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(SkipEntry {
                                    path: child_path.clone(),
                                    reason: classify_io_error(&child_path, &e),
                                });
                        }
                    }
                }
            });

    for item in walker {
        if cancel.is_cancelled() {
            out.cancelled = true;
            break;
        }
        match item {
            Ok(entry) => {
                let path = entry.path();
                if let Some(read_err) = &entry.read_children_error {
                    let reason = classify_jwalk_error(&path, read_err);
                    out.skipped.push(SkipEntry {
                        path: path.clone(),
                        reason: reason.clone(),
                    });
                    sink.emit(ScanEvent::Skipped {
                        path: path.clone(),
                        reason,
                    });
                }
                match entry.metadata() {
                    Ok(meta) => {
                        let we = entry_from_meta(path.clone(), entry.depth, &meta);
                        sink.record_progress(module, 1, we.sizes.allocated, Some(path));
                        out.entries.push(we);
                    }
                    Err(e) => {
                        let reason = classify_jwalk_error(&path, &e);
                        out.skipped.push(SkipEntry {
                            path: path.clone(),
                            reason: reason.clone(),
                        });
                        sink.emit(ScanEvent::Skipped { path, reason });
                    }
                }
            }
            Err(e) => {
                let path = e
                    .path()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| root.to_path_buf());
                let reason = classify_jwalk_error(&path, &e);
                out.skipped.push(SkipEntry {
                    path: path.clone(),
                    reason: reason.clone(),
                });
                sink.emit(ScanEvent::Skipped { path, reason });
            }
        }
    }

    let extra_skips = std::mem::take(&mut *skips_cb.lock().unwrap_or_else(|e| e.into_inner()));
    for s in extra_skips {
        sink.emit(ScanEvent::Skipped {
            path: s.path.clone(),
            reason: s.reason.clone(),
        });
        out.skipped.push(s);
    }

    out
}

/// Computes total logical and allocated sizes for `path` (single file, symlink, or
/// directory subtree), deduplicating hardlinks (`nlink > 1`) by `(dev, ino)`.
pub fn dir_usage(
    path: &Path,
    module: &ModuleId,
    config: &WalkConfig,
    pool: Option<Arc<rayon::ThreadPool>>,
    sink: &EventSink,
    cancel: &CancellationToken,
) -> UsageSummary {
    let walk = walk_dir(path, module, config, pool, sink, cancel);
    let mut summary = UsageSummary {
        sizes: Sizes::default(),
        files: 0,
        skipped: walk.skipped,
        cancelled: walk.cancelled,
    };
    let mut hardlinks: HashSet<(u64, u64)> = HashSet::new();
    for entry in &walk.entries {
        if entry.is_dir {
            continue;
        }
        if entry.nlink > 1 && !hardlinks.insert((entry.dev, entry.ino)) {
            continue;
        }
        summary.files += 1;
        summary.sizes.logical = summary.sizes.logical.saturating_add(entry.sizes.logical);
        summary.sizes.allocated = summary
            .sizes
            .allocated
            .saturating_add(entry.sizes.allocated);
    }
    summary
}

fn entry_from_meta(path: PathBuf, depth: usize, meta: &std::fs::Metadata) -> WalkEntry {
    WalkEntry {
        path,
        depth,
        sizes: Sizes {
            logical: fs_meta::size(meta),
            allocated: fs_meta::allocated_bytes(meta),
        },
        dev: fs_meta::dev(meta),
        ino: fs_meta::ino(meta),
        nlink: fs_meta::nlink(meta),
        mtime_secs: fs_meta::mtime(meta),
        is_dir: meta.file_type().is_dir(),
        is_symlink: meta.file_type().is_symlink(),
    }
}

fn classify_jwalk_error(path: &Path, err: &jwalk::Error) -> SkipReason {
    if let Some(io_err) = err.io_error() {
        classify_io_error(path, io_err)
    } else {
        SkipReason::Other(err.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn firmlink_map_parses_and_remaps() {
        let sample = "\
# comment
/Users\tUsers
/Applications\tApplications
/Library\tLibrary
/System/Library/Caches\tSystem/Library/Caches
";
        let map = FirmlinkMap::parse(sample);
        assert_eq!(
            map.to_user_visible(Path::new("/System/Volumes/Data/Users/alice/foo")),
            PathBuf::from("/Users/alice/foo")
        );
        assert_eq!(
            map.to_user_visible(Path::new("/System/Volumes/Data/Applications")),
            PathBuf::from("/Applications")
        );
        assert_eq!(
            map.to_user_visible(Path::new("/var/tmp/x")),
            PathBuf::from("/var/tmp/x")
        );
        assert!(FirmlinkMap::is_data_volume_root(Path::new(
            "/System/Volumes/Data"
        )));
    }

    #[cfg(unix)]
    #[test]
    fn walker_does_not_follow_symlink_loops_or_outside_dirs() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.bin"), vec![1u8; 8192]).unwrap();

        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.bin"), vec![0u8; 4096]).unwrap();
        // Directory symlink loop back to root, and directory symlink outside.
        symlink(&root, root.join("sub/loop_back")).unwrap();
        symlink(outside.path(), root.join("sub/outside_link")).unwrap();

        let module = ModuleId("test".into());
        let cancel = CancellationToken::new();
        let walk = walk_dir(
            &root,
            &module,
            &WalkConfig::default(),
            None,
            &EventSink::noop(),
            &cancel,
        );
        assert!(!walk.cancelled);
        assert!(
            !walk.entries.iter().any(|e| e.path.ends_with("secret.bin")),
            "walker must never traverse into an outside symlinked dir"
        );
        assert!(walk.entries.iter().any(|e| e.path.ends_with("a.bin")));
        assert!(
            walk.entries
                .iter()
                .any(|e| e.path.ends_with("loop_back") && e.is_symlink)
        );
    }

    #[cfg(unix)]
    #[test]
    fn walker_records_chmod_000_as_permission_denied() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("inner.txt"), b"hi").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();

        let module = ModuleId("test".into());
        let cancel = CancellationToken::new();
        let walk = walk_dir(
            dir.path(),
            &module,
            &WalkConfig::default(),
            None,
            &EventSink::noop(),
            &cancel,
        );
        // Restore permissions before TempDir drops.
        let _ = std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700));

        assert!(
            walk.skipped
                .iter()
                .any(|s| s.path == locked && s.reason == SkipReason::PermissionDenied),
            "expected PermissionDenied for chmod 000 dir, got {:?}",
            walk.skipped
        );
    }

    #[test]
    fn dir_usage_deduplicates_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, vec![42u8; 4096]).unwrap();
        std::fs::hard_link(&a, &b).unwrap();

        let usage = dir_usage(
            dir.path(),
            &ModuleId("test".into()),
            &WalkConfig::default(),
            None,
            &EventSink::noop(),
            &CancellationToken::new(),
        );
        assert_eq!(usage.files, 1);
        assert_eq!(usage.sizes.logical, 4096);
    }

    #[test]
    fn walker_respects_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.bin"), b"123").unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();
        let walk = walk_dir(
            dir.path(),
            &ModuleId("test".into()),
            &WalkConfig::default(),
            None,
            &EventSink::noop(),
            &cancel,
        );
        assert!(walk.cancelled);
        assert!(walk.entries.is_empty());
    }
}
