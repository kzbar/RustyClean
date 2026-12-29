//! Native macOS `getattrlistbulk(2)` parallel directory walker.
//!
//! Enumerates directories in 64 KiB kernel batches (name + type + dev + ino + mtime + flags +
//! link count + logical/allocated size per syscall) instead of issuing one `lstat(2)` per entry,
//! falling back to `jwalk` on unsupported volumes (`ENOTSUP`).
//!
//! Preserves all `cleaner-core::walker` safety guarantees: `lstat`-only (no symlink traversal),
//! cross-device boundary respect, `(dev, ino)` cycle guard, max depth, `SF_DATALESS` handling,
//! firmlink `/System/Volumes/Data` skip, non-fatal `EPERM`/`EACCES` classification, and
//! `CancellationToken`.

use std::collections::HashSet;
use std::ffi::{CString, OsStr, c_void};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cleaner_core::model::{ModuleId, Sizes};
use cleaner_core::scanner::{EventSink, ScanEvent, SkipEntry, SkipReason};
use cleaner_core::walker::{
    DirWalker, FirmlinkMap, WalkConfig, WalkEntry, WalkOutput, build_walker_pool,
    classify_io_error, walk_dir,
};
use tokio_util::sync::CancellationToken;

const ATTR_BIT_MAP_COUNT: u16 = 5;

const ATTR_CMN_NAME: u32 = 0x0000_0001;
const ATTR_CMN_DEVID: u32 = 0x0000_0002;
const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
const ATTR_CMN_FILEID: u32 = 0x0200_0000;
const ATTR_CMN_ERROR: u32 = 0x2000_0000;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;
const ATTR_FILE_DATALENGTH: u32 = 0x0000_0200;

/// macOS `fsobj_type_t` constants (`<sys/vnode.h>`).
const VDIR: u32 = 2;
const VLNK: u32 = 5;

/// APFS / iCloud dataless placeholder flag (`<sys/stat.h>`).
const SF_DATALESS: u32 = 0x4000_0000;

const BULK_BUF_SIZE: usize = 64 * 1024;

#[repr(C)]
struct AttrList {
    bitmapcount: u16,
    reserved: u16,
    commonattr: u32,
    volattr: u32,
    dirattr: u32,
    fileattr: u32,
    forkattr: u32,
}

unsafe extern "C" {
    fn getattrlistbulk(
        dirfd: libc::c_int,
        attr_list: *mut AttrList,
        attr_buf: *mut c_void,
        buf_size: usize,
        options: u64,
    ) -> libc::c_int;
}

struct FdGuard(libc::c_int);

impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            // SAFETY: `self.0` is an owned file descriptor returned by `open`.
            let _ = unsafe { libc::close(self.0) };
        }
    }
}

fn open_dir_readonly(path: &Path) -> io::Result<FdGuard> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))?;
    // SAFETY: `c_path` is a valid NUL-terminated C string; `O_RDONLY | O_DIRECTORY | O_NOFOLLOW`
    // opens only a real directory without following symlinks.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(FdGuard(fd))
    }
}

fn read_u32_ne(buf: &[u8], off: &mut usize) -> Option<u32> {
    let slice = buf.get(*off..*off + 4)?;
    *off += 4;
    Some(u32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_ne(buf: &[u8], off: &mut usize) -> Option<i32> {
    let slice = buf.get(*off..*off + 4)?;
    *off += 4;
    Some(i32::from_ne_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_ne(buf: &[u8], off: &mut usize) -> Option<u64> {
    let slice = buf.get(*off..*off + 8)?;
    *off += 8;
    Some(u64::from_ne_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn read_i64_ne(buf: &[u8], off: &mut usize) -> Option<i64> {
    let slice = buf.get(*off..*off + 8)?;
    *off += 8;
    Some(i64::from_ne_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// High-throughput macOS `getattrlistbulk(2)` directory walker.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacFastWalker;

impl DirWalker for MacFastWalker {
    fn walk(
        &self,
        root: &Path,
        module: &ModuleId,
        config: &WalkConfig,
        pool: Option<Arc<rayon::ThreadPool>>,
        sink: &EventSink,
        cancel: &CancellationToken,
    ) -> WalkOutput {
        walk_dir_fast(root, module, config, pool, sink, cancel)
    }
}

struct SharedState {
    entries: Mutex<Vec<WalkEntry>>,
    skipped: Mutex<Vec<SkipEntry>>,
    visited_dirs: Mutex<HashSet<(u64, u64)>>,
}

/// Walks `root` in parallel using `getattrlistbulk(2)` on a bounded rayon pool.
/// Falls back to `cleaner_core::walker::walk_dir` if the volume returns `ENOTSUP`.
pub fn walk_dir_fast(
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

    let root_dev = root_meta.dev();
    let root_entry = WalkEntry {
        path: root.to_path_buf(),
        depth: 0,
        sizes: Sizes {
            logical: root_meta.len(),
            allocated: root_meta.blocks().saturating_mul(512),
        },
        dev: root_dev,
        ino: root_meta.ino(),
        nlink: root_meta.nlink(),
        mtime_secs: root_meta.mtime(),
        is_dir: root_meta.file_type().is_dir(),
        is_symlink: root_meta.file_type().is_symlink(),
    };

    if !root_entry.is_dir {
        out.entries.push(root_entry);
        return out;
    }

    // Probe root directory support for `getattrlistbulk`; if unsupported (e.g. FUSE/NFS),
    // transparently fall back to `jwalk`.
    let Ok(probe_fd) = open_dir_readonly(root) else {
        return walk_dir(root, module, config, pool, sink, cancel);
    };
    drop(probe_fd);

    let shared = Arc::new(SharedState {
        entries: Mutex::new(vec![root_entry]),
        skipped: Mutex::new(Vec::new()),
        visited_dirs: Mutex::new(HashSet::from([(root_dev, root_meta.ino())])),
    });

    let active_pool = match pool {
        Some(p) => p,
        None => match build_walker_pool(config.threads) {
            Ok(p) => p,
            Err(_) => return walk_dir(root, module, config, None, sink, cancel),
        },
    };

    let fallback_triggered = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fb_ref = Arc::clone(&fallback_triggered);
    let shared_ref = Arc::clone(&shared);

    active_pool.install(|| {
        rayon::scope(|scope| {
            scan_dir_recursive(
                scope,
                root.to_path_buf(),
                0,
                root_dev,
                module,
                config,
                sink,
                cancel,
                &shared_ref,
                &fb_ref,
            );
        });
    });

    if fallback_triggered.load(std::sync::atomic::Ordering::Relaxed) {
        return walk_dir(root, module, config, Some(active_pool), sink, cancel);
    }

    let entries = shared
        .entries
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    let skipped = shared
        .skipped
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();

    WalkOutput {
        entries,
        skipped,
        cancelled: cancel.is_cancelled(),
    }
}

#[allow(clippy::too_many_arguments)]
fn scan_dir_recursive<'scope>(
    scope: &rayon::Scope<'scope>,
    dir_path: PathBuf,
    depth: usize,
    root_dev: u64,
    module: &'scope ModuleId,
    config: &'scope WalkConfig,
    sink: &'scope EventSink,
    cancel: &'scope CancellationToken,
    shared: &'scope Arc<SharedState>,
    fallback_triggered: &'scope Arc<std::sync::atomic::AtomicBool>,
) {
    if cancel.is_cancelled() || depth >= config.max_depth {
        return;
    }

    let fd = match open_dir_readonly(&dir_path) {
        Ok(f) => f,
        Err(e) => {
            let reason = classify_io_error(&dir_path, &e);
            if let Ok(mut sk) = shared.skipped.lock() {
                sk.push(SkipEntry {
                    path: dir_path.clone(),
                    reason: reason.clone(),
                });
            }
            sink.emit(ScanEvent::Skipped {
                path: dir_path,
                reason,
            });
            return;
        }
    };

    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS
            | ATTR_CMN_NAME
            | ATTR_CMN_DEVID
            | ATTR_CMN_OBJTYPE
            | ATTR_CMN_MODTIME
            | ATTR_CMN_FLAGS
            | ATTR_CMN_FILEID
            | ATTR_CMN_ERROR,
        volattr: 0,
        dirattr: 0,
        fileattr: ATTR_FILE_LINKCOUNT | ATTR_FILE_ALLOCSIZE | ATTR_FILE_DATALENGTH,
        forkattr: 0,
    };

    let mut buf = vec![0u8; BULK_BUF_SIZE];
    let mut local_entries = Vec::new();
    let mut child_dirs: Vec<(PathBuf, u64, u64)> = Vec::new();

    loop {
        if cancel.is_cancelled() {
            break;
        }
        // SAFETY: `fd.0` is an open directory descriptor, `attr_list` is a valid `AttrList`,
        // and `buf` is a writable byte buffer of length `BULK_BUF_SIZE`.
        let count = unsafe {
            getattrlistbulk(
                fd.0,
                &mut attr_list,
                buf.as_mut_ptr().cast::<c_void>(),
                buf.len(),
                0,
            )
        };
        if count == 0 {
            break;
        }
        if count < 0 {
            let err = io::Error::last_os_error();
            if matches!(err.raw_os_error(), Some(libc::ENOTSUP) | Some(libc::EINVAL)) {
                fallback_triggered.store(true, std::sync::atomic::Ordering::Relaxed);
                return;
            }
            let reason = classify_io_error(&dir_path, &err);
            if let Ok(mut sk) = shared.skipped.lock() {
                sk.push(SkipEntry {
                    path: dir_path.clone(),
                    reason: reason.clone(),
                });
            }
            sink.emit(ScanEvent::Skipped {
                path: dir_path,
                reason,
            });
            break;
        }

        let mut cursor = 0usize;
        for _ in 0..count {
            let entry_start = cursor;
            let Some(entry_len) = read_u32_ne(&buf, &mut cursor) else {
                break;
            };
            let entry_len = entry_len as usize;
            if entry_len < 4 || entry_start + entry_len > buf.len() {
                break;
            }
            let entry_end = entry_start + entry_len;

            // `attribute_set_t` (5 x u32)
            let Some(ret_cmn) = read_u32_ne(&buf, &mut cursor) else {
                cursor = entry_end;
                continue;
            };
            let _ret_vol = read_u32_ne(&buf, &mut cursor);
            let _ret_dir = read_u32_ne(&buf, &mut cursor);
            let Some(ret_file) = read_u32_ne(&buf, &mut cursor) else {
                cursor = entry_end;
                continue;
            };
            let _ret_fork = read_u32_ne(&buf, &mut cursor);

            let mut name_bytes: Option<&[u8]> = None;
            let mut dev = root_dev;
            let mut obj_type = 0u32;
            let mut mtime_secs = 0i64;
            let mut flags = 0u32;
            let mut ino = 0u64;
            let mut entry_err = 0u32;

            if ret_cmn & ATTR_CMN_NAME != 0 {
                let ref_pos = cursor;
                if let (Some(data_off), Some(data_len)) = (
                    read_i32_ne(&buf, &mut cursor),
                    read_u32_ne(&buf, &mut cursor),
                ) && data_off >= 0
                {
                    let start = ref_pos.saturating_add(data_off as usize);
                    let end = start.saturating_add(data_len as usize).min(entry_end);
                    if let Some(raw) = buf.get(start..end) {
                        let trimmed = raw
                            .iter()
                            .position(|&b| b == 0)
                            .map_or(raw, |nul| &raw[..nul]);
                        name_bytes = Some(trimmed);
                    }
                }
            }
            if ret_cmn & ATTR_CMN_DEVID != 0
                && let Some(d) = read_i32_ne(&buf, &mut cursor)
            {
                dev = d as u64;
            }
            if ret_cmn & ATTR_CMN_OBJTYPE != 0
                && let Some(t) = read_u32_ne(&buf, &mut cursor)
            {
                obj_type = t;
            }
            if ret_cmn & ATTR_CMN_MODTIME != 0
                && let Some(sec) = read_i64_ne(&buf, &mut cursor)
            {
                mtime_secs = sec;
                let _nsec = read_i64_ne(&buf, &mut cursor);
            }
            if ret_cmn & ATTR_CMN_FLAGS != 0
                && let Some(f) = read_u32_ne(&buf, &mut cursor)
            {
                flags = f;
            }
            if ret_cmn & ATTR_CMN_FILEID != 0
                && let Some(id) = read_u64_ne(&buf, &mut cursor)
            {
                ino = id;
            }
            if ret_cmn & ATTR_CMN_ERROR != 0
                && let Some(e) = read_u32_ne(&buf, &mut cursor)
            {
                entry_err = e;
            }

            let mut nlink = 1u64;
            let mut allocated = 0u64;
            let mut logical = 0u64;

            if ret_file & ATTR_FILE_LINKCOUNT != 0
                && let Some(l) = read_u32_ne(&buf, &mut cursor)
            {
                nlink = u64::from(l);
            }
            if ret_file & ATTR_FILE_ALLOCSIZE != 0
                && let Some(a) = read_i64_ne(&buf, &mut cursor)
            {
                allocated = a.max(0) as u64;
            }
            if ret_file & ATTR_FILE_DATALENGTH != 0
                && let Some(l) = read_i64_ne(&buf, &mut cursor)
            {
                logical = l.max(0) as u64;
            }

            cursor = entry_end;

            let Some(raw_name) = name_bytes else {
                continue;
            };
            if raw_name.is_empty() || raw_name == b"." || raw_name == b".." {
                continue;
            }
            let child_path = dir_path.join(OsStr::from_bytes(raw_name));

            if entry_err != 0 {
                let reason =
                    classify_io_error(&child_path, &io::Error::from_raw_os_error(entry_err as i32));
                if let Ok(mut sk) = shared.skipped.lock() {
                    sk.push(SkipEntry {
                        path: child_path.clone(),
                        reason: reason.clone(),
                    });
                }
                sink.emit(ScanEvent::Skipped {
                    path: child_path,
                    reason,
                });
                continue;
            }

            if flags & SF_DATALESS != 0 {
                allocated = 0;
            }

            let is_dir = obj_type == VDIR;
            let is_symlink = obj_type == VLNK;

            if is_dir {
                if config.skip_data_volume_alias && FirmlinkMap::is_data_volume_root(&child_path) {
                    continue;
                }
                if config.stay_on_filesystem && dev != root_dev {
                    if let Ok(mut sk) = shared.skipped.lock() {
                        sk.push(SkipEntry {
                            path: child_path.clone(),
                            reason: SkipReason::CrossDevice,
                        });
                    }
                    sink.emit(ScanEvent::Skipped {
                        path: child_path,
                        reason: SkipReason::CrossDevice,
                    });
                    continue;
                }
                let is_new = shared
                    .visited_dirs
                    .lock()
                    .map(|mut set| set.insert((dev, ino)))
                    .unwrap_or(false);
                if !is_new {
                    if let Ok(mut sk) = shared.skipped.lock() {
                        sk.push(SkipEntry {
                            path: child_path.clone(),
                            reason: SkipReason::LoopDetected,
                        });
                    }
                    sink.emit(ScanEvent::Skipped {
                        path: child_path,
                        reason: SkipReason::LoopDetected,
                    });
                    continue;
                }
                child_dirs.push((child_path.clone(), dev, ino));
            }

            sink.record_progress(module, 1, allocated, Some(child_path.clone()));
            local_entries.push(WalkEntry {
                path: child_path,
                depth: depth + 1,
                sizes: Sizes { logical, allocated },
                dev,
                ino,
                nlink,
                mtime_secs,
                is_dir,
                is_symlink,
            });
        }
    }

    drop(fd);

    if !local_entries.is_empty()
        && let Ok(mut all) = shared.entries.lock()
    {
        all.extend(local_entries);
    }

    for (sub_path, _, _) in child_dirs {
        if cancel.is_cancelled() {
            break;
        }
        scope.spawn(move |s| {
            scan_dir_recursive(
                s,
                sub_path,
                depth + 1,
                root_dev,
                module,
                config,
                sink,
                cancel,
                shared,
                fallback_triggered,
            );
        });
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::os::unix::fs::symlink;

    use cleaner_core::model::ModuleId;
    use cleaner_core::scanner::EventSink;
    use cleaner_core::walker::{WalkConfig, walk_dir};
    use tempfile::TempDir;
    use tokio_util::sync::CancellationToken;

    use super::walk_dir_fast;

    #[test]
    fn getattrlistbulk_matches_jwalk_parity_on_fixture_tree() {
        let dir = TempDir::new().unwrap();
        let sub_a = dir.path().join("alpha");
        let sub_b = dir.path().join("beta/nested");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();

        fs::write(sub_a.join("one.txt"), b"hello world").unwrap();
        fs::write(sub_b.join("two.bin"), vec![0xABu8; 4096]).unwrap();
        symlink(&sub_a, dir.path().join("link_to_alpha")).unwrap();

        let cfg = WalkConfig::default();
        let module = ModuleId("test.parity".into());
        let jw = walk_dir(
            dir.path(),
            &module,
            &cfg,
            None,
            &EventSink::noop(),
            &CancellationToken::new(),
        );
        let fast = walk_dir_fast(
            dir.path(),
            &module,
            &cfg,
            None,
            &EventSink::noop(),
            &CancellationToken::new(),
        );

        let jw_map: BTreeMap<_, _> = jw
            .entries
            .into_iter()
            .map(|e| (e.path, (e.is_dir, e.is_symlink, e.ino)))
            .collect();
        let fast_map: BTreeMap<_, _> = fast
            .entries
            .into_iter()
            .map(|e| (e.path, (e.is_dir, e.is_symlink, e.ino)))
            .collect();

        assert_eq!(fast_map, jw_map);
    }
}
