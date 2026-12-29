//! macOS APFS metadata (`getattrlist`), volume purgeable capacity, local Time Machine
//! snapshots, and Finder reveal helpers.

use std::ffi::CString;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::process::Command;

use cleaner_core::space_lens::{ApfsMeta, ApfsProbe};
use objc2_app_kit::NSWorkspace;
use objc2_foundation::{
    NSArray, NSNumber, NSString, NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey,
    NSURLVolumeAvailableCapacityKey, NSURLVolumeTotalCapacityKey,
};
use serde::{Deserialize, Serialize};

// Verified against macOS SDK <sys/attr.h> and <sys/stat.h>.
const ATTR_BIT_MAP_COUNT: u16 = 5;
const FSOPT_NOFOLLOW: u32 = 0x0000_0001;
const FSOPT_ATTR_CMN_EXTENDED: u32 = 0x0000_0020;
const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;
const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
const EF_MAY_SHARE_BLOCKS: u64 = 0x0000_0001;
const SF_DATALESS: u32 = 0x4000_0000;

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
    fn getattrlist(
        path: *const libc::c_char,
        attrlist: *mut AttrList,
        attrbuf: *mut libc::c_void,
        attrbufsize: libc::size_t,
        options: libc::c_uint,
    ) -> libc::c_int;
}

/// macOS [`ApfsProbe`] using `getattrlist(2)` with `FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacApfsProbe;

impl MacApfsProbe {
    /// Probes APFS private size, clone flag (`EF_MAY_SHARE_BLOCKS`), and cloud dataless
    /// flag (`SF_DATALESS`) for `path`.
    pub fn probe_path(path: &Path) -> ApfsMeta {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return ApfsMeta::default();
        };
        let mut attrlist = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_FLAGS,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: ATTR_CMNEXT_PRIVATESIZE | ATTR_CMNEXT_EXT_FLAGS,
        };
        // Output layout:
        //   u32 length (4)
        // + attribute_set_t returned (5 * u32 = 20)
        // + u32 cmn_flags (4)
        // + u64 cmnext_privatesize (8)
        // + u64 cmnext_ext_flags (8)
        // = 44 bytes; allocate 128 bytes for safety.
        let mut buf = [0u8; 128];
        // SAFETY: `c_path` is NUL-terminated, `attrlist` and `buf` are valid writable buffers
        // matching the exact `getattrlist(2)` ABI.
        let rc = unsafe {
            getattrlist(
                c_path.as_ptr(),
                &mut attrlist,
                buf.as_mut_ptr().cast(),
                buf.len(),
                FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED,
            )
        };
        if rc != 0 {
            return ApfsMeta::default();
        }

        let total_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if total_len < 24 || total_len > buf.len() {
            return ApfsMeta::default();
        }
        let ret_common = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let ret_fork = u32::from_ne_bytes([buf[20], buf[21], buf[22], buf[23]]);

        let mut offset = 24usize;
        let mut meta = ApfsMeta::default();

        if (ret_common & ATTR_CMN_FLAGS) != 0 && offset + 4 <= total_len {
            let flags = u32::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
            ]);
            meta.dataless = (flags & SF_DATALESS) != 0;
            offset += 4;
        }
        if (ret_fork & ATTR_CMNEXT_PRIVATESIZE) != 0 && offset + 8 <= total_len {
            let priv_sz = u64::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            meta.private_size = Some(priv_sz);
            offset += 8;
        }
        if (ret_fork & ATTR_CMNEXT_EXT_FLAGS) != 0 && offset + 8 <= total_len {
            let ext_flags = u64::from_ne_bytes([
                buf[offset],
                buf[offset + 1],
                buf[offset + 2],
                buf[offset + 3],
                buf[offset + 4],
                buf[offset + 5],
                buf[offset + 6],
                buf[offset + 7],
            ]);
            meta.may_share_blocks = (ext_flags & EF_MAY_SHARE_BLOCKS) != 0;
        }

        meta
    }
}

impl ApfsProbe for MacApfsProbe {
    fn probe(&self, path: &Path) -> ApfsMeta {
        Self::probe_path(path)
    }
}

/// Volume capacity, APFS purgeable space, and local Time Machine snapshot summary.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VolumeCapacity {
    /// Total volume capacity in bytes.
    pub total_bytes: u64,
    /// Immediately available bytes (`NSURLVolumeAvailableCapacityKey`).
    pub available_bytes: u64,
    /// Available bytes including purgeable (`NSURLVolumeAvailableCapacityForImportantUsageKey`).
    pub important_available_bytes: u64,
    /// Estimated purgeable space (`important_available_bytes - available_bytes`).
    pub purgeable_bytes: u64,
    /// Local Time Machine snapshots on this volume (from `tmutil listlocalsnapshots`).
    pub local_snapshots: Vec<String>,
}

impl VolumeCapacity {
    /// Queries volume capacity + purgeable space for the volume containing `path`.
    pub fn for_path(path: &Path) -> io::Result<Self> {
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_total = unsafe { NSURLVolumeTotalCapacityKey };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_avail = unsafe { NSURLVolumeAvailableCapacityKey };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_important = unsafe { NSURLVolumeAvailableCapacityForImportantUsageKey };

        let keys = NSArray::from_slice(&[k_total, k_avail, k_important]);
        let dict = url
            .resourceValuesForKeys_error(&keys)
            .map_err(|e| io::Error::other(e.localizedDescription().to_string()))?;

        let read_u64 = |k: &NSString| -> u64 {
            dict.objectForKey(k)
                .and_then(|obj| obj.downcast::<NSNumber>().ok())
                .map_or(0, |n| n.unsignedLongLongValue())
        };

        let total_bytes = read_u64(k_total);
        let available_bytes = read_u64(k_avail);
        // `NSURLVolumeAvailableCapacityForImportantUsageKey` queries `cachedeleted` over XPC;
        // if unavailable (e.g. restricted sandbox), fall back to `available_bytes`.
        let important_available_bytes = read_u64(k_important).max(available_bytes);
        let purgeable_bytes = important_available_bytes.saturating_sub(available_bytes);
        let local_snapshots = list_local_snapshots(path);

        Ok(Self {
            total_bytes,
            available_bytes,
            important_available_bytes,
            purgeable_bytes,
            local_snapshots,
        })
    }
}

fn list_local_snapshots(path: &Path) -> Vec<String> {
    let Ok(out) = Command::new("/usr/bin/tmutil")
        .arg("listlocalsnapshots")
        .arg(path)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("com.apple.TimeMachine."))
        .map(ToString::to_string)
        .collect()
}

/// Reveals `path` in Finder via `NSWorkspace::activateFileViewerSelectingURLs`.
pub fn reveal_in_finder(path: &Path) -> io::Result<()> {
    let path_str = path
        .to_str()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8"))?;
    let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
    let urls = NSArray::from_slice(&[&*url]);
    NSWorkspace::sharedWorkspace().activateFileViewerSelectingURLs(&urls);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn apfs_clone_reports_zero_or_near_zero_reclaimable() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("orig.bin");
        let clone = dir.path().join("clone.bin");
        fs::write(&src, vec![0xABu8; 64 * 1024]).unwrap();

        let status = Command::new("/bin/cp")
            .arg("-c")
            .arg(&src)
            .arg(&clone)
            .status()
            .unwrap();
        assert!(status.success(), "`cp -c` failed on this volume");

        let meta = MacApfsProbe::probe_path(&clone);
        assert!(
            meta.may_share_blocks,
            "expected EF_MAY_SHARE_BLOCKS on APFS clone, got {meta:?}"
        );
        assert_eq!(
            meta.private_size,
            Some(0),
            "expected 0 private/reclaimable bytes on pure APFS clone, got {meta:?}"
        );
    }

    #[test]
    fn volume_capacity_reads_root_volume() {
        let dir = tempfile::tempdir().unwrap();
        let cap = VolumeCapacity::for_path(dir.path()).unwrap();
        assert!(cap.total_bytes > 0);
        assert!(cap.available_bytes > 0);
        assert!(cap.important_available_bytes > 0);
    }
}
