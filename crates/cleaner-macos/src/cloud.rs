//! macOS Cloud Storage ubiquitous status (`NSURLUbiquitousItem*`) and evict-only
//! (`NSFileManager::evictUbiquitousItemAtURL_error`) implementation.

use std::io;
use std::path::Path;

use cleaner_core::cloud_privacy::cloud::{CloudFileStatus, CloudProbe, EvictOutcome};
use objc2_foundation::{
    NSArray, NSFileManager, NSNumber, NSString, NSURL, NSURLUbiquitousItemDownloadingStatusCurrent,
    NSURLUbiquitousItemDownloadingStatusDownloaded, NSURLUbiquitousItemDownloadingStatusKey,
    NSURLUbiquitousItemIsUploadedKey, NSURLUbiquitousItemUploadingErrorKey,
};

use crate::apfs::MacApfsProbe;

/// macOS [`CloudProbe`] using `SF_DATALESS` + `NSURLUbiquitousItem*` keys and
/// `NSFileManager::evictUbiquitousItemAtURL_error`.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacCloudProbe;

impl CloudProbe for MacCloudProbe {
    fn probe(&self, path: &Path) -> CloudFileStatus {
        let apfs = MacApfsProbe::probe_path(path);
        let Some(path_str) = path.to_str() else {
            return CloudFileStatus {
                dataless: apfs.dataless,
                ..CloudFileStatus::default()
            };
        };
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_uploaded = unsafe { NSURLUbiquitousItemIsUploadedKey };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_upload_err = unsafe { NSURLUbiquitousItemUploadingErrorKey };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let k_dl_status = unsafe { NSURLUbiquitousItemDownloadingStatusKey };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let v_current = unsafe { NSURLUbiquitousItemDownloadingStatusCurrent };
        // SAFETY: Apple Foundation extern NSString constants are immutable static globals.
        let v_downloaded = unsafe { NSURLUbiquitousItemDownloadingStatusDownloaded };

        let keys = NSArray::from_slice(&[k_uploaded, k_upload_err, k_dl_status]);
        let Ok(dict) = url.resourceValuesForKeys_error(&keys) else {
            return CloudFileStatus {
                dataless: apfs.dataless,
                ..CloudFileStatus::default()
            };
        };

        let is_uploaded = dict
            .objectForKey(k_uploaded)
            .and_then(|o| o.downcast::<NSNumber>().ok())
            .is_some_and(|n| n.boolValue());
        let has_upload_error = dict.objectForKey(k_upload_err).is_some();
        let is_downloaded = dict
            .objectForKey(k_dl_status)
            .and_then(|o| o.downcast::<NSString>().ok())
            .is_some_and(|s| {
                s.to_string() == v_current.to_string() || s.to_string() == v_downloaded.to_string()
            });

        CloudFileStatus {
            dataless: apfs.dataless,
            is_uploaded,
            has_upload_error,
            is_downloaded,
        }
    }

    fn evict(&self, path: &Path) -> io::Result<EvictOutcome> {
        let path_str = path.to_str().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path is not valid UTF-8")
        })?;
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let fm = NSFileManager::defaultManager();
        match fm.evictUbiquitousItemAtURL_error(&url) {
            Ok(()) => Ok(EvictOutcome::Evicted),
            Err(err) => {
                // For third-party File Provider roots (Google Drive / OneDrive / Dropbox) where
                // `evictUbiquitousItemAtURL` is unsupported, degrade gracefully to Reveal in Finder.
                if path.to_string_lossy().contains("/Library/CloudStorage/")
                    || path.to_string_lossy().contains("/Dropbox/")
                {
                    Ok(EvictOutcome::FallbackRevealInFinder(format!(
                        "Provider did not support programmatic eviction ({}); use Reveal in Finder → Remove Download.",
                        err.localizedDescription()
                    )))
                } else {
                    Err(io::Error::other(err.localizedDescription().to_string()))
                }
            }
        }
    }
}
