//! Native macOS ImageIO thumbnail decoder (`CGImageSourceCreateThumbnailAtIndex`,
//! handling HEIC, RAW, JPEG, PNG, TIFF with EXIF orientation) and Spotlight
//! `kMDItemLastUsedDate` probe.

use std::ffi::c_void;
use std::path::Path;

use cleaner_core::clutter::large_old::LastUsedProbe;
use cleaner_core::clutter::photos::{DecodedThumbnail, RustImageDecoder, ThumbnailDecoder};
use objc2_foundation::{NSDictionary, NSNumber, NSString, NSURL};

const K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST: u32 = 1;
const K_CG_BITMAP_BYTE_ORDER_32_BIG: u32 = 4 << 12;
const CF_ABSOLUTE_TIME_EPOCH_OFFSET: f64 = 978_307_200.0;

#[repr(C)]
struct CGRect {
    x: f64,
    y: f64,
    w: f64,
    h: f64,
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    fn CGImageSourceCreateWithURL(url: *const c_void, options: *const c_void) -> *const c_void;
    fn CGImageSourceCopyPropertiesAtIndex(
        src: *const c_void,
        index: usize,
        options: *const c_void,
    ) -> *const c_void;
    fn CGImageSourceCreateThumbnailAtIndex(
        src: *const c_void,
        index: usize,
        options: *const c_void,
    ) -> *const c_void;
}

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGImageGetWidth(image: *const c_void) -> usize;
    fn CGImageGetHeight(image: *const c_void) -> usize;
    fn CGColorSpaceCreateDeviceRGB() -> *const c_void;
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits_per_component: usize,
        bytes_per_row: usize,
        space: *const c_void,
        bitmap_info: u32,
    ) -> *const c_void;
    fn CGContextDrawImage(ctx: *const c_void, rect: CGRect, image: *const c_void);
}

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn MDItemCreate(allocator: *const c_void, path: *const c_void) -> *const c_void;
    fn MDItemCopyAttribute(item: *const c_void, name: *const c_void) -> *const c_void;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRelease(cf: *const c_void);
    fn CFDateGetAbsoluteTime(date: *const c_void) -> f64;
}

struct CfGuard(*const c_void);
impl Drop for CfGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned CoreFoundation/CoreGraphics object.
            unsafe { CFRelease(self.0) };
        }
    }
}

/// Native macOS ImageIO 256 px thumbnail decoder with automatic pure-Rust `image` fallback.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacImageIoDecoder;

impl MacImageIoDecoder {
    fn decode_imageio(path: &Path) -> Option<DecodedThumbnail> {
        let path_str = path.to_str()?;
        let url = NSURL::fileURLWithPath(&NSString::from_str(path_str));
        let url_ptr: *const c_void = (&*url as *const NSURL).cast();

        // SAFETY: `url_ptr` is a valid toll-free-bridged CFURLRef; null options are valid.
        let src = unsafe { CGImageSourceCreateWithURL(url_ptr, std::ptr::null()) };
        if src.is_null() {
            return None;
        }
        let _src_guard = CfGuard(src);

        // Read original pixel dimensions (if available).
        // SAFETY: `src` is a valid CGImageSourceRef; index 0 and null options are valid.
        let props = unsafe { CGImageSourceCopyPropertiesAtIndex(src, 0, std::ptr::null()) };
        let (mut orig_w, mut orig_h) = (0u32, 0u32);
        if !props.is_null() {
            let _props_guard = CfGuard(props);
            // SAFETY: `props` is a valid non-null CFDictionaryRef toll-free-bridged to NSDictionary.
            let dict: &NSDictionary = unsafe { &*props.cast::<NSDictionary>() };
            let kw = NSString::from_str("PixelWidth");
            let kh = NSString::from_str("PixelHeight");
            if let Some(n) = dict
                .objectForKey(&kw)
                .and_then(|o| o.downcast::<NSNumber>().ok())
            {
                orig_w = n.unsignedIntValue();
            }
            if let Some(n) = dict
                .objectForKey(&kh)
                .and_then(|o| o.downcast::<NSNumber>().ok())
            {
                orig_h = n.unsignedIntValue();
            }
        }

        // Request 256 px thumbnail respecting EXIF orientation.
        let k_always = NSString::from_str("kCGImageSourceCreateThumbnailFromImageAlways");
        let k_transform = NSString::from_str("kCGImageSourceCreateThumbnailWithTransform");
        let k_max = NSString::from_str("kCGImageSourceThumbnailMaxPixelSize");
        let v_true = NSNumber::new_bool(true);
        let v_max = NSNumber::new_u32(256);
        let opts = NSDictionary::<NSString, NSNumber>::from_slices(
            &[&*k_always, &*k_transform, &*k_max],
            &[&*v_true, &*v_true, &*v_max],
        );
        let opts_ptr: *const c_void = (&*opts as *const NSDictionary<_, _>).cast();

        // SAFETY: `src` is valid and `opts_ptr` is a valid toll-free-bridged CFDictionaryRef.
        let cg_img = unsafe { CGImageSourceCreateThumbnailAtIndex(src, 0, opts_ptr) };
        if cg_img.is_null() {
            return None;
        }
        let _img_guard = CfGuard(cg_img);

        // SAFETY: `cg_img` is a valid CGImageRef.
        let w = unsafe { CGImageGetWidth(cg_img) };
        // SAFETY: `cg_img` is a valid CGImageRef.
        let h = unsafe { CGImageGetHeight(cg_img) };
        if w == 0 || h == 0 || w > 1024 || h > 1024 {
            return None;
        }

        // SAFETY: allocates a device RGB color space; released by `_cs_guard`.
        let cs = unsafe { CGColorSpaceCreateDeviceRGB() };
        if cs.is_null() {
            return None;
        }
        let _cs_guard = CfGuard(cs);

        let mut rgba = vec![0u8; w * h * 4];
        // SAFETY: `rgba` is a live writable buffer of size `w * h * 4` (`w * 4` bytes/row).
        let ctx = unsafe {
            CGBitmapContextCreate(
                rgba.as_mut_ptr().cast(),
                w,
                h,
                8,
                w * 4,
                cs,
                K_CG_IMAGE_ALPHA_PREMULTIPLIED_LAST | K_CG_BITMAP_BYTE_ORDER_32_BIG,
            )
        };
        if ctx.is_null() {
            return None;
        }
        let _ctx_guard = CfGuard(ctx);

        let rect = CGRect {
            x: 0.0,
            y: 0.0,
            w: w as f64,
            h: h as f64,
        };
        // SAFETY: `ctx` and `cg_img` are both valid and `rgba` backs `ctx`.
        unsafe { CGContextDrawImage(ctx, rect, cg_img) };

        let mut rgb = Vec::with_capacity(w * h * 3);
        for px in rgba.as_chunks::<4>().0 {
            rgb.push(px[0]);
            rgb.push(px[1]);
            rgb.push(px[2]);
        }

        Some(DecodedThumbnail {
            width: w as u32,
            height: h as u32,
            orig_width: if orig_w > 0 { orig_w } else { w as u32 },
            orig_height: if orig_h > 0 { orig_h } else { h as u32 },
            rgb,
        })
    }
}

impl ThumbnailDecoder for MacImageIoDecoder {
    fn decode_256(&self, path: &Path) -> Option<DecodedThumbnail> {
        Self::decode_imageio(path).or_else(|| RustImageDecoder.decode_256(path))
    }
}

/// Spotlight `kMDItemLastUsedDate` probe for Large & Old Files.
#[derive(Debug, Clone, Copy, Default)]
pub struct MacSpotlightProbe;

impl LastUsedProbe for MacSpotlightProbe {
    fn last_used_secs(&self, path: &Path) -> Option<i64> {
        let path_str = path.to_str()?;
        let ns_path = NSString::from_str(path_str);
        let path_ptr: *const c_void = (&*ns_path as *const NSString).cast();
        // SAFETY: null allocator uses default; `path_ptr` is a valid CFStringRef.
        let item = unsafe { MDItemCreate(std::ptr::null(), path_ptr) };
        if item.is_null() {
            return None;
        }
        let _item_guard = CfGuard(item);

        let key = NSString::from_str("kMDItemLastUsedDate");
        let key_ptr: *const c_void = (&*key as *const NSString).cast();
        // SAFETY: `item` is a valid MDItemRef and `key_ptr` is a valid CFStringRef.
        let date_ref = unsafe { MDItemCopyAttribute(item, key_ptr) };
        if date_ref.is_null() {
            return None;
        }
        let _date_guard = CfGuard(date_ref);

        // SAFETY: `kMDItemLastUsedDate` is a CFDateRef.
        let abs_secs = unsafe { CFDateGetAbsoluteTime(date_ref) };
        let unix = abs_secs + CF_ABSOLUTE_TIME_EPOCH_OFFSET;
        if unix.is_finite() && unix > 0.0 {
            Some(unix as i64)
        } else {
            None
        }
    }
}
