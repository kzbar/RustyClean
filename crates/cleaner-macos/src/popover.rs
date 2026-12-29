//! Native AppKit dark Retina `NSPopover` anchored to an `NSStatusItem` for `cleaner-menubar`.
//!
//! Renders a `@2x` RGBA dashboard canvas (drawn with `tiny-skia` in `cleaner-menubar`) plus
//! crisp native macOS CoreText / `NSAttributedString` typography (`SF Mono` / `SF Pro`),
//! paired with clickable dark footer buttons (`Open RustyClean`, `Free Up RAM`, `Quit`).
//!
//! Zero `wgpu`, `Iced`, or `tokio` dependencies; runs strictly on the main AppKit thread.

use std::cell::RefCell;
use std::io;
use std::sync::mpsc::{self, Receiver, Sender};

use objc2::rc::Retained;
use objc2::{AnyThread, DefinedClass, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSAppearance, NSAppearanceNameDarkAqua, NSBezelStyle, NSBitmapFormat, NSBitmapImageRep,
    NSButton, NSColor, NSDeviceRGBColorSpace, NSFont, NSFontAttributeName, NSFontWeightMedium,
    NSFontWeightRegular, NSFontWeightSemibold, NSForegroundColorAttributeName, NSGraphicsContext,
    NSImage, NSImageView, NSMutableParagraphStyle, NSParagraphStyleAttributeName, NSPopover,
    NSPopoverBehavior, NSStatusBar, NSStatusItem, NSStringDrawing, NSTextAlignment,
    NSVariableStatusItemLength, NSView, NSViewController,
};
use objc2_foundation::{
    MainThreadMarker, NSAttributedString, NSDictionary, NSObject, NSPoint, NSRect, NSRectEdge,
    NSSize, NSString,
};

/// Popover logical dimensions (points).
pub const POPOVER_WIDTH: f64 = 320.0;
pub const DASHBOARD_HEIGHT: f64 = 404.0;
pub const FOOTER_HEIGHT: f64 = 48.0;
pub const POPOVER_HEIGHT: f64 = DASHBOARD_HEIGHT + FOOTER_HEIGHT;

/// Action emitted when the user clicks a footer button in the popover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopoverAction {
    OpenApp,
    FreeRam,
    Quit,
}

/// One crisp native text overlay drawn over the `@2x` dashboard canvas in logical points
/// (top-left origin `(0, 0)` matching `tiny-skia` coordinates).
#[derive(Debug, Clone)]
pub struct TextOverlay {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub text: String,
    pub size: f64,
    pub rgba: [u8; 4],
    pub mono: bool,
    pub bold: bool,
    pub align_right: bool,
}

struct TargetIvars {
    popover: RefCell<Option<Retained<NSPopover>>>,
    status_item: RefCell<Option<Retained<NSStatusItem>>>,
    tx: Sender<PopoverAction>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = TargetIvars]
    struct PopoverActionTarget;

    impl PopoverActionTarget {
        #[unsafe(method(togglePopover:))]
        fn toggle_popover(&self, _sender: Option<&NSObject>) {
            let pop_opt = self.ivars().popover.borrow().clone();
            let item_opt = self.ivars().status_item.borrow().clone();
            if let (Some(pop), Some(item)) = (pop_opt, item_opt) {
                if pop.isShown() {
                    // SAFETY: `pop` is a valid main-thread `NSPopover`; `None` sender is permitted.
                    unsafe { pop.performClose(None) };
                } else if let Some(btn) = item.button(MainThreadMarker::from(self)) {
                    let bounds = btn.bounds();
                    pop.showRelativeToRect_ofView_preferredEdge(
                        bounds,
                        &btn,
                        NSRectEdge::MinY,
                    );
                }
            }
        }

        #[unsafe(method(onOpenApp:))]
        fn on_open_app(&self, _sender: Option<&NSObject>) {
            if let Some(pop) = self.ivars().popover.borrow().as_ref() {
                // SAFETY: `pop` is a valid main-thread `NSPopover`; `None` sender is permitted.
                unsafe { pop.performClose(None) };
            }
            let _ = self.ivars().tx.send(PopoverAction::OpenApp);
        }

        #[unsafe(method(onFreeRam:))]
        fn on_free_ram(&self, _sender: Option<&NSObject>) {
            if let Some(pop) = self.ivars().popover.borrow().as_ref() {
                // SAFETY: `pop` is a valid main-thread `NSPopover`; `None` sender is permitted.
                unsafe { pop.performClose(None) };
            }
            let _ = self.ivars().tx.send(PopoverAction::FreeRam);
        }

        #[unsafe(method(onQuit:))]
        fn on_quit(&self, _sender: Option<&NSObject>) {
            if let Some(pop) = self.ivars().popover.borrow().as_ref() {
                // SAFETY: `pop` is a valid main-thread `NSPopover`; `None` sender is permitted.
                unsafe { pop.performClose(None) };
            }
            let _ = self.ivars().tx.send(PopoverAction::Quit);
        }
    }
);

impl PopoverActionTarget {
    fn new(mtm: MainThreadMarker, tx: Sender<PopoverAction>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TargetIvars {
            popover: RefCell::new(None),
            status_item: RefCell::new(None),
            tx,
        });
        // SAFETY: `NSObject::init` is the designated initializer for `NSObject`.
        unsafe { msg_send![super(this), init] }
    }
}

/// Native macOS status bar item + dark engineering `NSPopover` host.
pub struct StatusBarPopover {
    mtm: MainThreadMarker,
    status_item: Retained<NSStatusItem>,
    popover: Retained<NSPopover>,
    image_view: Retained<NSImageView>,
    _target: Retained<PopoverActionTarget>,
    rx: Receiver<PopoverAction>,
}

impl std::fmt::Debug for StatusBarPopover {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StatusBarPopover").finish_non_exhaustive()
    }
}

fn rgba_to_nscolor(rgba: [u8; 4]) -> Retained<NSColor> {
    NSColor::colorWithSRGBRed_green_blue_alpha(
        f64::from(rgba[0]) / 255.0,
        f64::from(rgba[1]) / 255.0,
        f64::from(rgba[2]) / 255.0,
        f64::from(rgba[3]) / 255.0,
    )
}

fn make_bitmap_image(
    rgba: &[u8],
    px_w: usize,
    px_h: usize,
    pt_w: f64,
    pt_h: f64,
) -> Option<Retained<NSImage>> {
    if rgba.len() < px_w * px_h * 4 || px_w == 0 || px_h == 0 {
        return None;
    }
    let alloc = NSBitmapImageRep::alloc();
    // SAFETY: `NSBitmapImageRep` allocates its own premultiplied RGBA8 backing store when `planes`
    // is null (`NSBitmapFormat::empty()` matches `tiny-skia::Pixmap` premultiplied RGBA).
    let rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bitmapFormat_bytesPerRow_bitsPerPixel(
            alloc,
            std::ptr::null_mut(),
            px_w as isize,
            px_h as isize,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            NSBitmapFormat::empty(),
            (px_w * 4) as isize,
            32,
        )
    }?;
    rep.setSize(NSSize::new(pt_w, pt_h));
    let dst_ptr = rep.bitmapData();
    if dst_ptr.is_null() {
        return None;
    }
    let total = px_w * px_h * 4;
    // SAFETY: `dst_ptr` points to a freshly allocated `px_w * px_h * 4` byte buffer owned by `rep`.
    unsafe { std::ptr::copy_nonoverlapping(rgba.as_ptr(), dst_ptr, total) };

    let img = NSImage::initWithSize(NSImage::alloc(), NSSize::new(pt_w, pt_h));
    img.addRepresentation(&rep);
    Some(img)
}

/// Composites a premultiplied `@2x` RGBA buffer (`tiny-skia`) with native macOS CoreText
/// (`NSAttributedString`) text overlays into a Retina `NSBitmapImageRep`.
fn composite_dashboard_rep(
    rgba_2x: &[u8],
    px_w: usize,
    px_h: usize,
    pt_w: f64,
    pt_h: f64,
    texts: &[TextOverlay],
) -> Option<Retained<NSBitmapImageRep>> {
    if rgba_2x.len() < px_w * px_h * 4 || px_w == 0 || px_h == 0 {
        return None;
    }
    let alloc = NSBitmapImageRep::alloc();
    // SAFETY: Null planes allocates a fresh premultiplied RGBA8 Retina backing store;
    // `NSBitmapFormat::empty()` is required so `NSGraphicsContext::graphicsContextWithBitmapImageRep`
    // returns a valid CoreGraphics context.
    let canvas_rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bitmapFormat_bytesPerRow_bitsPerPixel(
            alloc,
            std::ptr::null_mut(),
            px_w as isize,
            px_h as isize,
            8,
            4,
            true,
            false,
            NSDeviceRGBColorSpace,
            NSBitmapFormat::empty(),
            (px_w * 4) as isize,
            32,
        )
    }?;
    canvas_rep.setSize(NSSize::new(pt_w, pt_h));

    let dst_ptr = canvas_rep.bitmapData();
    if dst_ptr.is_null() {
        return None;
    }
    let total = px_w * px_h * 4;
    // SAFETY: `dst_ptr` points to a `px_w * px_h * 4` byte buffer owned by `canvas_rep`.
    unsafe { std::ptr::copy_nonoverlapping(rgba_2x.as_ptr(), dst_ptr, total) };

    if let Some(ctx) = NSGraphicsContext::graphicsContextWithBitmapImageRep(&canvas_rep) {
        NSGraphicsContext::saveGraphicsState_class();
        NSGraphicsContext::setCurrentContext(Some(&ctx));

        for t in texts {
            let weight = if t.bold {
                // SAFETY: `NSFontWeightSemibold` is an immutable AppKit extern static constant.
                unsafe { NSFontWeightSemibold }
            } else {
                // SAFETY: `NSFontWeightRegular` is an immutable AppKit extern static constant.
                unsafe { NSFontWeightRegular }
            };
            let font = if t.mono {
                NSFont::monospacedSystemFontOfSize_weight(t.size, weight)
            } else {
                NSFont::systemFontOfSize_weight(t.size, weight)
            };
            let color = rgba_to_nscolor(t.rgba);
            let para = NSMutableParagraphStyle::new();
            para.setAlignment(if t.align_right {
                NSTextAlignment::Right
            } else {
                NSTextAlignment::Left
            });

            // SAFETY: Valid AppKit attributed string attribute dictionary.
            let attrs = unsafe {
                NSDictionary::from_slices(
                    &[
                        NSFontAttributeName,
                        NSForegroundColorAttributeName,
                        NSParagraphStyleAttributeName,
                    ],
                    &[
                        font.as_ref() as &objc2::runtime::AnyObject,
                        color.as_ref() as &objc2::runtime::AnyObject,
                        para.as_ref() as &objc2::runtime::AnyObject,
                    ],
                )
            };
            let ns_str = NSString::from_str(&t.text);
            // Convert top-left `y` into AppKit bottom-left coordinate space.
            let flipped_y = pt_h - t.y - t.h;
            let rect = NSRect::new(NSPoint::new(t.x, flipped_y), NSSize::new(t.w, t.h));
            // SAFETY: Current graphics context is active and `attrs` is valid.
            unsafe { ns_str.drawInRect_withAttributes(rect, Some(&attrs)) };
        }

        ctx.flushGraphics();
        NSGraphicsContext::restoreGraphicsState_class();
    }

    Some(canvas_rep)
}

fn make_footer_button(
    mtm: MainThreadMarker,
    frame: NSRect,
    title: &str,
    accent: bool,
    target: &PopoverActionTarget,
    action: objc2::runtime::Sel,
) -> Retained<NSButton> {
    let btn = NSButton::initWithFrame(NSButton::alloc(mtm), frame);
    btn.setBezelStyle(NSBezelStyle::Push);
    btn.setBordered(true);
    if accent {
        btn.setBezelColor(Some(&rgba_to_nscolor([0x25, 0x63, 0xEB, 0xFF])));
    }
    // SAFETY: `NSFontWeightMedium` is an immutable AppKit extern static constant.
    let weight_med = unsafe { NSFontWeightMedium };
    let font = NSFont::systemFontOfSize_weight(11.5, weight_med);
    let color = rgba_to_nscolor([0xF1, 0xF5, 0xF9, 0xFF]);
    let para = NSMutableParagraphStyle::new();
    para.setAlignment(NSTextAlignment::Center);
    // SAFETY: Standard AppKit attributed string keys (`NSFontAttributeName`, `NSForegroundColorAttributeName`, `NSParagraphStyleAttributeName`).
    let attrs = unsafe {
        NSDictionary::from_slices(
            &[
                NSFontAttributeName,
                NSForegroundColorAttributeName,
                NSParagraphStyleAttributeName,
            ],
            &[
                font.as_ref() as &objc2::runtime::AnyObject,
                color.as_ref() as &objc2::runtime::AnyObject,
                para.as_ref() as &objc2::runtime::AnyObject,
            ],
        )
    };
    let ns_title = NSString::from_str(title);
    // SAFETY: `attrs` contains valid NSAttributedString attribute key/value pairs.
    let attr_str = unsafe {
        NSAttributedString::initWithString_attributes(
            NSAttributedString::alloc(),
            &ns_title,
            Some(&attrs),
        )
    };
    btn.setAttributedTitle(&attr_str);
    // SAFETY: `target` is retained by `StatusBarPopover` for the lifetime of the button.
    unsafe { btn.setTarget(Some(target)) };
    // SAFETY: `action` is a valid selector defined on `PopoverActionTarget`.
    unsafe { btn.setAction(Some(action)) };
    btn
}

impl StatusBarPopover {
    /// Creates the `NSStatusItem` and dark `NSPopover` on the main AppKit thread.
    pub fn new() -> io::Result<Self> {
        let mtm = MainThreadMarker::new().ok_or_else(|| {
            io::Error::other("StatusBarPopover must be created on the main thread")
        })?;
        let (tx, rx) = mpsc::channel();
        let target = PopoverActionTarget::new(mtm, tx);

        let status_bar = NSStatusBar::systemStatusBar();
        let status_item = status_bar.statusItemWithLength(NSVariableStatusItemLength);
        if let Some(btn) = status_item.button(mtm) {
            btn.setTitle(&NSString::from_str("RC"));
            // SAFETY: `target` is retained by `StatusBarPopover` for the lifetime of the status item.
            unsafe { btn.setTarget(Some(&target)) };
            // SAFETY: `togglePopover:` is defined on `PopoverActionTarget`.
            unsafe { btn.setAction(Some(sel!(togglePopover:))) };
        }

        // Root dark content view (`320 × 404 pt`).
        let root_frame = NSRect::new(
            NSPoint::new(0.0, 0.0),
            NSSize::new(POPOVER_WIDTH, POPOVER_HEIGHT),
        );
        let root_view = NSView::initWithFrame(NSView::alloc(mtm), root_frame);
        root_view.setWantsLayer(true);

        // Top dashboard Retina image view (`320 × 356 pt`, positioned above the 48 pt footer).
        let img_frame = NSRect::new(
            NSPoint::new(0.0, FOOTER_HEIGHT),
            NSSize::new(POPOVER_WIDTH, DASHBOARD_HEIGHT),
        );
        let image_view = NSImageView::initWithFrame(NSImageView::alloc(mtm), img_frame);
        root_view.addSubview(&image_view);

        // Bottom clickable dark action footer (`320 × 48 pt`).
        let open_btn = make_footer_button(
            mtm,
            NSRect::new(NSPoint::new(12.0, 10.0), NSSize::new(118.0, 28.0)),
            "Open RustyClean",
            true,
            &target,
            sel!(onOpenApp:),
        );
        let ram_btn = make_footer_button(
            mtm,
            NSRect::new(NSPoint::new(138.0, 10.0), NSSize::new(96.0, 28.0)),
            "Free RAM",
            false,
            &target,
            sel!(onFreeRam:),
        );
        let quit_btn = make_footer_button(
            mtm,
            NSRect::new(NSPoint::new(242.0, 10.0), NSSize::new(66.0, 28.0)),
            "Quit",
            false,
            &target,
            sel!(onQuit:),
        );
        root_view.addSubview(&open_btn);
        root_view.addSubview(&ram_btn);
        root_view.addSubview(&quit_btn);

        let vc = NSViewController::new(mtm);
        vc.setView(&root_view);

        let popover = NSPopover::new(mtm);
        popover.setContentViewController(Some(&vc));
        popover.setContentSize(NSSize::new(POPOVER_WIDTH, POPOVER_HEIGHT));
        popover.setBehavior(NSPopoverBehavior::Transient);
        // SAFETY: `NSAppearanceNameDarkAqua` is an immutable AppKit constant.
        let dark_name = unsafe { NSAppearanceNameDarkAqua };
        if let Some(dark) = NSAppearance::appearanceNamed(dark_name) {
            popover.setAppearance(Some(&dark));
        }

        *target.ivars().popover.borrow_mut() = Some(popover.clone());
        *target.ivars().status_item.borrow_mut() = Some(status_item.clone());

        Ok(Self {
            mtm,
            status_item,
            popover,
            image_view,
            _target: target,
            rx,
        })
    }

    /// Returns `true` while the popover is currently visible on screen.
    pub fn is_open(&self) -> bool {
        self.popover.isShown()
    }

    /// Drains the next pending footer button action, if any.
    pub fn try_recv_action(&self) -> Option<PopoverAction> {
        self.rx.try_recv().ok()
    }

    /// Updates the status bar item's compact template sparkline icon and tabular monospace title.
    pub fn update_status_bar(&self, title: &str, icon_rgba: &[u8], icon_px: usize) {
        if let Some(btn) = self.status_item.button(self.mtm) {
            // SAFETY: `NSFontWeightMedium` is an immutable AppKit extern static constant.
            let weight = unsafe { NSFontWeightMedium };
            let font = NSFont::monospacedSystemFontOfSize_weight(11.5, weight);
            // SAFETY: `NSFontAttributeName` is a valid AppKit attributed-string key.
            let attrs = unsafe {
                NSDictionary::from_slices(
                    &[NSFontAttributeName],
                    &[font.as_ref() as &objc2::runtime::AnyObject],
                )
            };
            let ns_title = NSString::from_str(title);
            // SAFETY: `attrs` contains valid NSAttributedString attributes.
            let attr_title = unsafe {
                NSAttributedString::initWithString_attributes(
                    NSAttributedString::alloc(),
                    &ns_title,
                    Some(&attrs),
                )
            };
            btn.setAttributedTitle(&attr_title);
            if let Some(img) = make_bitmap_image(icon_rgba, icon_px, icon_px, 18.0, 18.0) {
                img.setTemplate(true);
                btn.setImage(Some(&img));
            }
        }
    }

    /// Composites the `@2x` `tiny-skia` dashboard canvas with crisp native macOS CoreText
    /// typography (`NSAttributedString`) and updates the popover's `NSImageView`.
    pub fn update_dashboard(
        &self,
        rgba_2x: &[u8],
        px_w: usize,
        px_h: usize,
        texts: &[TextOverlay],
    ) {
        let Some(canvas_rep) =
            composite_dashboard_rep(rgba_2x, px_w, px_h, POPOVER_WIDTH, DASHBOARD_HEIGHT, texts)
        else {
            return;
        };
        let final_img = NSImage::initWithSize(
            NSImage::alloc(),
            NSSize::new(POPOVER_WIDTH, DASHBOARD_HEIGHT),
        );
        final_img.addRepresentation(&canvas_rep);
        self.image_view.setImage(Some(&final_img));
        NSView::setNeedsDisplay(&self.image_view, true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn composite_dashboard_renders_opaque_background_and_text() {
        let pt_w = 160.0;
        let pt_h = 80.0;
        let px_w = 320usize;
        let px_h = 160usize;
        // Solid deep-carbon `#0B0E14` premultiplied RGBA buffer.
        let mut bg = vec![0u8; px_w * px_h * 4];
        for chunk in bg.as_chunks_mut::<4>().0 {
            *chunk = [0x0B, 0x0E, 0x14, 0xFF];
        }
        let overlays = vec![TextOverlay {
            x: 8.0,
            y: 8.0,
            w: 140.0,
            h: 24.0,
            text: "CPU 42.0%".into(),
            size: 14.0,
            rgba: [0xF1, 0xF5, 0xF9, 0xFF],
            mono: true,
            bold: true,
            align_right: false,
        }];
        let rep = composite_dashboard_rep(&bg, px_w, px_h, pt_w, pt_h, &overlays)
            .expect("composite_dashboard_rep must succeed");
        let ptr = rep.bitmapData();
        assert!(!ptr.is_null());
        // SAFETY: `ptr` points to `px_w * px_h * 4` bytes owned by `rep`.
        let pixels = unsafe { std::slice::from_raw_parts(ptr, px_w * px_h * 4) };
        // Verify opaque background AND bright rendered text pixels from CoreText.
        assert_eq!(pixels[3], 0xFF, "background must be opaque");
        let bright_pixels = pixels
            .as_chunks::<4>()
            .0
            .iter()
            .filter(|p| p[0] > 0x80 && p[1] > 0x80 && p[2] > 0x80 && p[3] == 0xFF)
            .count();
        assert!(
            bright_pixels > 50,
            "expected CoreText to render bright text pixels, got {bright_pixels}"
        );
    }
}
