//! Lightweight standalone macOS menu bar monitor (`com.rustyclean.menubar`, `LSUIElement=1`).
//!
//! Renders a crisp dark engineering `@2x` Retina dashboard inside a native AppKit `NSPopover`
//! (`StatusBarPopover` in `cleaner-macos`) using `tiny-skia` for vector graphics + native
//! macOS CoreText typography. Zero `wgpu`, `Iced`, or `tokio` dependencies; `#![forbid(unsafe_code)]`.
#![forbid(unsafe_code)]

use std::process::ExitCode;
use std::thread;
use std::time::Instant;

use bytesize::ByteSize;
use cleaner_core::maintenance::{MemoryPressure, PrivilegedOp, PrivilegedRunner};
use cleaner_macos::monitor::{ThermalState, run_accessory_app};
use cleaner_macos::{
    DASHBOARD_HEIGHT, OsascriptRunner, POPOVER_WIDTH, PopoverAction, StatusBarPopover, TextOverlay,
    open_external_url,
};
use cleaner_monitor::{MonitorEngine, POLL_INTERVAL_ACTIVE, POLL_INTERVAL_IDLE, TelemetrySnapshot};
use tiny_skia::{
    Color, FillRule, LineCap, LineJoin, Paint, PathBuilder, Pixmap, Rect, Stroke, Transform,
};

const ICON_PX: u32 = 36; // @2x for 18×18 pt template status item icon
const SCALE: f32 = 2.0;

// Unified RustyClean Engineering Design System colors.
const BG: [u8; 4] = [0x0B, 0x0E, 0x14, 0xFF];
const SURFACE: [u8; 4] = [0x11, 0x16, 0x1F, 0xFF];
const SURFACE_ALT: [u8; 4] = [0x18, 0x1F, 0x2C, 0xFF];
const BORDER: [u8; 4] = [0x23, 0x2D, 0x3F, 0xFF];
const ACCENT: [u8; 4] = [0x25, 0x63, 0xEB, 0xFF];
const ACCENT_FILL: [u8; 4] = [0x25, 0x63, 0xEB, 0x2E];
const TEXT_PRIMARY: [u8; 4] = [0xF1, 0xF5, 0xF9, 0xFF];
const TEXT_SECONDARY: [u8; 4] = [0x94, 0xA3, 0xB8, 0xFF];
const TEXT_DIM: [u8; 4] = [0x64, 0x74, 0x8B, 0xFF];
const SAFE: [u8; 4] = [0x10, 0xB9, 0x81, 0xFF];
const WARN: [u8; 4] = [0xF5, 0x9E, 0x0B, 0xFF];
const DANGER: [u8; 4] = [0xEF, 0x44, 0x44, 0xFF];

fn skia_color(c: [u8; 4]) -> Color {
    Color::from_rgba8(c[0], c[1], c[2], c[3])
}

fn fill_rect(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, rgba: [u8; 4]) {
    if w <= 0.0 || h <= 0.0 {
        return;
    }
    if let Some(rect) = Rect::from_xywh(x * SCALE, y * SCALE, w * SCALE, h * SCALE) {
        let mut paint = Paint::default();
        paint.set_color(skia_color(rgba));
        paint.anti_alias = true;
        let path = PathBuilder::from_rect(rect);
        pixmap.fill_path(
            &path,
            &paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }
}

fn rounded_rect_path(x: f32, y: f32, w: f32, h: f32, r: f32) -> Option<tiny_skia::Path> {
    let x = x * SCALE;
    let y = y * SCALE;
    let w = w * SCALE;
    let h = h * SCALE;
    let r = (r * SCALE).min(w * 0.5).min(h * 0.5);
    let mut pb = PathBuilder::new();
    pb.move_to(x + r, y);
    pb.line_to(x + w - r, y);
    pb.quad_to(x + w, y, x + w, y + r);
    pb.line_to(x + w, y + h - r);
    pb.quad_to(x + w, y + h, x + w - r, y + h);
    pb.line_to(x + r, y + h);
    pb.quad_to(x, y + h, x, y + h - r);
    pb.line_to(x, y + r);
    pb.quad_to(x, y, x + r, y);
    pb.close();
    pb.finish()
}

fn draw_card(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, fill: [u8; 4], border: [u8; 4]) {
    let Some(path) = rounded_rect_path(x, y, w, h, 5.0) else {
        return;
    };
    let mut fill_paint = Paint::default();
    fill_paint.set_color(skia_color(fill));
    fill_paint.anti_alias = true;
    pixmap.fill_path(
        &path,
        &fill_paint,
        FillRule::Winding,
        Transform::identity(),
        None,
    );

    let mut stroke_paint = Paint::default();
    stroke_paint.set_color(skia_color(border));
    stroke_paint.anti_alias = true;
    let stroke = Stroke {
        width: 1.0 * SCALE,
        ..Stroke::default()
    };
    pixmap.stroke_path(&path, &stroke_paint, &stroke, Transform::identity(), None);
}

fn draw_pill(pixmap: &mut Pixmap, x: f32, y: f32, w: f32, h: f32, color: [u8; 4]) {
    let tint = [color[0], color[1], color[2], 0x26];
    let border = [color[0], color[1], color[2], 0x88];
    draw_card(pixmap, x, y, w, h, tint, border);
}

/// Renders a crisp `@2x` 36×36 template sparkline icon for the macOS menu bar item.
fn render_status_icon(samples: &[f32]) -> Vec<u8> {
    let mut pixmap = Pixmap::new(ICON_PX, ICON_PX).expect("status icon pixmap");
    let mut paint = Paint::default();
    paint.set_color(Color::from_rgba8(240, 244, 248, 255));
    paint.anti_alias = true;

    // Baseline hairline.
    if let Some(rect) = Rect::from_xywh(2.0, (ICON_PX - 4) as f32, (ICON_PX - 4) as f32, 2.0) {
        let path = PathBuilder::from_rect(rect);
        pixmap.fill_path(
            &path,
            &paint,
            FillRule::Winding,
            Transform::identity(),
            None,
        );
    }

    let bar_count = 9usize;
    let slice = if samples.len() > bar_count {
        &samples[samples.len() - bar_count..]
    } else {
        samples
    };
    let offset = bar_count.saturating_sub(slice.len());
    for (i, &pct) in slice.iter().enumerate() {
        let norm = (pct / 100.0).clamp(0.08, 1.0);
        let h = (norm * 24.0).max(3.0);
        let x = 2.0 + ((offset + i) as f32) * 3.6;
        let y = (ICON_PX as f32) - 6.0 - h;
        if let Some(rect) = Rect::from_xywh(x, y, 2.4, h) {
            let path = PathBuilder::from_rect(rect);
            pixmap.fill_path(
                &path,
                &paint,
                FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
    }
    pixmap.take()
}

#[allow(clippy::too_many_arguments)]
fn txt(
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    text: impl Into<String>,
    size: f64,
    rgba: [u8; 4],
    mono: bool,
    bold: bool,
    align_right: bool,
) -> TextOverlay {
    TextOverlay {
        x,
        y,
        w,
        h,
        text: text.into(),
        size,
        rgba,
        mono,
        bold,
        align_right,
    }
}

/// Renders the `@2x` Retina engineering dashboard (`640 × 712 px`) and its native text overlays.
fn render_dashboard(
    snap: &TelemetrySnapshot,
    cpu_history: &[f32],
) -> (Vec<u8>, usize, usize, Vec<TextOverlay>) {
    let w_pt = POPOVER_WIDTH as f32;
    let h_pt = DASHBOARD_HEIGHT as f32;
    let px_w = (w_pt * SCALE) as u32;
    let px_h = (h_pt * SCALE) as u32;
    let mut pixmap = Pixmap::new(px_w, px_h).expect("dashboard pixmap");
    pixmap.fill(skia_color(BG));

    let mut texts = Vec::with_capacity(24);

    // 1. Header bar (y = 10..36)
    texts.push(txt(
        12.0,
        12.0,
        160.0,
        18.0,
        "RustyClean Monitor",
        13.0,
        TEXT_PRIMARY,
        false,
        true,
        false,
    ));

    let pressure_color = match snap.ram.pressure {
        MemoryPressure::Normal => SAFE,
        MemoryPressure::Warn => WARN,
        MemoryPressure::Critical => DANGER,
        MemoryPressure::Unknown => TEXT_SECONDARY,
    };
    draw_pill(&mut pixmap, 190.0, 11.0, 118.0, 20.0, pressure_color);
    texts.push(txt(
        194.0,
        14.0,
        110.0,
        15.0,
        format!("Pressure: {}", snap.ram.pressure.label()),
        10.0,
        pressure_color,
        true,
        true,
        true,
    ));

    // Hairline separator below header.
    fill_rect(&mut pixmap, 12.0, 38.0, w_pt - 24.0, 1.0, BORDER);

    // 2. CPU Card + 120-sample sparkline (y = 46..146)
    draw_card(&mut pixmap, 12.0, 46.0, w_pt - 24.0, 100.0, SURFACE, BORDER);
    texts.push(txt(
        22.0, 54.0, 40.0, 14.0, "CPU", 10.0, TEXT_DIM, true, true, false,
    ));
    let cpu_sub = if let Some(temp) = snap.cpu.temp_c {
        format!("{} cores • {temp:.0}°C", snap.cpu.per_core_percent.len())
    } else {
        format!("{} cores", snap.cpu.per_core_percent.len())
    };
    let cpu_sub_color = match snap.cpu.temp_c {
        Some(t) if t >= 85.0 => DANGER,
        Some(t) if t >= 72.0 => WARN,
        _ => TEXT_SECONDARY,
    };
    texts.push(txt(
        52.0,
        54.0,
        140.0,
        14.0,
        cpu_sub,
        10.0,
        cpu_sub_color,
        true,
        false,
        false,
    ));
    texts.push(txt(
        196.0,
        50.0,
        102.0,
        24.0,
        format!("{:.1}%", snap.cpu.total_percent),
        18.0,
        TEXT_PRIMARY,
        true,
        true,
        true,
    ));

    // Sparkline plot area (x = 22..298, y = 76..136)
    let gx = 22.0f32;
    let gy = 76.0f32;
    let gw = 276.0f32;
    let gh = 58.0f32;
    fill_rect(&mut pixmap, gx, gy, gw, gh, SURFACE_ALT);
    // 50% horizontal gridline
    fill_rect(&mut pixmap, gx, gy + gh * 0.5, gw, 0.75, BORDER);

    if cpu_history.len() >= 2 {
        let max_pts = 120usize;
        let slice = if cpu_history.len() > max_pts {
            &cpu_history[cpu_history.len() - max_pts..]
        } else {
            cpu_history
        };
        let step_x = gw / (slice.len().saturating_sub(1).max(1) as f32);

        let mut line_pb = PathBuilder::new();
        let mut area_pb = PathBuilder::new();
        for (i, &val) in slice.iter().enumerate() {
            let norm = (val / 100.0).clamp(0.0, 1.0);
            let px = (gx + i as f32 * step_x) * SCALE;
            let py = (gy + gh - norm * (gh - 4.0) - 2.0) * SCALE;
            if i == 0 {
                line_pb.move_to(px, py);
                area_pb.move_to(px, (gy + gh) * SCALE);
                area_pb.line_to(px, py);
            } else {
                line_pb.line_to(px, py);
                area_pb.line_to(px, py);
            }
        }
        let last_x = (gx + (slice.len() - 1) as f32 * step_x) * SCALE;
        area_pb.line_to(last_x, (gy + gh) * SCALE);
        area_pb.close();

        if let Some(area_path) = area_pb.finish() {
            let mut fill_paint = Paint::default();
            fill_paint.set_color(skia_color(ACCENT_FILL));
            fill_paint.anti_alias = true;
            pixmap.fill_path(
                &area_path,
                &fill_paint,
                FillRule::Winding,
                Transform::identity(),
                None,
            );
        }
        if let Some(line_path) = line_pb.finish() {
            let mut line_paint = Paint::default();
            line_paint.set_color(skia_color(ACCENT));
            line_paint.anti_alias = true;
            let stroke = Stroke {
                width: 1.75 * SCALE,
                line_cap: LineCap::Round,
                line_join: LineJoin::Round,
                ..Stroke::default()
            };
            pixmap.stroke_path(
                &line_path,
                &line_paint,
                &stroke,
                Transform::identity(),
                None,
            );
        }
    }

    // 3. Memory (RAM) Card with segmented bar (y = 154..232)
    draw_card(&mut pixmap, 12.0, 154.0, w_pt - 24.0, 78.0, SURFACE, BORDER);
    texts.push(txt(
        22.0, 162.0, 70.0, 14.0, "MEMORY", 10.0, TEXT_DIM, true, true, false,
    ));
    texts.push(txt(
        110.0,
        161.0,
        188.0,
        15.0,
        format!(
            "{} / {}",
            ByteSize::b(snap.ram.used_bytes),
            ByteSize::b(snap.ram.total_bytes)
        ),
        11.5,
        TEXT_PRIMARY,
        true,
        true,
        true,
    ));

    // Segmented RAM bar (Wired | Active | Compressed)
    let bx = 22.0f32;
    let by = 182.0f32;
    let bw = 276.0f32;
    let bh = 8.0f32;
    fill_rect(&mut pixmap, bx, by, bw, bh, SURFACE_ALT);
    let total_ram = snap.ram.total_bytes.max(1) as f32;
    let wired_w = (snap.ram.wired_bytes as f32 / total_ram * bw).clamp(0.0, bw);
    let active_w = (snap.ram.active_bytes as f32 / total_ram * bw).clamp(0.0, bw - wired_w);
    let comp_w =
        (snap.ram.compressed_bytes as f32 / total_ram * bw).clamp(0.0, bw - wired_w - active_w);
    fill_rect(&mut pixmap, bx, by, wired_w, bh, DANGER);
    fill_rect(&mut pixmap, bx + wired_w, by, active_w, bh, ACCENT);
    fill_rect(&mut pixmap, bx + wired_w + active_w, by, comp_w, bh, WARN);

    // Three crisp non-overlapping monospace columns so `Comp X.X GiB` never clips.
    texts.push(txt(
        22.0,
        196.0,
        92.0,
        14.0,
        format!("Wired {}", ByteSize::b(snap.ram.wired_bytes)),
        9.0,
        TEXT_SECONDARY,
        true,
        false,
        false,
    ));
    texts.push(txt(
        114.0,
        196.0,
        94.0,
        14.0,
        format!("Active {}", ByteSize::b(snap.ram.active_bytes)),
        9.0,
        TEXT_SECONDARY,
        true,
        false,
        false,
    ));
    texts.push(txt(
        208.0,
        196.0,
        90.0,
        14.0,
        format!("Comp {}", ByteSize::b(snap.ram.compressed_bytes)),
        9.0,
        TEXT_SECONDARY,
        true,
        false,
        true,
    ));
    texts.push(txt(
        22.0,
        212.0,
        276.0,
        14.0,
        format!(
            "Swap: {} / {}",
            ByteSize::b(snap.ram.swap_used_bytes),
            ByteSize::b(snap.ram.swap_total_bytes),
        ),
        10.0,
        TEXT_SECONDARY,
        true,
        false,
        false,
    ));

    // 4. Side-by-side Disk & Network I/O cards (y = 240..294)
    let half_w = (w_pt - 32.0) * 0.5;
    draw_card(&mut pixmap, 12.0, 240.0, half_w, 54.0, SURFACE, BORDER);
    texts.push(txt(
        22.0, 247.0, 120.0, 14.0, "DISK I/O", 9.5, TEXT_DIM, true, true, false,
    ));
    texts.push(txt(
        22.0,
        262.0,
        124.0,
        14.0,
        format!("R {}/s", ByteSize::b(snap.io.disk_read_bps)),
        10.5,
        TEXT_PRIMARY,
        true,
        false,
        false,
    ));
    texts.push(txt(
        22.0,
        276.0,
        124.0,
        14.0,
        format!("W {}/s", ByteSize::b(snap.io.disk_write_bps)),
        10.5,
        TEXT_SECONDARY,
        true,
        false,
        false,
    ));

    let rx = 12.0 + half_w + 8.0;
    draw_card(&mut pixmap, rx, 240.0, half_w, 54.0, SURFACE, BORDER);
    texts.push(txt(
        f64::from(rx + 10.0),
        247.0,
        120.0,
        14.0,
        "NETWORK",
        9.5,
        TEXT_DIM,
        true,
        true,
        false,
    ));
    texts.push(txt(
        f64::from(rx + 10.0),
        262.0,
        124.0,
        14.0,
        format!("↓ {}/s", ByteSize::b(snap.io.net_rx_bps)),
        10.5,
        SAFE,
        true,
        false,
        false,
    ));
    texts.push(txt(
        f64::from(rx + 10.0),
        276.0,
        124.0,
        14.0,
        format!("↑ {}/s", ByteSize::b(snap.io.net_tx_bps)),
        10.5,
        ACCENT,
        true,
        false,
        false,
    ));

    // 5. Boot Disk Capacity Card (y = 302..344)
    draw_card(&mut pixmap, 12.0, 302.0, w_pt - 24.0, 42.0, SURFACE, BORDER);
    texts.push(txt(
        22.0,
        309.0,
        82.0,
        14.0,
        "BOOT DISK",
        9.5,
        TEXT_DIM,
        true,
        true,
        false,
    ));
    if let Some(disk) = snap.disk {
        let used_frac = if disk.total_bytes > 0 {
            (disk.used_bytes as f32 / disk.total_bytes as f32).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let disk_bar_color = if used_frac >= 0.90 {
            DANGER
        } else if used_frac >= 0.80 {
            WARN
        } else {
            ACCENT
        };
        texts.push(txt(
            106.0,
            308.0,
            192.0,
            14.0,
            format!(
                "{} / {}",
                ByteSize::b(disk.used_bytes),
                ByteSize::b(disk.total_bytes)
            ),
            10.0,
            TEXT_PRIMARY,
            true,
            true,
            true,
        ));
        let db_w = 172.0f32;
        fill_rect(&mut pixmap, 22.0, 329.0, db_w, 6.0, SURFACE_ALT);
        fill_rect(
            &mut pixmap,
            22.0,
            329.0,
            db_w * used_frac,
            6.0,
            disk_bar_color,
        );
        texts.push(txt(
            198.0,
            324.0,
            100.0,
            14.0,
            format!("{} free", ByteSize::b(disk.available_bytes)),
            9.0,
            TEXT_SECONDARY,
            true,
            false,
            true,
        ));
    } else {
        texts.push(txt(
            110.0,
            309.0,
            188.0,
            14.0,
            "Unavailable",
            10.0,
            TEXT_SECONDARY,
            true,
            false,
            true,
        ));
    }

    // 6. Battery & Thermal Card (y = 352..398)
    draw_card(&mut pixmap, 12.0, 352.0, w_pt - 24.0, 46.0, SURFACE, BORDER);
    let thermal_color = match snap.thermal {
        ThermalState::Nominal => SAFE,
        ThermalState::Fair => WARN,
        ThermalState::Serious | ThermalState::Critical => DANGER,
    };
    let thermal_text = if let Some(temp) = snap.cpu.temp_c {
        format!("CPU {temp:.0}°C • {}", snap.thermal.label())
    } else {
        format!("Thermal: {}", snap.thermal.label())
    };
    if snap.battery.present {
        let charge_label = format!(
            "BATTERY  {:.0}%{}",
            snap.battery.charge_percent,
            if snap.battery.is_charging { " ⚡" } else { "" }
        );
        texts.push(txt(
            22.0,
            359.0,
            144.0,
            14.0,
            charge_label,
            10.0,
            TEXT_PRIMARY,
            true,
            true,
            false,
        ));
        texts.push(txt(
            166.0,
            359.0,
            132.0,
            14.0,
            thermal_text,
            9.5,
            thermal_color,
            true,
            false,
            true,
        ));

        let health_color = if snap.battery.health_percent >= 80.0 {
            SAFE
        } else if snap.battery.health_percent >= 65.0 {
            WARN
        } else {
            DANGER
        };
        let hb_w = 104.0f32;
        let hb_fill = ((snap.battery.health_percent / 100.0).clamp(0.0, 1.0)) * hb_w;
        fill_rect(&mut pixmap, 22.0, 381.0, hb_w, 6.0, SURFACE_ALT);
        fill_rect(&mut pixmap, 22.0, 381.0, hb_fill, 6.0, health_color);
        texts.push(txt(
            132.0,
            376.0,
            166.0,
            15.0,
            format!(
                "Health {:.0}% • {} cycles",
                snap.battery.health_percent, snap.battery.cycle_count
            ),
            9.5,
            TEXT_SECONDARY,
            true,
            false,
            true,
        ));
    } else {
        texts.push(txt(
            22.0,
            368.0,
            144.0,
            16.0,
            "BATTERY  AC / Desktop",
            10.0,
            TEXT_SECONDARY,
            true,
            true,
            false,
        ));
        texts.push(txt(
            166.0,
            368.0,
            132.0,
            16.0,
            thermal_text,
            10.0,
            thermal_color,
            true,
            true,
            true,
        ));
    }

    // Footer top hairline border.
    fill_rect(&mut pixmap, 0.0, h_pt - 1.0, w_pt, 1.0, BORDER);

    (pixmap.take(), px_w as usize, px_h as usize, texts)
}

struct MenubarState {
    host: StatusBarPopover,
    engine: MonitorEngine,
    last_snap: Option<TelemetrySnapshot>,
    last_poll: Instant,
    was_open: bool,
}

impl MenubarState {
    fn refresh_ui(&self, snap: &TelemetrySnapshot, render_popover: bool) {
        let hist: Vec<f32> = self.engine.cpu_history.iter().copied().collect();
        let icon_rgba = render_status_icon(&hist);
        const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
        let used_gib = snap.ram.used_bytes as f64 / GIB;
        let total_gib = (snap.ram.total_bytes as f64 / GIB).max(1.0);
        let strip_title = format!(
            " {:.0}%  {used_gib:.1}/{total_gib:.0}G",
            snap.cpu.total_percent
        );
        self.host
            .update_status_bar(&strip_title, &icon_rgba, ICON_PX as usize);
        if render_popover {
            let (rgba, px_w, px_h, texts) = render_dashboard(snap, &hist);
            self.host.update_dashboard(&rgba, px_w, px_h, &texts);
        }
    }
}

fn main() -> ExitCode {
    if std::env::args().any(|a| a == "--version" || a == "-V") {
        println!(
            "rustyclean-menubar {} ({})",
            env!("CARGO_PKG_VERSION"),
            cleaner_core::bundle_ids::MENUBAR
        );
        return ExitCode::SUCCESS;
    }

    let res = run_accessory_app(
        0.25,
        || {
            let host = StatusBarPopover::new().expect("create native macOS status bar popover");
            let mut engine = MonitorEngine::new();
            let last_snap = engine.poll().ok();
            let state = MenubarState {
                host,
                engine,
                last_snap,
                last_poll: Instant::now() - POLL_INTERVAL_IDLE,
                was_open: false,
            };
            if let Some(snap) = &state.last_snap {
                state.refresh_ui(snap, true);
            }
            state
        },
        |state| {
            // Handle native footer button clicks immediately on the main thread.
            while let Some(act) = state.host.try_recv_action() {
                match act {
                    PopoverAction::OpenApp => {
                        let _ = open_external_url("rustyclean://open");
                    }
                    PopoverAction::FreeRam => {
                        thread::spawn(|| {
                            let _ = OsascriptRunner.run_batch(&[PrivilegedOp::PurgeRam], false);
                        });
                    }
                    PopoverAction::Quit => return false,
                }
            }

            let is_open = state.host.is_open();
            let just_opened = is_open && !state.was_open;
            state.was_open = is_open;

            // Refresh at 1 s when popover is open, 2 s when closed.
            let interval = if is_open {
                POLL_INTERVAL_ACTIVE
            } else {
                POLL_INTERVAL_IDLE
            };

            if just_opened || state.last_poll.elapsed() >= interval {
                state.last_poll = Instant::now();
                if let Ok(snap) = state.engine.poll() {
                    state.refresh_ui(&snap, is_open);
                    state.last_snap = Some(snap);
                } else if just_opened && let Some(snap) = &state.last_snap {
                    state.refresh_ui(snap, true);
                }
            }
            true
        },
    );

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
