//! Reusable UI widgets: segmented engineering `HeroRing` with inner monospace readout,
//! risk/confidence badges, and 1 px hairline dividers.

use std::f32::consts::TAU;
use std::path::Path;

use cleaner_core::model::{Confidence, Risk};
use iced::alignment::{Horizontal, Vertical};
use iced::widget::canvas::{self, Geometry, Path as CanvasPath, Stroke, Text};
use iced::widget::{container, text, tooltip};
use iced::{Color, Element, Length, Point, Radians, Rectangle, Renderer, Theme};

use crate::theme::{FONT_MONO, badge_style, card_style, palette, tooltip_style};

/// Cubic ease-out curve mapping linear progress `t ∈ [0, 1]` to smooth deceleration.
pub fn ease_out_cubic(t: f32) -> f32 {
    let u = 1.0 - t.clamp(0.0, 1.0);
    1.0 - u * u * u
}

/// Formats `path` compactly: replaces `$HOME` / `%USERPROFILE%` (or `/Users/<user>/`) with `~/`
/// and applies clean middle truncation when longer than `max_chars`.
pub fn format_compact_path(path: &Path, max_chars: usize) -> String {
    let raw = path.display().to_string();
    let home_env = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    let sep = if cfg!(target_os = "windows") {
        '\\'
    } else {
        '/'
    };
    let display = if let Some(home) = home_env
        && let Ok(rel) = path.strip_prefix(Path::new(&home))
    {
        if rel.as_os_str().is_empty() {
            "~".to_string()
        } else {
            format!("~{sep}{}", rel.display())
        }
    } else if let Some(rest) = raw.strip_prefix("/Users/") {
        if let Some((_, tail)) = rest.split_once('/') {
            format!("~/{tail}")
        } else {
            "~".to_string()
        }
    } else {
        raw
    };

    let chars: Vec<char> = display.chars().collect();
    if chars.len() <= max_chars || max_chars < 14 {
        return display;
    }

    let head_len = (max_chars - 1) * 42 / 100;
    let tail_len = (max_chars - 1) - head_len;
    let head: String = chars[..head_len].iter().collect();
    let tail: String = chars[chars.len() - tail_len..].iter().collect();
    format!("{head}…{tail}")
}

/// Wraps a widget in a styled dark engineering tooltip displaying the exact full path on hover.
pub fn path_tooltip<'a, Message: 'a>(
    content: impl Into<Element<'a, Message>>,
    full_path: &Path,
) -> Element<'a, Message> {
    let tip = container(
        text(full_path.display().to_string())
            .size(11)
            .font(FONT_MONO)
            .color(palette::TEXT_PRIMARY),
    )
    .padding([5, 8])
    .style(tooltip_style);
    tooltip(content, tip, tooltip::Position::FollowCursor)
        .gap(8)
        .into()
}

/// Animated completion badge ring: snaps to 100% `#10B981` with a smooth checkmark draw-in.
#[derive(Debug, Clone, Copy)]
pub struct CompletionRing {
    /// Normalized animation progress `0.0..=1.0` (eased).
    pub progress: f32,
}

impl<Message> canvas::Program<Message> for CompletionRing {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let radius = (bounds.width.min(bounds.height) / 2.0) - 8.0;
        let t = self.progress.clamp(0.0, 1.0);

        // Subtle emerald halo.
        let halo = CanvasPath::circle(center, radius + 3.0);
        frame.stroke(
            &halo,
            Stroke::default()
                .with_color(Color {
                    a: 0.14 * t,
                    ..palette::RISK_SAFE
                })
                .with_width(6.0),
        );

        // Animated 100% sweep ring.
        let mut ring = canvas::path::Builder::new();
        ring.arc(canvas::path::Arc {
            center,
            radius,
            start_angle: Radians(-TAU * 0.25),
            end_angle: Radians(-TAU * 0.25 + TAU * t.max(0.02)),
        });
        frame.stroke(
            &ring.build(),
            Stroke::default()
                .with_color(palette::RISK_SAFE)
                .with_width(3.0),
        );

        // Checkmark draw-in after ring reaches 35%.
        if t > 0.35 {
            let ct = ((t - 0.35) / 0.65).clamp(0.0, 1.0);
            let p0 = Point::new(center.x - radius * 0.34, center.y + radius * 0.02);
            let p1 = Point::new(center.x - radius * 0.08, center.y + radius * 0.28);
            let p2 = Point::new(center.x + radius * 0.38, center.y - radius * 0.24);

            let mut ck = canvas::path::Builder::new();
            ck.move_to(p0);
            if ct <= 0.45 {
                let s = ct / 0.45;
                ck.line_to(Point::new(
                    p0.x + (p1.x - p0.x) * s,
                    p0.y + (p1.y - p0.y) * s,
                ));
            } else {
                let s = (ct - 0.45) / 0.55;
                ck.line_to(p1);
                ck.line_to(Point::new(
                    p1.x + (p2.x - p1.x) * s,
                    p1.y + (p2.y - p1.y) * s,
                ));
            }
            frame.stroke(
                &ck.build(),
                Stroke::default()
                    .with_color(palette::RISK_SAFE)
                    .with_width(3.2),
            );
        }

        vec![frame.into_geometry()]
    }
}

/// Animated circular engineering ring rendered behind the hero Scan / Cancel button.
///
/// Features 36 crisp segmented ticks, subtle `#2563EB` outer glow while scanning, and
/// a centered monospace live readout (`primary_label` + `secondary_label`).
#[derive(Debug, Clone)]
pub struct HeroRing {
    pub active: bool,
    pub phase: f32,
    pub accent: Color,
    pub primary_label: String,
    pub secondary_label: String,
}

impl<Message> canvas::Program<Message> for HeroRing {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: iced::mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = canvas::Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let radius = (bounds.width.min(bounds.height) / 2.0) - 14.0;

        // Subtle outer halo glow while actively scanning.
        if self.active {
            let halo = CanvasPath::circle(center, radius + 6.0);
            frame.stroke(
                &halo,
                Stroke::default()
                    .with_color(Color {
                        a: 0.14,
                        ..self.accent
                    })
                    .with_width(8.0),
            );
        }

        // 36 segmented engineering ticks around the perimeter.
        let tick_count = 36usize;
        let sweep_start = self.phase % TAU;
        let sweep_len = TAU * 0.36;
        for i in 0..tick_count {
            let angle = (i as f32 / tick_count as f32) * TAU;
            let rel = (angle - sweep_start).rem_euclid(TAU);
            let in_sweep = self.active && rel <= sweep_len;
            let tick_color = if in_sweep {
                let frac = 1.0 - (rel / sweep_len);
                Color {
                    a: 0.35 + 0.65 * frac,
                    ..palette::ACCENT_HOVER
                }
            } else if i.is_multiple_of(3) {
                palette::BORDER
            } else {
                Color {
                    a: 0.5,
                    ..palette::BORDER
                }
            };
            let inner_r = if i.is_multiple_of(3) {
                radius - 9.0
            } else {
                radius - 5.0
            };
            let p1 = Point::new(
                center.x + inner_r * angle.cos(),
                center.y + inner_r * angle.sin(),
            );
            let p2 = Point::new(
                center.x + radius * angle.cos(),
                center.y + radius * angle.sin(),
            );
            frame.stroke(
                &CanvasPath::line(p1, p2),
                Stroke::default()
                    .with_color(tick_color)
                    .with_width(if i.is_multiple_of(3) { 2.0 } else { 1.2 }),
            );
        }

        // Crisp inner hairline track.
        let inner_track = CanvasPath::circle(center, radius - 14.0);
        frame.stroke(
            &inner_track,
            Stroke::default()
                .with_color(palette::BORDER)
                .with_width(1.5),
        );

        // Active sweep arc.
        let mut builder = canvas::path::Builder::new();
        let (start, sweep) = if self.active {
            (sweep_start, sweep_len)
        } else {
            (0.0, TAU)
        };
        builder.arc(canvas::path::Arc {
            center,
            radius: radius - 14.0,
            start_angle: Radians(start),
            end_angle: Radians(start + sweep),
        });
        let arc_color = if self.active {
            self.accent
        } else {
            Color {
                a: 0.35,
                ..self.accent
            }
        };
        frame.stroke(
            &builder.build(),
            Stroke::default()
                .with_color(arc_color)
                .with_width(if self.active { 3.5 } else { 2.0 }),
        );

        // Centered monospace readout.
        frame.fill_text(Text {
            content: self.primary_label.clone(),
            position: Point::new(center.x, center.y - 8.0),
            color: palette::TEXT_PRIMARY,
            size: 18.0.into(),
            font: FONT_MONO,
            align_x: Horizontal::Center.into(),
            align_y: Vertical::Center,
            ..Text::default()
        });
        frame.fill_text(Text {
            content: self.secondary_label.clone(),
            position: Point::new(center.x, center.y + 14.0),
            color: palette::TEXT_SECONDARY,
            size: 11.0.into(),
            font: FONT_MONO,
            align_x: Horizontal::Center.into(),
            align_y: Vertical::Center,
            ..Text::default()
        });

        vec![frame.into_geometry()]
    }
}

/// Renders a Risk badge with icon + text (never color alone).
pub fn risk_badge<'a, Message: 'a>(risk: Risk, report_only: bool) -> Element<'a, Message> {
    if report_only {
        return container(text("i Report-Only").size(11).font(FONT_MONO))
            .padding([2, 7])
            .style(badge_style(palette::TEXT_SECONDARY))
            .into();
    }
    let (label, color) = match risk {
        Risk::Safe => ("✓ Safe", palette::RISK_SAFE),
        Risk::Review => ("! Review", palette::RISK_REVIEW),
        Risk::High => ("▲ High", palette::RISK_HIGH),
    };
    container(text(label).size(11).font(FONT_MONO))
        .padding([2, 7])
        .style(badge_style(color))
        .into()
}

/// Renders a Confidence badge with icon + text.
pub fn confidence_badge<'a, Message: 'a>(confidence: Confidence) -> Element<'a, Message> {
    let (label, color) = match confidence {
        Confidence::High => ("● High", palette::ACCENT_HOVER),
        Confidence::Medium => ("◐ Med", palette::RISK_REVIEW),
        Confidence::Low => ("○ Low", palette::TEXT_SECONDARY),
    };
    container(text(label).size(11).font(FONT_MONO))
        .padding([2, 7])
        .style(badge_style(color))
        .into()
}

/// 1 px hairline horizontal divider.
pub fn divider<'a, Message: 'a>() -> Element<'a, Message> {
    container(text(""))
        .width(Length::Fill)
        .height(1)
        .style(|_theme| container::Style {
            background: Some(iced::Background::Color(palette::BORDER)),
            ..container::Style::default()
        })
        .into()
}

/// Heuristic for classifying a status string as an error when a view stores a single `Option<String>`.
pub fn looks_like_error(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    lower.starts_with("error")
        || lower.contains("failed")
        || lower.contains("not supported")
        || lower.contains("access denied")
        || lower.contains("not installed")
}

/// Unified status/error banner matching Space Lens's red/blue surface treatment.
pub fn status_banner<'a, Message: 'a>(msg: &'a str, is_error: bool) -> Element<'a, Message> {
    let color = if is_error {
        palette::RISK_HIGH
    } else {
        palette::ACCENT_SMART
    };
    let box_el = container(text(msg).size(12).color(color))
        .padding([8, 12])
        .width(Length::Fill);
    if is_error {
        box_el
            .style(|_theme| container::Style {
                background: Some(iced::Background::Color(Color {
                    a: 0.14,
                    ..palette::RISK_HIGH
                })),
                border: iced::Border {
                    color: palette::RISK_HIGH,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..container::Style::default()
            })
            .into()
    } else {
        box_el.style(card_style).into()
    }
}
