//! Unified Engineering / Developer Design System for RustyClean.
//!
//! Strict deep-carbon & Royal Blue palette (`#0B0E14` canvas, `#11161F` surface, `#181F2C`
//! elevated header/hover, `#232D3F` 1 px hairline borders, `#2563EB` fixed global accent),
//! tight 4–6 px corner radii, and monospace numeric/path typography.

use iced::widget::{button, container, text_input};
use iced::{Background, Border, Color, Font, Shadow, Theme};

/// Crisp monospace font (macOS `SF Mono` / `Menlo`) for sizes, counts, rule IDs, timestamps,
/// percentages, and file paths so columns align cleanly.
pub const FONT_MONO: Font = Font::MONOSPACE;

/// Clean system sans-serif (`SF Pro` on macOS) for headings and prose labels.
#[allow(dead_code)]
pub const FONT_UI: Font = Font::DEFAULT;

/// Standard inner padding for `column![]` widgets placed inside `scrollable(...)`
/// so right-aligned buttons, badges, and sizes never crowd the vertical scrollbar.
pub const SCROLL_CONTENT_PAD: iced::Padding = iced::Padding {
    top: 0.0,
    right: 14.0,
    bottom: 4.0,
    left: 0.0,
};

/// App-wide unified dark engineering palette (WCAG AAA ≥ 7:1 text contrast on surfaces).
pub mod palette {
    use iced::Color;

    /// Deep carbon background (`#0B0E14`).
    pub const BG: Color = Color::from_rgb(
        0x0B as f32 / 255.0,
        0x0E as f32 / 255.0,
        0x14 as f32 / 255.0,
    );
    /// Sidebar background (`#0E121A`).
    pub const SIDEBAR: Color = Color::from_rgb(
        0x0E as f32 / 255.0,
        0x12 as f32 / 255.0,
        0x1A as f32 / 255.0,
    );
    /// Primary panel / surface (`#11161F`).
    pub const SURFACE: Color = Color::from_rgb(
        0x11 as f32 / 255.0,
        0x16 as f32 / 255.0,
        0x1F as f32 / 255.0,
    );
    /// Elevated / hover / header surface (`#181F2C`).
    pub const SURFACE_ALT: Color = Color::from_rgb(
        0x18 as f32 / 255.0,
        0x1F as f32 / 255.0,
        0x2C as f32 / 255.0,
    );
    /// Crisp 1 px hairline grid border (`#232D3F`).
    pub const BORDER: Color = Color::from_rgb(
        0x23 as f32 / 255.0,
        0x2D as f32 / 255.0,
        0x3F as f32 / 255.0,
    );

    /// Primary text (`#F1F5F9`).
    pub const TEXT_PRIMARY: Color = Color::from_rgb(
        0xF1 as f32 / 255.0,
        0xF5 as f32 / 255.0,
        0xF9 as f32 / 255.0,
    );
    /// Secondary text (`#94A3B8`).
    pub const TEXT_SECONDARY: Color = Color::from_rgb(
        0x94 as f32 / 255.0,
        0xA3 as f32 / 255.0,
        0xB8 as f32 / 255.0,
    );
    /// Muted label / chip text (`#64748B`, upgraded to `#94A3B8` where body readability needs ≥ 7:1).
    pub const TEXT_MUTED: Color = Color::from_rgb(
        0x94 as f32 / 255.0,
        0xA3 as f32 / 255.0,
        0xB8 as f32 / 255.0,
    );
    /// Subtle structural muted text (`#64748B`).
    pub const TEXT_DIM: Color = Color::from_rgb(
        0x64 as f32 / 255.0,
        0x74 as f32 / 255.0,
        0x8B as f32 / 255.0,
    );

    /// Fixed global primary accent: Royal Blue (`#2563EB`).
    pub const ACCENT: Color = Color::from_rgb(
        0x25 as f32 / 255.0,
        0x63 as f32 / 255.0,
        0xEB as f32 / 255.0,
    );
    /// Primary accent hover (`#3B82F6`).
    pub const ACCENT_HOVER: Color = Color::from_rgb(
        0x3B as f32 / 255.0,
        0x82 as f32 / 255.0,
        0xF6 as f32 / 255.0,
    );
    /// Unified module accents (all pinned to Royal Blue `#2563EB` for strict consistency).
    pub const ACCENT_SMART: Color = ACCENT;
    pub const ACCENT_CLEANUP: Color = ACCENT;

    /// Semantic Safe (`#10B981`).
    pub const RISK_SAFE: Color = Color::from_rgb(
        0x10 as f32 / 255.0,
        0xB9 as f32 / 255.0,
        0x81 as f32 / 255.0,
    );
    /// Semantic Review / Warning (`#F59E0B`).
    pub const RISK_REVIEW: Color = Color::from_rgb(
        0xF5 as f32 / 255.0,
        0x9E as f32 / 255.0,
        0x0B as f32 / 255.0,
    );
    /// Semantic Danger / High (`#EF4444`).
    pub const RISK_HIGH: Color = Color::from_rgb(
        0xEF as f32 / 255.0,
        0x44 as f32 / 255.0,
        0x44 as f32 / 255.0,
    );

    /// Warning banner surface tint.
    pub const BANNER_WARN_BG: Color = Color::from_rgb(
        0x1F as f32 / 255.0,
        0x1A as f32 / 255.0,
        0x0E as f32 / 255.0,
    );
}

/// Constructs the custom dark engineering Iced [`Theme`].
pub fn rustyclean_theme() -> Theme {
    Theme::custom(
        "RustyClean Engineering Dark".to_string(),
        iced::theme::Palette {
            background: palette::BG,
            text: palette::TEXT_PRIMARY,
            primary: palette::ACCENT,
            success: palette::RISK_SAFE,
            warning: palette::RISK_REVIEW,
            danger: palette::RISK_HIGH,
        },
    )
}

pub fn sidebar_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SIDEBAR)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 0.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SURFACE)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 5.0.into(),
        },
        shadow: Shadow::default(),
        ..container::Style::default()
    }
}

pub fn elevated_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SURFACE_ALT)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn banner_warn_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::BANNER_WARN_BG)),
        border: Border {
            color: palette::RISK_REVIEW,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn modal_card_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SURFACE_ALT)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 6.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn toast_style(is_error: bool) -> impl Fn(&Theme) -> container::Style {
    let border_color = if is_error {
        palette::RISK_HIGH
    } else {
        palette::RISK_SAFE
    };
    move |_theme| container::Style {
        background: Some(Background::Color(palette::SURFACE_ALT)),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..container::Style::default()
    }
}

pub fn badge_style(color: Color) -> impl Fn(&Theme) -> container::Style {
    move |_theme| container::Style {
        background: Some(Background::Color(Color { a: 0.14, ..color })),
        border: Border {
            color: Color { a: 0.55, ..color },
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(color),
        ..container::Style::default()
    }
}

pub fn mono_chip_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SURFACE_ALT)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(palette::TEXT_SECONDARY),
        ..container::Style::default()
    }
}

pub fn tooltip_style(_theme: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(palette::SURFACE_ALT)),
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 4.0.into(),
        },
        text_color: Some(palette::TEXT_PRIMARY),
        ..container::Style::default()
    }
}

pub fn nav_button_style(
    active: bool,
    _accent: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    const HOVER_BG: Color = Color::from_rgb(
        0x14 as f32 / 255.0,
        0x1B as f32 / 255.0,
        0x26 as f32 / 255.0,
    );
    move |_theme, status| {
        let bg = if active {
            Color {
                a: 0.14,
                ..palette::ACCENT
            }
        } else if matches!(status, button::Status::Hovered) {
            HOVER_BG
        } else {
            Color::TRANSPARENT
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: if active {
                palette::TEXT_PRIMARY
            } else {
                palette::TEXT_SECONDARY
            },
            border: Border {
                color: if active {
                    Color {
                        a: 0.35,
                        ..palette::ACCENT
                    }
                } else {
                    Color::TRANSPARENT
                },
                width: if active { 1.0 } else { 0.0 },
                radius: 4.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn primary_button_style(accent: Color) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if matches!(status, button::Status::Disabled) {
            return button::Style {
                background: Some(Background::Color(palette::SURFACE_ALT)),
                text_color: palette::TEXT_DIM,
                border: Border {
                    color: palette::BORDER,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            };
        }
        let is_royal = accent == palette::ACCENT;
        let bg = match status {
            button::Status::Hovered if is_royal => palette::ACCENT_HOVER,
            button::Status::Hovered => Color { a: 0.88, ..accent },
            button::Status::Pressed => Color { a: 0.78, ..accent },
            _ => accent,
        };
        let text_color = if is_royal {
            palette::TEXT_PRIMARY
        } else {
            palette::BG
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color,
            border: Border {
                color: bg,
                width: 1.0,
                radius: 5.0.into(),
            },
            ..button::Style::default()
        }
    }
}

pub fn secondary_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    if matches!(status, button::Status::Disabled) {
        return button::Style {
            background: Some(Background::Color(palette::SURFACE_ALT)),
            text_color: palette::TEXT_DIM,
            border: Border {
                color: palette::BORDER,
                width: 1.0,
                radius: 5.0.into(),
            },
            ..button::Style::default()
        };
    }
    let bg = match status {
        button::Status::Hovered => palette::SURFACE_ALT,
        button::Status::Pressed => palette::BORDER,
        _ => palette::SURFACE,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: palette::TEXT_PRIMARY,
        border: Border {
            color: palette::BORDER,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..button::Style::default()
    }
}

/// High-contrast tab toggle button style (active: Royal Blue `#2563EB` + `#F1F5F9` text;
/// inactive: `#181F2C` surface + `#F1F5F9` text + `#232D3F` hairline border).
pub fn tab_button_style(
    active: bool,
    _accent: Color,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_theme, status| {
        if matches!(status, button::Status::Disabled) {
            return button::Style {
                background: Some(Background::Color(palette::SURFACE_ALT)),
                text_color: palette::TEXT_DIM,
                border: Border {
                    color: palette::BORDER,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            };
        }
        if active {
            let bg = match status {
                button::Status::Hovered => palette::ACCENT_HOVER,
                button::Status::Pressed => Color {
                    a: 0.80,
                    ..palette::ACCENT
                },
                _ => palette::ACCENT,
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color: palette::TEXT_PRIMARY,
                border: Border {
                    color: bg,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            }
        } else {
            let bg = match status {
                button::Status::Hovered => palette::BORDER,
                button::Status::Pressed => palette::SURFACE,
                _ => palette::SURFACE_ALT,
            };
            button::Style {
                background: Some(Background::Color(bg)),
                text_color: palette::TEXT_PRIMARY,
                border: Border {
                    color: palette::BORDER,
                    width: 1.0,
                    radius: 5.0.into(),
                },
                ..button::Style::default()
            }
        }
    }
}

pub fn ghost_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    let bg = match status {
        button::Status::Hovered => palette::SURFACE_ALT,
        button::Status::Pressed => palette::BORDER,
        _ => Color::TRANSPARENT,
    };
    let text_color = if matches!(status, button::Status::Disabled) {
        palette::TEXT_DIM
    } else {
        palette::TEXT_PRIMARY
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 4.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn danger_button_style(_theme: &Theme, status: button::Status) -> button::Style {
    if matches!(status, button::Status::Disabled) {
        return button::Style {
            background: Some(Background::Color(palette::SURFACE_ALT)),
            text_color: palette::TEXT_DIM,
            border: Border {
                color: palette::BORDER,
                width: 1.0,
                radius: 5.0.into(),
            },
            ..button::Style::default()
        };
    }
    let bg = match status {
        button::Status::Hovered => Color {
            a: 0.88,
            ..palette::RISK_HIGH
        },
        button::Status::Pressed => Color {
            a: 0.76,
            ..palette::RISK_HIGH
        },
        _ => palette::RISK_HIGH,
    };
    button::Style {
        background: Some(Background::Color(bg)),
        text_color: palette::TEXT_PRIMARY,
        border: Border {
            color: palette::RISK_HIGH,
            width: 1.0,
            radius: 5.0.into(),
        },
        ..button::Style::default()
    }
}

pub fn search_input_style(_theme: &Theme, status: text_input::Status) -> text_input::Style {
    let border_color = match status {
        text_input::Status::Focused { .. } => palette::ACCENT,
        text_input::Status::Hovered => palette::TEXT_DIM,
        _ => palette::BORDER,
    };
    text_input::Style {
        background: Background::Color(palette::BG),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 5.0.into(),
        },
        icon: palette::TEXT_SECONDARY,
        placeholder: palette::TEXT_DIM,
        value: palette::TEXT_PRIMARY,
        selection: Color {
            a: 0.35,
            ..palette::ACCENT
        },
    }
}
