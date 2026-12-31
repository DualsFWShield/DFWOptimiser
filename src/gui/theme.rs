//! Palette Obsidian Dark & Crisp Light et fonctions de style `iced` 0.14.
//!
//! L'accent passe automatiquement du cyan (`#38BDF8` / `#0284C7`) à l'émeraude
//! (`#22C55E` / `#16A34A`) lorsque le Mode Jeu est actif.

use iced::border::Radius;
use iced::theme::Palette as IcedPalette;
use iced::widget::{button, container, progress_bar, scrollable, svg, text_input, toggler};
use iced::{Background, Border, Color, Shadow, Theme};

#[derive(Debug, Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color,
    pub bg_elevated: Color,
    pub surface: Color,
    pub surface_alt: Color,
    pub surface_hover: Color,
    pub border: Color,
    pub border_strong: Color,
    pub text: Color,
    pub text_dim: Color,
    pub text_faint: Color,
    pub accent: Color,
    pub accent_soft: Color,
    pub accent_border: Color,
    pub on_accent: Color,
    pub success: Color,
    pub success_soft: Color,
    pub success_border: Color,
    pub warning: Color,
    pub warning_soft: Color,
    pub warning_border: Color,
    pub danger: Color,
    pub danger_soft: Color,
    pub danger_border: Color,
    pub protect: Color,
    pub protect_soft: Color,
    pub protect_border: Color,
    pub clean: Color,
    pub clean_soft: Color,
    pub clean_border: Color,
    pub analyze: Color,
    pub analyze_soft: Color,
    pub analyze_border: Color,
    pub restore: Color,
    pub restore_soft: Color,
    pub restore_border: Color,
    pub switch_track: Color,
    pub switch_knob: Color,
}

const fn hex(rgb: u32) -> Color {
    Color::from_rgb(
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
    )
}

const fn rgba(rgb: u32, a: f32) -> Color {
    Color::from_rgba(
        ((rgb >> 16) & 0xFF) as f32 / 255.0,
        ((rgb >> 8) & 0xFF) as f32 / 255.0,
        (rgb & 0xFF) as f32 / 255.0,
        a,
    )
}

impl Palette {
    pub fn from_mode(dark: bool, game_active: bool) -> Self {
        if dark {
            let (accent, accent_soft, accent_border, on_accent) = if game_active {
                (
                    hex(0x22C55E),
                    rgba(0x22C55E, 0.14),
                    rgba(0x22C55E, 0.42),
                    hex(0x041309),
                )
            } else {
                (
                    hex(0x38BDF8),
                    rgba(0x38BDF8, 0.14),
                    rgba(0x38BDF8, 0.38),
                    hex(0x041019),
                )
            };
            Self {
                dark: true,
                bg: hex(0x090C12),
                bg_elevated: hex(0x0F141E),
                surface: hex(0x121824),
                surface_alt: hex(0x171F2E),
                surface_hover: hex(0x1E283B),
                border: rgba(0x94A3B8, 0.14),
                border_strong: rgba(0x94A3B8, 0.24),
                text: hex(0xF1F5F9),
                text_dim: hex(0x9AA7BA),
                text_faint: hex(0x6C7B93),
                accent,
                accent_soft,
                accent_border,
                on_accent,
                success: hex(0x22C55E),
                success_soft: rgba(0x22C55E, 0.14),
                success_border: rgba(0x22C55E, 0.38),
                warning: hex(0xF59E0B),
                warning_soft: rgba(0xF59E0B, 0.14),
                warning_border: rgba(0xF59E0B, 0.38),
                danger: hex(0xEF4444),
                danger_soft: rgba(0xEF4444, 0.14),
                danger_border: rgba(0xEF4444, 0.38),
                protect: hex(0x3B82F6),
                protect_soft: rgba(0x3B82F6, 0.14),
                protect_border: rgba(0x3B82F6, 0.42),
                clean: hex(0xF59E0B),
                clean_soft: rgba(0xF59E0B, 0.14),
                clean_border: rgba(0xF59E0B, 0.42),
                analyze: hex(0xA855F7),
                analyze_soft: rgba(0xA855F7, 0.14),
                analyze_border: rgba(0xA855F7, 0.42),
                restore: hex(0x06B6D4),
                restore_soft: rgba(0x06B6D4, 0.14),
                restore_border: rgba(0x06B6D4, 0.42),
                switch_track: hex(0x263246),
                switch_knob: hex(0xF8FAFC),
            }
        } else {
            let (accent, accent_soft, accent_border) = if game_active {
                (hex(0x047857), rgba(0x047857, 0.14), rgba(0x047857, 0.44))
            } else {
                (hex(0x0369A1), rgba(0x0369A1, 0.13), rgba(0x0369A1, 0.42))
            };
            Self {
                dark: false,
                bg: hex(0xD8E1EC),
                bg_elevated: hex(0xCCD7E5),
                surface: hex(0xE6ECF4),
                surface_alt: hex(0xDCE4EF),
                surface_hover: hex(0xCFD9E8),
                border: rgba(0x0F172A, 0.16),
                border_strong: rgba(0x0F172A, 0.28),
                text: hex(0x0C1420),
                text_dim: hex(0x2F4056),
                text_faint: hex(0x4A5E78),
                accent,
                accent_soft,
                accent_border,
                on_accent: Color::WHITE,
                success: hex(0x047857),
                success_soft: rgba(0x047857, 0.14),
                success_border: rgba(0x047857, 0.42),
                warning: hex(0xB45309),
                warning_soft: rgba(0xB45309, 0.14),
                warning_border: rgba(0xB45309, 0.44),
                danger: hex(0xB91C1C),
                danger_soft: rgba(0xB91C1C, 0.12),
                danger_border: rgba(0xB91C1C, 0.42),
                protect: hex(0x1D4ED8),
                protect_soft: rgba(0x1D4ED8, 0.12),
                protect_border: rgba(0x1D4ED8, 0.42),
                clean: hex(0xB45309),
                clean_soft: rgba(0xB45309, 0.13),
                clean_border: rgba(0xB45309, 0.44),
                analyze: hex(0x6D28D9),
                analyze_soft: rgba(0x6D28D9, 0.12),
                analyze_border: rgba(0x6D28D9, 0.42),
                restore: hex(0x0E7490),
                restore_soft: rgba(0x0E7490, 0.13),
                restore_border: rgba(0x0E7490, 0.42),
                switch_track: hex(0x9FB0C6),
                switch_knob: hex(0xF8FAFC),
            }
        }
    }

    pub fn to_iced_theme(self) -> Theme {
        Theme::custom(
            if self.dark {
                "DFWOptimizer Dark".to_string()
            } else {
                "DFWOptimizer Light".to_string()
            },
            IcedPalette {
                background: self.bg,
                text: self.text,
                primary: self.accent,
                success: self.success,
                warning: self.warning,
                danger: self.danger,
            },
        )
    }

    pub fn shade(c: Color, factor: f32) -> Color {
        Color::from_rgba(
            (c.r * factor).clamp(0.0, 1.0),
            (c.g * factor).clamp(0.0, 1.0),
            (c.b * factor).clamp(0.0, 1.0),
            c.a,
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Neutral,
    Accent,
    Success,
    Warning,
    Danger,
    Protect,
    Analyze,
    Restore,
}

impl Tone {
    pub fn colors(self, p: Palette) -> (Color, Color, Color) {
        match self {
            Tone::Neutral => (p.surface_hover, p.border, p.text_dim),
            Tone::Accent => (p.accent_soft, p.accent_border, p.accent),
            Tone::Success => (p.success_soft, p.success_border, p.success),
            Tone::Warning => (p.warning_soft, p.warning_border, p.warning),
            Tone::Danger => (p.danger_soft, p.danger_border, p.danger),
            Tone::Protect => (p.protect_soft, p.protect_border, p.protect),
            Tone::Analyze => (p.analyze_soft, p.analyze_border, p.analyze),
            Tone::Restore => (p.restore_soft, p.restore_border, p.restore),
        }
    }
}

// -------- Containers --------

pub fn app_bg(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg)),
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn sidebar(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_elevated)),
        border: Border {
            color: p.border,
            width: 0.0,
            radius: 0.0.into(),
        },
        ..Default::default()
    }
}

pub fn elevated_bar(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg_elevated)),
        ..Default::default()
    }
}

pub fn hairline(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.border)),
        ..Default::default()
    }
}

pub fn card(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 14.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn hero_card(p: Palette, active: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: if active { p.success_border } else { p.border },
            width: 1.0,
            radius: 16.0.into(),
        },
        shadow: Shadow::default(),
        ..Default::default()
    }
}

pub fn stat_card(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn segmented_wrap(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface_alt)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 8.0.into(),
        },
        ..Default::default()
    }
}

pub fn list_row(p: Palette, selected: bool, warn: bool) -> container::Style {
    let border_color = if warn {
        p.warning_border
    } else if selected {
        p.accent_border
    } else {
        p.border
    };
    container::Style {
        background: Some(Background::Color(p.surface_alt)),
        border: Border {
            color: border_color,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn badge(p: Palette, tone: Tone) -> container::Style {
    let (bg, border, fg) = tone.colors(p);
    container::Style {
        background: Some(Background::Color(bg)),
        border: Border {
            color: border,
            width: 1.0,
            radius: Radius::new(999.0),
        },
        text_color: Some(fg),
        ..Default::default()
    }
}

pub fn alert(p: Palette, tone: Tone) -> container::Style {
    let (bg, border, fg) = tone.colors(p);
    container::Style {
        background: Some(Background::Color(if tone == Tone::Neutral {
            p.surface_alt
        } else {
            bg
        })),
        border: Border {
            color: border,
            width: 1.0,
            radius: 10.0.into(),
        },
        text_color: Some(if tone == Tone::Neutral { p.text_dim } else { fg }),
        ..Default::default()
    }
}

pub fn empty_box(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface_alt)),
        border: Border {
            color: p.border_strong,
            width: 1.0,
            radius: 10.0.into(),
        },
        text_color: Some(p.text_dim),
        ..Default::default()
    }
}

pub fn log_body(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 10.0.into(),
        },
        ..Default::default()
    }
}

pub fn toast(p: Palette, tone: Tone) -> container::Style {
    let (_, border, _) = tone.colors(p);
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: if tone == Tone::Neutral {
                p.accent_border
            } else {
                border
            },
            width: 1.0,
            radius: 12.0.into(),
        },
        shadow: Shadow::default(),
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn avatar_box(rgb: [u8; 3]) -> container::Style {
    container::Style {
        background: Some(Background::Color(Color::from_rgb8(rgb[0], rgb[1], rgb[2]))),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 7.0.into(),
        },
        text_color: Some(Color::WHITE),
        ..Default::default()
    }
}

pub fn check_box_visual(p: Palette, checked: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(if checked {
            p.accent
        } else {
            p.bg_elevated
        })),
        border: Border {
            color: if checked { p.accent } else { p.border_strong },
            width: 1.0,
            radius: 5.0.into(),
        },
        text_color: Some(p.on_accent),
        ..Default::default()
    }
}

pub fn dot_box(color: Color) -> container::Style {
    container::Style {
        background: Some(Background::Color(color)),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        ..Default::default()
    }
}

pub fn game_pill(p: Palette, detected: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(if detected {
            p.success_soft
        } else {
            p.surface_alt
        })),
        border: Border {
            color: if detected { p.success_border } else { p.border },
            width: 1.0,
            radius: 8.0.into(),
        },
        text_color: Some(if detected { p.success } else { p.text_dim }),
        ..Default::default()
    }
}

pub fn tooltip_box(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(if p.dark {
            p.surface_hover
        } else {
            p.surface
        })),
        border: Border {
            color: p.border_strong,
            width: 1.0,
            radius: 8.0.into(),
        },
        shadow: Shadow::default(),
        text_color: Some(p.text),
        ..Default::default()
    }
}

// -------- Buttons --------

fn base_btn(bg: Option<Color>, text_color: Color, border_color: Color, radius: f32) -> button::Style {
    button::Style {
        background: bg.map(Background::Color),
        text_color,
        border: Border {
            color: border_color,
            width: if border_color.a > 0.0 { 1.0 } else { 0.0 },
            radius: radius.into(),
        },
        shadow: Shadow::default(),
        snap: true,
    }
}

pub fn btn_secondary(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.surface_hover), p.text, p.border_strong, 8.0),
        button::Status::Pressed => base_btn(Some(p.surface), p.text, p.border_strong, 8.0),
        button::Status::Disabled => base_btn(
            Some(p.surface_alt),
            Color { a: 0.45, ..p.text },
            p.border,
            8.0,
        ),
        button::Status::Active => base_btn(Some(p.surface_alt), p.text, p.border, 8.0),
    }
}

pub fn btn_outline(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.surface_alt), p.text, p.border_strong, 8.0),
        button::Status::Pressed => base_btn(Some(p.surface_hover), p.text, p.border_strong, 8.0),
        button::Status::Disabled => base_btn(None, Color { a: 0.45, ..p.text }, p.border, 8.0),
        button::Status::Active => base_btn(None, p.text, p.border_strong, 8.0),
    }
}

pub fn btn_ghost(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.surface_alt), p.text, Color::TRANSPARENT, 8.0),
        button::Status::Pressed => base_btn(Some(p.surface_hover), p.text, Color::TRANSPARENT, 8.0),
        button::Status::Disabled => base_btn(None, p.text_faint, Color::TRANSPARENT, 8.0),
        button::Status::Active => base_btn(None, p.text_dim, Color::TRANSPARENT, 8.0),
    }
}

pub fn btn_icon_danger(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.danger_soft), p.danger, Color::TRANSPARENT, 7.0),
        button::Status::Pressed => base_btn(Some(p.danger), Color::WHITE, Color::TRANSPARENT, 7.0),
        _ => base_btn(None, p.text_dim, Color::TRANSPARENT, 7.0),
    }
}

pub fn btn_semantic_solid(
    bg: Color,
    fg: Color,
    radius: f32,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(Palette::shade(bg, 1.08)), fg, bg, radius),
        button::Status::Pressed => base_btn(Some(Palette::shade(bg, 0.90)), fg, bg, radius),
        button::Status::Disabled => base_btn(
            Some(Color { a: 0.45, ..bg }),
            Color { a: 0.65, ..fg },
            Color::TRANSPARENT,
            radius,
        ),
        button::Status::Active => base_btn(Some(bg), fg, bg, radius),
    }
}

pub fn btn_semantic_soft(
    bg_soft: Color,
    fg: Color,
    border: Color,
    solid_hover: Color,
    on_solid_hover: Color,
    radius: f32,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(solid_hover), on_solid_hover, solid_hover, radius),
        button::Status::Pressed => base_btn(
            Some(Palette::shade(solid_hover, 0.88)),
            on_solid_hover,
            solid_hover,
            radius,
        ),
        button::Status::Disabled => base_btn(
            Some(Color { a: 0.5, ..bg_soft }),
            Color { a: 0.45, ..fg },
            Color { a: 0.5, ..border },
            radius,
        ),
        button::Status::Active => base_btn(Some(bg_soft), fg, border, radius),
    }
}

pub fn btn_pill(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        if active {
            let bg = match status {
                button::Status::Hovered => Palette::shade(p.accent, 1.08),
                _ => p.accent,
            };
            base_btn(Some(bg), p.on_accent, p.accent, 999.0)
        } else {
            let bg = match status {
                button::Status::Hovered => p.surface_hover,
                _ => p.surface_alt,
            };
            base_btn(Some(bg), p.text, p.border, 999.0)
        }
    }
}

pub fn btn_nav(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        if active {
            base_btn(Some(p.accent_soft), p.accent, p.accent_border, 8.0)
        } else {
            match status {
                button::Status::Hovered => {
                    base_btn(Some(p.surface_alt), p.text, Color::TRANSPARENT, 8.0)
                }
                _ => base_btn(None, p.text_dim, Color::TRANSPARENT, 8.0),
            }
        }
    }
}

pub fn btn_seg(p: Palette, active: bool) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        if active {
            base_btn(Some(p.surface), p.text, p.border_strong, 6.0)
        } else {
            match status {
                button::Status::Hovered => {
                    base_btn(None, p.text, Color::TRANSPARENT, 6.0)
                }
                _ => base_btn(None, p.text_dim, Color::TRANSPARENT, 6.0),
            }
        }
    }
}

pub fn btn_card(p: Palette, active: bool, radius: f32) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        if active {
            let bg = match status {
                button::Status::Hovered => p.accent_soft,
                _ => p.accent_soft,
            };
            base_btn(Some(bg), p.text, p.accent_border, radius)
        } else {
            let (bg, border) = match status {
                button::Status::Hovered => (p.surface_hover, p.border_strong),
                button::Status::Pressed => (p.surface, p.accent_border),
                _ => (p.surface_alt, p.border),
            };
            base_btn(Some(bg), p.text, border, radius)
        }
    }
}

pub fn btn_metric_chip(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.surface_alt), p.text, p.accent_border, 12.0),
        _ => base_btn(Some(p.surface), p.text, p.border, 12.0),
    }
}

pub fn btn_quick_tile(p: Palette) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| match status {
        button::Status::Hovered => base_btn(Some(p.surface_hover), p.text, p.accent_border, 10.0),
        _ => base_btn(Some(p.surface_alt), p.text, p.border, 10.0),
    }
}

pub fn btn_row_clickable(
    p: Palette,
    selected: bool,
    warn: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let border = if warn {
            p.warning_border
        } else if selected {
            p.accent_border
        } else {
            p.border
        };
        let bg = match status {
            button::Status::Hovered => p.surface_hover,
            _ => p.surface_alt,
        };
        base_btn(Some(bg), p.text, border, 10.0)
    }
}

// -------- Controls --------

pub fn text_input_style(p: Palette) -> impl Fn(&Theme, text_input::Status) -> text_input::Style {
    move |_t, status| {
        let border_color = match status {
            text_input::Status::Focused { .. } => p.accent,
            text_input::Status::Hovered => p.border_strong,
            _ => p.border_strong,
        };
        text_input::Style {
            background: Background::Color(p.bg_elevated),
            border: Border {
                color: border_color,
                width: 1.0,
                radius: 8.0.into(),
            },
            icon: p.text_faint,
            placeholder: p.text_faint,
            value: p.text,
            selection: p.accent_soft,
        }
    }
}

pub fn toggler_style(p: Palette) -> impl Fn(&Theme, toggler::Status) -> toggler::Style {
    move |_t, status| {
        let (is_toggled, disabled) = match status {
            toggler::Status::Active { is_toggled } | toggler::Status::Hovered { is_toggled } => {
                (is_toggled, false)
            }
            toggler::Status::Disabled { is_toggled } => (is_toggled, true),
        };
        let alpha = if disabled { 0.45 } else { 1.0 };
        let bg = if is_toggled { p.accent } else { p.switch_track };
        let knob = if is_toggled { p.on_accent } else { p.switch_knob };
        toggler::Style {
            background: Background::Color(Color { a: bg.a * alpha, ..bg }),
            background_border_width: 1.0,
            background_border_color: if is_toggled { p.accent } else { p.border },
            foreground: Background::Color(Color { a: knob.a * alpha, ..knob }),
            foreground_border_width: 0.0,
            foreground_border_color: Color::TRANSPARENT,
            text_color: Some(p.text),
            border_radius: Some(Radius::new(999.0)),
            padding_ratio: 0.14,
        }
    }
}

pub fn meter_style(p: Palette, fill: Color) -> impl Fn(&Theme) -> progress_bar::Style {
    move |_t| progress_bar::Style {
        background: Background::Color(p.surface_hover),
        bar: Background::Color(fill),
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
    }
}

pub fn scrollable_style(p: Palette) -> impl Fn(&Theme, scrollable::Status) -> scrollable::Style {
    move |_t, status| {
        let scroller_color = match status {
            scrollable::Status::Hovered { .. } | scrollable::Status::Dragged { .. } => p.text_faint,
            _ => p.border_strong,
        };
        let rail = scrollable::Rail {
            background: None,
            border: Border::default(),
            scroller: scrollable::Scroller {
                background: Background::Color(scroller_color),
                border: Border {
                    color: Color::TRANSPARENT,
                    width: 0.0,
                    radius: 999.0.into(),
                },
            },
        };
        scrollable::Style {
            container: container::Style::default(),
            vertical_rail: rail,
            horizontal_rail: rail,
            gap: None,
            auto_scroll: scrollable::AutoScroll {
                background: Background::Color(p.surface),
                border: Border {
                    color: p.border,
                    width: 1.0,
                    radius: 999.0.into(),
                },
                shadow: Shadow::default(),
                icon: p.text,
            },
        }
    }
}

pub fn svg_tint(color: Color) -> impl Fn(&Theme, svg::Status) -> svg::Style {
    move |_t, _s| svg::Style { color: Some(color) }
}

pub fn modal_backdrop(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(if p.dark {
            rgba(0x04070D, 0.78)
        } else {
            rgba(0x0F172A, 0.48)
        })),
        ..Default::default()
    }
}

pub fn modal_card(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: p.border_strong,
            width: 1.0,
            radius: 18.0.into(),
        },
        shadow: Shadow::default(),
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn opti_card(p: Palette, game_active: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(if game_active {
            p.success_soft
        } else {
            p.accent_soft
        })),
        border: Border {
            color: if game_active {
                p.success_border
            } else {
                p.accent_border
            },
            width: 1.0,
            radius: 14.0.into(),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn opti_strip(p: Palette, tone: Tone) -> container::Style {
    let (bg, border, _) = tone.colors(p);
    container::Style {
        background: Some(Background::Color(if tone == Tone::Neutral {
            p.surface_alt
        } else {
            bg
        })),
        border: Border {
            color: border,
            width: 1.0,
            radius: 13.0.into(),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn opti_guide_box(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface)),
        border: Border {
            color: p.accent_border,
            width: 1.0,
            radius: 11.0.into(),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn opti_sidebar_btn(
    p: Palette,
    has_alert: bool,
) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |_t, status| {
        let base_bg = if has_alert {
            p.warning_soft
        } else {
            p.accent_soft
        };
        let border = if has_alert {
            p.warning_border
        } else {
            p.accent_border
        };
        let bg = match status {
            button::Status::Hovered => p.surface_hover,
            button::Status::Pressed => p.surface,
            _ => base_bg,
        };
        base_btn(Some(bg), p.text, border, 10.0)
    }
}

pub fn opti_preset_card(p: Palette, recommended: bool) -> container::Style {
    container::Style {
        background: Some(Background::Color(if recommended {
            p.accent_soft
        } else {
            p.surface_alt
        })),
        border: Border {
            color: if recommended {
                p.accent_border
            } else {
                p.border
            },
            width: 1.0,
            radius: 12.0.into(),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn chat_surface(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.bg)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..Default::default()
    }
}

pub fn chat_bubble_user(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.accent_soft)),
        border: Border {
            color: p.accent_border,
            width: 1.0,
            radius: Radius::new(12.0).bottom_right(4.0),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}

pub fn chat_bubble_opti(p: Palette) -> container::Style {
    container::Style {
        background: Some(Background::Color(p.surface_alt)),
        border: Border {
            color: p.border,
            width: 1.0,
            radius: Radius::new(12.0).bottom_left(4.0),
        },
        text_color: Some(p.text),
        ..Default::default()
    }
}
