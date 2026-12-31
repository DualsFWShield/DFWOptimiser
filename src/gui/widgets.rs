//! Icônes SVG vectorielles embarquées, logo cyan/émeraude dynamique, anneau de score Canvas
//! et briques d'interface réutilisables pour `DFWOptimizer`.

use crate::gui::theme::{self, Palette, Tone};
use crate::gui::view_model::{avatar_color_rgb, avatar_letter};
use iced::alignment::{Horizontal, Vertical};
use iced::mouse;
use iced::widget::canvas::{self, Frame, Geometry, Path, Stroke};
use iced::widget::{column, container, progress_bar, row, svg, text, toggler, Space};
use iced::{Alignment, Color, Element, Font, Length, Point, Radians, Rectangle, Renderer, Theme};
use std::f32::consts::PI;

pub const FONT_MONO: Font = Font::MONOSPACE;

// -------- Icônes vectorielles (Lucide-style 24x24, trait fin) --------

pub const ICON_HOME: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5.5v-6.5h-5V21H4a1 1 0 0 1-1-1z"/></svg>"##;
pub const ICON_APPS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></svg>"##;
pub const ICON_BOLT: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="m13 2-9 12h7l-1 8 10-12h-7z"/></svg>"##;
pub const ICON_CHART: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20V10m6 10V4M6 20v-6"/></svg>"##;
pub const ICON_SETTINGS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51h.01a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>"##;
pub const ICON_GAMEPAD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="4"/><path d="M6 12h4m-2-2v4m7-2h.01M17 10h.01"/></svg>"##;
pub const ICON_SHIELD: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5v6c0 5.5 3.4 10.6 8 12 4.6-1.4 8-6.5 8-12V5z"/></svg>"##;
pub const ICON_SUN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2m0 16v2M4.93 4.93l1.41 1.41m11.32 11.32 1.41 1.41M2 12h2m16 0h2M4.93 19.07l1.41-1.41m11.32-11.32 1.41-1.41"/></svg>"##;
pub const ICON_MOON: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.8A9 9 0 1 1 11.2 3 7 7 0 0 0 21 12.8z"/></svg>"##;
pub const ICON_FILE: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M8 13h8M8 17h5"/></svg>"##;
pub const ICON_PLAY: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 4l14 8-14 8z"/></svg>"##;
pub const ICON_STOP: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>"##;
pub const ICON_SEARCH: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>"##;
pub const ICON_CHECK: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12 5 5 9-9"/></svg>"##;
pub const ICON_X: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18M6 6l12 12"/></svg>"##;
pub const ICON_PLUS: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 5v14M5 12h14"/></svg>"##;
pub const ICON_TRASH: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2m-1 0v14H9V6"/></svg>"##;
pub const ICON_WARN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 2 20h20zM12 9v5m0 3h.01"/></svg>"##;
pub const ICON_CHEVRON_UP: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="m18 15-6-6-6 6"/></svg>"##;
pub const ICON_CHEVRON_DOWN: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"><path d="m6 9 6 6 6-6"/></svg>"##;
pub const ICON_COPY: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>"##;
pub const ICON_SPARKLES: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="#FFFFFF" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9z"/><path d="M19 3v4M21 5h-4M5 17v3M6.5 18.5h-3"/></svg>"##;

const LOGO_IDLE_SVG: &str = include_str!("../../assets/DFWOptimizer.svg");

pub fn build_logo_handles() -> (svg::Handle, svg::Handle) {
    let idle = svg::Handle::from_memory(LOGO_IDLE_SVG.as_bytes().to_vec());
    let active_svg = LOGO_IDLE_SVG
        .replace("#2563EB", "#16A34A")
        .replace("#0EA5E9", "#22C55E")
        .replace("#38BDF8", "#4ADE80");
    let active = svg::Handle::from_memory(active_svg.into_bytes());
    (idle, active)
}

#[derive(Debug, Clone)]
pub struct IconHandles {
    pub home: svg::Handle,
    pub apps: svg::Handle,
    pub bolt: svg::Handle,
    pub chart: svg::Handle,
    pub settings: svg::Handle,
    pub gamepad: svg::Handle,
    pub shield: svg::Handle,
    pub sun: svg::Handle,
    pub moon: svg::Handle,
    pub file: svg::Handle,
    pub play: svg::Handle,
    pub stop: svg::Handle,
    pub search: svg::Handle,
    pub check: svg::Handle,
    pub x: svg::Handle,
    pub plus: svg::Handle,
    pub trash: svg::Handle,
    pub warn: svg::Handle,
    pub chevron_up: svg::Handle,
    pub chevron_down: svg::Handle,
    pub copy: svg::Handle,
    pub sparkles: svg::Handle,
}

impl IconHandles {
    pub fn new() -> Self {
        Self {
            home: svg::Handle::from_memory(ICON_HOME),
            apps: svg::Handle::from_memory(ICON_APPS),
            bolt: svg::Handle::from_memory(ICON_BOLT),
            chart: svg::Handle::from_memory(ICON_CHART),
            settings: svg::Handle::from_memory(ICON_SETTINGS),
            gamepad: svg::Handle::from_memory(ICON_GAMEPAD),
            shield: svg::Handle::from_memory(ICON_SHIELD),
            sun: svg::Handle::from_memory(ICON_SUN),
            moon: svg::Handle::from_memory(ICON_MOON),
            file: svg::Handle::from_memory(ICON_FILE),
            play: svg::Handle::from_memory(ICON_PLAY),
            stop: svg::Handle::from_memory(ICON_STOP),
            search: svg::Handle::from_memory(ICON_SEARCH),
            check: svg::Handle::from_memory(ICON_CHECK),
            x: svg::Handle::from_memory(ICON_X),
            plus: svg::Handle::from_memory(ICON_PLUS),
            trash: svg::Handle::from_memory(ICON_TRASH),
            warn: svg::Handle::from_memory(ICON_WARN),
            chevron_up: svg::Handle::from_memory(ICON_CHEVRON_UP),
            chevron_down: svg::Handle::from_memory(ICON_CHEVRON_DOWN),
            copy: svg::Handle::from_memory(ICON_COPY),
            sparkles: svg::Handle::from_memory(ICON_SPARKLES),
        }
    }
}

pub fn icon<'a, M: 'a>(handle: &svg::Handle, size: f32, color: Color) -> Element<'a, M> {
    svg(handle.clone())
        .width(size)
        .height(size)
        .style(theme::svg_tint(color))
        .into()
}

pub fn avatar_tile<'a, M: 'a>(name: &str, label: &str, size: f32) -> Element<'a, M> {
    let rgb = avatar_color_rgb(name);
    let ch = avatar_letter(name, label);
    container(
        text(ch)
            .size((size * 0.44).round())
            .color(Color::WHITE)
            .align_x(Horizontal::Center)
            .align_y(Vertical::Center),
    )
    .width(size)
    .height(size)
    .align_x(Horizontal::Center)
    .align_y(Vertical::Center)
    .style(move |_| theme::avatar_box(rgb))
    .into()
}

/// Affiche la vraie icône extraite d'un jeu si disponible, sinon une tuile lettre colorée.
pub fn game_icon_tile<'a, M: 'a>(
    icon_handle: Option<&iced::widget::image::Handle>,
    name: &str,
    label: &str,
    size: f32,
) -> Element<'a, M> {
    if let Some(handle) = icon_handle {
        container(
            iced::widget::image(handle.clone())
                .width(size)
                .height(size),
        )
        .width(size)
        .height(size)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center)
        .clip(true)
        .into()
    } else {
        avatar_tile(name, label, size)
    }
}

pub fn pill_badge<'a, M: 'a>(p: Palette, label: String, tone: Tone, with_dot: bool) -> Element<'a, M> {
    let (_, _, fg) = tone.colors(p);
    let inner: Element<'a, M> = if with_dot {
        row![
            container(Space::new().width(6).height(6))
                .style(move |_| theme::dot_box(fg)),
            text(label).size(11).color(fg),
        ]
        .spacing(5)
        .align_y(Alignment::Center)
        .into()
    } else {
        text(label).size(11).color(fg).into()
    };
    container(inner)
        .padding([3, 9])
        .style(move |_| theme::badge(p, tone))
        .into()
}

pub fn meter_bar<'a, M: 'a>(p: Palette, pct: f32, fill: Color) -> Element<'a, M> {
    progress_bar(0.0..=100.0, pct.clamp(0.0, 100.0))
        .length(Length::Fill)
        .girth(4.0)
        .style(theme::meter_style(p, fill))
        .into()
}

pub fn stat_card<'a, M: 'a>(
    p: Palette,
    label: &'a str,
    value: String,
    sub: String,
) -> Element<'a, M> {
    container(
        column![
            text(label).size(10.5).color(p.text_faint),
            text(value).size(22).color(p.text),
            text(sub).size(11.5).color(p.text_dim),
        ]
        .spacing(4),
    )
    .padding([14, 16])
    .width(Length::Fill)
    .style(move |_| theme::stat_card(p))
    .into()
}

pub fn setting_row<'a, M: Clone + 'a>(
    p: Palette,
    label: String,
    hint: Option<String>,
    checked: bool,
    on_toggle: Option<impl Fn(bool) -> M + 'a>,
) -> Element<'a, M> {
    let mut copy = column![text(label).size(12.5).color(p.text)].spacing(2).width(Length::Fill);
    if let Some(h) = hint {
        copy = copy.push(text(h).size(11.5).color(p.text_dim));
    }
    let sw = toggler(checked)
        .size(20)
        .on_toggle_maybe(on_toggle)
        .style(theme::toggler_style(p));
    row![copy, sw]
        .spacing(12)
        .align_y(Alignment::Center)
        .width(Length::Fill)
        .into()
}

pub fn alert_banner<'a, M: 'a>(
    p: Palette,
    icon_handle: &svg::Handle,
    msg: String,
    tone: Tone,
) -> Element<'a, M> {
    let (_, _, fg) = tone.colors(p);
    let ic_color = if tone == Tone::Neutral { p.accent } else { fg };
    container(
        row![
            icon(icon_handle, 15.0, ic_color),
            text(msg)
                .size(12)
                .color(if tone == Tone::Neutral { p.text_dim } else { fg })
                .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([10, 12])
    .width(Length::Fill)
    .style(move |_| theme::alert(p, tone))
    .into()
}

pub fn empty_state<'a, M: 'a>(p: Palette, msg: String) -> Element<'a, M> {
    container(
        text(msg)
            .size(12.5)
            .color(p.text_dim)
            .align_x(Horizontal::Center),
    )
    .padding([24, 16])
    .width(Length::Fill)
    .align_x(Horizontal::Center)
    .style(move |_| theme::empty_box(p))
    .into()
}

pub fn hairline_h<'a, M: 'a>(p: Palette) -> Element<'a, M> {
    container(Space::new().width(Length::Fill).height(1))
        .width(Length::Fill)
        .height(1)
        .style(move |_| theme::hairline(p))
        .into()
}

pub fn hairline_v<'a, M: 'a>(p: Palette) -> Element<'a, M> {
    container(Space::new().width(1).height(Length::Fill))
        .width(1)
        .height(Length::Fill)
        .style(move |_| theme::hairline(p))
        .into()
}

// -------- Canvas ScoreRing (56x56) --------

#[derive(Debug, Clone, Copy)]
pub struct ScoreRing {
    pub score: Option<u8>,
    pub track_color: Color,
    pub ring_color: Color,
    pub text_color: Color,
}

impl<M> canvas::Program<M> for ScoreRing {
    type State = ();

    fn draw(
        &self,
        _state: &Self::State,
        renderer: &Renderer,
        _theme: &Theme,
        bounds: Rectangle,
        _cursor: mouse::Cursor,
    ) -> Vec<Geometry> {
        let mut frame = Frame::new(renderer, bounds.size());
        let center = Point::new(bounds.width / 2.0, bounds.height / 2.0);
        let radius = (bounds.width.min(bounds.height) / 2.0 - 4.0).max(8.0);
        let width = 5.0;

        let track = Path::circle(center, radius);
        frame.stroke(
            &track,
            Stroke::default().with_color(self.track_color).with_width(width),
        );

        if let Some(score) = self.score {
            let pct = (score.min(100) as f32) / 100.0;
            if pct > 0.0 {
                let start = -PI / 2.0;
                let end = start + pct * 2.0 * PI;
                let mut builder = canvas::path::Builder::new();
                builder.arc(canvas::path::Arc {
                    center,
                    radius,
                    start_angle: Radians(start),
                    end_angle: Radians(end),
                });
                frame.stroke(
                    &builder.build(),
                    Stroke::default()
                        .with_color(self.ring_color)
                        .with_width(width)
                        .with_line_cap(canvas::LineCap::Round),
                );
            }
        }

        let label = self
            .score
            .map(|s| s.to_string())
            .unwrap_or_else(|| "—".to_string());
        frame.fill_text(canvas::Text {
            content: label,
            position: center,
            color: self.text_color,
            size: 14.0.into(),
            align_x: Horizontal::Center.into(),
            align_y: Vertical::Center,
            ..canvas::Text::default()
        });

        vec![frame.into_geometry()]
    }
}
