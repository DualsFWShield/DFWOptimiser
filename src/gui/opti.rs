//! Mascotte **Opti**, tutoriel interactif (5 étapes) et carte compagnon sur l'Accueil.
//!
//! 100 % vectoriel SVG embarqué (zéro dépendance externe, zéro bitmap lourd), bilingue FR/EN,
//! compatible thèmes Sombre et Clair.

use crate::auto_config::AutoConfigurePlan;
use crate::gui::theme::{self, Palette, Tone};
use crate::gui::widgets::{self, IconHandles};
use crate::i18n::{tr, Lang};
use iced::alignment::{Horizontal, Vertical};
use iced::widget::{button, column, container, row, scrollable, svg, text, toggler, Space};
use iced::{Alignment, Color, Element, Length};
use std::collections::HashSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptiMood {
    Happy,
    Scanning,
    Gaming,
    Proud,
}

const OPTI_HAPPY_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="optiBodyH" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1E293B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <linearGradient id="optiGlowH" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#0EA5E9"/>
    </linearGradient>
  </defs>
  <line x1="48" y1="12" x2="48" y2="23" stroke="#38BDF8" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="10" r="6" fill="#38BDF8"/>
  <circle cx="46" cy="8" r="2" fill="#E0F2FE"/>
  <rect x="8" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2.5"/>
  <rect x="77" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2.5"/>
  <rect x="16" y="23" width="64" height="54" rx="20" fill="url(#optiBodyH)" stroke="url(#optiGlowH)" stroke-width="3.5"/>
  <rect x="25" y="34" width="46" height="29" rx="12" fill="#060B14" stroke="#1E3A5F" stroke-width="1.5"/>
  <circle cx="37" cy="47" r="6.2" fill="#38BDF8"/>
  <circle cx="35.2" cy="44.8" r="2.2" fill="#FFFFFF"/>
  <circle cx="59" cy="47" r="6.2" fill="#38BDF8"/>
  <circle cx="57.2" cy="44.8" r="2.2" fill="#FFFFFF"/>
  <path d="M41 56.5 Q48 62.5 55 56.5" fill="none" stroke="#38BDF8" stroke-width="2.8" stroke-linecap="round"/>
  <circle cx="29" cy="53" r="2.5" fill="#38BDF8" opacity="0.35"/>
  <circle cx="67" cy="53" r="2.5" fill="#38BDF8" opacity="0.35"/>
  <rect x="34" y="79" width="28" height="7" rx="3.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2"/>
</svg>"##;

const OPTI_SCANNING_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="optiBodyS" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1E293B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
  </defs>
  <line x1="48" y1="12" x2="48" y2="23" stroke="#38BDF8" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="10" r="6" fill="#7DD3FC"/>
  <circle cx="48" cy="10" r="10" fill="none" stroke="#38BDF8" stroke-width="1.8" opacity="0.55"/>
  <rect x="8" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2.5"/>
  <rect x="77" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2.5"/>
  <rect x="16" y="23" width="64" height="54" rx="20" fill="url(#optiBodyS)" stroke="#38BDF8" stroke-width="3.5"/>
  <rect x="25" y="34" width="46" height="29" rx="12" fill="#060B14" stroke="#0EA5E9" stroke-width="1.5"/>
  <line x1="27" y1="48.5" x2="69" y2="48.5" stroke="#38BDF8" stroke-width="2" opacity="0.45"/>
  <circle cx="38" cy="48.5" r="7.5" fill="none" stroke="#38BDF8" stroke-width="2.4"/>
  <circle cx="38" cy="48.5" r="3" fill="#7DD3FC"/>
  <line x1="38" y1="38.5" x2="38" y2="41.5" stroke="#38BDF8" stroke-width="2"/>
  <line x1="38" y1="55.5" x2="38" y2="58.5" stroke="#38BDF8" stroke-width="2"/>
  <rect x="52" y="44" width="12" height="9" rx="4" fill="#38BDF8" opacity="0.9"/>
  <rect x="54.5" y="46.5" width="7" height="4" rx="2" fill="#060B14"/>
  <rect x="34" y="79" width="28" height="7" rx="3.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2"/>
</svg>"##;

const OPTI_GAMING_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="optiBodyG" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1A2636"/>
      <stop offset="100%" stop-color="#0B131E"/>
    </linearGradient>
    <linearGradient id="optiGlowG" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#4ADE80"/>
      <stop offset="100%" stop-color="#16A34A"/>
    </linearGradient>
  </defs>
  <line x1="48" y1="12" x2="48" y2="23" stroke="#22C55E" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="10" r="6" fill="#4ADE80"/>
  <rect x="8" y="39" width="11" height="24" rx="5.5" fill="#1E293B" stroke="#22C55E" stroke-width="2.5"/>
  <rect x="77" y="39" width="11" height="24" rx="5.5" fill="#1E293B" stroke="#22C55E" stroke-width="2.5"/>
  <rect x="16" y="23" width="64" height="54" rx="20" fill="url(#optiBodyG)" stroke="url(#optiGlowG)" stroke-width="3.5"/>
  <rect x="25" y="34" width="46" height="29" rx="12" fill="#041309" stroke="#166534" stroke-width="1.5"/>
  <path d="M31 44 L44 48 L31 51 Z" fill="#4ADE80"/>
  <path d="M65 44 L52 48 L65 51 Z" fill="#4ADE80"/>
  <path d="M49 36 L44 46 L48.5 46 L46.5 55 L53.5 44 L49 44 Z" fill="#22C55E" opacity="0.9"/>
  <path d="M40 57.5 Q48 61.5 56 57.5" fill="none" stroke="#4ADE80" stroke-width="2.4" stroke-linecap="round"/>
  <rect x="34" y="79" width="28" height="7" rx="3.5" fill="#1E293B" stroke="#22C55E" stroke-width="2"/>
</svg>"##;

const OPTI_PROUD_SVG: &[u8] = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 96 96">
  <defs>
    <linearGradient id="optiBodyP" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#1E293B"/>
      <stop offset="100%" stop-color="#0F172A"/>
    </linearGradient>
    <linearGradient id="optiGlowP" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#38BDF8"/>
      <stop offset="100%" stop-color="#22C55E"/>
    </linearGradient>
  </defs>
  <line x1="48" y1="12" x2="48" y2="23" stroke="#22C55E" stroke-width="4" stroke-linecap="round"/>
  <circle cx="48" cy="10" r="6" fill="#4ADE80"/>
  <path d="M77 12 L79 18 L85 20 L79 22 L77 28 L75 22 L69 20 L75 18 Z" fill="#4ADE80"/>
  <rect x="8" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#38BDF8" stroke-width="2.5"/>
  <rect x="77" y="40" width="11" height="22" rx="5.5" fill="#1E293B" stroke="#22C55E" stroke-width="2.5"/>
  <rect x="16" y="23" width="64" height="54" rx="20" fill="url(#optiBodyP)" stroke="url(#optiGlowP)" stroke-width="3.5"/>
  <rect x="25" y="34" width="46" height="29" rx="12" fill="#060E14" stroke="#1E3A5F" stroke-width="1.5"/>
  <path d="M31 49 Q37 40 43 49" fill="none" stroke="#4ADE80" stroke-width="3.4" stroke-linecap="round"/>
  <path d="M53 49 Q59 40 65 49" fill="none" stroke="#4ADE80" stroke-width="3.4" stroke-linecap="round"/>
  <path d="M40 54.5 Q48 63 56 54.5" fill="none" stroke="#38BDF8" stroke-width="2.8" stroke-linecap="round"/>
  <rect x="34" y="79" width="28" height="7" rx="3.5" fill="#1E293B" stroke="#22C55E" stroke-width="2"/>
</svg>"##;

#[derive(Debug, Clone)]
pub struct OptiHandles {
    happy: svg::Handle,
    scanning: svg::Handle,
    gaming: svg::Handle,
    proud: svg::Handle,
}

impl OptiHandles {
    pub fn new() -> Self {
        Self {
            happy: svg::Handle::from_memory(OPTI_HAPPY_SVG),
            scanning: svg::Handle::from_memory(OPTI_SCANNING_SVG),
            gaming: svg::Handle::from_memory(OPTI_GAMING_SVG),
            proud: svg::Handle::from_memory(OPTI_PROUD_SVG),
        }
    }

    pub fn handle(&self, mood: OptiMood) -> &svg::Handle {
        match mood {
            OptiMood::Happy => &self.happy,
            OptiMood::Scanning => &self.scanning,
            OptiMood::Gaming => &self.gaming,
            OptiMood::Proud => &self.proud,
        }
    }
}

pub fn avatar<'a, M: 'a>(handles: &OptiHandles, mood: OptiMood, size: f32) -> Element<'a, M> {
    svg(handles.handle(mood).clone())
        .width(size)
        .height(size)
        .into()
}

pub const fn onboarding_step_count() -> usize {
    5
}

pub fn home_tip(lang: Lang, idx: usize) -> &'static str {
    const TIPS: &[(&str, &str)] = &[
        (
            "Astuce : ferme la fenêtre ! Je reste caché dans la barre des tâches (2,7 Mo de RAM) et j'active le mode jeu dès qu'un jeu démarre.",
            "Tip: close the window! I stay in your system tray (~2.7 MB RAM) and enable Game Mode automatically when a game starts.",
        ),
        (
            "Tes applis en jeu (Discord, Spotify, Blitz, Overwolf, Valorant Tracker…) ne sont jamais fermées par la config automatique.",
            "Your in-game companions (Discord, Spotify, Blitz, Overwolf, Valorant Tracker…) are never closed by Auto Config.",
        ),
        (
            "Besoin de RAM instantanément ? Appuie sur Ctrl+Shift+M n'importe où, même en plein jeu.",
            "Need instant RAM relief? Press Ctrl+Shift+M anywhere, even in the middle of a match.",
        ),
        (
            "« Optimiser sans fermer d'app » nettoie RAM, VRAM, réseau et disque tout en gardant tes fenêtres ouvertes.",
            "\"Optimize without closing apps\" cleans RAM, VRAM, network, and disk while keeping all your windows open.",
        ),
        (
            "Dans « Mes Jeux », crée des règles dédiées par jeu (alimentation, RAM, réseau ou applis à protéger/fermer).",
            "In \"My Games\", configure per-game rules (power plan, RAM, network, or apps to protect/close).",
        ),
    ];
    let (fr, en) = TIPS[idx % TIPS.len()];
    tr(lang, fr, en)
}

pub struct OptiCardProps<'a, M> {
    pub handles: &'a OptiHandles,
    pub mood: OptiMood,
    pub game_active: bool,
    pub title: String,
    pub message: String,
    pub lang: Lang,
    pub inner_w: f32,
    pub on_next_tip: M,
    pub on_auto_config: M,
    pub on_open_guide: M,
}

pub fn view_home_card<'a, M: Clone + 'a>(p: Palette, props: OptiCardProps<'a, M>) -> Element<'a, M> {
    let lang = props.lang;
    let body = column![
        row![
            text(props.title).size(13.5).color(p.text),
            widgets::pill_badge(
                p,
                tr(lang, "Assistant Opti", "Opti Assistant").to_string(),
                if props.game_active {
                    Tone::Success
                } else {
                    Tone::Accent
                },
                true,
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        text(props.message).size(12.2).color(p.text_dim),
    ]
    .spacing(4)
    .width(Length::Fill);

    let action_btn = |lbl: &'static str, msg: M, accent: bool| -> Element<'a, M> {
        let fg = if accent { p.on_accent } else { p.text };
        button(
            text(lbl)
                .size(11.5)
                .color(fg)
                .wrapping(text::Wrapping::None)
                .align_x(Horizontal::Center),
        )
        .padding([6, 12])
        .on_press(msg)
        .style(move |t, s| {
            if accent {
                theme::btn_semantic_solid(p.accent, p.on_accent, 8.0)(t, s)
            } else {
                theme::btn_secondary(p)(t, s)
            }
        })
        .into()
    };

    let buttons = row![
        action_btn(tr(lang, "Config auto", "Auto config"), props.on_auto_config, true),
        action_btn(tr(lang, "Guide", "Guide"), props.on_open_guide, false),
        action_btn(tr(lang, "Autre conseil", "Next tip"), props.on_next_tip, false),
    ]
    .spacing(8)
    .wrap();

    let content: Element<'a, M> = if props.inner_w >= 760.0 {
        row![
            avatar(props.handles, props.mood, 52.0),
            body,
            buttons,
        ]
        .spacing(14)
        .align_y(Alignment::Center)
        .into()
    } else {
        column![
            row![avatar(props.handles, props.mood, 48.0), body]
                .spacing(12)
                .align_y(Alignment::Center),
            buttons,
        ]
        .spacing(10)
        .into()
    };

    let active = props.game_active;
    container(content)
        .padding([12, 16])
        .width(Length::Fill)
        .style(move |_| theme::opti_card(p, active))
        .into()
}

pub struct OnboardingProps<'a, M> {
    pub handles: &'a OptiHandles,
    pub icons: &'a IconHandles,
    pub lang: Lang,
    pub dark: bool,
    pub step: usize,
    pub elevated: bool,
    pub plan: Option<&'a AutoConfigurePlan>,
    pub selected_apps: &'a HashSet<String>,
    pub selected_services: &'a HashSet<String>,
    pub apply_defaults: bool,
    pub applied_now: bool,
    pub armed_apps_count: usize,
    pub armed_services_count: usize,
    pub auto_mode: bool,
    pub on_set_lang: fn(Lang) -> M,
    pub on_set_dark: fn(bool) -> M,
    pub on_toggle_app: fn(String) -> M,
    pub on_toggle_service: fn(String) -> M,
    pub on_toggle_defaults: fn(bool) -> M,
    pub on_rescan: M,
    pub on_apply_plan: M,
    pub on_relaunch_admin: M,
    pub on_prev: M,
    pub on_next: M,
    pub on_skip: M,
    pub on_finish: M,
    pub on_refine_apps: M,
}

fn info_card<'a, M: 'a>(
    p: Palette,
    icon_handle: &svg::Handle,
    title: &'static str,
    desc: &'static str,
    tone: Tone,
) -> Element<'a, M> {
    let (_, _, fg) = tone.colors(p);
    container(
        row![
            container(widgets::icon(icon_handle, 16.0, fg))
                .padding(8)
                .style(move |_| theme::badge(p, tone)),
            column![
                text(title).size(12.5).color(p.text),
                text(desc).size(11.3).color(p.text_dim),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center),
    )
    .padding([10, 12])
    .width(Length::Fill)
    .style(move |_| theme::list_row(p, false, false))
    .into()
}

pub fn view_onboarding_modal<'a, M: Clone + 'a>(
    p: Palette,
    props: OnboardingProps<'a, M>,
) -> Element<'a, M> {
    let lang = props.lang;
    let total = onboarding_step_count();
    let step = props.step.min(total - 1);

    let mood = match step {
        0 | 1 | 3 => OptiMood::Happy,
        2 => {
            if props.applied_now {
                OptiMood::Proud
            } else {
                OptiMood::Scanning
            }
        }
        _ => OptiMood::Proud,
    };

    let (title, subtitle): (&'static str, &'static str) = match step {
        0 => (
            tr(lang, "Salut, moi c'est Opti !", "Hi, I'm Opti!"),
            tr(
                lang,
                "Je configure DFWOptimizer pour toi en moins d'une minute, sans jargon technique.",
                "I'll set up DFWOptimizer for you in under a minute, with zero technical jargon.",
            ),
        ),
        1 => (
            tr(lang, "Visite rapide des 6 onglets", "Quick tour of the 6 tabs"),
            tr(
                lang,
                "Tout est rangé au même endroit pour garder un PC léger et rapide.",
                "Everything is organized in one place to keep your PC light and fast.",
            ),
        ),
        2 => (
            tr(
                lang,
                "Configurateur Automatique d'Opti",
                "Opti's Auto Configurator",
            ),
            tr(
                lang,
                "J'ai analysé ton PC : je propose uniquement des applis sûres à fermer et je protège toujours tes outils de jeu.",
                "I scanned your PC: I only suggest safe background apps and always protect your gaming companions.",
            ),
        ),
        3 => (
            tr(lang, "Comment l'utiliser au quotidien", "How to use it every day"),
            tr(
                lang,
                "Une fois réglé, tu n'as presque plus rien à faire.",
                "Once configured, you barely need to lift a finger.",
            ),
        ),
        _ => (
            tr(lang, "Tu es prêt à jouer !", "You're ready to play!"),
            tr(
                lang,
                "Ta config est prête. Je reste disponible sur l'écran d'accueil à tout moment.",
                "Your setup is ready. I'll stay right on your Home screen anytime you need me.",
            ),
        ),
    };

    let top_header = row![
        avatar(props.handles, mood, 54.0),
        column![
            text(title).size(19).color(p.text),
            text(subtitle).size(12.2).color(p.text_dim),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(widgets::icon(&props.icons.x, 14.0, p.text_dim))
            .padding(6)
            .on_press(props.on_skip.clone())
            .style(theme::btn_ghost(p)),
    ]
    .spacing(14)
    .align_y(Alignment::Center);

    let step_body: Element<'a, M> = match step {
        0 => {
            let points = column![
                info_card(
                    p,
                    &props.icons.gamepad,
                    tr(lang, "Détection automatique", "Automatic detection"),
                    tr(
                        lang,
                        "Dès que tu lances un jeu, DFWOptimizer libère RAM, CPU et VRAM sans clic manuel.",
                        "As soon as a game starts, DFWOptimizer frees RAM, CPU, and VRAM automatically.",
                    ),
                    Tone::Accent,
                ),
                info_card(
                    p,
                    &props.icons.check,
                    tr(lang, "Fermeture & réouverture auto", "Auto close & reopen"),
                    tr(
                        lang,
                        "Les applis fermées avant la partie sont rouvertes automatiquement quand tu quittes le jeu.",
                        "Apps closed before playing are reopened automatically when you exit the game.",
                    ),
                    Tone::Success,
                ),
                info_card(
                    p,
                    &props.icons.shield,
                    tr(lang, "Ultra léger (2,7 Mo en veille)", "Ultra-light (2.7 MB idle)"),
                    tr(
                        lang,
                        "Ferme la fenêtre : je me cache dans les icônes près de l'horloge en consommant ~2,7 Mo de RAM.",
                        "Close the window: I stay in your system tray near the clock using only ~2.7 MB RAM.",
                    ),
                    Tone::Protect,
                ),
            ]
            .spacing(8);

            let lang_picker = container(
                row![
                    button(text("Français").size(12).color(if lang == Lang::Fr {
                        p.text
                    } else {
                        p.text_dim
                    }))
                    .padding([6, 12])
                    .on_press((props.on_set_lang)(Lang::Fr))
                    .style(theme::btn_seg(p, lang == Lang::Fr)),
                    button(text("English").size(12).color(if lang == Lang::En {
                        p.text
                    } else {
                        p.text_dim
                    }))
                    .padding([6, 12])
                    .on_press((props.on_set_lang)(Lang::En))
                    .style(theme::btn_seg(p, lang == Lang::En)),
                ]
                .spacing(2),
            )
            .padding(3)
            .style(move |_| theme::segmented_wrap(p));

            let theme_picker = container(
                row![
                    button(
                        row![
                            widgets::icon(&props.icons.moon, 12.0, p.text),
                            text(tr(lang, "Sombre", "Dark")).size(12),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 12])
                    .on_press((props.on_set_dark)(true))
                    .style(theme::btn_seg(p, props.dark)),
                    button(
                        row![
                            widgets::icon(&props.icons.sun, 12.0, p.text),
                            text(tr(lang, "Clair", "Light")).size(12),
                        ]
                        .spacing(5)
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 12])
                    .on_press((props.on_set_dark)(false))
                    .style(theme::btn_seg(p, !props.dark)),
                ]
                .spacing(2),
            )
            .padding(3)
            .style(move |_| theme::segmented_wrap(p));

            let prefs_row = row![
                column![
                    text(tr(lang, "Langue", "Language")).size(11.5).color(p.text_dim),
                    lang_picker,
                ]
                .spacing(5),
                Space::new().width(Length::Fill),
                column![
                    text(tr(lang, "Thème", "Theme")).size(11.5).color(p.text_dim),
                    theme_picker,
                ]
                .spacing(5)
                .align_x(Alignment::End),
            ]
            .spacing(12)
            .align_y(Alignment::End)
            .wrap();

            column![points, widgets::hairline_h(p), prefs_row]
                .spacing(14)
                .into()
        }
        1 => {
            let r1 = row![
                info_card(
                    p,
                    &props.icons.home,
                    tr(lang, "Accueil", "Home"),
                    tr(
                        lang,
                        "Lance le mode jeu, optimise sans rien fermer et suis tes gains.",
                        "Start Game Mode, optimize without closing apps, and track savings.",
                    ),
                    Tone::Accent,
                ),
                info_card(
                    p,
                    &props.icons.gamepad,
                    tr(lang, "Mes Jeux", "My Games"),
                    tr(
                        lang,
                        "Choisis tes réglages, whitelists et profils jeu par jeu.",
                        "Customize settings, whitelists, and profiles per game.",
                    ),
                    Tone::Success,
                ),
            ]
            .spacing(10);

            let r2 = row![
                info_card(
                    p,
                    &props.icons.apps,
                    tr(lang, "Applications", "Apps"),
                    tr(
                        lang,
                        "Décide quelles applis fermer ou protéger pendant tes sessions.",
                        "Choose which apps to close or keep protected while gaming.",
                    ),
                    Tone::Protect,
                ),
                info_card(
                    p,
                    &props.icons.bolt,
                    tr(lang, "Nettoyage", "Cleaning"),
                    tr(
                        lang,
                        "Libère la RAM en 1 clic et nettoie tes fichiers temporaires.",
                        "Free RAM in 1 click and clear temporary disk junk.",
                    ),
                    Tone::Warning,
                ),
            ]
            .spacing(10);

            let r3 = row![
                info_card(
                    p,
                    &props.icons.chart,
                    tr(lang, "Système", "System"),
                    tr(
                        lang,
                        "Services Windows sûrs, réseau/DNS et Diagnostic Gamer.",
                        "Safe Windows services, network/DNS tweaks, and Gaming Diagnostics.",
                    ),
                    Tone::Analyze,
                ),
                info_card(
                    p,
                    &props.icons.settings,
                    tr(lang, "Paramètres", "Settings"),
                    tr(
                        lang,
                        "Langue, thème, démarrage Windows, mises à jour et ce guide.",
                        "Language, theme, Windows startup, updates, and this guide.",
                    ),
                    Tone::Neutral,
                ),
            ]
            .spacing(10);

            column![r1, r2, r3].spacing(10).into()
        }
        2 => {
            if let Some(plan) = props.plan {
                let ram_est = plan.estimated_ram_mb;
                let vram_est = plan.estimated_vram_mb;
                let selected_apps_count = props.selected_apps.len();
                let selected_svcs_count = props.selected_services.len();

                let summary_banner = container(
                    row![
                        column![
                            text(if lang == Lang::En {
                                format!(
                                    "+{ram_est} MB RAM · +{vram_est} MB VRAM estimated right now"
                                )
                            } else {
                                format!(
                                    "+{ram_est} Mo RAM · +{vram_est} Mo VRAM récupérables dès maintenant"
                                )
                            })
                            .size(13)
                            .color(p.text),
                            text(if lang == Lang::En {
                                format!(
                                    "{} running detected · {selected_apps_count} safe app(s) & {selected_svcs_count} Windows service(s) selected",
                                    plan.running_detected_count
                                )
                            } else {
                                format!(
                                    "{} en cours détectée(s) · {selected_apps_count} appli(s) sûre(s) & {selected_svcs_count} service(s) Windows sélectionnés",
                                    plan.running_detected_count
                                )
                            })
                            .size(11.3)
                            .color(p.text_dim),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        button(
                            row![
                                widgets::icon(&props.icons.search, 12.0, p.text),
                                text(tr(lang, "Rescanner mon PC", "Rescan PC")).size(11.5),
                            ]
                            .spacing(5)
                            .align_y(Alignment::Center),
                        )
                        .padding([6, 10])
                        .on_press(props.on_rescan.clone())
                        .style(theme::btn_secondary(p)),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([10, 12])
                .width(Length::Fill)
                .style(move |_| theme::alert(p, Tone::Accent));

                // Bandeau rassurant compagnons protégés
                let mut companion_badges = row![].spacing(6);
                for c in &plan.preserved_companions {
                    let lbl = if c.currently_running {
                        format!("{} · {}", c.display_name, tr(lang, "actif", "active"))
                    } else {
                        c.display_name.clone()
                    };
                    companion_badges = companion_badges.push(widgets::pill_badge(
                        p,
                        lbl,
                        Tone::Success,
                        c.currently_running,
                    ));
                }
                let protected_box = container(
                    column![
                        text(tr(
                            lang,
                            "Protégées pour le jeu (non touchées)",
                            "Protected for gaming (untouched)",
                        ))
                        .size(11.8)
                        .color(p.success),
                        companion_badges.wrap(),
                    ]
                    .spacing(6),
                )
                .padding([9, 12])
                .width(Length::Fill)
                .style(move |_| theme::alert(p, Tone::Success));

                // Liste défilable des apps détectées & préventives
                let mut list_col = column![].spacing(5);
                for item in &plan.apps {
                    let checked = props.selected_apps.contains(&item.normalized_name);
                    let meta = if item.currently_running {
                        if item.vram_mb > 0 {
                            format!(
                                "{} · {} {} RAM / {} {} VRAM",
                                tr(lang, "En cours", "Running"),
                                item.ram_mb,
                                tr(lang, "Mo", "MB"),
                                item.vram_mb,
                                tr(lang, "Mo", "MB"),
                            )
                        } else {
                            format!(
                                "{} · {} {} RAM",
                                tr(lang, "En cours", "Running"),
                                item.ram_mb,
                                tr(lang, "Mo", "MB"),
                            )
                        }
                    } else if item.already_armed {
                        tr(lang, "Déjà armée", "Already armed").to_string()
                    } else {
                        tr(lang, "Règle préventive sûre", "Safe preventive rule").to_string()
                    };

                    let check_visual = container(if checked {
                        widgets::icon(&props.icons.check, 11.0, p.on_accent)
                    } else {
                        Space::new().width(11.0).height(11.0).into()
                    })
                    .width(18)
                    .height(18)
                    .align_x(Horizontal::Center)
                    .align_y(Vertical::Center)
                    .style(move |_| theme::check_box_visual(p, checked));

                    let status_tone = if item.currently_running {
                        Tone::Warning
                    } else if item.already_armed {
                        Tone::Success
                    } else {
                        Tone::Neutral
                    };

                    let row_btn = button(
                        row![
                            check_visual,
                            column![
                                row![
                                    text(item.display_name.clone()).size(12.2).color(p.text),
                                    text(item.role.clone()).size(11.0).color(p.text_faint),
                                ]
                                .spacing(6)
                                .align_y(Alignment::Center),
                                text(if lang == Lang::En {
                                    item.reason_en.clone()
                                } else {
                                    item.reason_fr.clone()
                                })
                                .size(10.8)
                                .color(p.text_dim),
                            ]
                            .spacing(1)
                            .width(Length::Fill),
                            widgets::pill_badge(p, meta, status_tone, item.currently_running),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                    )
                    .width(Length::Fill)
                    .padding([7, 10])
                    .on_press((props.on_toggle_app)(item.normalized_name.clone()))
                    .style(theme::btn_row_clickable(p, checked, item.currently_running));

                    list_col = list_col.push(row_btn);
                }

                let scroll_list = scrollable(list_col)
                    .height(Length::Fixed(180.0))
                    .width(Length::Fill)
                    .style(theme::scrollable_style(p));

                let mut svc_pills = row![].spacing(6);
                for svc in &plan.services {
                    if !svc.recommended && !svc.currently_running {
                        continue;
                    }
                    let selected = props.selected_services.contains(&svc.name);
                    let lbl = if svc.currently_running {
                        format!("{} •", svc.display_name)
                    } else {
                        svc.display_name.clone()
                    };
                    svc_pills = svc_pills.push(
                        button(text(lbl).size(10.8))
                            .padding([4, 8])
                            .on_press((props.on_toggle_service)(svc.name.clone()))
                            .style(theme::btn_pill(p, selected)),
                    );
                }
                let svc_section = column![
                    text(tr(
                        lang,
                        "Services Windows sûrs (arrêt temporaire en jeu) :",
                        "Safe Windows services (paused while gaming):",
                    ))
                    .size(11.0)
                    .color(p.text_dim),
                    svc_pills.wrap(),
                ]
                .spacing(4);

                let defaults_toggle = toggler(props.apply_defaults)
                    .label(tr(
                        lang,
                        "Appliquer aussi les réglages recommandés (mode auto, relance auto, RAM auto, réduction tray)",
                        "Also apply recommended settings (auto mode, auto relaunch, auto RAM clean, minimize to tray)",
                    ))
                    .size(18.0)
                    .text_size(11.8)
                    .on_toggle(props.on_toggle_defaults)
                    .style(theme::toggler_style(p));

                let apply_row = row![
                    defaults_toggle,
                    Space::new().width(Length::Fill),
                    button(
                        row![
                            widgets::icon(
                                &props.icons.check,
                                13.0,
                                if props.applied_now {
                                    Color::WHITE
                                } else {
                                    p.on_accent
                                },
                            ),
                            text(if props.applied_now {
                                tr(lang, "Config appliquée ✓", "Config applied ✓")
                            } else {
                                tr(lang, "Appliquer la config d'Opti", "Apply Opti's config")
                            })
                            .size(12.2)
                            .wrapping(text::Wrapping::None),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([8, 14])
                    .on_press(props.on_apply_plan.clone())
                    .style(move |t, s| {
                        if props.applied_now {
                            theme::btn_semantic_solid(p.success, Color::WHITE, 8.0)(t, s)
                        } else {
                            theme::btn_semantic_solid(p.accent, p.on_accent, 8.0)(t, s)
                        }
                    }),
                ]
                .spacing(10)
                .align_y(Alignment::Center)
                .wrap();

                column![summary_banner, protected_box, scroll_list, svc_section, apply_row]
                    .spacing(10)
                    .into()
            } else {
                container(
                    column![
                        text(tr(
                            lang,
                            "Analyse en cours de tes applications et services Windows…",
                            "Scanning your running apps and Windows services…",
                        ))
                        .size(13)
                        .color(p.text),
                        text(tr(
                            lang,
                            "Opti identifie les programmes sûrs à fermer tout en protégeant Discord, Spotify, Blitz.gg, Overwolf et Valorant Tracker.",
                            "Opti is identifying safe background apps while protecting Discord, Spotify, Blitz.gg, Overwolf, and Valorant Tracker.",
                        ))
                        .size(11.8)
                        .color(p.text_dim),
                    ]
                    .spacing(6)
                    .align_x(Alignment::Center),
                )
                .padding(28)
                .width(Length::Fill)
                .align_x(Horizontal::Center)
                .style(move |_| theme::empty_box(p))
                .into()
            }
        }
        3 => column![
            info_card(
                p,
                &props.icons.shield,
                tr(lang, "1. Zéro effort au quotidien", "1. Zero daily effort"),
                tr(
                    lang,
                    "Ferme simplement la fenêtre : DFWOptimizer reste actif à ~2,7 Mo dans les icônes cachées et s'active tout seul quand un jeu démarre.",
                    "Simply close the window: DFWOptimizer stays in your tray at ~2.7 MB RAM and activates automatically when a game starts.",
                ),
                Tone::Success,
            ),
            info_card(
                p,
                &props.icons.bolt,
                tr(
                    lang,
                    "2. Les 2 boutons de l'Accueil",
                    "2. The 2 Home buttons",
                ),
                tr(
                    lang,
                    "« Activer le mode jeu » ferme tes applis armées et optimise tout. « Optimiser sans fermer d'app » nettoie RAM/VRAM/réseau/disque en gardant tes fenêtres ouvertes.",
                    "\"Enable Game Mode\" closes armed apps and optimizes everything. \"Optimize without closing apps\" cleans RAM/VRAM/network/disk while keeping windows open.",
                ),
                Tone::Accent,
            ),
            info_card(
                p,
                &props.icons.gamepad,
                tr(
                    lang,
                    "3. Raccourcis & réglages fins",
                    "3. Shortcuts & fine tuning",
                ),
                tr(
                    lang,
                    "Utilise Ctrl+Shift+M pour vider la RAM en jeu, ou clic droit sur l'icône près de l'horloge. Tu peux tout ajuster dans Applications et Mes Jeux.",
                    "Press Ctrl+Shift+M to purge RAM anytime, or right-click the tray icon. Fine-tune everything anytime in Apps and My Games.",
                ),
                Tone::Protect,
            ),
        ]
        .spacing(10)
        .into(),
        _ => {
            let stats = row![
                widgets::stat_card(
                    p,
                    tr(lang, "APPLIS ARMÉES", "ARMED APPS"),
                    props.armed_apps_count.to_string(),
                    tr(lang, "Fermées puis rouvertes", "Closed then reopened").to_string(),
                ),
                widgets::stat_card(
                    p,
                    tr(lang, "SERVICES SÛRS", "SAFE SERVICES"),
                    props.armed_services_count.to_string(),
                    tr(lang, "Mis en pause en jeu", "Paused while gaming").to_string(),
                ),
                widgets::stat_card(
                    p,
                    tr(lang, "MODE AUTO", "AUTO MODE"),
                    if props.auto_mode {
                        tr(lang, "Actif", "On").to_string()
                    } else {
                        tr(lang, "Manuel", "Manual").to_string()
                    },
                    tr(lang, "Détection des jeux", "Game detection").to_string(),
                ),
            ]
            .spacing(10);

            let admin_box = container(
                row![
                    column![
                        text(tr(lang, "Statut administrateur", "Administrator status"))
                            .size(12.5)
                            .color(p.text),
                        text(if props.elevated {
                            tr(
                                lang,
                                "Tous les modules (RAM, services, alimentation, réseau) sont actifs.",
                                "All modules (RAM, services, power plan, network) are fully active.",
                            )
                        } else {
                            tr(
                                lang,
                                "Mode standard : relance en Admin pour activer le nettoyeur RAM et les services Windows.",
                                "Standard mode: relaunch as Admin to enable RAM cleaning and Windows services.",
                            )
                        })
                        .size(11.4)
                        .color(p.text_dim),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    if props.elevated {
                        widgets::pill_badge(p, "Admin".to_string(), Tone::Success, true)
                    } else {
                        button(text(tr(lang, "Relancer en Admin", "Relaunch as Admin")).size(11.8))
                            .padding([6, 12])
                            .on_press(props.on_relaunch_admin.clone())
                            .style(theme::btn_semantic_soft(
                                p.restore_soft,
                                p.restore,
                                p.restore_border,
                                p.restore,
                                Color::from_rgb8(4, 18, 22),
                                8.0,
                            ))
                            .into()
                    },
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([10, 12])
            .width(Length::Fill)
            .style(move |_| theme::alert(p, if props.elevated { Tone::Success } else { Tone::Warning }));

            let hint = text(tr(
                lang,
                "Opti reste sur l'écran d'accueil, et ce tutoriel peut être relancé à tout moment depuis Paramètres.",
                "Opti stays on your Home screen, and you can relaunch this tutorial anytime from Settings.",
            ))
            .size(11.6)
            .color(p.text_dim);

            column![stats, admin_box, hint].spacing(12).into()
        }
    };

    // Progress dots
    let mut dots = row![].spacing(6).align_y(Alignment::Center);
    for i in 0..total {
        let active = i == step;
        let done = i < step;
        let dot_color = if active {
            p.accent
        } else if done {
            p.success
        } else {
            p.border_strong
        };
        dots = dots.push(
            container(Space::new().width(if active { 18.0 } else { 7.0 }).height(7.0))
                .style(move |_| theme::dot_box(dot_color)),
        );
    }

    let footer_left = row![
        dots,
        text(format!("{}/{}", step + 1, total))
            .size(11.0)
            .color(p.text_faint),
    ]
    .spacing(10)
    .align_y(Alignment::Center);

    let mut footer_right = row![].spacing(8).align_y(Alignment::Center);
    if step == 0 {
        footer_right = footer_right.push(
            button(text(tr(lang, "Passer", "Skip")).size(12.0).color(p.text_dim))
                .padding([7, 12])
                .on_press(props.on_skip.clone())
                .style(theme::btn_ghost(p)),
        );
    } else {
        footer_right = footer_right.push(
            button(text(tr(lang, "Retour", "Back")).size(12.0))
                .padding([7, 12])
                .on_press(props.on_prev.clone())
                .style(theme::btn_secondary(p)),
        );
    }

    if step + 1 < total {
        footer_right = footer_right.push(
            button(
                text(tr(lang, "Suivant", "Next"))
                    .size(12.2)
                    .color(p.on_accent),
            )
            .padding([7, 16])
            .on_press(props.on_next.clone())
            .style(theme::btn_semantic_solid(p.accent, p.on_accent, 8.0)),
        );
    } else {
        footer_right = footer_right.push(
            button(text(tr(lang, "Affiner mes applis", "Refine my apps")).size(12.0))
                .padding([7, 12])
                .on_press(props.on_refine_apps.clone())
                .style(theme::btn_secondary(p)),
        );
        footer_right = footer_right.push(
            button(
                text(tr(lang, "Terminer", "Finish"))
                    .size(12.2)
                    .color(Color::WHITE),
            )
            .padding([7, 18])
            .on_press(props.on_finish.clone())
            .style(theme::btn_semantic_solid(p.success, Color::WHITE, 8.0)),
        );
    }

    let footer = row![
        footer_left,
        Space::new().width(Length::Fill),
        footer_right,
    ]
    .align_y(Alignment::Center);

    let card = container(
        column![
            top_header,
            widgets::hairline_h(p),
            step_body,
            widgets::hairline_h(p),
            footer,
        ]
        .spacing(14),
    )
    .padding(22)
    .max_width(760.0)
    .width(Length::Fill)
    .style(move |_| theme::modal_card(p));

    container(card)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center)
        .padding(20)
        .style(move |_| theme::modal_backdrop(p))
        .into()
}
