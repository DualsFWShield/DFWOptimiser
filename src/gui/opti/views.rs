//! Composants UI `iced` pour **Opti** :
//! - Strictement **un seul Opti visible** à la fois (sidebar/topbar utilisent l'icône `sparkles` ;
//!   les avatars d'arrière-plan sont masqués quand une modale Opti est ouverte).
//! - Toujours en mode **Complet** (plus de mode compact ni bouton de réduction).
//! - Onglet **Chat Opti** capable d'exécuter les actions demandées par l'utilisateur.

use crate::auto_config::{self, AutoConfigurePlan, OptiPreset};
use crate::gui::opti::advisor::{
    OptiActionBtn, OptiContextBanner, OptiHealthReport, OptiTabGuide,
};
use crate::gui::opti::avatar::animated_avatar;
use crate::gui::opti::chat::{self, ChatSender, OptiChatMessage};
use crate::gui::opti::{OptiAction, OptiAnimState, OptiHubTab, OptiMood};
use crate::gui::theme::{self, Palette, Tone};
use crate::gui::widgets::{self, IconHandles};
use crate::i18n::{tr, Lang};
use iced::alignment::{Horizontal, Vertical};
use iced::widget::{
    button, column, container, row, scrollable, text, text_input, toggler, tooltip, Space,
};
use iced::{Alignment, Color, Element, Length};
use std::collections::HashSet;
use std::time::Duration;

fn mood_tone(mood: OptiMood) -> Tone {
    match mood {
        OptiMood::Happy | OptiMood::Scanning => Tone::Accent,
        OptiMood::Gaming | OptiMood::Proud => Tone::Success,
        OptiMood::Alert => Tone::Warning,
        OptiMood::Thinking => Tone::Analyze,
        OptiMood::Sleepy => Tone::Neutral,
    }
}

fn action_button<'a, M: Clone + 'a>(
    p: Palette,
    btn_spec: &OptiActionBtn,
    on_action: &impl Fn(OptiAction) -> M,
    compact: bool,
) -> Element<'a, M> {
    let fg = if btn_spec.primary {
        p.on_accent
    } else {
        p.text
    };
    let accent = btn_spec.primary;
    let label = btn_spec.label.clone();
    let msg = on_action(btn_spec.action.clone());
    button(
        text(label)
            .size(if compact { 11.0 } else { 11.5 })
            .color(fg)
            .wrapping(text::Wrapping::None)
            .align_x(Horizontal::Center),
    )
    .padding(if compact { [4, 9] } else { [6, 11] })
    .on_press(msg)
    .style(move |t, s| {
        if accent {
            theme::btn_semantic_solid(p.accent, p.on_accent, 8.0)(t, s)
        } else {
            theme::btn_secondary(p)(t, s)
        }
    })
    .into()
}

pub fn avatar_slot<'a, M: Clone + 'static>(
    show_avatar: bool,
    mood: OptiMood,
    anim: OptiAnimState,
    dark: bool,
    size: f32,
    on_press: Option<M>,
) -> Element<'a, M> {
    if show_avatar {
        animated_avatar(mood, anim, dark, size, true, on_press)
    } else {
        Space::new().width(size).height(size).into()
    }
}

pub struct OptiCardProps<M> {
    pub banner: OptiContextBanner,
    pub anim: OptiAnimState,
    pub dark: bool,
    pub show_avatar: bool,
    pub health_score: u8,
    pub lang: Lang,
    pub inner_w: f32,
    pub on_poke: M,
    pub on_open_hub: M,
    pub on_action: fn(OptiAction) -> M,
}

pub fn view_home_card<'a, M: Clone + 'static>(
    p: Palette,
    props: OptiCardProps<M>,
) -> Element<'a, M> {
    let lang = props.lang;
    let tone = mood_tone(props.banner.mood);
    let score_tone = if props.health_score >= 80 {
        Tone::Success
    } else if props.health_score >= 55 {
        Tone::Warning
    } else {
        Tone::Danger
    };

    let score_pill = button(widgets::pill_badge(
        p,
        if lang == Lang::En {
            format!("Health {}/100", props.health_score)
        } else {
            format!("Santé {}/100", props.health_score)
        },
        score_tone,
        true,
    ))
    .padding(0)
    .on_press(props.on_open_hub.clone())
    .style(theme::btn_ghost(p));

    let body = column![
        row![
            text(props.banner.title.clone()).size(13.8).color(p.text),
            widgets::pill_badge(p, props.banner.badge.clone(), tone, true),
            score_pill,
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        text(props.banner.message.clone())
            .size(12.2)
            .color(p.text_dim),
    ]
    .spacing(4)
    .width(Length::Fill);

    let mut buttons = row![].spacing(7).align_y(Alignment::Center);
    for a in &props.banner.actions {
        buttons = buttons.push(action_button(p, a, &props.on_action, false));
    }
    if !props
        .banner
        .actions
        .iter()
        .any(|a| matches!(a.action, OptiAction::OpenHub(_)))
    {
        let hub_btn = OptiActionBtn::secondary(
            tr(lang, "Chat Opti", "Chat Opti"),
            OptiAction::OpenHub(OptiHubTab::Chat),
        );
        buttons = buttons.push(action_button(p, &hub_btn, &props.on_action, false));
    }
    let buttons = buttons.wrap();

    let av_size = if props.inner_w >= 760.0 { 60.0 } else { 54.0 };
    let av = avatar_slot(
        props.show_avatar,
        props.banner.mood,
        props.anim,
        props.dark,
        av_size,
        Some(props.on_poke),
    );

    let content: Element<'a, M> = if props.inner_w >= 820.0 {
        row![av, body, buttons]
            .spacing(14)
            .align_y(Alignment::Center)
            .into()
    } else {
        column![
            row![av, body].spacing(12).align_y(Alignment::Center),
            buttons,
        ]
        .spacing(10)
        .into()
    };

    container(content)
        .padding([12, 16])
        .width(Length::Fill)
        .style(move |_| theme::opti_strip(p, tone))
        .into()
}

pub struct ContextStripProps<M> {
    pub banner: OptiContextBanner,
    pub guide: OptiTabGuide,
    pub guide_open: bool,
    pub show_avatar: bool,
    pub anim: OptiAnimState,
    pub dark: bool,
    pub lang: Lang,
    pub inner_w: f32,
    pub on_poke: M,
    pub on_toggle_guide: M,
    pub on_action: fn(OptiAction) -> M,
}

pub fn view_context_strip<'a, M: Clone + 'static>(
    p: Palette,
    props: ContextStripProps<M>,
) -> Element<'a, M> {
    let lang = props.lang;
    let tone = mood_tone(props.banner.mood);
    let guide_open = props.guide_open;

    // Bouton `?` parfaitement centré horizontalement et verticalement dans 28x28
    let help_btn = tooltip(
        button(
            container(
                text("?")
                    .size(12.5)
                    .color(if guide_open { p.accent } else { p.text_dim }),
            )
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Horizontal::Center)
            .align_y(Vertical::Center),
        )
        .width(28)
        .height(28)
        .padding(0)
        .on_press(props.on_toggle_guide)
        .style(move |t, s| {
            if guide_open {
                theme::btn_nav(p, true)(t, s)
            } else {
                theme::btn_secondary(p)(t, s)
            }
        }),
        container(
            text(tr(
                lang,
                "Mini-guide de cet onglet",
                "Mini-guide for this tab",
            ))
            .size(11.0)
            .color(p.text),
        )
        .padding([5, 9])
        .style(move |_| theme::tooltip_box(p)),
        tooltip::Position::Top,
    )
    .delay(Duration::from_millis(280));

    let body = column![
        row![
            text(props.banner.title.clone()).size(13.0).color(p.text),
            widgets::pill_badge(p, props.banner.badge.clone(), tone, true),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        text(props.banner.message.clone())
            .size(11.8)
            .color(p.text_dim),
    ]
    .spacing(3)
    .width(Length::Fill);

    let mut act_row = row![].spacing(7).align_y(Alignment::Center);
    for a in &props.banner.actions {
        act_row = act_row.push(action_button(p, a, &props.on_action, false));
    }
    act_row = act_row.push(help_btn);

    let av = avatar_slot(
        props.show_avatar,
        props.banner.mood,
        props.anim,
        props.dark,
        54.0,
        Some(props.on_poke),
    );

    let header_bar: Element<'a, M> = if props.inner_w >= 760.0 {
        row![av, body, act_row.wrap()]
            .spacing(12)
            .align_y(Alignment::Center)
            .into()
    } else {
        column![
            row![av, body].spacing(10).align_y(Alignment::Center),
            act_row.wrap(),
        ]
        .spacing(8)
        .into()
    };

    let mut stack_col = column![container(header_bar)
        .padding([10, 14])
        .width(Length::Fill)
        .style(move |_| theme::opti_strip(p, tone))]
    .spacing(6)
    .width(Length::Fill);

    if props.guide_open {
        let mut bullets =
            column![text(props.guide.title.clone()).size(12.2).color(p.text)].spacing(4);
        for (fr, en) in &props.guide.bullets {
            bullets = bullets.push(
                text(format!("• {}", tr(lang, fr, en)))
                    .size(11.4)
                    .color(p.text_dim),
            );
        }
        stack_col = stack_col.push(
            container(bullets)
                .padding([10, 14])
                .width(Length::Fill)
                .style(move |_| theme::opti_guide_box(p)),
        );
    }

    stack_col.into()
}

/// Raccourci sidebar sans second visage Opti (utilise l'icône `sparkles`).
#[allow(clippy::too_many_arguments)]
pub fn view_sidebar_widget<'a, M: Clone + 'static>(
    p: Palette,
    icons: &'a IconHandles,
    score: u8,
    urgent_count: usize,
    rail: bool,
    lang: Lang,
    on_open_hub: M,
) -> Element<'a, M> {
    let has_alert = urgent_count > 0;
    let icon_fg = if has_alert { p.warning } else { p.accent };
    let tip = if lang == Lang::En {
        if has_alert {
            format!("Opti Chat & Checkup — Health {score}/100 ({urgent_count} tip(s))")
        } else {
            format!("Opti Chat & Checkup — Health {score}/100")
        }
    } else if has_alert {
        format!("Chat & Bilan Opti — Santé {score}/100 ({urgent_count} conseil(s))")
    } else {
        format!("Chat & Bilan Opti — Santé {score}/100")
    };

    let content: Element<'a, M> = if rail {
        container(widgets::icon(&icons.sparkles, 18.0, icon_fg))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Horizontal::Center)
            .align_y(Vertical::Center)
            .into()
    } else {
        let mut r = row![
            container(widgets::icon(&icons.sparkles, 16.0, icon_fg))
                .padding(6)
                .style(move |_| theme::badge(
                    p,
                    if has_alert { Tone::Warning } else { Tone::Accent }
                )),
            column![
                text(tr(lang, "Chat Opti", "Opti Chat"))
                    .size(12.2)
                    .color(p.text),
                text(if lang == Lang::En {
                    format!("Health {score}/100")
                } else {
                    format!("Santé {score}/100")
                })
                .size(10.8)
                .color(if has_alert { p.warning } else { p.text_dim }),
            ]
            .spacing(1)
            .width(Length::Fill),
        ]
        .spacing(8)
        .align_y(Alignment::Center);
        if has_alert {
            r = r.push(widgets::pill_badge(
                p,
                urgent_count.to_string(),
                Tone::Warning,
                false,
            ));
        }
        r.into()
    };

    let btn = button(content)
        .width(if rail {
            Length::Fixed(44.0)
        } else {
            Length::Fill
        })
        .height(if rail {
            Length::Fixed(40.0)
        } else {
            Length::Shrink
        })
        .padding(if rail { [0, 0] } else { [7, 9] })
        .on_press(on_open_hub)
        .style(theme::opti_sidebar_btn(p, has_alert));

    tooltip(
        btn,
        container(text(tip).size(11.2).color(p.text))
            .padding([5, 9])
            .style(move |_| theme::tooltip_box(p)),
        tooltip::Position::Right,
    )
    .delay(Duration::from_millis(280))
    .into()
}

/// Raccourci topbar compact (< 660 px) sans second visage Opti.
#[allow(clippy::too_many_arguments)]
pub fn view_topbar_button<'a, M: Clone + 'static>(
    p: Palette,
    icons: &'a IconHandles,
    score: u8,
    urgent_count: usize,
    lang: Lang,
    on_open_hub: M,
) -> Element<'a, M> {
    let has_alert = urgent_count > 0;
    let icon_fg = if has_alert { p.warning } else { p.accent };
    let tip = if lang == Lang::En {
        format!("Opti Chat — Health {score}/100")
    } else {
        format!("Chat Opti — Santé {score}/100")
    };
    let btn = button(
        container(widgets::icon(&icons.sparkles, 16.0, icon_fg))
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Horizontal::Center)
            .align_y(Vertical::Center),
    )
    .width(32)
    .height(32)
    .padding(0)
    .on_press(on_open_hub)
    .style(theme::opti_sidebar_btn(p, has_alert));

    tooltip(
        btn,
        container(text(tip).size(11.0).color(p.text))
            .padding([5, 9])
            .style(move |_| theme::tooltip_box(p)),
        tooltip::Position::Bottom,
    )
    .delay(Duration::from_millis(280))
    .into()
}

pub struct HubModalProps<'a, M> {
    pub icons: &'a IconHandles,
    pub anim: OptiAnimState,
    pub dark: bool,
    pub lang: Lang,
    pub tab: OptiHubTab,
    pub chat_mood: Option<OptiMood>,
    pub health: OptiHealthReport,
    pub chat_input: &'a str,
    pub chat_messages: &'a [OptiChatMessage],
    pub plan: Option<&'a AutoConfigurePlan>,
    pub on_close: M,
    pub on_poke: M,
    pub on_tab: fn(OptiHubTab) -> M,
    pub on_chat_input: fn(String) -> M,
    pub on_chat_send: M,
    pub on_chat_prompt: fn(String) -> M,
    pub on_chat_clear: M,
    pub on_action: fn(OptiAction) -> M,
}

pub fn view_hub_modal<'a, M: Clone + 'static>(
    p: Palette,
    props: HubModalProps<'a, M>,
) -> Element<'a, M> {
    let lang = props.lang;
    let header_mood = match props.tab {
        OptiHubTab::Chat => props.chat_mood.unwrap_or(OptiMood::Happy),
        OptiHubTab::Presets => OptiMood::Scanning,
        OptiHubTab::Checkup => props.health.mood,
    };
    let score_tone = if props.health.score >= 80 {
        Tone::Success
    } else if props.health.score >= 55 {
        Tone::Warning
    } else {
        Tone::Danger
    };

    let header = row![
        animated_avatar(
            header_mood,
            props.anim,
            props.dark,
            60.0,
            true,
            Some(props.on_poke),
        ),
        column![
            row![
                text(tr(lang, "Centre d'aide Opti", "Opti Help Center"))
                    .size(19)
                    .color(p.text),
                widgets::pill_badge(
                    p,
                    if lang == Lang::En {
                        format!("Health {}/100", props.health.score)
                    } else {
                        format!("Santé {}/100", props.health.score)
                    },
                    score_tone,
                    true,
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .wrap(),
            text(props.health.summary.clone())
                .size(12.0)
                .color(p.text_dim),
        ]
        .spacing(3)
        .width(Length::Fill),
        button(widgets::icon(&props.icons.x, 15.0, p.text_dim))
            .padding(6)
            .on_press(props.on_close.clone())
            .style(theme::btn_ghost(p)),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let tabs = container(
        row![
            button(
                text(tr(lang, "Chat Opti", "Opti Chat"))
                    .size(12.0)
                    .color(if props.tab == OptiHubTab::Chat {
                        p.text
                    } else {
                        p.text_dim
                    }),
            )
            .padding([6, 12])
            .on_press((props.on_tab)(OptiHubTab::Chat))
            .style(theme::btn_seg(p, props.tab == OptiHubTab::Chat)),
            button(
                text(tr(lang, "Bilan Santé", "Health Checkup"))
                    .size(12.0)
                    .color(if props.tab == OptiHubTab::Checkup {
                        p.text
                    } else {
                        p.text_dim
                    }),
            )
            .padding([6, 12])
            .on_press((props.on_tab)(OptiHubTab::Checkup))
            .style(theme::btn_seg(p, props.tab == OptiHubTab::Checkup)),
            button(
                text(tr(lang, "Profils & Presets", "Profiles & Presets"))
                    .size(12.0)
                    .color(if props.tab == OptiHubTab::Presets {
                        p.text
                    } else {
                        p.text_dim
                    }),
            )
            .padding([6, 12])
            .on_press((props.on_tab)(OptiHubTab::Presets))
            .style(theme::btn_seg(p, props.tab == OptiHubTab::Presets)),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let body: Element<'a, M> = match props.tab {
        OptiHubTab::Chat => {
            let mut msg_col = column![].spacing(8).width(Length::Fill).padding(12);
            for msg in props.chat_messages {
                match msg.sender {
                    ChatSender::User => {
                        let bubble = container(text(msg.text.clone()).size(12.2).color(p.text))
                            .padding([8, 12])
                            .max_width(520.0)
                            .style(move |_| theme::chat_bubble_user(p));
                        msg_col = msg_col.push(
                            row![Space::new().width(Length::Fill), bubble].width(Length::Fill),
                        );
                    }
                    ChatSender::Opti => {
                        let mut inner = column![].spacing(5);
                        if let Some(ref badge) = msg.executed_badge {
                            inner = inner.push(widgets::pill_badge(
                                p,
                                format!("✓ {badge}"),
                                Tone::Success,
                                false,
                            ));
                        }
                        inner = inner.push(text(msg.text.clone()).size(12.2).color(p.text));
                        if !msg.actions.is_empty() {
                            let mut btns = row![].spacing(6);
                            for a in &msg.actions {
                                btns = btns.push(action_button(p, a, &props.on_action, true));
                            }
                            inner = inner.push(btns.wrap());
                        }
                        let bubble = container(inner)
                            .padding([9, 12])
                            .max_width(560.0)
                            .style(move |_| theme::chat_bubble_opti(p));
                        msg_col = msg_col.push(
                            row![bubble, Space::new().width(Length::Fill)].width(Length::Fill),
                        );
                    }
                }
            }

            let feed = container(
                scrollable(msg_col)
                    .anchor_bottom()
                    .height(Length::Fixed(300.0))
                    .width(Length::Fill)
                    .style(theme::scrollable_style(p)),
            )
            .width(Length::Fill)
            .style(move |_| theme::chat_surface(p));

            let mut col = column![feed].spacing(8).width(Length::Fill);

            // Discrètes suggestions de démarrage quand la conversation est vide / à l'accueil
            if props.chat_messages.len() <= 1 {
                let mut starters = row![].spacing(6);
                for prompt in chat::starter_prompts(lang) {
                    starters = starters.push(
                        button(text(prompt).size(11.0))
                            .padding([4, 10])
                            .on_press((props.on_chat_prompt)(prompt.to_string()))
                            .style(theme::btn_secondary(p)),
                    );
                }
                col = col.push(starters.wrap());
            }

            let can_send = !props.chat_input.trim().is_empty();
            let input_row = row![
                text_input(
                    tr(
                        lang,
                        "Parle à Opti (ex. « quelle app consomme le plus ? », « vire les apps inutiles »)…",
                        "Talk to Opti (e.g. \"which app uses the most?\", \"kill useless apps\")…",
                    ),
                    props.chat_input,
                )
                .on_input(props.on_chat_input)
                .on_submit(props.on_chat_send.clone())
                .padding([8, 12])
                .size(12.4)
                .width(Length::Fill)
                .style(theme::text_input_style(p)),
                button(
                    text(tr(lang, "Envoyer", "Send"))
                        .size(12.2)
                        .color(p.on_accent),
                )
                .padding([8, 14])
                .on_press_maybe(can_send.then_some(props.on_chat_send))
                .style(theme::btn_semantic_solid(p.accent, p.on_accent, 8.0)),
                button(
                    container(widgets::icon(&props.icons.trash, 14.0, p.text_dim))
                        .width(Length::Fill)
                        .height(Length::Fill)
                        .align_x(Horizontal::Center)
                        .align_y(Vertical::Center),
                )
                .width(34)
                .height(34)
                .padding(0)
                .on_press(props.on_chat_clear)
                .style(theme::btn_ghost(p)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            col.push(input_row).into()
        }
        OptiHubTab::Checkup => {
            let bundle_bar = container(
                row![
                    column![
                        text(tr(
                            lang,
                            "Tout régler en sécurité (recommandé)",
                            "Apply safe baseline (recommended)",
                        ))
                        .size(12.8)
                        .color(p.text),
                        text(tr(
                            lang,
                            "Applique le profil Équilibré (compagnons protégés) et purge la RAM si tu es en Admin.",
                            "Applies the Balanced preset (companions safe) and cleans RAM if elevated.",
                        ))
                        .size(11.3)
                        .color(p.text_dim),
                    ]
                    .spacing(2)
                    .width(Length::Fill),
                    action_button(
                        p,
                        &OptiActionBtn::primary(
                            tr(lang, "Tout optimiser en sécurité", "Optimize safely"),
                            OptiAction::SafeOptimizeBundle,
                        ),
                        &props.on_action,
                        false,
                    ),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding([10, 14])
            .width(Length::Fill)
            .style(move |_| theme::alert(p, Tone::Accent));

            let mut list = column![].spacing(6).width(Length::Fill);
            for item in &props.health.items {
                let ic_tone = if item.ok { Tone::Success } else { Tone::Warning };
                let (_, _, fg) = ic_tone.colors(p);
                let ic = if item.ok {
                    &props.icons.check
                } else {
                    &props.icons.warn
                };
                let mut r = row![
                    container(widgets::icon(ic, 14.0, fg))
                        .padding(6)
                        .style(move |_| theme::badge(p, ic_tone)),
                    column![
                        text(item.title.clone()).size(12.3).color(p.text),
                        text(item.detail.clone()).size(11.1).color(p.text_dim),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center);
                if let Some(ref act) = item.action {
                    r = r.push(action_button(p, act, &props.on_action, true));
                }
                let is_warn = !item.ok;
                list = list.push(
                    container(r)
                        .padding([8, 12])
                        .width(Length::Fill)
                        .style(move |_| theme::list_row(p, false, is_warn)),
                );
            }

            column![
                bundle_bar,
                scrollable(list)
                    .height(Length::Fixed(300.0))
                    .width(Length::Fill)
                    .style(theme::scrollable_style(p)),
            ]
            .spacing(10)
            .into()
        }
        OptiHubTab::Presets => {
            let preset_defs: &[(OptiPreset, &str, &str, &str, &str, bool)] = &[
                (
                    OptiPreset::Soft,
                    tr(lang, "Doux / Safe", "Soft / Safe"),
                    tr(
                        lang,
                        "Widgets & utilitaires légers uniquement. Tes navigateurs et IDE restent ouverts.",
                        "Widgets & light helpers only. Browsers and IDEs stay open.",
                    ),
                    tr(lang, "Perturbation minimale", "Minimal disruption"),
                    tr(lang, "Appliquer Doux", "Apply Soft"),
                    false,
                ),
                (
                    OptiPreset::Balanced,
                    tr(lang, "Équilibré (Recommandé)", "Balanced (Recommended)"),
                    tr(
                        lang,
                        "Plan sûr complet d'Opti : applis gourmandes armées, services sûrs, RAM auto et relance auto.",
                        "Full safe plan: heavy background apps, safe services, auto RAM, and auto relaunch.",
                    ),
                    tr(lang, "Meilleur compromis", "Best balance"),
                    tr(lang, "Appliquer Équilibré", "Apply Balanced"),
                    true,
                ),
                (
                    OptiPreset::Competitive,
                    tr(lang, "Compétitif / Max FPS", "Competitive / Max FPS"),
                    tr(
                        lang,
                        "Toutes les applis STK non-compagnons + services sûrs (hors Spooler) + réseau auto + tray auto en jeu.",
                        "All non-companion STK apps + safe services (excl. Spooler) + auto network + auto tray in game.",
                    ),
                    tr(lang, "Focus performances", "Max performance"),
                    tr(lang, "Appliquer Compétitif", "Apply Competitive"),
                    false,
                ),
            ];

            let mut cards = column![].spacing(8).width(Length::Fill);
            for (preset, title, desc, tag, btn_lbl, rec) in preset_defs {
                let preview = props.plan.map(|pl| {
                    let (a, s, ram, vram) = auto_config::preset_preview_counts(*preset, pl);
                    if lang == Lang::En {
                        format!("{a} app(s) · {s} svc · +{ram} MB RAM / +{vram} MB VRAM")
                    } else {
                        format!("{a} appli(s) · {s} svc · +{ram} Mo RAM / +{vram} Mo VRAM")
                    }
                });

                let mut left = column![
                    row![
                        text(*title).size(13.2).color(p.text),
                        widgets::pill_badge(
                            p,
                            (*tag).to_string(),
                            if *rec { Tone::Success } else { Tone::Neutral },
                            *rec,
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .wrap(),
                    text(*desc).size(11.4).color(p.text_dim),
                ]
                .spacing(3)
                .width(Length::Fill);
                if let Some(prev) = preview {
                    left = left.push(text(prev).size(11.0).color(p.accent));
                }

                let act = if *rec {
                    OptiActionBtn::primary(*btn_lbl, OptiAction::ApplyOptiPreset(*preset))
                } else {
                    OptiActionBtn::secondary(*btn_lbl, OptiAction::ApplyOptiPreset(*preset))
                };

                let is_rec = *rec;
                cards = cards.push(
                    container(
                        row![left, action_button(p, &act, &props.on_action, false)]
                            .spacing(12)
                            .align_y(Alignment::Center),
                    )
                    .padding([12, 14])
                    .width(Length::Fill)
                    .style(move |_| theme::opti_preset_card(p, is_rec)),
                );
            }

            let shield_note = container(
                text(tr(
                    lang,
                    "Double garde active : Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv et ta Whitelist ne sont JAMAIS fermés par aucun preset.",
                    "Double guard active: Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, Medal.tv, and your Whitelist are NEVER closed by any preset.",
                ))
                .size(11.3)
                .color(p.success),
            )
            .padding([8, 12])
            .width(Length::Fill)
            .style(move |_| theme::alert(p, Tone::Success));

            column![cards, shield_note].spacing(10).into()
        }
    };

    let card = container(
        column![
            header,
            tabs,
            widgets::hairline_h(p),
            body,
            widgets::hairline_h(p),
            row![
                text(tr(
                    lang,
                    "Astuce : appuie sur Échap pour fermer · 100 % local, zéro cloud.",
                    "Tip: press Esc to close · 100% local, zero cloud.",
                ))
                .size(11.0)
                .color(p.text_faint),
                Space::new().width(Length::Fill),
                button(text(tr(lang, "Fermer", "Close")).size(12.0))
                    .padding([6, 14])
                    .on_press(props.on_close)
                    .style(theme::btn_secondary(p)),
            ]
            .align_y(Alignment::Center),
        ]
        .spacing(12),
    )
    .padding(20)
    .max_width(820.0)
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

pub struct OnboardingProps<'a, M> {
    pub icons: &'a IconHandles,
    pub anim: OptiAnimState,
    pub dark: bool,
    pub lang: Lang,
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
    pub on_poke: M,
    pub on_set_lang: fn(Lang) -> M,
    pub on_set_dark: fn(bool) -> M,
    pub on_toggle_app: fn(String) -> M,
    pub on_toggle_service: fn(String) -> M,
    pub on_toggle_defaults: fn(bool) -> M,
    pub on_select_preset: fn(OptiPreset) -> M,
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
    icon_handle: &iced::widget::svg::Handle,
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

pub fn view_onboarding_modal<'a, M: Clone + 'static>(
    p: Palette,
    props: OnboardingProps<'a, M>,
) -> Element<'a, M> {
    let lang = props.lang;
    let total = crate::gui::opti::onboarding_step_count();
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
                "Je reste à tes côtés dans chaque onglet et dans le Chat Opti pour agir sur demande.",
                "I stay by your side in every tab and in Opti Chat to act on your requests.",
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
                "Ta config est prête. Je reste disponible dans chaque onglet et via le Chat Opti.",
                "Your setup is ready. I'll stay right in every tab and via Opti Chat.",
            ),
        ),
    };

    let top_header = row![
        animated_avatar(
            mood,
            props.anim,
            props.dark,
            60.0,
            true,
            Some(props.on_poke),
        ),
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
                    text(tr(lang, "Langue", "Language"))
                        .size(11.5)
                        .color(p.text_dim),
                    lang_picker,
                ]
                .spacing(5),
                Space::new().width(Length::Fill),
                column![
                    text(tr(lang, "Thème", "Theme"))
                        .size(11.5)
                        .color(p.text_dim),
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

                let preset_bar = row![
                    text(tr(lang, "Présélection rapide :", "Quick preset:"))
                        .size(11.2)
                        .color(p.text_dim),
                    button(text(tr(lang, "Doux", "Soft")).size(11.0))
                        .padding([4, 10])
                        .on_press((props.on_select_preset)(OptiPreset::Soft))
                        .style(theme::btn_secondary(p)),
                    button(text(tr(lang, "Équilibré ★", "Balanced ★")).size(11.0))
                        .padding([4, 10])
                        .on_press((props.on_select_preset)(OptiPreset::Balanced))
                        .style(theme::btn_pill(p, true)),
                    button(text(tr(lang, "Compétitif", "Competitive")).size(11.0))
                        .padding([4, 10])
                        .on_press((props.on_select_preset)(OptiPreset::Competitive))
                        .style(theme::btn_secondary(p)),
                ]
                .spacing(6)
                .align_y(Alignment::Center)
                .wrap();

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
                    .height(Length::Fixed(165.0))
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

                column![
                    summary_banner,
                    preset_bar,
                    protected_box,
                    scroll_list,
                    svc_section,
                    apply_row
                ]
                .spacing(9)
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
                tr(lang, "2. Les 2 boutons de l'Accueil", "2. The 2 Home buttons"),
                tr(
                    lang,
                    "« Activer le mode jeu » ferme tes applis armées et optimise tout. « Optimiser sans fermer d'app » nettoie RAM/VRAM/réseau/disque en gardant tes fenêtres ouvertes.",
                    "\"Enable Game Mode\" closes armed apps and optimizes everything. \"Optimize without closing apps\" cleans RAM/VRAM/network/disk while keeping windows open.",
                ),
                Tone::Accent,
            ),
            info_card(
                p,
                &props.icons.sparkles,
                tr(lang, "3. Raccourcis & Chat Opti", "3. Shortcuts & Opti Chat"),
                tr(
                    lang,
                    "Utilise Ctrl+Shift+M pour vider la RAM en jeu, et ouvre le Chat Opti dans la barre latérale pour me donner des ordres directs.",
                    "Press Ctrl+Shift+M to purge RAM anytime, and open Opti Chat in the sidebar to ask me to perform actions directly.",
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
            .style(move |_| {
                theme::alert(
                    p,
                    if props.elevated {
                        Tone::Success
                    } else {
                        Tone::Warning
                    },
                )
            });

            let hint = text(tr(
                lang,
                "Opti reste dans chaque onglet et via le Chat Opti. Ce tutoriel peut être relancé à tout moment depuis Paramètres.",
                "Opti stays in every tab and via Opti Chat. You can relaunch this tutorial anytime from Settings.",
            ))
            .size(11.6)
            .color(p.text_dim);

            column![stats, admin_box, hint].spacing(12).into()
        }
    };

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
