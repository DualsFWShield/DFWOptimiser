//! Module **Opti** — mascotte vectorielle animée, conseiller contextuel sur les 6 onglets,
//! Hub d'aide interactif et tutoriel de bienvenue.
//!
//! 100 % pure-Rust (`iced::widget::canvas`, zéro crate supplémentaire, 0 Hz / 0 % CPU en veille),
//! bilingue FR/EN, compatible thèmes Sombre et Clair.

pub mod advisor;
pub mod avatar;
pub mod views;

use crate::auto_config::OptiPreset;
use crate::config::ResourceCategory;
use crate::gui::view_model::{AppsSubTab, CleanSubTab, NavTab, SystemSubTab};
use crate::i18n::{tr, Lang};
use crate::network::DnsPreset;
use serde::{Deserialize, Serialize};

pub use advisor::{
    answer_help_query, build_context_banner, compute_health_report, symptom_label,
    tab_mini_guide, OptiAdvisorContext,
};
pub use avatar::animated_avatar;
pub use views::{
    view_context_strip, view_home_card, view_hub_modal, view_onboarding_modal,
    view_sidebar_widget, view_topbar_button, ContextStripProps, HubModalProps, OnboardingProps,
    OptiCardProps,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptiMood {
    Happy,
    Scanning,
    Gaming,
    Proud,
    Alert,
    Thinking,
    Sleepy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptiReaction {
    None,
    Poke,
    Celebrate,
    Nudge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OptiBannerMode {
    #[default]
    Full,
    Compact,
    Hidden,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptiHubTab {
    #[default]
    Checkup,
    Ask,
    Presets,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptiSymptom {
    Stutters,
    HighPing,
    HighRam,
    CompanionClosed,
    DiskSpace,
    RelaunchIssue,
    AntiCheat,
    TrayFootprint,
}

impl OptiSymptom {
    pub const ALL: &'static [OptiSymptom] = &[
        OptiSymptom::Stutters,
        OptiSymptom::HighPing,
        OptiSymptom::HighRam,
        OptiSymptom::CompanionClosed,
        OptiSymptom::DiskSpace,
        OptiSymptom::RelaunchIssue,
        OptiSymptom::AntiCheat,
        OptiSymptom::TrayFootprint,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GamePresetKind {
    Competitive,
    Balanced,
}

#[derive(Debug, Clone)]
pub struct OptiAnimState {
    pub elapsed_secs: f32,
    pub blink_amount: f32,
    pub reaction: OptiReaction,
    pub reaction_progress: f32,
    pub enabled: bool,
    blink_cycle_secs: f32,
    blink_count: u32,
}

impl Default for OptiAnimState {
    fn default() -> Self {
        Self::new(true)
    }
}

impl OptiAnimState {
    pub fn new(enabled: bool) -> Self {
        Self {
            elapsed_secs: 0.0,
            blink_amount: 0.0,
            reaction: OptiReaction::None,
            reaction_progress: 0.0,
            enabled,
            blink_cycle_secs: 0.0,
            blink_count: 0,
        }
    }

    pub fn reaction_duration(reaction: OptiReaction) -> f32 {
        match reaction {
            OptiReaction::None => 0.0,
            OptiReaction::Poke => 0.90,
            OptiReaction::Celebrate => 1.35,
            OptiReaction::Nudge => 0.70,
        }
    }

    pub fn trigger(&mut self, reaction: OptiReaction) {
        if !self.enabled {
            return;
        }
        self.reaction = reaction;
        self.reaction_progress = 0.0;
    }

    pub fn advance(&mut self, dt_secs: f32) {
        if !self.enabled {
            self.blink_amount = 0.0;
            self.reaction = OptiReaction::None;
            self.reaction_progress = 0.0;
            return;
        }
        let dt = dt_secs.clamp(0.0, 0.12);
        self.elapsed_secs = (self.elapsed_secs + dt) % 3600.0;

        // Cycle de clignement naturel (~4,2 s) avec double-clignement tous les 3 cycles.
        let period = 4.2;
        self.blink_cycle_secs += dt;
        if self.blink_cycle_secs >= period {
            self.blink_cycle_secs -= period;
            self.blink_count = self.blink_count.wrapping_add(1);
        }
        let t = self.blink_cycle_secs;
        let single_blink = |local: f32| -> f32 {
            if (0.0..0.14).contains(&local) {
                let p = local / 0.14;
                (p * std::f32::consts::PI).sin().clamp(0.0, 1.0)
            } else {
                0.0
            }
        };
        let mut blink = single_blink(t - 3.7);
        if self.blink_count % 3 == 2 {
            blink = blink.max(single_blink(t - 3.92));
        }
        self.blink_amount = blink;

        // Progression de la réaction active.
        if self.reaction != OptiReaction::None {
            let dur = Self::reaction_duration(self.reaction);
            if dur <= 0.0 {
                self.reaction = OptiReaction::None;
                self.reaction_progress = 0.0;
            } else {
                self.reaction_progress += dt / dur;
                if self.reaction_progress >= 1.0 {
                    self.reaction = OptiReaction::None;
                    self.reaction_progress = 0.0;
                }
            }
        }
    }

    pub fn is_high_rate(&self, mood: OptiMood) -> bool {
        self.enabled
            && (self.reaction != OptiReaction::None
                || matches!(mood, OptiMood::Scanning | OptiMood::Thinking))
    }
}

#[derive(Debug, Clone)]
pub enum OptiAction {
    OpenHub(OptiHubTab),
    OpenOnboarding(usize),
    Goto(
        NavTab,
        Option<AppsSubTab>,
        Option<CleanSubTab>,
        Option<SystemSubTab>,
    ),
    RelaunchAdmin,
    ActivateGameMode,
    RestoreGameMode,
    CleanRamNow,
    EnableRamAntiStutter,
    LoadDisk,
    ScanDiskSafe,
    CleanDiskNow,
    ResetDiskPresetDefault,
    AnalyzeNetwork,
    ApplyNetwork,
    RestoreNetwork,
    SetDnsPreset(DnsPreset),
    RunGamerDiagnostics,
    ApplyGamerFix(String),
    ArmApp {
        name: String,
        category: ResourceCategory,
    },
    ArmAllStkSafe,
    WhitelistApp(String),
    ArmRecommendedServices,
    TogglePowerPlan,
    ScanInstalledGames,
    ProtectCompanionsForGame(String),
    ApplyGamePreset {
        game: String,
        kind: GamePresetKind,
    },
    ApplyOptiPreset(OptiPreset),
    SafeOptimizeBundle,
    EnableWatching,
    NextTip,
    CheckUpdates,
    InstallUpdate,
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
        (
            "Clique sur mon widget en bas à gauche pour ouvrir le Centre d'aide Opti : score santé, diagnostic par symptôme et profils 1-clic.",
            "Click my widget in the bottom-left sidebar to open the Opti Help Center: health score, symptom Q&A, and 1-click presets.",
        ),
        (
            "Tu peux me cliquer pour un petit bonjour, ou me replier dans chaque onglet avec la flèche si tu veux une vue plus compacte.",
            "Click me to say hi, or collapse my banner in any tab with the arrow for a more compact layout.",
        ),
    ];
    let (fr, en) = TIPS[idx % TIPS.len()];
    tr(lang, fr, en)
}

pub fn poke_quip(lang: Lang, idx: usize) -> &'static str {
    const QUIPS: &[(&str, &str)] = &[
        (
            "Hé ! Prêt à booster tes FPS ✨",
            "Hey! Ready to boost your FPS ✨",
        ),
        (
            "Discord et Spotify sont en sécurité, promis !",
            "Discord and Spotify are safe, I promise!",
        ),
        (
            "Je veille en silence à ~2,7 Mo quand tu fermes la fenêtre.",
            "I quietly watch at ~2.7 MB RAM when you close the window.",
        ),
        (
            "Besoin d'aide ? Ouvre le Centre d'aide Opti depuis la barre latérale.",
            "Need help? Open the Opti Help Center from the sidebar.",
        ),
        (
            "Psst : Ctrl+Shift+M libère la RAM même en pleine partie !",
            "Psst: Ctrl+Shift+M frees RAM even mid-match!",
        ),
    ];
    let (fr, en) = QUIPS[idx % QUIPS.len()];
    tr(lang, fr, en)
}
