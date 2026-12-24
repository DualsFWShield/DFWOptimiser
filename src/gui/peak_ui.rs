//! Interface moderne propulsée par `peak-rust` (mode immédiat, liquid glass, thème sombre/clair).
//!
//! 100 % Rust sûr, sans dépendance Win32 directe : consomme un [`UiSnapshot`]
//! et émet une liste d'actions [`UiAction`] vers l'hôte natif (`src/gui/host.rs`).

use crate::analyzer::{self, AnalyzedApp, AppStopStatus, FilterMode, SortMode};
use crate::config::ProcessRule;
use crate::disk_cleaner;
use crate::gui::controller::{DiskEntryView, UiSnapshot, WorkerCommand};
use crate::gui::icon;
use crate::memory_cleaner::MemoryArea;
use crate::metrics;
use crate::network::{DnsPreset, NetworkRoutingMode, PingStats};
use crate::optimizer;
use crate::safety;
use peak_rust::prelude::*;
use peak_rust::render::{ellipsize, line_height, measure, wrap, Shape};

/// Actions émises par l'interface `peak-rust` vers l'hôte Win32 / le contrôleur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiAction {
    Command(WorkerCommand),
    OpenConfig,
    RelaunchAdmin,
    ThemeChanged(bool),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Dashboard = 0,
    Applications = 1,
    Cleaning = 2,
    System = 3,
    Settings = 4,
}

impl Tab {
    fn from_index(i: usize) -> Self {
        match i {
            1 => Tab::Applications,
            2 => Tab::Cleaning,
            3 => Tab::System,
            4 => Tab::Settings,
            _ => Tab::Dashboard,
        }
    }
}

/// Sous-onglet de la page « Applications ».
pub const SUB_APPS_ANALYZE: usize = 0;
pub const SUB_APPS_KILL: usize = 1;
pub const SUB_APPS_WHITELIST: usize = 2;
/// Sous-onglet de la page « Nettoyage ».
pub const SUB_CLEAN_RAM: usize = 0;
pub const SUB_CLEAN_DISK: usize = 1;
/// Sous-onglet de la page « Système ».
pub const SUB_SYSTEM_SERVICES: usize = 0;
pub const SUB_SYSTEM_NETWORK: usize = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiskFilter {
    All = 0,
    Selected = 1,
    WithResults = 2,
    Windows = 3,
    Browsers = 4,
    Apps = 5,
}

impl DiskFilter {
    fn from_index(i: usize) -> Self {
        match i {
            1 => DiskFilter::Selected,
            2 => DiskFilter::WithResults,
            3 => DiskFilter::Windows,
            4 => DiskFilter::Browsers,
            5 => DiskFilter::Apps,
            _ => DiskFilter::All,
        }
    }
}

/// Construit le thème DFWOptimizer (sombre ou clair, accent vert si Mode Jeu actif, cyan/bleu en veille).
pub fn dfw_theme(dark: bool, game_active: bool) -> Theme {
    if dark {
        let accent = if game_active {
            Color::hex(0x22C55E)
        } else {
            Color::hex(0x38BDF8)
        };
        Theme {
            dark: true,
            bg: Color::hex(0x05070B),
            surface: Color::hex(0x0D1118),
            surface_alt: Color::hex(0x141A24),
            surface_hover: Color::hex(0x1E2635),
            border: Color::rgba(255, 255, 255, 28),
            text: Color::hex(0xF8FAFC),
            text_dim: Color::hex(0x94A3B8),
            text_faint: Color::hex(0x64748B),
            accent,
            on_accent: Color::hex(0x04070B),
            success: Color::hex(0x22C55E),
            warning: Color::hex(0xF59E0B),
            danger: Color::hex(0xEF4444),
            radius: 10.0,
            radius_lg: 16.0,
            gap: 10.0,
            control_height: 34.0,
            font_size: 13.0,
            reduce_motion: false,
        }
    } else {
        let accent = if game_active {
            Color::hex(0x16A34A)
        } else {
            Color::hex(0x0284C7)
        };
        Theme {
            dark: false,
            bg: Color::hex(0xF4F7FB),
            surface: Color::hex(0xFFFFFF),
            surface_alt: Color::hex(0xEBF0F6),
            surface_hover: Color::hex(0xDFE6F0),
            border: Color::rgba(15, 23, 42, 26),
            text: Color::hex(0x0F172A),
            text_dim: Color::hex(0x475569),
            text_faint: Color::hex(0x64748B),
            accent,
            on_accent: Color::WHITE,
            success: Color::hex(0x16A34A),
            warning: Color::hex(0xD97706),
            danger: Color::hex(0xDC2626),
            radius: 10.0,
            radius_lg: 16.0,
            gap: 10.0,
            control_height: 34.0,
            font_size: 13.0,
            reduce_motion: false,
        }
    }
}

/// État interne de l'interface `peak-rust`.
pub struct PeakApp {
    pub dark: bool,
    pub active_tab: usize,
    sub_apps: usize,
    sub_clean: usize,
    sub_system: usize,
    selected_game_wl: Option<String>,
    filter_idx: usize,
    sort_idx: usize,
    disk_filter_idx: usize,
    search_analyzer: String,
    search_kill: String,
    search_disk: String,
    new_whitelist: String,
    new_mem_exclusion: String,
    new_relaunch_exclusion: String,
    new_game_wl_game: String,
    new_game_wl_process: String,
    pinned_order: Vec<String>,
    last_displayed_apps: Vec<AnalyzedApp>,
    pending_resort: bool,
    hover_in_analyzer_list: bool,
    logs_expanded: bool,
    toasts: Toasts,
    last_notification_seq: u64,
    last_applied_active: Option<bool>,
    // Info-bulle multi-lignes
    frame_tip: Option<(String, String, String, Rect)>,
    tip_key: Option<String>,
    tip_title: String,
    tip_body: String,
    tip_anchor: Vec2,
    tip_dwell: f32,
}

impl Default for PeakApp {
    fn default() -> Self {
        Self::new()
    }
}

impl PeakApp {
    pub fn new() -> Self {
        Self {
            dark: true,
            active_tab: 0,
            sub_apps: SUB_APPS_ANALYZE,
            sub_clean: SUB_CLEAN_RAM,
            sub_system: SUB_SYSTEM_SERVICES,
            selected_game_wl: None,
            filter_idx: 0,
            sort_idx: 0,
            disk_filter_idx: 0,
            search_analyzer: String::new(),
            search_kill: String::new(),
            search_disk: String::new(),
            new_whitelist: String::new(),
            new_mem_exclusion: String::new(),
            new_relaunch_exclusion: String::new(),
            new_game_wl_game: String::new(),
            new_game_wl_process: String::new(),
            pinned_order: Vec::new(),
            last_displayed_apps: Vec::new(),
            pending_resort: true,
            hover_in_analyzer_list: false,
            logs_expanded: true,
            toasts: Toasts::default(),
            last_notification_seq: 0,
            last_applied_active: None,
            frame_tip: None,
            tip_key: None,
            tip_title: String::new(),
            tip_body: String::new(),
            tip_anchor: Vec2::default(),
            tip_dwell: 0.0,
        }
    }

    pub fn set_active_tab(&mut self, tab: Tab) {
        self.active_tab = tab as usize;
    }

    pub fn push_toast(&mut self, msg: impl Into<String>, tone: Tone) {
        self.toasts.push(msg, tone);
    }

    fn note_tip(&mut self, ui: &Ui<'_>, rect: Rect, key: impl Into<String>, title: impl Into<String>, body: impl Into<String>) {
        if ui.input().pointer.is_some_and(|p| rect.contains(p)) && !ui.input().down {
            self.frame_tip = Some((key.into(), title.into(), body.into(), rect));
        }
    }

    fn filter_mode(&self) -> FilterMode {
        match self.filter_idx {
            1 => FilterMode::ArmedOnly,
            2 => FilterMode::All,
            _ => FilterMode::NonEssential,
        }
    }

    fn sort_mode(&self) -> SortMode {
        match self.sort_idx {
            1 => SortMode::Ram,
            2 => SortMode::Cpu,
            3 => SortMode::Gpu,
            4 => SortMode::Name,
            _ => SortMode::Impact,
        }
    }

    /// Construit une frame complète de l'interface et renvoie les actions demandées par l'utilisateur.
    pub fn build(&mut self, ui: &mut Ui<'_>, snap: &UiSnapshot) -> Vec<UiAction> {
        let mut actions = Vec::new();
        self.frame_tip = None;

        // Synchronise l'accent vert/cyan du thème quand le Mode Jeu change
        if self.last_applied_active != Some(snap.active) {
            self.last_applied_active = Some(snap.active);
            ui.set_theme(dfw_theme(self.dark, snap.active));
        }

        // Convertit les notifications de fond en toasts glass
        if snap.notification_seq > self.last_notification_seq {
            self.last_notification_seq = snap.notification_seq;
            if let Some((ref title, ref body)) = snap.last_notification {
                let short = if body.len() > 84 {
                    format!("{title} : {}", ellipsize(body, 13.0, Weight::Medium, 360.0))
                } else {
                    format!("{title} : {body}")
                };
                self.toasts.push(short, Tone::Success);
            }
        }

        let screen = ui.screen();
        let pad = 16.0;
        let gap = 10.0;
        let inner_w = (screen.w - pad * 2.0).max(320.0);

        // Bande 1 : En-tête Liquid Glass
        let header_h = 66.0;
        let header_r = Rect::new(pad, 12.0, inner_w, header_h);
        self.draw_header(ui, snap, header_r, &mut actions);

        // Bande 2 : 3 cartes de télémétrie (RAM, CPU, VRAM)
        let cards_y = header_r.bottom() + gap;
        let cards_h = 88.0;
        self.draw_telemetry_cards(ui, snap, Rect::new(pad, cards_y, inner_w, cards_h));

        // Bande 3 : Navigation 5 onglets regroupés (sous-onglets dans chaque page)
        let tabs_y = cards_y + cards_h + gap;
        let tabs_h = 38.0;
        let tab_labels = ["Accueil", "Applications", "Nettoyage", "Système", "Paramètres"];
        let prev_tab = self.active_tab;
        let prev_sub_clean = self.sub_clean;
        let prev_disk_visible =
            prev_tab == Tab::Cleaning as usize && prev_sub_clean == SUB_CLEAN_DISK;
        ui.at(Rect::new(pad, tabs_y, inner_w, tabs_h), |ui| {
            Segmented::new(&mut self.active_tab, &tab_labels)
                .full_width()
                .show(ui);
        });

        // Bande 6 : Journal d'activité repliable (ancré en bas)
        let log_h = if self.logs_expanded { 126.0 } else { 34.0 };
        let log_y = (screen.h - pad - log_h).max(tabs_y + tabs_h + 120.0);
        let log_r = Rect::new(pad, log_y, inner_w, (screen.h - pad - log_y).max(32.0));

        // Bande 5 : Panneau central du module actif
        let panel_y = tabs_y + tabs_h + gap;
        let panel_h = (log_r.y - gap - panel_y).max(160.0);
        let panel_r = Rect::new(pad, panel_y, inner_w, panel_h);
        self.draw_panel_surface(ui, panel_r);

        match Tab::from_index(self.active_tab) {
            Tab::Dashboard => self.draw_dashboard_tab(ui, snap, panel_r, &mut actions),
            Tab::Applications => {
                let wl_label = format!("Whitelist ({})", snap.config.whitelist_processes.len());
                let body = Self::draw_subtab_bar(
                    ui,
                    panel_r,
                    &mut self.sub_apps,
                    &["Analyse", "À fermer", &wl_label],
                );
                match self.sub_apps {
                    SUB_APPS_KILL => self.draw_kill_list_tab(ui, snap, body, &mut actions),
                    SUB_APPS_WHITELIST => {
                        self.draw_whitelist_tab(ui, snap, body, &mut actions)
                    }
                    _ => self.draw_analyzer_tab(ui, snap, body, &mut actions),
                }
            }
            Tab::Cleaning => {
                let body = Self::draw_subtab_bar(
                    ui,
                    panel_r,
                    &mut self.sub_clean,
                    &["RAM", "Disque"],
                );
                let disk_visible = self.sub_clean == SUB_CLEAN_DISK;
                if disk_visible && !prev_disk_visible && !snap.disk_loaded && !snap.disk_busy {
                    actions.push(UiAction::Command(WorkerCommand::LoadDiskEntries));
                }
                if disk_visible {
                    self.draw_disk_tab(ui, snap, body, &mut actions);
                } else {
                    self.draw_memory_tab(ui, snap, body, &mut actions);
                }
            }
            Tab::System => {
                let body = Self::draw_subtab_bar(
                    ui,
                    panel_r,
                    &mut self.sub_system,
                    &["Services", "Réseau & Ping"],
                );
                if self.sub_system == SUB_SYSTEM_NETWORK {
                    self.draw_network_tab(ui, snap, body, &mut actions);
                } else {
                    self.draw_services_tab(ui, snap, body, &mut actions);
                }
            }
            Tab::Settings => self.draw_settings_tab(ui, snap, panel_r, &mut actions),
        }

        self.draw_log_dock(ui, snap, log_r);

        // Info-bulle multi-lignes (après 0.5 s de survol) + Toasts
        self.render_tooltip_overlay(ui);
        self.toasts.show(ui);

        actions
    }

    fn draw_panel_surface(&self, ui: &mut Ui<'_>, rect: Rect) {
        let theme = ui.theme().clone();
        ui.shadow(
            rect,
            theme.radius_lg,
            6.0,
            20.0,
            Color::BLACK.alpha(if theme.dark { 0.30 } else { 0.06 }),
        );
        ui.fill(rect, theme.radius_lg, theme.surface);
        ui.stroke(rect, theme.radius_lg, 1.0, theme.border);
    }

    /// Dessine une barre de sous-onglets (`Segmented`) en haut du panneau et renvoie
    /// la zone restante pour le contenu de la page.
    fn draw_subtab_bar(
        ui: &mut Ui<'_>,
        panel: Rect,
        idx: &mut usize,
        labels: &[&str],
    ) -> Rect {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);
        let bar_w = inner.w.min(labels.len() as f32 * 190.0 + 8.0);
        let bar_h = 38.0;
        ui.at(Rect::new(inner.x, inner.y, bar_w, bar_h), |ui| {
            Segmented::new(idx, labels).full_width().show(ui);
        });
        let sep_y = inner.y + bar_h + 6.0;
        ui.fill(Rect::new(inner.x, sep_y, inner.w, 1.0), 0.0, theme.border);
        let top = sep_y + 7.0;
        Rect::new(panel.x, top, panel.w, (panel.bottom() - top).max(60.0))
    }

    fn draw_header(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        rect: Rect,
        _actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();

        // Subtil motif d'accent derrière le bandeau liquid glass (statique : 0 % CPU en veille)
        ui.clip(rect, theme.radius_lg, |ui| {
            let accent = theme.accent;
            let glow_left = Rect::new(rect.x - 40.0, rect.y - 36.0, 240.0, 140.0);
            ui.fill(glow_left, 70.0, accent.alpha(if theme.dark { 0.22 } else { 0.16 }));
            let glow_right = Rect::new(rect.right() - 180.0, rect.y - 24.0, 200.0, 120.0);
            ui.fill(
                glow_right,
                60.0,
                if snap.active {
                    Color::hex(0x16A34A)
                } else {
                    Color::hex(0x2563EB)
                }
                .alpha(if theme.dark { 0.20 } else { 0.12 }),
            );
            // Fines lignes de grille pour mettre en valeur la réfraction du verre
            let line_col = theme.text.alpha(if theme.dark { 0.045 } else { 0.04 });
            let mut gx = rect.x + 28.0;
            while gx < rect.right() {
                ui.fill(Rect::new(gx, rect.y, 1.0, rect.h), 0.0, line_col);
                gx += 28.0;
            }
        });

        let veil = if theme.dark {
            Color::rgba(14, 19, 29, 140)
        } else {
            Color::rgba(255, 255, 255, 165)
        };
        ui.glass(
            rect,
            theme.radius_lg,
            GlassStyle {
                blur: 8.0,
                refraction: 14.0,
                bezel: 16.0,
                highlight: if theme.dark { 0.55 } else { 0.72 },
                shadow: if theme.dark { 0.26 } else { 0.08 },
                ..GlassStyle::liquid().tint(veil)
            },
        );
        ui.stroke(rect, theme.radius_lg, 1.0, theme.border);

        // Statut unique de l'application (calculé avant le titre pour réserver sa largeur)
        let (st_label, st_tone) = if snap.optimize_in_progress
            || snap.disk_busy
            || snap.net_busy
            || snap.memory_clean_in_progress
        {
            ("Optimisation en cours", Tone::Warning)
        } else if snap.active {
            ("Mode jeu activé", Tone::Success)
        } else {
            ("Mode jeu désactivé", Tone::Neutral)
        };
        let sw = measure(st_label, 12.0, Weight::Semibold) + 32.0;
        let sr = Rect::new(
            rect.right() - 14.0 - sw,
            rect.center().y - 12.0,
            sw,
            24.0,
        );
        ui.at(sr, |ui| {
            Badge::new(st_label).tone(st_tone).dot().show(ui);
        });
        self.note_tip(
            ui,
            sr,
            "hdr_status",
            "État de DFWOptimizer",
            "Jaune : optimisation en cours. Vert : mode jeu activé (bouton « Activer le mode jeu » ou lancement automatique d'un jeu). Gris : mode jeu désactivé.",
        );

        // Logo vectoriel + titre + détection passive
        let logo_rect = Rect::new(rect.x + 14.0, rect.y + 12.0, 42.0, 42.0);
        icon::paint_logo_peak(ui, logo_rect, snap.active);

        let title_x = logo_rect.right() + 12.0;
        let title_w = (sr.x - 14.0 - title_x).max(160.0);
        ui.text_in(
            Rect::new(title_x, rect.y + 11.0, title_w, 24.0),
            "DFWOptimizer",
            19.5,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        let subtitle_raw = format!("Détection : {}", snap.detected_game);
        let subtitle = ellipsize(&subtitle_raw, 12.0, Weight::Regular, title_w);
        ui.text_in(
            Rect::new(title_x, rect.y + 36.0, title_w, 18.0),
            &subtitle,
            12.0,
            Weight::Regular,
            theme.text_dim,
            Align::Left,
        );
    }

    fn draw_telemetry_cards(&mut self, ui: &mut Ui<'_>, snap: &UiSnapshot, area: Rect) {
        let gap = 10.0;
        let cw = (area.w - gap * 3.0) / 4.0;
        let theme = ui.theme().clone();

        // RAM
        let ram_r = Rect::new(area.x, area.y, cw, area.h);
        let ram_ratio = if snap.metrics.ram_total_mb > 0 {
            snap.metrics.ram_used_mb as f32 / snap.metrics.ram_total_mb as f32
        } else {
            0.0
        };
        let ram_val = if snap.metrics.ram_total_mb > 0 {
            format!(
                "{} / {} Mo ({}%)",
                snap.metrics.ram_used_mb, snap.metrics.ram_total_mb, snap.metrics.ram_load_percent
            )
        } else {
            "N/A".to_string()
        };
        let ram_sub = match snap.ram_freed_mb() {
            Some(freed) if freed > 0 => {
                format!("{} Mo libres  •  +{freed} Mo libérés", snap.metrics.ram_free_mb)
            }
            _ => format!("{} Mo libres", snap.metrics.ram_free_mb),
        };
        self.paint_metric_card(
            ui,
            ram_r,
            "RAM UTILISÉE",
            &ram_val,
            &ram_sub,
            Some(ram_ratio),
            Tone::Accent,
        );
        self.note_tip(
            ui,
            ram_r,
            "card_ram",
            "Mémoire physique & virtuelle",
            format!(
                "Physique : {} Mo libres sur {} Mo ({}% utilisée).\nVirtuelle (pagefile) : {} / {} Mo utilisés ({} Mo libres).",
                snap.metrics.ram_free_mb,
                snap.metrics.ram_total_mb,
                snap.metrics.ram_load_percent,
                snap.metrics.virtual_used_mb,
                snap.metrics.virtual_total_mb,
                snap.metrics.virtual_free_mb
            ),
        );

        // CPU
        let cpu_r = Rect::new(ram_r.right() + gap, area.y, cw, area.h);
        let cpu_val = format!("{:.1} %", snap.metrics.cpu_percent);
        let cpu_sub = format!("Anti-rebond : {}", snap.debounce_state);
        let cpu_tone = if snap.metrics.cpu_percent > 80.0 {
            Tone::Warning
        } else {
            Tone::Success
        };
        self.paint_metric_card(
            ui,
            cpu_r,
            "CPU GLOBAL",
            &cpu_val,
            &cpu_sub,
            Some((snap.metrics.cpu_percent / 100.0) as f32),
            cpu_tone,
        );
        self.note_tip(
            ui,
            cpu_r,
            "card_cpu",
            "Processeur & machine à états",
            format!(
                "Charge CPU totale mesurée passivement (GetSystemTimes).\nÉtat anti-rebond : {} (évite les bascules sur un pic bref).",
                snap.debounce_state
            ),
        );

        // VRAM
        let vram_r = Rect::new(cpu_r.right() + gap, area.y, cw, area.h);
        let vram_val = snap
            .metrics
            .vram_used_mb
            .map(|v| format!("{v} Mo"))
            .unwrap_or_else(|| "N/A".to_string());
        let non_ess = snap.analyzed_apps.iter().filter(|a| a.stoppable).count();
        let vram_sub = format!("Source : {}  •  {non_ess} non ess.", snap.metrics.vram_source);
        self.paint_metric_card(
            ui,
            vram_r,
            "VRAM DÉDIÉE",
            &vram_val,
            &vram_sub,
            None,
            Tone::Accent,
        );
        ui.fill(
            Rect::new(vram_r.x + 14.0, vram_r.y + 56.0, 28.0, 4.0),
            2.0,
            theme.accent.alpha(0.75),
        );
        self.note_tip(
            ui,
            vram_r,
            "card_vram",
            "Mémoire vidéo GPU",
            "VRAM dédiée utilisée lue passivement via les compteurs Windows PDH (repli nvidia-smi). Aucun contexte Direct3D créé par DFWOptimizer.",
        );

        // RÉSEAU (4e carte temps réel : débit + ping + score qualité)
        let net_r = Rect::new(
            vram_r.right() + gap,
            area.y,
            area.right() - (vram_r.right() + gap),
            area.h,
        );
        let net = &snap.metrics.net;
        let mut net_title = match net.link_type {
            "Ethernet" => "RÉSEAU · ETH".to_string(),
            "Wi-Fi" => "RÉSEAU · WI-FI".to_string(),
            _ => "RÉSEAU".to_string(),
        };
        if snap.net_active {
            net_title.push_str(" · ACTIF");
        }
        let net_val = match (net.ping_ms, &snap.net_analysis) {
            (Some(ms), Some(rep)) => format!("{ms:.0} ms  ·  {}/100", rep.quality_score),
            (Some(ms), None) => format!("{ms:.0} ms"),
            (None, _) if net.link_type == "Hors ligne" => "Hors ligne".to_string(),
            (None, _) => format!("↓ {}", metrics::format_rate_fr(net.rx_bytes_per_sec)),
        };
        let (net_bar, net_tone) = if let Some(ref rep) = snap.net_analysis {
            let tone = if rep.quality_score >= 80 {
                Tone::Success
            } else if rep.quality_score >= 50 {
                Tone::Warning
            } else {
                Tone::Danger
            };
            (Some(rep.quality_score as f32 / 100.0), tone)
        } else if let Some(ms) = net.ping_ms {
            let tone = if ms <= 35.0 {
                Tone::Success
            } else if ms <= 65.0 {
                Tone::Accent
            } else if ms <= 100.0 {
                Tone::Warning
            } else {
                Tone::Danger
            };
            (Some(((120.0 - ms as f32) / 120.0).clamp(0.12, 1.0)), tone)
        } else {
            (Some(0.0), Tone::Neutral)
        };
        let net_sub = format!(
            "↓ {}  ↑ {}",
            metrics::format_rate_fr(net.rx_bytes_per_sec),
            metrics::format_rate_fr(net.tx_bytes_per_sec)
        );
        self.paint_metric_card(ui, net_r, &net_title, &net_val, &net_sub, net_bar, net_tone);
        // Clic sur la carte Réseau ouvre directement Système > Réseau & Ping
        let net_id = ui.id();
        if ui.interact(net_id, net_r).clicked {
            self.active_tab = Tab::System as usize;
            self.sub_system = SUB_SYSTEM_NETWORK;
        }
        let mut net_tip = format!(
            "Lien : {} ({})\nDébit : ↓ {}  •  ↑ {}",
            if net.adapter_name.is_empty() {
                "Aucun adaptateur actif"
            } else {
                &net.adapter_name
            },
            if net.link_speed_mbps > 0 {
                format!("{} Mbps", net.link_speed_mbps)
            } else if net.link_type.is_empty() {
                "n/a".to_string()
            } else {
                net.link_type.to_string()
            },
            metrics::format_rate_fr(net.rx_bytes_per_sec),
            metrics::format_rate_fr(net.tx_bytes_per_sec),
        );
        if let Some(ms) = net.ping_ms {
            net_tip.push_str(&format!("\nPing 1.1.1.1 : {ms:.1} ms"));
        }
        if let Some(ref rep) = snap.net_analysis {
            net_tip.push_str(&format!(
                "\nQualité : {}/100 ({}) • MTU : {}",
                rep.quality_score,
                rep.quality_label_fr,
                rep.discovered_mtu
                    .map(|m| format!("{m} o"))
                    .unwrap_or_else(|| "n/a".to_string())
            ));
        }
        net_tip.push_str(&format!(
            "\nOptimisations : {} — Cliquez pour ouvrir l'onglet Réseau.",
            if snap.net_active { "ACTIVES" } else { "inactives" }
        ));
        self.note_tip(ui, net_r, "card_net", "Réseau & latence temps réel", net_tip);
    }

    #[allow(clippy::too_many_arguments)]
    fn paint_metric_card(
        &self,
        ui: &mut Ui<'_>,
        rect: Rect,
        title: &str,
        value: &str,
        subtitle: &str,
        progress: Option<f32>,
        tone: Tone,
    ) {
        let theme = ui.theme().clone();
        ui.fill(rect, theme.radius_lg - 2.0, theme.surface);
        ui.stroke(rect, theme.radius_lg - 2.0, 1.0, theme.border);
        let pad = 14.0;
        let tw = rect.w - pad * 2.0;

        ui.text_in(
            Rect::new(rect.x + pad, rect.y + 10.0, tw, 14.0),
            title,
            10.5,
            Weight::Semibold,
            theme.text_faint,
            Align::Left,
        );
        ui.text_in(
            Rect::new(rect.x + pad, rect.y + 26.0, tw, 24.0),
            &ellipsize(value, 16.0, Weight::Semibold, tw),
            16.0,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        if let Some(p) = progress {
            let bar_r = Rect::new(rect.x + pad, rect.y + 55.0, tw, 6.0);
            ui.fill(bar_r, 3.0, theme.surface_hover);
            let clamped = p.clamp(0.0, 1.0);
            if clamped > 0.005 {
                let fill_w = (bar_r.w * clamped).max(bar_r.h);
                ui.fill(
                    Rect::new(bar_r.x, bar_r.y, fill_w.min(bar_r.w), bar_r.h),
                    3.0,
                    theme.tone(tone),
                );
            }
        }
        ui.text_in(
            Rect::new(rect.x + pad, rect.y + 66.0, tw, 16.0),
            &ellipsize(subtitle, 11.5, Weight::Regular, tw),
            11.5,
            Weight::Regular,
            theme.text_dim,
            Align::Left,
        );
    }

    fn draw_command_bar(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        area: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let watch_lbl = if snap.watching {
            "Surveillance : ON"
        } else {
            "Surveillance : OFF"
        };
        let clean_lbl = if snap.memory_clean_in_progress {
            "Nettoyage..."
        } else {
            "Nettoyer RAM"
        };

        let mut tip_hits: Vec<(Rect, &'static str, &'static str, &'static str)> = Vec::new();
        ui.row_at(area, |ui| {
            let r1 = Button::new(watch_lbl)
                .small()
                .pill()
                .style(if snap.watching {
                    ButtonStyle::Secondary
                } else {
                    ButtonStyle::Outline
                })
                .show(ui);
            if r1.clicked {
                actions.push(UiAction::Command(WorkerCommand::SetWatching(!snap.watching)));
            }
            tip_hits.push((
                r1.rect,
                "cmd_watch",
                "Surveillance automatique",
                "Détecte passivement les jeux Steam et watch_processes. Active puis restaure automatiquement l'état du PC.",
            ));

            let r2 = Button::new("Activer")
                .small()
                .pill()
                .shine()
                .icon(Icon::Play)
                .show(ui);
            if r2.clicked {
                actions.push(UiAction::Command(WorkerCommand::ActivateNow));
            }
            tip_hits.push((
                r2.rect,
                "cmd_act",
                "Activer le mode jeu",
                "Ferme proprement les apps armées, arrête les services cochés, bascule le plan d'alimentation, optimise la RAM, la VRAM et le réseau (sans nettoyer le disque).",
            ));

            let r3 = Button::new("Restaurer")
                .small()
                .pill()
                .outline()
                .icon(Icon::Stop)
                .show(ui);
            if r3.clicked {
                actions.push(UiAction::Command(WorkerCommand::RestoreNow));
            }
            tip_hits.push((
                r3.rect,
                "cmd_res",
                "Restaurer l'état précédent",
                "Relance les services arrêtés, rétablit le plan d'alimentation et réouvre les apps autorisées depuis state.json.",
            ));

            let r4 = Button::new(clean_lbl)
                .small()
                .pill()
                .secondary()
                .icon(Icon::Bolt)
                .loading(snap.memory_clean_in_progress)
                .show(ui);
            if r4.clicked {
                actions.push(UiAction::Command(WorkerCommand::CleanMemoryNow(
                    "manuel (GUI)".to_string(),
                )));
            }
            tip_hits.push((
                r4.rect,
                "cmd_clean",
                "Nettoyer la RAM maintenant",
                "Purge immédiatement les zones cochées dans l'onglet RAM. Raccourci global : Ctrl+Shift+M.",
            ));

            let r5 = Button::new("Dry-Run")
                .small()
                .pill()
                .ghost()
                .icon(Icon::Terminal)
                .show(ui);
            if r5.clicked {
                actions.push(UiAction::Command(WorkerCommand::RunDryRun));
            }
            tip_hits.push((
                r5.rect,
                "cmd_dry",
                "Simulation sans risque",
                "Affiche dans le journal ce qui serait touché (apps, services, RAM, alimentation) sans rien modifier.",
            ));

            let r6 = Button::new("config.json")
                .small()
                .pill()
                .ghost()
                .icon(Icon::Sliders)
                .show(ui);
            if r6.clicked {
                actions.push(UiAction::OpenConfig);
            }
            tip_hits.push((
                r6.rect,
                "cmd_cfg",
                "Ouvrir config.json",
                "Ouvre le fichier de configuration dans votre éditeur par défaut.",
            ));

            let r7 = Button::new("Recharger").small().pill().ghost().show(ui);
            if r7.clicked {
                actions.push(UiAction::Command(WorkerCommand::ReloadConfig));
            }
            tip_hits.push((
                r7.rect,
                "cmd_reload",
                "Recharger la configuration",
                "Relit config.json depuis le disque et actualise immédiatement toutes les listes.",
            ));
        });

        for (r, k, t, b) in tip_hits {
            self.note_tip(ui, r, k, t, b);
        }

        // Indicateur de raccourci global Ctrl+Shift+M aligné à droite
        if snap.config.memory_cleaner.enable_hotkey && area.w > 860.0 {
            let theme = ui.theme().clone();
            let kbd_w = 136.0;
            let kr = Rect::new(area.right() - kbd_w, area.center().y - 13.0, kbd_w, 26.0);
            ui.row_at(kr, |ui| {
                Kbd::new("Ctrl").show(ui);
                Kbd::new("Shift").show(ui);
                Kbd::new("M").show(ui);
            });
            ui.text_in(
                Rect::new(kr.x - 42.0, area.y, 38.0, area.h),
                "RAM",
                11.0,
                Weight::Medium,
                theme.text_faint,
                Align::Right,
            );
        }
    }

    // ---- Onglet 0 : Accueil (dashboard épuré) -----------------------------

    fn draw_dashboard_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(16.0);

        // Carte héros : état + deux gros boutons (« Activer le mode jeu » et « Optimiser »)
        let hero_h = 168.0;
        let hero_r = Rect::new(inner.x, inner.y, inner.w, hero_h);
        ui.fill(hero_r, 14.0, theme.surface_alt);
        ui.stroke(hero_r, 14.0, 1.0, theme.border);

        let btn_w = (hero_r.w * 0.32).clamp(230.0, 320.0);
        let btn_x = hero_r.right() - btn_w - 20.0;
        let btn_game_r = Rect::new(btn_x, hero_r.y + 26.0, btn_w, 50.0);
        let btn_opt_r = Rect::new(btn_x, btn_game_r.bottom() + 12.0, btn_w, 50.0);

        let game_resp = ui.at(btn_game_r, |ui| {
            Button::new("Activer le mode jeu")
                .large()
                .shine()
                .pill()
                .icon(Icon::Play)
                .full_width()
                .show(ui)
        });
        if game_resp.clicked {
            actions.push(UiAction::Command(WorkerCommand::ActivateNow));
        }
        self.note_tip(
            ui,
            btn_game_r,
            "dash_game_mode",
            "Activer le mode jeu",
            "Ferme les apps armées, arrête les services cochés, passe en Performances élevées, optimise la RAM, la VRAM et le réseau. Le disque n'est pas nettoyé.",
        );

        let opt_resp = ui.at(btn_opt_r, |ui| {
            Button::new("Optimiser")
                .large()
                .pill()
                .secondary()
                .icon(Icon::Bolt)
                .full_width()
                .show(ui)
        });
        if opt_resp.clicked {
            actions.push(UiAction::Command(WorkerCommand::OptimizeAll));
        }
        self.note_tip(
            ui,
            btn_opt_r,
            "dash_optimize",
            "Optimiser sans fermer d'application",
            "Optimise la RAM, la VRAM, le processeur (services + alimentation), le réseau et nettoie le disque. Aucune application n'est fermée.",
        );

        let text_w = (btn_x - hero_r.x - 36.0).max(150.0);
        let (st_label, st_tone) = if snap.optimize_in_progress
            || snap.disk_busy
            || snap.net_busy
            || snap.memory_clean_in_progress
        {
            ("Optimisation en cours", Tone::Warning)
        } else if snap.active {
            ("Mode jeu activé", Tone::Success)
        } else {
            ("Mode jeu désactivé", Tone::Neutral)
        };
        let badge_w = measure(st_label, 12.0, Weight::Semibold) + 36.0;
        ui.at(
            Rect::new(hero_r.x + 20.0, hero_r.y + 16.0, badge_w, 24.0),
            |ui| {
                Badge::new(st_label).tone(st_tone).dot().show(ui);
            },
        );

        let title = if snap.active {
            "Votre PC est optimisé pour le jeu"
        } else {
            "Prêt à optimiser votre PC"
        };
        ui.text_in(
            Rect::new(hero_r.x + 20.0, hero_r.y + 46.0, text_w, 30.0),
            &ellipsize(title, 22.0, Weight::Semibold, text_w),
            22.0,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        let game_line = format!("Détection : {}", snap.detected_game);
        ui.text_in(
            Rect::new(hero_r.x + 20.0, hero_r.y + 80.0, text_w, 18.0),
            &ellipsize(&game_line, 12.5, Weight::Regular, text_w),
            12.5,
            Weight::Regular,
            theme.text_dim,
            Align::Left,
        );
        let relaunch_line = format!(
            "Relance auto à la fin : {}  •  {} exclusion(s)",
            if snap.config.relaunch_all_closed_apps {
                "activée"
            } else {
                "désactivée"
            },
            snap.config.relaunch_exclusions.len()
        );
        ui.text_in(
            Rect::new(hero_r.x + 20.0, hero_r.y + 102.0, text_w, 18.0),
            &ellipsize(&relaunch_line, 12.0, Weight::Regular, text_w),
            12.0,
            Weight::Regular,
            theme.text_faint,
            Align::Left,
        );
        let auto_line = format!(
            "Mode jeu auto au lancement : {}",
            if snap.config.auto_optimize_on_game_start {
                "activé"
            } else {
                "désactivé (Paramètres)"
            }
        );
        ui.text_in(
            Rect::new(hero_r.x + 20.0, hero_r.y + 122.0, text_w, 18.0),
            &ellipsize(&auto_line, 12.0, Weight::Regular, text_w),
            12.0,
            Weight::Regular,
            theme.text_faint,
            Align::Left,
        );

        // 4 cartes : statistiques cumulées « depuis le début » + RAM libre actuelle
        let cards_y = hero_r.bottom() + 12.0;
        let gap = 10.0;
        let cw = ((inner.w - gap * 3.0) / 4.0).max(118.0);
        let cards_h = (inner.bottom() - cards_y - 26.0).clamp(88.0, 106.0);
        let stats = &snap.lifetime_stats;

        let disk_r = Rect::new(inner.x, cards_y, cw, cards_h);
        let disk_sub = match snap.disk_last_freed_bytes {
            Some(v) if v > 0 => format!(
                "Depuis le début • dernier : {}",
                disk_cleaner::format_bytes(v)
            ),
            _ => "Depuis le début".to_string(),
        };
        self.paint_metric_card(
            ui,
            disk_r,
            "STOCKAGE LIBÉRÉ",
            &disk_cleaner::format_bytes(stats.disk_bytes_freed),
            &disk_sub,
            None,
            if stats.disk_bytes_freed > 0 {
                Tone::Success
            } else {
                Tone::Neutral
            },
        );

        let ram_freed_txt = if stats.ram_mb_freed >= 1024 {
            format!("{:.1} Go", stats.ram_mb_freed as f64 / 1024.0)
        } else {
            format!("{} Mo", stats.ram_mb_freed)
        };
        let ram_r = Rect::new(disk_r.right() + gap, cards_y, cw, cards_h);
        self.paint_metric_card(
            ui,
            ram_r,
            "RAM LIBÉRÉE",
            &ram_freed_txt,
            "Depuis le début",
            None,
            if stats.ram_mb_freed > 0 {
                Tone::Success
            } else {
                Tone::Neutral
            },
        );

        let apps_r = Rect::new(ram_r.right() + gap, cards_y, cw, cards_h);
        self.paint_metric_card(
            ui,
            apps_r,
            "APPS FERMÉES",
            &format!("{}", stats.apps_closed),
            "Depuis le début",
            None,
            if stats.apps_closed > 0 {
                Tone::Success
            } else {
                Tone::Neutral
            },
        );

        let free_pct = 100u32.saturating_sub(snap.metrics.ram_load_percent as u32);
        let free_r = Rect::new(apps_r.right() + gap, cards_y, cw, cards_h);
        self.paint_metric_card(
            ui,
            free_r,
            "RAM LIBRE",
            &format!("{free_pct}%"),
            &format!(
                "{} Mo libres sur {} Mo",
                snap.metrics.ram_free_mb, snap.metrics.ram_total_mb
            ),
            Some((free_pct as f32 / 100.0).clamp(0.0, 1.0)),
            if free_pct < 20 { Tone::Warning } else { Tone::Accent },
        );

        let hint = "« Activer le mode jeu » ferme les apps armées et applique tout sauf le disque. « Optimiser » applique tout (RAM, CPU, VRAM, réseau, disque) sans fermer d'application.";
        if inner.bottom() > cards_y + cards_h + 12.0 {
            ui.text_in(
                Rect::new(inner.x, cards_y + cards_h + 10.0, inner.w, 18.0),
                &ellipsize(hint, 12.0, Weight::Regular, inner.w),
                12.0,
                Weight::Regular,
                theme.text_faint,
                Align::Left,
            );
        }
    }

    // ---- Onglet 1 : Analyse temps réel ------------------------------------

    fn draw_analyzer_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let pad = 14.0;
        let inner = panel.shrink(pad);

        // Barre d'outils (filtres, tri, recherche, réordonner)
        let bar_r = Rect::new(inner.x, inner.y, inner.w, 38.0);
        let prev_filter = self.filter_idx;
        let prev_sort = self.sort_idx;
        let filter_w = 252.0;
        let sort_w = 312.0;
        let resort_w = 104.0;
        let search_w = (bar_r.w - filter_w - sort_w - resort_w - 24.0).max(96.0);

        ui.at(Rect::new(bar_r.x, bar_r.y, filter_w, 38.0), |ui| {
            Segmented::new(&mut self.filter_idx, &["Non ess.", "Kill ON", "Toutes"])
                .full_width()
                .show(ui);
        });
        let sort_x = bar_r.x + filter_w + 8.0;
        ui.at(Rect::new(sort_x, bar_r.y, sort_w, 38.0), |ui| {
            Segmented::new(&mut self.sort_idx, &["Impact", "RAM", "CPU", "GPU", "Nom"])
                .full_width()
                .show(ui);
        });
        let search_x = sort_x + sort_w + 8.0;
        if bar_r.right() - (search_x + resort_w + 8.0) >= 80.0 {
            ui.at(Rect::new(search_x, bar_r.y - 3.0, search_w, 44.0), |ui| {
                TextField::new(&mut self.search_analyzer)
                    .placeholder("Filtrer...")
                    .icon(Icon::Search)
                    .width(search_w)
                    .show(ui);
            });
        }
        let resort_r = Rect::new(bar_r.right() - resort_w, bar_r.y + 3.0, resort_w, 32.0);
        let resort_resp = ui.at(resort_r, |ui| {
            Button::new("Réordonner").small().secondary().full_width().show(ui)
        });
        if resort_resp.clicked || self.filter_idx != prev_filter || self.sort_idx != prev_sort {
            self.pending_resort = true;
        }
        self.note_tip(
            ui,
            resort_r,
            "an_resort",
            "Réordonner la liste",
            "Applique immédiatement le tri actif. Sinon, l'ordre reste figé pour éviter que les lignes bougent pendant un clic.",
        );

        // En-têtes de colonnes
        let hdr_y = bar_r.bottom() + 10.0;
        let list_x = inner.x;
        let list_w = inner.w - 10.0;
        let act_w = 166.0;
        let st_w = 128.0;
        let gpu_w = 96.0;
        let cpu_w = 58.0;
        let ram_w = 74.0;
        let col_act = list_x + list_w - act_w;
        let col_st = col_act - st_w;
        let col_gpu = col_st - gpu_w;
        let col_cpu = col_gpu - cpu_w;
        let col_ram = col_cpu - ram_w;

        for (lbl, x, w, al) in [
            ("Application  ·  Rôle  ·  Processus", list_x + 10.0, col_ram - list_x - 14.0, Align::Left),
            ("RAM", col_ram, ram_w - 8.0, Align::Right),
            ("CPU", col_cpu, cpu_w - 8.0, Align::Right),
            ("GPU / VRAM", col_gpu, gpu_w - 8.0, Align::Right),
            ("Statut", col_st, st_w, Align::Center),
            ("Actions", col_act, act_w, Align::Center),
        ] {
            ui.text_in(
                Rect::new(x, hdr_y, w, 18.0),
                lbl,
                11.0,
                Weight::Semibold,
                theme.text_faint,
                al,
            );
        }

        let list_r = Rect::new(inner.x, hdr_y + 22.0, inner.w, (inner.bottom() - (hdr_y + 22.0)).max(60.0));
        self.hover_in_analyzer_list = ui.input().pointer.is_some_and(|p| list_r.contains(p));

        let force_resort = self.pending_resort;
        self.pending_resort = false;
        let filter_mode = self.filter_mode();
        let sort_mode = self.sort_mode();
        let mut items = analyzer::apply_stable_order(
            &mut self.pinned_order,
            &snap.analyzed_apps,
            filter_mode,
            sort_mode,
            force_resort,
            self.hover_in_analyzer_list,
            &self.last_displayed_apps,
        );
        self.last_displayed_apps = items.clone();

        let query = self.search_analyzer.trim().to_ascii_lowercase();
        if !query.is_empty() {
            items.retain(|a| {
                a.display_name.to_ascii_lowercase().contains(&query)
                    || a.name.to_ascii_lowercase().contains(&query)
                    || a.app_role.to_ascii_lowercase().contains(&query)
            });
        }

        if items.is_empty() {
            let msg = if !query.is_empty() {
                "Aucune application ne correspond à votre recherche."
            } else if self.filter_mode() == FilterMode::ArmedOnly {
                "Aucune application armée (Kill ON) pour le moment."
            } else {
                "Collecte des compteurs RAM / CPU / GPU en cours..."
            };
            ui.text_in(list_r, msg, 13.5, Weight::Regular, theme.text_dim, Align::Center);
            return;
        }

        let row_h = 46.0;
        let view_top = list_r.y;
        let view_bottom = list_r.bottom();
        let mut tips = Vec::new();

        ui.at(list_r, |ui| {
            ui.scroll(list_r.h, false, |ui| {
                for app in &items {
                    let slot = ui.allocate(vec2(ui.available_width(), row_h));
                    if slot.bottom() < view_top - row_h || slot.y > view_bottom + row_h {
                        continue;
                    }
                    let row_r = Rect::new(slot.x, slot.y + 1.0, slot.w, row_h - 4.0);
                    let is_protected = matches!(app.status, AppStopStatus::Protected(_));
                    ui.fill(row_r, 9.0, theme.surface_alt);
                    ui.stroke(
                        row_r,
                        9.0,
                        1.0,
                        if is_protected {
                            theme.warning.alpha(0.45)
                        } else {
                            theme.border
                        },
                    );

                    // 2 lignes d'identification
                    let title = if app.instance_count > 1 {
                        format!("{} ({})", app.display_name, app.instance_count)
                    } else {
                        app.display_name.clone()
                    };
                    let sub = match &app.window_title {
                        Some(wt) if !wt.eq_ignore_ascii_case(&app.display_name) => {
                            format!("{} · {} · {wt}", app.app_role, app.name)
                        }
                        _ => format!("{} · {}", app.app_role, app.name),
                    };
                    let name_w = (col_ram - row_r.x - 16.0).max(80.0);
                    ui.text_in(
                        Rect::new(row_r.x + 10.0, row_r.y + 5.0, name_w, 17.0),
                        &ellipsize(&title, 12.5, Weight::Semibold, name_w),
                        12.5,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    ui.text_in(
                        Rect::new(row_r.x + 10.0, row_r.y + 22.0, name_w, 15.0),
                        &ellipsize(&sub, 11.0, Weight::Regular, name_w),
                        11.0,
                        Weight::Regular,
                        theme.text_dim,
                        Align::Left,
                    );

                    ui.text_in(
                        Rect::new(col_ram, row_r.y, ram_w - 8.0, row_r.h),
                        &format!("{} Mo", app.ram_mb),
                        12.0,
                        Weight::Medium,
                        theme.text,
                        Align::Right,
                    );
                    ui.text_in(
                        Rect::new(col_cpu, row_r.y, cpu_w - 8.0, row_r.h),
                        &format!("{:.1}%", app.cpu_percent),
                        12.0,
                        Weight::Regular,
                        if app.cpu_percent >= 5.0 {
                            theme.warning
                        } else {
                            theme.text_dim
                        },
                        Align::Right,
                    );
                    let gpu_str = if app.vram_mb > 0 || app.gpu_percent >= 0.1 {
                        format!("{:.0}% / {} Mo", app.gpu_percent, app.vram_mb)
                    } else {
                        "-".to_string()
                    };
                    ui.text_in(
                        Rect::new(col_gpu, row_r.y, gpu_w - 8.0, row_r.h),
                        &gpu_str,
                        11.5,
                        Weight::Regular,
                        if app.vram_mb >= 40 || app.gpu_percent >= 2.0 {
                            theme.accent
                        } else {
                            theme.text_dim
                        },
                        Align::Right,
                    );

                    let st_tone = match app.status {
                        AppStopStatus::KillEnabled => Tone::Success,
                        AppStopStatus::Whitelisted => Tone::Accent,
                        AppStopStatus::StoppableCandidate => Tone::Warning,
                        AppStopStatus::Protected(_) => Tone::Danger,
                        _ => Tone::Neutral,
                    };
                    let st_label = app.status.short_label();
                    let sw = measure(st_label, 12.0, Weight::Semibold) + 20.0;
                    ui.at(
                        Rect::new(col_st + (st_w - sw) * 0.5, row_r.center().y - 12.0, sw, 24.0),
                        |ui| {
                            Badge::new(st_label).tone(st_tone).show(ui);
                        },
                    );

                    if !is_protected {
                        ui.keyed(&app.normalized_name, |ui| {
                            if matches!(app.status, AppStopStatus::Whitelisted) {
                                let r = Rect::new(col_act + 8.0, row_r.center().y - 15.0, act_w - 16.0, 30.0);
                                let resp = ui.at(r, |ui| {
                                    Button::new("Retirer WL").small().secondary().full_width().show(ui)
                                });
                                if resp.clicked {
                                    actions.push(UiAction::Command(WorkerCommand::RemoveFromWhitelist {
                                        name: app.name.clone(),
                                    }));
                                }
                            } else {
                                let kill_on = matches!(app.status, AppStopStatus::KillEnabled);
                                let rk = Rect::new(col_act + 6.0, row_r.center().y - 15.0, 82.0, 30.0);
                                let resp_k = ui.at(rk, |ui| {
                                    Button::new(if kill_on { "Kill ON" } else { "+ Kill" })
                                        .small()
                                        .style(if kill_on {
                                            ButtonStyle::Primary
                                        } else {
                                            ButtonStyle::Secondary
                                        })
                                        .full_width()
                                        .show(ui)
                                });
                                if resp_k.clicked {
                                    actions.push(UiAction::Command(WorkerCommand::ToggleKillByName {
                                        name: app.name.clone(),
                                        category: app.suggested_category,
                                    }));
                                }

                                let rw = Rect::new(rk.right() + 6.0, row_r.center().y - 15.0, 64.0, 30.0);
                                let resp_w = ui.at(rw, |ui| {
                                    Button::new("+ WL").small().outline().full_width().show(ui)
                                });
                                if resp_w.clicked {
                                    actions.push(UiAction::Command(WorkerCommand::AddToWhitelist {
                                        name: app.name.clone(),
                                    }));
                                }
                            }
                        });
                    }

                    let tip_body = match app.status {
                        AppStopStatus::Protected(reason) => format!(
                            "Processus : {} ({} instance(s))\nProtégé par la denylist : {reason}.",
                            app.name, app.instance_count
                        ),
                        AppStopStatus::KillEnabled => format!(
                            "Processus : {} ({} instance(s))\nArmée : fermée automatiquement pendant un jeu.",
                            app.name, app.instance_count
                        ),
                        AppStopStatus::Whitelisted => format!(
                            "Processus : {} ({} instance(s))\nProtégée par votre whitelist (fermeture et Working Set ignorés).",
                            app.name, app.instance_count
                        ),
                        _ => format!(
                            "Processus : {} ({} instance(s))\nRôle : {}\nRAM {} Mo · CPU {:.1}% · VRAM {} Mo.",
                            app.name, app.instance_count, app.app_role, app.ram_mb, app.cpu_percent, app.vram_mb
                        ),
                    };
                    tips.push((
                        Rect::new(row_r.x, row_r.y, (col_act - row_r.x).max(60.0), row_r.h),
                        format!("an_row_{}", app.normalized_name),
                        app.display_name.clone(),
                        tip_body,
                    ));
                }
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 1 : Apps à fermer -----------------------------------------

    fn draw_kill_list_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);

        let eligible_rules: Vec<&ProcessRule> = snap
            .config
            .kill_processes
            .iter()
            .filter(|r| {
                !safety::is_os_auto_respawn_helper(&r.name)
                    && !safety::is_non_relaunchable_console_or_helper(&r.name)
            })
            .collect();
        let eligible_count = eligible_rules.len();
        let armed_count = eligible_rules
            .iter()
            .filter(|r| !optimizer::is_relaunch_excluded(&r.name, &snap.config))
            .count();

        // En-tête : interrupteur global relance + Toutes + recherche
        let bar_r = Rect::new(inner.x, inner.y, inner.w, 38.0);
        let mut master = snap.config.relaunch_all_closed_apps;
        let master_lbl = format!("Relancer auto à la fin ({armed_count}/{eligible_count})");
        let master_w = measure(&master_lbl, 13.0, Weight::Regular) + 64.0;
        let master_r = Rect::new(bar_r.x, bar_r.y + 3.0, master_w, 32.0);
        let master_resp = ui.at(master_r, |ui| {
            Toggle::new(&mut master).label(&master_lbl).show(ui)
        });
        if master_resp.changed {
            actions.push(UiAction::Command(WorkerCommand::ToggleAutoRelaunchAll));
        }
        self.note_tip(
            ui,
            master_r,
            "kl_master",
            "Interrupteur global de relance",
            "Si désactivé, aucune application fermée ne sera relancée à la fin du jeu. Si activé, toutes les applications détectées ouvertes avant la fermeture puis fermées sont relancées, sauf celles exclues dans Paramètres → Ne pas relancer (mode normal non-Admin, MSIX/Store et Squirrel).",
        );

        let all_r = Rect::new(master_r.right() + 12.0, bar_r.y + 3.0, 96.0, 32.0);
        let all_resp = ui.at(all_r, |ui| {
            Button::new("Toutes")
                .small()
                .pill()
                .secondary()
                .icon(Icon::Check)
                .full_width()
                .show(ui)
        });
        if all_resp.clicked {
            actions.push(UiAction::Command(WorkerCommand::SetAllRelaunch(true)));
        }
        self.note_tip(
            ui,
            all_r,
            "kl_all",
            "Armer la relance sur toutes les apps",
            "Active la relance sur 100 % des applications de bureau (exclut consoles et helpers OS).",
        );

        let search_w = (bar_r.right() - (all_r.right() + 12.0)).clamp(120.0, 260.0);
        ui.at(Rect::new(bar_r.right() - search_w, bar_r.y - 3.0, search_w, 44.0), |ui| {
            TextField::new(&mut self.search_kill)
                .placeholder("Rechercher une app...")
                .icon(Icon::Search)
                .width(search_w)
                .show(ui);
        });

        let query = self.search_kill.trim().to_ascii_lowercase();
        let filtered: Vec<(usize, &ProcessRule)> = snap
            .config
            .kill_processes
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if query.is_empty() {
                    return true;
                }
                let fname = safety::friendly_app_info(&r.name)
                    .map(|(f, _)| f.to_ascii_lowercase())
                    .unwrap_or_default();
                r.name.to_ascii_lowercase().contains(&query) || fname.contains(&query)
            })
            .collect();

        let list_r = Rect::new(inner.x, bar_r.bottom() + 12.0, inner.w, (inner.bottom() - (bar_r.bottom() + 12.0)).max(60.0));
        let row_h = 46.0;
        let view_top = list_r.y;
        let view_bottom = list_r.bottom();
        let mut tips = Vec::new();

        ui.at(list_r, |ui| {
            ui.scroll(list_r.h, false, |ui| {
                for (idx, rule) in filtered {
                    let slot = ui.allocate(vec2(ui.available_width(), row_h));
                    if slot.bottom() < view_top - row_h || slot.y > view_bottom + row_h {
                        continue;
                    }
                    let row_r = Rect::new(slot.x, slot.y + 1.0, slot.w, row_h - 4.0);
                    let denied = safety::is_process_denied(&rule.name);
                    let whitelisted =
                        safety::is_whitelisted_process(&rule.name, &snap.config.whitelist_processes);

                    ui.fill(row_r, 9.0, theme.surface_alt);
                    ui.stroke(
                        row_r,
                        9.0,
                        1.0,
                        if denied {
                            theme.warning.alpha(0.55)
                        } else if whitelisted {
                            theme.accent.alpha(0.55)
                        } else {
                            theme.border
                        },
                    );

                    ui.keyed(&rule.name, |ui| {
                        let sw_r = Rect::new(row_r.x + 10.0, row_r.center().y - 10.0, 38.0, 20.0);
                        let sw_on = rule.enabled && !denied && !whitelisted;
                        if spring_switch(ui, sw_r, sw_on, !denied && !whitelisted) {
                            actions.push(UiAction::Command(WorkerCommand::ToggleProcess(idx)));
                        }

                        let controls_w = 342.0;
                        let name_x = sw_r.right() + 12.0;
                        let name_w = (row_r.right() - controls_w - name_x - 10.0).max(80.0);
                        let norm = safety::normalize_process_name(&rule.name);
                        let friendly = match safety::friendly_app_info(&rule.name) {
                            Some((fname, _)) => format!("{fname} ({})", rule.name),
                            None => rule.name.clone(),
                        };
                        let live = snap
                            .analyzed_apps
                            .iter()
                            .find(|a| a.normalized_name == norm)
                            .map(|a| {
                                if a.vram_mb > 0 {
                                    format!("{} Mo RAM · {} Mo VRAM", a.ram_mb, a.vram_mb)
                                } else {
                                    format!("{} Mo RAM", a.ram_mb)
                                }
                            })
                            .unwrap_or_else(|| "inactif".to_string());

                        ui.text_in(
                            Rect::new(name_x, row_r.y + 5.0, name_w, 17.0),
                            &ellipsize(&friendly, 12.5, Weight::Semibold, name_w),
                            12.5,
                            Weight::Semibold,
                            theme.text,
                            Align::Left,
                        );
                        ui.text_in(
                            Rect::new(name_x, row_r.y + 22.0, name_w, 15.0),
                            &live,
                            11.0,
                            Weight::Regular,
                            if denied {
                                theme.warning
                            } else if whitelisted {
                                theme.accent
                            } else {
                                theme.text_dim
                            },
                            Align::Left,
                        );

                        // Contrôles alignés à droite : Cat, Doux/Force, Relance, WL, Suppr
                        let mut cx = row_r.right() - controls_w;
                        let cy = row_r.center().y;

                        let cat_txt = rule.category.to_string().to_ascii_uppercase();
                        ui.at(Rect::new(cx, cy - 12.0, 50.0, 24.0), |ui| {
                            Badge::new(&cat_txt).show(ui);
                        });
                        cx += 56.0;

                        let fk_r = Rect::new(cx, cy - 15.0, 62.0, 30.0);
                        let fk_resp = ui.at(fk_r, |ui| {
                            Button::new(if rule.force_kill { "Force" } else { "Doux" })
                                .small()
                                .style(if rule.force_kill {
                                    ButtonStyle::Outline
                                } else {
                                    ButtonStyle::Secondary
                                })
                                .full_width()
                                .show(ui)
                        });
                        if fk_resp.clicked {
                            actions.push(UiAction::Command(WorkerCommand::ToggleForceKill(idx)));
                        }
                        tips.push((
                            fk_r,
                            format!("kl_fk_{idx}"),
                            if rule.force_kill { "Mode Force" } else { "Mode Doux" }.to_string(),
                            if rule.force_kill {
                                "Envoie WM_CLOSE puis termine les processus du groupe s'ils résistent (Spotify, Discord, Widgets)."
                            } else {
                                "Envoie WM_CLOSE aux fenêtres visibles. Les apps réduites en tray sont aussi fermées proprement."
                            }
                            .to_string(),
                        ));
                        cx += 68.0;

                        let non_rel = safety::is_non_relaunchable_console_or_helper(&rule.name);
                        let will_rel = !non_rel && optimizer::should_relaunch_rule(rule, &snap.config);
                        let rel_r = Rect::new(cx, cy - 15.0, 106.0, 30.0);
                        if non_rel {
                            ui.at(Rect::new(cx + 8.0, cy - 12.0, 90.0, 24.0), |ui| {
                                Badge::new("CLI / Helper").show(ui);
                            });
                            tips.push((
                                rel_r,
                                format!("kl_rel_{idx}"),
                                "Non relancé automatiquement".to_string(),
                                "Exécutable console ou helper interne : la relance automatique est bloquée.".to_string(),
                            ));
                        } else {
                            let excluded = optimizer::is_relaunch_excluded(&rule.name, &snap.config);
                            let rel_lbl = if !snap.config.relaunch_all_closed_apps {
                                "Global OFF"
                            } else if excluded {
                                "Exclu relance"
                            } else {
                                "Relance ON"
                            };
                            let rel_resp = ui.at(rel_r, |ui| {
                                Button::new(rel_lbl)
                                    .small()
                                    .style(if will_rel {
                                        ButtonStyle::Primary
                                    } else {
                                        ButtonStyle::Secondary
                                    })
                                    .full_width()
                                    .show(ui)
                            });
                            if rel_resp.clicked {
                                actions.push(UiAction::Command(WorkerCommand::ToggleRelaunch(idx)));
                            }
                            tips.push((
                                rel_r,
                                format!("kl_rel_{idx}"),
                                "Relance à la fermeture du jeu".to_string(),
                                if !snap.config.relaunch_all_closed_apps {
                                    "Attention : l'interrupteur global est OFF, aucune app ne sera relancée."
                                } else if will_rel {
                                    "Cette app sera relancée automatiquement en mode normal non-Admin. Cliquez pour l'exclure."
                                } else {
                                    "Exclue de la relance (Paramètres → Ne pas relancer). Cliquez pour la relancer à la fin du jeu."
                                }
                                .to_string(),
                            ));
                        }
                        cx += 112.0;

                        let wl_r = Rect::new(cx, cy - 15.0, 62.0, 30.0);
                        let wl_resp = ui.at(wl_r, |ui| {
                            Button::new(if whitelisted { "WL ON" } else { "+ WL" })
                                .small()
                                .style(if whitelisted {
                                    ButtonStyle::Primary
                                } else {
                                    ButtonStyle::Outline
                                })
                                .full_width()
                                .show(ui)
                        });
                        if wl_resp.clicked {
                            if whitelisted {
                                actions.push(UiAction::Command(WorkerCommand::RemoveFromWhitelist {
                                    name: rule.name.clone(),
                                }));
                            } else {
                                actions.push(UiAction::Command(WorkerCommand::AddToWhitelist {
                                    name: rule.name.clone(),
                                }));
                            }
                        }
                        cx += 68.0;

                        let del_r = Rect::new(cx, cy - 15.0, 30.0, 30.0);
                        let del_resp = ui.at(del_r, |ui| {
                            IconButton::new(Icon::Close)
                                .style(ButtonStyle::Danger)
                                .size(30.0)
                                .show(ui)
                        });
                        if del_resp.clicked {
                            actions.push(UiAction::Command(WorkerCommand::RemoveKillProcess(idx)));
                        }
                        tips.push((
                            del_r,
                            format!("kl_del_{idx}"),
                            "Supprimer la règle".to_string(),
                            "Retire définitivement cette application de kill_processes dans config.json.".to_string(),
                        ));

                        if !rule.note.is_empty() {
                            tips.push((
                                Rect::new(name_x, row_r.y, name_w, row_r.h),
                                format!("kl_row_{idx}"),
                                friendly,
                                rule.note.clone(),
                            ));
                        }
                    });
                }
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 2 : Nettoyeur RAM -----------------------------------------

    fn draw_memory_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);
        let mc = &snap.config.memory_cleaner;

        // Bandeau supérieur
        let banner_r = Rect::new(inner.x, inner.y, inner.w, 60.0);
        ui.fill(banner_r, 12.0, theme.surface_alt);
        ui.stroke(banner_r, 12.0, 1.0, theme.border);

        let btn_w = 258.0;
        let btn_r = Rect::new(banner_r.right() - btn_w - 12.0, banner_r.y + 11.0, btn_w, 38.0);
        let btn_lbl = if snap.memory_clean_in_progress {
            "Nettoyage en cours..."
        } else {
            "Nettoyer la RAM maintenant"
        };
        let btn_resp = ui.at(btn_r, |ui| {
            Button::new(btn_lbl)
                .shine()
                .pill()
                .icon(Icon::Bolt)
                .loading(snap.memory_clean_in_progress)
                .full_width()
                .show(ui)
        });
        if btn_resp.clicked {
            actions.push(UiAction::Command(WorkerCommand::CleanMemoryNow(
                "manuel (GUI)".to_string(),
            )));
        }

        let info_w = (btn_r.x - banner_r.x - 28.0).max(160.0);
        let phys = format!(
            "Physique : {} / {} Mo libres ({}% chargée)  •  Virtuelle : {} / {} Mo libres",
            snap.metrics.ram_free_mb,
            snap.metrics.ram_total_mb,
            snap.metrics.ram_load_percent,
            snap.metrics.virtual_free_mb,
            snap.metrics.virtual_total_mb
        );
        ui.text_in(
            Rect::new(banner_r.x + 14.0, banner_r.y + 10.0, info_w, 20.0),
            &ellipsize(&phys, 13.0, Weight::Semibold, info_w),
            13.0,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        let last = match &snap.last_memory_clean {
            Some(rep) => format!("Dernier nettoyage : {}", rep.format_compact_summary()),
            None if !snap.elevated => {
                "Mode Non-Admin : relancez en administrateur pour activer le nettoyage noyau.".to_string()
            }
            None => "Portage natif 100 % Rust de WinMemoryCleaner  ·  Raccourci Ctrl+Shift+M".to_string(),
        };
        ui.text_in(
            Rect::new(banner_r.x + 14.0, banner_r.y + 32.0, info_w, 18.0),
            &ellipsize(&last, 12.0, Weight::Regular, info_w),
            12.0,
            Weight::Regular,
            if snap.last_memory_clean.is_some() {
                theme.success
            } else if !snap.elevated {
                theme.warning
            } else {
                theme.text_dim
            },
            Align::Left,
        );

        // Corps 2 colonnes scrollable
        let body_r = Rect::new(
            inner.x,
            banner_r.bottom() + 12.0,
            inner.w,
            (inner.bottom() - (banner_r.bottom() + 12.0)).max(120.0),
        );
        let gap = 12.0;
        let left_w = ((body_r.w - 10.0 - gap) * 0.50).floor();
        let right_w = (body_r.w - 10.0 - gap - left_w).max(200.0);
        let mut tips = Vec::new();

        ui.at(body_r, |ui| {
            ui.scroll(body_r.h, false, |ui| {
                ui.row(|ui| {
                    // Colonne gauche : 8 zones mémoire
                    ui.column(left_w, |ui| {
                        ui.card(|ui| {
                            ui.paragraph(
                                "Zones mémoire à nettoyer",
                                14.0,
                                Weight::Semibold,
                                theme.text,
                                Align::Left,
                            );
                            for area in MemoryArea::ALL {
                                let mut on = mc.areas.is_enabled(*area);
                                let resp = Toggle::new(&mut on)
                                    .label(area.label_fr())
                                    .spread()
                                    .show(ui);
                                if resp.changed {
                                    actions.push(UiAction::Command(WorkerCommand::ToggleMemoryArea(*area)));
                                }
                                tips.push((
                                    resp.rect,
                                    format!("mc_area_{}", area.cli_key()),
                                    area.label_fr().to_string(),
                                    area.description_fr().to_string(),
                                ));
                            }
                        });
                    });

                    // Colonne droite : Automatisation + Exclusions Working Set
                    ui.column(right_w, |ui| {
                        ui.card(|ui| {
                            ui.paragraph(
                                "Automatisation & options",
                                14.0,
                                Weight::Semibold,
                                theme.text,
                                Align::Left,
                            );
                            let mut t_start = mc.clean_on_game_start;
                            let r1 = Toggle::new(&mut t_start)
                                .label("Nettoyer au lancement d'un jeu")
                                .spread()
                                .show(ui);
                            if r1.changed {
                                actions.push(UiAction::Command(WorkerCommand::ToggleCleanOnGameStart));
                            }
                            tips.push((
                                r1.rect,
                                "mc_start".to_string(),
                                "Nettoyage auto au lancement".to_string(),
                                "Purge les zones cochées à chaque démarrage ou changement de jeu détecté.".to_string(),
                            ));

                            let mut t_game = mc.clean_while_gaming;
                            let r2 = Toggle::new(&mut t_game)
                                .label("Anti-stutter en jeu (Standby < 20%)")
                                .spread()
                                .show(ui);
                            if r2.changed {
                                actions.push(UiAction::Command(WorkerCommand::ToggleCleanWhileGaming));
                            }
                            tips.push((
                                r2.rect,
                                "mc_gaming".to_string(),
                                "Anti-stutter en partie".to_string(),
                                "Si la RAM libre descend sous 20 % en jeu, purge uniquement la Standby List / cache noyau (cooldown 3 min, zéro OpenProcess).".to_string(),
                            ));

                            let mut t_hk = mc.enable_hotkey;
                            if Toggle::new(&mut t_hk)
                                .label("Raccourci global Ctrl+Shift+M")
                                .spread()
                                .show(ui)
                                .changed
                            {
                                actions.push(UiAction::Command(WorkerCommand::ToggleMemoryHotkey));
                            }

                            let mut t_notif = mc.show_notifications;
                            if Toggle::new(&mut t_notif)
                                .label("Notifications après nettoyage")
                                .spread()
                                .show(ui)
                                .changed
                            {
                                actions.push(UiAction::Command(WorkerCommand::ToggleMemoryNotifications));
                            }

                            let mut t_prot = mc.protect_games_and_whitelist;
                            if Toggle::new(&mut t_prot)
                                .label("Protéger jeux & Whitelist (Working Set)")
                                .spread()
                                .show(ui)
                                .changed
                            {
                                actions.push(UiAction::Command(WorkerCommand::ToggleProtectGamesInCleaner));
                            }

                            ui.divider();

                            ui.caption("Optimisation RAM périodique en arrière-plan (fenêtre réduite au tray incluse) :");
                            let interval = mc.auto_clean_interval_mins;
                            let thresh = mc.auto_clean_below_free_percent;
                            let interval_lbl = match interval {
                                0 => "Désactivé".to_string(),
                                m if m >= 60 && m % 60 == 0 => format!("{} h", m / 60),
                                m => format!("{m} min"),
                            };
                            let thresh_lbl = if thresh == 0 {
                                "Désactivé".to_string()
                            } else {
                                format!("< {thresh}% libre")
                            };
                            let half = ((ui.available_width() - 10.0) * 0.5).max(120.0);
                            ui.row(|ui| {
                                // Toutes les X minutes
                                ui.column(half, |ui| {
                                    ui.caption("Toutes les X minutes");
                                    ui.row(|ui| {
                                        if Button::new("-").small().show(ui).clicked && interval > 0 {
                                            let next = interval.saturating_sub(15).min(1440);
                                            actions.push(UiAction::Command(
                                                WorkerCommand::SetAutoCleanInterval(next),
                                            ));
                                        }
                                        ui.label(&interval_lbl);
                                        if Button::new("+").small().show(ui).clicked && interval < 1440 {
                                            let next = (interval + 15).min(1440);
                                            actions.push(UiAction::Command(
                                                WorkerCommand::SetAutoCleanInterval(next),
                                            ));
                                        }
                                    });
                                });
                                // Dès qu'il reste moins de X% de RAM libre
                                ui.column(half, |ui| {
                                    ui.caption("Dès qu'il reste moins de X%");
                                    ui.row(|ui| {
                                        if Button::new("-").small().show(ui).clicked && thresh > 0 {
                                            let next = thresh.saturating_sub(5);
                                            actions.push(UiAction::Command(
                                                WorkerCommand::SetAutoCleanBelowPercent(next),
                                            ));
                                        }
                                        ui.label(&thresh_lbl);
                                        if Button::new("+").small().show(ui).clicked && thresh < 95 {
                                            let next = (thresh + 5).min(95);
                                            actions.push(UiAction::Command(
                                                WorkerCommand::SetAutoCleanBelowPercent(next),
                                            ));
                                        }
                                    });
                                });
                            });
                        });

                        ui.card(|ui| {
                            ui.paragraph(
                                &format!("Exclusions Working Set ({})", mc.excluded_processes.len()),
                                13.5,
                                Weight::Semibold,
                                theme.text,
                                Align::Left,
                            );
                            let input_w = (ui.available_width() - 96.0).max(100.0);
                            let mut add_submitted = false;
                            ui.row(|ui| {
                                let tf = TextField::new(&mut self.new_mem_exclusion)
                                    .placeholder("Ex: obs64.exe")
                                    .width(input_w)
                                    .show(ui);
                                add_submitted |= tf.clicked;
                                if Button::new("Ajouter").small().show(ui).clicked {
                                    add_submitted = true;
                                }
                            });
                            if add_submitted && !self.new_mem_exclusion.trim().is_empty() {
                                let name = self.new_mem_exclusion.trim().to_string();
                                self.new_mem_exclusion.clear();
                                actions.push(UiAction::Command(WorkerCommand::AddMemoryExclusion(name)));
                            }
                            if mc.excluded_processes.is_empty() {
                                ui.caption("Aucune exclusion perso (jeux & Whitelist déjà protégés).");
                            } else {
                                for ex in &mc.excluded_processes {
                                    ui.keyed(ex, |ui| {
                                        let label_w = (ui.available_width() - 40.0).max(80.0);
                                        ui.row(|ui| {
                                            ui.column(label_w, |ui| {
                                                ui.label(ex);
                                            });
                                            if IconButton::new(Icon::Close)
                                                .style(ButtonStyle::Danger)
                                                .size(28.0)
                                                .show(ui)
                                                .clicked
                                            {
                                                actions.push(UiAction::Command(
                                                    WorkerCommand::RemoveMemoryExclusion(ex.clone()),
                                                ));
                                            }
                                        });
                                    });
                                }
                            }
                        });
                    });
                });
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 3 : Nettoyeur Disque --------------------------------------

    fn draw_disk_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);

        // Bandeau supérieur
        let banner_r = Rect::new(inner.x, inner.y, inner.w, 60.0);
        ui.fill(banner_r, 12.0, theme.surface_alt);
        ui.stroke(banner_r, 12.0, 1.0, theme.border);

        let mut right_x = banner_r.right() - 12.0;
        if snap.disk_busy {
            let cancel_r = Rect::new(right_x - 104.0, banner_r.y + 13.0, 104.0, 34.0);
            if ui
                .at(cancel_r, |ui| Button::new("Annuler").small().danger().full_width().show(ui))
                .clicked
            {
                actions.push(UiAction::Command(WorkerCommand::CancelDiskOp));
            }
            right_x = cancel_r.x - 10.0;
        } else {
            let clean_r = Rect::new(right_x - 104.0, banner_r.y + 13.0, 104.0, 34.0);
            if ui
                .at(clean_r, |ui| {
                    Button::new("Nettoyer").small().pill().shine().full_width().show(ui)
                })
                .clicked
            {
                actions.push(UiAction::Command(WorkerCommand::CleanDiskNow));
            }
            let scan_r = Rect::new(clean_r.x - 106.0, banner_r.y + 13.0, 98.0, 34.0);
            if ui
                .at(scan_r, |ui| {
                    Button::new("Analyser")
                        .small()
                        .pill()
                        .secondary()
                        .icon(Icon::Search)
                        .full_width()
                        .show(ui)
                })
                .clicked
            {
                actions.push(UiAction::Command(WorkerCommand::ScanDiskNow));
            }
            right_x = scan_r.x - 12.0;
        }

        let title_w = (right_x - banner_r.x - 14.0).max(160.0);
        let headline = if snap.disk_reclaimable_bytes > 0 {
            format!(
                "Récupérable (sélection) : {}  •  {}",
                disk_cleaner::format_bytes(snap.disk_reclaimable_bytes),
                if snap.disk_source_summary.is_empty() {
                    "FluentCleaner (Rust)"
                } else {
                    &snap.disk_source_summary
                }
            )
        } else if !snap.disk_source_summary.is_empty() {
            format!("Base : {}", snap.disk_source_summary)
        } else {
            "Nettoyeur Disque — Winapp2.ini & Windows Storage (COM)".to_string()
        };
        ui.text_in(
            Rect::new(banner_r.x + 14.0, banner_r.y + 8.0, title_w, 20.0),
            &ellipsize(&headline, 13.0, Weight::Semibold, title_w),
            13.0,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        ui.text_in(
            Rect::new(banner_r.x + 14.0, banner_r.y + 29.0, title_w, 16.0),
            &ellipsize(&snap.disk_status, 11.5, Weight::Regular, title_w),
            11.5,
            Weight::Regular,
            if snap.disk_busy {
                theme.accent
            } else if snap.disk_reclaimable_bytes > 0 || snap.disk_last_freed_bytes.is_some() {
                theme.success
            } else {
                theme.text_dim
            },
            Align::Left,
        );
        if snap.disk_busy {
            ui.at(Rect::new(banner_r.x + 14.0, banner_r.bottom() - 10.0, title_w, 6.0), |ui| {
                ProgressBar::indeterminate().show(ui);
            });
        }

        // Rangée des 5 préréglages de sélection + compteur de règles cochées
        let presets_y = banner_r.bottom() + 10.0;
        ui.text_in(
            Rect::new(inner.x, presets_y + 6.0, 86.0, 20.0),
            "Préréglages",
            12.0,
            Weight::Semibold,
            theme.text_dim,
            Align::Left,
        );
        let count_w = 170.0;
        let count_r = Rect::new(inner.right() - count_w, presets_y + 6.0, count_w, 20.0);
        let selected_total = snap.disk_entries.iter().filter(|e| e.selected).count();
        ui.text_in(
            count_r,
            &format!("{selected_total} / {} règles cochées", snap.disk_entries.len()),
            12.0,
            Weight::Medium,
            if selected_total > 0 {
                theme.text_dim
            } else {
                theme.text_faint
            },
            Align::Right,
        );
        let mut px = inner.x + 90.0;
        let mut preset_tips: Vec<(Rect, String, String, String)> = Vec::new();
        for preset in disk_cleaner::DiskCleanPreset::all() {
            let label = preset.label_fr();
            let w = (measure(label, 12.0, Weight::Semibold) + 28.0).max(54.0);
            if px + w > count_r.x - 8.0 {
                break;
            }
            let pr = Rect::new(px, presets_y, w, 32.0);
            let resp = ui.at(pr, |ui| {
                Button::new(label)
                    .small()
                    .pill()
                    .secondary()
                    .full_width()
                    .show(ui)
            });
            if resp.clicked {
                actions.push(UiAction::Command(WorkerCommand::ApplyDiskPreset(preset)));
            }
            preset_tips.push((
                pr,
                format!("dc_preset_{}", label),
                format!("Préréglage « {} »", label),
                preset.hint_fr().to_string(),
            ));
            px += w + 6.0;
        }
        for (r, k, t, b) in preset_tips {
            self.note_tip(ui, r, k, t, b);
        }

        // Barre de filtres + recherche + tout décocher
        let bar_y = presets_y + 42.0;
        let seg_w = 500.0;
        let clr_w = 104.0;
        let search_w = (inner.w - seg_w - clr_w - 24.0).max(90.0);

        ui.at(Rect::new(inner.x, bar_y, seg_w, 38.0), |ui| {
            Segmented::new(
                &mut self.disk_filter_idx,
                &["Toutes", "Cochées", "Résultats", "Windows", "Navig.", "Apps"],
            )
            .full_width()
            .show(ui);
        });
        let search_x = inner.x + seg_w + 8.0;
        if inner.right() - (clr_w + 16.0) - search_x >= 80.0 {
            ui.at(Rect::new(search_x, bar_y - 3.0, search_w, 44.0), |ui| {
                TextField::new(&mut self.search_disk)
                    .placeholder("Rechercher...")
                    .icon(Icon::Search)
                    .width(search_w)
                    .show(ui);
            });
        }
        let clr_r = Rect::new(inner.right() - clr_w, bar_y + 3.0, clr_w, 32.0);
        if ui
            .at(clr_r, |ui| Button::new("Tout décocher").small().ghost().full_width().show(ui))
            .clicked
        {
            actions.push(UiAction::Command(WorkerCommand::DeselectAllDiskEntries));
        }

        let is_browser = |cat: &str| {
            let l = cat.to_ascii_lowercase();
            l.contains("chrome")
                || l.contains("edge")
                || l.contains("firefox")
                || l.contains("brave")
                || l.contains("opera")
                || l.contains("vivaldi")
                || l.contains("arc")
                || l.contains("safari")
        };
        let is_win = |cat: &str| {
            let l = cat.to_ascii_lowercase();
            l == "windows" || l.contains("storage (by windows)")
        };

        let df = DiskFilter::from_index(self.disk_filter_idx);
        let q = self.search_disk.trim().to_ascii_lowercase();
        let items: Vec<&DiskEntryView> = snap
            .disk_entries
            .iter()
            .filter(|e| {
                let f_ok = match df {
                    DiskFilter::All => true,
                    DiskFilter::Selected => e.selected,
                    DiskFilter::WithResults => e.scanned && (e.bytes > 0 || e.file_count + e.reg_count > 0),
                    DiskFilter::Windows => is_win(&e.category),
                    DiskFilter::Browsers => is_browser(&e.category),
                    DiskFilter::Apps => !is_win(&e.category) && !is_browser(&e.category),
                };
                if !f_ok {
                    return false;
                }
                if q.is_empty() {
                    true
                } else {
                    e.name.to_ascii_lowercase().contains(&q)
                        || e.category.to_ascii_lowercase().contains(&q)
                        || e.summary_fr.to_ascii_lowercase().contains(&q)
                }
            })
            .collect();

        let list_r = Rect::new(inner.x, bar_y + 48.0, inner.w, (inner.bottom() - (bar_y + 48.0)).max(60.0));
        if items.is_empty() {
            let msg = if snap.disk_busy {
                "Chargement / analyse en cours..."
            } else if !snap.disk_loaded {
                "Cliquez sur « Analyser » pour charger et scanner les règles."
            } else {
                "Aucune règle ne correspond à ce filtre."
            };
            ui.text_in(list_r, msg, 13.5, Weight::Regular, theme.text_dim, Align::Center);
            return;
        }

        let row_h = 52.0;
        let view_top = list_r.y;
        let view_bottom = list_r.bottom();
        let mut tips = Vec::new();

        ui.at(list_r, |ui| {
            ui.scroll(list_r.h, false, |ui| {
                for e in &items {
                    let slot = ui.allocate(vec2(ui.available_width(), row_h));
                    if slot.bottom() < view_top - row_h || slot.y > view_bottom + row_h {
                        continue;
                    }
                    let row_r = Rect::new(slot.x, slot.y + 1.0, slot.w, row_h - 4.0);
                    let risky = !e.safe_default && e.selected;
                    let border = if e.selected {
                        if risky {
                            theme.warning.alpha(0.75)
                        } else {
                            theme.accent.alpha(0.65)
                        }
                    } else {
                        theme.border
                    };

                    ui.keyed(&e.name, |ui| {
                        let id = ui.id();
                        let row_resp = ui.interact(id, row_r);
                        if row_resp.clicked {
                            actions.push(UiAction::Command(WorkerCommand::ToggleDiskEntry(e.name.clone())));
                        }
                        let bg = if row_resp.hovered {
                            theme.surface_hover
                        } else {
                            theme.surface_alt
                        };
                        ui.fill(row_r, 9.0, bg);
                        ui.stroke(row_r, 9.0, 1.0, border);

                        let sw_r = Rect::new(row_r.x + 10.0, row_r.center().y - 10.0, 38.0, 20.0);
                        draw_switch_visual(ui, sw_r, e.selected, true);

                        let cat_w = 132.0;
                        let cat_txt = ellipsize(&e.category, 11.5, Weight::Semibold, cat_w - 16.0);
                        let cat_r = Rect::new(sw_r.right() + 10.0, row_r.center().y - 12.0, cat_w, 24.0);
                        ui.fill(
                            cat_r,
                            12.0,
                            if e.is_volume_cache {
                                theme.accent.alpha(0.18)
                            } else {
                                theme.surface
                            },
                        );
                        ui.stroke(
                            cat_r,
                            12.0,
                            1.0,
                            if e.is_volume_cache {
                                theme.accent.alpha(0.55)
                            } else {
                                theme.border
                            },
                        );
                        ui.text_in(
                            cat_r,
                            &cat_txt,
                            11.5,
                            Weight::Semibold,
                            if e.is_volume_cache {
                                theme.accent
                            } else {
                                theme.text_dim
                            },
                            Align::Center,
                        );

                        let size_w = 156.0;
                        let tx = cat_r.right() + 12.0;
                        let tw = (row_r.right() - size_w - tx - 10.0).max(80.0);
                        let warn_icon = e.warning.is_some() || risky;
                        let name_x = if warn_icon {
                            ui.icon(
                                Icon::Bell,
                                Rect::new(tx, row_r.y + 7.0, 14.0, 14.0),
                                theme.warning,
                            );
                            tx + 18.0
                        } else {
                            tx
                        };
                        let name_col = if warn_icon {
                            theme.warning
                        } else if e.selected {
                            theme.text
                        } else {
                            theme.text_dim
                        };
                        ui.text_in(
                            Rect::new(name_x, row_r.y + 6.0, tw - (name_x - tx), 18.0),
                            &ellipsize(&e.name, 12.5, Weight::Semibold, tw - (name_x - tx)),
                            12.5,
                            Weight::Semibold,
                            name_col,
                            Align::Left,
                        );
                        let summary_line = format!("Nettoie : {}", e.summary_fr);
                        ui.text_in(
                            Rect::new(tx, row_r.y + 26.0, tw, 16.0),
                            &ellipsize(&summary_line, 11.5, Weight::Regular, tw),
                            11.5,
                            Weight::Regular,
                            if e.warning.is_some() {
                                theme.warning
                            } else {
                                theme.text_dim
                            },
                            Align::Left,
                        );

                        let right_lbl = if e.scanned {
                            if e.bytes > 0 {
                                format!(
                                    "{} ({} élém.)",
                                    disk_cleaner::format_bytes(e.bytes),
                                    e.file_count + e.reg_count
                                )
                            } else if e.reg_count > 0 {
                                format!("{} clé(s) rég.", e.reg_count)
                            } else {
                                "0 o".to_string()
                            }
                        } else if !e.safe_default {
                            "Optionnel".to_string()
                        } else {
                            e.source_label.clone()
                        };
                        ui.text_in(
                            Rect::new(row_r.right() - size_w - 8.0, row_r.y, size_w, row_r.h),
                            &right_lbl,
                            12.0,
                            Weight::Medium,
                            if e.scanned && e.bytes > 0 {
                                theme.success
                            } else {
                                theme.text_dim
                            },
                            Align::Right,
                        );

                        let mut tip = format!("Nettoie : {}", e.summary_fr);
                        if let Some(ref reason) = e.caution_reason {
                            tip.push_str(&format!("\nPrécaution : {reason}"));
                        }
                        if let Some(ref w) = e.warning {
                            tip.push_str(&format!("\nWinapp2 : {w}"));
                        }
                        if !e.target_preview.is_empty() {
                            tip.push_str("\nCibles :");
                            for p in &e.target_preview {
                                tip.push_str(&format!("\n  • {p}"));
                            }
                        }
                        if e.scanned {
                            tip.push_str(&format!(
                                "\nAnalyse : {} ({} fich., {} rég.)",
                                disk_cleaner::format_bytes(e.bytes),
                                e.file_count,
                                e.reg_count
                            ));
                        }
                        tip.push_str(&format!("\nCatégorie : {} · Source : {}", e.category, e.source_label));
                        tips.push((row_r, format!("dc_{}", e.name), e.name.clone(), tip));
                    });
                }
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 4 : Réseau & Ping -----------------------------------------

    fn draw_network_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);
        let net = &snap.config.network;

        // Bandeau supérieur : ProgressRing score + statut + actions
        let banner_r = Rect::new(inner.x, inner.y, inner.w, 64.0);
        ui.fill(banner_r, 12.0, theme.surface_alt);
        ui.stroke(banner_r, 12.0, 1.0, theme.border);

        let mut text_x = banner_r.x + 14.0;
        if let Some(ref rep) = snap.net_analysis {
            ui.at(Rect::new(banner_r.x + 12.0, banner_r.y + 8.0, 48.0, 48.0), |ui| {
                ProgressRing::new(rep.quality_score as f32 / 100.0)
                    .size(48.0)
                    .show(ui);
            });
            text_x = banner_r.x + 70.0;
        }

        let res_r = Rect::new(banner_r.right() - 142.0, banner_r.y + 15.0, 130.0, 34.0);
        if ui
            .at(res_r, |ui| {
                Button::new("Restaurer réseau")
                    .small()
                    .style(if snap.net_active {
                        ButtonStyle::Outline
                    } else {
                        ButtonStyle::Ghost
                    })
                    .full_width()
                    .show(ui)
            })
            .clicked
        {
            actions.push(UiAction::Command(WorkerCommand::RestoreNetworkNow));
        }

        let opt_r = Rect::new(res_r.x - 110.0, banner_r.y + 15.0, 102.0, 34.0);
        if ui
            .at(opt_r, |ui| {
                Button::new(if snap.net_busy { "..." } else { "Optimiser" })
                    .small()
                    .pill()
                    .shine()
                    .loading(snap.net_busy)
                    .full_width()
                    .show(ui)
            })
            .clicked
        {
            actions.push(UiAction::Command(WorkerCommand::ApplyNetworkNow));
        }

        let ana_r = Rect::new(opt_r.x - 108.0, banner_r.y + 15.0, 100.0, 34.0);
        if ui
            .at(ana_r, |ui| {
                Button::new(if snap.net_busy { "Analyse..." } else { "Analyser" })
                    .small()
                    .pill()
                    .secondary()
                    .icon(Icon::Search)
                    .full_width()
                    .show(ui)
            })
            .clicked
        {
            actions.push(UiAction::Command(WorkerCommand::AnalyzeNetworkNow));
        }

        let info_w = (ana_r.x - text_x - 12.0).max(140.0);
        let title_str = match &snap.net_analysis {
            Some(rep) => format!(
                "Qualité réseau : {}/100 ({})  •  {}",
                rep.quality_score,
                rep.quality_label_fr,
                if snap.net_active { "ACTIF" } else { "Prêt" }
            ),
            None if snap.net_active => "Optimisations réseau ACTIVES (state.json)".to_string(),
            None => "Réseau & Ping — AetherRoute V7 & NGXSMK (100 % Rust)".to_string(),
        };
        ui.text_in(
            Rect::new(text_x, banner_r.y + 12.0, info_w, 20.0),
            &ellipsize(&title_str, 13.0, Weight::Semibold, info_w),
            13.0,
            Weight::Semibold,
            theme.text,
            Align::Left,
        );
        ui.text_in(
            Rect::new(text_x, banner_r.y + 34.0, info_w, 18.0),
            &ellipsize(&snap.net_status, 11.5, Weight::Regular, info_w),
            11.5,
            Weight::Regular,
            if snap.net_busy {
                theme.accent
            } else if snap.net_active {
                theme.success
            } else {
                theme.text_dim
            },
            Align::Left,
        );

        let body_r = Rect::new(
            inner.x,
            banner_r.bottom() + 12.0,
            inner.w,
            (inner.bottom() - (banner_r.bottom() + 12.0)).max(120.0),
        );
        let gap = 12.0;
        let left_w = ((body_r.w - 10.0 - gap) * 0.52).floor();
        let right_w = (body_r.w - 10.0 - gap - left_w).max(200.0);
        let mut tips = Vec::new();

        ui.at(body_r, |ui| {
            ui.scroll(body_r.h, false, |ui| {
                ui.row(|ui| {
                    // Colonne gauche : Routage + DNS + 9 switches
                    ui.column(left_w, |ui| {
                        ui.card(|ui| {
                            ui.paragraph("Routage", 12.5, Weight::Semibold, theme.text_dim, Align::Left);
                            let mut route_idx = NetworkRoutingMode::ALL
                                .iter()
                                .position(|&m| m == net.routing_mode)
                                .unwrap_or(0);
                            let route_labels: Vec<&str> =
                                NetworkRoutingMode::ALL.iter().map(|m| m.label_fr()).collect();
                            if Segmented::new(&mut route_idx, &route_labels)
                                .full_width()
                                .show(ui)
                                .changed
                            {
                                actions.push(UiAction::Command(WorkerCommand::SetNetworkRoutingMode(
                                    NetworkRoutingMode::ALL[route_idx],
                                )));
                            }

                            ui.paragraph("Serveur DNS", 12.5, Weight::Semibold, theme.text_dim, Align::Left);
                            let mut dns_idx = DnsPreset::ALL
                                .iter()
                                .position(|&p| p == net.dns_preset)
                                .unwrap_or(0);
                            let dns_labels: Vec<&str> =
                                DnsPreset::ALL.iter().map(|p| p.label_fr()).collect();
                            if Segmented::new(&mut dns_idx, &dns_labels)
                                .full_width()
                                .show(ui)
                                .changed
                            {
                                actions.push(UiAction::Command(WorkerCommand::SetNetworkDnsPreset(
                                    DnsPreset::ALL[dns_idx],
                                )));
                            }

                            ui.divider();

                            let relay_lbl = if net.relay.protected_key_hex.is_empty() {
                                "Relais DNS/TLS Wi-Fi (CLI --set-relay)"
                            } else {
                                "Relais transparent DNS/TLS Wi-Fi"
                            };
                            let switches: [(bool, &str, WorkerCommand, &str); 9] = [
                                (
                                    net.optimize_on_game_start,
                                    "Appliquer auto au lancement d'un jeu",
                                    WorkerCommand::ToggleNetworkOnGameStart,
                                    "Applique ces réglages réseau à chaque lancement de jeu et restaure tout à la fermeture.",
                                ),
                                (
                                    net.disable_nagle,
                                    "Désactiver Nagle (TCPNoDelay)",
                                    WorkerCommand::ToggleNetworkNagle,
                                    "Envoie immédiatement les petits paquets TCP sans mise en tampon.",
                                ),
                                (
                                    net.disable_network_throttling,
                                    "MMCSS sans bridage réseau",
                                    WorkerCommand::ToggleNetworkThrottling,
                                    "NetworkThrottlingIndex = 0xFFFFFFFF et SystemResponsiveness = 10.",
                                ),
                                (
                                    net.qos_dscp_games,
                                    "QoS DSCP 46 (jeux UDP)",
                                    WorkerCommand::ToggleNetworkQos,
                                    "Priorise les paquets UDP de Valorant, CS2, LoL et watch_processes (EF / DSCP 46).",
                                ),
                                (
                                    net.disable_nic_power_saving,
                                    "Couper économie d'énergie NIC",
                                    WorkerCommand::ToggleNetworkNicPower,
                                    "Empêche la mise en veille de la carte Ethernet/Wi-Fi en jeu.",
                                ),
                                (
                                    net.disable_lso_ipv4,
                                    "Désactiver LSO IPv4",
                                    WorkerCommand::ToggleNetworkLso,
                                    "Réduit les micro-pics de latence sur certaines cartes réseau.",
                                ),
                                (
                                    net.disable_wlan_autoconfig,
                                    "Couper scan Wi-Fi en arrière-plan",
                                    WorkerCommand::ToggleNetworkWlanAutoconfig,
                                    "Évite les pics de ping périodiques causés par WLAN AutoConfig.",
                                ),
                                (
                                    net.optimize_mtu,
                                    "Ajuster MTU optimal automatiquement",
                                    WorkerCommand::ToggleNetworkMtu,
                                    "Découvre le Path MTU sans fragmentation via ICMP DF (store=active).",
                                ),
                                (
                                    net.relay.enabled,
                                    relay_lbl,
                                    WorkerCommand::ToggleNetworkRelay,
                                    "Relais transparent WSS dual Render + Cloudflare (clé DPAPI). UDP jeu/voix direct.",
                                ),
                            ];
                            for (idx, (val, lbl, cmd, desc)) in switches.into_iter().enumerate() {
                                let mut on = val;
                                let resp = Toggle::new(&mut on).label(lbl).spread().show(ui);
                                if resp.changed {
                                    actions.push(UiAction::Command(cmd));
                                }
                                tips.push((resp.rect, format!("net_sw_{idx}"), lbl.to_string(), desc.to_string()));
                            }
                        });
                    });

                    // Colonne droite : cartes Wi-Fi / Eth + latences DNS & serveurs de jeu
                    ui.column(right_w, |ui| {
                        let (w_sub, w_stats, e_sub, e_stats, mtu_lbl) = match &snap.net_analysis {
                            Some(rep) => (
                                rep.links.wifi_label.as_str(),
                                rep.links.wifi_stats.as_ref(),
                                rep.links.eth_label.as_str(),
                                rep.links.eth_stats.as_ref(),
                                rep.discovered_mtu
                                    .map(|m| format!("Path MTU : {m} o"))
                                    .unwrap_or_else(|| "Path MTU : n/a".to_string()),
                            ),
                            None => (
                                "En attente d'analyse",
                                None,
                                "En attente d'analyse",
                                None,
                                "Path MTU : non mesuré".to_string(),
                            ),
                        };
                        let half = ((right_w - 10.0) * 0.5).max(110.0);
                        ui.row(|ui| {
                            ui.column(half, |ui| draw_link_card(ui, "Wi-Fi", w_sub, w_stats));
                            ui.column(half, |ui| draw_link_card(ui, "Ethernet / USB", e_sub, e_stats));
                        });

                        ui.card(|ui| {
                            ui.row(|ui| {
                                ui.paragraph(
                                    "DNS & serveurs de jeu",
                                    13.5,
                                    Weight::Semibold,
                                    theme.text,
                                    Align::Left,
                                );
                                Badge::new(&mtu_lbl).tone(Tone::Accent).show(ui);
                            });
                            ui.divider();
                            if let Some(ref rep) = snap.net_analysis {
                                for s in rep.dns_results.iter().chain(rep.game_servers.iter()) {
                                    let (val, tone) = if s.received > 0 {
                                        let t = if s.avg_ms <= 35.0 && s.loss_percent == 0.0 {
                                            Tone::Success
                                        } else if s.avg_ms <= 75.0 && s.loss_percent <= 5.0 {
                                            Tone::Warning
                                        } else {
                                            Tone::Danger
                                        };
                                        (format!("{:.1} ms ({:.0}%)", s.avg_ms, s.loss_percent), t)
                                    } else {
                                        ("timeout".to_string(), Tone::Neutral)
                                    };
                                    let row_r = ui.allocate(vec2(ui.available_width(), 22.0));
                                    let name_w = (row_r.w - 110.0).max(80.0);
                                    ui.text_in(
                                        Rect::new(row_r.x, row_r.y, name_w, row_r.h),
                                        &ellipsize(
                                            &format!("{} ({})", s.label, s.target),
                                            12.0,
                                            Weight::Regular,
                                            name_w,
                                        ),
                                        12.0,
                                        Weight::Regular,
                                        theme.text,
                                        Align::Left,
                                    );
                                    ui.text_in(
                                        Rect::new(row_r.right() - 108.0, row_r.y, 108.0, row_r.h),
                                        &val,
                                        12.0,
                                        Weight::Semibold,
                                        theme.tone(tone),
                                        Align::Right,
                                    );
                                }
                            } else {
                                ui.caption("Cliquez sur « Analyser » pour tester les liens, DNS, serveurs de jeu et MTU.");
                            }
                        });
                    });
                });
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 5 : Whitelist ---------------------------------------------

    fn draw_whitelist_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);

        ui.at(Rect::new(inner.x, inner.y, inner.w, 66.0), |ui| {
            Alert::new(
                "Protection automatique intégrée",
                "Windows, Defender, pilotes GPU, Steam, Riot, Vanguard, EAC et BattlEye sont toujours protégés par la denylist intégrée.",
            )
            .tone(Tone::Neutral)
            .show(ui);
        });

        let add_y = inner.y + 78.0;
        let tf_w = (inner.w - 116.0).max(160.0);
        let mut submit = false;
        ui.at(Rect::new(inner.x, add_y, tf_w, 44.0), |ui| {
            if TextField::new(&mut self.new_whitelist)
                .placeholder("Ajouter un processus à protéger (ex: obs64.exe)")
                .icon(Icon::Plus)
                .width(tf_w)
                .show(ui)
                .clicked
            {
                submit = true;
            }
        });
        if ui
            .at(Rect::new(inner.right() - 106.0, add_y + 2.0, 106.0, 40.0), |ui| {
                Button::new("Ajouter").pill().full_width().show(ui)
            })
            .clicked
        {
            submit = true;
        }
        if submit && !self.new_whitelist.trim().is_empty() {
            let name = self.new_whitelist.trim().to_string();
            self.new_whitelist.clear();
            actions.push(UiAction::Command(WorkerCommand::AddToWhitelist { name }));
        }

        let list_r = Rect::new(inner.x, add_y + 56.0, inner.w, (inner.bottom() - (add_y + 56.0)).max(60.0));
        if snap.config.whitelist_processes.is_empty() {
            ui.text_in(
                list_r,
                "Aucune application dans votre whitelist personnelle.",
                13.5,
                Weight::Regular,
                theme.text_dim,
                Align::Center,
            );
            return;
        }

        let row_h = 44.0;
        let view_top = list_r.y;
        let view_bottom = list_r.bottom();
        ui.at(list_r, |ui| {
            ui.scroll(list_r.h, false, |ui| {
                for name in &snap.config.whitelist_processes {
                    let slot = ui.allocate(vec2(ui.available_width(), row_h));
                    if slot.bottom() < view_top - row_h || slot.y > view_bottom + row_h {
                        continue;
                    }
                    let row_r = Rect::new(slot.x, slot.y + 1.0, slot.w, row_h - 4.0);
                    ui.fill(row_r, 9.0, theme.surface_alt);
                    ui.stroke(row_r, 9.0, 1.0, theme.accent.alpha(0.45));
                    ui.icon(
                        Icon::Check,
                        Rect::new(row_r.x + 12.0, row_r.center().y - 8.0, 16.0, 16.0),
                        theme.accent,
                    );
                    ui.text_in(
                        Rect::new(row_r.x + 36.0, row_r.y, (row_r.w - 140.0).max(80.0), row_r.h),
                        name,
                        13.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    ui.keyed(name, |ui| {
                        let rm_r = Rect::new(row_r.right() - 96.0, row_r.center().y - 15.0, 86.0, 30.0);
                        if ui
                            .at(rm_r, |ui| Button::new("Retirer").small().outline().full_width().show(ui))
                            .clicked
                        {
                            actions.push(UiAction::Command(WorkerCommand::RemoveFromWhitelist {
                                name: name.clone(),
                            }));
                        }
                    });
                }
            });
        });
    }

    // ---- Onglet 6 : Services & Alimentation -------------------------------

    fn draw_services_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);

        ui.text_in(
            Rect::new(inner.x, inner.y, inner.w, 20.0),
            "Services Windows arrêtés temporairement (StartType jamais modifié) et plan d'alimentation.",
            12.5,
            Weight::Regular,
            theme.text_dim,
            Align::Left,
        );

        let list_r = Rect::new(inner.x, inner.y + 30.0, inner.w, (inner.bottom() - (inner.y + 30.0)).max(60.0));
        let mut tips = Vec::new();

        ui.at(list_r, |ui| {
            ui.scroll(list_r.h, false, |ui| {
                // Plan d'alimentation Performances élevées
                ui.card(|ui| {
                    let mut pwr = snap.config.manage_power_plan;
                    let r = Toggle::new(&mut pwr)
                        .label("Plan d'alimentation Performances élevées")
                        .spread()
                        .show(ui);
                    if r.changed {
                        actions.push(UiAction::Command(WorkerCommand::TogglePowerPlan));
                    }
                    ui.caption(&format!(
                        "Bascule temporairement vers {} pendant le jeu puis restaure votre plan d'origine.",
                        snap.config.game_power_plan_guid
                    ));
                    tips.push((
                        r.rect,
                        "svc_pwr".to_string(),
                        "Plan Performances élevées".to_string(),
                        format!("GUID cible : {}", snap.config.game_power_plan_guid),
                    ));
                });

                for (idx, rule) in snap.config.stop_services.iter().enumerate() {
                    let denied = safety::is_service_denied(&rule.name);
                    let row_r = ui.allocate(vec2(ui.available_width(), 44.0));
                    ui.fill(row_r, 9.0, theme.surface_alt);
                    ui.stroke(
                        row_r,
                        9.0,
                        1.0,
                        if denied {
                            theme.warning.alpha(0.55)
                        } else {
                            theme.border
                        },
                    );
                    ui.keyed(&rule.name, |ui| {
                        let sw_r = Rect::new(row_r.x + 12.0, row_r.center().y - 10.0, 38.0, 20.0);
                        if spring_switch(ui, sw_r, rule.enabled && !denied, !denied) {
                            actions.push(UiAction::Command(WorkerCommand::ToggleService(idx)));
                        }
                        let text = if rule.note.is_empty() {
                            rule.name.clone()
                        } else {
                            format!("{} — {}", rule.name, rule.note)
                        };
                        let tw = (row_r.w - 150.0).max(80.0);
                        ui.text_in(
                            Rect::new(sw_r.right() + 12.0, row_r.y, tw, row_r.h),
                            &ellipsize(&text, 12.5, Weight::Regular, tw),
                            12.5,
                            Weight::Regular,
                            theme.text,
                            Align::Left,
                        );
                        let badge_txt = if denied { "BLOQUÉ" } else { "SVC" };
                        let bw = measure(badge_txt, 12.0, Weight::Semibold) + 20.0;
                        ui.at(
                            Rect::new(row_r.right() - bw - 12.0, row_r.center().y - 12.0, bw, 24.0),
                            |ui| {
                                Badge::new(badge_txt)
                                    .tone(if denied { Tone::Warning } else { Tone::Neutral })
                                    .show(ui);
                            },
                        );
                    });
                    tips.push((
                        row_r,
                        format!("svc_{idx}"),
                        format!("Service : {}", rule.name),
                        if denied {
                            "Service essentiel Windows / sécurité / anti-cheat : bloqué par la denylist.".to_string()
                        } else if rule.note.is_empty() {
                            "Arrêté temporairement pendant le jeu puis relancé automatiquement.".to_string()
                        } else {
                            format!("{}\nStartType jamais modifié.", rule.note)
                        },
                    ));
                }
            });
        });

        for (r, k, t, b) in tips {
            self.note_tip(ui, r, k, t, b);
        }
    }

    // ---- Onglet 8 : Paramètres --------------------------------------------

    fn draw_settings_tab(
        &mut self,
        ui: &mut Ui<'_>,
        snap: &UiSnapshot,
        panel: Rect,
        actions: &mut Vec<UiAction>,
    ) {
        let theme = ui.theme().clone();
        let inner = panel.shrink(14.0);

        ui.at(inner, |ui| {
            ui.scroll(inner.h, false, |ui| {
                // Apparence & privilèges (ex-en-tête)
                ui.card(|ui| {
                    ui.paragraph(
                        "Apparence & privilèges",
                        14.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    let mut dark = self.dark;
                    let r = Toggle::new(&mut dark)
                        .label("Thème sombre")
                        .spread()
                        .show(ui);
                    if r.changed {
                        self.dark = dark;
                        ui.set_theme(dfw_theme(self.dark, snap.active));
                        actions.push(UiAction::ThemeChanged(self.dark));
                    }
                    ui.divider();
                    if snap.elevated {
                        let br = ui.allocate(vec2(ui.available_width(), 26.0));
                        ui.at(Rect::new(br.x, br.y, 186.0, 24.0), |ui| {
                            Badge::new("Administrateur")
                                .tone(Tone::Success)
                                .dot()
                                .show(ui);
                        });
                        ui.caption(
                            "Privilèges administrateur actifs : nettoyeur RAM noyau, services, plan d'alimentation et optimisation réseau disponibles.",
                        );
                    } else {
                        ui.caption(
                            "Mode non-administrateur : le nettoyeur RAM noyau, l'arrêt des services, le plan d'alimentation et le réseau sont limités.",
                        );
                        let area = ui.allocate(vec2(ui.available_width(), 36.0));
                        if ui
                            .at(Rect::new(area.x, area.y, 246.0, 32.0), |ui| {
                                Button::new("Relancer en administrateur")
                                    .small()
                                    .pill()
                                    .outline()
                                    .icon(Icon::Bolt)
                                    .full_width()
                                    .show(ui)
                            })
                            .clicked
                        {
                            actions.push(UiAction::RelaunchAdmin);
                        }
                    }
                });

                // Actions rapides (ex-barre de commandes)
                ui.card(|ui| {
                    ui.paragraph(
                        "Actions rapides",
                        14.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    ui.caption(
                        "Surveillance, activation, restauration, nettoyage RAM, simulation et configuration.",
                    );
                    let area = ui.allocate(vec2(ui.available_width(), 44.0));
                    self.draw_command_bar(ui, snap, area, actions);
                });

                // Optimisation automatique au lancement d'un jeu
                ui.card(|ui| {
                    ui.paragraph(
                        "Optimisation automatique au lancement d'un jeu",
                        14.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    let mut auto_opt = snap.config.auto_optimize_on_game_start;
                    let r = Toggle::new(&mut auto_opt)
                        .label("Activer le mode jeu automatiquement")
                        .spread()
                        .show(ui);
                    if r.changed {
                        actions.push(UiAction::Command(
                            WorkerCommand::ToggleAutoOptimizeOnGameStart,
                        ));
                    }
                    ui.caption(
                        "Quand la surveillance détecte un jeu, ferme les apps armées et applique services, alimentation, RAM, VRAM et réseau. Le disque n'est pas nettoyé.",
                    );
                });

                // Whitelist d'applications par jeu (sélection assistée par badges)
                ui.card(|ui| {
                    ui.paragraph(
                        "Whitelist par jeu",
                        14.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    ui.caption(
                        "Applications à ne pas fermer uniquement quand le jeu sélectionné est détecté. Cliquez un jeu puis les apps à protéger (surlignées = protégées) ; hors de ce jeu, ces apps suivent les règles normales.",
                    );

                    // 1) Jeux suggérés : jeu détecté, jeux déjà configurés puis jeux courants.
                    let mut games: Vec<(String, String)> = Vec::new();
                    {
                        let mut seen: Vec<String> = Vec::new();
                        let mut add_game = |proc_name: &str, label: Option<&str>| {
                            let norm = safety::normalize_process_name(proc_name);
                            if norm.is_empty() || seen.iter().any(|s| s == &norm) {
                                return;
                            }
                            seen.push(norm);
                            let lbl = match label {
                                Some(l) if !l.trim().is_empty() => l.trim().to_string(),
                                _ => pretty_app_name(proc_name),
                            };
                            games.push((proc_name.trim().to_string(), lbl));
                        };
                        if let Some(ref p) = snap.detected_game_process {
                            add_game(p, None);
                        }
                        for entry in &snap.config.game_whitelists {
                            add_game(&entry.game, None);
                        }
                        for (proc_name, label) in COMMON_GAMES {
                            add_game(proc_name, Some(label));
                        }
                    }

                    let detected_norm = snap
                        .detected_game_process
                        .as_deref()
                        .map(safety::normalize_process_name);
                    let is_known_game = |sel: &str| -> bool {
                        let n = safety::normalize_process_name(sel);
                        games
                            .iter()
                            .any(|(p, _)| safety::normalize_process_name(p) == n)
                    };
                    let mut selected_norm = self
                        .selected_game_wl
                        .as_deref()
                        .filter(|s| is_known_game(s))
                        .map(safety::normalize_process_name)
                        .or_else(|| {
                            snap.detected_game_process
                                .as_deref()
                                .filter(|s| is_known_game(s))
                                .map(safety::normalize_process_name)
                        })
                        .or_else(|| {
                            snap.config
                                .game_whitelists
                                .first()
                                .map(|e| safety::normalize_process_name(&e.game))
                        })
                        .or_else(|| {
                            games
                                .first()
                                .map(|(p, _)| safety::normalize_process_name(p))
                        })
                        .unwrap_or_default();

                    ui.paragraph(
                        "1. Jeu concerné",
                        13.0,
                        Weight::Semibold,
                        theme.text_dim,
                        Align::Left,
                    );
                    let mut chip_tips: Vec<(Rect, String, String, String)> = Vec::new();
                    ui.wrap(|ui| {
                        for (proc_name, label) in &games {
                            let norm = safety::normalize_process_name(proc_name);
                            let selected = norm == selected_norm;
                            let is_detected = detected_norm.as_deref() == Some(norm.as_str());
                            let mut chip_label = label.clone();
                            if is_detected {
                                chip_label.push_str(" · détecté");
                            }
                            let key = format!("wlgame:{norm}");
                            let (clicked, slot) = ui.keyed(&key, |ui| {
                                draw_wl_chip(ui, proc_name, &chip_label, selected, is_detected)
                            });
                            if clicked {
                                selected_norm = norm.clone();
                                self.selected_game_wl = Some(proc_name.clone());
                            }
                            let mut tip = format!("Processus : {proc_name}");
                            if is_detected {
                                tip.push_str("\nJeu actuellement détecté par la surveillance.");
                            }
                            tip.push_str(
                                "\nCliquez pour choisir les applications à protéger pendant ce jeu.",
                            );
                            chip_tips.push((
                                slot,
                                format!("wlgtip:{norm}"),
                                label.clone(),
                                tip,
                            ));
                        }
                    });
                    for (r, k, t, b) in chip_tips {
                        self.note_tip(ui, r, k, t, b);
                    }

                    let (sel_game_raw, sel_game_label) = games
                        .iter()
                        .find(|(p, _)| safety::normalize_process_name(p) == selected_norm)
                        .cloned()
                        .unwrap_or_else(|| {
                            (selected_norm.clone(), pretty_app_name(&selected_norm))
                        });

                    // 2) Applications suggérées pour le jeu sélectionné.
                    ui.paragraph(
                        &format!("2. Applications protégées pendant « {sel_game_label} »"),
                        13.0,
                        Weight::Semibold,
                        theme.text_dim,
                        Align::Left,
                    );
                    let existing_procs: Vec<String> = snap
                        .config
                        .game_whitelists
                        .iter()
                        .find(|e| safety::normalize_process_name(&e.game) == selected_norm)
                        .map(|e| e.processes.clone())
                        .unwrap_or_default();
                    let mut apps: Vec<(String, String)> = Vec::new();
                    {
                        let mut seen: Vec<String> = Vec::new();
                        let mut add_app = |proc_name: &str, label: Option<&str>| {
                            let norm = safety::normalize_process_name(proc_name);
                            if norm.is_empty() || seen.iter().any(|s| s == &norm) {
                                return;
                            }
                            seen.push(norm);
                            let lbl = match label {
                                Some(l) if !l.trim().is_empty() => l.trim().to_string(),
                                _ => pretty_app_name(proc_name),
                            };
                            apps.push((proc_name.trim().to_string(), lbl));
                        };
                        for p in &existing_procs {
                            add_app(p, None);
                        }
                        for (proc_name, label) in suggested_apps_for_game(&sel_game_raw) {
                            add_app(proc_name, Some(label));
                        }
                        for app in snap.analyzed_apps.iter().filter(|a| a.stoppable).take(10) {
                            add_app(&app.name, Some(&app.display_name));
                        }
                    }
                    if selected_norm.is_empty() {
                        ui.caption("Aucun jeu sélectionné : ajoutez un jeu ci-dessous.");
                    } else {
                        let mut app_tips: Vec<(Rect, String, String, String)> = Vec::new();
                        ui.wrap(|ui| {
                            for (proc_name, label) in &apps {
                                let norm = safety::normalize_process_name(proc_name);
                                let selected = existing_procs
                                    .iter()
                                    .any(|p| safety::normalize_process_name(p) == norm);
                                let key = format!("wlapp:{}:{norm}", selected_norm);
                                let (clicked, slot) = ui.keyed(&key, |ui| {
                                    draw_wl_chip(ui, proc_name, label, selected, selected)
                                });
                                if clicked {
                                    if selected {
                                        actions.push(UiAction::Command(
                                            WorkerCommand::RemoveGameWhitelist {
                                                game: sel_game_raw.clone(),
                                                process: proc_name.clone(),
                                            },
                                        ));
                                    } else {
                                        actions.push(UiAction::Command(
                                            WorkerCommand::AddGameWhitelist {
                                                game: sel_game_raw.clone(),
                                                process: proc_name.clone(),
                                            },
                                        ));
                                    }
                                }
                                let tip = format!(
                                    "Processus : {proc_name}\n{}\nJeu : {sel_game_raw}",
                                    if selected {
                                        "Protégée pendant ce jeu — cliquez pour retirer."
                                    } else {
                                        "Cliquez pour protéger cette app pendant ce jeu."
                                    }
                                );
                                app_tips.push((
                                    slot,
                                    format!("wlaptip:{}:{norm}", selected_norm),
                                    label.clone(),
                                    tip,
                                ));
                            }
                        });
                        for (r, k, t, b) in app_tips {
                            self.note_tip(ui, r, k, t, b);
                        }
                        ui.caption(
                            "Astuce : les apps actuellement ouvertes et stoppables sont proposées automatiquement.",
                        );
                    }

                    // 3) Ajout manuel (le champ Jeu vide utilise le jeu sélectionné).
                    ui.divider();
                    ui.paragraph(
                        "Ajout manuel",
                        13.0,
                        Weight::Semibold,
                        theme.text_dim,
                        Align::Left,
                    );
                    let input_w = ((ui.available_width() - 104.0) / 2.0).max(90.0);
                    let mut add_submitted = false;
                    ui.row(|ui| {
                        let tf_game = TextField::new(&mut self.new_game_wl_game)
                            .placeholder("Jeu (vide = jeu sélectionné)")
                            .width(input_w)
                            .show(ui);
                        add_submitted |= tf_game.clicked;
                        let tf_proc = TextField::new(&mut self.new_game_wl_process)
                            .placeholder("App (ex: Spotify.exe)")
                            .width(input_w)
                            .show(ui);
                        add_submitted |= tf_proc.clicked;
                        if Button::new("Ajouter").small().show(ui).clicked {
                            add_submitted = true;
                        }
                    });
                    if add_submitted && !self.new_game_wl_process.trim().is_empty() {
                        let game = if self.new_game_wl_game.trim().is_empty() {
                            sel_game_raw.clone()
                        } else {
                            self.new_game_wl_game.trim().to_string()
                        };
                        let process = self.new_game_wl_process.trim().to_string();
                        if !game.trim().is_empty() {
                            self.new_game_wl_game.clear();
                            self.new_game_wl_process.clear();
                            actions.push(UiAction::Command(WorkerCommand::AddGameWhitelist {
                                game,
                                process,
                            }));
                        }
                    }

                    ui.divider();
                    ui.paragraph(
                        &format!(
                            "3. Whitelists configurées ({})",
                            snap.config.game_whitelists.len()
                        ),
                        13.0,
                        Weight::Semibold,
                        theme.text_dim,
                        Align::Left,
                    );
                    if snap.config.game_whitelists.is_empty() {
                        ui.caption(
                            "Aucune whitelist par jeu : toutes les apps suivent les règles générales.",
                        );
                    } else {
                        for entry in &snap.config.game_whitelists {
                            let game_label = pretty_app_name(&entry.game);
                            let game_norm = safety::normalize_process_name(&entry.game);
                            ui.keyed(format!("gamewlgrp:{game_norm}"), |ui| {
                                let hdr = ui.allocate(vec2(ui.available_width(), 28.0));
                                let badge = Rect::new(hdr.x, hdr.y + 2.0, 24.0, 24.0);
                                draw_app_badge(ui, badge, &entry.game, &game_label);
                                let txt = format!("{game_label}  ({})", entry.game);
                                ui.text_in(
                                    Rect::new(badge.right() + 8.0, hdr.y, hdr.w - 40.0, hdr.h),
                                    &ellipsize(&txt, 13.0, Weight::Semibold, hdr.w - 40.0),
                                    13.0,
                                    Weight::Semibold,
                                    theme.text,
                                    Align::Left,
                                );
                            });
                            if entry.processes.is_empty() {
                                ui.caption(
                                    "Aucune app protégée pour ce jeu — cliquez une app à l'étape 2.",
                                );
                            }
                            for proc_name in &entry.processes {
                                let label = pretty_app_name(proc_name);
                                ui.keyed(format!("gamewl:{}:{}", entry.game, proc_name), |ui| {
                                    let row_r = ui.allocate(vec2(ui.available_width(), 30.0));
                                    let badge = Rect::new(row_r.x + 4.0, row_r.y + 4.0, 22.0, 22.0);
                                    draw_app_badge(ui, badge, proc_name, &label);
                                    let txt = format!("{label}  ({proc_name})");
                                    let tw = (row_r.w - 48.0).max(40.0);
                                    ui.text_in(
                                        Rect::new(badge.right() + 8.0, row_r.y, tw, row_r.h),
                                        &ellipsize(&txt, 12.0, Weight::Regular, tw),
                                        12.0,
                                        Weight::Regular,
                                        theme.text_dim,
                                        Align::Left,
                                    );
                                    let close_r = Rect::new(
                                        row_r.right() - 32.0,
                                        row_r.y + 1.0,
                                        28.0,
                                        28.0,
                                    );
                                    if ui
                                        .at(close_r, |ui| {
                                            IconButton::new(Icon::Close)
                                                .style(ButtonStyle::Danger)
                                                .size(28.0)
                                                .show(ui)
                                        })
                                        .clicked
                                    {
                                        actions.push(UiAction::Command(
                                            WorkerCommand::RemoveGameWhitelist {
                                                game: entry.game.clone(),
                                                process: proc_name.clone(),
                                            },
                                        ));
                                    }
                                });
                            }
                        }
                    }
                });

                // Relance automatique de fin de session
                ui.card(|ui| {
                    ui.paragraph(
                        "Relance automatique à la fin",
                        14.0,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    let mut master = snap.config.relaunch_all_closed_apps;
                    let r = Toggle::new(&mut master)
                        .label("Relancer auto à la fin")
                        .spread()
                        .show(ui);
                    if r.changed {
                        actions.push(UiAction::Command(WorkerCommand::ToggleAutoRelaunchAll));
                    }
                    ui.caption(
                        "À l'ouverture d'un jeu, toutes les apps ouvertes sont mémorisées avant la fermeture. À la fin de la session, seules celles réellement fermées sont relancées, sauf celles listées ci-dessous.",
                    );

                    ui.divider();

                    ui.paragraph(
                        &format!(
                            "Ne pas relancer ces applications ({})",
                            snap.config.relaunch_exclusions.len()
                        ),
                        13.5,
                        Weight::Semibold,
                        theme.text,
                        Align::Left,
                    );
                    let input_w = (ui.available_width() - 96.0).max(100.0);
                    let mut add_submitted = false;
                    ui.row(|ui| {
                        let tf = TextField::new(&mut self.new_relaunch_exclusion)
                            .placeholder("Ex: Discord.exe")
                            .width(input_w)
                            .show(ui);
                        add_submitted |= tf.clicked;
                        if Button::new("Ajouter").small().show(ui).clicked {
                            add_submitted = true;
                        }
                    });
                    if add_submitted && !self.new_relaunch_exclusion.trim().is_empty() {
                        let name = self.new_relaunch_exclusion.trim().to_string();
                        self.new_relaunch_exclusion.clear();
                        actions.push(UiAction::Command(WorkerCommand::AddRelaunchExclusion(name)));
                    }

                    if snap.config.relaunch_exclusions.is_empty() {
                        ui.caption(
                            "Aucune exclusion : toutes les applications fermées seront relancées.",
                        );
                    } else {
                        for ex in &snap.config.relaunch_exclusions {
                            ui.keyed(ex, |ui| {
                                let label_w = (ui.available_width() - 40.0).max(80.0);
                                ui.row(|ui| {
                                    ui.column(label_w, |ui| {
                                        ui.label(ex);
                                    });
                                    if IconButton::new(Icon::Close)
                                        .style(ButtonStyle::Danger)
                                        .size(28.0)
                                        .show(ui)
                                        .clicked
                                    {
                                        actions.push(UiAction::Command(
                                            WorkerCommand::RemoveRelaunchExclusion(ex.clone()),
                                        ));
                                    }
                                });
                            });
                        }
                    }
                });
            });
        });
    }

    // ---- Journal d'activité -----------------------------------------------

    fn draw_log_dock(&mut self, ui: &mut Ui<'_>, snap: &UiSnapshot, rect: Rect) {
        let theme = ui.theme().clone();
        ui.fill(rect, 12.0, theme.surface);
        ui.stroke(rect, 12.0, 1.0, theme.border);

        let hdr_r = Rect::new(rect.x + 12.0, rect.y + 4.0, rect.w - 24.0, 26.0);
        ui.text_in(
            Rect::new(hdr_r.x, hdr_r.y, 260.0, hdr_r.h),
            &format!("Journal d'activité ({})", snap.logs.len()),
            12.0,
            Weight::Semibold,
            theme.text_dim,
            Align::Left,
        );

        let toggle_lbl = if self.logs_expanded { "Replier" } else { "Afficher" };
        if ui
            .at(Rect::new(hdr_r.right() - 78.0, hdr_r.y - 2.0, 78.0, 28.0), |ui| {
                Button::new(toggle_lbl).small().ghost().full_width().show(ui)
            })
            .clicked
        {
            self.logs_expanded = !self.logs_expanded;
        }
        if ui
            .at(Rect::new(hdr_r.right() - 184.0, hdr_r.y - 2.0, 100.0, 28.0), |ui| {
                Button::new("Copier")
                    .small()
                    .ghost()
                    .icon(Icon::Copy)
                    .full_width()
                    .show(ui)
            })
            .clicked
        {
            ui.copy_text(snap.formatted_logs_crlf());
            self.toasts.push("Journal copié dans le presse-papiers", Tone::Success);
        }

        if !self.logs_expanded || rect.h < 60.0 {
            return;
        }

        let body_r = Rect::new(rect.x + 10.0, rect.y + 32.0, rect.w - 20.0, rect.h - 40.0);
        ui.fill(body_r, 8.0, theme.bg);
        ui.stroke(body_r, 8.0, 1.0, theme.border);
        let text_area = body_r.shrink(6.0);
        let line_h = 18.0;

        ui.at(text_area, |ui| {
            ui.scroll(text_area.h, true, |ui| {
                let total_h = (snap.logs.len() as f32 * line_h).max(line_h);
                let block = ui.allocate(vec2(ui.available_width(), total_h));
                for (i, line) in snap.logs.iter().enumerate() {
                    let row = Rect::new(block.x, block.y + i as f32 * line_h, block.w, line_h);
                    let color = if line.contains("[ERREUR]") || line.contains(" ERR]") {
                        theme.danger
                    } else if line.contains("[SECURITE]") || line.contains("[AVERTISSEMENT]") {
                        theme.warning
                    } else if line.contains("[RAM]")
                        || line.contains("[DISQUE]")
                        || line.contains("[RÉSEAU]")
                        || line.contains("ACTIF")
                    {
                        theme.success
                    } else {
                        theme.text_dim
                    };
                    ui.text_in(
                        row,
                        &ellipsize(line, 11.5, Weight::Regular, row.w - 4.0),
                        11.5,
                        Weight::Regular,
                        color,
                        Align::Left,
                    );
                }
            });
        });
    }

    // ---- Info-bulle multi-lignes ------------------------------------------

    fn render_tooltip_overlay(&mut self, ui: &mut Ui<'_>) {
        let Some((key, title, body, _anchor_rect)) = self.frame_tip.take() else {
            self.tip_key = None;
            self.tip_dwell = 0.0;
            return;
        };
        if self.tip_key.as_deref() != Some(key.as_str()) {
            self.tip_key = Some(key);
            self.tip_title = title;
            self.tip_body = body;
            self.tip_dwell = 0.0;
        }
        if let Some(p) = ui.input().pointer {
            self.tip_anchor = p;
        }

        const DELAY: f32 = 0.55;
        if self.tip_dwell < DELAY {
            self.tip_dwell += ui.dt();
            ui.request_animation();
            return;
        }

        let theme = ui.theme().clone();
        let screen = ui.screen();
        let max_w = 390.0;
        let pad_x = 12.0;
        let pad_y = 9.0;
        let lines = wrap(&self.tip_body, 11.8, Weight::Regular, max_w - pad_x * 2.0);
        let title_w = measure(&self.tip_title, 12.5, Weight::Semibold);
        let body_w = lines
            .iter()
            .map(|l| measure(l, 11.8, Weight::Regular))
            .fold(0.0f32, f32::max);
        let box_w = title_w.max(body_w).min(max_w - pad_x * 2.0) + pad_x * 2.0;
        let lh = line_height(11.8);
        let box_h = pad_y + 18.0 + 4.0 + lines.len() as f32 * lh + pad_y;

        let mut x = self.tip_anchor.x + 14.0;
        let mut y = self.tip_anchor.y + 16.0;
        if x + box_w > screen.right() - 8.0 {
            x = (screen.right() - 8.0 - box_w).max(8.0);
        }
        if y + box_h > screen.bottom() - 8.0 {
            y = (self.tip_anchor.y - box_h - 10.0).max(8.0);
        }

        let rect = Rect::new(x, y, box_w, box_h);
        let bg = if theme.dark {
            Color::rgba(14, 19, 29, 246)
        } else {
            Color::rgba(15, 23, 42, 242)
        };
        ui.push_overlay(Shape::Shadow {
            rect,
            radius: 10.0,
            offset: vec2(0.0, 6.0),
            blur: 16.0,
            paint: Color::BLACK.alpha(0.40).into(),
        });
        ui.push_overlay(Shape::Rect {
            rect,
            radius: 10.0,
            paint: bg.into(),
        });
        ui.push_overlay(Shape::Stroke {
            rect,
            radius: 10.0,
            width: 1.2,
            paint: theme.accent.alpha(0.75).into(),
        });
        ui.push_overlay(Shape::Text {
            pos: vec2(rect.x + pad_x, rect.y + pad_y + 12.5),
            text: self.tip_title.clone(),
            size: 12.5,
            weight: Weight::Semibold,
            paint: Color::hex(0xF8FAFC).into(),
            bounds: rect,
        });
        for (i, line) in lines.iter().enumerate() {
            let ly = rect.y + pad_y + 22.0 + i as f32 * lh + 11.0;
            ui.push_overlay(Shape::Text {
                pos: vec2(rect.x + pad_x, ly),
                text: line.clone(),
                size: 11.8,
                weight: Weight::Regular,
                paint: Color::hex(0xCBD5E1).into(),
                bounds: rect,
            });
        }
    }
}

/// Jeux courants proposés dans la whitelist par jeu (processus, libellé lisible).
const COMMON_GAMES: &[(&str, &str)] = &[
    ("League of Legends.exe", "League of Legends"),
    ("VALORANT-Win64-Shipping.exe", "VALORANT"),
    ("cs2.exe", "Counter-Strike 2"),
    ("FortniteClient-Win64-Shipping.exe", "Fortnite"),
    ("r5apex.exe", "Apex Legends"),
    ("GTA5.exe", "GTA V"),
    ("RocketLeague.exe", "Rocket League"),
    ("Overwatch.exe", "Overwatch 2"),
    ("Dota2.exe", "Dota 2"),
    ("RobloxPlayerBeta.exe", "Roblox"),
    ("Minecraft.Windows.exe", "Minecraft"),
    ("marvelrivals-Win64-Shipping.exe", "Marvel Rivals"),
    ("helldivers2.exe", "Helldivers 2"),
    ("EscapeFromTarkov.exe", "Escape from Tarkov"),
    ("RainbowSix.exe", "Rainbow Six Siege"),
    ("tslgame.exe", "PUBG"),
    ("BaldursGate3.exe", "Baldur's Gate 3"),
    ("eldenring.exe", "Elden Ring"),
    ("Cyberpunk2077.exe", "Cyberpunk 2077"),
    ("PathOfExile.exe", "Path of Exile"),
    ("Warframe.x64.exe", "Warframe"),
    ("destiny2.exe", "Destiny 2"),
    ("wow.exe", "World of Warcraft"),
];

/// Applications courantes (libellé lisible + couleur de marque).
const COMMON_APPS: &[(&str, &str)] = &[
    ("Discord.exe", "Discord"),
    ("Spotify.exe", "Spotify"),
    ("Medal.exe", "Medal.tv"),
    ("Overwolf.exe", "Overwolf"),
    ("obs64.exe", "OBS Studio"),
    ("Blitz.exe", "Blitz"),
    ("RiotClientServices.exe", "Riot Client"),
    ("ValoTracker.exe", "Valo Tracker"),
    ("CurseForge.exe", "CurseForge"),
    ("chrome.exe", "Google Chrome"),
    ("firefox.exe", "Mozilla Firefox"),
    ("msedge.exe", "Microsoft Edge"),
    ("opera.exe", "Opera"),
    ("brave.exe", "Brave"),
    ("steam.exe", "Steam"),
    ("EpicGamesLauncher.exe", "Epic Games"),
];

/// Apps couramment utiles à garder ouvertes selon le jeu (processus, libellé).
fn suggested_apps_for_game(game: &str) -> &'static [(&'static str, &'static str)] {
    let g = safety::normalize_process_name(game);
    if g.contains("league") {
        &[
            ("Blitz.exe", "Blitz"),
            ("Spotify.exe", "Spotify"),
            ("Discord.exe", "Discord"),
            ("Medal.exe", "Medal.tv"),
            ("obs64.exe", "OBS Studio"),
        ]
    } else if g.contains("valorant") {
        &[
            ("Medal.exe", "Medal.tv"),
            ("Overwolf.exe", "Overwolf"),
            ("ValoTracker.exe", "Valo Tracker"),
            ("Discord.exe", "Discord"),
            ("Spotify.exe", "Spotify"),
        ]
    } else if g.contains("cs2") {
        &[
            ("Medal.exe", "Medal.tv"),
            ("Overwolf.exe", "Overwolf"),
            ("Discord.exe", "Discord"),
            ("Spotify.exe", "Spotify"),
            ("obs64.exe", "OBS Studio"),
        ]
    } else if g.contains("minecraft") {
        &[
            ("Discord.exe", "Discord"),
            ("Spotify.exe", "Spotify"),
            ("obs64.exe", "OBS Studio"),
            ("CurseForge.exe", "CurseForge"),
        ]
    } else if g.contains("wow") {
        &[
            ("Discord.exe", "Discord"),
            ("Spotify.exe", "Spotify"),
            ("CurseForge.exe", "CurseForge"),
            ("Overwolf.exe", "Overwolf"),
        ]
    } else {
        &[
            ("Discord.exe", "Discord"),
            ("Spotify.exe", "Spotify"),
            ("Medal.exe", "Medal.tv"),
            ("Overwolf.exe", "Overwolf"),
            ("obs64.exe", "OBS Studio"),
        ]
    }
}

/// Couleur du badge d'une app/jeu : couleur de marque connue, sinon palette dérivée du nom.
fn app_color(process: &str) -> Color {
    let norm = safety::normalize_process_name(process);
    let contains_any = |needles: &[&str]| needles.iter().any(|n| norm.contains(n));
    let brand: Option<u32> = if contains_any(&["league of legends"]) {
        Some(0xD13639)
    } else if contains_any(&["valorant"]) {
        Some(0xFF4655)
    } else if contains_any(&["cs2"]) {
        Some(0xDE9B35)
    } else if contains_any(&["fortnite"]) {
        Some(0x8B5CF6)
    } else if contains_any(&["discord"]) {
        Some(0x5865F2)
    } else if contains_any(&["spotify"]) {
        Some(0x1DB954)
    } else if contains_any(&["chrome"]) {
        Some(0x4285F4)
    } else if contains_any(&["firefox"]) {
        Some(0xFF7139)
    } else if contains_any(&["msedge"]) {
        Some(0x0F9BD7)
    } else if contains_any(&["opera"]) {
        Some(0xFF1B2D)
    } else if contains_any(&["brave"]) {
        Some(0xFB542B)
    } else if contains_any(&["steam"]) {
        Some(0x1B77D4)
    } else if contains_any(&["epicgames"]) {
        Some(0x6B7280)
    } else if contains_any(&["blitz"]) {
        Some(0x7C3AED)
    } else if contains_any(&["medal"]) {
        Some(0xE11D48)
    } else if contains_any(&["overwolf"]) {
        Some(0xF59E0B)
    } else if contains_any(&["obs"]) {
        Some(0x5B5BD6)
    } else if contains_any(&["tracker"]) {
        Some(0xFF4655)
    } else if contains_any(&["riot"]) {
        Some(0xD13639)
    } else if contains_any(&["overwatch"]) {
        Some(0xF99E1A)
    } else if contains_any(&["gta"]) {
        Some(0xE8A33D)
    } else if contains_any(&["rocketleague"]) {
        Some(0x2563EB)
    } else if contains_any(&["dota"]) {
        Some(0xC23C2A)
    } else if contains_any(&["roblox"]) {
        Some(0xE2231A)
    } else if contains_any(&["minecraft"]) {
        Some(0x5B8731)
    } else if contains_any(&["apex"]) {
        Some(0xDA292A)
    } else if contains_any(&["rainbow"]) {
        Some(0x3B82F6)
    } else if contains_any(&["tarkov"]) {
        Some(0x6B7280)
    } else if contains_any(&["tslgame"]) {
        Some(0xF2A900)
    } else if contains_any(&["curseforge"]) {
        Some(0xF97316)
    } else {
        None
    };
    if let Some(hex) = brand {
        return Color::hex(hex);
    }
    const PALETTE: [u32; 10] = [
        0x3B82F6, 0x8B5CF6, 0xEC4899, 0xF97316, 0x10B981, 0x06B6D4, 0xEAB308, 0xEF4444, 0x6366F1,
        0x14B8A6,
    ];
    let mut h: u64 = 1469598103934665603;
    for b in norm.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(1099511628211);
    }
    Color::hex(PALETTE[(h % PALETTE.len() as u64) as usize])
}

/// Nom lisible d'un processus (sans `.exe`, libellés connus, suffixes techniques retirés).
fn pretty_app_name(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let norm = safety::normalize_process_name(trimmed);
    for (proc_name, label) in COMMON_GAMES.iter().chain(COMMON_APPS.iter()) {
        if safety::normalize_process_name(proc_name) == norm {
            return (*label).to_string();
        }
    }
    let base = if trimmed.to_ascii_lowercase().ends_with(".exe") {
        &trimmed[..trimmed.len() - 4]
    } else {
        trimmed
    };
    let mut name = base.to_string();
    for suffix in ["-win64-shipping", "_x64", ".x64"] {
        if name.to_ascii_lowercase().ends_with(suffix) {
            let cut = name.len() - suffix.len();
            name.truncate(cut);
        }
    }
    if name.is_empty() {
        trimmed.to_string()
    } else {
        name
    }
}

/// Initiales courtes affichées dans le badge vectoriel.
fn app_initial(process: &str, label: &str) -> String {
    let norm = safety::normalize_process_name(process);
    let alias: &[(&str, &str)] = &[
        ("league of legends", "LoL"),
        ("rocketleague", "RL"),
        ("dota2", "D2"),
        ("cs2", "CS"),
    ];
    for (needle, short) in alias {
        if norm.contains(needle) {
            return (*short).to_string();
        }
    }
    let src = if !label.trim().is_empty() {
        label
    } else {
        process
    };
    let cleaned = src.trim();
    let cleaned = cleaned
        .strip_suffix(".exe")
        .or_else(|| cleaned.strip_suffix(".EXE"))
        .unwrap_or(cleaned);
    for ch in cleaned.chars() {
        if ch.is_alphanumeric() {
            return ch.to_uppercase().collect();
        }
    }
    "?".to_string()
}

/// Badge vectoriel (tuile arrondie colorée + initiale), sans extraction d'image bitmap.
fn draw_app_badge(ui: &mut Ui<'_>, rect: Rect, process: &str, label: &str) {
    let color = app_color(process);
    ui.fill(rect, rect.w.min(rect.h) * 0.28, color);
    let initial = app_initial(process, label);
    let size = if measure(&initial, 10.5, Weight::Semibold) <= rect.w - 4.0 {
        10.5
    } else {
        8.8
    };
    let text_col = if color.luminance() > 0.55 {
        Color::hex(0x0B1220)
    } else {
        Color::WHITE
    };
    ui.text_in(
        rect,
        &ellipsize(&initial, size, Weight::Semibold, rect.w - 4.0),
        size,
        Weight::Semibold,
        text_col,
        Align::Center,
    );
}

/// Chip cliquable avec badge pour la whitelist par jeu. Renvoie `(cliqué, rect)`.
fn draw_wl_chip(
    ui: &mut Ui<'_>,
    process: &str,
    label: &str,
    selected: bool,
    show_check: bool,
) -> (bool, Rect) {
    let theme = ui.theme().clone();
    let label_w = measure(label, 11.5, Weight::Semibold);
    let extra = if show_check { 18.0 } else { 0.0 };
    let w = 10.0 + 20.0 + 6.0 + label_w + extra + 10.0;
    let slot = ui.allocate(vec2(w, 28.0));
    let id = ui.id();
    let resp = ui.interact(id, slot);
    let bg = if selected {
        theme.accent.alpha(if resp.hovered { 0.28 } else { 0.18 })
    } else if resp.hovered {
        theme.surface_hover
    } else {
        theme.surface
    };
    ui.fill(slot, 14.0, bg);
    let border = if selected {
        theme.accent.alpha(0.75)
    } else if resp.hovered {
        theme.accent.alpha(0.35)
    } else {
        theme.border
    };
    ui.stroke(slot, 14.0, 1.0, border);
    let badge = Rect::new(slot.x + 4.0, slot.center().y - 10.0, 20.0, 20.0);
    draw_app_badge(ui, badge, process, label);
    let tx = badge.right() + 6.0;
    ui.text_in(
        Rect::new(tx, slot.y, label_w + 2.0, slot.h),
        label,
        11.5,
        Weight::Semibold,
        if selected { theme.text } else { theme.text_dim },
        Align::Left,
    );
    if show_check {
        let cr = Rect::new(tx + label_w + 4.0, slot.center().y - 7.0, 14.0, 14.0);
        ui.icon(Icon::Check, cr, theme.accent);
    }
    (resp.clicked, slot)
}

fn draw_link_card(ui: &mut Ui<'_>, title: &str, subtitle: &str, stats: Option<&PingStats>) {
    let theme = ui.theme().clone();
    ui.card(|ui| {
        ui.paragraph(title, 13.5, Weight::Semibold, theme.text, Align::Left);
        let sub_r = ui.allocate(vec2(ui.available_width(), 16.0));
        ui.text_in(
            sub_r,
            &ellipsize(subtitle, 11.5, Weight::Regular, sub_r.w),
            11.5,
            Weight::Regular,
            theme.text_dim,
            Align::Left,
        );
        let (val, tone) = match stats {
            Some(s) if s.received > 0 => (
                format!("{:.0} ms · {:.0}% perte (j {:.0})", s.avg_ms, s.loss_percent, s.jitter_ms),
                if s.loss_percent == 0.0 && s.avg_ms <= 50.0 {
                    Tone::Success
                } else if s.loss_percent <= 5.0 {
                    Tone::Warning
                } else {
                    Tone::Danger
                },
            ),
            Some(_) => ("Hors ligne / timeout".to_string(), Tone::Danger),
            None => ("Non testé".to_string(), Tone::Neutral),
        };
        let vr = ui.allocate(vec2(ui.available_width(), 18.0));
        ui.text_in(vr, &val, 12.0, Weight::Semibold, theme.tone(tone), Align::Left);
    });
}

fn draw_switch_visual(ui: &mut Ui<'_>, rect: Rect, on: bool, enabled: bool) {
    let theme = ui.theme().clone();
    let dim = if enabled { 1.0 } else { 0.42 };
    let track = if on { theme.accent } else { theme.surface_hover };
    ui.fill(rect, rect.h * 0.5, track.fade(dim));
    ui.stroke(rect, rect.h * 0.5, 1.0, theme.border);
    let d = rect.h - 6.0;
    let kx = if on { rect.right() - d - 3.0 } else { rect.x + 3.0 };
    let knob = Rect::new(kx, rect.y + 3.0, d, d);
    let kcol = if on { theme.on_accent } else { Color::WHITE };
    ui.fill(knob, d * 0.5, kcol.fade(dim));
}

#[track_caller]
fn spring_switch(ui: &mut Ui<'_>, rect: Rect, on: bool, enabled: bool) -> bool {
    let id = ui.id();
    let clicked = if enabled {
        ui.interact(id, rect.expand(4.0)).clicked
    } else {
        false
    };
    let t = ui
        .animate(id, 0, if on { 1.0 } else { 0.0 }, SpringKind::Bouncy)
        .clamp(0.0, 1.0);
    let theme = ui.theme().clone();
    let dim = if enabled { 1.0 } else { 0.42 };
    ui.fill(
        rect,
        rect.h * 0.5,
        theme.surface_hover.mix(theme.accent, t).fade(dim),
    );
    ui.stroke(rect, rect.h * 0.5, 1.0, theme.border);
    let d = rect.h - 6.0;
    let travel = rect.w - 6.0 - d;
    let knob = Rect::new(rect.x + 3.0 + travel * t, rect.y + 3.0, d, d);
    let kcol = Color::WHITE.mix(theme.on_accent, t);
    ui.fill(knob, d * 0.5, kcol.fade(dim));
    clicked
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, GameWhitelist, ResourceCategory};
    use crate::memory_cleaner::{AreaCleanOutcome, MemoryCleanReport};
    use crate::network::{LinkBenchmarkReport, NetworkAnalysisReport};

    fn sample_snapshot() -> UiSnapshot {
        let mut cfg = Config::default();
        cfg.game_whitelists = vec![GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Blitz.exe".to_string(), "Spotify.exe".to_string()],
        }];
        let mut snap = UiSnapshot {
            elevated: true,
            watching: true,
            active: false,
            optimize_in_progress: false,
            debounce_state: "idle",
            detected_game: "League of Legends (processus détecté)".to_string(),
            detected_game_process: Some("League of Legends.exe".to_string()),
            metrics: crate::metrics::SystemMetrics {
                ram_used_mb: 10240,
                ram_free_mb: 6036,
                ram_total_mb: 16276,
                ram_load_percent: 63,
                virtual_used_mb: 12100,
                virtual_free_mb: 10400,
                virtual_total_mb: 22500,
                cpu_percent: 12.4,
                vram_used_mb: Some(1840),
                vram_source: "PDH",
                net: metrics::LiveNetworkMetrics {
                    link_type: "Ethernet",
                    adapter_name: "Realtek PCIe GbE".to_string(),
                    rx_bytes_per_sec: 2_516_582,
                    tx_bytes_per_sec: 348_160,
                    link_speed_mbps: 1000,
                    ping_ms: Some(4.8),
                },
            },
            baseline_ram_used_mb: Some(11520),
            last_counts: crate::metrics::ActionCounts::default(),
            last_power_plan: None,
            config: cfg,
            blocked_warnings: Vec::new(),
            analyzed_apps: vec![
                AnalyzedApp {
                    name: "chrome.exe".to_string(),
                    normalized_name: "chrome".to_string(),
                    display_name: "Google Chrome".to_string(),
                    app_role: "Navigateur Web".to_string(),
                    window_title: Some("GitHub — DFWOptimizer".to_string()),
                    has_visible_window: true,
                    instance_count: 14,
                    ram_mb: 1842,
                    cpu_percent: 3.4,
                    gpu_percent: 1.5,
                    vram_mb: 240,
                    impact_score: 2100.0,
                    stoppable: true,
                    suggested_category: ResourceCategory::Ram,
                    status: AppStopStatus::KillEnabled,
                },
                AnalyzedApp {
                    name: "Spotify.exe".to_string(),
                    normalized_name: "spotify".to_string(),
                    display_name: "Spotify".to_string(),
                    app_role: "Lecteur audio".to_string(),
                    window_title: None,
                    has_visible_window: false,
                    instance_count: 6,
                    ram_mb: 512,
                    cpu_percent: 0.8,
                    gpu_percent: 0.0,
                    vram_mb: 48,
                    impact_score: 560.0,
                    stoppable: true,
                    suggested_category: ResourceCategory::Ram,
                    status: AppStopStatus::StoppableCandidate,
                },
                AnalyzedApp {
                    name: "MsMpEng.exe".to_string(),
                    normalized_name: "msmpeng".to_string(),
                    display_name: "Windows Defender".to_string(),
                    app_role: "Antivirus système".to_string(),
                    window_title: None,
                    has_visible_window: false,
                    instance_count: 1,
                    ram_mb: 280,
                    cpu_percent: 0.4,
                    gpu_percent: 0.0,
                    vram_mb: 0,
                    impact_score: 280.0,
                    stoppable: false,
                    suggested_category: ResourceCategory::Cpu,
                    status: AppStopStatus::Protected("Sécurité Windows"),
                },
            ],
            last_memory_clean: Some(MemoryCleanReport {
                reason: "manuel (GUI)".to_string(),
                physical_free_before_mb: 4510,
                physical_free_after_mb: 6036,
                virtual_free_before_mb: 9100,
                virtual_free_after_mb: 10400,
                total_duration_ms: 142,
                outcomes: vec![AreaCleanOutcome {
                    area: MemoryArea::StandbyList,
                    duration_ms: 110,
                    error: None,
                    detail: None,
                }],
            }),
            memory_clean_in_progress: false,
            disk_entries: vec![
                DiskEntryView {
                    name: "Windows Temp Files".to_string(),
                    category: "Windows".to_string(),
                    category_order: 1,
                    warning: None,
                    source_label: "Winapp2.ini".to_string(),
                    is_volume_cache: false,
                    default_checked: true,
                    safe_default: true,
                    summary_fr: "fichiers temporaires Windows (%TEMP%)".to_string(),
                    caution_reason: None,
                    target_preview: vec!["%TEMP%\\*".to_string()],
                    selected: true,
                    scanned: true,
                    file_count: 142,
                    reg_count: 0,
                    bytes: 482_344_960,
                },
                DiskEntryView {
                    name: "Steam Shader Cache".to_string(),
                    category: "Games".to_string(),
                    category_order: 3,
                    warning: Some("Peut causer une recompilation des shaders en jeu.".to_string()),
                    source_label: "Winapp2.ini".to_string(),
                    is_volume_cache: false,
                    default_checked: false,
                    safe_default: false,
                    summary_fr: "cache de shaders compilés Steam".to_string(),
                    caution_reason: Some("Allonge le premier lancement des jeux.".to_string()),
                    target_preview: vec!["steamapps\\shadercache\\*".to_string()],
                    selected: false,
                    scanned: true,
                    file_count: 38,
                    reg_count: 0,
                    bytes: 1_240_000_000,
                },
            ],
            disk_loaded: true,
            disk_busy: false,
            disk_status: "Analyse terminée (2 règles). Récupérable : 460.0 Mo.".to_string(),
            disk_source_summary: "Winapp2.ini (4128) · Winsys2.ini (11)".to_string(),
            disk_reclaimable_bytes: 482_344_960,
            disk_last_freed_bytes: None,
            lifetime_stats: crate::state::LifetimeStats {
                disk_bytes_freed: 12_884_901_888,
                ram_mb_freed: 18_432,
                apps_closed: 214,
            },
            net_busy: false,
            net_active: false,
            net_status: "Score 96/100 (Excellent) • Ethernet recommandé • MTU : 1500 o".to_string(),
            net_analysis: Some(NetworkAnalysisReport {
                links: LinkBenchmarkReport {
                    wifi_label: "Intel Wi-Fi 6 AX201".to_string(),
                    wifi_stats: Some(PingStats {
                        label: "Wi-Fi".to_string(),
                        target: "1.1.1.1".to_string(),
                        sent: 4,
                        received: 4,
                        loss_percent: 0.0,
                        min_ms: 9.0,
                        avg_ms: 14.2,
                        max_ms: 24.0,
                        jitter_ms: 3.1,
                    }),
                    eth_label: "Realtek PCIe GbE".to_string(),
                    eth_stats: Some(PingStats {
                        label: "Ethernet".to_string(),
                        target: "1.1.1.1".to_string(),
                        sent: 4,
                        received: 4,
                        loss_percent: 0.0,
                        min_ms: 3.8,
                        avg_ms: 4.3,
                        max_ms: 5.1,
                        jitter_ms: 0.6,
                    }),
                    recommended_mode: NetworkRoutingMode::EthernetOnly,
                    recommendation_fr: "Ethernet recommandé".to_string(),
                },
                fastest_dns: Some(DnsPreset::Cloudflare),
                dns_results: vec![
                    PingStats {
                        label: "Cloudflare".to_string(),
                        target: "1.1.1.1".to_string(),
                        sent: 3,
                        received: 3,
                        loss_percent: 0.0,
                        min_ms: 4.2,
                        avg_ms: 4.8,
                        max_ms: 5.4,
                        jitter_ms: 0.5,
                    },
                    PingStats {
                        label: "Google".to_string(),
                        target: "8.8.8.8".to_string(),
                        sent: 3,
                        received: 3,
                        loss_percent: 0.0,
                        min_ms: 10.1,
                        avg_ms: 10.9,
                        max_ms: 12.0,
                        jitter_ms: 0.8,
                    },
                ],
                game_servers: vec![PingStats {
                    label: "CS2 EU West".to_string(),
                    target: "162.254.196.65".to_string(),
                    sent: 3,
                    received: 3,
                    loss_percent: 0.0,
                    min_ms: 6.8,
                    avg_ms: 7.4,
                    max_ms: 8.2,
                    jitter_ms: 0.6,
                }],
                discovered_mtu: Some(1500),
                quality_score: 96,
                quality_label_fr: "Excellent".to_string(),
            }),
            notification_seq: 0,
            last_notification: None,
            logs: Default::default(),
        };
        snap.push_log("Configuration chargée : config.json");
        snap.push_log("[RAM] Nettoyage terminé : +1526 Mo libérés (Standby List, 142 ms).");
        snap.push_log("[RÉSEAU] Score 96/100 (Excellent) • Ethernet recommandé • MTU : 1500 o");
        snap
    }

    fn set_tab_and_sub(app: &mut PeakApp, tab: usize, sub: usize) {
        app.active_tab = tab;
        match tab {
            1 => app.sub_apps = sub,
            2 => app.sub_clean = sub,
            3 => app.sub_system = sub,
            _ => {}
        }
    }

    #[test]
    fn renders_all_screens_dark_and_light_without_panic() {
        let snap = sample_snapshot();
        let screens = [
            (0usize, 0usize),
            (1, 0),
            (1, 1),
            (1, 2),
            (2, 0),
            (2, 1),
            (3, 0),
            (3, 1),
            (4, 0),
        ];
        for dark in [true, false] {
            let mut app = PeakApp::new();
            app.dark = dark;
            let mut rt = Runtime::new(dfw_theme(dark, false));
            for (tab, sub) in screens {
                set_tab_and_sub(&mut app, tab, sub);
                let out = rt.frame(1180.0, 800.0, 1.0, 0.016, |ui| {
                    let _ = app.build(ui, &snap);
                });
                assert!(
                    out.redrawn,
                    "tab {tab}/{sub} (dark={dark}) should draw"
                );
                let px = rt.canvas().pixels();
                assert!(px.len() == 1180 * 800 * 4);
                // Vérifie que la canvas n'est pas monochrome
                let first = &px[0..4];
                assert!(
                    px.chunks_exact(4).any(|p| p != first),
                    "tab {tab}/{sub} (dark={dark}) should render visible content"
                );
            }
        }
    }

    #[test]
    #[ignore = "Génère les captures PNG des écrans peak-rust dans artifacts/ui_preview/ pour inspection visuelle"]
    fn render_ui_preview_pngs() {
        let out_dir = "artifacts/ui_preview";
        std::fs::create_dir_all(out_dir).expect("create artifacts dir");
        let snap = sample_snapshot();

        let cases = [
            (true, 0, 0, "ui_dark_dashboard.png"),
            (true, 1, 0, "ui_dark_analyzer.png"),
            (true, 1, 1, "ui_dark_kill_list.png"),
            (true, 1, 2, "ui_dark_whitelist.png"),
            (true, 2, 0, "ui_dark_ram.png"),
            (true, 2, 1, "ui_dark_disk.png"),
            (true, 3, 0, "ui_dark_services.png"),
            (true, 3, 1, "ui_dark_network.png"),
            (true, 4, 0, "ui_dark_settings.png"),
            (false, 0, 0, "ui_light_dashboard.png"),
            (false, 2, 1, "ui_light_disk.png"),
            (false, 4, 0, "ui_light_settings.png"),
        ];
        for (dark, tab, sub, filename) in cases {
            let mut app = PeakApp::new();
            app.dark = dark;
            set_tab_and_sub(&mut app, tab, sub);
            let mut rt = Runtime::new(dfw_theme(dark, false));
            // 2 frames pour stabiliser les ressorts / thème
            for _ in 0..2 {
                rt.frame(1180.0, 800.0, 1.0, 0.05, |ui| {
                    let _ = app.build(ui, &snap);
                });
            }
            let c = rt.canvas();
            let png = icon::encode_rgba_png(c.width(), c.height(), c.pixels());
            std::fs::write(format!(r"{out_dir}\{filename}"), &png).expect("write ui png");
        }

        // Capture défilée de la carte « Whitelist par jeu » (Paramètres)
        {
            let mut app = PeakApp::new();
            app.dark = true;
            set_tab_and_sub(&mut app, 4, 0);
            app.selected_game_wl = Some("League of Legends.exe".to_string());
            let mut rt = Runtime::new(dfw_theme(true, false));
            // 1re frame : mesure la hauteur du contenu pour autoriser le défilement.
            rt.frame(1180.0, 800.0, 1.0, 0.05, |ui| {
                let _ = app.build(ui, &snap);
            });
            rt.event(Event::PointerMoved(vec2(560.0, 480.0)));
            rt.event(Event::Scroll(440.0));
            for _ in 0..2 {
                rt.frame(1180.0, 800.0, 1.0, 0.05, |ui| {
                    let _ = app.build(ui, &snap);
                });
            }
            let c = rt.canvas();
            let png = icon::encode_rgba_png(c.width(), c.height(), c.pixels());
            std::fs::write(format!(r"{out_dir}\ui_dark_settings_whitelist.png"), &png)
                .expect("write ui png");
        }
    }
}
