//! Chargement, génération par défaut et validation de `config.json`.

use crate::disk_cleaner::DiskCleanerConfig;
use crate::memory_cleaner::MemoryCleanerConfig;
use crate::network::NetworkConfig;
use crate::safety;
use crate::win_utils;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::Path;

pub const DEFAULT_HIGH_PERF_PLAN_GUID: &str = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";

/// Catégorie de ressource principalement libérée par la fermeture d'un processus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceCategory {
    Ram,
    Cpu,
    Gpu,
}

impl fmt::Display for ResourceCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResourceCategory::Ram => write!(f, "ram"),
            ResourceCategory::Cpu => write!(f, "cpu"),
            ResourceCategory::Gpu => write!(f, "gpu"),
        }
    }
}

/// Règle de fermeture d'une application user-space autorisée.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessRule {
    pub name: String,
    pub category: ResourceCategory,
    pub enabled: bool,
    #[serde(default)]
    pub force_kill: bool,
    #[serde(default)]
    pub relaunch_on_exit: bool,
    #[serde(default)]
    pub note: String,
}

/// Règle d'arrêt d'un service Windows non essentiel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceRule {
    pub name: String,
    pub enabled: bool,
    #[serde(default)]
    pub note: String,
}

/// Liste d'applications à ne pas fermer lorsqu'un jeu précis est en cours d'exécution.
/// `game` est le nom du processus du jeu (ex. `League of Legends.exe`) ; `processes`
/// contient les noms d'applications à préserver uniquement pour ce jeu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameWhitelist {
    pub game: String,
    #[serde(default)]
    pub processes: Vec<String>,
}

/// Profil d'optimisation complet appliqué automatiquement lorsqu'un jeu précis est détecté.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameProfile {
    pub game: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manage_power_plan: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clean_ram_on_start: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub optimize_network: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_preset: Option<crate::network::DnsPreset>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub routing_mode: Option<crate::network::NetworkRoutingMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_kill_processes: Vec<String>,
}

impl GameProfile {
    pub fn empty_for(game: impl Into<String>) -> Self {
        Self {
            game: game.into(),
            manage_power_plan: None,
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: Vec::new(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.manage_power_plan.is_none()
            && self.clean_ram_on_start.is_none()
            && self.optimize_network.is_none()
            && self.dns_preset.is_none()
            && self.routing_mode.is_none()
            && self.extra_kill_processes.is_empty()
    }
}

/// Configuration complète de `DFWOptimizer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_poll_interval_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_start_delay_secs")]
    pub start_delay_secs: u64,
    #[serde(default = "default_stop_grace_secs")]
    pub stop_grace_secs: u64,
    #[serde(default = "default_graceful_timeout_secs")]
    pub graceful_timeout_secs: u64,
    #[serde(default = "default_watch_processes")]
    pub watch_processes: Vec<String>,
    #[serde(default = "default_true")]
    pub detect_known_games: bool,
    #[serde(default = "default_true")]
    pub detect_fullscreen_d3d: bool,
    /// Active automatiquement le mode jeu (fermeture des apps + optimisations) à la détection d'un jeu.
    #[serde(default = "default_true")]
    pub auto_optimize_on_game_start: bool,
    /// Vérifie automatiquement la disponibilité d'une mise à jour au démarrage de la GUI.
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    /// Langue d'affichage de l'interface (`fr` ou `en`).
    #[serde(default)]
    pub language: crate::i18n::Lang,
    /// Indique si le tutoriel de démarrage (Opti) a été terminé ou ignoré.
    #[serde(default)]
    pub onboarding_completed: bool,
    /// Démarre automatiquement DFWOptimizer minimisé dans la zone de notification à l'ouverture de session Windows.
    #[serde(default = "default_true")]
    pub start_with_windows: bool,
    /// Réduit automatiquement la fenêtre dans la zone de notification à l'activation du mode jeu.
    #[serde(default)]
    pub minimize_to_tray_on_game_mode: bool,
    #[serde(default = "default_true")]
    pub manage_power_plan: bool,
    #[serde(default = "default_power_plan_guid")]
    pub game_power_plan_guid: String,
    #[serde(default = "default_true")]
    pub relaunch_all_closed_apps: bool,
    /// Applications explicitement exclues de la relance automatique de fin de session.
    #[serde(default)]
    pub relaunch_exclusions: Vec<String>,
    #[serde(default)]
    pub kill_processes: Vec<ProcessRule>,
    #[serde(default)]
    pub whitelist_processes: Vec<String>,
    /// Whitelists d'applications conditionnées à la détection d'un jeu précis.
    #[serde(default)]
    pub game_whitelists: Vec<GameWhitelist>,
    /// Profils complets d'optimisation (alimentation, RAM, réseau, kills bonus) par jeu.
    #[serde(default)]
    pub game_profiles: Vec<GameProfile>,
    /// Jeux identifiés dynamiquement par la surveillance (rempli automatiquement).
    #[serde(default)]
    pub detected_games: Vec<String>,
    /// Applications observées ouvertes pendant un jeu détecté (rempli automatiquement,
    /// sert uniquement à suggérer des entrées dans la whitelist par jeu).
    #[serde(default)]
    pub observed_game_apps: Vec<GameWhitelist>,
    #[serde(default)]
    pub stop_services: Vec<ServiceRule>,
    #[serde(default)]
    pub memory_cleaner: MemoryCleanerConfig,
    #[serde(default)]
    pub disk_cleaner: DiskCleanerConfig,
    #[serde(default)]
    pub network: NetworkConfig,
}

fn default_poll_interval_secs() -> u64 {
    2
}
fn default_start_delay_secs() -> u64 {
    3
}
fn default_stop_grace_secs() -> u64 {
    10
}
fn default_graceful_timeout_secs() -> u64 {
    3
}
fn default_true() -> bool {
    true
}
fn default_power_plan_guid() -> String {
    DEFAULT_HIGH_PERF_PLAN_GUID.to_string()
}
fn default_watch_processes() -> Vec<String> {
    vec!["VALORANT-Win64-Shipping.exe".to_string()]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            poll_interval_secs: default_poll_interval_secs(),
            start_delay_secs: default_start_delay_secs(),
            stop_grace_secs: default_stop_grace_secs(),
            graceful_timeout_secs: default_graceful_timeout_secs(),
            watch_processes: default_watch_processes(),
            detect_known_games: true,
            detect_fullscreen_d3d: true,
            auto_optimize_on_game_start: true,
            auto_check_updates: true,
            language: crate::i18n::Lang::Fr,
            onboarding_completed: false,
            start_with_windows: true,
            minimize_to_tray_on_game_mode: false,
            manage_power_plan: true,
            game_power_plan_guid: default_power_plan_guid(),
            relaunch_all_closed_apps: true,
            relaunch_exclusions: Vec::new(),
            detected_games: Vec::new(),
            observed_game_apps: Vec::new(),
            kill_processes: vec![
                // Activés par défaut (faible risque, utiles à fermer en jeu)
                ProcessRule {
                    name: "Widgets.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: true,
                    force_kill: true,
                    relaunch_on_exit: false,
                    note: "Widgets Windows 11 (utilise WebView2, RAM et GPU).".to_string(),
                },
                ProcessRule {
                    name: "WidgetService.exe".to_string(),
                    category: ResourceCategory::Ram,
                    enabled: true,
                    force_kill: true,
                    relaunch_on_exit: false,
                    note: "Service compagnon des Widgets Windows 11.".to_string(),
                },
                // Désactivés par défaut : l'utilisateur choisit ce qu'il accepte de fermer
                ProcessRule {
                    name: "chrome.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: false,
                    relaunch_on_exit: true,
                    note: "Google Chrome : forte consommation RAM/VRAM/GPU si onglets ouverts. Désactivé par défaut pour éviter toute perte de travail.".to_string(),
                },
                ProcessRule {
                    name: "msedge.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: false,
                    relaunch_on_exit: true,
                    note: "Microsoft Edge : forte consommation RAM/VRAM/GPU. Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "brave.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: false,
                    relaunch_on_exit: true,
                    note: "Brave Browser : consommation RAM/VRAM/GPU. Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "firefox.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: false,
                    relaunch_on_exit: true,
                    note: "Mozilla Firefox : consommation RAM/VRAM/GPU. Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "Discord.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: true,
                    note: "Discord (Electron) : consomme RAM/GPU. Laissez désactivé si vous utilisez le vocal en jeu.".to_string(),
                },
                ProcessRule {
                    name: "Spotify.exe".to_string(),
                    category: ResourceCategory::Ram,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: true,
                    note: "Spotify : consomme RAM et accélération matérielle (se réduit dans le tray au lieu de quitter en mode doux).".to_string(),
                },
                ProcessRule {
                    name: "msedgewebview2.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: false,
                    note: "Processus WebView2 partagé par plusieurs applis (Teams, Widgets, etc.). Activez avec prudence.".to_string(),
                },
                ProcessRule {
                    name: "PhoneExperienceHost.exe".to_string(),
                    category: ResourceCategory::Ram,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: true,
                    note: "Application Mobile connecté (Phone Link). Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "CrossDeviceService.exe".to_string(),
                    category: ResourceCategory::Ram,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: false,
                    note: "Service d'appareils associés Windows 11. Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "wallpaper64.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: true,
                    note: "Wallpaper Engine (64-bit) : libère de la VRAM et de la charge GPU 3D. Désactivé par défaut.".to_string(),
                },
                ProcessRule {
                    name: "wallpaper32.exe".to_string(),
                    category: ResourceCategory::Gpu,
                    enabled: false,
                    force_kill: true,
                    relaunch_on_exit: true,
                    note: "Wallpaper Engine (32-bit) : libère de la VRAM et de la charge GPU 3D. Désactivé par défaut.".to_string(),
                },
            ],
            whitelist_processes: Vec::new(),
            game_whitelists: Vec::new(),
            game_profiles: Vec::new(),
            stop_services: vec![
                ServiceRule {
                    name: "DiagTrack".to_string(),
                    enabled: true,
                    note: "Télémétrie et expériences utilisateur connectées (CPU/I/O en arrière-plan).".to_string(),
                },
                ServiceRule {
                    name: "MapsBroker".to_string(),
                    enabled: true,
                    note: "Gestionnaire des cartes téléchargées.".to_string(),
                },
                ServiceRule {
                    name: "WSearch".to_string(),
                    enabled: true,
                    note: "Indexation Windows Search (réduit l'I/O disque et le CPU).".to_string(),
                },
                ServiceRule {
                    name: "SysMain".to_string(),
                    enabled: true,
                    note: "Superfetch / préchargement mémoire (réduit l'activité disque/RAM).".to_string(),
                },
                ServiceRule {
                    name: "Spooler".to_string(),
                    enabled: false,
                    note: "Spouleur d'impression : désactivé par défaut (activez seulement si vous n'imprimez pas).".to_string(),
                },
            ],
            memory_cleaner: MemoryCleanerConfig::default(),
            disk_cleaner: DiskCleanerConfig::default(),
            network: NetworkConfig::default(),
        }
    }
}

/// Entrée de `config.json` ignorée par la denylist de sécurité ou par `watch_processes`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedEntry {
    pub name: String,
    pub reason: String,
}

/// Rapport d'audit de sécurité retourné après validation de la configuration.
#[derive(Debug, Default, Clone)]
pub struct ValidationReport {
    pub blocked_processes: Vec<BlockedEntry>,
    pub blocked_services: Vec<BlockedEntry>,
}

impl ValidationReport {
    pub fn print_warnings(&self) {
        for entry in &self.blocked_processes {
            eprintln!(
                "[SECURITE] Processus '{}' bloqué dans config.json ({}).",
                entry.name, entry.reason
            );
        }
        for entry in &self.blocked_services {
            eprintln!(
                "[SECURITE] Service '{}' bloqué dans config.json ({}).",
                entry.name, entry.reason
            );
        }
    }
}

impl Config {
    /// Enregistre un jeu détecté dynamiquement par la surveillance.
    /// Retourne `true` si la liste a changé.
    pub fn record_detected_game(&mut self, game: &str) -> bool {
        // Le launcher League of Legends est enregistré sous le nom canonique du jeu.
        let canonical = crate::detect::canonical_game_name(game);
        let trimmed = canonical.trim();
        let norm = safety::normalize_process_name(trimmed);
        if norm.is_empty()
            || crate::detect::is_game_launcher_or_non_game(trimmed)
            || self
                .detected_games
                .iter()
                .any(|g| safety::normalize_process_name(g) == norm)
        {
            return false;
        }
        self.detected_games.push(trimmed.to_string());
        true
    }

    /// Purge les launchers et outils non-jeux présents par erreur dans `detected_games`
    /// et `observed_game_apps`, et ramène les processus du launcher League of Legends au
    /// nom canonique du jeu. Retourne `true` si la configuration a changé.
    pub fn sanitize_detected_games(&mut self) -> bool {
        let before_games = self.detected_games.clone();
        let mut seen_games = std::collections::HashSet::new();
        let mut games = Vec::with_capacity(self.detected_games.len());
        for g in &self.detected_games {
            let canonical = crate::detect::canonical_game_name(g);
            if crate::detect::is_game_launcher_or_non_game(&canonical) {
                continue;
            }
            let norm = safety::normalize_process_name(&canonical);
            if norm.is_empty() || !seen_games.insert(norm) {
                continue;
            }
            games.push(canonical);
        }
        self.detected_games = games;

        let before_obs = self.observed_game_apps.clone();
        let mut seen_obs = std::collections::HashSet::new();
        let mut observed = Vec::with_capacity(self.observed_game_apps.len());
        for entry in &self.observed_game_apps {
            let canonical = crate::detect::canonical_game_name(&entry.game);
            if crate::detect::is_game_launcher_or_non_game(&canonical) {
                continue;
            }
            let norm = safety::normalize_process_name(&canonical);
            if norm.is_empty() || !seen_obs.insert(norm) {
                continue;
            }
            observed.push(GameWhitelist {
                game: canonical,
                processes: entry.processes.clone(),
            });
        }
        self.observed_game_apps = observed;

        self.detected_games != before_games || self.observed_game_apps != before_obs
    }

    /// Assure la séparation stricte entre `Applications` (`kill_processes`) et
    /// `Système → Services` (`stop_services`). Retourne `true` si la config a été modifiée.
    pub fn sanitize_system_vs_app_separation(&mut self) -> bool {
        let before_procs = self.kill_processes.len();
        self.kill_processes
            .retain(|r| !safety::is_windows_service_backed_process(&r.name));
        let before_svcs = self.stop_services.len();
        self.stop_services.retain(|s| {
            safety::is_safe_to_kill_service(&s.name)
                || crate::optimizer::is_windows_service_by_name(&s.name)
        });
        self.kill_processes.len() != before_procs || self.stop_services.len() != before_svcs
    }

    /// Purge toute référence à DFWOptimizer lui-même (ou ses variantes / anciens noms)
    /// dans les listes de fermeture, surveillance ou observation. Retourne `true` si modifié.
    pub fn sanitize_self_protection(&mut self) -> bool {
        let mut changed = false;

        let before = self.kill_processes.len();
        self.kill_processes
            .retain(|r| !safety::is_self_process(&r.name));
        changed |= self.kill_processes.len() != before;

        let before = self.watch_processes.len();
        self.watch_processes
            .retain(|w| !safety::is_self_process(w));
        changed |= self.watch_processes.len() != before;

        let before = self.detected_games.len();
        self.detected_games
            .retain(|g| !safety::is_self_process(g));
        changed |= self.detected_games.len() != before;

        let before_profiles = self.game_profiles.len();
        self.game_profiles.retain_mut(|prof| {
            let b = prof.extra_kill_processes.len();
            prof.extra_kill_processes
                .retain(|p| !safety::is_self_process(p));
            if prof.extra_kill_processes.len() != b {
                changed = true;
            }
            !prof.is_empty()
        });
        changed |= self.game_profiles.len() != before_profiles;

        let before_obs = self.observed_game_apps.len();
        self.observed_game_apps.retain_mut(|entry| {
            if safety::is_self_process(&entry.game) {
                return false;
            }
            let b = entry.processes.len();
            entry.processes.retain(|p| !safety::is_self_process(p));
            if entry.processes.len() != b {
                changed = true;
            }
            !entry.processes.is_empty()
        });
        changed |= self.observed_game_apps.len() != before_obs;

        changed
    }

    /// Retourne le profil configuré pour un jeu donné, s'il existe.
    pub fn find_game_profile(&self, game: &str) -> Option<&GameProfile> {
        let norm = safety::normalize_process_name(game);
        if norm.is_empty() {
            return None;
        }
        self.game_profiles
            .iter()
            .find(|p| safety::normalize_process_name(&p.game) == norm)
    }

    /// Retourne `(jeu_du_profil, config_effective)` en appliquant les overrides du premier
    /// `GameProfile` correspondant à un jeu actuellement en cours d'exécution.
    pub fn effective_config_for_running_games(
        &self,
        running: &[crate::detect::RunningProcess],
    ) -> (Option<String>, Config) {
        let matched = running.iter().find_map(|p| {
            let norm = safety::normalize_process_name(&p.name);
            if norm.is_empty() {
                return None;
            }
            self.game_profiles
                .iter()
                .find(|prof| !prof.is_empty() && safety::normalize_process_name(&prof.game) == norm)
        });
        let Some(profile) = matched else {
            return (None, self.clone());
        };

        let mut eff = self.clone();
        if let Some(v) = profile.manage_power_plan {
            eff.manage_power_plan = v;
        }
        if let Some(v) = profile.clean_ram_on_start {
            eff.memory_cleaner.clean_on_game_start = v;
        }
        if let Some(v) = profile.optimize_network {
            eff.network.optimize_on_game_start = v;
        }
        if let Some(dns) = profile.dns_preset {
            eff.network.dns_preset = dns;
        }
        if let Some(routing) = profile.routing_mode {
            eff.network.routing_mode = routing;
        }
        for extra in &profile.extra_kill_processes {
            let trimmed = extra.trim();
            if trimmed.is_empty()
                || safety::is_process_denied(trimmed)
                || safety::is_windows_service_backed_process(trimmed)
                || safety::is_watched_process(trimmed, &eff.watch_processes)
            {
                continue;
            }
            let norm = safety::normalize_process_name(trimmed);
            // Une règle explicite "fermer pour ce jeu" prime temporairement sur la whitelist globale.
            eff.whitelist_processes
                .retain(|w| safety::normalize_process_name(w) != norm);
            let default_force = matches!(
                norm.as_str(),
                "dfw-audio"
                    | "spotify"
                    | "discord"
                    | "discordptb"
                    | "discordcanary"
                    | "overwolf"
                    | "medal"
                    | "wallpaper64"
                    | "wallpaper32"
                    | "lively"
            );
            if let Some(existing) = eff
                .kill_processes
                .iter_mut()
                .find(|r| safety::normalize_process_name(&r.name) == norm)
            {
                existing.enabled = true;
            } else {
                eff.kill_processes.push(ProcessRule {
                    name: trimmed.to_string(),
                    category: ResourceCategory::Ram,
                    enabled: true,
                    force_kill: default_force,
                    relaunch_on_exit: !safety::is_os_auto_respawn_helper(trimmed)
                        && !safety::is_non_relaunchable_console_or_helper(trimmed),
                    note: format!("Profil {}", profile.game),
                });
            }
        }
        (Some(profile.game.clone()), eff)
    }

    /// Enregistre les applications observées ouvertes pendant un jeu détecté
    /// (stockées à titre de suggestions pour la whitelist par jeu, plafonnées).
    /// Retourne `true` si la liste a changé.
    pub fn record_observed_apps(&mut self, game: &str, app_names: &[String]) -> bool {
        const MAX_APPS_PER_GAME: usize = 64;
        // Le launcher League of Legends est enregistré sous le nom canonique du jeu.
        let canonical = crate::detect::canonical_game_name(game);
        let game_trimmed = canonical.trim();
        let game_norm = safety::normalize_process_name(game_trimmed);
        if game_norm.is_empty()
            || app_names.is_empty()
            || crate::detect::is_game_launcher_or_non_game(game_trimmed)
        {
            return false;
        }
        let entry = match self
            .observed_game_apps
            .iter_mut()
            .find(|e| safety::normalize_process_name(&e.game) == game_norm)
        {
            Some(existing) => existing,
            None => {
                self.observed_game_apps.push(GameWhitelist {
                    game: game_trimmed.to_string(),
                    processes: Vec::new(),
                });
                self.observed_game_apps.last_mut().unwrap()
            }
        };
        let mut changed = false;
        for name in app_names {
            let name_trimmed = name.trim();
            let norm = safety::normalize_process_name(name_trimmed);
            if norm.is_empty()
                || norm == game_norm
                || safety::is_self_process(name_trimmed)
                || safety::is_process_denied(name_trimmed)
                || safety::is_windows_internal_process(name_trimmed)
                || entry.processes.len() >= MAX_APPS_PER_GAME
            {
                continue;
            }
            if entry
                .processes
                .iter()
                .any(|p| safety::normalize_process_name(p) == norm)
            {
                continue;
            }
            entry.processes.push(name_trimmed.to_string());
            changed = true;
        }
        changed
    }

    /// Valide la cohérence de la configuration et signale les entrées bloquées par la denylist.
    /// Les entrées en denylist ne font pas échouer le chargement : elles restent simplement
    /// ignorées de manière inconditionnelle à l'exécution.
    pub fn validate(&self) -> Result<ValidationReport, Vec<String>> {
        let mut errors = Vec::new();
        let mut report = ValidationReport::default();

        if self.poll_interval_secs == 0 {
            errors.push("poll_interval_secs doit être >= 1 seconde.".to_string());
        }

        if self.manage_power_plan && !win_utils::is_valid_guid(&self.game_power_plan_guid) {
            errors.push(format!(
                "game_power_plan_guid invalide : '{}' (format UUID attendu).",
                self.game_power_plan_guid
            ));
        }

        for watched in &self.watch_processes {
            if watched.trim().is_empty() {
                errors.push("watch_processes contient une entrée vide.".to_string());
            }
        }

        for whitelisted in &self.whitelist_processes {
            if whitelisted.trim().is_empty() {
                errors.push("whitelist_processes contient une entrée vide.".to_string());
            }
        }

        for excluded in &self.relaunch_exclusions {
            if excluded.trim().is_empty() {
                errors.push("relaunch_exclusions contient une entrée vide.".to_string());
            }
        }

        for entry in &self.game_whitelists {
            if entry.game.trim().is_empty() {
                errors.push("game_whitelists contient une entrée avec un jeu vide.".to_string());
            }
            for proc in &entry.processes {
                if proc.trim().is_empty() {
                    errors.push(format!(
                        "game_whitelists[{}] contient un processus vide.",
                        entry.game
                    ));
                }
            }
        }

        for profile in &self.game_profiles {
            if profile.game.trim().is_empty() {
                errors.push("game_profiles contient une entrée avec un jeu vide.".to_string());
            }
            for proc in &profile.extra_kill_processes {
                if proc.trim().is_empty() {
                    errors.push(format!(
                        "game_profiles[{}] contient un processus vide.",
                        profile.game
                    ));
                }
            }
        }

        for rule in &self.kill_processes {
            if rule.name.trim().is_empty() {
                errors.push("kill_processes contient une entrée avec un nom vide.".to_string());
                continue;
            }
            if let Some(reason) = safety::denylist_reason_process(&rule.name) {
                report.blocked_processes.push(BlockedEntry {
                    name: rule.name.clone(),
                    reason: reason.to_string(),
                });
            } else if safety::is_watched_process(&rule.name, &self.watch_processes) {
                report.blocked_processes.push(BlockedEntry {
                    name: rule.name.clone(),
                    reason: "présent dans watch_processes (jeu surveillé)".to_string(),
                });
            }
        }

        for rule in &self.stop_services {
            if rule.name.trim().is_empty() {
                errors.push("stop_services contient une entrée avec un nom vide.".to_string());
                continue;
            }
            if let Some(reason) = safety::denylist_reason_service(&rule.name) {
                report.blocked_services.push(BlockedEntry {
                    name: rule.name.clone(),
                    reason: reason.to_string(),
                });
            }
        }

        if self.memory_cleaner.auto_clean_below_free_percent > 95 {
            errors.push(
                "memory_cleaner.auto_clean_below_free_percent doit être <= 95 %.".to_string(),
            );
        }
        for excl in &self.memory_cleaner.excluded_processes {
            if excl.trim().is_empty() {
                errors.push(
                    "memory_cleaner.excluded_processes contient une entrée vide.".to_string(),
                );
            }
        }

        if errors.is_empty() {
            Ok(report)
        } else {
            Err(errors)
        }
    }

    /// Charge et valide un fichier `config.json`.
    pub fn load_from_path(path: &Path) -> Result<(Self, ValidationReport), String> {
        let content = fs::read_to_string(path).map_err(|e| {
            format!(
                "Impossible de lire '{}' : {e}. Lancez --init-config pour générer une configuration par défaut.",
                path.display()
            )
        })?;
        let mut config: Config = serde_json::from_str(&content)
            .map_err(|e| format!("JSON invalide dans '{}' : {e}", path.display()))?;
        config.memory_cleaner.areas.normalize();
        let report = config.validate().map_err(|errs| {
            format!(
                "Configuration invalide dans '{}' :\n  - {}",
                path.display(),
                errs.join("\n  - ")
            )
        })?;
        Ok((config, report))
    }

    /// Sauvegarde la configuration de manière atomique (fichier temporaire + sync + rename).
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        use std::io::Write;
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Impossible de créer le dossier '{}' : {e}",
                        parent.display()
                    )
                })?;
            }
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Erreur de sérialisation JSON : {e}"))?;
        let file_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "config.json".to_string());
        let tmp_name = format!("{file_name}.tmp.{}", std::process::id());
        let tmp_path = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
            _ => std::path::PathBuf::from(tmp_name),
        };
        let write_res = (|| -> std::io::Result<()> {
            let mut file = fs::File::create(&tmp_path)?;
            file.write_all(json.as_bytes())?;
            file.write_all(b"\n")?;
            file.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Impossible d'écrire le fichier temporaire '{}' : {e}",
                tmp_path.display()
            ));
        }
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "Impossible de renommer '{}' vers '{}' : {e}",
                tmp_path.display(),
                path.display()
            ));
        }
        Ok(())
    }
}

/// Génère le fichier `config.json` par défaut sans écraser l'existant sauf si `force == true`.
pub fn init_config_file(path: &Path, force: bool) -> Result<(), String> {
    if path.exists() && !force {
        return Err(format!(
            "Le fichier '{}' existe déjà. Utilisez --force pour l'écraser.",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Impossible de créer le dossier '{}' : {e}",
                    parent.display()
                )
            })?;
        }
    }
    let json = serde_json::to_string_pretty(&Config::default())
        .map_err(|e| format!("Erreur de sérialisation JSON : {e}"))?;
    fs::write(path, format!("{json}\n"))
        .map_err(|e| format!("Impossible d'écrire '{}' : {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_config_path(label: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "dfw_optimizer_cfg_{label}_{}_{nanos}.json",
            std::process::id()
        ))
    }

    #[test]
    fn default_config_is_valid_and_matches_spec() {
        let cfg = Config::default();
        let report = cfg.validate().expect("default config must be valid");
        assert!(report.blocked_processes.is_empty());
        assert!(report.blocked_services.is_empty());

        let json = serde_json::to_string_pretty(&cfg).unwrap();
        let parsed: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.start_delay_secs, 3);
        assert_eq!(parsed.stop_grace_secs, 10);
        assert_eq!(parsed.graceful_timeout_secs, 3);
        assert_eq!(parsed.watch_processes, vec!["VALORANT-Win64-Shipping.exe"]);
        assert!(parsed.detect_known_games);
        assert!(parsed.detect_fullscreen_d3d);
        assert_eq!(parsed.game_power_plan_guid, DEFAULT_HIGH_PERF_PLAN_GUID);

        let enabled_procs: Vec<&str> = parsed
            .kill_processes
            .iter()
            .filter(|p| p.enabled)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(enabled_procs, vec!["Widgets.exe", "WidgetService.exe"]);
        let spotify = parsed
            .kill_processes
            .iter()
            .find(|p| p.name == "Spotify.exe")
            .unwrap();
        assert!(spotify.force_kill);
        let chrome = parsed
            .kill_processes
            .iter()
            .find(|p| p.name == "chrome.exe")
            .unwrap();
        assert!(!chrome.force_kill);

        let enabled_svcs: Vec<&str> = parsed
            .stop_services
            .iter()
            .filter(|s| s.enabled)
            .map(|s| s.name.as_str())
            .collect();
        assert_eq!(enabled_svcs, vec!["DiagTrack", "MapsBroker", "WSearch", "SysMain"]);

        let spooler = parsed
            .stop_services
            .iter()
            .find(|s| s.name == "Spooler")
            .unwrap();
        assert!(!spooler.enabled);
    }

    #[test]
    fn reports_denylist_and_watched_conflicts_without_crashing() {
        let mut cfg = Config::default();
        cfg.watch_processes.push("MyGame.exe".to_string());
        cfg.kill_processes.push(ProcessRule {
            name: "MsMpEng.exe".to_string(),
            category: ResourceCategory::Cpu,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: false,
            note: "test".to_string(),
        });
        cfg.kill_processes.push(ProcessRule {
            name: "mygame".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: false,
            note: "test".to_string(),
        });
        cfg.stop_services.push(ServiceRule {
            name: "WinDefend".to_string(),
            enabled: true,
            note: "test".to_string(),
        });

        let report = cfg.validate().expect("should still load with warnings");
        assert_eq!(report.blocked_processes.len(), 2);
        assert_eq!(report.blocked_services.len(), 1);
    }

    #[test]
    fn rejects_invalid_config_fields() {
        let mut cfg = Config::default();
        cfg.poll_interval_secs = 0;
        cfg.game_power_plan_guid = "bad-guid".to_string();
        cfg.watch_processes.push("  ".to_string());
        cfg.kill_processes.push(ProcessRule {
            name: "".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: false,
            note: String::new(),
        });

        let errs = cfg.validate().unwrap_err();
        assert_eq!(errs.len(), 4);
    }

    #[test]
    fn init_config_respects_force_flag() {
        let path = temp_config_path("init");
        let _ = fs::remove_file(&path);

        init_config_file(&path, false).expect("initial creation should succeed");
        assert!(path.exists());

        let err = init_config_file(&path, false);
        assert!(err.is_err(), "should refuse to overwrite without --force");

        init_config_file(&path, true).expect("overwrite with --force should succeed");
        let (loaded, _) = Config::load_from_path(&path).expect("generated config should parse");
        assert_eq!(loaded.poll_interval_secs, 2);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn save_to_path_round_trip_without_temp_leftover() {
        let path = temp_config_path("save_atomic");
        let _ = fs::remove_file(&path);

        let mut cfg = Config::default();
        cfg.manage_power_plan = false;
        cfg.kill_processes[0].enabled = false;
        cfg.save_to_path(&path).expect("atomic save should succeed");

        let (loaded, _) = Config::load_from_path(&path).expect("saved config should reload");
        assert!(!loaded.manage_power_plan);
        assert!(!loaded.kill_processes[0].enabled);

        let tmp = path.with_file_name(format!(
            "{}.tmp.{}",
            path.file_name().unwrap().to_string_lossy(),
            std::process::id()
        ));
        assert!(!tmp.exists(), "temp file should be renamed away");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn whitelist_defaults_empty_and_rejects_blank_entries() {
        let legacy_json = r#"{
            "poll_interval_secs": 2,
            "start_delay_secs": 3,
            "stop_grace_secs": 10,
            "graceful_timeout_secs": 3,
            "watch_processes": ["VALORANT-Win64-Shipping.exe"],
            "manage_power_plan": true,
            "game_power_plan_guid": "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
            "kill_processes": [],
            "stop_services": []
        }"#;
        let parsed: Config = serde_json::from_str(legacy_json).unwrap();
        assert!(parsed.whitelist_processes.is_empty());
        assert!(parsed.relaunch_exclusions.is_empty());
        assert!(parsed.game_whitelists.is_empty());
        assert!(parsed.detect_known_games);
        assert!(parsed.detect_fullscreen_d3d);
        assert!(parsed.memory_cleaner.clean_on_game_start);
        assert!(parsed.memory_cleaner.clean_while_gaming);
        assert!(parsed.validate().is_ok());

        let mut invalid = Config::default();
        invalid.whitelist_processes.push("   ".to_string());
        let errs = invalid.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("whitelist_processes")));
    }

    #[test]
    fn game_whitelists_roundtrip_and_validate() {
        let mut cfg = Config::default();
        assert!(cfg.validate().is_ok());
        cfg.game_whitelists.push(GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Blitz.exe".to_string(), "Spotify.exe".to_string()],
        });
        cfg.game_whitelists.push(GameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            processes: vec![
                "Medal.exe".to_string(),
                "Overwolf.exe".to_string(),
                "RiotClientServices.exe".to_string(),
            ],
        });
        assert!(cfg.validate().is_ok());

        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.game_whitelists, cfg.game_whitelists);

        let mut invalid = Config::default();
        invalid.game_whitelists.push(GameWhitelist {
            game: "  ".to_string(),
            processes: vec!["Blitz.exe".to_string()],
        });
        invalid.game_whitelists.push(GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["  ".to_string()],
        });
        let errs = invalid.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("jeu vide")));
        assert!(errs.iter().any(|e| e.contains("processus vide")));
    }

    #[test]
    fn memory_cleaner_config_defaults_and_validates() {
        let mut cfg = Config::default();
        assert!(cfg.memory_cleaner.clean_on_game_start);
        assert!(cfg.memory_cleaner.areas.standby_list);
        assert!(!cfg.memory_cleaner.areas.standby_list_low_priority);
        assert!(cfg.validate().is_ok());

        cfg.memory_cleaner.auto_clean_below_free_percent = 99;
        cfg.memory_cleaner.excluded_processes.push("  ".to_string());
        cfg.relaunch_exclusions.push("  ".to_string());
        let errs = cfg.validate().unwrap_err();
        assert_eq!(errs.len(), 3);
        assert!(errs.iter().any(|e| e.contains("relaunch_exclusions")));
    }

    #[test]
    fn sanitizes_launchers_from_detected_games() {
        let mut cfg = Config::default();
        assert!(!cfg.record_detected_game("Riot Client.exe"));
        assert!(!cfg.record_detected_game("RiotClientUx.exe"));
        assert!(!cfg.record_detected_game("steam.exe"));
        assert!(!cfg.record_detected_game("Overwolf.exe"));
        assert!(cfg.record_detected_game("League of Legends.exe"));
        assert!(cfg.detected_games.len() == 1);

        // Simule un ancien config.json pollué par des launchers
        cfg.detected_games.push("Riot Client.exe".to_string());
        cfg.detected_games.push("RiotClientServices.exe".to_string());
        cfg.detected_games.push("EpicGamesLauncher.exe".to_string());
        cfg.observed_game_apps.push(GameWhitelist {
            game: "steam.exe".to_string(),
            processes: vec!["Discord.exe".to_string()],
        });
        cfg.observed_game_apps.push(GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Overwolf.exe".to_string(), "Spotify.exe".to_string()],
        });

        assert!(cfg.sanitize_detected_games());
        assert_eq!(cfg.detected_games, vec!["League of Legends.exe".to_string()]);
        assert_eq!(cfg.observed_game_apps.len(), 1);
        assert_eq!(cfg.observed_game_apps[0].game, "League of Legends.exe");
        assert!(!cfg.sanitize_detected_games());
    }

    #[test]
    fn league_launcher_is_recorded_under_canonical_game_name() {
        let mut cfg = Config::default();
        assert!(cfg.record_detected_game("LeagueClientUx.exe"));
        assert_eq!(cfg.detected_games, vec!["League of Legends.exe".to_string()]);
        assert!(!cfg.record_detected_game("League of Legends.exe"));
        assert!(!cfg.record_detected_game("LeagueClient.exe"));

        assert!(cfg.record_observed_apps("LeagueClientUx.exe", &["Spotify.exe".to_string()]));
        assert_eq!(cfg.observed_game_apps.len(), 1);
        assert_eq!(cfg.observed_game_apps[0].game, "League of Legends.exe");
        assert_eq!(cfg.observed_game_apps[0].processes, vec!["Spotify.exe".to_string()]);
        assert!(!cfg.record_observed_apps("League of Legends.exe", &["Spotify.exe".to_string()]));

        // Une entrée héritée nommée d'après le launcher LoL est ramenée au jeu canonique
        // (et dédupliquée avec l'entrée existante).
        cfg.detected_games.push("LeagueClientUx.exe".to_string());
        assert!(cfg.sanitize_detected_games());
        assert_eq!(cfg.detected_games, vec!["League of Legends.exe".to_string()]);
        assert!(!cfg.sanitize_detected_games());
    }

    #[test]
    fn game_profiles_roundtrip_validate_and_apply_overrides() {
        let mut cfg = Config::default();
        cfg.game_profiles.push(GameProfile {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            manage_power_plan: Some(false),
            clean_ram_on_start: Some(false),
            optimize_network: Some(true),
            dns_preset: Some(crate::network::DnsPreset::Cloudflare),
            routing_mode: Some(crate::network::NetworkRoutingMode::SplitRoute),
            extra_kill_processes: vec!["obs64.exe".to_string(), "MsMpEng.exe".to_string()],
        });
        assert!(cfg.validate().is_ok());

        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.game_profiles, cfg.game_profiles);

        let running = vec![crate::detect::RunningProcess {
            pid: 4242,
            parent_pid: 1,
            name: "VALORANT-Win64-Shipping.exe".to_string(),
        }];
        let (matched, eff) = parsed.effective_config_for_running_games(&running);
        assert_eq!(matched.as_deref(), Some("VALORANT-Win64-Shipping.exe"));
        assert!(!eff.manage_power_plan);
        assert!(!eff.memory_cleaner.clean_on_game_start);
        assert!(eff.network.optimize_on_game_start);
        assert_eq!(eff.network.dns_preset, crate::network::DnsPreset::Cloudflare);
        assert_eq!(
            eff.network.routing_mode,
            crate::network::NetworkRoutingMode::SplitRoute
        );
        assert!(eff
            .kill_processes
            .iter()
            .any(|r| r.name == "obs64.exe" && r.enabled));
        // Denylist toujours ignorée même dans un profil
        assert!(!eff
            .kill_processes
            .iter()
            .any(|r| r.name == "MsMpEng.exe"));

        let mut invalid = Config::default();
        invalid.game_profiles.push(GameProfile {
            game: "  ".to_string(),
            manage_power_plan: None,
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: vec!["  ".to_string()],
        });
        let errs = invalid.validate().unwrap_err();
        assert!(errs.iter().any(|e| e.contains("game_profiles")));
        assert!(errs.iter().any(|e| e.contains("processus vide")));
    }

    #[test]
    fn sanitizes_system_vs_app_separation() {
        let mut cfg = Config::default();
        cfg.kill_processes.push(ProcessRule {
            name: "SearchIndexer.exe".to_string(),
            category: ResourceCategory::Cpu,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: false,
            note: String::new(),
        });
        cfg.stop_services.push(ServiceRule {
            name: "nordsec-threatprotection-service".to_string(),
            enabled: true,
            note: String::new(),
        });
        assert!(cfg.sanitize_system_vs_app_separation());
        assert!(!cfg
            .kill_processes
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case("SearchIndexer.exe")));
        assert!(!cfg
            .stop_services
            .iter()
            .any(|s| s.name == "nordsec-threatprotection-service"));
        assert!(cfg.stop_services.iter().any(|s| s.name == "WSearch"));
        assert!(!cfg.sanitize_system_vs_app_separation());
    }

    #[test]
    fn per_game_extra_kill_overrides_global_whitelist_only_for_that_game() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("dfw-audio.exe".to_string());
        cfg.game_profiles.push(GameProfile {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            manage_power_plan: None,
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: vec!["dfw-audio.exe".to_string()],
        });

        let valo_running = vec![crate::detect::RunningProcess {
            pid: 100,
            parent_pid: 1,
            name: "VALORANT-Win64-Shipping.exe".to_string(),
        }];
        let (_, eff_valo) = cfg.effective_config_for_running_games(&valo_running);
        assert!(eff_valo
            .kill_processes
            .iter()
            .any(|r| r.name == "dfw-audio.exe" && r.enabled && r.force_kill));
        assert!(!eff_valo
            .whitelist_processes
            .iter()
            .any(|w| w.eq_ignore_ascii_case("dfw-audio.exe")));

        let other_running = vec![crate::detect::RunningProcess {
            pid: 200,
            parent_pid: 1,
            name: "Dungeons-Win64-Shipping.exe".to_string(),
        }];
        let (matched, eff_other) = cfg.effective_config_for_running_games(&other_running);
        assert!(matched.is_none());
        assert!(eff_other
            .whitelist_processes
            .iter()
            .any(|w| w.eq_ignore_ascii_case("dfw-audio.exe")));
        assert!(!eff_other
            .kill_processes
            .iter()
            .any(|r| r.name == "dfw-audio.exe"));
    }

    #[test]
    fn start_with_windows_defaults_to_true_including_legacy_json() {
        assert!(Config::default().start_with_windows);
        let legacy: Config = serde_json::from_str("{}").unwrap();
        assert!(legacy.start_with_windows);
        let disabled: Config =
            serde_json::from_str(r#"{"start_with_windows": false}"#).unwrap();
        assert!(!disabled.start_with_windows);
    }

    #[test]
    fn onboarding_completed_defaults_false_and_roundtrips() {
        assert!(!Config::default().onboarding_completed);
        let legacy: Config = serde_json::from_str("{}").unwrap();
        assert!(!legacy.onboarding_completed);

        let mut cfg = Config::default();
        cfg.onboarding_completed = true;
        let json = serde_json::to_string(&cfg).unwrap();
        let parsed: Config = serde_json::from_str(&json).unwrap();
        assert!(parsed.onboarding_completed);
    }

    #[test]
    fn sanitizes_self_protection_without_touching_normal_apps() {
        let mut cfg = Config::default();
        cfg.kill_processes.push(ProcessRule {
            name: "DFWOptimizer.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: false,
            note: String::new(),
        });
        cfg.kill_processes.push(ProcessRule {
            name: "DFWAudio.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        cfg.watch_processes.push("DFWOptimiser.exe".to_string());
        cfg.detected_games.push("gamemode-gui.exe".to_string());
        cfg.game_profiles.push(GameProfile {
            game: "cs2.exe".to_string(),
            manage_power_plan: None,
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: vec!["DFWOptimizer-cli.exe".to_string()],
        });
        cfg.observed_game_apps.push(GameWhitelist {
            game: "cs2.exe".to_string(),
            processes: vec!["DFWOptimizer.exe".to_string(), "DFWAudio.exe".to_string()],
        });

        assert!(cfg.sanitize_self_protection());
        assert!(cfg
            .kill_processes
            .iter()
            .all(|r| !safety::is_self_process(&r.name)));
        assert!(cfg
            .kill_processes
            .iter()
            .any(|r| r.name == "DFWAudio.exe"));
        assert!(!cfg
            .watch_processes
            .iter()
            .any(|w| w.eq_ignore_ascii_case("DFWOptimiser.exe")));
        assert!(cfg.detected_games.is_empty());
        assert!(cfg.game_profiles.is_empty());
        assert_eq!(
            cfg.observed_game_apps[0].processes,
            vec!["DFWAudio.exe".to_string()]
        );
        assert!(!cfg.sanitize_self_protection());
    }
}
