//! Configurateur automatique intelligent (Opti).
//!
//! Analyse les applications et services Windows en cours d'exécution pour proposer
//! un plan sûr prêt à appliquer, en protégeant inconditionnellement les applications
//! compagnon utilisées en jeu (Discord, Spotify, Blitz.gg, Overwolf, Valorant Tracker, etc.).

use crate::analyzer::AnalyzedApp;
use crate::config::{Config, ProcessRule, ResourceCategory, ServiceRule};
use crate::optimizer::{self, LiveWindowsService};
use crate::safety;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoConfigureAppItem {
    pub exe_name: String,
    pub normalized_name: String,
    pub display_name: String,
    pub role: String,
    pub category: ResourceCategory,
    pub force_kill: bool,
    pub relaunch_on_exit: bool,
    pub reason_fr: String,
    pub reason_en: String,
    pub currently_running: bool,
    pub ram_mb: u64,
    pub vram_mb: u64,
    pub already_armed: bool,
    pub recommended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoConfigureServiceItem {
    pub name: String,
    pub display_name: String,
    pub reason_fr: String,
    pub currently_running: bool,
    pub already_armed: bool,
    pub recommended: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedCompanion {
    pub name: String,
    pub display_name: String,
    pub role: String,
    pub currently_running: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoConfigurePlan {
    pub apps: Vec<AutoConfigureAppItem>,
    pub services: Vec<AutoConfigureServiceItem>,
    pub preserved_companions: Vec<PreservedCompanion>,
    pub estimated_ram_mb: u64,
    pub estimated_vram_mb: u64,
    pub running_detected_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptiPreset {
    Soft,
    #[default]
    Balanced,
    Competitive,
}

impl OptiPreset {
    pub const ALL: &'static [OptiPreset] = &[
        OptiPreset::Soft,
        OptiPreset::Balanced,
        OptiPreset::Competitive,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutoConfigureRequest {
    pub selected_apps: Vec<String>,
    pub selected_services: Vec<String>,
    pub apply_recommended_settings: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AutoConfigureSummary {
    pub apps_added: usize,
    pub apps_reenabled: usize,
    pub services_enabled: usize,
    pub companions_preserved: usize,
    pub settings_tuned: bool,
}

const KEY_PRESERVED_COMPANIONS: &[(&str, &str, &str)] = &[
    ("discord", "Discord", "Chat / Vocal"),
    ("spotify", "Spotify", "Musique"),
    ("blitz", "Blitz.gg", "Overlay jeu"),
    ("overwolf", "Overwolf", "Overlay jeu"),
    ("valoranttracker", "Valorant Tracker", "Overlay jeu"),
];

const DEFAULT_RECOMMENDED_SERVICES: &[&str] = &["diagtrack", "mapsbroker", "wsearch", "sysmain"];

const SOFT_EXCLUDED_APPS: &[&str] = &[
    "chrome",
    "msedge",
    "brave",
    "firefox",
    "opera",
    "vivaldi",
    "code",
    "devenv",
    "cursor",
    "antigravity",
    "wallpaper32",
    "wallpaper64",
];

const LIVE_STK_RECOMMENDED_SERVICES: &[&str] = &[
    "dps",
    "pcasvc",
    "inventorysvc",
    "dosvc",
    "usosvc",
    "phonesvc",
    "lfsvc",
    "ssdpsrv",
    "wpcmonsvc",
    "displayenhancementservice",
];

fn reason_en_for_category(category: ResourceCategory, role: &str) -> String {
    match category {
        ResourceCategory::Gpu => {
            format!("Background {role} using RAM/VRAM/GPU; safe to close while gaming.")
        }
        ResourceCategory::Cpu => {
            format!("Background {role} using CPU/disk; safe to close while gaming.")
        }
        ResourceCategory::Ram => {
            format!("Background {role} using RAM; safe to close while gaming.")
        }
    }
}

fn is_app_eligible_for_auto_config(name: &str, config: &Config) -> bool {
    !safety::is_in_game_companion_app(name)
        && !safety::is_process_denied(name)
        && !safety::is_self_process(name)
        && !safety::is_windows_service_backed_process(name)
        && !safety::is_watched_process(name, &config.watch_processes)
        && !safety::is_whitelisted_process(name, &config.whitelist_processes)
}

fn is_rule_already_armed(config: &Config, normalized_name: &str) -> bool {
    config.kill_processes.iter().any(|r| {
        safety::normalize_process_name(&r.name) == normalized_name && r.enabled
    })
}

fn is_service_already_armed(config: &Config, normalized_name: &str) -> bool {
    config.stop_services.iter().any(|s| {
        safety::normalize_service_name(&s.name) == normalized_name && s.enabled
    })
}

fn default_relaunch_for(name: &str) -> bool {
    !safety::is_os_auto_respawn_helper(name)
        && !safety::is_non_relaunchable_console_or_helper(name)
}

/// Construit un plan de configuration automatique sûr à partir de l'état courant du PC.
pub fn build_plan(
    config: &Config,
    running_apps: &[AnalyzedApp],
    live_services: &[LiveWindowsService],
) -> AutoConfigurePlan {
    let mut apps = Vec::new();
    let mut seen_apps = HashSet::new();
    let mut preserved_companions = Vec::new();
    let mut seen_companions = HashSet::new();

    // 1. Analyse des applications actuellement en cours d'exécution.
    for app in running_apps {
        let norm = safety::normalize_process_name(&app.name);
        if norm.is_empty() {
            continue;
        }
        if safety::is_in_game_companion_app(&app.name) {
            if seen_companions.insert(norm.clone()) {
                let (display, role) = safety::friendly_app_info(&app.name)
                    .map(|(d, r)| (d.to_string(), r.to_string()))
                    .unwrap_or_else(|| (app.display_name.clone(), app.app_role.clone()));
                preserved_companions.push(PreservedCompanion {
                    name: app.name.clone(),
                    display_name: display,
                    role,
                    currently_running: true,
                });
            }
            continue;
        }

        if let Some(stk) = safety::safe_to_kill_process_info(&app.name) {
            if !is_app_eligible_for_auto_config(stk.exe_name, config) {
                continue;
            }
            let stk_norm = safety::normalize_process_name(stk.exe_name);
            if seen_apps.insert(stk_norm.clone()) {
                apps.push(AutoConfigureAppItem {
                    exe_name: stk.exe_name.to_string(),
                    normalized_name: stk_norm.clone(),
                    display_name: stk.display_name.to_string(),
                    role: stk.role.to_string(),
                    category: stk.category,
                    force_kill: stk.force_kill,
                    relaunch_on_exit: default_relaunch_for(stk.exe_name),
                    reason_fr: stk.reason_fr.to_string(),
                    reason_en: reason_en_for_category(stk.category, stk.role),
                    currently_running: true,
                    ram_mb: app.ram_mb,
                    vram_mb: app.vram_mb,
                    already_armed: is_rule_already_armed(config, &stk_norm),
                    recommended: true,
                });
            }
        }
    }

    // 2. Règles préventives sûres restantes de SAFE_TO_KILL_PROCESSES.
    for stk in safety::SAFE_TO_KILL_PROCESSES {
        if !is_app_eligible_for_auto_config(stk.exe_name, config) {
            continue;
        }
        let stk_norm = safety::normalize_process_name(stk.exe_name);
        if seen_apps.insert(stk_norm.clone()) {
            apps.push(AutoConfigureAppItem {
                exe_name: stk.exe_name.to_string(),
                normalized_name: stk_norm.clone(),
                display_name: stk.display_name.to_string(),
                role: stk.role.to_string(),
                category: stk.category,
                force_kill: stk.force_kill,
                relaunch_on_exit: default_relaunch_for(stk.exe_name),
                reason_fr: stk.reason_fr.to_string(),
                reason_en: reason_en_for_category(stk.category, stk.role),
                currently_running: false,
                ram_mb: 0,
                vram_mb: 0,
                already_armed: is_rule_already_armed(config, &stk_norm),
                recommended: true,
            });
        }
    }

    // Tri : en cours d'exécution d'abord par RAM+VRAM décroissant, puis préventives par nom.
    apps.sort_by(|a, b| {
        b.currently_running
            .cmp(&a.currently_running)
            .then_with(|| {
                if a.currently_running {
                    (b.ram_mb.saturating_add(b.vram_mb))
                        .cmp(&(a.ram_mb.saturating_add(a.vram_mb)))
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });

    // 3. Services Windows natifs sûrs.
    let mut services = Vec::new();
    for stk_svc in safety::SAFE_TO_KILL_SERVICES {
        if safety::is_service_denied(stk_svc.name) {
            continue;
        }
        let norm = safety::normalize_service_name(stk_svc.name);
        let currently_running = live_services
            .iter()
            .any(|ls| safety::normalize_service_name(&ls.name) == norm && ls.running);
        let recommended = if norm == "spooler" {
            false
        } else {
            DEFAULT_RECOMMENDED_SERVICES.contains(&norm.as_str())
                || (currently_running && LIVE_STK_RECOMMENDED_SERVICES.contains(&norm.as_str()))
        };
        services.push(AutoConfigureServiceItem {
            name: stk_svc.name.to_string(),
            display_name: stk_svc.display_name.to_string(),
            reason_fr: stk_svc.reason_fr.to_string(),
            currently_running,
            already_armed: is_service_already_armed(config, &norm),
            recommended,
        });
    }

    // 4. Ajouter les 5 grands noms rassurants s'ils ne sont pas déjà présents.
    for &(key, display, role) in KEY_PRESERVED_COMPANIONS {
        let already_covered = seen_companions.contains(key)
            || (key == "valoranttracker" && seen_companions.contains("valorant tracker"));
        if !already_covered && seen_companions.insert(key.to_string()) {
            preserved_companions.push(PreservedCompanion {
                name: key.to_string(),
                display_name: display.to_string(),
                role: role.to_string(),
                currently_running: false,
            });
        }
    }

    let estimated_ram_mb = apps
        .iter()
        .filter(|a| a.currently_running && a.recommended)
        .map(|a| a.ram_mb)
        .sum();
    let estimated_vram_mb = apps
        .iter()
        .filter(|a| a.currently_running && a.recommended)
        .map(|a| a.vram_mb)
        .sum();
    let running_detected_count = apps.iter().filter(|a| a.currently_running).count();

    AutoConfigurePlan {
        apps,
        services,
        preserved_companions,
        estimated_ram_mb,
        estimated_vram_mb,
        running_detected_count,
    }
}

/// Applique la sélection de configuration automatique avec double garde de sécurité backend.
/// Ne supprime jamais `whitelist_processes`, `game_whitelists`, `game_profiles`, ni `relaunch_exclusions`.
pub fn apply_plan(cfg: &mut Config, req: &AutoConfigureRequest) -> AutoConfigureSummary {
    let mut apps_added = 0usize;
    let mut apps_reenabled = 0usize;
    let mut services_enabled = 0usize;
    let mut companions_preserved = 0usize;

    for raw_name in &req.selected_apps {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            continue;
        }
        if safety::is_in_game_companion_app(trimmed) {
            companions_preserved += 1;
            continue;
        }
        if safety::is_process_denied(trimmed)
            || safety::is_self_process(trimmed)
            || safety::is_windows_service_backed_process(trimmed)
            || safety::is_watched_process(trimmed, &cfg.watch_processes)
            || safety::is_whitelisted_process(trimmed, &cfg.whitelist_processes)
        {
            continue;
        }

        let norm = safety::normalize_process_name(trimmed);
        let stk_opt = safety::safe_to_kill_process_info(trimmed);
        if let Some(existing) = cfg
            .kill_processes
            .iter_mut()
            .find(|r| safety::normalize_process_name(&r.name) == norm)
        {
            if !existing.enabled {
                existing.enabled = true;
                apps_reenabled += 1;
            }
        } else {
            let (exe_name, category, force_kill, note) = if let Some(stk) = stk_opt {
                (
                    stk.exe_name.to_string(),
                    stk.category,
                    stk.force_kill,
                    format!("Auto-config (Opti) : {}", stk.reason_fr),
                )
            } else {
                (
                    trimmed.to_string(),
                    ResourceCategory::Ram,
                    false,
                    "Auto-config (Opti)".to_string(),
                )
            };
            let relaunch_on_exit = default_relaunch_for(&exe_name);
            cfg.kill_processes.push(ProcessRule {
                name: exe_name,
                category,
                enabled: true,
                force_kill,
                relaunch_on_exit,
                note,
            });
            apps_added += 1;
        }
    }

    for raw_svc in &req.selected_services {
        let trimmed = raw_svc.trim();
        if trimmed.is_empty() || safety::is_service_denied(trimmed) {
            continue;
        }
        let stk_svc = safety::safe_to_kill_service_info(trimmed);
        if stk_svc.is_none() && !optimizer::is_windows_service_by_name(trimmed) {
            continue;
        }
        let norm = safety::normalize_service_name(trimmed);
        if let Some(existing) = cfg
            .stop_services
            .iter_mut()
            .find(|s| safety::normalize_service_name(&s.name) == norm)
        {
            if !existing.enabled {
                existing.enabled = true;
                services_enabled += 1;
            }
        } else {
            let note = stk_svc
                .map(|s| format!("Auto-config (Opti) : {}", s.reason_fr))
                .unwrap_or_else(|| "Auto-config (Opti)".to_string());
            cfg.stop_services.push(ServiceRule {
                name: stk_svc.map(|s| s.name).unwrap_or(trimmed).to_string(),
                enabled: true,
                note,
            });
            services_enabled += 1;
        }
    }

    if req.apply_recommended_settings {
        cfg.auto_optimize_on_game_start = true;
        cfg.relaunch_all_closed_apps = true;
        cfg.manage_power_plan = true;
        cfg.minimize_to_tray_on_game_mode = true;
        cfg.memory_cleaner.clean_on_game_start = true;
        cfg.memory_cleaner.clean_while_gaming = true;
        cfg.memory_cleaner.protect_games_and_whitelist = true;
    }

    AutoConfigureSummary {
        apps_added,
        apps_reenabled,
        services_enabled,
        companions_preserved,
        settings_tuned: req.apply_recommended_settings,
    }
}

fn app_matches_preset(preset: OptiPreset, item: &AutoConfigureAppItem) -> bool {
    match preset {
        OptiPreset::Soft => {
            item.recommended && !SOFT_EXCLUDED_APPS.contains(&item.normalized_name.as_str())
        }
        OptiPreset::Balanced => item.recommended,
        OptiPreset::Competitive => true,
    }
}

fn service_matches_preset(preset: OptiPreset, svc: &AutoConfigureServiceItem) -> bool {
    let norm = safety::normalize_service_name(&svc.name);
    match preset {
        OptiPreset::Soft => DEFAULT_RECOMMENDED_SERVICES.contains(&norm.as_str()),
        OptiPreset::Balanced => svc.recommended,
        OptiPreset::Competitive => norm != "spooler",
    }
}

/// Construit une requête prête à appliquer pour un profil Opti (`Soft`, `Balanced`, `Competitive`).
pub fn request_for_preset(preset: OptiPreset, plan: &AutoConfigurePlan) -> AutoConfigureRequest {
    let selected_apps = plan
        .apps
        .iter()
        .filter(|a| app_matches_preset(preset, a))
        .map(|a| a.exe_name.clone())
        .collect();
    let selected_services = plan
        .services
        .iter()
        .filter(|s| service_matches_preset(preset, s))
        .map(|s| s.name.clone())
        .collect();
    AutoConfigureRequest {
        selected_apps,
        selected_services,
        apply_recommended_settings: true,
    }
}

/// Calcule `(nb_apps, nb_services, ram_est_mo, vram_est_mo)` pour prévisualiser un profil Opti.
pub fn preset_preview_counts(preset: OptiPreset, plan: &AutoConfigurePlan) -> (usize, usize, u64, u64) {
    let mut apps_count = 0usize;
    let mut est_ram = 0u64;
    let mut est_vram = 0u64;
    for a in &plan.apps {
        if app_matches_preset(preset, a) {
            apps_count += 1;
            if a.currently_running {
                est_ram = est_ram.saturating_add(a.ram_mb);
                est_vram = est_vram.saturating_add(a.vram_mb);
            }
        }
    }
    let services_count = plan
        .services
        .iter()
        .filter(|s| service_matches_preset(preset, s))
        .count();
    (apps_count, services_count, est_ram, est_vram)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::AppStopStatus;
    use crate::config::GameWhitelist;

    fn mock_app(name: &str, ram_mb: u64, vram_mb: u64) -> AnalyzedApp {
        AnalyzedApp {
            name: name.to_string(),
            normalized_name: safety::normalize_process_name(name),
            display_name: name.to_string(),
            app_role: "App".to_string(),
            window_title: None,
            instance_count: 1,
            ram_mb,
            cpu_percent: 1.0,
            gpu_percent: 0.5,
            vram_mb,
            has_visible_window: true,
            is_windows_internal: false,
            running: true,
            safe_to_kill: true,
            suggested_category: ResourceCategory::Ram,
            status: AppStopStatus::StoppableCandidate,
            stoppable: true,
            impact_score: ram_mb as f64,
        }
    }

    fn mock_svc(name: &str, running: bool) -> LiveWindowsService {
        LiveWindowsService {
            name: name.to_string(),
            display_name: name.to_string(),
            running,
            is_windows_service: true,
            binary_exe_name: None,
        }
    }

    #[test]
    fn build_plan_detects_live_apps_sums_ram_vram_and_protects_companions() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("OneDrive.exe".to_string());

        let running = vec![
            mock_app("brave.exe", 900, 180),
            mock_app("chrome.exe", 1200, 220),
            mock_app("Discord.exe", 450, 90),
            mock_app("Spotify.exe", 260, 20),
            mock_app("Blitz.exe", 310, 40),
            mock_app("Overwolf.exe", 380, 60),
            mock_app("Valorant Tracker.exe", 200, 15),
            mock_app("Medal.exe", 330, 80),
            mock_app("OneDrive.exe", 150, 0),
        ];
        let live_svcs = vec![mock_svc("DPS", true), mock_svc("Spooler", true)];

        let plan = build_plan(&cfg, &running, &live_svcs);

        // Live non-companion, non-whitelisted apps sorted first by RAM+VRAM desc
        assert_eq!(plan.apps[0].exe_name, "chrome.exe");
        assert!(plan.apps[0].currently_running);
        assert_eq!(plan.apps[1].exe_name, "brave.exe");
        assert!(plan.apps[1].currently_running);

        assert_eq!(plan.estimated_ram_mb, 2100);
        assert_eq!(plan.estimated_vram_mb, 400);
        assert_eq!(plan.running_detected_count, 2);

        // Whitelisted app must not appear
        assert!(!plan.apps.iter().any(|a| a.normalized_name == "onedrive"));

        // No companion must ever appear in selectable kill apps
        for forbidden in ["discord", "spotify", "blitz", "overwolf", "valoranttracker", "medal"] {
            assert!(
                !plan.apps.iter().any(|a| a.normalized_name == forbidden),
                "{forbidden} ne doit jamais apparaître dans apps"
            );
        }

        // Companions detected live are marked currently_running = true
        for expected in ["discord", "spotify", "blitz", "overwolf", "valorant tracker", "medal"] {
            assert!(
                plan.preserved_companions.iter().any(|c| {
                    safety::normalize_process_name(&c.name) == expected && c.currently_running
                }),
                "{expected} doit être marqué comme protégé et actif"
            );
        }

        // Services: DPS active & recommended, Spooler never recommended by default
        let dps = plan.services.iter().find(|s| s.name == "DPS").unwrap();
        assert!(dps.currently_running && dps.recommended);
        let spooler = plan.services.iter().find(|s| s.name == "Spooler").unwrap();
        assert!(spooler.currently_running && !spooler.recommended);
    }

    #[test]
    fn apply_plan_enforces_strict_double_guard_and_preserves_user_lists() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("brave.exe".to_string());
        cfg.game_whitelists.push(GameWhitelist {
            game: "cs2.exe".to_string(),
            processes: vec!["obs64.exe".to_string()],
        });
        cfg.relaunch_exclusions.push("notepad.exe".to_string());

        let req = AutoConfigureRequest {
            selected_apps: vec![
                // Companions injected explicitly -> MUST be ignored
                "Discord.exe".to_string(),
                "Blitz.exe".to_string(),
                "Spotify.exe".to_string(),
                "Overwolf.exe".to_string(),
                "Valorant Tracker.exe".to_string(),
                "Medal.exe".to_string(),
                // Denied / self / service-backed / whitelisted -> MUST be ignored
                "explorer.exe".to_string(),
                "DFWOptimizer.exe".to_string(),
                "SearchIndexer.exe".to_string(),
                "brave.exe".to_string(),
                // Valid apps -> MUST be armed
                "chrome.exe".to_string(),
                "RustDesk.exe".to_string(),
                "Widgets.exe".to_string(),
            ],
            selected_services: vec![
                "WinDefend".to_string(),
                "UsoSvc".to_string(),
                "Spooler".to_string(),
            ],
            apply_recommended_settings: true,
        };

        let summary = apply_plan(&mut cfg, &req);
        assert_eq!(summary.companions_preserved, 6);
        assert_eq!(summary.apps_added, 1); // RustDesk.exe
        assert_eq!(summary.apps_reenabled, 1); // chrome.exe (Widgets already enabled)
        assert_eq!(summary.services_enabled, 2); // UsoSvc + Spooler
        assert!(summary.settings_tuned);

        // Double guard checks
        for protected in ["discord", "blitz", "spotify", "overwolf", "valoranttracker", "medal", "brave"] {
            assert!(
                !cfg.kill_processes
                    .iter()
                    .any(|r| safety::normalize_process_name(&r.name) == protected && r.enabled),
                "{protected} ne doit jamais être armée"
            );
        }
        assert!(cfg.kill_processes.iter().any(|r| r.name == "chrome.exe" && r.enabled));
        assert!(cfg.kill_processes.iter().any(|r| r.name == "RustDesk.exe" && r.enabled && r.relaunch_on_exit));
        assert!(cfg.stop_services.iter().any(|s| s.name == "UsoSvc" && s.enabled));
        assert!(!cfg.stop_services.iter().any(|s| s.name == "WinDefend"));

        // Recommended settings applied
        assert!(cfg.auto_optimize_on_game_start);
        assert!(cfg.relaunch_all_closed_apps);
        assert!(cfg.manage_power_plan);
        assert!(cfg.minimize_to_tray_on_game_mode);
        assert!(cfg.memory_cleaner.clean_on_game_start);
        assert!(cfg.memory_cleaner.clean_while_gaming);
        assert!(cfg.memory_cleaner.protect_games_and_whitelist);

        // User lists untouched
        assert_eq!(cfg.whitelist_processes, vec!["brave.exe".to_string()]);
        assert_eq!(cfg.game_whitelists.len(), 1);
        assert_eq!(cfg.relaunch_exclusions, vec!["notepad.exe".to_string()]);

        // Idempotence: applying again changes nothing
        let second = apply_plan(&mut cfg, &req);
        assert_eq!(second.apps_added, 0);
        assert_eq!(second.apps_reenabled, 0);
        assert_eq!(second.services_enabled, 0);
    }

    #[test]
    fn build_plan_always_includes_five_reassuring_companions() {
        let cfg = Config::default();
        let plan = build_plan(&cfg, &[], &[]);
        for expected in ["Discord", "Spotify", "Blitz.gg", "Overwolf", "Valorant Tracker"] {
            assert!(
                plan.preserved_companions
                    .iter()
                    .any(|c| c.display_name == expected),
                "Compagnon repère manquant : {expected}"
            );
        }
        assert_eq!(plan.preserved_companions.len(), 5);
    }

    #[test]
    fn opti_presets_respect_scope_and_companion_guards() {
        let cfg = Config::default();
        let running = vec![
            mock_app("chrome.exe", 1100, 200),
            mock_app("brave.exe", 800, 140),
            mock_app("Widgets.exe", 150, 40),
            mock_app("Discord.exe", 420, 80),
            mock_app("Spotify.exe", 220, 15),
        ];
        let live_svcs = vec![mock_svc("DPS", true), mock_svc("Spooler", true)];
        let plan = build_plan(&cfg, &running, &live_svcs);

        let soft_req = request_for_preset(OptiPreset::Soft, &plan);
        let soft_norms: HashSet<String> = soft_req
            .selected_apps
            .iter()
            .map(|n| safety::normalize_process_name(n))
            .collect();
        assert!(!soft_norms.contains("chrome"));
        assert!(!soft_norms.contains("brave"));
        assert!(!soft_norms.contains("discord"));
        assert!(!soft_norms.contains("spotify"));
        assert!(soft_norms.contains("widgets"));
        assert!(soft_req.selected_services.iter().all(|s| {
            let n = safety::normalize_service_name(s);
            DEFAULT_RECOMMENDED_SERVICES.contains(&n.as_str())
        }));

        let bal_req = request_for_preset(OptiPreset::Balanced, &plan);
        let bal_norms: HashSet<String> = bal_req
            .selected_apps
            .iter()
            .map(|n| safety::normalize_process_name(n))
            .collect();
        assert!(bal_norms.contains("chrome"));
        assert!(bal_norms.contains("brave"));
        assert!(!bal_norms.contains("discord"));
        assert!(bal_req.selected_services.iter().any(|s| s == "DPS"));
        assert!(!bal_req.selected_services.iter().any(|s| s == "Spooler"));

        let comp_req = request_for_preset(OptiPreset::Competitive, &plan);
        assert!(!comp_req.selected_services.iter().any(|s| s == "Spooler"));
        assert!(!comp_req.selected_apps.iter().any(|n| safety::is_in_game_companion_app(n)));

        let (soft_a, _, soft_ram, _) = preset_preview_counts(OptiPreset::Soft, &plan);
        let (bal_a, _, bal_ram, _) = preset_preview_counts(OptiPreset::Balanced, &plan);
        assert!(soft_a < bal_a);
        assert_eq!(soft_ram, 150);
        assert_eq!(bal_ram, 2050);
    }
}
