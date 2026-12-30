//! Modèle de présentation pure-Rust partagé par l'interface native `iced`.
//!
//! Centralise les listes dérivées (`protectable_apps`, règles kill/service, jeux détectés),
//! les filtres/tris, les formatages français et la détection anti-launcher.

use crate::analyzer::{AnalyzedApp, AppStopStatus};
use crate::config::ResourceCategory;
use crate::detect;
use crate::gui::controller::UiSnapshot;
use crate::optimizer;
use crate::safety;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Dashboard,
    Games,
    Apps,
    Cleaning,
    System,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsSubTab {
    Analyze,
    Kill,
    Whitelist,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CleanSubTab {
    Ram,
    Disk,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SystemSubTab {
    Services,
    Network,
    GamerCheck,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalyzerFilter {
    NonEssential,
    Armed,
    NotArmed,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillListFilter {
    All,
    Armed,
    ExcludedRelaunch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceFilter {
    Recommended,
    Enabled,
    All,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnalyzerSort {
    Impact,
    Ram,
    Cpu,
    Gpu,
    Name,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WlAppFilter {
    All,
    Protected,
    Kill,
    Running,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFilter {
    All,
    Selected,
    Results,
    Windows,
    Browsers,
    Apps,
}

/// Application candidate affichée dans « Whitelist par jeu »
/// (inclut Overwolf, OverwolfBrowser, Blitz, Medal, RTSS, MSI Afterburner, etc., sans plafond à 12).
#[derive(Debug, Clone)]
pub struct ProtectableApp {
    pub name: String,
    pub normalized_name: String,
    pub display_name: String,
    pub role: String,
    pub running: bool,
    pub ram_mb: u64,
    pub in_kill_list: bool,
    pub kill_enabled: bool,
    pub globally_whitelisted: bool,
}

#[derive(Debug, Clone)]
pub struct KillRuleMeta {
    pub idx: usize,
    pub name: String,
    pub normalized_name: String,
    pub display_name: String,
    pub app_role: String,
    pub category: ResourceCategory,
    pub enabled: bool,
    pub force_kill: bool,
    pub will_relaunch: bool,
    pub relaunch_excluded: bool,
    pub non_relaunchable: bool,
    pub denied: bool,
    pub denied_reason: Option<&'static str>,
    pub whitelisted: bool,
    pub note: String,
    pub running: bool,
    pub ram_mb: u64,
    pub vram_mb: u64,
    pub safe_to_kill: bool,
    pub stk_reason: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct ServiceRuleMeta {
    pub configured_idx: Option<usize>,
    pub name: String,
    pub display_name: String,
    pub enabled: bool,
    pub running: bool,
    pub safe_to_kill: bool,
    pub stk_reason: Option<&'static str>,
    pub denied: bool,
    pub denied_reason: Option<&'static str>,
    pub note: String,
}

#[derive(Debug, Clone)]
pub struct GameEntry {
    pub name: String,
    pub norm: String,
    pub label: String,
    pub source: &'static str,
    pub icon_source: Option<String>,
    pub exe_path: Option<String>,
}

const AVATAR_PALETTE: [[u8; 3]; 10] = [
    [37, 99, 235],
    [8, 145, 178],
    [5, 150, 105],
    [217, 119, 6],
    [220, 38, 38],
    [79, 70, 229],
    [13, 148, 136],
    [234, 88, 12],
    [2, 132, 199],
    [71, 85, 105],
];

/// Tronque proprement une chaîne avec `…` en respectant les frontières Unicode.
pub fn truncate_ellipsis(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = trimmed.chars().take(keep).collect();
    out.push('…');
    out
}

pub fn prettify_exe(raw: &str) -> String {
    let trimmed = raw.trim();
    let stem = trimmed
        .strip_suffix(".exe")
        .or_else(|| trimmed.strip_suffix(".EXE"))
        .unwrap_or(trimmed);
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => trimmed.to_string(),
    }
}

pub fn pretty_game_name(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(stem) = s.strip_suffix(".exe").or_else(|| s.strip_suffix(".EXE")) {
        s = stem;
    }
    for suffix in ["-Win64-Shipping", "-win64-shipping", "_x64", ".x64"] {
        if let Some(stripped) = s.strip_suffix(suffix) {
            s = stripped;
            break;
        }
    }
    if s.is_empty() {
        raw.trim().to_string()
    } else {
        s.to_string()
    }
}

pub fn avatar_letter(name: &str, label: &str) -> String {
    let src = if !label.trim().is_empty() {
        label.trim()
    } else {
        name.trim()
    };
    src.chars()
        .find(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase().to_string())
        .unwrap_or_else(|| "?".to_string())
}

pub fn avatar_color_rgb(name: &str) -> [u8; 3] {
    let norm = safety::normalize_process_name(name);
    let mut h: u32 = 2_166_136_261;
    for b in norm.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(16_777_619);
    }
    AVATAR_PALETTE[(h as usize) % AVATAR_PALETTE.len()]
}

pub fn format_bytes(bytes: u64, lang: crate::i18n::Lang) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    let (ub, uk, um, ug) = match lang {
        crate::i18n::Lang::Fr => ("o", "Ko", "Mo", "Go"),
        crate::i18n::Lang::En => ("B", "KB", "MB", "GB"),
    };
    if bytes < 1024 {
        format!("{bytes} {ub}")
    } else if b < MIB {
        format!("{:.1} {uk}", b / KIB)
    } else if b < GIB {
        format!("{:.1} {um}", b / MIB)
    } else {
        format!("{:.2} {ug}", b / GIB)
    }
}

pub fn format_bytes_fr(bytes: u64) -> String {
    format_bytes(bytes, crate::i18n::Lang::Fr)
}

pub fn format_mb(mb: u64, lang: crate::i18n::Lang) -> String {
    let (um, ug) = match lang {
        crate::i18n::Lang::Fr => ("Mo", "Go"),
        crate::i18n::Lang::En => ("MB", "GB"),
    };
    if mb >= 1024 {
        format!("{:.1} {ug}", mb as f64 / 1024.0)
    } else {
        format!("{mb} {um}")
    }
}

pub fn format_mb_fr(mb: u64) -> String {
    format_mb(mb, crate::i18n::Lang::Fr)
}

pub fn format_rate(bps: u64, lang: crate::i18n::Lang) -> String {
    let (uk, um, ug) = match lang {
        crate::i18n::Lang::Fr => ("Ko/s", "Mo/s", "Go/s"),
        crate::i18n::Lang::En => ("KB/s", "MB/s", "GB/s"),
    };
    if bps == 0 {
        format!("0 {uk}")
    } else if bps < 1024 * 1024 {
        format!("{} {uk}", (bps / 1024).max(1))
    } else if bps < 1024 * 1024 * 1024 {
        format!("{:.1} {um}", bps as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} {ug}", bps as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}

pub fn format_rate_fr(bps: u64) -> String {
    format_rate(bps, crate::i18n::Lang::Fr)
}

pub fn format_duration(secs: u64, lang: crate::i18n::Lang) -> String {
    if secs < 60 {
        format!("{secs} s")
    } else if secs < 3600 {
        format!("{} min", (secs + 30) / 60)
    } else {
        let h = secs / 3600;
        let m = (secs % 3600) / 60;
        match lang {
            crate::i18n::Lang::Fr => format!("{h} h {m:02}"),
            crate::i18n::Lang::En => format!("{h}h {m:02}m"),
        }
    }
}

pub fn format_duration_fr(secs: u64) -> String {
    format_duration(secs, crate::i18n::Lang::Fr)
}

pub fn is_blocked_launcher_input(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return true;
    }
    if detect::is_game_launcher_or_non_game(trimmed) {
        return true;
    }
    let norm = safety::normalize_process_name(trimmed);
    matches!(
        norm.as_str(),
        "overwolf" | "overwolfbrowser" | "wallpaper64" | "wallpaper32"
    )
}

pub fn build_game_list(snap: &UiSnapshot, draft_games: &[String]) -> Vec<GameEntry> {
    let mut seen: HashMap<String, usize> = HashMap::new();
    let mut list: Vec<GameEntry> = Vec::new();
    let mut upsert_game = |raw: &str,
                           label_opt: Option<&str>,
                           source: &'static str,
                           icon_source: Option<&str>,
                           exe_path: Option<&str>| {
        let trimmed = raw.trim();
        let norm = safety::normalize_process_name(trimmed);
        if norm.is_empty() {
            return;
        }
        if let Some(&idx) = seen.get(&norm) {
            let entry = &mut list[idx];
            if entry.icon_source.is_none() && icon_source.is_some() {
                entry.icon_source = icon_source.map(ToString::to_string);
            }
            if entry.exe_path.is_none() && exe_path.is_some() {
                entry.exe_path = exe_path.map(ToString::to_string);
            }
            if entry.source == "Manuel" && source != "Manuel" {
                entry.source = source;
            }
            if let Some(lbl) = label_opt {
                if !lbl.trim().is_empty() {
                    entry.label = lbl.trim().to_string();
                }
            }
            return;
        }
        let idx = list.len();
        seen.insert(norm.clone(), idx);
        list.push(GameEntry {
            name: trimmed.to_string(),
            norm,
            label: label_opt
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| pretty_game_name(trimmed)),
            source,
            icon_source: icon_source.map(ToString::to_string),
            exe_path: exe_path.map(ToString::to_string),
        });
    };

    for g in snap.installed_games.iter() {
        if !detect::is_game_launcher_or_non_game(&g.exe_name) {
            upsert_game(
                &g.exe_name,
                Some(&g.name),
                g.source,
                g.icon_source.as_deref(),
                g.exe_path.as_deref(),
            );
        }
    }
    if let Some(ref det) = snap.detected_game_process {
        if !detect::is_game_launcher_or_non_game(det) {
            upsert_game(det, None, "Détecté", None, None);
        }
    }
    for g in &snap.config.detected_games {
        if !detect::is_game_launcher_or_non_game(g) {
            upsert_game(g, None, "Détecté", None, None);
        }
    }
    for gw in &snap.config.game_whitelists {
        if !detect::is_game_launcher_or_non_game(&gw.game) {
            upsert_game(&gw.game, None, "Config", None, None);
        }
    }
    for gp in &snap.config.game_profiles {
        if !detect::is_game_launcher_or_non_game(&gp.game) {
            upsert_game(&gp.game, None, "Config", None, None);
        }
    }
    for dg in draft_games {
        upsert_game(dg, None, "Manuel", None, None);
    }
    list.sort_by(|a, b| {
        a.label
            .to_ascii_lowercase()
            .cmp(&b.label.to_ascii_lowercase())
    });
    list
}

/// Ensemble normalisé des exécutables appartenant à des services Windows natifs
/// (exclus de `Applications` pour éviter tout doublon avec `Système → Services`).
pub fn windows_service_exe_set(snap: &UiSnapshot) -> HashSet<String> {
    let mut set: HashSet<String> = safety::WINDOWS_SERVICE_BACKED_PROCESSES
        .iter()
        .map(|s| s.to_string())
        .collect();
    for svc in snap.live_services.iter() {
        if !svc.is_windows_service {
            continue;
        }
        if let Some(ref exe) = svc.binary_exe_name {
            let norm = safety::normalize_process_name(exe);
            if !norm.is_empty() && !matches!(norm.as_str(), "svchost" | "dllhost" | "lsass") {
                set.insert(norm);
            }
        }
    }
    set
}

/// Construit la liste complète, dédupliquée et sans plafond à 12 des applications
/// pouvant être protégées dans « Whitelist par jeu ».
/// IMPORTANT : ne jamais filtrer avec `is_game_launcher_or_non_game` afin de préserver
/// les overlays et utilitaires (Overwolf, Medal, Blitz, etc.).
pub fn build_protectable_apps(snap: &UiSnapshot) -> Vec<ProtectableApp> {
    let mut map: BTreeMap<String, ProtectableApp> = BTreeMap::new();
    let win_svc_exes = windows_service_exe_set(snap);
    let global_wl: HashSet<String> = snap
        .config
        .whitelist_processes
        .iter()
        .map(|s| safety::normalize_process_name(s))
        .filter(|s| !s.is_empty())
        .collect();
    let known_norms: HashSet<String> = snap
        .config
        .kill_processes
        .iter()
        .filter(|r| !safety::is_process_denied(&r.name))
        .map(|r| safety::normalize_process_name(&r.name))
        .chain(
            snap.config
                .game_whitelists
                .iter()
                .flat_map(|gw| gw.processes.iter())
                .map(|p| safety::normalize_process_name(p)),
        )
        .chain(
            snap.config
                .observed_game_apps
                .iter()
                .flat_map(|obs| obs.processes.iter())
                .map(|p| safety::normalize_process_name(p)),
        )
        .filter(|s| !s.is_empty())
        .collect();

    let mut upsert = |raw_name: &str,
                      pre_norm: Option<&str>,
                      display: Option<&str>,
                      role: Option<&str>,
                      running: bool,
                      ram_mb: u64,
                      in_kill: bool,
                      kill_on: bool| {
        let trimmed = raw_name.trim();
        let norm_owned;
        let norm: &str = match pre_norm {
            Some(n) => n,
            None => {
                norm_owned = safety::normalize_process_name(trimmed);
                &norm_owned
            }
        };
        if norm.is_empty()
            || safety::is_self_process(trimmed)
            || safety::is_process_denied(trimmed)
            || win_svc_exes.contains(norm)
            || safety::is_windows_internal_process(trimmed)
            || detect::is_known_game_process(trimmed)
        {
            return;
        }
        let (friendly_name, friendly_role) = match safety::friendly_app_info(trimmed) {
            Some((n, r)) => (Some(n), Some(r)),
            None => (None, None),
        };
        let entry = map.entry(norm.to_string()).or_insert_with(|| ProtectableApp {
            name: trimmed.to_string(),
            normalized_name: norm.to_string(),
            display_name: friendly_name
                .or(display)
                .map(|s| s.to_string())
                .unwrap_or_else(|| prettify_exe(trimmed)),
            role: friendly_role
                .or(role)
                .map(|s| s.to_string())
                .unwrap_or_else(|| "Application".to_string()),
            running: false,
            ram_mb: 0,
            in_kill_list: false,
            kill_enabled: false,
            globally_whitelisted: global_wl.contains(norm),
        });
        if running {
            entry.running = true;
            entry.ram_mb = entry.ram_mb.max(ram_mb);
            if let Some(d) = display {
                if !d.trim().is_empty() && friendly_name.is_none() {
                    entry.display_name = d.to_string();
                }
            }
            if let Some(r) = role {
                if !r.trim().is_empty() && friendly_role.is_none() {
                    entry.role = r.to_string();
                }
            }
        }
        if in_kill {
            entry.in_kill_list = true;
            if kill_on {
                entry.kill_enabled = true;
            }
        }
    };

    for rule in &snap.config.kill_processes {
        if safety::is_process_denied(&rule.name) {
            continue;
        }
        upsert(&rule.name, None, None, None, false, 0, true, rule.enabled);
    }

    for gw in &snap.config.game_whitelists {
        for p in &gw.processes {
            upsert(p, None, None, None, false, 0, false, false);
        }
    }

    for obs in &snap.config.observed_game_apps {
        for p in &obs.processes {
            upsert(p, None, None, None, false, 0, false, false);
        }
    }

    for app in snap.analyzed_apps.iter() {
        if app.is_windows_internal || matches!(app.status, AppStopStatus::Protected(_)) {
            continue;
        }
        let norm = app.normalized_name.as_str();
        // Écarte les sous-processus techniques purs (WebView2, widgets OS, consoles)
        if matches!(
            norm,
            "msedgewebview2" | "webview2" | "widgets" | "widgetservice" | "conhost" | "dllhost"
        ) {
            continue;
        }
        let already_known = known_norms.contains(norm);
        let has_friendly = safety::friendly_app_info(&app.name).is_some();
        if !already_known && !has_friendly && !app.has_visible_window {
            continue;
        }
        upsert(
            &app.name,
            Some(norm),
            Some(&app.display_name),
            Some(&app.app_role),
            true,
            app.ram_mb,
            false,
            false,
        );
    }

    let mut list: Vec<ProtectableApp> = map.into_values().collect();
    list.sort_by(|a, b| {
        let rank = |x: &ProtectableApp| -> u8 {
            if x.kill_enabled && x.running {
                0
            } else if x.kill_enabled {
                1
            } else if x.running && x.in_kill_list {
                2
            } else if x.running && !x.role.eq_ignore_ascii_case("Processus fond") {
                3
            } else if x.in_kill_list {
                4
            } else if x.running {
                5
            } else {
                6
            }
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| b.ram_mb.cmp(&a.ram_mb))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });
    list
}

pub fn build_kill_rules_meta(snap: &UiSnapshot) -> Vec<KillRuleMeta> {
    let live_map: HashMap<&str, &AnalyzedApp> = snap
        .analyzed_apps
        .iter()
        .map(|a| (a.normalized_name.as_str(), a))
        .collect();
    let wl_set: HashSet<String> = snap
        .config
        .whitelist_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|s| !s.is_empty())
        .collect();
    let relaunch_excl_set: HashSet<String> = snap
        .config
        .relaunch_exclusions
        .iter()
        .map(|e| safety::normalize_process_name(e))
        .filter(|s| !s.is_empty())
        .collect();

    snap.config
        .kill_processes
        .iter()
        .enumerate()
        .filter(|(_, rule)| !safety::is_self_process(&rule.name))
        .map(|(idx, rule)| {
            let norm = safety::normalize_process_name(&rule.name);
            let denied_reason = safety::denylist_reason_process(&rule.name);
            let denied = denied_reason.is_some();
            let whitelisted = wl_set.contains(&norm);
            let non_relaunchable = safety::is_non_relaunchable_console_or_helper(&rule.name)
                || safety::is_os_auto_respawn_helper(&rule.name);
            let relaunch_excluded = relaunch_excl_set.contains(&norm);
            let will_relaunch = !non_relaunchable
                && !relaunch_excluded
                && (snap.config.relaunch_all_closed_apps || rule.relaunch_on_exit);
            let (display_name, app_role) = match safety::friendly_app_info(&rule.name) {
                Some((n, r)) => (n.to_string(), r.to_string()),
                None => (prettify_exe(&rule.name), "Application".to_string()),
            };
            let live = live_map.get(norm.as_str()).copied();
            let stk = safety::safe_to_kill_process_info(&rule.name);
            KillRuleMeta {
                idx,
                name: rule.name.clone(),
                normalized_name: norm,
                display_name,
                app_role,
                category: rule.category,
                enabled: rule.enabled,
                force_kill: rule.force_kill,
                will_relaunch,
                relaunch_excluded,
                non_relaunchable,
                denied,
                denied_reason,
                whitelisted,
                note: rule.note.clone(),
                running: live.is_some(),
                ram_mb: live.map(|a| a.ram_mb).unwrap_or(0),
                vram_mb: live.map(|a| a.vram_mb).unwrap_or(0),
                safe_to_kill: stk.is_some(),
                stk_reason: stk.map(|e| e.reason_fr),
            }
        })
        .collect()
}

/// Construit le catalogue complet et persistant de l'onglet « Analyse » :
/// - Tous les processus actuellement en cours (`snap.analyzed_apps`)
/// - Les processus déjà vus durant la session (`seen_apps`) même s'ils se sont arrêtés
/// - Toutes les règles `kill_processes` et `whitelist_processes` inactives
/// - Toute la préliste `SAFE_TO_KILL_PROCESSES` (`STK`) même non lancée actuellement
pub fn build_analyzer_catalog(
    snap: &UiSnapshot,
    seen_apps: &HashMap<String, AnalyzedApp>,
) -> Vec<AnalyzedApp> {
    let mut map: HashMap<String, AnalyzedApp> = HashMap::new();
    let win_svc_exes = windows_service_exe_set(snap);

    // 1. Live
    for app in snap.analyzed_apps.iter() {
        if win_svc_exes.contains(&app.normalized_name) || safety::is_self_process(&app.name) {
            continue;
        }
        let mut cloned = app.clone();
        cloned.running = true;
        cloned.safe_to_kill = safety::is_safe_to_kill_process(&cloned.name);
        map.insert(cloned.normalized_name.clone(), cloned);
    }

    // 2. Déjà observés dans la session mais plus en cours
    for (norm, prev) in seen_apps {
        if win_svc_exes.contains(norm)
            || safety::is_self_process(&prev.name)
            || map.contains_key(norm)
        {
            continue;
        }
        let mut inactive = prev.clone();
        inactive.running = false;
        inactive.instance_count = 0;
        inactive.ram_mb = 0;
        inactive.cpu_percent = 0.0;
        inactive.gpu_percent = 0.0;
        inactive.vram_mb = 0;
        inactive.impact_score = 0.0;
        inactive.has_visible_window = false;
        inactive.safe_to_kill = safety::is_safe_to_kill_process(&inactive.name);
        map.insert(norm.clone(), inactive);
    }

    // 3. Règles kill_processes absentes du live
    for rule in &snap.config.kill_processes {
        let norm = safety::normalize_process_name(&rule.name);
        if norm.is_empty()
            || safety::is_self_process(&rule.name)
            || win_svc_exes.contains(&norm)
            || map.contains_key(&norm)
        {
            continue;
        }
        let (display_name, app_role) = match safety::friendly_app_info(&rule.name) {
            Some((n, r)) => (n.to_string(), r.to_string()),
            None => (prettify_exe(&rule.name), "Application".to_string()),
        };
        let is_stk = safety::is_safe_to_kill_process(&rule.name);
        map.insert(
            norm.clone(),
            AnalyzedApp {
                name: rule.name.clone(),
                normalized_name: norm,
                display_name,
                app_role,
                window_title: None,
                instance_count: 0,
                ram_mb: 0,
                cpu_percent: 0.0,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: false,
                is_windows_internal: safety::is_windows_internal_process(&rule.name),
                running: false,
                safe_to_kill: is_stk,
                suggested_category: rule.category,
                status: AppStopStatus::KillDisabled,
                stoppable: true,
                impact_score: 0.0,
            },
        );
    }

    // 4. Entrées whitelist globale absentes du live
    for name in &snap.config.whitelist_processes {
        let norm = safety::normalize_process_name(name);
        if norm.is_empty()
            || safety::is_self_process(name)
            || win_svc_exes.contains(&norm)
            || map.contains_key(&norm)
        {
            continue;
        }
        let (display_name, app_role) = match safety::friendly_app_info(name) {
            Some((n, r)) => (n.to_string(), r.to_string()),
            None => (prettify_exe(name), "Application".to_string()),
        };
        map.insert(
            norm.clone(),
            AnalyzedApp {
                name: name.clone(),
                normalized_name: norm,
                display_name,
                app_role,
                window_title: None,
                instance_count: 0,
                ram_mb: 0,
                cpu_percent: 0.0,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: false,
                is_windows_internal: safety::is_windows_internal_process(name),
                running: false,
                safe_to_kill: safety::is_safe_to_kill_process(name),
                suggested_category: ResourceCategory::Ram,
                status: AppStopStatus::Whitelisted,
                stoppable: false,
                impact_score: 0.0,
            },
        );
    }

    // 5. Préliste STK complète même si non lancée actuellement
    for entry in safety::SAFE_TO_KILL_PROCESSES {
        if map.contains_key(entry.name) {
            continue;
        }
        map.insert(
            entry.name.to_string(),
            AnalyzedApp {
                name: entry.exe_name.to_string(),
                normalized_name: entry.name.to_string(),
                display_name: entry.display_name.to_string(),
                app_role: entry.role.to_string(),
                window_title: None,
                instance_count: 0,
                ram_mb: 0,
                cpu_percent: 0.0,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: false,
                is_windows_internal: safety::is_windows_internal_process(entry.exe_name),
                running: false,
                safe_to_kill: true,
                suggested_category: entry.category,
                status: AppStopStatus::StoppableCandidate,
                stoppable: true,
                impact_score: 0.0,
            },
        );
    }

    // Reclassification en direct selon config courante (Kill / Whitelist / Denylist)
    let watch_set: HashSet<String> = snap
        .config
        .watch_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|s| !s.is_empty())
        .collect();
    let wl_set: HashSet<String> = snap
        .config
        .whitelist_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|s| !s.is_empty())
        .collect();
    let mut kill_map: HashMap<String, &crate::config::ProcessRule> =
        HashMap::with_capacity(snap.config.kill_processes.len());
    for rule in &snap.config.kill_processes {
        let k = safety::normalize_process_name(&rule.name);
        if !k.is_empty() {
            kill_map.entry(k).or_insert(rule);
        }
    }

    let mut out: Vec<AnalyzedApp> = map
        .into_values()
        .map(|mut a| {
            let norm = a.normalized_name.as_str();
            if norm == "idle" {
                a.status = AppStopStatus::Protected("processus système inactif");
            } else if let Some(reason) = safety::denylist_reason_process(&a.name) {
                a.status = AppStopStatus::Protected(reason);
            } else if watch_set.contains(norm) {
                a.status = AppStopStatus::Protected("jeu surveillé (watch_processes)");
            } else if wl_set.contains(norm) {
                a.status = AppStopStatus::Whitelisted;
            } else if let Some(rule) = kill_map.get(norm) {
                a.status = if rule.enabled {
                    AppStopStatus::KillEnabled
                } else {
                    AppStopStatus::KillDisabled
                };
            } else if a.safe_to_kill {
                a.status = AppStopStatus::StoppableCandidate;
            }
            a.stoppable = matches!(
                a.status,
                AppStopStatus::KillEnabled
                    | AppStopStatus::KillDisabled
                    | AppStopStatus::StoppableCandidate
            );
            a
        })
        .collect();

    out.sort_by(|a, b| {
        b.running
            .cmp(&a.running)
            .then_with(|| {
                b.impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.safe_to_kill.cmp(&a.safe_to_kill))
            .then_with(|| {
                a.display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase())
            })
    });
    out
}

pub fn build_service_rules_meta(snap: &UiSnapshot) -> Vec<ServiceRuleMeta> {
    let mut map: BTreeMap<String, ServiceRuleMeta> = BTreeMap::new();
    let mut live_normalized: Vec<(String, &optimizer::LiveWindowsService)> =
        Vec::with_capacity(snap.live_services.len());
    let mut live_map: HashMap<&str, &optimizer::LiveWindowsService> =
        HashMap::with_capacity(snap.live_services.len());
    for svc in snap.live_services.iter() {
        let norm = safety::normalize_service_name(&svc.name);
        if !norm.is_empty() {
            live_normalized.push((norm, svc));
        }
    }
    for (norm, svc) in &live_normalized {
        live_map.entry(norm.as_str()).or_insert(*svc);
    }

    // 1. Services Windows configurés dans config.stop_services (exclut les services tiers)
    for (idx, rule) in snap.config.stop_services.iter().enumerate() {
        let norm = safety::normalize_service_name(&rule.name);
        if norm.is_empty() {
            continue;
        }
        let live_match = live_map.get(norm.as_str()).copied();
        let is_win = match live_match {
            Some(svc) => svc.is_windows_service,
            None => {
                safety::is_safe_to_kill_service(&rule.name)
                    || optimizer::is_windows_service_by_name(&rule.name)
            }
        };
        if !is_win {
            continue;
        }
        let stk = safety::safe_to_kill_service_info(&rule.name);
        let denied_reason = safety::denylist_reason_service(&rule.name);
        map.insert(
            norm,
            ServiceRuleMeta {
                configured_idx: Some(idx),
                name: rule.name.clone(),
                display_name: stk
                    .map(|s| s.display_name.to_string())
                    .unwrap_or_else(|| rule.name.clone()),
                enabled: rule.enabled,
                running: false,
                safe_to_kill: stk.is_some(),
                stk_reason: stk.map(|s| s.reason_fr),
                denied: denied_reason.is_some(),
                denied_reason,
                note: if !rule.note.is_empty() {
                    rule.note.clone()
                } else {
                    stk.map(|s| s.reason_fr.to_string()).unwrap_or_default()
                },
            },
        );
    }

    // 2. Services Windows live détectés via SCM (zéro service tiers)
    for (norm, svc) in live_normalized {
        if !svc.is_windows_service {
            continue;
        }
        let stk = safety::safe_to_kill_service_info(&svc.name);
        let denied_reason = safety::denylist_reason_service(&svc.name);
        map.entry(norm)
            .and_modify(|m| {
                m.running = svc.running;
                if !svc.display_name.trim().is_empty() && m.display_name == m.name {
                    m.display_name = svc.display_name.clone();
                }
            })
            .or_insert_with(|| ServiceRuleMeta {
                configured_idx: None,
                name: svc.name.clone(),
                display_name: if !svc.display_name.trim().is_empty() {
                    svc.display_name.clone()
                } else {
                    stk.map(|s| s.display_name.to_string())
                        .unwrap_or_else(|| svc.name.clone())
                },
                enabled: false,
                running: svc.running,
                safe_to_kill: stk.is_some(),
                stk_reason: stk.map(|s| s.reason_fr),
                denied: denied_reason.is_some(),
                denied_reason,
                note: stk.map(|s| s.reason_fr.to_string()).unwrap_or_default(),
            });
    }

    // 3. Préliste STK services même non présents/arrêtés
    for stk in safety::SAFE_TO_KILL_SERVICES {
        let norm = safety::normalize_service_name(stk.name);
        if map.contains_key(&norm) {
            continue;
        }
        map.insert(
            norm,
            ServiceRuleMeta {
                configured_idx: None,
                name: stk.name.to_string(),
                display_name: stk.display_name.to_string(),
                enabled: false,
                running: false,
                safe_to_kill: true,
                stk_reason: Some(stk.reason_fr),
                denied: false,
                denied_reason: None,
                note: stk.reason_fr.to_string(),
            },
        );
    }

    let mut list: Vec<ServiceRuleMeta> = map.into_values().collect();
    list.sort_by(|a, b| {
        b.enabled
            .cmp(&a.enabled)
            .then_with(|| b.safe_to_kill.cmp(&a.safe_to_kill))
            .then_with(|| b.running.cmp(&a.running))
            .then_with(|| {
                a.name
                    .to_ascii_lowercase()
                    .cmp(&b.name.to_ascii_lowercase())
            })
    });
    list
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::AnalyzedApp;
    use crate::config::{Config, GameWhitelist};
    use crate::metrics::{ActionCounts, SystemMetrics};
    use crate::state::LifetimeStats;

    fn sample_snapshot(cfg: Config, analyzed_apps: Vec<AnalyzedApp>) -> UiSnapshot {
        UiSnapshot {
            elevated: true,
            watching: true,
            active: false,
            optimize_in_progress: false,
            debounce_state: "idle",
            detected_game: "League of Legends.exe".to_string(),
            detected_game_process: Some("League of Legends.exe".to_string()),
            metrics: SystemMetrics::default(),
            baseline_ram_used_mb: None,
            last_counts: ActionCounts::default(),
            last_power_plan: None,
            config: std::sync::Arc::new(cfg),
            config_rev: 0,
            apps_rev: 0,
            services_rev: 0,
            games_rev: 0,
            blocked_warnings: std::sync::Arc::new(Vec::new()),
            analyzed_apps: std::sync::Arc::new(analyzed_apps),
            auto_config_plan: None,
            last_auto_config_summary: None,
            last_memory_clean: None,
            memory_clean_in_progress: false,
            disk_entries: std::sync::Arc::new(Vec::new()),
            disk_version: 1,
            disk_active_preset: None,
            disk_loaded: false,
            disk_busy: false,
            disk_status: "OK".to_string(),
            disk_source_summary: String::new(),
            disk_reclaimable_bytes: 0,
            disk_last_freed_bytes: None,
            lifetime_stats: LifetimeStats::default(),
            net_busy: false,
            net_active: false,
            net_status: "OK".to_string(),
            net_analysis: None,
            live_services: std::sync::Arc::new(Vec::new()),
            active_snapshot: None,
            pending_restore_failures: Vec::new(),
            session_history: std::sync::Arc::new(Vec::new()),
            gamer_report: None,
            gamer_busy: false,
            installed_games: std::sync::Arc::new(Vec::new()),
            games_scanning: false,
            notification_seq: 0,
            notices: std::sync::Arc::new(Default::default()),
            update_status: crate::gui::controller::UpdateStatus::Idle,
            update_restart_pending: false,
            logs: std::sync::Arc::new(Default::default()),
        }
    }

    #[test]
    fn protectable_apps_include_overwolf_and_more_than_twelve_entries() {
        let mut cfg = Config::default();
        cfg.game_whitelists.push(GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Overwolf.exe".to_string()],
        });

        let mut analyzed = Vec::new();
        for i in 0..16 {
            let name = format!("CustomApp{i}.exe");
            analyzed.push(AnalyzedApp {
                name: name.clone(),
                normalized_name: safety::normalize_process_name(&name),
                display_name: format!("Custom App {i}"),
                app_role: "App arrière-plan".to_string(),
                window_title: None,
                instance_count: 1,
                ram_mb: 100 + i as u64,
                cpu_percent: 0.1,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: true,
                is_windows_internal: false,
                running: true,
                safe_to_kill: false,
                suggested_category: ResourceCategory::Ram,
                status: AppStopStatus::BackgroundOther,
                stoppable: false,
                impact_score: 100.0 + i as f64,
            });
        }
        analyzed.push(AnalyzedApp {
            name: "Overwolf.exe".to_string(),
            normalized_name: "overwolf".to_string(),
            display_name: "Overwolf".to_string(),
            app_role: "Overlay jeu".to_string(),
            window_title: None,
            instance_count: 2,
            ram_mb: 240,
            cpu_percent: 0.5,
            gpu_percent: 0.0,
            vram_mb: 20,
            has_visible_window: false,
            is_windows_internal: false,
            running: true,
            safe_to_kill: true,
            suggested_category: ResourceCategory::Ram,
            status: AppStopStatus::StoppableCandidate,
            stoppable: true,
            impact_score: 260.0,
        });

        let snap = sample_snapshot(cfg, analyzed);
        let list = build_protectable_apps(&snap);
        assert!(list.len() > 16, "got {} apps", list.len());
        assert!(list.iter().any(|p| p.normalized_name == "overwolf"));
    }

    #[test]
    fn rejects_launchers_and_deduplicates_game_list() {
        assert!(is_blocked_launcher_input("Riot Client.exe"));
        assert!(is_blocked_launcher_input("steam.exe"));
        assert!(is_blocked_launcher_input("RiotClientServices.exe"));
        assert!(is_blocked_launcher_input("EpicGamesLauncher.exe"));
        assert!(is_blocked_launcher_input("Overwolf.exe"));
        assert!(!is_blocked_launcher_input("cs2.exe"));
        assert!(!is_blocked_launcher_input("VALORANT-Win64-Shipping.exe"));

        let mut cfg = Config::default();
        cfg.detected_games = vec![
            "Riot Client.exe".to_string(),
            "league of legends.exe".to_string(),
            "cs2.exe".to_string(),
        ];
        let snap = sample_snapshot(cfg, Vec::new());
        let games = build_game_list(&snap, &["CS2.exe".to_string(), "eldenring.exe".to_string()]);
        assert_eq!(games.len(), 3);
        assert_eq!(games[0].label, "cs2");
        assert_eq!(games[1].label, "eldenring");
        assert_eq!(games[2].label, "League of Legends");
    }

    #[test]
    fn truncates_long_game_names_with_ellipsis() {
        assert_eq!(truncate_ellipsis("Aucun jeu détecté", 18), "Aucun jeu détecté");
        assert_eq!(
            truncate_ellipsis("VALORANT-Win64-Shipping.exe", 18),
            "VALORANT-Win64-Sh…"
        );
    }

    #[test]
    fn analyzer_catalog_keeps_inactive_seen_and_stk_entries() {
        let mut cfg = Config::default();
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "CustomOld.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        let snap = sample_snapshot(cfg, Vec::new());
        let mut seen = HashMap::new();
        seen.insert(
            "myseenapp".to_string(),
            AnalyzedApp {
                name: "MySeenApp.exe".to_string(),
                normalized_name: "myseenapp".to_string(),
                display_name: "My Seen App".to_string(),
                app_role: "App ouverte".to_string(),
                window_title: None,
                instance_count: 1,
                ram_mb: 80,
                cpu_percent: 1.0,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: true,
                is_windows_internal: false,
                running: true,
                safe_to_kill: false,
                suggested_category: ResourceCategory::Ram,
                status: AppStopStatus::StoppableCandidate,
                stoppable: true,
                impact_score: 120.0,
            },
        );
        let catalog = build_analyzer_catalog(&snap, &seen);
        let old = catalog.iter().find(|a| a.normalized_name == "customold").unwrap();
        assert!(!old.running);
        assert_eq!(old.status, AppStopStatus::KillEnabled);
        let seen_entry = catalog.iter().find(|a| a.normalized_name == "myseenapp").unwrap();
        assert!(!seen_entry.running);
        assert_eq!(seen_entry.ram_mb, 0);
        let nord = catalog
            .iter()
            .find(|a| a.normalized_name == "nordsec-threatprotection-service")
            .unwrap();
        assert!(nord.safe_to_kill);
        assert!(!nord.running);
        assert_eq!(nord.status, AppStopStatus::StoppableCandidate);
        // Les processus propres aux services Windows ne doivent jamais apparaître dans Applications
        assert!(catalog
            .iter()
            .all(|a| !a.normalized_name.eq_ignore_ascii_case("searchindexer")));
    }

    #[test]
    fn service_catalog_merges_live_and_stk_services() {
        let mut snap = sample_snapshot(Config::default(), Vec::new());
        snap.live_services = std::sync::Arc::new(vec![
            optimizer::LiveWindowsService {
                name: "UsoSvc".to_string(),
                display_name: "Update Orchestrator Service".to_string(),
                running: true,
                is_windows_service: true,
                binary_exe_name: Some("svchost.exe".to_string()),
            },
            optimizer::LiveWindowsService {
                name: "nordsec-threatprotection-service".to_string(),
                display_name: "NordSec Threat Protection".to_string(),
                running: true,
                is_windows_service: false,
                binary_exe_name: Some("nordsec-threatprotection-service.exe".to_string()),
            },
        ]);
        let list = build_service_rules_meta(&snap);
        let uso = list.iter().find(|s| s.name == "UsoSvc").unwrap();
        assert!(uso.running);
        assert!(uso.safe_to_kill);
        assert!(!uso.denied);
        assert!(
            list.iter()
                .all(|s| s.name != "nordsec-threatprotection-service"),
            "Les services tiers ne doivent jamais apparaître dans Système → Services"
        );
    }

    #[test]
    fn self_process_never_appears_in_analyzer_kill_or_protectable_lists() {
        let mut cfg = Config::default();
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "DFWOptimizer.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: false,
            note: String::new(),
        });
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "DFWAudio.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: false,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        cfg.whitelist_processes.push("DFWOptimiser.exe".to_string());
        cfg.observed_game_apps.push(crate::config::GameWhitelist {
            game: "cs2.exe".to_string(),
            processes: vec!["DFWOptimizer.exe".to_string(), "DFWAudio.exe".to_string()],
        });

        let live = vec![
            AnalyzedApp {
                name: "DFWOptimizer.exe".to_string(),
                normalized_name: "dfwoptimizer".to_string(),
                display_name: "DFWOptimizer".to_string(),
                app_role: "Protégé".to_string(),
                window_title: None,
                instance_count: 1,
                ram_mb: 20,
                cpu_percent: 0.1,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: true,
                is_windows_internal: false,
                running: true,
                safe_to_kill: false,
                suggested_category: ResourceCategory::Ram,
                status: AppStopStatus::Protected("self"),
                stoppable: false,
                impact_score: 20.0,
            },
            AnalyzedApp {
                name: "DFWAudio.exe".to_string(),
                normalized_name: "dfwaudio".to_string(),
                display_name: "DFWAudio".to_string(),
                app_role: "Audio".to_string(),
                window_title: None,
                instance_count: 1,
                ram_mb: 40,
                cpu_percent: 0.2,
                gpu_percent: 0.0,
                vram_mb: 0,
                has_visible_window: true,
                is_windows_internal: false,
                running: true,
                safe_to_kill: false,
                suggested_category: ResourceCategory::Ram,
                status: AppStopStatus::KillDisabled,
                stoppable: true,
                impact_score: 40.0,
            },
        ];

        let snap = sample_snapshot(cfg, live);
        let catalog = build_analyzer_catalog(&snap, &HashMap::new());
        assert!(catalog.iter().all(|a| !safety::is_self_process(&a.name)));
        assert!(catalog.iter().any(|a| a.normalized_name == "dfwaudio"));

        let kill_rules = build_kill_rules_meta(&snap);
        assert!(kill_rules.iter().all(|r| !safety::is_self_process(&r.name)));
        assert!(kill_rules.iter().any(|r| r.name == "DFWAudio.exe"));

        let protectable = build_protectable_apps(&snap);
        assert!(protectable.iter().all(|a| !safety::is_self_process(&a.name)));
        assert!(protectable.iter().any(|a| a.normalized_name == "dfwaudio"));
    }
}
