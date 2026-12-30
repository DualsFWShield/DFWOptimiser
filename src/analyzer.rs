//! Analyseur temps réel strictement passif des applications (RAM, CPU, GPU, VRAM).
//!
//! N'appelle **jamais** `OpenProcess` : utilise uniquement `CreateToolhelp32Snapshot`,
//! `EnumWindows` / `EnumChildWindows` + `IsWindowVisible` + `SendMessageTimeoutW`
//! et les compteurs système Windows PDH.

use crate::config::{Config, ResourceCategory};
use crate::detect::RunningProcess;
use crate::safety;
use std::collections::{HashMap, HashSet};

/// Statut de classification d'une application détectée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AppStopStatus {
    /// Présente dans `kill_processes` et activée (`enabled: true`).
    KillEnabled,
    /// Présente dans `kill_processes` mais désactivée (`enabled: false`).
    KillDisabled,
    /// Protégée par `whitelist_processes`.
    Whitelisted,
    /// Application utilisateur non essentielle détectée automatiquement.
    StoppableCandidate,
    /// Protégée de manière inconditionnelle (denylist, jeu surveillé, outil courant).
    Protected(&'static str),
    /// Processus système / fond non classé comme arrêt automatique.
    BackgroundOther,
}

impl AppStopStatus {
    pub fn short_label_lang(&self, lang: crate::i18n::Lang) -> &'static str {
        use crate::i18n::tr;
        match self {
            AppStopStatus::KillEnabled => "Kill ON",
            AppStopStatus::KillDisabled => "Kill OFF",
            AppStopStatus::Whitelisted => "Whitelist",
            AppStopStatus::StoppableCandidate => tr(lang, "Non essentielle", "Non-essential"),
            AppStopStatus::Protected(_) => tr(lang, "Protégé", "Protected"),
            AppStopStatus::BackgroundOther => tr(lang, "Arrière-plan", "Background"),
        }
    }

    pub fn short_label(&self) -> &'static str {
        self.short_label_lang(crate::i18n::Lang::Fr)
    }
}

/// Critère de tri dans l'analyseur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortMode {
    Impact,
    Ram,
    Cpu,
    Gpu,
    Name,
}

/// Filtre d'affichage dans l'analyseur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    /// Toutes les applis non essentielles détectées + règles Kill + Whitelist.
    NonEssential,
    /// Uniquement les applis actuellement armées (`Kill ON`).
    ArmedOnly,
    /// Toutes les applis non protégées qui n'ont pas `Kill ON`.
    NotArmed,
    /// Tous les processus de la machine.
    All,
}

/// Métadonnées de fenêtre collectées passivement par PID (sans `OpenProcess`).
#[derive(Debug, Clone, Default)]
pub struct WindowMeta {
    pub has_visible_window: bool,
    pub title: Option<String>,
}

/// Mesures brutes par PID collectées passivement via PDH.
#[derive(Debug, Clone, Default)]
pub struct RawProcessMetric {
    pub pid: u32,
    pub ram_bytes: u64,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub vram_bytes: u64,
}

/// Application agrégée par nom normalisé avec nom lisible, rôle, consommation et statut.
#[derive(Debug, Clone)]
pub struct AnalyzedApp {
    pub name: String,
    pub normalized_name: String,
    pub display_name: String,
    pub app_role: String,
    pub window_title: Option<String>,
    pub instance_count: usize,
    pub ram_mb: u64,
    pub cpu_percent: f64,
    pub gpu_percent: f64,
    pub vram_mb: u64,
    pub has_visible_window: bool,
    pub is_windows_internal: bool,
    pub running: bool,
    pub safe_to_kill: bool,
    pub suggested_category: ResourceCategory,
    pub status: AppStopStatus,
    pub stoppable: bool,
    pub impact_score: f64,
}

/// Extrait le PID depuis un nom d'instance WDDM PDH
/// (ex. `pid_12345_luid_0x00000000_0x00010a4f_phys_0_eng_0_engtype_3D`).
pub fn parse_gpu_counter_pid(instance_name: &str) -> Option<u32> {
    let rest = instance_name.strip_prefix("pid_")?;
    let digits = rest.split('_').next()?;
    digits.parse::<u32>().ok()
}

fn prettify_exe_name(exe_name: &str) -> String {
    let stem = exe_name
        .trim()
        .strip_suffix(".exe")
        .or_else(|| exe_name.trim().strip_suffix(".EXE"))
        .unwrap_or(exe_name.trim());
    let mut chars = stem.chars();
    match chars.next() {
        Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
        None => exe_name.to_string(),
    }
}

fn truncate_title(title: &str, max_chars: usize) -> String {
    let trimmed = title.trim();
    if trimmed.chars().count() <= max_chars {
        trimmed.to_string()
    } else {
        let mut s: String = trimmed.chars().take(max_chars.saturating_sub(1)).collect();
        s.push('…');
        s
    }
}

/// Agrège les processus par nom normalisé, identifie leur nom lisible/rôle et classifie leur statut.
pub fn aggregate_and_classify(
    processes: &[RunningProcess],
    raw_metrics: &HashMap<u32, RawProcessMetric>,
    window_meta: &HashMap<u32, WindowMeta>,
    config: &Config,
) -> Vec<AnalyzedApp> {
    struct Acc {
        name: String,
        instance_count: usize,
        ram_bytes: u64,
        cpu_percent: f64,
        gpu_percent: f64,
        vram_bytes: u64,
        has_visible_window: bool,
        best_title: Option<String>,
        best_title_visible: bool,
    }

    let current_pid = std::process::id();
    let self_descendants = crate::detect::collect_descendant_pids(processes, &[current_pid]);
    let watch_set: HashSet<String> = config
        .watch_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|n| !n.is_empty())
        .collect();
    let whitelist_set: HashSet<String> = config
        .whitelist_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|n| !n.is_empty())
        .collect();
    let mut kill_rules_map: HashMap<String, &crate::config::ProcessRule> =
        HashMap::with_capacity(config.kill_processes.len());
    for rule in &config.kill_processes {
        let norm = safety::normalize_process_name(&rule.name);
        if !norm.is_empty() {
            kill_rules_map.entry(norm).or_insert(rule);
        }
    }
    let mut map: HashMap<String, Acc> = HashMap::new();

    for proc_info in processes {
        // Ne jamais afficher DFWOptimizer lui-même, ses variantes ni ses descendants.
        if proc_info.pid == current_pid
            || self_descendants.contains(&proc_info.pid)
            || safety::is_self_process(&proc_info.name)
        {
            continue;
        }
        // Les processus propres aux services Windows sont gérés exclusivement dans Système → Services
        if safety::is_windows_service_backed_process(&proc_info.name) {
            continue;
        }
        let norm = safety::normalize_process_name(&proc_info.name);
        if norm.is_empty() {
            continue;
        }
        let m = raw_metrics.get(&proc_info.pid);
        let w = window_meta.get(&proc_info.pid);
        let entry = map.entry(norm).or_insert_with(|| Acc {
            name: proc_info.name.clone(),
            instance_count: 0,
            ram_bytes: 0,
            cpu_percent: 0.0,
            gpu_percent: 0.0,
            vram_bytes: 0,
            has_visible_window: false,
            best_title: None,
            best_title_visible: false,
        });
        entry.instance_count += 1;
        if let Some(win) = w {
            if win.has_visible_window {
                entry.has_visible_window = true;
            }
            if let Some(ref title) = win.title {
                let replace = match &entry.best_title {
                    None => true,
                    Some(prev) => {
                        (win.has_visible_window && !entry.best_title_visible)
                            || (win.has_visible_window == entry.best_title_visible
                                && title.len() > prev.len())
                    }
                };
                if replace {
                    entry.best_title = Some(title.clone());
                    entry.best_title_visible = win.has_visible_window;
                }
            }
        }
        if let Some(rm) = m {
            entry.ram_bytes = entry.ram_bytes.saturating_add(rm.ram_bytes);
            entry.cpu_percent += rm.cpu_percent;
            entry.gpu_percent = entry.gpu_percent.max(rm.gpu_percent);
            entry.vram_bytes = entry.vram_bytes.saturating_add(rm.vram_bytes);
        }
    }

    let mut apps: Vec<AnalyzedApp> = map
        .into_iter()
        .map(|(normalized_name, acc)| {
            let ram_mb = acc.ram_bytes / (1024 * 1024);
            let vram_mb = acc.vram_bytes / (1024 * 1024);
            let cpu_percent = acc.cpu_percent.clamp(0.0, 100.0);
            let gpu_percent = acc.gpu_percent.clamp(0.0, 100.0);

            let suggested_category = if vram_mb >= 40 || gpu_percent >= 2.0 {
                ResourceCategory::Gpu
            } else if cpu_percent >= 5.0 {
                ResourceCategory::Cpu
            } else {
                ResourceCategory::Ram
            };

            let friendly = safety::friendly_app_info(&acc.name);
            let is_win_internal = safety::is_windows_internal_process(&acc.name);
            let is_stk = safety::is_safe_to_kill_process(&acc.name);

            let status = if normalized_name == "idle" {
                AppStopStatus::Protected("processus système inactif")
            } else if let Some(reason) = safety::denylist_reason_process(&acc.name) {
                AppStopStatus::Protected(reason)
            } else if watch_set.contains(&normalized_name) {
                AppStopStatus::Protected("jeu surveillé (watch_processes)")
            } else if whitelist_set.contains(&normalized_name) {
                AppStopStatus::Whitelisted
            } else if let Some(rule) = kill_rules_map.get(&normalized_name) {
                if rule.enabled {
                    AppStopStatus::KillEnabled
                } else {
                    AppStopStatus::KillDisabled
                }
            } else if is_stk {
                AppStopStatus::StoppableCandidate
            } else if is_win_internal {
                AppStopStatus::BackgroundOther
            } else if acc.has_visible_window
                || acc.best_title.is_some()
                || friendly.is_some()
                || ram_mb >= 25
                || cpu_percent >= 1.0
                || gpu_percent >= 1.0
                || vram_mb >= 15
            {
                AppStopStatus::StoppableCandidate
            } else {
                AppStopStatus::BackgroundOther
            };

            let (display_name, app_role) = if let Some((fname, frole)) = friendly {
                (fname.to_string(), frole.to_string())
            } else if matches!(status, AppStopStatus::Protected(_)) {
                (prettify_exe_name(&acc.name), "Protégé".to_string())
            } else if is_win_internal {
                (prettify_exe_name(&acc.name), "Système Windows".to_string())
            } else if let Some(ref title) = acc.best_title {
                let role = if acc.has_visible_window {
                    "App ouverte"
                } else {
                    "App tray"
                };
                (truncate_title(title, 34), role.to_string())
            } else {
                (
                    prettify_exe_name(&acc.name),
                    if matches!(status, AppStopStatus::StoppableCandidate) {
                        "App arrière-plan".to_string()
                    } else {
                        "Processus fond".to_string()
                    },
                )
            };

            let stoppable = matches!(
                status,
                AppStopStatus::KillEnabled
                    | AppStopStatus::KillDisabled
                    | AppStopStatus::StoppableCandidate
            );

            let impact_score =
                ram_mb as f64 + (vram_mb as f64 * 1.5) + (cpu_percent * 40.0) + (gpu_percent * 40.0);

            AnalyzedApp {
                name: acc.name,
                normalized_name,
                display_name,
                app_role,
                window_title: acc.best_title,
                instance_count: acc.instance_count,
                ram_mb,
                cpu_percent,
                gpu_percent,
                vram_mb,
                has_visible_window: acc.has_visible_window,
                is_windows_internal: is_win_internal,
                running: true,
                safe_to_kill: is_stk,
                suggested_category,
                status,
                stoppable,
                impact_score,
            }
        })
        .collect();

    sort_apps(&mut apps, SortMode::Impact);
    apps
}

/// Reclassifie instantanément une liste d'applications déjà mesurées après modification de `config`
/// (zéro appel système, zéro PDH, zéro `EnumWindows`).
pub fn reclassify_apps(apps: &[AnalyzedApp], config: &Config) -> Vec<AnalyzedApp> {
    let watch_set: HashSet<String> = config
        .watch_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|n| !n.is_empty())
        .collect();
    let whitelist_set: HashSet<String> = config
        .whitelist_processes
        .iter()
        .map(|w| safety::normalize_process_name(w))
        .filter(|n| !n.is_empty())
        .collect();
    let mut kill_rules_map: HashMap<String, &crate::config::ProcessRule> =
        HashMap::with_capacity(config.kill_processes.len());
    for rule in &config.kill_processes {
        let norm = safety::normalize_process_name(&rule.name);
        if !norm.is_empty() {
            kill_rules_map.entry(norm).or_insert(rule);
        }
    }

    let mut out = Vec::with_capacity(apps.len());
    for prev in apps {
        let mut next = prev.clone();
        let friendly = safety::friendly_app_info(&next.name);
        let status = if next.normalized_name == "idle" {
            AppStopStatus::Protected("processus système inactif")
        } else if let Some(reason) = safety::denylist_reason_process(&next.name) {
            AppStopStatus::Protected(reason)
        } else if watch_set.contains(&next.normalized_name) {
            AppStopStatus::Protected("jeu surveillé (watch_processes)")
        } else if whitelist_set.contains(&next.normalized_name) {
            AppStopStatus::Whitelisted
        } else if let Some(rule) = kill_rules_map.get(&next.normalized_name) {
            if rule.enabled {
                AppStopStatus::KillEnabled
            } else {
                AppStopStatus::KillDisabled
            }
        } else if next.safe_to_kill {
            AppStopStatus::StoppableCandidate
        } else if next.is_windows_internal {
            AppStopStatus::BackgroundOther
        } else if next.has_visible_window
            || next.window_title.is_some()
            || friendly.is_some()
            || next.ram_mb >= 25
            || next.cpu_percent >= 1.0
            || next.gpu_percent >= 1.0
            || next.vram_mb >= 15
        {
            AppStopStatus::StoppableCandidate
        } else {
            AppStopStatus::BackgroundOther
        };

        let was_protected = matches!(prev.status, AppStopStatus::Protected(_));
        let now_protected = matches!(status, AppStopStatus::Protected(_));
        if friendly.is_none() && was_protected != now_protected {
            if now_protected {
                next.display_name = prettify_exe_name(&next.name);
                next.app_role = "Protégé".to_string();
            } else if next.is_windows_internal {
                next.display_name = prettify_exe_name(&next.name);
                next.app_role = "Système Windows".to_string();
            } else if let Some(ref title) = next.window_title {
                let role = if next.has_visible_window {
                    "App ouverte"
                } else {
                    "App tray"
                };
                next.display_name = truncate_title(title, 34);
                next.app_role = role.to_string();
            } else {
                next.display_name = prettify_exe_name(&next.name);
                next.app_role = if matches!(status, AppStopStatus::StoppableCandidate) {
                    "App arrière-plan".to_string()
                } else {
                    "Processus fond".to_string()
                };
            }
        } else if friendly.is_none() && !now_protected && !next.is_windows_internal && next.window_title.is_none() {
            next.app_role = if matches!(status, AppStopStatus::StoppableCandidate) {
                "App arrière-plan".to_string()
            } else {
                "Processus fond".to_string()
            };
        }

        next.stoppable = matches!(
            status,
            AppStopStatus::KillEnabled
                | AppStopStatus::KillDisabled
                | AppStopStatus::StoppableCandidate
        );
        next.status = status;
        out.push(next);
    }
    out
}

/// Trie la liste d'applications selon le critère choisi.
pub fn sort_apps(apps: &mut [AnalyzedApp], mode: SortMode) {
    apps.sort_by(|a, b| {
        let ord = match mode {
            SortMode::Impact => b
                .impact_score
                .partial_cmp(&a.impact_score)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortMode::Ram => b.ram_mb.cmp(&a.ram_mb),
            SortMode::Cpu => b
                .cpu_percent
                .partial_cmp(&a.cpu_percent)
                .unwrap_or(std::cmp::Ordering::Equal),
            SortMode::Gpu => b.vram_mb.cmp(&a.vram_mb).then_with(|| {
                b.gpu_percent
                    .partial_cmp(&a.gpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            }),
            SortMode::Name => a
                .display_name
                .to_ascii_lowercase()
                .cmp(&b.display_name.to_ascii_lowercase()),
        };
        ord.then_with(|| a.normalized_name.cmp(&b.normalized_name))
    });
}

/// Filtre les applications affichées dans la GUI ou la CLI.
pub fn filter_apps<'a>(apps: &'a [AnalyzedApp], filter: FilterMode) -> Vec<&'a AnalyzedApp> {
    match filter {
        FilterMode::NonEssential => apps
            .iter()
            .filter(|a| a.stoppable || matches!(a.status, AppStopStatus::Whitelisted))
            .collect(),
        FilterMode::ArmedOnly => apps
            .iter()
            .filter(|a| matches!(a.status, AppStopStatus::KillEnabled))
            .collect(),
        FilterMode::NotArmed => apps
            .iter()
            .filter(|a| !matches!(a.status, AppStopStatus::KillEnabled | AppStopStatus::Protected(_)))
            .collect(),
        FilterMode::All => apps.iter().collect(),
    }
}

/// Maintient un ordre d'affichage **figé et stable** pour que les lignes ne sautent jamais
/// pendant que l'utilisateur clique :
/// - Si `pinned_order` est vide ou `force_resort == true`, trie selon `sort_mode` et fige l'ordre.
/// - Sinon, met à jour chaque ligne à son index existant et ajoute les nouvelles apps en bas.
/// - Si `keep_missing == true` (souris survolant la liste), conserve même les apps récemment fermées
///   à leur place afin qu'aucune ligne ne se décale sous le curseur.
pub fn apply_stable_order(
    pinned_order: &mut Vec<String>,
    apps: &[AnalyzedApp],
    filter: FilterMode,
    sort_mode: SortMode,
    force_resort: bool,
    keep_missing: bool,
    previous_displayed: &[AnalyzedApp],
) -> Vec<AnalyzedApp> {
    let mut filtered: Vec<AnalyzedApp> = filter_apps(apps, filter).into_iter().cloned().collect();

    if force_resort || pinned_order.is_empty() {
        sort_apps(&mut filtered, sort_mode);
        *pinned_order = filtered
            .iter()
            .map(|a| a.normalized_name.clone())
            .collect();
        return filtered;
    }

    let mut live_by_key: HashMap<String, AnalyzedApp> = filtered
        .into_iter()
        .map(|a| (a.normalized_name.clone(), a))
        .collect();
    let prev_by_key: HashMap<&str, &AnalyzedApp> = previous_displayed
        .iter()
        .map(|a| (a.normalized_name.as_str(), a))
        .collect();

    let mut result = Vec::with_capacity(live_by_key.len() + 4);
    let mut next_order = Vec::with_capacity(pinned_order.len() + 4);
    let mut seen: HashSet<String> = HashSet::new();

    for key in pinned_order.iter() {
        if let Some(app) = live_by_key.remove(key) {
            seen.insert(key.clone());
            next_order.push(key.clone());
            result.push(app);
        } else if keep_missing {
            if let Some(prev) = prev_by_key.get(key.as_str()) {
                seen.insert(key.clone());
                next_order.push(key.clone());
                result.push((*prev).clone());
            }
        }
    }

    // Nouvelles apps ajoutées uniquement en bas (ne décalent jamais les lignes existantes)
    let mut newcomers: Vec<AnalyzedApp> = live_by_key
        .into_values()
        .filter(|a| !seen.contains(&a.normalized_name))
        .collect();
    sort_apps(&mut newcomers, sort_mode);
    for app in newcomers {
        next_order.push(app.normalized_name.clone());
        result.push(app);
    }

    *pinned_order = next_order;
    result
}

/// Formate un tableau texte lisible pour `--analyze`.
pub fn format_analysis_table(apps: &[AnalyzedApp], limit: usize) -> String {
    let mut out = String::new();
    let stoppable_count = apps.iter().filter(|a| a.stoppable).count();
    out.push_str(&format!(
        "=== Analyse passive des applications ({} total, {} non essentielles) ===\n",
        apps.len(),
        stoppable_count
    ));
    out.push_str(&format!(
        "{:<34} {:<18} {:>8} {:>7} {:>7} {:>8}  {}\n",
        "Application", "Rôle", "RAM(Mo)", "CPU %", "GPU %", "VRAM(Mo)", "Statut"
    ));
    out.push_str(&format!("{}\n", "-".repeat(104)));

    if apps.is_empty() {
        out.push_str("(aucune donnée de processus disponible sur cette plateforme)\n");
        return out;
    }

    for app in apps.iter().take(limit) {
        let label = if app.display_name.eq_ignore_ascii_case(&prettify_exe_name(&app.name)) {
            format!("{} ({})", app.display_name, app.instance_count)
        } else {
            format!("{} [{}]", app.display_name, app.name)
        };
        let shown = truncate_title(&label, 33);
        let role = truncate_title(&app.app_role, 17);
        out.push_str(&format!(
            "{:<34} {:<18} {:>8} {:>6.1}% {:>6.1}% {:>8}  {}\n",
            shown,
            role,
            app.ram_mb,
            app.cpu_percent,
            app.gpu_percent,
            app.vram_mb,
            app.status.short_label()
        ));
    }
    out
}

// ---------- Implémentation Windows PDH persistante (0 OpenProcess) ----------

#[cfg(windows)]
mod win_impl {
    use super::*;
    use crate::detect;
    use crate::win_utils::{from_wide_null, to_wide_null};
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::System::Performance::{
        PdhAddEnglishCounterW, PdhCloseQuery, PdhCollectQueryData, PdhGetFormattedCounterArrayW,
        PdhOpenQueryW, PDH_FMT_COUNTERVALUE_ITEM_W, PDH_FMT_DOUBLE, PDH_FMT_LARGE,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, EnumWindows, GetWindowThreadProcessId, IsWindowVisible,
        SendMessageTimeoutW, SMTO_ABORTIFHUNG, SMTO_BLOCK, WM_GETTEXT,
    };

    const ERROR_SUCCESS_U32: u32 = 0;
    const PDH_MORE_DATA_U32: u32 = 0x8000_07D2;

    /// Délai maximal (ms) laissé au thread propriétaire pour répondre à `WM_GETTEXT`.
    const WINDOW_TITLE_TIMEOUT_MS: u32 = 15;
    /// Longueur maximale (en unités UTF-16) d'un titre de fenêtre lu.
    const MAX_WINDOW_TITLE_LEN: usize = 512;

    fn is_technical_window_title(trimmed: &str) -> bool {
        if trimmed.is_empty()
            || trimmed.eq_ignore_ascii_case("Default IME")
            || trimmed.eq_ignore_ascii_case("MSCTFIME UI")
            || trimmed.eq_ignore_ascii_case("Program Manager")
            || trimmed.eq_ignore_ascii_case("DDE Server Window")
            || trimmed.eq_ignore_ascii_case("OleMainThreadWndName")
            || trimmed.eq_ignore_ascii_case("Hidden Window")
            || trimmed.eq_ignore_ascii_case("Task Host Window")
            || trimmed.eq_ignore_ascii_case("MS_WebcheckMonitor")
            || trimmed.eq_ignore_ascii_case("CiceroUIWndFrame")
        {
            return true;
        }
        let low = trimmed.to_ascii_lowercase();
        const NOISE: &[&str] = &[
            ".net-broadcasteventwindow",
            "broadcasteventwindow",
            "gdi+ window",
            "mci command handling",
            "mediacontextnotificationwindow",
            "systemresourcenotifywindow",
            "bluetoothnotificationareaicon",
        ];
        NOISE.iter().any(|n| low.contains(n))
    }

    /// Lit le titre d'une fenêtre **visible** sans jamais bloquer indéfiniment :
    /// `WM_GETTEXT` est envoyé via `SendMessageTimeoutW` avec un délai court, car
    /// certaines fenêtres appartiennent à des threads qui ne pompent pas de
    /// messages (ex. fenêtre technique « wgpu Device Class ») et un
    /// `GetWindowTextW` classique resterait bloqué pour toujours.
    fn read_window_title(hwnd: HWND) -> Option<String> {
        unsafe {
            let mut buf = [0u16; MAX_WINDOW_TITLE_LEN + 1];
            let mut copied: usize = 0;
            let ok = SendMessageTimeoutW(
                hwnd,
                WM_GETTEXT,
                buf.len(),
                buf.as_mut_ptr() as isize,
                SMTO_ABORTIFHUNG | SMTO_BLOCK,
                WINDOW_TITLE_TIMEOUT_MS,
                &mut copied,
            );
            if ok == 0 || copied == 0 {
                return None;
            }
            let len = copied.min(MAX_WINDOW_TITLE_LEN);
            let title = String::from_utf16_lossy(&buf[..len]);
            let trimmed = title.trim();
            if is_technical_window_title(trimmed) {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
    }

    struct UwpChildCtx {
        parent_pid: u32,
        child_pid: Option<u32>,
    }

    unsafe extern "system" fn enum_uwp_child_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut UwpChildCtx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid != 0 && pid != ctx.parent_pid {
            ctx.child_pid = Some(pid);
            return 0; // trouvé
        }
        1
    }

    struct EnumWindowsCtx {
        meta: HashMap<u32, WindowMeta>,
        uwp_host_pids: HashSet<u32>,
    }

    fn record_window_meta(map: &mut HashMap<u32, WindowMeta>, pid: u32, visible: bool, title: Option<String>) {
        if !visible && title.is_none() {
            return;
        }
        let entry = map.entry(pid).or_default();
        if visible {
            entry.has_visible_window = true;
        }
        if let Some(t) = title {
            let replace = match &entry.title {
                None => true,
                Some(prev) => visible || t.len() > prev.len(),
            };
            if replace {
                entry.title = Some(t);
            }
        }
    }

    unsafe extern "system" fn enum_windows_meta_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let ctx = &mut *(lparam as *mut EnumWindowsCtx);
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(hwnd, &mut pid);
        if pid == 0 {
            return 1;
        }
        // Les fenêtres invisibles sont ignorées sans jamais demander leur titre :
        // elles n'apportent rien à l'affichage et certaines (fenêtres techniques
        // de pilotes/GPU) vivent sur des threads sans boucle de messages.
        if IsWindowVisible(hwnd) == 0 {
            return 1;
        }
        let title = read_window_title(hwnd);

        // Si c'est une fenêtre ApplicationFrameHost (appli UWP/Store), résoudre le vrai PID enfant
        if ctx.uwp_host_pids.contains(&pid) {
            let mut child_ctx = UwpChildCtx {
                parent_pid: pid,
                child_pid: None,
            };
            EnumChildWindows(
                hwnd,
                Some(enum_uwp_child_cb),
                (&mut child_ctx as *mut UwpChildCtx) as LPARAM,
            );
            if let Some(real_pid) = child_ctx.child_pid {
                record_window_meta(&mut ctx.meta, real_pid, true, title);
                return 1;
            }
        }

        record_window_meta(&mut ctx.meta, pid, true, title);
        1
    }

    fn collect_window_meta(processes: &[RunningProcess]) -> HashMap<u32, WindowMeta> {
        let uwp_host_pids: HashSet<u32> = processes
            .iter()
            .filter(|p| safety::normalize_process_name(&p.name) == "applicationframehost")
            .map(|p| p.pid)
            .collect();
        let mut ctx = EnumWindowsCtx {
            meta: HashMap::new(),
            uwp_host_pids,
        };
        unsafe {
            EnumWindows(
                Some(enum_windows_meta_cb),
                (&mut ctx as *mut EnumWindowsCtx) as LPARAM,
            );
        }
        ctx.meta
    }

    fn wide_ptr_to_string(ptr: *mut u16) -> String {
        if ptr.is_null() {
            return String::new();
        }
        unsafe {
            let mut len = 0usize;
            while *ptr.add(len) != 0 && len < 512 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(ptr, len);
            from_wide_null(slice)
        }
    }

    fn ensure_pdh_scratch_capacity(scratch: &mut Vec<u64>, byte_size: usize) -> *mut PDH_FMT_COUNTERVALUE_ITEM_W {
        debug_assert!(
            std::mem::align_of::<PDH_FMT_COUNTERVALUE_ITEM_W>() <= std::mem::align_of::<u64>()
        );
        let item_size = std::mem::size_of::<PDH_FMT_COUNTERVALUE_ITEM_W>();
        let needed_items = byte_size.div_ceil(item_size).max(1) + 4;
        let needed_u64 = (needed_items * item_size).div_ceil(std::mem::size_of::<u64>());
        if scratch.len() < needed_u64 {
            scratch.resize(needed_u64, 0);
        }
        scratch.as_mut_ptr().cast::<PDH_FMT_COUNTERVALUE_ITEM_W>()
    }

    fn read_counter_large(counter: isize, scratch: &mut Vec<u64>) -> Vec<(String, i64)> {
        let mut out = Vec::new();
        let mut buf_size: u32 = 0;
        let mut item_count: u32 = 0;
        unsafe {
            for _ in 0..3 {
                let status = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_LARGE,
                    &mut buf_size,
                    &mut item_count,
                    std::ptr::null_mut(),
                );
                if (status != PDH_MORE_DATA_U32 && status != ERROR_SUCCESS_U32) || buf_size == 0 {
                    return out;
                }
                let ptr = ensure_pdh_scratch_capacity(scratch, buf_size as usize);
                buf_size = (scratch.len() * std::mem::size_of::<u64>()) as u32;
                let status2 = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_LARGE,
                    &mut buf_size,
                    &mut item_count,
                    ptr,
                );
                if status2 == ERROR_SUCCESS_U32 {
                    let items = std::slice::from_raw_parts(ptr, item_count as usize);
                    out.reserve(items.len());
                    for item in items {
                        if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                            let name = wide_ptr_to_string(item.szName);
                            let val = item.FmtValue.Anonymous.largeValue;
                            out.push((name, val));
                        }
                    }
                    return out;
                }
                if status2 != PDH_MORE_DATA_U32 {
                    return out;
                }
            }
        }
        out
    }

    fn read_counter_double(counter: isize, scratch: &mut Vec<u64>) -> Vec<(String, f64)> {
        let mut out = Vec::new();
        let mut buf_size: u32 = 0;
        let mut item_count: u32 = 0;
        unsafe {
            for _ in 0..3 {
                let status = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    std::ptr::null_mut(),
                );
                if (status != PDH_MORE_DATA_U32 && status != ERROR_SUCCESS_U32) || buf_size == 0 {
                    return out;
                }
                let ptr = ensure_pdh_scratch_capacity(scratch, buf_size as usize);
                buf_size = (scratch.len() * std::mem::size_of::<u64>()) as u32;
                let status2 = PdhGetFormattedCounterArrayW(
                    counter,
                    PDH_FMT_DOUBLE,
                    &mut buf_size,
                    &mut item_count,
                    ptr,
                );
                if status2 == ERROR_SUCCESS_U32 {
                    let items = std::slice::from_raw_parts(ptr, item_count as usize);
                    out.reserve(items.len());
                    for item in items {
                        if item.FmtValue.CStatus == ERROR_SUCCESS_U32 {
                            let name = wide_ptr_to_string(item.szName);
                            let val = item.FmtValue.Anonymous.doubleValue;
                            if val.is_finite() {
                                out.push((name, val));
                            }
                        }
                    }
                    return out;
                }
                if status2 != PDH_MORE_DATA_U32 {
                    return out;
                }
            }
        }
        out
    }

    fn add_counter(query: isize, path: &str) -> Option<isize> {
        let wide = to_wide_null(path);
        let mut counter: isize = 0;
        let status = unsafe { PdhAddEnglishCounterW(query, wide.as_ptr(), 0, &mut counter) };
        if status == ERROR_SUCCESS_U32 && counter != 0 {
            Some(counter)
        } else {
            None
        }
    }

    pub struct ProcessAnalyzer {
        query: isize,
        c_pid: Option<isize>,
        c_ram: Option<isize>,
        c_cpu: Option<isize>,
        c_gpu_mem: Option<isize>,
        c_gpu_util: Option<isize>,
        logical_cpus: f64,
        pdh_initialized: bool,
        pdh_scratch: Vec<u64>,
    }

    impl ProcessAnalyzer {
        pub fn new() -> Self {
            let mut analyzer = Self::new_lazy();
            analyzer.ensure_initialized();
            analyzer
        }

        /// Crée un analyseur sans initialiser PDH avant le premier appel à `sample()`.
        pub fn new_lazy() -> Self {
            let logical_cpus = std::thread::available_parallelism()
                .map(|n| n.get() as f64)
                .unwrap_or(1.0)
                .max(1.0);
            Self {
                query: 0,
                c_pid: None,
                c_ram: None,
                c_cpu: None,
                c_gpu_mem: None,
                c_gpu_util: None,
                logical_cpus,
                pdh_initialized: false,
                pdh_scratch: Vec::new(),
            }
        }

        /// Ferme la requête PDH et libère les tampons réutilisables.
        /// Le prochain appel à `sample()` réinitialisera PDH à la demande.
        pub fn release_resources(&mut self) {
            if self.query != 0 {
                unsafe {
                    PdhCloseQuery(self.query);
                }
                self.query = 0;
            }
            self.c_pid = None;
            self.c_ram = None;
            self.c_cpu = None;
            self.c_gpu_mem = None;
            self.c_gpu_util = None;
            self.pdh_initialized = false;
            self.pdh_scratch.clear();
            self.pdh_scratch.shrink_to_fit();
        }

        fn ensure_initialized(&mut self) {
            if self.pdh_initialized {
                return;
            }
            self.pdh_initialized = true;

            let mut query: isize = 0;
            let ok = unsafe { PdhOpenQueryW(std::ptr::null(), 0, &mut query) } == ERROR_SUCCESS_U32;
            if !ok || query == 0 {
                return;
            }

            let c_pid = add_counter(query, r"\Process(*)\ID Process");
            let c_ram = add_counter(query, r"\Process(*)\Working Set - Private");
            let c_cpu = add_counter(query, r"\Process(*)\% Processor Time");
            let c_gpu_mem = add_counter(query, r"\GPU Process Memory(*)\Dedicated Usage");
            let c_gpu_util = add_counter(query, r"\GPU Engine(*)\Utilization Percentage");

            unsafe {
                let _ = PdhCollectQueryData(query);
            }

            self.query = query;
            self.c_pid = c_pid;
            self.c_ram = c_ram;
            self.c_cpu = c_cpu;
            self.c_gpu_mem = c_gpu_mem;
            self.c_gpu_util = c_gpu_util;
        }

        pub fn sample(&mut self, config: &Config) -> Vec<AnalyzedApp> {
            self.ensure_initialized();
            let processes = detect::enumerate_processes().unwrap_or_default();
            let window_meta = collect_window_meta(&processes);
            let mut raw_metrics: HashMap<u32, RawProcessMetric> = HashMap::new();

            if self.query != 0
                && unsafe { PdhCollectQueryData(self.query) } == ERROR_SUCCESS_U32
            {
                let mut instance_to_pid: HashMap<String, u32> = HashMap::new();
                if let Some(c_pid) = self.c_pid {
                    for (inst, pid_val) in read_counter_large(c_pid, &mut self.pdh_scratch) {
                        if pid_val > 0 && inst != "_Total" && inst != "Idle" {
                            let pid = pid_val as u32;
                            instance_to_pid.insert(inst, pid);
                            raw_metrics.entry(pid).or_insert_with(|| RawProcessMetric {
                                pid,
                                ..Default::default()
                            });
                        }
                    }
                }

                if let Some(c_ram) = self.c_ram {
                    for (inst, bytes) in read_counter_large(c_ram, &mut self.pdh_scratch) {
                        if bytes > 0 {
                            if let Some(&pid) = instance_to_pid.get(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.ram_bytes = bytes as u64;
                            }
                        }
                    }
                }

                if let Some(c_cpu) = self.c_cpu {
                    for (inst, pct) in read_counter_double(c_cpu, &mut self.pdh_scratch) {
                        if pct > 0.0 {
                            if let Some(&pid) = instance_to_pid.get(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.cpu_percent = (pct / self.logical_cpus).clamp(0.0, 100.0);
                            }
                        }
                    }
                }

                if let Some(c_gpu_mem) = self.c_gpu_mem {
                    for (inst, bytes) in read_counter_large(c_gpu_mem, &mut self.pdh_scratch) {
                        if bytes > 0 {
                            if let Some(pid) = parse_gpu_counter_pid(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.vram_bytes = rm.vram_bytes.saturating_add(bytes as u64);
                            }
                        }
                    }
                }

                if let Some(c_gpu_util) = self.c_gpu_util {
                    for (inst, pct) in read_counter_double(c_gpu_util, &mut self.pdh_scratch) {
                        if pct > 0.0 {
                            if let Some(pid) = parse_gpu_counter_pid(&inst) {
                                let rm = raw_metrics.entry(pid).or_insert_with(|| {
                                    RawProcessMetric {
                                        pid,
                                        ..Default::default()
                                    }
                                });
                                rm.gpu_percent = rm.gpu_percent.max(pct.clamp(0.0, 100.0));
                            }
                        }
                    }
                }
            }

            aggregate_and_classify(&processes, &raw_metrics, &window_meta, config)
        }
    }

    impl Drop for ProcessAnalyzer {
        fn drop(&mut self) {
            self.release_resources();
        }
    }
}

#[cfg(not(windows))]
mod stub_impl {
    use super::*;

    pub struct ProcessAnalyzer;

    impl ProcessAnalyzer {
        pub fn new() -> Self {
            Self
        }

        pub fn new_lazy() -> Self {
            Self
        }

        pub fn release_resources(&mut self) {}

        pub fn sample(&mut self, _config: &Config) -> Vec<AnalyzedApp> {
            Vec::new()
        }
    }
}

#[cfg(windows)]
pub use win_impl::ProcessAnalyzer;

#[cfg(not(windows))]
pub use stub_impl::ProcessAnalyzer;

impl Default for ProcessAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wddm_gpu_counter_pids() {
        assert_eq!(
            parse_gpu_counter_pid("pid_12345_luid_0x00000000_0x00010a4f_phys_0_eng_0_engtype_3D"),
            Some(12345)
        );
        assert_eq!(
            parse_gpu_counter_pid("pid_404_luid_0x00000000_0x0000d210_phys_0"),
            Some(404)
        );
        assert_eq!(parse_gpu_counter_pid("_Total"), None);
        assert_eq!(parse_gpu_counter_pid("pid_abc_luid"), None);
    }

    #[test]
    fn aggregates_identifies_friendly_names_and_filters_windows_internals() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("Discord.exe".to_string());
        cfg.kill_processes
            .iter_mut()
            .find(|r| r.name == "chrome.exe")
            .unwrap()
            .enabled = true;

        let processes = vec![
            RunningProcess {
                pid: 10,
                parent_pid: 0,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 11,
                parent_pid: 10,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 20,
                parent_pid: 0,
                name: "Discord.exe".to_string(),
            },
            RunningProcess {
                pid: 30,
                parent_pid: 0,
                name: "Spotify.exe".to_string(),
            },
            RunningProcess {
                pid: 40,
                parent_pid: 0,
                name: "MsMpEng.exe".to_string(),
            },
            RunningProcess {
                pid: 50,
                parent_pid: 0,
                name: "CustomTrayApp.exe".to_string(),
            },
            RunningProcess {
                pid: 60,
                parent_pid: 0,
                name: "SearchHost.exe".to_string(),
            },
            RunningProcess {
                pid: 70,
                parent_pid: 0,
                name: "tinybg.exe".to_string(),
            },
        ];

        let mut metrics = HashMap::new();
        metrics.insert(
            10,
            RawProcessMetric {
                pid: 10,
                ram_bytes: 300 * 1024 * 1024,
                cpu_percent: 2.0,
                gpu_percent: 5.0,
                vram_bytes: 120 * 1024 * 1024,
            },
        );
        metrics.insert(
            11,
            RawProcessMetric {
                pid: 11,
                ram_bytes: 500 * 1024 * 1024,
                cpu_percent: 3.5,
                gpu_percent: 8.0,
                vram_bytes: 80 * 1024 * 1024,
            },
        );
        metrics.insert(
            50,
            RawProcessMetric {
                pid: 50,
                ram_bytes: 30 * 1024 * 1024,
                cpu_percent: 0.2,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );
        metrics.insert(
            60,
            RawProcessMetric {
                pid: 60,
                ram_bytes: 120 * 1024 * 1024,
                cpu_percent: 1.0,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );
        metrics.insert(
            70,
            RawProcessMetric {
                pid: 70,
                ram_bytes: 5 * 1024 * 1024,
                cpu_percent: 0.0,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );

        let mut win_meta = HashMap::new();
        win_meta.insert(
            50,
            WindowMeta {
                has_visible_window: false,
                title: Some("Mon Utilitaire Tray".to_string()),
            },
        );

        let apps = aggregate_and_classify(&processes, &metrics, &win_meta, &cfg);

        let chrome = apps.iter().find(|a| a.normalized_name == "chrome").unwrap();
        assert_eq!(chrome.display_name, "Google Chrome");
        assert_eq!(chrome.app_role, "Navigateur");
        assert_eq!(chrome.status, AppStopStatus::KillEnabled);

        let discord = apps.iter().find(|a| a.normalized_name == "discord").unwrap();
        assert_eq!(discord.display_name, "Discord");
        assert_eq!(discord.status, AppStopStatus::Whitelisted);

        let custom = apps
            .iter()
            .find(|a| a.normalized_name == "customtrayapp")
            .unwrap();
        assert_eq!(custom.display_name, "Mon Utilitaire Tray");
        assert_eq!(custom.app_role, "App tray");
        assert_eq!(custom.status, AppStopStatus::StoppableCandidate);
        assert!(custom.stoppable);

        // SearchHost est dans la préliste STK : désormais classé StoppableCandidate (badge STK)
        let search_host = apps
            .iter()
            .find(|a| a.normalized_name == "searchhost")
            .unwrap();
        assert_eq!(search_host.status, AppStopStatus::StoppableCandidate);
        assert!(search_host.safe_to_kill);
        assert!(search_host.stoppable);

        let filtered = filter_apps(&apps, FilterMode::NonEssential);
        assert!(filtered.iter().any(|a| a.normalized_name == "chrome"));
        assert!(filtered.iter().any(|a| a.normalized_name == "customtrayapp"));
        assert!(filtered.iter().any(|a| a.normalized_name == "searchhost"));
        assert!(!filtered.iter().any(|a| a.normalized_name == "msmpeng"));

        let not_armed = filter_apps(&apps, FilterMode::NotArmed);
        assert!(!not_armed.iter().any(|a| a.normalized_name == "chrome"));
        assert!(not_armed.iter().any(|a| a.normalized_name == "customtrayapp"));
        assert!(!not_armed.iter().any(|a| a.normalized_name == "msmpeng"));

        // Processus STK léger (21 Mo / 0.7% CPU) comme nordsec-threatprotection-service
        let light_stk = vec![
            RunningProcess {
                pid: 80,
                parent_pid: 1,
                name: "nordsec-threatprotection-service.exe".to_string(),
            },
            RunningProcess {
                pid: 81,
                parent_pid: 1,
                name: "SearchIndexer.exe".to_string(),
            },
        ];
        let mut light_metrics = HashMap::new();
        light_metrics.insert(
            80,
            RawProcessMetric {
                pid: 80,
                ram_bytes: 21 * 1024 * 1024,
                cpu_percent: 0.7,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );
        light_metrics.insert(
            81,
            RawProcessMetric {
                pid: 81,
                ram_bytes: 18 * 1024 * 1024,
                cpu_percent: 0.2,
                gpu_percent: 0.0,
                vram_bytes: 0,
            },
        );
        let light_apps = aggregate_and_classify(&light_stk, &light_metrics, &HashMap::new(), &cfg);
        let nord = light_apps
            .iter()
            .find(|a| a.normalized_name == "nordsec-threatprotection-service")
            .unwrap();
        assert!(nord.safe_to_kill);
        assert_eq!(nord.status, AppStopStatus::StoppableCandidate);
        // SearchIndexer appartient à un service Windows (WSearch) : exclu d'Applications
        assert!(light_apps
            .iter()
            .all(|a| a.normalized_name != "searchindexer"));
    }

    #[test]
    fn stable_order_prevents_rows_from_jumping_across_updates() {
        let cfg = Config::default();
        let make_app = |name: &str, ram_mb: u64, cpu: f64| {
            let processes = vec![RunningProcess {
                pid: 100,
                parent_pid: 0,
                name: name.to_string(),
            }];
            let mut metrics = HashMap::new();
            metrics.insert(
                100,
                RawProcessMetric {
                    pid: 100,
                    ram_bytes: ram_mb * 1024 * 1024,
                    cpu_percent: cpu,
                    gpu_percent: 0.0,
                    vram_bytes: 0,
                },
            );
            aggregate_and_classify(&processes, &metrics, &HashMap::new(), &cfg)
                .into_iter()
                .next()
                .unwrap()
        };

        let snap1 = vec![
            make_app("chrome.exe", 500, 1.0),
            make_app("Spotify.exe", 200, 0.5),
        ];
        let mut pinned = Vec::new();
        let view1 = apply_stable_order(
            &mut pinned,
            &snap1,
            FilterMode::NonEssential,
            SortMode::Impact,
            false,
            false,
            &[],
        );
        assert_eq!(
            view1.iter().map(|a| a.normalized_name.as_str()).collect::<Vec<_>>(),
            vec!["chrome", "spotify"]
        );

        // Spotify pique en CPU + nouvelle app Discord arrive :
        // chrome et spotify NE DOIVENT PAS échanger de place, Discord s'ajoute en bas !
        let snap2 = vec![
            make_app("chrome.exe", 450, 0.2),
            make_app("Spotify.exe", 220, 40.0),
            make_app("Discord.exe", 900, 10.0),
        ];
        let view2 = apply_stable_order(
            &mut pinned,
            &snap2,
            FilterMode::NonEssential,
            SortMode::Impact,
            false,
            false,
            &view1,
        );
        assert_eq!(
            view2.iter().map(|a| a.normalized_name.as_str()).collect::<Vec<_>>(),
            vec!["chrome", "spotify", "discord"]
        );
        // Les valeurs sont bien mises à jour sur place
        assert_eq!(view2[1].ram_mb, 220);

        // Si keep_missing=true (survol souris) et Spotify disparaît, il reste à sa place
        let snap3 = vec![
            make_app("chrome.exe", 450, 0.2),
            make_app("Discord.exe", 900, 10.0),
        ];
        let view3 = apply_stable_order(
            &mut pinned,
            &snap3,
            FilterMode::NonEssential,
            SortMode::Impact,
            false,
            true,
            &view2,
        );
        assert_eq!(
            view3.iter().map(|a| a.normalized_name.as_str()).collect::<Vec<_>>(),
            vec!["chrome", "spotify", "discord"]
        );

        // Tri explicite (force_resort=true) réordonne par impact et purge les apps absentes
        let view4 = apply_stable_order(
            &mut pinned,
            &snap3,
            FilterMode::NonEssential,
            SortMode::Impact,
            true,
            false,
            &view3,
        );
        assert_eq!(
            view4.iter().map(|a| a.normalized_name.as_str()).collect::<Vec<_>>(),
            vec!["discord", "chrome"]
        );
    }

    #[test]
    fn hides_self_pid_descendants_and_dfwoptimizer_variants_from_all_filters() {
        let cfg = Config::default();
        let self_pid = std::process::id();
        let processes = vec![
            RunningProcess {
                pid: self_pid,
                parent_pid: 1,
                name: "renamed-host.exe".to_string(),
            },
            RunningProcess {
                pid: 99_991,
                parent_pid: self_pid,
                name: "child-helper.exe".to_string(),
            },
            RunningProcess {
                pid: 99_992,
                parent_pid: 1,
                name: "DFWOptimizer.exe".to_string(),
            },
            RunningProcess {
                pid: 99_993,
                parent_pid: 1,
                name: "DFWOptimiser.exe".to_string(),
            },
            RunningProcess {
                pid: 99_994,
                parent_pid: 1,
                name: "DFWOptimizer-cli.exe".to_string(),
            },
            RunningProcess {
                pid: 99_995,
                parent_pid: 1,
                name: "gamemode-gui.exe".to_string(),
            },
            RunningProcess {
                pid: 99_996,
                parent_pid: 1,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 99_997,
                parent_pid: 1,
                name: "DFWAudio.exe".to_string(),
            },
        ];
        let apps = aggregate_and_classify(&processes, &HashMap::new(), &HashMap::new(), &cfg);
        let all = filter_apps(&apps, FilterMode::All);
        let names: Vec<&str> = all.iter().map(|a| a.normalized_name.as_str()).collect();
        for forbidden in [
            "renamed-host",
            "child-helper",
            "dfwoptimizer",
            "dfwoptimiser",
            "dfwoptimizer-cli",
            "gamemode-gui",
        ] {
            assert!(!names.contains(&forbidden), "{forbidden} must be hidden");
        }
        assert!(names.contains(&"chrome"));
        assert!(names.contains(&"dfwaudio"));
    }

    #[test]
    fn lazy_analyzer_and_release_resources_are_safe() {
        let mut analyzer = ProcessAnalyzer::new_lazy();
        analyzer.release_resources();
        analyzer.release_resources();
    }

    #[test]
    fn aggregate_preserves_first_matching_kill_rule() {
        let mut cfg = Config::default();
        cfg.kill_processes.retain(|r| safety::normalize_process_name(&r.name) != "chrome");
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "chrome.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: false,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "CHROME.EXE".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });

        let processes = vec![RunningProcess {
            pid: 555,
            parent_pid: 1,
            name: "chrome.exe".to_string(),
        }];
        let apps = aggregate_and_classify(&processes, &HashMap::new(), &HashMap::new(), &cfg);
        let chrome = apps.iter().find(|a| a.normalized_name == "chrome").unwrap();
        assert_eq!(chrome.status, AppStopStatus::KillDisabled);
    }

    #[test]
    fn reclassify_apps_updates_statuses_instantly_without_os_calls() {
        let mut cfg = Config::default();
        cfg.kill_processes.retain(|r| safety::normalize_process_name(&r.name) != "chrome");
        let processes = vec![
            RunningProcess {
                pid: 100,
                parent_pid: 1,
                name: "chrome.exe".to_string(),
            },
            RunningProcess {
                pid: 101,
                parent_pid: 1,
                name: "MyCustomApp.exe".to_string(),
            },
        ];
        let base = aggregate_and_classify(&processes, &HashMap::new(), &HashMap::new(), &cfg);
        assert_eq!(
            base.iter().find(|a| a.normalized_name == "chrome").unwrap().status,
            AppStopStatus::StoppableCandidate
        );

        // Toggle kill ON
        cfg.kill_processes.push(crate::config::ProcessRule {
            name: "chrome.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        let r1 = reclassify_apps(&base, &cfg);
        assert_eq!(
            r1.iter().find(|a| a.normalized_name == "chrome").unwrap().status,
            AppStopStatus::KillEnabled
        );

        // Toggle kill OFF
        cfg.kill_processes.last_mut().unwrap().enabled = false;
        let r2 = reclassify_apps(&r1, &cfg);
        assert_eq!(
            r2.iter().find(|a| a.normalized_name == "chrome").unwrap().status,
            AppStopStatus::KillDisabled
        );

        // Add to whitelist
        cfg.whitelist_processes.push("chrome.exe".to_string());
        let r3 = reclassify_apps(&r2, &cfg);
        let c3 = r3.iter().find(|a| a.normalized_name == "chrome").unwrap();
        assert_eq!(c3.status, AppStopStatus::Whitelisted);
        assert!(!c3.stoppable);

        // Watch process marks as Protected
        cfg.watch_processes.push("MyCustomApp.exe".to_string());
        let r4 = reclassify_apps(&r3, &cfg);
        let m4 = r4.iter().find(|a| a.normalized_name == "mycustomapp").unwrap();
        assert!(matches!(m4.status, AppStopStatus::Protected(_)));
        assert_eq!(m4.app_role, "Protégé");
        assert!(!m4.stoppable);
    }
}
