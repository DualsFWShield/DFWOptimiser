//! Orchestration des optimisations (fermeture douce/relance de processus, services SCM, powercfg)
//! et implémentation du simulateur `--dry-run` ainsi que du restaurateur Windows.

use crate::config::{Config, ProcessRule, ResourceCategory};
use crate::detect::{self, RunningProcess};
use crate::memory_cleaner::{self, MemoryCleanReport};
use crate::metrics::ActionCounts;
use crate::network::{self, NetworkRollbackState, NetworkRuntime};
use crate::safety;
use crate::state::{self, RelaunchEntry, SessionSnapshot, SessionState, SnapshotApp, SystemRestorer};
use crate::win_utils;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

/// Résumé d'une activation réelle.
#[derive(Debug, Default)]
pub struct ActivationSummary {
    pub counts: ActionCounts,
    pub power_plan_summary: Option<String>,
    pub memory_clean_report: Option<MemoryCleanReport>,
    pub notes: Vec<String>,
}

/// Cible processus retenue en simulation `--dry-run`.
#[derive(Debug, Clone)]
pub struct DryRunProcess {
    pub pid: u32,
    pub name: String,
    pub category: ResourceCategory,
    pub force_kill: bool,
    pub relaunch_on_exit: bool,
}

/// Rapport complet de simulation `--dry-run`.
#[derive(Debug, Default)]
pub struct DryRunReport {
    pub elevated: bool,
    pub blocked_processes: Vec<(String, String)>,
    pub blocked_services: Vec<(String, String)>,
    pub whitelisted_processes: Vec<String>,
    pub target_processes: Vec<DryRunProcess>,
    pub target_services: Vec<String>,
    pub memory_clean_areas: Vec<String>,
    pub power_plan_note: String,
}

impl DryRunReport {
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        out.push_str("=== Simulation --dry-run (aucune modification effectuée) ===\n");
        out.push_str(&format!(
            "Élévation administrateur : {}\n",
            if self.elevated { "oui" } else { "non" }
        ));

        if !self.blocked_processes.is_empty() || !self.blocked_services.is_empty() {
            out.push_str("\nEntrées de config.json bloquées par la denylist :\n");
            for (name, reason) in &self.blocked_processes {
                out.push_str(&format!("  [BLOQUÉ processus] {name} ({reason})\n"));
            }
            for (name, reason) in &self.blocked_services {
                out.push_str(&format!("  [BLOQUÉ service]   {name} ({reason})\n"));
            }
        }

        if !self.whitelisted_processes.is_empty() {
            out.push_str("\nProcessus ignorés car en whitelist :\n");
            for name in &self.whitelisted_processes {
                out.push_str(&format!("  [WHITELIST] {name}\n"));
            }
        }

        out.push_str(&format!(
            "\nProcessus qui seraient fermés ({}) :\n",
            self.target_processes.len()
        ));
        if self.target_processes.is_empty() {
            out.push_str("  (aucun processus cible actif)\n");
        } else {
            for proc_target in &self.target_processes {
                out.push_str(&format!(
                    "  - {} (PID {}, catégorie: {}, force_kill: {}, relaunch_on_exit: {})\n",
                    proc_target.name,
                    proc_target.pid,
                    proc_target.category,
                    proc_target.force_kill,
                    proc_target.relaunch_on_exit
                ));
            }
        }

        out.push_str(&format!(
            "\nServices qui seraient arrêtés ({}) :\n",
            self.target_services.len()
        ));
        if !self.elevated {
            out.push_str("  [INFO] Non administrateur : l'arrêt des services serait ignoré.\n");
        } else if self.target_services.is_empty() {
            out.push_str("  (aucun service cible actuellement en cours d'exécution)\n");
        } else {
            for svc in &self.target_services {
                out.push_str(&format!("  - {svc}\n"));
            }
        }

        out.push_str(&format!("\nPlan d'alimentation : {}\n", self.power_plan_note));
        if self.memory_clean_areas.is_empty() {
            out.push_str("Nettoyeur RAM au démarrage du jeu : désactivé\n");
        } else {
            out.push_str(&format!(
                "Nettoyeur RAM au démarrage du jeu : {} zone(s) ({})",
                self.memory_clean_areas.len(),
                self.memory_clean_areas.join(", ")
            ));
        }
        out
    }

    pub fn print(&self) {
        println!("{}", self.format_report());
    }
}

/// Rassemble le PID courant, tout processus correspondant à DFWOptimizer/ses variantes,
/// ainsi que l'ensemble de leurs descendants.
fn collect_all_self_pids(running: &[RunningProcess]) -> HashSet<u32> {
    let mut roots: Vec<u32> = vec![std::process::id()];
    for p in running {
        if safety::is_self_process(&p.name) && !roots.contains(&p.pid) {
            roots.push(p.pid);
        }
    }
    let mut tree = detect::collect_descendant_pids(running, &roots);
    for pid in roots {
        tree.insert(pid);
    }
    tree
}

/// Défense en profondeur : identifie DFWOptimizer par PID, arbre de descendants, nom ou chemin d'exécutable.
fn is_self_pid_or_exe(
    pid: u32,
    proc_name: Option<&str>,
    self_tree: Option<&HashSet<u32>>,
) -> bool {
    if pid == std::process::id() {
        return true;
    }
    if self_tree.map(|t| t.contains(&pid)).unwrap_or(false) {
        return true;
    }
    if proc_name.map(safety::is_self_process).unwrap_or(false) {
        return true;
    }
    query_process_image_path(pid)
        .as_deref()
        .map(safety::is_self_executable_path)
        .unwrap_or(false)
}

/// Retourne la règle active correspondant au processus si et seulement s'il n'est pas
/// bloqué par la denylist ni par `watch_processes` ni par `whitelist_processes` ni égal au processus courant.
fn match_allowed_rule<'a>(
    proc_name: &str,
    pid: u32,
    config: &'a Config,
) -> Option<&'a ProcessRule> {
    if pid == std::process::id() || safety::is_self_process(proc_name) {
        return None;
    }
    if safety::is_process_denied(proc_name) {
        return None;
    }
    if safety::is_watched_process(proc_name, &config.watch_processes) {
        return None;
    }
    if config.detect_known_games && detect::is_known_game_process(proc_name) {
        return None;
    }
    if safety::is_whitelisted_process(proc_name, &config.whitelist_processes) {
        return None;
    }
    let normalized = safety::normalize_process_name(proc_name);
    config
        .kill_processes
        .iter()
        .find(|rule| rule.enabled && safety::normalize_process_name(&rule.name) == normalized)
}

/// Service Windows énuméré en direct via le Service Control Manager (SCM).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveWindowsService {
    pub name: String,
    pub display_name: String,
    pub running: bool,
    pub is_windows_service: bool,
    pub binary_exe_name: Option<String>,
}

/// Extrait le chemin d'exécutable normalisé (minuscules, `\`) depuis un `ImagePath` SCM.
pub fn extract_exe_path_from_image_path(image_path: &str) -> Option<String> {
    let trimmed = image_path.trim();
    if trimmed.is_empty() {
        return None;
    }
    let raw_exe = if let Some(rest) = trimmed.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(pos) = trimmed.to_ascii_lowercase().find(".exe") {
        &trimmed[..pos + 4]
    } else {
        trimmed.split_whitespace().next()?
    };
    let mut normalized = raw_exe.trim().replace('/', "\\").to_ascii_lowercase();
    if let Some(rest) = normalized.strip_prefix("\\systemroot\\") {
        normalized = format!(r"c:\windows\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("%systemroot%\\") {
        normalized = format!(r"c:\windows\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("%windir%\\") {
        normalized = format!(r"c:\windows\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("system32\\") {
        normalized = format!(r"c:\windows\system32\{rest}");
    } else if let Some(rest) = normalized.strip_prefix("syswow64\\") {
        normalized = format!(r"c:\windows\syswow64\{rest}");
    }
    Some(normalized)
}

/// Extrait uniquement le nom du fichier exécutable (ex. `SearchIndexer.exe`).
pub fn extract_exe_name_from_image_path(image_path: &str) -> Option<String> {
    let path = extract_exe_path_from_image_path(image_path)?;
    let name = path.rsplit('\\').next()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Détermine si un `ImagePath` SCM correspond à un vrai service Windows natif
/// (exclut `Program Files`, `WindowsApps`, `DriverStore\FileRepository` et stubs tiers connus).
pub fn is_windows_os_service_image_path(image_path: &str) -> bool {
    let Some(path) = extract_exe_path_from_image_path(image_path) else {
        return false;
    };
    let win_dir = std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .unwrap_or_else(|_| r"C:\Windows".to_string())
        .replace('/', "\\")
        .to_ascii_lowercase();
    let win_prefix = format!("{}\\", win_dir.trim_end_matches('\\'));
    let in_windows = path.starts_with(&win_prefix) || path.starts_with(r"c:\windows\");
    if !in_windows {
        return false;
    }
    if path.contains(r"\driverstore\filerepository\") {
        return false;
    }
    let exe_name = path.rsplit('\\').next().unwrap_or("");
    if matches!(
        exe_name,
        "wallpaperservice64.exe" | "wallpaperservice32.exe"
    ) {
        return false;
    }
    true
}

#[cfg(windows)]
fn read_service_image_path(service_name: &str) -> Option<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        REG_EXPAND_SZ, REG_SZ,
    };

    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    let subkey_w = win_utils::to_wide_null(&subkey);
    let value_w = win_utils::to_wide_null("ImagePath");
    unsafe {
        let mut hkey: HKEY = null_mut();
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey_w.as_ptr(),
            0,
            KEY_READ,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return None;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let rc = RegQueryValueExW(
            hkey,
            value_w.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        );
        let mut result = None;
        if rc == ERROR_SUCCESS && size > 0 && (kind == REG_SZ || kind == REG_EXPAND_SZ) {
            let mut buf = vec![0u16; (size as usize / 2) + 2];
            let mut real_size = (buf.len() * 2) as u32;
            let rc2 = RegQueryValueExW(
                hkey,
                value_w.as_ptr(),
                null(),
                &mut kind,
                buf.as_mut_ptr().cast::<u8>(),
                &mut real_size,
            );
            if rc2 == ERROR_SUCCESS {
                let s = win_utils::from_wide_null(&buf);
                if !s.trim().is_empty() {
                    result = Some(s);
                }
            }
        }
        RegCloseKey(hkey);
        result
    }
}

#[cfg(not(windows))]
fn read_service_image_path(_service_name: &str) -> Option<String> {
    None
}

/// Indique si le service SCM nommé appartient à Windows (lecture registre `ImagePath`,
/// sinon fallback sur la liste `SAFE_TO_KILL_SERVICES`).
pub fn is_windows_service_by_name(service_name: &str) -> bool {
    if let Some(image_path) = read_service_image_path(service_name) {
        is_windows_os_service_image_path(&image_path)
    } else {
        safety::is_safe_to_kill_service(service_name)
    }
}

fn service_metadata_cache() -> &'static Mutex<HashMap<String, (bool, Option<String>)>> {
    static CACHE: OnceLock<Mutex<HashMap<String, (bool, Option<String>)>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(windows)]
pub fn enumerate_windows_services() -> Vec<LiveWindowsService> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_RUNNING, SERVICE_STATE_ALL,
        SERVICE_WIN32,
    };

    let mut out = Vec::new();
    let mut raw_entries: Vec<(String, String, bool)> = Vec::new();
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return out;
        }
        let mut bytes_needed: u32 = 0;
        let mut count: u32 = 0;
        let mut resume: u32 = 0;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
        if bytes_needed == 0 {
            CloseServiceHandle(scm);
            return out;
        }
        let mut buffer = vec![0u8; bytes_needed as usize + 8192];
        resume = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_STATE_ALL,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
        if ok != 0 && count > 0 {
            let entries = std::slice::from_raw_parts(
                buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            );
            raw_entries.reserve(count as usize);
            for svc in entries {
                if svc.lpServiceName.is_null() {
                    continue;
                }
                let mut len = 0usize;
                while *svc.lpServiceName.add(len) != 0 {
                    len += 1;
                }
                let name = String::from_utf16_lossy(std::slice::from_raw_parts(
                    svc.lpServiceName,
                    len,
                ));
                if name.is_empty() {
                    continue;
                }
                let display_name = if !svc.lpDisplayName.is_null() {
                    let mut dlen = 0usize;
                    while *svc.lpDisplayName.add(dlen) != 0 {
                        dlen += 1;
                    }
                    let d = String::from_utf16_lossy(std::slice::from_raw_parts(
                        svc.lpDisplayName,
                        dlen,
                    ));
                    if d.trim().is_empty() {
                        name.clone()
                    } else {
                        d
                    }
                } else {
                    name.clone()
                };
                let running = svc.ServiceStatusProcess.dwCurrentState == SERVICE_RUNNING;
                raw_entries.push((name, display_name, running));
            }
        }
        CloseServiceHandle(scm);
    }

    let cache = service_metadata_cache();
    let mut new_entries: Vec<(String, (bool, Option<String>))> = Vec::new();
    let cached_snapshot: HashMap<String, (bool, Option<String>)> = cache
        .lock()
        .map(|g| {
            raw_entries
                .iter()
                .filter_map(|(name, _, _)| {
                    let key = safety::normalize_service_name(name);
                    g.get(&key).cloned().map(|val| (key, val))
                })
                .collect()
        })
        .unwrap_or_default();

    out.reserve(raw_entries.len());
    for (name, display_name, running) in raw_entries {
        let key = safety::normalize_service_name(&name);
        let (is_windows_service, binary_exe_name) = if let Some(hit) = cached_snapshot.get(&key) {
            hit.clone()
        } else {
            let image_path = read_service_image_path(&name);
            let is_win = image_path
                .as_deref()
                .map(is_windows_os_service_image_path)
                .unwrap_or_else(|| safety::is_safe_to_kill_service(&name));
            let exe = image_path
                .as_deref()
                .and_then(extract_exe_name_from_image_path);
            new_entries.push((key, (is_win, exe.clone())));
            (is_win, exe)
        };
        out.push(LiveWindowsService {
            name,
            display_name,
            running,
            is_windows_service,
            binary_exe_name,
        });
    }

    if !new_entries.is_empty() {
        if let Ok(mut guard) = cache.lock() {
            for (k, v) in new_entries {
                guard.entry(k).or_insert(v);
            }
        }
    }

    out.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    out
}

#[cfg(not(windows))]
pub fn enumerate_windows_services() -> Vec<LiveWindowsService> {
    Vec::new()
}

/// Détermine si une application réellement en cours d'exécution avant optimisation
/// doit être enregistrée dans le snapshot pour relance automatique.
///
/// Toute application bureau présente (premier plan OU arrière-plan) est éligible
/// dès lors que :
/// 1. la relance globale est activée ;
/// 2. elle n'est ni dans `relaunch_exclusions` ni console/helper/auto-respawn OS ;
/// 3. au moins un processus bureau du groupe tournait réellement (`!desktop_pids.is_empty()`).
pub fn is_app_eligible_for_relaunch(
    _norm_name: &str,
    desktop_pids: &[u32],
    rule: &ProcessRule,
    config: &Config,
) -> bool {
    should_relaunch_rule(rule, config) && !desktop_pids.is_empty()
}

/// Détermine la whitelist d'applications propre à TOUS les jeux actuellement détectés.
///
/// Retourne `(noms des jeux détectés joints par ", ", noms normalisés des processus à préserver)`.
/// Fusionne les whitelists de tous les jeux actifs correspondants.
pub fn active_game_whitelist(
    config: &Config,
    running: &[RunningProcess],
) -> (Option<String>, HashSet<String>) {
    let mut matched_games: Vec<String> = Vec::new();
    let mut seen_games: HashSet<String> = HashSet::new();
    let mut processes: HashSet<String> = HashSet::new();

    for proc_info in running {
        let norm = safety::normalize_process_name(&proc_info.name);
        if norm.is_empty() {
            continue;
        }
        // Le launcher League of Legends est assimilé au jeu : il active la whitelist du jeu
        // comme le vrai processus `League of Legends.exe`.
        let game_name = detect::canonical_game_name(&proc_info.name);
        let game_norm = safety::normalize_process_name(&game_name);
        if game_norm.is_empty() || seen_games.contains(&game_norm) {
            continue;
        }
        if let Some(entry) = config.game_whitelists.iter().find(|e| {
            let entry_norm = safety::normalize_process_name(&e.game);
            entry_norm == game_norm || entry_norm == norm
        }) {
            seen_games.insert(game_norm);
            matched_games.push(game_name);
            for p in &entry.processes {
                let pnorm = safety::normalize_process_name(p);
                if !pnorm.is_empty() {
                    processes.insert(pnorm);
                }
            }
        }
    }

    if matched_games.is_empty() {
        (None, processes)
    } else {
        (Some(matched_games.join(", ")), processes)
    }
}

/// Résultat d'un diagnostic de relance sans fermer ni relancer l'application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelaunchDiagnostic {
    pub app_name: String,
    pub ok: bool,
    pub running: bool,
    pub method: String,
    pub resolved_target: Option<String>,
    pub summary_fr: String,
}

/// Diagnostique si une application pourra être relancée proprement en fin de session,
/// sans la fermer ni lancer de doublon.
pub fn diagnose_relaunch(process_name: &str, config: &Config) -> RelaunchDiagnostic {
    let trimmed = process_name.trim();
    if let Some(reason) = safety::denylist_reason_process(trimmed) {
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: false,
            running: false,
            method: "Bloqué".to_string(),
            resolved_target: None,
            summary_fr: format!("'{trimmed}' est protégé par la denylist ({reason})."),
        };
    }
    if safety::is_os_auto_respawn_helper(trimmed)
        || safety::is_non_relaunchable_console_or_helper(trimmed)
    {
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: false,
            running: false,
            method: "Helper / console".to_string(),
            resolved_target: None,
            summary_fr: format!(
                "'{trimmed}' est un helper / console système : jamais relancé automatiquement."
            ),
        };
    }
    if !config.relaunch_all_closed_apps {
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: false,
            running: false,
            method: "Désactivé".to_string(),
            resolved_target: None,
            summary_fr: "La relance automatique globale est désactivée dans Paramètres."
                .to_string(),
        };
    }
    if is_relaunch_excluded(trimmed, config) {
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: false,
            running: false,
            method: "Exclu".to_string(),
            resolved_target: None,
            summary_fr: format!(
                "'{trimmed}' est exclue via « Ne pas relancer » (retirez l'exclusion pour la relancer)."
            ),
        };
    }

    let target_norm = safety::normalize_process_name(trimmed);
    let running_matches: Vec<RunningProcess> = detect::enumerate_processes()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| {
            safety::normalize_process_name(&p.name) == target_norm
                && win_utils::query_process_session_id(p.pid) != Some(0)
        })
        .collect();
    let is_running = !running_matches.is_empty();

    let mut resolved_aumid: Option<String> = None;
    let mut resolved_exe: Option<String> = None;
    if is_running {
        let refs: Vec<&RunningProcess> = running_matches.iter().collect();
        let vis = collect_visible_main_window_pids(&running_matches, None);
        let roots = find_group_root_pids(&refs, &vis);
        for &rpid in &roots {
            if resolved_aumid.is_none() {
                resolved_aumid = win_utils::query_process_aumid(rpid);
            }
            if resolved_exe.is_none() {
                resolved_exe = query_process_image_path(rpid);
            }
        }
        if resolved_aumid.is_none() {
            for p in &running_matches {
                if let Some(id) = win_utils::query_process_aumid(p.pid) {
                    resolved_aumid = Some(id);
                    break;
                }
            }
        }
        if resolved_exe.is_none() {
            for p in &running_matches {
                if let Some(path) = query_process_image_path(p.pid) {
                    resolved_exe = Some(path);
                    break;
                }
            }
        }
    } else {
        resolved_exe = win_utils::lookup_app_path_in_registry(trimmed);
    }

    if let Some(aumid) = resolved_aumid {
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: true,
            running: is_running,
            method: "Store / MSIX (AUMID)".to_string(),
            resolved_target: Some(aumid.clone()),
            summary_fr: format!("Prête (Store / MSIX) → {aumid}"),
        };
    }

    if let Some(raw_exe) = resolved_exe {
        let (final_exe, args) = win_utils::resolve_squirrel_launcher(&raw_exe)
            .unwrap_or_else(|| (raw_exe, Vec::new()));
        if !Path::new(&final_exe).exists() {
            return RelaunchDiagnostic {
                app_name: trimmed.to_string(),
                ok: false,
                running: is_running,
                method: "Introuvable".to_string(),
                resolved_target: Some(final_exe.clone()),
                summary_fr: format!("Chemin résolu introuvable sur disque : {final_exe}"),
            };
        }
        if args.is_empty() && win_utils::is_console_subsystem_exe(&final_exe) {
            return RelaunchDiagnostic {
                app_name: trimmed.to_string(),
                ok: false,
                running: is_running,
                method: "Console (CUI)".to_string(),
                resolved_target: Some(final_exe.clone()),
                summary_fr: format!(
                    "Exécutable console (CUI) ignoré pour éviter un terminal vide : {final_exe}"
                ),
            };
        }
        let method = if !args.is_empty() {
            "Squirrel (Update.exe) via Explorer COM"
        } else {
            "Win32 GUI via Explorer COM → Shell Token → ShellExecuteW"
        };
        let target_desc = if args.is_empty() {
            final_exe.clone()
        } else {
            format!("{final_exe} {}", args.join(" "))
        };
        let source = if is_running { "PID actif" } else { "registre App Paths" };
        return RelaunchDiagnostic {
            app_name: trimmed.to_string(),
            ok: true,
            running: is_running,
            method: method.to_string(),
            resolved_target: Some(target_desc.clone()),
            summary_fr: format!("Prête ({source}, {method}) → {target_desc}"),
        };
    }

    RelaunchDiagnostic {
        app_name: trimmed.to_string(),
        ok: false,
        running: is_running,
        method: "Non résolu".to_string(),
        resolved_target: None,
        summary_fr: format!(
            "'{trimmed}' n'est pas en cours et introuvable dans App Paths. Lancez-la une fois avant le mode jeu : son chemin sera capturé depuis son PID."
        ),
    }
}

/// Indique si une application figure dans la liste « Ne pas relancer » des paramètres.
pub fn is_relaunch_excluded(process_name: &str, config: &Config) -> bool {
    let target = safety::normalize_process_name(process_name);
    config
        .relaunch_exclusions
        .iter()
        .any(|entry| safety::normalize_process_name(entry) == target)
}

/// Indique si une application fermée doit être relancée automatiquement à la restauration.
///
/// `config.relaunch_all_closed_apps` (« Relancer auto à la fin ») agit comme interrupteur
/// maître global : quand il est actif, toute application détectée ouverte avant la fermeture
/// puis effectivement fermée est relancée, sauf si elle est listée dans
/// `config.relaunch_exclusions`, ou si c'est une console / un helper système non relançable.
pub fn should_relaunch_rule(rule: &ProcessRule, config: &Config) -> bool {
    config.relaunch_all_closed_apps
        && !safety::is_os_auto_respawn_helper(&rule.name)
        && !safety::is_non_relaunchable_console_or_helper(&rule.name)
        && !is_relaunch_excluded(&rule.name, config)
}

/// Retourne les PIDs racines d'un groupe de processus appartenant à la même application
/// (ceux dont le `parent_pid` n'est pas dans le groupe), en mettant les PIDs possédant une
/// fenêtre visible en tête.
pub fn find_group_root_pids(
    group_procs: &[&RunningProcess],
    visible_window_pids: &HashSet<u32>,
) -> Vec<u32> {
    let pid_set: HashSet<u32> = group_procs.iter().map(|p| p.pid).collect();
    let mut roots: Vec<u32> = group_procs
        .iter()
        .filter(|p| !pid_set.contains(&p.parent_pid))
        .map(|p| p.pid)
        .collect();
    if roots.is_empty() {
        roots = group_procs.iter().map(|p| p.pid).collect();
    }
    roots.sort_by_key(|pid| (!visible_window_pids.contains(pid), *pid));
    roots
}

/// Structure GUID compatible ABI Win32 (`powrprof.dll`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PowerGuid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

fn parse_guid_struct(s: &str) -> Option<PowerGuid> {
    let t = s.trim();
    if !win_utils::is_valid_guid(t) {
        return None;
    }
    let data1 = u32::from_str_radix(&t[0..8], 16).ok()?;
    let data2 = u16::from_str_radix(&t[9..13], 16).ok()?;
    let data3 = u16::from_str_radix(&t[14..18], 16).ok()?;
    let mut data4 = [0u8; 8];
    data4[0] = u8::from_str_radix(&t[19..21], 16).ok()?;
    data4[1] = u8::from_str_radix(&t[21..23], 16).ok()?;
    for i in 0..6 {
        let start = 24 + i * 2;
        data4[2 + i] = u8::from_str_radix(&t[start..start + 2], 16).ok()?;
    }
    Some(PowerGuid {
        data1,
        data2,
        data3,
        data4,
    })
}

fn format_guid_struct(g: &PowerGuid) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7],
    )
}

#[cfg(windows)]
mod powrprof_native {
    use super::{format_guid_struct, parse_guid_struct, PowerGuid};
    use crate::win_utils;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    const ACCESS_SCHEME: u32 = 16;
    const ERROR_NO_MORE_ITEMS_U32: u32 = 259;

    type FnPowerGetActiveScheme =
        unsafe extern "system" fn(*const c_void, *mut *mut PowerGuid) -> u32;
    type FnPowerEnumerate = unsafe extern "system" fn(
        *const c_void,
        *const PowerGuid,
        *const PowerGuid,
        u32,
        u32,
        *mut u8,
        *mut u32,
    ) -> u32;
    type FnPowerSetActiveScheme =
        unsafe extern "system" fn(*const c_void, *const PowerGuid) -> u32;

    struct PowrProfApi {
        get_active: FnPowerGetActiveScheme,
        enumerate: FnPowerEnumerate,
        set_active: FnPowerSetActiveScheme,
    }

    // Les pointeurs de fonction Win32 sont immuables et sûrs à partager entre threads.
    unsafe impl Send for PowrProfApi {}
    unsafe impl Sync for PowrProfApi {}

    fn api() -> Option<&'static PowrProfApi> {
        static API: OnceLock<Option<PowrProfApi>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let dll = win_utils::to_wide_null("powrprof.dll");
            let module = LoadLibraryW(dll.as_ptr());
            if module.is_null() {
                return None;
            }
            let get_active_p = GetProcAddress(module, b"PowerGetActiveScheme\0".as_ptr())?;
            let enumerate_p = GetProcAddress(module, b"PowerEnumerate\0".as_ptr())?;
            let set_active_p = GetProcAddress(module, b"PowerSetActiveScheme\0".as_ptr())?;
            Some(PowrProfApi {
                get_active: std::mem::transmute::<_, FnPowerGetActiveScheme>(get_active_p),
                enumerate: std::mem::transmute::<_, FnPowerEnumerate>(enumerate_p),
                set_active: std::mem::transmute::<_, FnPowerSetActiveScheme>(set_active_p),
            })
        })
        .as_ref()
    }

    pub fn get_active_scheme() -> Option<Result<String, String>> {
        let a = api()?;
        let mut ptr: *mut PowerGuid = null_mut();
        let rc = unsafe { (a.get_active)(null(), &mut ptr) };
        if rc != ERROR_SUCCESS || ptr.is_null() {
            if !ptr.is_null() {
                unsafe { LocalFree(ptr.cast()) };
            }
            return Some(Err(format!("PowerGetActiveScheme code {rc}")));
        }
        let guid = unsafe { *ptr };
        unsafe { LocalFree(ptr.cast()) };
        Some(Ok(format_guid_struct(&guid)))
    }

    pub fn list_schemes() -> Option<Result<Vec<String>, String>> {
        let a = api()?;
        let mut out = Vec::new();
        let mut idx = 0u32;
        loop {
            let mut guid = PowerGuid {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            };
            let mut size = std::mem::size_of::<PowerGuid>() as u32;
            let rc = unsafe {
                (a.enumerate)(
                    null(),
                    null(),
                    null(),
                    ACCESS_SCHEME,
                    idx,
                    (&mut guid as *mut PowerGuid).cast::<u8>(),
                    &mut size,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS_U32 {
                break;
            }
            if rc != ERROR_SUCCESS {
                return Some(Err(format!("PowerEnumerate code {rc}")));
            }
            out.push(format_guid_struct(&guid));
            idx += 1;
            if idx > 1024 {
                break;
            }
        }
        Some(Ok(out))
    }

    pub fn set_active_scheme(guid_str: &str) -> Option<Result<(), String>> {
        let a = api()?;
        let guid = parse_guid_struct(guid_str)?;
        let rc = unsafe { (a.set_active)(null(), &guid) };
        if rc == ERROR_SUCCESS {
            Some(Ok(()))
        } else {
            Some(Err(format!("PowerSetActiveScheme code {rc}")))
        }
    }
}

/// Lit le GUID du plan d'alimentation actuellement actif via `powrprof.dll` (fallback `powercfg`).
pub fn get_active_power_plan_guid() -> Result<String, String> {
    #[cfg(windows)]
    if let Some(Ok(guid)) = powrprof_native::get_active_scheme() {
        return Ok(guid);
    }

    let output = win_utils::run_hidden_command("powercfg", &["/getactivescheme"])?;
    if !output.status.success() {
        return Err(format!(
            "powercfg /getactivescheme a échoué (code {:?})",
            output.status.code()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    win_utils::extract_guids(&text)
        .into_iter()
        .next()
        .ok_or_else(|| "Aucun GUID trouvé dans la sortie de powercfg /getactivescheme".to_string())
}

/// Liste tous les GUIDs de plans d'alimentation disponibles via `powrprof.dll` (fallback `powercfg`).
pub fn list_power_plan_guids() -> Result<Vec<String>, String> {
    #[cfg(windows)]
    if let Some(Ok(list)) = powrprof_native::list_schemes() {
        return Ok(list);
    }

    let output = win_utils::run_hidden_command("powercfg", &["/list"])?;
    if !output.status.success() {
        return Err(format!(
            "powercfg /list a échoué (code {:?})",
            output.status.code()
        ));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(win_utils::extract_guids(&text))
}

/// Active un plan d'alimentation par GUID via `powrprof.dll` (fallback `powercfg`).
pub fn set_power_plan_guid(guid: &str) -> Result<(), String> {
    if !win_utils::is_valid_guid(guid) {
        return Err(format!("GUID de plan d'alimentation invalide : '{guid}'"));
    }
    let normalized = guid.trim().to_ascii_lowercase();
    #[cfg(windows)]
    if let Some(Ok(())) = powrprof_native::set_active_scheme(&normalized) {
        return Ok(());
    }

    let output = win_utils::run_hidden_command("powercfg", &["/setactive", &normalized])?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "powercfg /setactive {normalized} a échoué (code {:?}) : {}",
            output.status.code(),
            stderr.trim()
        ));
    }
    Ok(())
}

// ---------- Implémentations Win32 réelles ----------

#[cfg(windows)]
fn query_process_image_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_INSUFFICIENT_BUFFER};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut stack_buf = [0u16; 512];
        let mut size = stack_buf.len() as u32;
        if QueryFullProcessImageNameW(handle, 0, stack_buf.as_mut_ptr(), &mut size) != 0 && size > 0
        {
            CloseHandle(handle);
            return Some(String::from_utf16_lossy(&stack_buf[..size as usize]));
        }
        if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
            CloseHandle(handle);
            return None;
        }
        let mut result = None;
        for cap in [4096usize, 32768usize] {
            let mut heap_buf = vec![0u16; cap];
            let mut hsize = heap_buf.len() as u32;
            if QueryFullProcessImageNameW(handle, 0, heap_buf.as_mut_ptr(), &mut hsize) != 0
                && hsize > 0
            {
                result = Some(String::from_utf16_lossy(&heap_buf[..hsize as usize]));
                break;
            }
            if GetLastError() != ERROR_INSUFFICIENT_BUFFER {
                break;
            }
        }
        CloseHandle(handle);
        result
    }
}

#[cfg(windows)]
struct VisibleWindowCtx {
    pids: HashSet<u32>,
    target_filter: Option<HashSet<u32>>,
    uwp_host_pids: HashSet<u32>,
    send_close: bool,
    sent_count: usize,
}

#[cfg(windows)]
struct UwpChildPidCtx {
    host_pid: u32,
    child_pid: Option<u32>,
}

#[cfg(windows)]
unsafe extern "system" fn find_uwp_child_pid_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;

    let ctx = &mut *(lparam as *mut UwpChildPidCtx);
    let mut pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut pid);
    if pid != 0 && pid != ctx.host_pid {
        ctx.child_pid = Some(pid);
        return 0;
    }
    1
}

#[cfg(windows)]
unsafe extern "system" fn enum_top_level_visible_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::RECT;
    use windows_sys::Win32::Graphics::Dwm::{DwmGetWindowAttribute, DWMWA_CLOAKED};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumChildWindows, GetParent, GetWindow, GetWindowLongW, GetWindowRect,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, PostMessageW, GWL_EXSTYLE, GW_OWNER,
        WM_CLOSE, WS_EX_APPWINDOW, WS_EX_TOOLWINDOW,
    };

    let ctx = &mut *(lparam as *mut VisibleWindowCtx);
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    // Ignore les fenêtres enfants, popups secondaires et tool windows possédées
    if !GetParent(hwnd).is_null() || !GetWindow(hwnd, GW_OWNER).is_null() {
        return 1;
    }
    // Exclut uniquement les apps UWP suspendues (DWM_CLOAKED_APP = 1), tout en gardant
    // les fenêtres sur un autre bureau virtuel (DWM_CLOAKED_SHELL = 2) afin de leur envoyer WM_CLOSE.
    let mut cloaked: u32 = 0;
    let hr = DwmGetWindowAttribute(
        hwnd,
        DWMWA_CLOAKED as u32,
        (&mut cloaked as *mut u32).cast::<c_void>(),
        std::mem::size_of::<u32>() as u32,
    );
    if hr == 0 && (cloaked & 1) != 0 {
        return 1;
    }
    // Exclut les tool windows flottantes sans bouton barre des tâches
    let ex_style = GetWindowLongW(hwnd, GWL_EXSTYLE);
    if (ex_style & WS_EX_TOOLWINDOW as i32) != 0 && (ex_style & WS_EX_APPWINDOW as i32) == 0 {
        return 1;
    }
    // Une fenêtre minimisée est bien ouverte ; sinon elle doit avoir des dimensions réelles
    if IsIconic(hwnd) == 0 {
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 0,
            bottom: 0,
        };
        if GetWindowRect(hwnd, &mut rect) == 0 {
            return 1;
        }
        if (rect.right - rect.left) <= 1 || (rect.bottom - rect.top) <= 1 {
            return 1;
        }
    }

    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == 0 {
        return 1;
    }
    // Résolution des apps Microsoft Store / UWP hébergées dans ApplicationFrameHost.exe
    let mut resolved_pid = win_pid;
    if ctx.uwp_host_pids.contains(&win_pid) {
        let mut child_ctx = UwpChildPidCtx {
            host_pid: win_pid,
            child_pid: None,
        };
        EnumChildWindows(
            hwnd,
            Some(find_uwp_child_pid_cb),
            (&mut child_ctx as *mut UwpChildPidCtx) as windows_sys::Win32::Foundation::LPARAM,
        );
        if let Some(child_pid) = child_ctx.child_pid {
            resolved_pid = child_pid;
        }
    }
    let matched = match &ctx.target_filter {
        Some(filter) => filter.contains(&resolved_pid) || filter.contains(&win_pid),
        None => true,
    };
    if matched {
        ctx.pids.insert(resolved_pid);
        let self_pid = std::process::id();
        if ctx.send_close && win_pid != self_pid && resolved_pid != self_pid {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            ctx.sent_count += 1;
        }
    }
    1
}

#[cfg(windows)]
fn collect_visible_main_window_pids(
    running: &[RunningProcess],
    filter: Option<&HashSet<u32>>,
) -> HashSet<u32> {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    let uwp_host_pids: HashSet<u32> = running
        .iter()
        .filter(|p| safety::normalize_process_name(&p.name) == "applicationframehost")
        .map(|p| p.pid)
        .collect();
    let mut ctx = VisibleWindowCtx {
        pids: HashSet::new(),
        target_filter: filter.cloned(),
        uwp_host_pids,
        send_close: false,
        sent_count: 0,
    };
    unsafe {
        EnumWindows(
            Some(enum_top_level_visible_cb),
            (&mut ctx as *mut VisibleWindowCtx) as LPARAM,
        );
    }
    ctx.pids
}

#[cfg(windows)]
fn send_wm_close_to_main_windows_fast(
    filtered_targets: &HashSet<u32>,
    uwp_host_pids: &HashSet<u32>,
) -> usize {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    if filtered_targets.is_empty() {
        return 0;
    }
    let mut ctx = VisibleWindowCtx {
        pids: HashSet::new(),
        target_filter: Some(filtered_targets.clone()),
        uwp_host_pids: uwp_host_pids.clone(),
        send_close: true,
        sent_count: 0,
    };
    unsafe {
        EnumWindows(
            Some(enum_top_level_visible_cb),
            (&mut ctx as *mut VisibleWindowCtx) as LPARAM,
        );
    }
    ctx.sent_count
}

#[cfg(windows)]
fn running_pid_set() -> HashSet<u32> {
    detect::enumerate_processes()
        .map(|list| list.into_iter().map(|p| p.pid).collect())
        .unwrap_or_default()
}

#[cfg(windows)]
fn terminate_pid_checked(pid: u32, self_tree: &HashSet<u32>) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

    if pid <= 4 || pid == std::process::id() || self_tree.contains(&pid) {
        return false;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let ok = TerminateProcess(handle, 1);
        CloseHandle(handle);
        ok != 0
    }
}

/// Attend la sortie d'un ensemble de PIDs via `WaitForMultipleObjects` sur handles `SYNCHRONIZE`
/// (blocs <= 64) avec repli adaptatif (25ms -> 50ms -> 100ms) plafonné à `timeout`.
#[cfg(windows)]
fn wait_for_pids_exit(pids: &HashSet<u32>, timeout: std::time::Duration) -> HashSet<u32> {
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Threading::{
        OpenProcess, WaitForMultipleObjects, WaitForSingleObject, PROCESS_SYNCHRONIZE,
    };

    if pids.is_empty() || timeout.is_zero() {
        return running_pid_set();
    }

    let mut handles: Vec<(u32, HANDLE)> = Vec::with_capacity(pids.len());
    let mut unmonitored: Vec<u32> = Vec::new();
    for &pid in pids {
        if pid <= 4 {
            continue;
        }
        let h = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) };
        if !h.is_null() {
            handles.push((pid, h));
        } else {
            unmonitored.push(pid);
        }
    }

    let deadline = Instant::now() + timeout;
    let mut step_ms: u64 = 25;

    while (!handles.is_empty() || !unmonitored.is_empty()) && Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }

        if unmonitored.is_empty() && !handles.is_empty() && handles.len() <= 64 {
            let raw: Vec<HANDLE> = handles.iter().map(|&(_, h)| h).collect();
            let wait_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
            let rc = unsafe { WaitForMultipleObjects(raw.len() as u32, raw.as_ptr(), 1, wait_ms) };
            if rc.wrapping_sub(WAIT_OBJECT_0) < raw.len() as u32 {
                // Tous les handles sont signalés : tous les processus ont quitté.
                break;
            }
            // Délai expiré ou erreur : sort et vérifie via running_pid_set().
            break;
        }

        // > 64 handles ou PIDs non ouverts : attente en chunks / polling adaptatif.
        let mut still_alive = Vec::with_capacity(handles.len());
        for (pid, h) in handles {
            let rc = unsafe { WaitForSingleObject(h, 0) };
            if rc == WAIT_OBJECT_0 {
                unsafe { CloseHandle(h) };
            } else {
                still_alive.push((pid, h));
            }
        }
        handles = still_alive;

        if !unmonitored.is_empty() {
            let snap = running_pid_set();
            unmonitored.retain(|pid| snap.contains(pid));
        }
        if handles.is_empty() && unmonitored.is_empty() {
            break;
        }

        let sleep_dur = Duration::from_millis(step_ms).min(remaining);
        if !handles.is_empty() && handles.len() <= 64 && unmonitored.is_empty() {
            continue;
        }
        let chunk_len = handles.len().min(64);
        if chunk_len > 0 && unmonitored.is_empty() {
            let raw: Vec<HANDLE> = handles[..chunk_len].iter().map(|&(_, h)| h).collect();
            let wait_ms = sleep_dur.as_millis().min(u32::MAX as u128) as u32;
            unsafe {
                let _ = WaitForMultipleObjects(raw.len() as u32, raw.as_ptr(), 0, wait_ms);
            }
        } else {
            std::thread::sleep(sleep_dur);
        }
        step_ms = (step_ms * 2).min(100);
    }

    for (_, h) in handles {
        unsafe { CloseHandle(h) };
    }
    running_pid_set()
}

struct TargetGroup<'a> {
    norm_name: String,
    display_name: String,
    rule: &'a ProcessRule,
    pids: Vec<u32>,
    root_pids: Vec<u32>,
}

/// Associe chaque PID de service Windows actif (`SERVICE_WIN32_OWN_PROCESS`) à son nom SCM.
#[cfg(windows)]
fn map_own_process_service_pids() -> HashMap<u32, String> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
        SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
        SERVICE_WIN32_OWN_PROCESS,
    };

    let mut map = HashMap::new();
    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_ENUMERATE_SERVICE,
        );
        if scm.is_null() {
            return map;
        }
        let mut bytes_needed: u32 = 0;
        let mut count: u32 = 0;
        let mut resume: u32 = 0;
        let _ = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            std::ptr::null_mut(),
            0,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
        if bytes_needed == 0 {
            CloseServiceHandle(scm);
            return map;
        }
        let mut buffer = vec![0u8; bytes_needed as usize + 4096];
        resume = 0;
        let ok = EnumServicesStatusExW(
            scm,
            SC_ENUM_PROCESS_INFO,
            SERVICE_WIN32,
            SERVICE_ACTIVE,
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut bytes_needed,
            &mut count,
            &mut resume,
            std::ptr::null(),
        );
        if ok != 0 && count > 0 {
            let entries = std::slice::from_raw_parts(
                buffer.as_ptr() as *const ENUM_SERVICE_STATUS_PROCESSW,
                count as usize,
            );
            for svc in entries {
                let ssp = svc.ServiceStatusProcess;
                if (ssp.dwServiceType & SERVICE_WIN32_OWN_PROCESS) != 0
                    && ssp.dwProcessId > 4
                    && !svc.lpServiceName.is_null()
                {
                    let mut len = 0usize;
                    while *svc.lpServiceName.add(len) != 0 {
                        len += 1;
                    }
                    let slice = std::slice::from_raw_parts(svc.lpServiceName, len);
                    let svc_name = String::from_utf16_lossy(slice);
                    if !svc_name.is_empty() {
                        map.insert(ssp.dwProcessId, svc_name);
                    }
                }
            }
        }
        CloseServiceHandle(scm);
    }
    map
}

#[cfg(not(windows))]
fn map_own_process_service_pids() -> HashMap<u32, String> {
    HashMap::new()
}

/// Ferme des groupes d'applications proprement sans laisser de processus enfants orphelins :
/// 1. Envoie `WM_CLOSE` uniquement aux fenêtres principales top-level visibles.
/// 2. Attend `graceful_timeout_secs` (uniquement si `sent > 0`, via `WaitForMultipleObjects`).
/// 3. Si un groupe a `force_kill == true` OU n'a plus aucune fenêtre visible (ex. Spotify réduit en tray,
///    ou helper orphelin après fermeture de la fenêtre), termine **tous** les PIDs restants du groupe.
/// 4. Ne marque un groupe comme fermé que si **zéro** PID racine ne tourne encore.
#[cfg(windows)]
fn close_target_groups(
    groups: &[TargetGroup<'_>],
    initial_running: &[RunningProcess],
    self_tree: &HashSet<u32>,
    graceful_timeout_secs: u64,
    verbose: bool,
) -> (HashSet<String>, HashSet<u32>, Vec<String>) {
    use std::time::Duration;

    let mut safe_groups: Vec<(&TargetGroup<'_>, Vec<u32>)> = Vec::new();
    let mut all_target_pids = HashSet::new();

    for group in groups {
        if safety::is_self_process(&group.display_name)
            || safety::is_process_denied(&group.display_name)
        {
            continue;
        }
        let pids: Vec<u32> = group
            .pids
            .iter()
            .copied()
            .filter(|&pid| {
                pid > 4 && !is_self_pid_or_exe(pid, Some(&group.display_name), Some(self_tree))
            })
            .collect();
        if pids.is_empty() {
            continue;
        }
        for &pid in &pids {
            all_target_pids.insert(pid);
        }
        safe_groups.push((group, pids));
    }

    if safe_groups.is_empty() {
        return (HashSet::new(), HashSet::new(), Vec::new());
    }

    let uwp_host_pids: HashSet<u32> = initial_running
        .iter()
        .filter(|p| safety::normalize_process_name(&p.name) == "applicationframehost")
        .map(|p| p.pid)
        .collect();

    // Phase 1 : WM_CLOSE uniquement sur les fenêtres principales visibles (réutilise snapshot & self_tree).
    let initial_visible = collect_visible_main_window_pids(initial_running, Some(&all_target_pids));
    let sent = send_wm_close_to_main_windows_fast(&all_target_pids, &uwp_host_pids);
    if verbose {
        println!("[VERBOSE] WM_CLOSE envoyé à {sent} fenêtre(s) principale(s) visible(s).");
    }

    // Si aucune fenêtre visible n'a reçu WM_CLOSE, saute l'attente gracieuse vers Phase 2.
    let mut alive = if sent > 0 && graceful_timeout_secs > 0 {
        wait_for_pids_exit(&all_target_pids, Duration::from_secs(graceful_timeout_secs))
    } else {
        running_pid_set()
    };

    // Courte grâce supplémentaire si une fenêtre visible vient juste de se fermer (ex. flush disque)
    let remaining_pids: HashSet<u32> = all_target_pids
        .iter()
        .copied()
        .filter(|pid| alive.contains(pid))
        .collect();
    let (visible_after_wait, now_running_opt) = if sent > 0 && !remaining_pids.is_empty() {
        let now_running = detect::enumerate_processes().unwrap_or_default();
        let vis = collect_visible_main_window_pids(&now_running, Some(&remaining_pids));
        (vis, Some(now_running))
    } else {
        (HashSet::new(), None)
    };
    let just_hid_window = sent > 0
        && safe_groups.iter().any(|(_, pids)| {
            let had_vis = pids.iter().any(|p| initial_visible.contains(p));
            let has_vis = pids.iter().any(|p| visible_after_wait.contains(p));
            let still_alive = pids.iter().any(|p| alive.contains(p));
            had_vis && !has_vis && still_alive
        });
    if just_hid_window {
        alive = wait_for_pids_exit(&remaining_pids, Duration::from_millis(500));
    }

    // Phase 2 : terminaison propre des groupes complets (tray/background ou force_kill)
    let remaining_pids_phase2: HashSet<u32> = all_target_pids
        .iter()
        .copied()
        .filter(|pid| alive.contains(pid))
        .collect();
    let visible_phase2 = if !remaining_pids_phase2.is_empty() {
        if sent == 0 {
            initial_visible.clone()
        } else if !just_hid_window {
            visible_after_wait
        } else if let Some(ref now_running) = now_running_opt {
            collect_visible_main_window_pids(now_running, Some(&remaining_pids_phase2))
        } else {
            let now_running = detect::enumerate_processes().unwrap_or_default();
            collect_visible_main_window_pids(&now_running, Some(&remaining_pids_phase2))
        }
    } else {
        HashSet::new()
    };

    let mut forced_pids = HashSet::new();
    let mut notes = Vec::new();
    for (group, pids) in &safe_groups {
        let alive_in_group: Vec<u32> = pids
            .iter()
            .copied()
            .filter(|pid| alive.contains(pid))
            .collect();
        if alive_in_group.is_empty() {
            continue;
        }
        let has_visible_now = alive_in_group.iter().any(|p| visible_phase2.contains(p));
        let should_force = group.rule.force_kill || !has_visible_now;

        if should_force {
            if verbose {
                println!(
                    "[VERBOSE] Fermeture forcée du groupe '{}' ({} processus restant(s), fenêtre visible: {has_visible_now}).",
                    group.display_name,
                    alive_in_group.len()
                );
            }
            for pid in alive_in_group {
                if terminate_pid_checked(pid, self_tree) {
                    forced_pids.insert(pid);
                }
            }
        } else {
            let note = format!(
                "{} est resté ouvert (fenêtre visible active en mode Doux) — activez Force si nécessaire",
                group.display_name
            );
            if verbose {
                println!("[VERBOSE] {note}");
            }
            notes.push(note);
        }
    }

    // Phase 3 : attente événementielle jusqu'à 2,4 s pour laisser les arbres Chromium/Electron sortir
    if !forced_pids.is_empty() {
        alive = wait_for_pids_exit(&forced_pids, Duration::from_millis(2400));
    }

    let mut closed_groups = HashSet::new();
    let mut closed_pids = HashSet::new();
    for (group, pids) in &safe_groups {
        let mut all_gone = true;
        for &pid in pids {
            if alive.contains(&pid) {
                all_gone = false;
            } else {
                closed_pids.insert(pid);
            }
        }
        let roots_gone = !group.root_pids.is_empty()
            && group.root_pids.iter().all(|pid| !alive.contains(pid));
        if all_gone || roots_gone {
            closed_groups.insert(group.norm_name.clone());
        } else if group.rule.force_kill {
            notes.push(format!(
                "{} n'a pas pu être fermé complètement (accès refusé ou processus protégé)",
                group.display_name
            ));
        }
    }

    (closed_groups, closed_pids, notes)
}

#[cfg(windows)]
fn is_service_running_win32(service_name: &str) -> Result<bool, String> {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    let wide_name = win_utils::to_wide_null(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("Impossible d'ouvrir le gestionnaire de services (SCM)".to_string());
        }
        let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            CloseServiceHandle(scm);
            return Ok(false);
        }

        let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut bytes_needed: u32 = 0;
        let ok = QueryServiceStatusEx(
            service,
            SC_STATUS_PROCESS_INFO,
            (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut bytes_needed,
        );
        CloseServiceHandle(service);
        CloseServiceHandle(scm);

        if ok == 0 {
            return Err(format!(
                "QueryServiceStatusEx a échoué pour '{service_name}'"
            ));
        }
        Ok(ssp.dwCurrentState == SERVICE_RUNNING)
    }
}

#[cfg(windows)]
fn filter_running_services_win32(service_names: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
        SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
    };

    if service_names.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let mut running = Vec::new();
    let mut errors = Vec::new();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            let msg = "Impossible d'ouvrir le gestionnaire de services (SCM)".to_string();
            for name in service_names {
                errors.push((name.clone(), msg.clone()));
            }
            return (running, errors);
        }
        for name in service_names {
            let wide_name = win_utils::to_wide_null(name);
            let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS);
            if service.is_null() {
                continue;
            }
            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed: u32 = 0;
            let ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            CloseServiceHandle(service);
            if ok == 0 {
                errors.push((
                    name.clone(),
                    format!("QueryServiceStatusEx a échoué pour '{name}'"),
                ));
            } else if ssp.dwCurrentState == SERVICE_RUNNING {
                running.push(name.clone());
            }
        }
        CloseServiceHandle(scm);
    }
    (running, errors)
}

#[cfg(windows)]
fn stop_services_batch_win32(service_names: &[String]) -> Vec<(String, Result<bool, String>)> {
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP,
        SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_PROCESS,
        SERVICE_STOP, SERVICE_STOPPED,
    };

    if service_names.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<Result<bool, String>>> = vec![None; service_names.len()];
    let mut pending: Vec<(usize, SC_HANDLE)> = Vec::new();

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return service_names
                .iter()
                .map(|n| {
                    (
                        n.clone(),
                        Err("OpenSCManagerW a échoué (droits administrateur requis)".to_string()),
                    )
                })
                .collect();
        }

        for (idx, service_name) in service_names.iter().enumerate() {
            if safety::is_service_denied(service_name) {
                results[idx] = Some(Err(format!(
                    "Service '{service_name}' bloqué par la denylist"
                )));
                continue;
            }
            let wide_name = win_utils::to_wide_null(service_name);
            let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_STOP);
            if service.is_null() {
                results[idx] = Some(Err(format!(
                    "Service '{service_name}' introuvable ou accès refusé"
                )));
                continue;
            }

            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed: u32 = 0;
            let query_ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            if query_ok == 0 {
                CloseServiceHandle(service);
                results[idx] = Some(Err(format!(
                    "QueryServiceStatusEx a échoué pour '{service_name}'"
                )));
                continue;
            }
            if ssp.dwCurrentState != SERVICE_RUNNING {
                CloseServiceHandle(service);
                results[idx] = Some(Ok(false));
                continue;
            }

            let mut status: SERVICE_STATUS = std::mem::zeroed();
            if ControlService(service, SERVICE_CONTROL_STOP, &mut status) == 0 {
                let err = std::io::Error::last_os_error();
                CloseServiceHandle(service);
                results[idx] = Some(Err(format!(
                    "ControlService(STOP) a échoué pour '{service_name}' : {err}"
                )));
                continue;
            }
            if status.dwCurrentState == SERVICE_STOPPED {
                CloseServiceHandle(service);
                results[idx] = Some(Ok(true));
            } else {
                pending.push((idx, service));
            }
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut step_ms: u64 = 25;
        while !pending.is_empty() && Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(Duration::from_millis(step_ms).min(rem));
            step_ms = (step_ms * 2).min(100);

            let mut still_pending = Vec::with_capacity(pending.len());
            for (idx, service) in pending {
                let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
                let mut bytes_needed: u32 = 0;
                let ok = QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut bytes_needed,
                );
                if ok != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
                    CloseServiceHandle(service);
                    results[idx] = Some(Ok(true));
                } else {
                    still_pending.push((idx, service));
                }
            }
            pending = still_pending;
        }

        for (idx, service) in pending {
            CloseServiceHandle(service);
            let name = &service_names[idx];
            results[idx] = Some(Err(format!(
                "Le service '{name}' n'est pas passé à SERVICE_STOPPED dans le délai imparti"
            )));
        }

        CloseServiceHandle(scm);
    }

    service_names
        .iter()
        .zip(results)
        .map(|(n, r)| {
            (
                n.clone(),
                r.unwrap_or_else(|| Err(format!("Résultat d'arrêt manquant pour '{n}'"))),
            )
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServiceStartPoll {
    Running,
    CleanSelfExit,
    Failed(u32, u32),
    Pending,
}

fn classify_service_start_poll(
    current_state: u32,
    win32_exit_code: u32,
    service_exit_code: u32,
    elapsed_ms: u64,
) -> ServiceStartPoll {
    const SERVICE_STOPPED: u32 = 1;
    const SERVICE_RUNNING: u32 = 4;

    if current_state == SERVICE_RUNNING {
        ServiceStartPoll::Running
    } else if current_state == SERVICE_STOPPED && elapsed_ms >= 300 {
        if win32_exit_code == 0 && service_exit_code == 0 {
            ServiceStartPoll::CleanSelfExit
        } else {
            ServiceStartPoll::Failed(win32_exit_code, service_exit_code)
        }
    } else {
        ServiceStartPoll::Pending
    }
}

#[cfg(windows)]
fn start_services_batch_win32(service_names: &[String]) -> Vec<(String, Result<(), String>)> {
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
        SC_HANDLE, SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
    };

    const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;

    if service_names.is_empty() {
        return Vec::new();
    }
    let mut results: Vec<Option<Result<(), String>>> = vec![None; service_names.len()];
    let mut pending: Vec<(usize, SC_HANDLE, Instant)> = Vec::new();

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return service_names
                .iter()
                .map(|n| {
                    (
                        n.clone(),
                        Err("OpenSCManagerW a échoué (droits administrateur requis)".to_string()),
                    )
                })
                .collect();
        }

        for (idx, service_name) in service_names.iter().enumerate() {
            let wide_name = win_utils::to_wide_null(service_name);
            let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_START);
            if service.is_null() {
                let err = std::io::Error::last_os_error();
                results[idx] = Some(Err(format!("Impossible d'ouvrir '{service_name}' : {err}")));
                continue;
            }

            let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
            let mut bytes_needed: u32 = 0;
            let query_ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            if query_ok != 0
                && (ssp.dwCurrentState == SERVICE_RUNNING
                    || ssp.dwCurrentState == SERVICE_START_PENDING)
            {
                CloseServiceHandle(service);
                results[idx] = Some(Ok(()));
                continue;
            }

            if StartServiceW(service, 0, std::ptr::null()) == 0 {
                let err = std::io::Error::last_os_error();
                CloseServiceHandle(service);
                if err.raw_os_error() == Some(ERROR_SERVICE_ALREADY_RUNNING) {
                    results[idx] = Some(Ok(()));
                } else {
                    results[idx] = Some(Err(format!(
                        "StartServiceW a échoué pour '{service_name}' : {err}"
                    )));
                }
                continue;
            }

            pending.push((idx, service, Instant::now()));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut step_ms: u64 = 25;
        while !pending.is_empty() && Instant::now() < deadline {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            thread::sleep(Duration::from_millis(step_ms).min(rem));
            step_ms = (step_ms * 2).min(100);

            let mut still_pending = Vec::with_capacity(pending.len());
            for (idx, service, started) in pending {
                let mut ssp: SERVICE_STATUS_PROCESS = std::mem::zeroed();
                let mut bytes_needed: u32 = 0;
                let ok = QueryServiceStatusEx(
                    service,
                    SC_STATUS_PROCESS_INFO,
                    (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                    std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                    &mut bytes_needed,
                );
                if ok != 0 {
                    match classify_service_start_poll(
                        ssp.dwCurrentState,
                        ssp.dwWin32ExitCode,
                        ssp.dwServiceSpecificExitCode,
                        started.elapsed().as_millis() as u64,
                    ) {
                        ServiceStartPoll::Running | ServiceStartPoll::CleanSelfExit => {
                            CloseServiceHandle(service);
                            results[idx] = Some(Ok(()));
                        }
                        ServiceStartPoll::Failed(win32_code, svc_code) => {
                            let name = &service_names[idx];
                            CloseServiceHandle(service);
                            results[idx] = Some(Err(format!(
                                "Le service '{name}' s'est arrêté au redémarrage (win32={win32_code}, svc={svc_code})"
                            )));
                        }
                        ServiceStartPoll::Pending => still_pending.push((idx, service, started)),
                    }
                } else {
                    still_pending.push((idx, service, started));
                }
            }
            pending = still_pending;
        }

        for (idx, service, _) in pending {
            CloseServiceHandle(service);
            let name = &service_names[idx];
            results[idx] = Some(Err(format!(
                "Le service '{name}' n'a pas atteint SERVICE_RUNNING dans le délai imparti"
            )));
        }

        CloseServiceHandle(scm);
    }

    service_names
        .iter()
        .zip(results)
        .map(|(n, r)| {
            (
                n.clone(),
                r.unwrap_or_else(|| Err(format!("Résultat de démarrage manquant pour '{n}'"))),
            )
        })
        .collect()
}

#[cfg(windows)]
fn start_service_win32(service_name: &str) -> Result<(), String> {
    start_services_batch_win32(&[service_name.to_string()])
        .into_iter()
        .next()
        .map(|(_, res)| res)
        .unwrap_or_else(|| Err(format!("Résultat de démarrage manquant pour '{service_name}'")))
}

// ---------- Stubs non-Windows pour compilation/tests Linux ----------

#[cfg(not(windows))]
fn query_process_image_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(not(windows))]
fn collect_visible_main_window_pids(
    _running: &[RunningProcess],
    _filter: Option<&HashSet<u32>>,
) -> HashSet<u32> {
    HashSet::new()
}

#[cfg(not(windows))]
fn close_target_groups(
    _groups: &[TargetGroup<'_>],
    _initial_running: &[RunningProcess],
    _self_tree: &HashSet<u32>,
    _graceful_timeout_secs: u64,
    _verbose: bool,
) -> (HashSet<String>, HashSet<u32>, Vec<String>) {
    (HashSet::new(), HashSet::new(), Vec::new())
}

#[cfg(not(windows))]
fn is_service_running_win32(_service_name: &str) -> Result<bool, String> {
    Ok(false)
}

#[cfg(not(windows))]
fn filter_running_services_win32(_service_names: &[String]) -> (Vec<String>, Vec<(String, String)>) {
    (Vec::new(), Vec::new())
}

#[cfg(not(windows))]
fn stop_services_batch_win32(service_names: &[String]) -> Vec<(String, Result<bool, String>)> {
    service_names.iter().map(|n| (n.clone(), Ok(false))).collect()
}

#[cfg(not(windows))]
fn start_services_batch_win32(service_names: &[String]) -> Vec<(String, Result<(), String>)> {
    service_names
        .iter()
        .map(|n| {
            (
                n.clone(),
                Err("Redémarrage de service disponible uniquement sous Windows".to_string()),
            )
        })
        .collect()
}

#[cfg(not(windows))]
fn start_service_win32(_service_name: &str) -> Result<(), String> {
    Err("Redémarrage de service disponible uniquement sous Windows".to_string())
}

// ---------- API publique ----------

/// Simule intégralement une activation sans rien fermer, arrêter ni modifier.
pub fn simulate_dry_run(config: &Config, verbose: bool) -> DryRunReport {
    let elevated = win_utils::is_elevated();
    let mut report = DryRunReport {
        elevated,
        ..DryRunReport::default()
    };

    for rule in &config.kill_processes {
        if let Some(reason) = safety::denylist_reason_process(&rule.name) {
            report
                .blocked_processes
                .push((rule.name.clone(), reason.to_string()));
        } else if safety::is_watched_process(&rule.name, &config.watch_processes) {
            report.blocked_processes.push((
                rule.name.clone(),
                "présent dans watch_processes".to_string(),
            ));
        }
    }

    for rule in &config.stop_services {
        if let Some(reason) = safety::denylist_reason_service(&rule.name) {
            report
                .blocked_services
                .push((rule.name.clone(), reason.to_string()));
        }
    }

    if let Ok(processes) = detect::enumerate_processes() {
        let self_tree = collect_all_self_pids(&processes);
        let mut seen_wl = HashSet::new();
        let (_game_wl_name, game_wl_processes) = active_game_whitelist(config, &processes);
        for proc_info in processes {
            if self_tree.contains(&proc_info.pid) || safety::is_self_process(&proc_info.name) {
                continue;
            }
            let norm = safety::normalize_process_name(&proc_info.name);
            if game_wl_processes.contains(&norm) {
                let has_enabled_rule = config.kill_processes.iter().any(|r| {
                    r.enabled && safety::normalize_process_name(&r.name) == norm
                });
                if has_enabled_rule && seen_wl.insert(norm) {
                    report.whitelisted_processes.push(proc_info.name);
                }
                continue;
            }
            if safety::is_whitelisted_process(&proc_info.name, &config.whitelist_processes) {
                let norm = safety::normalize_process_name(&proc_info.name);
                let has_enabled_rule = config.kill_processes.iter().any(|r| {
                    r.enabled && safety::normalize_process_name(&r.name) == norm
                });
                if has_enabled_rule && seen_wl.insert(norm) {
                    report.whitelisted_processes.push(proc_info.name);
                }
                continue;
            }
            if let Some(rule) = match_allowed_rule(&proc_info.name, proc_info.pid, config) {
                report.target_processes.push(DryRunProcess {
                    pid: proc_info.pid,
                    name: proc_info.name,
                    category: rule.category,
                    force_kill: rule.force_kill,
                    relaunch_on_exit: should_relaunch_rule(rule, config),
                });
            }
        }
    } else if verbose {
        eprintln!("[VERBOSE] Impossible d'énumérer les processus pour la simulation.");
    }

    if elevated {
        for rule in &config.stop_services {
            if !rule.enabled || safety::is_service_denied(&rule.name) {
                continue;
            }
            match is_service_running_win32(&rule.name) {
                Ok(true) => report.target_services.push(rule.name.clone()),
                Ok(false) => {
                    if verbose {
                        println!("[VERBOSE] Service '{}' non actif (ignoré).", rule.name);
                    }
                }
                Err(e) => {
                    if verbose {
                        eprintln!("[VERBOSE] Erreur lors de la lecture de '{}': {e}", rule.name);
                    }
                }
            }
        }
    }

    if config.memory_cleaner.clean_on_game_start {
        report.memory_clean_areas = config
            .memory_cleaner
            .areas
            .enabled_in_pipeline_order()
            .into_iter()
            .map(|a| a.cli_key().to_string())
            .collect();
    }

    report.power_plan_note = if !config.manage_power_plan {
        "désactivé dans config.json".to_string()
    } else if !elevated {
        format!(
            "non administrateur : changement vers {} serait ignoré",
            config.game_power_plan_guid
        )
    } else {
        match (get_active_power_plan_guid(), list_power_plan_guids()) {
            (Ok(current), Ok(available)) => {
                let target = config.game_power_plan_guid.to_ascii_lowercase();
                if current == target {
                    format!("déjà actif ({current})")
                } else if available.iter().any(|g| g == &target) {
                    format!("basculerait de {current} vers {target}")
                } else {
                    format!("GUID cible {target} absent de `powercfg /list` (serait ignoré)")
                }
            }
            (Err(e), _) | (_, Err(e)) => format!("indisponible ({e})"),
        }
    };

    report
}

/// Fusionne un état nouvellement lu ou existant dans `SessionState` sans écraser les entrées.
fn merge_session_state(existing: Option<SessionState>, reason: &str) -> SessionState {
    match existing {
        Some(mut s) => {
            s.reason = reason.to_string();
            s.touch();
            s
        }
        None => SessionState::new(reason),
    }
}

struct PreparedClosePhase<'a> {
    running: Vec<RunningProcess>,
    self_tree: HashSet<u32>,
    groups: Vec<TargetGroup<'a>>,
    newly_targeted_norms: HashSet<String>,
    non_relaunch_rules: HashSet<String>,
    pre_existing_relaunch: HashSet<String>,
}

/// Prépare le snapshot des applications à fermer sans rien muter encore.
fn prepare_close_phase<'a>(
    config: &'a Config,
    verbose: bool,
    summary: &mut ActivationSummary,
    session: &mut SessionState,
    matched_services: &mut Vec<String>,
) -> PreparedClosePhase<'a> {
    // 1. Snapshot AVANT fermeture : énumère tous les processus et protège l'arbre propre
    //    de DFWOptimizer (y compris ses variantes, binaires renommés et descendants).
    let running = detect::enumerate_processes().unwrap_or_default();
    let self_tree = collect_all_self_pids(&running);

    let service_pid_map = map_own_process_service_pids();
    let mut grouped_procs: HashMap<String, Vec<&RunningProcess>> = HashMap::new();
    let mut grouped_rules: HashMap<String, &ProcessRule> = HashMap::new();

    // Whitelist conditionnée au(x) jeu(x) détecté(s) + protection des descendants.
    let (game_wl_name, game_wl_processes) = active_game_whitelist(config, &running);
    let mut wl_root_pids: Vec<u32> = Vec::new();
    for p in &running {
        let norm = safety::normalize_process_name(&p.name);
        if game_wl_processes.contains(&norm)
            || safety::is_whitelisted_process(&p.name, &config.whitelist_processes)
        {
            wl_root_pids.push(p.pid);
        }
    }
    let mut protected_wl_pids = detect::collect_descendant_pids(&running, &wl_root_pids);
    for pid in wl_root_pids {
        protected_wl_pids.insert(pid);
    }
    let mut game_wl_preserved: HashSet<String> = HashSet::new();

    for proc_info in &running {
        if self_tree.contains(&proc_info.pid) || safety::is_self_process(&proc_info.name) {
            continue;
        }
        let norm = safety::normalize_process_name(&proc_info.name);
        if protected_wl_pids.contains(&proc_info.pid) {
            if game_wl_processes.contains(&norm) {
                game_wl_preserved.insert(norm);
            }
            continue;
        }
        if let Some(rule) = match_allowed_rule(&proc_info.name, proc_info.pid, config) {
            if game_wl_processes.contains(&norm) {
                game_wl_preserved.insert(norm);
                continue;
            }
            grouped_rules.entry(norm.clone()).or_insert(rule);
            grouped_procs.entry(norm).or_default().push(proc_info);
        }
    }
    if !game_wl_preserved.is_empty() {
        let game_label = game_wl_name.as_deref().unwrap_or("jeu détecté");
        summary.notes.push(format!(
            "[WHITELIST JEU] {} application(s) préservée(s) pour {game_label}.",
            game_wl_preserved.len()
        ));
    }

    let all_group_pids: HashSet<u32> = grouped_procs
        .values()
        .flat_map(|v| v.iter().map(|p| p.pid))
        .collect();
    // Vraies fenêtres utilisateur ouvertes (visible ou minimisée, non-cloaked DWM, UWP résolu).
    let open_window_pids = collect_visible_main_window_pids(&running, Some(&all_group_pids));

    let mut groups: Vec<TargetGroup<'a>> = Vec::with_capacity(grouped_procs.len());
    let mut snapshot_apps: Vec<SnapshotApp> = Vec::new();
    let mut non_relaunch_rules: HashSet<String> = HashSet::new();
    let pre_existing_relaunch: HashSet<String> = session
        .relaunch_processes
        .iter()
        .map(|e| safety::normalize_process_name(&e.name))
        .collect();
    let mut already_queued_relaunch: HashSet<String> = pre_existing_relaunch.clone();

    for (norm_name, procs) in grouped_procs {
        let Some(&rule) = grouped_rules.get(&norm_name) else {
            continue;
        };
        let display_name = procs
            .first()
            .map(|p| p.name.clone())
            .unwrap_or_else(|| rule.name.clone());

        let mut desktop_procs: Vec<&RunningProcess> = Vec::new();
        for p in procs {
            if let Some(svc_name) = service_pid_map.get(&p.pid) {
                if !safety::is_service_denied(svc_name)
                    && !matched_services
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(svc_name))
                {
                    matched_services.push(svc_name.clone());
                }
                continue;
            }
            if win_utils::query_process_session_id(p.pid) == Some(0) {
                continue;
            }
            desktop_procs.push(p);
        }

        if desktop_procs.is_empty() {
            continue;
        }

        let desktop_pids: Vec<u32> = desktop_procs.iter().map(|p| p.pid).collect();
        let root_pids = find_group_root_pids(&desktop_procs, &open_window_pids);
        let is_non_relaunchable = safety::is_non_relaunchable_console_or_helper(&display_name)
            || safety::is_os_auto_respawn_helper(&display_name);
        let had_visible_window = desktop_pids.iter().any(|pid| open_window_pids.contains(pid));
        let friendly_label = safety::friendly_app_info(&display_name)
            .map(|(n, _)| n.to_string())
            .unwrap_or_else(|| display_name.clone());
        let excluded_from_relaunch = is_relaunch_excluded(&display_name, config)
            || is_non_relaunchable
            || !config.relaunch_all_closed_apps;

        let mut resolved_aumid: Option<String> = None;
        for &rpid in &root_pids {
            if let Some(id) = win_utils::query_process_aumid(rpid) {
                resolved_aumid = Some(id);
                break;
            }
        }
        if resolved_aumid.is_none() {
            for p in &desktop_procs {
                if let Some(id) = win_utils::query_process_aumid(p.pid) {
                    resolved_aumid = Some(id);
                    break;
                }
            }
        }

        let mut resolved_exe: Option<String> = None;
        for &rpid in &root_pids {
            if let Some(path) = query_process_image_path(rpid) {
                resolved_exe = Some(path);
                break;
            }
        }
        if resolved_exe.is_none() {
            for p in &desktop_procs {
                if let Some(path) = query_process_image_path(p.pid) {
                    resolved_exe = Some(path);
                    break;
                }
            }
        }

        let (snap_exe, snap_args) = match resolved_exe.clone() {
            Some(exe_path) => {
                if resolved_aumid.is_none() {
                    win_utils::resolve_squirrel_launcher(&exe_path)
                        .unwrap_or_else(|| (exe_path, Vec::new()))
                } else {
                    (exe_path, Vec::new())
                }
            }
            None => (String::new(), Vec::new()),
        };

        snapshot_apps.push(SnapshotApp {
            name: display_name.clone(),
            display_name: friendly_label,
            executable_path: snap_exe.clone(),
            aumid: resolved_aumid.clone(),
            args: snap_args.clone(),
            had_visible_window,
            pid_count: desktop_pids.len(),
            excluded_from_relaunch,
            closed: false,
        });

        if is_app_eligible_for_relaunch(&norm_name, &desktop_pids, rule, config) {
            if !already_queued_relaunch.contains(&norm_name) {
                if !snap_exe.is_empty() {
                    if resolved_aumid.is_none()
                        && snap_args.is_empty()
                        && win_utils::is_console_subsystem_exe(&snap_exe)
                    {
                        summary.notes.push(format!(
                            "{display_name} (application console) : non relancé automatiquement"
                        ));
                    } else {
                        already_queued_relaunch.insert(norm_name.clone());
                        session.relaunch_processes.push(RelaunchEntry {
                            name: display_name.clone(),
                            executable_path: snap_exe,
                            aumid: resolved_aumid,
                            args: snap_args,
                        });
                    }
                } else if let Some(id) = resolved_aumid {
                    already_queued_relaunch.insert(norm_name.clone());
                    session.relaunch_processes.push(RelaunchEntry {
                        name: display_name.clone(),
                        executable_path: String::new(),
                        aumid: Some(id),
                        args: Vec::new(),
                    });
                }
            }
        } else if config.relaunch_all_closed_apps && !is_non_relaunchable {
            non_relaunch_rules.insert(norm_name.clone());
        } else if is_non_relaunchable && verbose {
            println!(
                "[VERBOSE] {display_name} (console/helper) : capturé mais non relancé automatiquement."
            );
        }

        groups.push(TargetGroup {
            norm_name,
            display_name,
            rule,
            pids: desktop_pids,
            root_pids,
        });
    }

    let newly_targeted_norms: HashSet<String> =
        groups.iter().map(|g| g.norm_name.clone()).collect();
    let mut snapshot = session.snapshot.take().unwrap_or_else(|| SessionSnapshot {
        captured_at_unix: win_utils::unix_timestamp_secs(),
        reason: session.reason.clone(),
        apps: Vec::new(),
        services: Vec::new(),
    });
    for app in snapshot_apps {
        let anorm = safety::normalize_process_name(&app.name);
        if !snapshot
            .apps
            .iter()
            .any(|x| safety::normalize_process_name(&x.name) == anorm)
        {
            snapshot.apps.push(app);
        }
    }
    session.snapshot = Some(snapshot);

    // Note : `groups` ne doit pas emprunter `running` (seul `rule` vient de `config`).
    PreparedClosePhase {
        running,
        self_tree,
        groups,
        newly_targeted_norms,
        non_relaunch_rules,
        pre_existing_relaunch,
    }
}

/// Finalise l'état de session après `close_target_groups`.
fn finalize_close_phase(
    prepared: &PreparedClosePhase<'_>,
    closed_groups: &HashSet<String>,
    closed_pids: &HashSet<u32>,
    close_notes: Vec<String>,
    summary: &mut ActivationSummary,
    session: &mut SessionState,
) {
    summary.notes.extend(close_notes);
    let skipped_relaunch_off = closed_groups
        .iter()
        .filter(|g| prepared.non_relaunch_rules.contains(*g))
        .count();
    if skipped_relaunch_off > 0 {
        summary.notes.push(format!(
            "{skipped_relaunch_off} app(s) fermée(s) exclue(s) de la relance automatique (« Ne pas relancer »)."
        ));
    }
    if let Some(ref mut snap) = session.snapshot {
        let mut snap_labels = Vec::new();
        for app in &mut snap.apps {
            let n = safety::normalize_process_name(&app.name);
            if closed_groups.contains(&n) {
                app.closed = true;
            }
            let kind = if app.excluded_from_relaunch {
                "exclu relance"
            } else if app.had_visible_window {
                "fenêtre"
            } else {
                "arrière-plan"
            };
            snap_labels.push(format!("{} ({kind})", app.display_name));
        }
        if !snap_labels.is_empty() {
            summary.notes.push(format!(
                "[SNAPSHOT] {} app(s) capturée(s) : {}",
                snap_labels.len(),
                snap_labels.join(", ")
            ));
        }
    }
    for group in &prepared.groups {
        let closed_count = group.pids.iter().filter(|pid| closed_pids.contains(pid)).count();
        match group.rule.category {
            ResourceCategory::Ram => summary.counts.processes_ram += closed_count,
            ResourceCategory::Cpu => summary.counts.processes_cpu += closed_count,
            ResourceCategory::Gpu => summary.counts.processes_gpu += closed_count,
        }
    }

    // Ne conserve dans state.json QUE les applications réellement fermées (ou déjà présentes
    // depuis une session précédente fusionnée)
    session.relaunch_processes.retain(|entry| {
        let n = safety::normalize_process_name(&entry.name);
        if prepared.newly_targeted_norms.contains(&n) {
            closed_groups.contains(&n)
        } else {
            prepared.pre_existing_relaunch.contains(&n)
        }
    });
}

/// Applique les optimisations configurées et persiste `state.json` de manière atomique
/// AVANT toute modification système (fermeture d'apps / services / plan d'alimentation).
pub fn apply_optimization(
    config: &Config,
    state_path: &Path,
    reason: &str,
    verbose: bool,
) -> Result<ActivationSummary, String> {
    apply_optimization_with_options(config, state_path, reason, verbose, true)
}

/// Comme [`apply_optimization`], mais permet de ne fermer aucune application
/// (`close_apps = false`) tout en appliquant services, plan d'alimentation, RAM,
/// VRAM et réseau. Utilisé par le bouton « Optimiser » du dashboard.
pub fn apply_optimization_with_options(
    config: &Config,
    state_path: &Path,
    reason: &str,
    verbose: bool,
    close_apps: bool,
) -> Result<ActivationSummary, String> {
    let mut summary = ActivationSummary::default();
    let existing_state = state::load(state_path).ok().flatten();
    let mut session = merge_session_state(existing_state, reason);
    let elevated = win_utils::is_elevated();
    let mut matched_services: Vec<String> = Vec::new();

    // 1. Collecte upfront des applications à fermer (aucune mutation).
    let prepared_close = close_apps
        .then(|| prepare_close_phase(config, verbose, &mut summary, &mut session, &mut matched_services));

    // 2. Collecte upfront des services actifs et du plan d'alimentation.
    let mut services_to_stop: Vec<String> = Vec::new();
    let mut power_plan_to_switch: Option<(String, String)> = None;
    let mut saved_new_power_plan = false;

    if !elevated {
        eprintln!(
            "[AVERTISSEMENT] Privilèges administrateur absents : arrêt des services et changement de plan d'alimentation ignorés."
        );
        summary.power_plan_summary = Some("ignoré (droits administrateur requis)".to_string());
    } else {
        // 2a. Services SCM (config.stop_services + services détectés dans kill_processes)
        let mut service_candidates: Vec<String> = config
            .stop_services
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.name.clone())
            .collect();
        for svc_name in matched_services {
            if !service_candidates
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&svc_name))
            {
                service_candidates.push(svc_name);
            }
        }
        let mut allowed_services: Vec<String> = Vec::new();
        for svc_name in service_candidates {
            if safety::is_service_denied(&svc_name) {
                if verbose {
                    eprintln!("[SECURITE] Service '{svc_name}' ignoré (denylist).");
                }
            } else {
                allowed_services.push(svc_name);
            }
        }
        let (running_svcs, query_errors) = filter_running_services_win32(&allowed_services);
        for (svc_name, err) in query_errors {
            eprintln!("[AVERTISSEMENT] Impossible d'interroger '{svc_name}' : {err}");
        }
        for svc_name in running_svcs {
            if !session
                .stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&svc_name))
            {
                session.stopped_services.push(svc_name.clone());
            }
            services_to_stop.push(svc_name);
        }

        // 2b. Plan d'alimentation Windows (natif powrprof.dll)
        if config.manage_power_plan {
            let target_guid = config.game_power_plan_guid.trim().to_ascii_lowercase();
            match (get_active_power_plan_guid(), list_power_plan_guids()) {
                (Ok(current), Ok(available)) => {
                    if current == target_guid {
                        summary.power_plan_summary =
                            Some(format!("déjà sur {target_guid} (aucun changement)"));
                    } else if !available.iter().any(|g| g == &target_guid) {
                        eprintln!(
                            "[AVERTISSEMENT] Plan d'alimentation cible '{target_guid}' absent de la liste des plans : ignoré."
                        );
                        summary.power_plan_summary =
                            Some(format!("GUID cible {target_guid} introuvable"));
                    } else {
                        if session.original_power_plan_guid.is_none() {
                            session.original_power_plan_guid = Some(current.clone());
                            saved_new_power_plan = true;
                        }
                        power_plan_to_switch = Some((current, target_guid));
                    }
                }
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("[AVERTISSEMENT] Plan d'alimentation ignoré : {e}");
                    summary.power_plan_summary = Some("indisponible".to_string());
                }
            }
        } else {
            summary.power_plan_summary = Some("désactivé dans config.json".to_string());
        }
    }

    // 3. UNE seule écriture atomique de state.json AVANT toute mutation système.
    session.touch();
    state::save_atomic(state_path, &session)?;

    // 4. Exécution parallèle : fermeture d'apps + arrêt batch des services + bascule plan d'alimentation.
    let (close_outcome, svc_outcomes, power_outcome) = std::thread::scope(|s| {
        let close_handle = s.spawn(|| {
            prepared_close.as_ref().and_then(|prep| {
                (!prep.groups.is_empty()).then(|| {
                    close_target_groups(
                        &prep.groups,
                        &prep.running,
                        &prep.self_tree,
                        config.graceful_timeout_secs,
                        verbose,
                    )
                })
            })
        });
        let svc_handle = s.spawn(|| {
            if services_to_stop.is_empty() {
                Vec::new()
            } else {
                stop_services_batch_win32(&services_to_stop)
            }
        });
        let power_handle = s.spawn(|| {
            power_plan_to_switch
                .as_ref()
                .map(|(_, target)| set_power_plan_guid(target))
        });

        (
            close_handle.join().unwrap_or(None),
            svc_handle.join().unwrap_or_else(|_| {
                services_to_stop
                    .iter()
                    .map(|n| (n.clone(), Err("Thread arrêt services interrompu".to_string())))
                    .collect()
            }),
            power_handle.join().unwrap_or_else(|_| {
                power_plan_to_switch
                    .as_ref()
                    .map(|_| Err("Thread plan d'alimentation interrompu".to_string()))
            }),
        )
    });

    // 5. Fusion déterministe des résultats dans session & summary.
    if let Some(ref prep) = prepared_close {
        let (closed_groups, closed_pids, close_notes) = close_outcome.unwrap_or_default();
        finalize_close_phase(
            prep,
            &closed_groups,
            &closed_pids,
            close_notes,
            &mut summary,
            &mut session,
        );
    }

    for (svc_name, outcome) in svc_outcomes {
        match outcome {
            Ok(true) => {
                summary.counts.services_stopped += 1;
                if let Some(ref mut snap) = session.snapshot {
                    if !snap
                        .services
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(&svc_name))
                    {
                        snap.services.push(svc_name.clone());
                    }
                }
                if verbose {
                    println!("[VERBOSE] Service '{svc_name}' arrêté.");
                }
            }
            Ok(false) => {
                session
                    .stopped_services
                    .retain(|s| !s.eq_ignore_ascii_case(&svc_name));
            }
            Err(e) => {
                eprintln!("[AVERTISSEMENT] Échec de l'arrêt de '{svc_name}' : {e}");
                if let Ok(true) = is_service_running_win32(&svc_name) {
                    session
                        .stopped_services
                        .retain(|s| !s.eq_ignore_ascii_case(&svc_name));
                }
            }
        }
    }

    if let (Some((current, target)), Some(res)) = (power_plan_to_switch, power_outcome) {
        match res {
            Ok(()) => {
                summary.power_plan_summary = Some(format!("{current} -> {target}"));
            }
            Err(e) => {
                eprintln!("[AVERTISSEMENT] {e}");
                if saved_new_power_plan {
                    session.original_power_plan_guid = None;
                }
                summary.power_plan_summary = Some("échec du changement".to_string());
            }
        }
    }

    session.touch();
    if session.is_empty() {
        state::remove_if_exists(state_path)?;
    } else {
        state::save_atomic(state_path, &session)?;
    }

    // 6. Nettoyage RAM natif (si activé au lancement du jeu)
    let mut working_set_cleaned = false;
    if config.memory_cleaner.clean_on_game_start && config.memory_cleaner.areas.any_enabled() {
        if elevated {
            let report = memory_cleaner::clean_memory(
                &config.memory_cleaner.areas,
                config,
                true,
                reason,
            );
            working_set_cleaned = report.outcomes.iter().any(|o| {
                o.area == memory_cleaner::MemoryArea::WorkingSet && o.error.is_none()
            });
            if verbose {
                print!("{}", report.format_cli_report());
            }
            summary.memory_clean_report = Some(report);
        } else {
            summary
                .notes
                .push("Nettoyage RAM ignoré (droits administrateur requis).".to_string());
        }
    }

    // 6b. Optimisation VRAM : ignore si clean_memory a déjà exécuté WorkingSet avec succès.
    if elevated {
        if working_set_cleaned {
            if verbose {
                println!(
                    "[VERBOSE] Trim VRAM d'arrière-plan ignoré (Working Set déjà nettoyé)."
                );
            }
        } else {
            match memory_cleaner::trim_background_gpu_processes(config) {
                Ok(n) if n > 0 => summary.notes.push(format!(
                    "[VRAM] Working set libéré pour {n} processus GPU d'arrière-plan."
                )),
                Ok(_) => summary
                    .notes
                    .push("[VRAM] Aucun processus GPU d'arrière-plan à optimiser.".to_string()),
                Err(e) => summary.notes.push(format!("[VRAM] Trim ignoré : {e}")),
            }
        }
    } else {
        summary
            .notes
            .push("Optimisation VRAM ignorée (droits administrateur requis).".to_string());
    }

    // 7. Optimisations réseau (si activées au lancement du jeu)
    if config.network.optimize_on_game_start {
        if elevated {
            let net_notes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let log_notes = std::sync::Arc::clone(&net_notes);
            match network::apply_network_optimization(
                &config.network,
                &config.watch_processes,
                move |msg| {
                    if let Ok(mut v) = log_notes.lock() {
                        v.push(msg);
                    }
                },
                None,
            ) {
                Ok(outcome) => {
                    if !outcome.rollback.is_empty() {
                        session.network_rollback = Some(outcome.rollback);
                        session.touch();
                        state::save_atomic(state_path, &session)?;
                    }
                    summary.notes.extend(outcome.notes);
                    if let Ok(extra) = net_notes.lock() {
                        summary.notes.extend(extra.iter().cloned());
                    }
                    // Détachement volontaire interdit : en CLI --watch / GUI on utilise NetworkRuntime
                    drop(outcome.sniffer);
                    drop(outcome.relay);
                }
                Err(e) => {
                    summary.notes.push(format!("[RÉSEAU] Échec optimisation : {e}"));
                }
            }
        } else {
            summary
                .notes
                .push("Optimisation réseau ignorée (droits administrateur requis).".to_string());
        }
    }

    if session.is_empty() {
        state::remove_if_exists(state_path)?;
    }

    Ok(summary)
}

/// Implémentation Windows de `SystemRestorer`.
pub struct WindowsSystemRestorer {
    relaunch_enabled: bool,
    relaunch_exclusions: Vec<String>,
}

impl Default for WindowsSystemRestorer {
    fn default() -> Self {
        Self {
            relaunch_enabled: true,
            relaunch_exclusions: Vec::new(),
        }
    }
}

impl WindowsSystemRestorer {
    /// Construit un restaurateur qui respecte en direct la configuration utilisateur
    /// (`relaunch_all_closed_apps` et `relaunch_exclusions`).
    pub fn new_from_config(config: &Config) -> Self {
        Self {
            relaunch_enabled: config.relaunch_all_closed_apps,
            relaunch_exclusions: config.relaunch_exclusions.clone(),
        }
    }
}

impl SystemRestorer for WindowsSystemRestorer {
    fn start_service(&self, service_name: &str) -> Result<(), String> {
        if !win_utils::is_elevated() {
            return Err("privilèges administrateur requis pour relancer le service".to_string());
        }
        start_service_win32(service_name)
    }

    fn start_services_batch(&self, service_names: &[String]) -> Vec<(String, Result<(), String>)> {
        if service_names.is_empty() {
            return Vec::new();
        }
        if !win_utils::is_elevated() {
            return service_names
                .iter()
                .map(|s| {
                    (
                        s.clone(),
                        Err("privilèges administrateur requis pour relancer le service"
                            .to_string()),
                    )
                })
                .collect();
        }
        start_services_batch_win32(service_names)
    }

    fn set_power_plan(&self, guid: &str) -> Result<(), String> {
        if !win_utils::is_elevated() {
            return Err(
                "privilèges administrateur requis pour restaurer le plan d'alimentation"
                    .to_string(),
            );
        }
        set_power_plan_guid(guid)
    }

    fn relaunch_process(&self, entry: &RelaunchEntry) -> Result<(), String> {
        self.relaunch_processes_batch(std::slice::from_ref(entry))
            .into_iter()
            .next()
            .map(|(_, res)| res)
            .unwrap_or(Ok(()))
    }

    fn relaunch_processes_batch(
        &self,
        entries: &[RelaunchEntry],
    ) -> Vec<(RelaunchEntry, Result<(), String>)> {
        if entries.is_empty() {
            return Vec::new();
        }
        if !self.relaunch_enabled {
            return entries.iter().map(|e| (e.clone(), Ok(()))).collect();
        }

        let excluded_norms: HashSet<String> = self
            .relaunch_exclusions
            .iter()
            .map(|e| safety::normalize_process_name(e))
            .filter(|n| !n.is_empty())
            .collect();

        // Un seul snapshot processus pour filtrer les applications déjà actives en session interactive.
        let running_desktop_norms: HashSet<String> = detect::enumerate_processes()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| win_utils::query_process_session_id(p.pid) != Some(0))
            .map(|p| safety::normalize_process_name(&p.name))
            .filter(|n| !n.is_empty())
            .collect();

        let mut results: Vec<Option<Result<(), String>>> = vec![None; entries.len()];
        let mut to_spawn_indices: Vec<usize> = Vec::new();
        let mut to_spawn_payload: Vec<(String, Vec<String>, Option<String>)> = Vec::new();

        for (idx, entry) in entries.iter().enumerate() {
            let target_norm = safety::normalize_process_name(&entry.name);
            if excluded_norms.contains(&target_norm) {
                results[idx] = Some(Ok(()));
                continue;
            }
            if safety::is_process_denied(&entry.name) {
                results[idx] = Some(Err("processus protégé par la denylist".to_string()));
                continue;
            }
            if safety::is_non_relaunchable_console_or_helper(&entry.name) {
                results[idx] = Some(Ok(()));
                continue;
            }
            if entry.aumid.is_none()
                && entry.args.is_empty()
                && win_utils::is_console_subsystem_exe(&entry.executable_path)
            {
                results[idx] = Some(Ok(()));
                continue;
            }
            if running_desktop_norms.contains(&target_norm) {
                results[idx] = Some(Ok(()));
                continue;
            }
            to_spawn_indices.push(idx);
            to_spawn_payload.push((
                entry.executable_path.clone(),
                entry.args.clone(),
                entry.aumid.clone(),
            ));
        }

        if !to_spawn_payload.is_empty() {
            let spawn_results = win_utils::spawn_user_apps_batch(&to_spawn_payload);
            for (idx, res) in to_spawn_indices.into_iter().zip(spawn_results) {
                results[idx] = Some(res);
            }
        }

        entries
            .iter()
            .zip(results)
            .map(|(entry, res)| (entry.clone(), res.unwrap_or(Ok(()))))
            .collect()
    }

    fn restore_network(&self, rollback: &NetworkRollbackState) -> Result<(), String> {
        if !win_utils::is_elevated() {
            return Err("privilèges administrateur requis pour restaurer le réseau".to_string());
        }
        network::restore_network_optimization(rollback).map(|_| ())
    }
}

/// Restaure le réseau en arrêtant d'abord les threads sniffer/relais du `NetworkRuntime`.
pub fn restore_network_with_runtime(
    runtime: &mut NetworkRuntime,
    state_path: &Path,
) -> Result<Vec<String>, String> {
    runtime.stop_all();
    let Some(mut session) = state::load(state_path)? else {
        return Ok(vec!["Aucune modification réseau active à restaurer.".to_string()]);
    };
    let Some(net_rb) = session.network_rollback.take() else {
        return Ok(vec!["Aucune modification réseau active à restaurer.".to_string()]);
    };
    let notes = network::restore_network_optimization(&net_rb)?;
    session.touch();
    if session.is_empty() {
        state::remove_if_exists(state_path)?;
    } else {
        state::save_atomic(state_path, &session)?;
    }
    Ok(notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn match_allowed_rule_respects_whitelist() {
        let mut cfg = Config::default();
        assert!(match_allowed_rule("Widgets.exe", 99999, &cfg).is_some());

        cfg.whitelist_processes.push("widgets".to_string());
        assert!(match_allowed_rule("Widgets.exe", 99999, &cfg).is_none());
        assert!(match_allowed_rule("WIDGETS.EXE", 99999, &cfg).is_none());
        assert!(match_allowed_rule("WidgetService.exe", 99999, &cfg).is_some());
    }

    #[test]
    fn active_game_whitelist_matches_running_game_only() {
        let mut cfg = Config::default();
        cfg.game_whitelists.push(crate::config::GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Blitz.exe".to_string(), "Spotify.exe".to_string()],
        });
        cfg.game_whitelists.push(crate::config::GameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            processes: vec!["Medal.exe".to_string(), "Overwolf.exe".to_string()],
        });

        // Aucun jeu en cours : aucune whitelist par jeu active.
        let other_running = vec![RunningProcess {
            pid: 10,
            parent_pid: 1,
            name: "notepad.exe".to_string(),
        }];
        let (game, procs) = active_game_whitelist(&cfg, &other_running);
        assert!(game.is_none());
        assert!(procs.is_empty());

        // LoL détecté (casse ignorée) : seules les apps de LoL sont préservées.
        let lol_running = vec![
            RunningProcess {
                pid: 20,
                parent_pid: 1,
                name: "LEAGUE OF LEGENDS.EXE".to_string(),
            },
            RunningProcess {
                pid: 21,
                parent_pid: 1,
                name: "Blitz.exe".to_string(),
            },
        ];
        let (game, procs) = active_game_whitelist(&cfg, &lol_running);
        assert_eq!(game.as_deref(), Some("LEAGUE OF LEGENDS.EXE"));
        assert!(procs.contains("blitz"));
        assert!(procs.contains("spotify"));
        assert!(!procs.contains("medal"));
        assert!(!procs.contains("overwolf"));

        // Valorant détecté : les apps Valorant, pas celles de LoL.
        let valo_running = vec![RunningProcess {
            pid: 30,
            parent_pid: 1,
            name: "VALORANT-Win64-Shipping.exe".to_string(),
        }];
        let (game, procs) = active_game_whitelist(&cfg, &valo_running);
        assert_eq!(game.as_deref(), Some("VALORANT-Win64-Shipping.exe"));
        assert!(procs.contains("medal"));
        assert!(procs.contains("overwolf"));
        assert!(!procs.contains("blitz"));
        assert!(!procs.contains("spotify"));
    }

    #[test]
    fn active_game_whitelist_applies_when_league_launcher_runs() {
        let mut cfg = Config::default();
        cfg.game_whitelists.push(crate::config::GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Blitz.exe".to_string(), "Spotify.exe".to_string()],
        });
        // Le launcher LoL seul active la whitelist du jeu League of Legends.
        let launcher_running = vec![
            RunningProcess {
                pid: 40,
                parent_pid: 1,
                name: "LeagueClientUx.exe".to_string(),
            },
            RunningProcess {
                pid: 41,
                parent_pid: 1,
                name: "Blitz.exe".to_string(),
            },
        ];
        let (game, procs) = active_game_whitelist(&cfg, &launcher_running);
        assert_eq!(game.as_deref(), Some("League of Legends.exe"));
        assert!(procs.contains("blitz"));
        assert!(procs.contains("spotify"));

        // Une entrée déjà enregistrée au nom du launcher fonctionne aussi.
        let mut cfg_launcher_key = Config::default();
        cfg_launcher_key
            .game_whitelists
            .push(crate::config::GameWhitelist {
                game: "LeagueClientUx.exe".to_string(),
                processes: vec!["Blitz.exe".to_string()],
            });
        let (game, procs) = active_game_whitelist(&cfg_launcher_key, &launcher_running);
        assert_eq!(game.as_deref(), Some("League of Legends.exe"));
        assert!(procs.contains("blitz"));
    }

    #[test]
    fn should_relaunch_rule_relaunches_all_closed_apps_except_exclusions_and_helpers() {
        let mut cfg = Config::default();
        let discord = ProcessRule {
            name: "Discord.exe".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: false,
            note: String::new(),
        };
        let helper = ProcessRule {
            name: "python.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        };

        // Interrupteur global ON : toute app fermée est relancée (même sans drapeau par règle)
        assert!(should_relaunch_rule(&discord, &cfg));

        // Exclusion explicite dans les paramètres (insensible à la casse / au chemin)
        cfg.relaunch_exclusions.push(r"C:\Apps\DISCORD.EXE".to_string());
        assert!(is_relaunch_excluded("discord", &cfg));
        assert!(!should_relaunch_rule(&discord, &cfg));
        // Les autres apps restent relancées
        let spotify = cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Spotify.exe")
            .unwrap()
            .clone();
        assert!(should_relaunch_rule(&spotify, &cfg));

        // Consoles / helpers / helpers auto-respawn : jamais relancés
        assert!(!should_relaunch_rule(&helper, &cfg));
        let widgets = cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Widgets.exe")
            .unwrap()
            .clone();
        assert!(!should_relaunch_rule(&widgets, &cfg));

        // Interrupteur maître global OFF : aucune app n'est relancée
        cfg.relaunch_all_closed_apps = false;
        cfg.relaunch_exclusions.clear();
        assert!(!should_relaunch_rule(&discord, &cfg));
        assert!(!should_relaunch_rule(&spotify, &cfg));
    }

    #[test]
    fn finds_group_root_pids_preferring_visible_window() {
        let p_root_hidden = RunningProcess {
            pid: 100,
            parent_pid: 10,
            name: "Spotify.exe".to_string(),
        };
        let p_root_vis = RunningProcess {
            pid: 200,
            parent_pid: 10,
            name: "Spotify.exe".to_string(),
        };
        let p_child = RunningProcess {
            pid: 300,
            parent_pid: 100,
            name: "Spotify.exe".to_string(),
        };
        let group = vec![&p_root_hidden, &p_root_vis, &p_child];
        let visible = HashSet::from([200]);
        assert_eq!(find_group_root_pids(&group, &visible), vec![200, 100]);
    }

    #[test]
    fn snapshot_relaunch_includes_foreground_and_background_but_never_inactive_or_excluded() {
        let mut cfg = Config::default();
        let edge_rule = ProcessRule {
            name: "msedge.exe".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: true,
            note: String::new(),
        };
        let freecode_rule = ProcessRule {
            name: "freecode.exe".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: true,
            note: String::new(),
        };
        let helper_rule = ProcessRule {
            name: "opencode.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: true,
            relaunch_on_exit: true,
            note: String::new(),
        };

        // Tout processus bureau réellement lancé (premier plan OU arrière-plan) est relancé
        assert!(is_app_eligible_for_relaunch("msedge", &[101, 102], &edge_rule, &cfg));
        assert!(is_app_eligible_for_relaunch("freecode", &[205], &freecode_rule, &cfg));
        // Inactif (desktop_pids vide) : JAMAIS relancé
        assert!(!is_app_eligible_for_relaunch("msedge", &[], &edge_rule, &cfg));
        // Helper CLI / moteur interne : jamais relancé automatiquement
        assert!(!is_app_eligible_for_relaunch("opencode", &[300], &helper_rule, &cfg));
        // Exclu dans « Ne pas relancer » : jamais relancé
        cfg.relaunch_exclusions.push("msedge.exe".to_string());
        assert!(!is_app_eligible_for_relaunch("msedge", &[101, 102], &edge_rule, &cfg));
    }

    #[test]
    fn active_game_whitelist_merges_and_protects_children() {
        let mut cfg = Config::default();
        cfg.game_whitelists.push(crate::config::GameWhitelist {
            game: "League of Legends.exe".to_string(),
            processes: vec!["Blitz.exe".to_string()],
        });
        cfg.game_whitelists.push(crate::config::GameWhitelist {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            processes: vec!["Overwolf.exe".to_string()],
        });
        let running = vec![
            RunningProcess { pid: 1, parent_pid: 0, name: "League of Legends.exe".to_string() },
            RunningProcess { pid: 2, parent_pid: 0, name: "VALORANT-Win64-Shipping.exe".to_string() },
            RunningProcess { pid: 10, parent_pid: 0, name: "Overwolf.exe".to_string() },
            RunningProcess { pid: 11, parent_pid: 10, name: "OverwolfBrowser.exe".to_string() },
        ];
        let (games, procs) = active_game_whitelist(&cfg, &running);
        assert!(games.unwrap().contains("League of Legends.exe"));
        assert!(procs.contains("blitz"));
        assert!(procs.contains("overwolf"));
        let descendants = detect::collect_descendant_pids(&running, &[10]);
        assert!(descendants.contains(&11));
    }

    #[test]
    fn preserves_existing_state_when_merging() {
        let mut existing = SessionState::new("session 1");
        existing.original_power_plan_guid = Some("381b4222-f694-41f0-9685-ff5bb260df2e".to_string());
        existing.stopped_services.push("DiagTrack".to_string());
        existing.relaunch_processes.push(RelaunchEntry {
            name: "Spotify.exe".to_string(),
            executable_path: r"C:\Spotify.exe".to_string(),
            aumid: None,
            args: Vec::new(),
        });

        let merged = merge_session_state(Some(existing), "session 2");
        assert_eq!(merged.reason, "session 2");
        assert_eq!(
            merged.original_power_plan_guid.as_deref(),
            Some("381b4222-f694-41f0-9685-ff5bb260df2e")
        );
        assert_eq!(merged.stopped_services, vec!["DiagTrack".to_string()]);
        assert_eq!(merged.relaunch_processes.len(), 1);
    }

    #[test]
    fn diagnose_relaunch_rejects_helpers_exclusions_and_disabled_global() {
        let mut cfg = Config::default();

        let helper = diagnose_relaunch("python.exe", &cfg);
        assert!(!helper.ok);
        assert!(helper.summary_fr.contains("helper"));

        cfg.relaunch_exclusions.push("brave.exe".to_string());
        let excluded = diagnose_relaunch("brave.exe", &cfg);
        assert!(!excluded.ok);
        assert!(excluded.summary_fr.contains("Ne pas relancer"));

        cfg.relaunch_all_closed_apps = false;
        let disabled = diagnose_relaunch("chrome.exe", &cfg);
        assert!(!disabled.ok);
        assert!(disabled.summary_fr.contains("désactivée"));
    }

    #[test]
    fn classifies_windows_os_vs_third_party_service_paths() {
        assert!(is_windows_os_service_image_path(
            r"C:\WINDOWS\System32\svchost.exe -k netsvcs -p"
        ));
        assert!(is_windows_os_service_image_path(
            r"C:\WINDOWS\system32\SearchIndexer.exe /Embedding"
        ));
        assert!(is_windows_os_service_image_path(
            r"%SystemRoot%\System32\msdtc.exe"
        ));
        assert!(is_windows_os_service_image_path(
            r"\SystemRoot\System32\spoolsv.exe"
        ));

        assert!(!is_windows_os_service_image_path(
            r#""C:\Program Files\NordVPN\NordSec ThreatProtection\nordsec-threatprotection-service.exe" --version 8.15.13.0"#
        ));
        assert!(!is_windows_os_service_image_path(
            r#""C:\Program Files\RustDesk\RustDesk.exe" --service"#
        ));
        assert!(!is_windows_os_service_image_path(
            r"C:\WINDOWS\System32\DriverStore\FileRepository\logi_lamparray_usb.inf_amd64_0efdf0d8d6ee547b\logi_lamparray_service.AMD64.exe"
        ));
        assert!(!is_windows_os_service_image_path(
            r#""C:\WINDOWS\system32\wallpaperservice64.exe" -p "C:\Program Files (x86)\Steam\steamapps\common\wallpaper_engine\wallpaper64.exe""#
        ));
        assert!(!is_windows_os_service_image_path(
            r#""C:\Program Files\WSL\wslservice.exe""#
        ));
        assert!(!is_windows_os_service_image_path(
            r#""C:\Program Files\WindowsApps\Microsoft.GamingServices_39.120.8001.0_x64__8wekyb3d8bbwe\GamingServices.exe""#
        ));
    }

    #[test]
    fn classifies_service_start_poll_states_accurately() {
        assert_eq!(classify_service_start_poll(4, 0, 0, 0), ServiceStartPoll::Running);
        assert_eq!(classify_service_start_poll(4, 1067, 0, 500), ServiceStartPoll::Running);
        assert_eq!(classify_service_start_poll(2, 0, 0, 500), ServiceStartPoll::Pending);
        assert_eq!(classify_service_start_poll(1, 0, 0, 150), ServiceStartPoll::Pending);
        assert_eq!(
            classify_service_start_poll(1, 0, 0, 300),
            ServiceStartPoll::CleanSelfExit
        );
        assert_eq!(
            classify_service_start_poll(1, 1066, 42, 400),
            ServiceStartPoll::Failed(1066, 42)
        );
        assert_eq!(
            classify_service_start_poll(1, 0, 5, 400),
            ServiceStartPoll::Failed(0, 5)
        );
    }

    #[test]
    fn self_protection_never_matches_current_pid_or_dfwoptimizer_variants() {
        let mut cfg = Config::default();
        let current_exe = safety::current_exe_normalized_name()
            .expect("current exe name")
            .to_string();
        for candidate in [
            "DFWOptimizer.exe".to_string(),
            "DFWOptimiser.exe".to_string(),
            "DFWOptimizer-cli.exe".to_string(),
            current_exe.clone(),
        ] {
            cfg.kill_processes.push(ProcessRule {
                name: candidate,
                category: ResourceCategory::Ram,
                enabled: true,
                force_kill: true,
                relaunch_on_exit: false,
                note: String::new(),
            });
        }
        let self_pid = std::process::id();
        assert!(match_allowed_rule("chrome.exe", self_pid, &cfg).is_none());
        assert!(match_allowed_rule("DFWOptimizer.exe", 99_999, &cfg).is_none());
        assert!(match_allowed_rule("DFWOptimiser.exe", 99_999, &cfg).is_none());
        assert!(match_allowed_rule("DFWOptimizer-cli.exe", 99_999, &cfg).is_none());
        assert!(match_allowed_rule(&current_exe, 99_999, &cfg).is_none());
    }

    #[test]
    fn power_guid_struct_round_trip() {
        let high_perf = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
        let parsed = parse_guid_struct(high_perf).expect("valid high perf GUID");
        assert_eq!(parsed.data1, 0x8c5e_7fda);
        assert_eq!(parsed.data2, 0xe8bf);
        assert_eq!(parsed.data3, 0x4a96);
        assert_eq!(
            parsed.data4,
            [0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c]
        );
        assert_eq!(format_guid_struct(&parsed), high_perf);

        let upper = "381B4222-F694-41F0-9685-FF5BB260DF2E";
        let balanced = parse_guid_struct(upper).expect("valid uppercase GUID");
        assert_eq!(
            format_guid_struct(&balanced),
            "381b4222-f694-41f0-9685-ff5bb260df2e"
        );

        assert!(parse_guid_struct("invalid").is_none());
        assert!(parse_guid_struct("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635g").is_none());
        assert!(parse_guid_struct("8c5e7fda_e8bf_4a96_9a85_a6e23a8c635c").is_none());
    }
}
