//! Orchestration des optimisations (fermeture douce/relance de processus, services SCM, powercfg)
//! et implémentation du simulateur `--dry-run` ainsi que du restaurateur Windows.

use crate::config::{Config, ProcessRule, ResourceCategory};
use crate::detect::{self, RunningProcess};
use crate::memory_cleaner::{self, MemoryCleanReport};
use crate::metrics::ActionCounts;
use crate::network::{self, NetworkRollbackState, NetworkRuntime};
use crate::safety;
use crate::state::{self, RelaunchEntry, SessionState, SystemRestorer};
use crate::win_utils;
use std::collections::{HashMap, HashSet};
use std::path::Path;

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

/// Retourne la règle active correspondant au processus si et seulement s'il n'est pas
/// bloqué par la denylist ni par `watch_processes` ni par `whitelist_processes` ni égal au processus courant.
fn match_allowed_rule<'a>(
    proc_name: &str,
    pid: u32,
    config: &'a Config,
) -> Option<&'a ProcessRule> {
    if pid == std::process::id() {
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

/// Détermine la whitelist d'applications propre au jeu actuellement détecté.
///
/// Retourne `(nom du jeu détecté, noms normalisés des processus à préserver)`. La whitelist
/// n'est active que si un processus en cours correspond (nom normalisé) au champ `game`
/// d'une entrée de `config.game_whitelists`.
pub fn active_game_whitelist(
    config: &Config,
    running: &[RunningProcess],
) -> (Option<String>, HashSet<String>) {
    for proc_info in running {
        let norm = safety::normalize_process_name(&proc_info.name);
        if norm.is_empty() {
            continue;
        }
        if let Some(entry) = config
            .game_whitelists
            .iter()
            .find(|e| safety::normalize_process_name(&e.game) == norm)
        {
            let processes = entry
                .processes
                .iter()
                .map(|p| safety::normalize_process_name(p))
                .filter(|p| !p.is_empty())
                .collect();
            return (Some(proc_info.name.clone()), processes);
        }
    }
    (None, HashSet::new())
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

/// Lit le GUID du plan d'alimentation actuellement actif via `powercfg /getactivescheme`.
pub fn get_active_power_plan_guid() -> Result<String, String> {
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

/// Liste tous les GUIDs de plans d'alimentation disponibles via `powercfg /list`.
pub fn list_power_plan_guids() -> Result<Vec<String>, String> {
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

/// Active un plan d'alimentation par GUID via `powercfg /setactive <guid>`.
pub fn set_power_plan_guid(guid: &str) -> Result<(), String> {
    if !win_utils::is_valid_guid(guid) {
        return Err(format!("GUID de plan d'alimentation invalide : '{guid}'"));
    }
    let normalized = guid.trim().to_ascii_lowercase();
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
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut buffer = vec![0u16; 32768];
        let mut size = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buffer.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok != 0 && size > 0 {
            Some(String::from_utf16_lossy(&buffer[..size as usize]))
        } else {
            None
        }
    }
}

#[cfg(windows)]
struct VisibleWindowCtx {
    pids: HashSet<u32>,
    target_filter: Option<HashSet<u32>>,
    send_close: bool,
    sent_count: usize,
}

#[cfg(windows)]
unsafe extern "system" fn enum_top_level_visible_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetParent, GetWindow, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, GW_OWNER,
        WM_CLOSE,
    };

    let ctx = &mut *(lparam as *mut VisibleWindowCtx);
    if IsWindowVisible(hwnd) == 0 {
        return 1;
    }
    // Ignore les fenêtres enfants, popups secondaires et tool windows possédées
    if !GetParent(hwnd).is_null() || !GetWindow(hwnd, GW_OWNER).is_null() {
        return 1;
    }
    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == 0 {
        return 1;
    }
    let matched = match &ctx.target_filter {
        Some(filter) => filter.contains(&win_pid),
        None => true,
    };
    if matched {
        ctx.pids.insert(win_pid);
        if ctx.send_close {
            PostMessageW(hwnd, WM_CLOSE, 0, 0);
            ctx.sent_count += 1;
        }
    }
    1
}

#[cfg(windows)]
fn collect_visible_main_window_pids(filter: Option<&HashSet<u32>>) -> HashSet<u32> {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    let mut ctx = VisibleWindowCtx {
        pids: HashSet::new(),
        target_filter: filter.cloned(),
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
fn send_wm_close_to_main_windows(target_pids: &HashSet<u32>) -> usize {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    if target_pids.is_empty() {
        return 0;
    }
    let mut ctx = VisibleWindowCtx {
        pids: HashSet::new(),
        target_filter: Some(target_pids.clone()),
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
fn terminate_pid(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};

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
/// 2. Attend `graceful_timeout_secs` (plus une courte grâce si la fenêtre visible vient de disparaître).
/// 3. Si un groupe a `force_kill == true` OU n'a plus aucune fenêtre visible (ex. Spotify réduit en tray,
///    ou helper orphelin après fermeture de la fenêtre), termine **tous** les PIDs restants du groupe.
/// 4. Ne marque un groupe comme fermé que si **zéro** PID de ce groupe ne tourne encore.
#[cfg(windows)]
fn close_target_groups(
    groups: &[TargetGroup<'_>],
    graceful_timeout_secs: u64,
    verbose: bool,
) -> (HashSet<String>, HashSet<u32>, Vec<String>) {
    use std::thread;
    use std::time::{Duration, Instant};

    let self_pid = std::process::id();
    let mut safe_groups: Vec<(&TargetGroup<'_>, Vec<u32>)> = Vec::new();
    let mut all_target_pids = HashSet::new();

    for group in groups {
        if safety::is_process_denied(&group.display_name) {
            continue;
        }
        let pids: Vec<u32> = group
            .pids
            .iter()
            .copied()
            .filter(|&pid| pid != self_pid && pid > 4)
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

    // Phase 1 : WM_CLOSE uniquement sur les fenêtres principales visibles
    let initial_visible = collect_visible_main_window_pids(Some(&all_target_pids));
    let sent = send_wm_close_to_main_windows(&all_target_pids);
    if verbose {
        println!("[VERBOSE] WM_CLOSE envoyé à {sent} fenêtre(s) principale(s) visible(s).");
    }

    let deadline = Instant::now() + Duration::from_secs(graceful_timeout_secs);
    let mut alive = running_pid_set();
    while Instant::now() < deadline {
        if all_target_pids.iter().all(|pid| !alive.contains(pid)) {
            break;
        }
        thread::sleep(Duration::from_millis(200));
        alive = running_pid_set();
    }

    // Courte grâce supplémentaire si une fenêtre visible vient juste de se fermer (ex. flush disque)
    let remaining_pids: HashSet<u32> = all_target_pids
        .iter()
        .copied()
        .filter(|pid| alive.contains(pid))
        .collect();
    let visible_after_wait = if !remaining_pids.is_empty() {
        collect_visible_main_window_pids(Some(&remaining_pids))
    } else {
        HashSet::new()
    };
    let just_hid_window = safe_groups.iter().any(|(_, pids)| {
        let had_vis = pids.iter().any(|p| initial_visible.contains(p));
        let has_vis = pids.iter().any(|p| visible_after_wait.contains(p));
        let still_alive = pids.iter().any(|p| alive.contains(p));
        had_vis && !has_vis && still_alive
    });
    if just_hid_window {
        thread::sleep(Duration::from_millis(500));
        alive = running_pid_set();
    }

    // Phase 2 : terminaison propre des groupes complets (tray/background ou force_kill)
    let remaining_pids_phase2: HashSet<u32> = all_target_pids
        .iter()
        .copied()
        .filter(|pid| alive.contains(pid))
        .collect();
    let visible_phase2 = if !remaining_pids_phase2.is_empty() {
        collect_visible_main_window_pids(Some(&remaining_pids_phase2))
    } else {
        HashSet::new()
    };

    let mut forced_any = false;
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
                if terminate_pid(pid) {
                    forced_any = true;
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

    // Phase 3 : polling jusqu'à 2,4 s pour laisser les arbres Chromium/Electron finir de sortir
    if forced_any {
        for _ in 0..16 {
            thread::sleep(Duration::from_millis(150));
            alive = running_pid_set();
            if all_target_pids.iter().all(|pid| !alive.contains(pid)) {
                break;
            }
        }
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
fn stop_service_win32(service_name: &str) -> Result<bool, String> {
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
        SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED,
    };

    if safety::is_service_denied(service_name) {
        return Err(format!("Service '{service_name}' bloqué par la denylist"));
    }

    let wide_name = win_utils::to_wide_null(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("OpenSCManagerW a échoué (droits administrateur requis)".to_string());
        }
        let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_STOP);
        if service.is_null() {
            CloseServiceHandle(scm);
            return Err(format!(
                "Service '{service_name}' introuvable ou accès refusé"
            ));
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
            CloseServiceHandle(scm);
            return Err(format!(
                "QueryServiceStatusEx a échoué pour '{service_name}'"
            ));
        }

        // N'arrête QUE les services actuellement en SERVICE_RUNNING (ne touche jamais StartType)
        if ssp.dwCurrentState != SERVICE_RUNNING {
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return Ok(false);
        }

        let mut status: SERVICE_STATUS = std::mem::zeroed();
        if ControlService(service, SERVICE_CONTROL_STOP, &mut status) == 0 {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return Err(format!(
                "ControlService(STOP) a échoué pour '{service_name}' : {err}"
            ));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut stopped = status.dwCurrentState == SERVICE_STOPPED;
        while !stopped && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(250));
            let ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            if ok != 0 && ssp.dwCurrentState == SERVICE_STOPPED {
                stopped = true;
            }
        }

        CloseServiceHandle(service);
        CloseServiceHandle(scm);

        if stopped {
            Ok(true)
        } else {
            Err(format!(
                "Le service '{service_name}' n'est pas passé à SERVICE_STOPPED dans le délai imparti"
            ))
        }
    }
}

#[cfg(windows)]
fn start_service_win32(service_name: &str) -> Result<(), String> {
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, StartServiceW,
        SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
        SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS_PROCESS,
    };

    let wide_name = win_utils::to_wide_null(service_name);
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err("OpenSCManagerW a échoué (droits administrateur requis)".to_string());
        }
        let service = OpenServiceW(scm, wide_name.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_START);
        if service.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(format!("Impossible d'ouvrir '{service_name}' : {err}"));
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
            CloseServiceHandle(scm);
            return Ok(());
        }

        if StartServiceW(service, 0, std::ptr::null()) == 0 {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return Err(format!("StartServiceW a échoué pour '{service_name}' : {err}"));
        }

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut running = false;
        while !running && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(250));
            let ok = QueryServiceStatusEx(
                service,
                SC_STATUS_PROCESS_INFO,
                (&mut ssp as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes_needed,
            );
            if ok != 0 && ssp.dwCurrentState == SERVICE_RUNNING {
                running = true;
            }
        }

        CloseServiceHandle(service);
        CloseServiceHandle(scm);

        if running {
            Ok(())
        } else {
            Err(format!(
                "Le service '{service_name}' n'a pas atteint SERVICE_RUNNING dans le délai imparti"
            ))
        }
    }
}

// ---------- Stubs non-Windows pour compilation/tests Linux ----------

#[cfg(not(windows))]
fn query_process_image_path(_pid: u32) -> Option<String> {
    None
}

#[cfg(not(windows))]
fn collect_visible_main_window_pids(_filter: Option<&HashSet<u32>>) -> HashSet<u32> {
    HashSet::new()
}

#[cfg(not(windows))]
fn close_target_groups(
    _groups: &[TargetGroup<'_>],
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
fn stop_service_win32(_service_name: &str) -> Result<bool, String> {
    Ok(false)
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
        let mut seen_wl = HashSet::new();
        let (_game_wl_name, game_wl_processes) = active_game_whitelist(config, &processes);
        for proc_info in processes {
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

/// Phase de fermeture des applications armées : snapshot des apps ouvertes, préparation
/// des relances, sauvegarde atomique puis fermeture propre par groupe.
fn run_close_phase(
    config: &Config,
    state_path: &Path,
    verbose: bool,
    summary: &mut ActivationSummary,
    session: &mut SessionState,
    matched_services: &mut Vec<String>,
) -> Result<(), String> {
    // 1. Snapshot AVANT fermeture : toutes les applications de bureau actuellement ouvertes.
    // Seules celles effectivement fermées ci-dessous seront enregistrées pour relance.
    let running = detect::enumerate_processes().unwrap_or_default();
    let open_apps_before_close: HashSet<String> = running
        .iter()
        .filter(|p| win_utils::query_process_session_id(p.pid) != Some(0))
        .map(|p| safety::normalize_process_name(&p.name))
        .collect();
    let service_pid_map = map_own_process_service_pids();
    let mut grouped_procs: HashMap<String, Vec<&RunningProcess>> = HashMap::new();
    let mut grouped_rules: HashMap<String, &ProcessRule> = HashMap::new();
    // Whitelist conditionnée au jeu détecté (ex. Blitz + Spotify préservés seulement pour LoL).
    let (game_wl_name, game_wl_processes) = active_game_whitelist(config, &running);
    let mut game_wl_preserved: HashSet<String> = HashSet::new();

    for proc_info in &running {
        if let Some(rule) = match_allowed_rule(&proc_info.name, proc_info.pid, config) {
            let norm = safety::normalize_process_name(&proc_info.name);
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
    let visible_pids = collect_visible_main_window_pids(Some(&all_group_pids));

    let mut groups: Vec<TargetGroup<'_>> = Vec::with_capacity(grouped_procs.len());
    let mut non_relaunch_rules: HashSet<String> = HashSet::new();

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

        if desktop_procs.is_empty() || !open_apps_before_close.contains(&norm_name) {
            continue;
        }

        let root_pids = find_group_root_pids(&desktop_procs, &visible_pids);
        let is_non_relaunchable = safety::is_non_relaunchable_console_or_helper(&display_name)
            || safety::is_os_auto_respawn_helper(&display_name);

        if should_relaunch_rule(rule, config) {
            if is_non_relaunchable {
                summary.notes.push(format!(
                    "{display_name} (console/helper) : non relancé automatiquement"
                ));
            } else {
                let mut aumid: Option<String> = None;
                for &rpid in &root_pids {
                    if let Some(id) = win_utils::query_process_aumid(rpid) {
                        aumid = Some(id);
                        break;
                    }
                }
                if aumid.is_none() {
                    for p in &desktop_procs {
                        if let Some(id) = win_utils::query_process_aumid(p.pid) {
                            aumid = Some(id);
                            break;
                        }
                    }
                }

                let mut exe_opt: Option<String> = None;
                for &rpid in &root_pids {
                    if let Some(path) = query_process_image_path(rpid) {
                        exe_opt = Some(path);
                        break;
                    }
                }
                if exe_opt.is_none() {
                    for p in &desktop_procs {
                        if let Some(path) = query_process_image_path(p.pid) {
                            exe_opt = Some(path);
                            break;
                        }
                    }
                }

                if let Some(exe_path) = exe_opt {
                    let (final_exe, final_args) = if aumid.is_none() {
                        win_utils::resolve_squirrel_launcher(&exe_path)
                            .unwrap_or_else(|| (exe_path, Vec::new()))
                    } else {
                        (exe_path, Vec::new())
                    };
                    if aumid.is_none()
                        && final_args.is_empty()
                        && win_utils::is_console_subsystem_exe(&final_exe)
                    {
                        summary.notes.push(format!(
                            "{display_name} (application console) : non relancé automatiquement"
                        ));
                    } else {
                        session.relaunch_processes.push(RelaunchEntry {
                            name: display_name.clone(),
                            executable_path: final_exe,
                            aumid,
                            args: final_args,
                        });
                    }
                } else if let Some(id) = aumid {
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
        }
        // (Les apps listées dans relaunch_exclusions sont volontairement absentes de
        // session.relaunch_processes et signalées dans les notes de fin de session.)

        groups.push(TargetGroup {
            norm_name,
            display_name,
            rule,
            pids: desktop_procs.into_iter().map(|p| p.pid).collect(),
            root_pids,
        });
    }

    // Sauvegarde atomique initiale AVANT toute action destructive/système
    state::save_atomic(state_path, session)?;

    // 2. Fermeture propre par groupe (fenêtres visibles d'abord, puis tray/orphelins/force)
    let (closed_groups, closed_pids, close_notes) =
        close_target_groups(&groups, config.graceful_timeout_secs, verbose);
    summary.notes.extend(close_notes);
    let skipped_relaunch_off = closed_groups
        .iter()
        .filter(|g| non_relaunch_rules.contains(*g))
        .count();
    if skipped_relaunch_off > 0 {
        summary.notes.push(format!(
            "{skipped_relaunch_off} app(s) fermée(s) exclue(s) de la relance automatique (voir Paramètres → Ne pas relancer)."
        ));
    }
    for group in &groups {
        let closed_count = group.pids.iter().filter(|pid| closed_pids.contains(pid)).count();
        match group.rule.category {
            ResourceCategory::Ram => summary.counts.processes_ram += closed_count,
            ResourceCategory::Cpu => summary.counts.processes_cpu += closed_count,
            ResourceCategory::Gpu => summary.counts.processes_gpu += closed_count,
        }
    }

    // Ne conserve dans state.json QUE les applications réellement fermées (tous PIDs ou racines)
    let before_relaunch_len = session.relaunch_processes.len();
    session
        .relaunch_processes
        .retain(|entry| closed_groups.contains(&safety::normalize_process_name(&entry.name)));
    if session.relaunch_processes.len() != before_relaunch_len {
        session.touch();
        state::save_atomic(state_path, session)?;
    }

    Ok(())
}

/// Applique les optimisations configurées et persiste `state.json` de manière atomique
/// AVANT toute modification système (services / plan d'alimentation).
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
    let mut session = SessionState::new(reason);
    let elevated = win_utils::is_elevated();
    let mut matched_services: Vec<String> = Vec::new();

    if close_apps {
        run_close_phase(config, state_path, verbose, &mut summary, &mut session, &mut matched_services)?;
    }

    // 3. Services et plan d'alimentation (privilèges administrateur requis)
    if !elevated {
        eprintln!(
            "[AVERTISSEMENT] Privilèges administrateur absents : arrêt des services et changement de plan d'alimentation ignorés."
        );
        summary.power_plan_summary = Some("ignoré (droits administrateur requis)".to_string());
    } else {
        // 3a. Services SCM (config.stop_services + services détectés dans kill_processes)
        let mut service_targets: Vec<String> = config
            .stop_services
            .iter()
            .filter(|r| r.enabled)
            .map(|r| r.name.clone())
            .collect();
        for svc_name in matched_services {
            if !service_targets
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&svc_name))
            {
                service_targets.push(svc_name);
            }
        }
        for svc_name in service_targets {
            if safety::is_service_denied(&svc_name) {
                if verbose {
                    eprintln!("[SECURITE] Service '{svc_name}' ignoré (denylist).");
                }
                continue;
            }

            let was_running = match is_service_running_win32(&svc_name) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[AVERTISSEMENT] Impossible d'interroger '{svc_name}' : {e}");
                    continue;
                }
            };
            if !was_running {
                if verbose {
                    println!("[VERBOSE] Service '{svc_name}' déjà arrêté (ignoré).");
                }
                continue;
            }

            // Enregistrer atomiquement avant l'arrêt pour permettre un rollback après crash
            if !session
                .stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&svc_name))
            {
                session.stopped_services.push(svc_name.clone());
                session.touch();
                state::save_atomic(state_path, &session)?;
            }

            match stop_service_win32(&svc_name) {
                Ok(true) => {
                    summary.counts.services_stopped += 1;
                    if verbose {
                        println!("[VERBOSE] Service '{svc_name}' arrêté.");
                    }
                }
                Ok(false) => {
                    session
                        .stopped_services
                        .retain(|s| !s.eq_ignore_ascii_case(&svc_name));
                    session.touch();
                    state::save_atomic(state_path, &session)?;
                }
                Err(e) => {
                    eprintln!("[AVERTISSEMENT] Échec de l'arrêt de '{svc_name}' : {e}");
                    if let Ok(true) = is_service_running_win32(&svc_name) {
                        session
                            .stopped_services
                            .retain(|s| !s.eq_ignore_ascii_case(&svc_name));
                        session.touch();
                        state::save_atomic(state_path, &session)?;
                    }
                }
            }
        }

        // 3b. Plan d'alimentation Windows
        if config.manage_power_plan {
            let target_guid = config.game_power_plan_guid.trim().to_ascii_lowercase();
            match (get_active_power_plan_guid(), list_power_plan_guids()) {
                (Ok(current), Ok(available)) => {
                    if current == target_guid {
                        summary.power_plan_summary =
                            Some(format!("déjà sur {target_guid} (aucun changement)"));
                    } else if !available.iter().any(|g| g == &target_guid) {
                        eprintln!(
                            "[AVERTISSEMENT] Plan d'alimentation cible '{target_guid}' absent de `powercfg /list` : ignoré."
                        );
                        summary.power_plan_summary =
                            Some(format!("GUID cible {target_guid} introuvable"));
                    } else {
                        // Sauvegarder le GUID d'origine AVANT d'appeler powercfg /setactive
                        session.original_power_plan_guid = Some(current.clone());
                        session.touch();
                        state::save_atomic(state_path, &session)?;

                        match set_power_plan_guid(&target_guid) {
                            Ok(()) => {
                                summary.power_plan_summary =
                                    Some(format!("{current} -> {target_guid}"));
                            }
                            Err(e) => {
                                eprintln!("[AVERTISSEMENT] {e}");
                                session.original_power_plan_guid = None;
                                session.touch();
                                state::save_atomic(state_path, &session)?;
                                summary.power_plan_summary = Some("échec du changement".to_string());
                            }
                        }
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

    // 4. Nettoyage RAM natif (si activé au lancement du jeu)
    if config.memory_cleaner.clean_on_game_start && config.memory_cleaner.areas.any_enabled() {
        if elevated {
            let report = memory_cleaner::clean_memory(
                &config.memory_cleaner.areas,
                config,
                true,
                reason,
            );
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

    // 4b. Optimisation VRAM : trim du working set des applications GPU d'arrière-plan
    //     (les apps restent ouvertes ; libère la mémoire système adossée aux allocations GPU).
    if elevated {
        match memory_cleaner::trim_background_gpu_processes(config) {
            Ok(n) if n > 0 => summary.notes.push(format!(
                "[VRAM] Working set libéré pour {n} processus GPU d'arrière-plan."
            )),
            Ok(_) => summary
                .notes
                .push("[VRAM] Aucun processus GPU d'arrière-plan à optimiser.".to_string()),
            Err(e) => summary.notes.push(format!("[VRAM] Trim ignoré : {e}")),
        }
    } else {
        summary
            .notes
            .push("Optimisation VRAM ignorée (droits administrateur requis).".to_string());
    }

    // 5. Optimisations réseau (si activées au lancement du jeu)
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

    // Si rien n'a besoin d'être restauré (aucun service arrêté, pas de plan changé, pas de relance),
    // on supprime state.json pour ne pas laisser de fichier vide orphelin.
    if session.is_empty() {
        state::remove_if_exists(state_path)?;
    }

    Ok(summary)
}

/// Implémentation Windows de `SystemRestorer`.
pub struct WindowsSystemRestorer;

impl SystemRestorer for WindowsSystemRestorer {
    fn start_service(&self, service_name: &str) -> Result<(), String> {
        if !win_utils::is_elevated() {
            return Err("privilèges administrateur requis pour relancer le service".to_string());
        }
        start_service_win32(service_name)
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
        if safety::is_process_denied(&entry.name) {
            return Err("processus protégé par la denylist".to_string());
        }
        if safety::is_non_relaunchable_console_or_helper(&entry.name) {
            return Ok(());
        }
        if entry.aumid.is_none()
            && entry.args.is_empty()
            && win_utils::is_console_subsystem_exe(&entry.executable_path)
        {
            return Ok(());
        }
        let target_norm = safety::normalize_process_name(&entry.name);
        if let Ok(running) = detect::enumerate_processes() {
            if running.iter().any(|p| {
                safety::normalize_process_name(&p.name) == target_norm
                    && win_utils::query_process_session_id(p.pid) != Some(0)
            }) {
                return Ok(());
            }
        }
        let res = win_utils::spawn_user_app(
            &entry.executable_path,
            &entry.args,
            entry.aumid.as_deref(),
        );
        if res.is_ok() {
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        res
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
}
