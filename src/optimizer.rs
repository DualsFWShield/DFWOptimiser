//! Orchestration des optimisations (fermeture douce/relance de processus, services SCM, powercfg)
//! et implémentation du simulateur `--dry-run` ainsi que du restaurateur Windows.

use crate::config::{Config, ProcessRule, ResourceCategory};
use crate::detect;
use crate::metrics::ActionCounts;
use crate::safety;
use crate::state::{self, RelaunchEntry, SessionState, SystemRestorer};
use crate::win_utils;
use std::collections::HashSet;
use std::path::Path;

/// Résumé d'une activation réelle.
#[derive(Debug, Default)]
pub struct ActivationSummary {
    pub counts: ActionCounts,
    pub power_plan_summary: Option<String>,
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

        out.push_str(&format!("\nPlan d'alimentation : {}", self.power_plan_note));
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
    if safety::is_whitelisted_process(proc_name, &config.whitelist_processes) {
        return None;
    }
    let normalized = safety::normalize_process_name(proc_name);
    config
        .kill_processes
        .iter()
        .find(|rule| rule.enabled && safety::normalize_process_name(&rule.name) == normalized)
}

/// Indique si une application fermée doit être relancée automatiquement à la restauration.
pub fn should_relaunch_rule(rule: &ProcessRule, config: &Config) -> bool {
    rule.relaunch_on_exit
        || (config.relaunch_all_closed_apps && !safety::is_os_auto_respawn_helper(&rule.name))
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
struct CloseWindowContext {
    target_pid: u32,
    sent_count: usize,
}

#[cfg(windows)]
unsafe extern "system" fn enum_windows_close_cb(
    hwnd: windows_sys::Win32::Foundation::HWND,
    lparam: windows_sys::Win32::Foundation::LPARAM,
) -> windows_sys::Win32::Foundation::BOOL {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        GetWindowThreadProcessId, PostMessageW, WM_CLOSE,
    };

    let ctx = &mut *(lparam as *mut CloseWindowContext);
    let mut win_pid: u32 = 0;
    GetWindowThreadProcessId(hwnd, &mut win_pid);
    if win_pid == ctx.target_pid {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
        ctx.sent_count += 1;
    }
    1
}

#[cfg(windows)]
fn send_wm_close_to_pid(pid: u32) -> usize {
    use windows_sys::Win32::Foundation::LPARAM;
    use windows_sys::Win32::UI::WindowsAndMessaging::EnumWindows;

    let mut ctx = CloseWindowContext {
        target_pid: pid,
        sent_count: 0,
    };
    unsafe {
        EnumWindows(
            Some(enum_windows_close_cb),
            (&mut ctx as *mut CloseWindowContext) as LPARAM,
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

/// Ferme un lot de processus cibles : envoie `WM_CLOSE` à tous d'abord, attend une seule fois
/// jusqu'à `graceful_timeout_secs`, puis appelle `TerminateProcess` uniquement pour ceux
/// encore actifs ayant `force_kill == true`. Retourne l'ensemble des PID effectivement fermés.
#[cfg(windows)]
fn close_target_processes_batch(
    targets: &[(u32, String, &ProcessRule)],
    graceful_timeout_secs: u64,
    verbose: bool,
) -> HashSet<u32> {
    use std::thread;
    use std::time::{Duration, Instant};

    let mut safe_targets: Vec<(u32, &str, bool)> = Vec::new();
    for (pid, name, rule) in targets {
        // Double vérification de sécurité avant tout appel OpenProcess/WM_CLOSE
        if *pid == std::process::id() || safety::is_process_denied(name) {
            continue;
        }
        let closed_windows = send_wm_close_to_pid(*pid);
        if verbose {
            println!(
                "[VERBOSE] WM_CLOSE envoyé à {closed_windows} fenêtre(s) de {name} (PID {pid})."
            );
        }
        safe_targets.push((*pid, name.as_str(), rule.force_kill));
    }

    if safe_targets.is_empty() {
        return HashSet::new();
    }

    let deadline = Instant::now() + Duration::from_secs(graceful_timeout_secs);
    let mut alive = running_pid_set();
    while Instant::now() < deadline {
        if safe_targets.iter().all(|(pid, _, _)| !alive.contains(pid)) {
            break;
        }
        thread::sleep(Duration::from_millis(200));
        alive = running_pid_set();
    }

    let mut forced_any = false;
    for &(pid, name, force_kill) in &safe_targets {
        if !alive.contains(&pid) {
            continue;
        }
        if force_kill {
            if verbose {
                println!("[VERBOSE] Délai expiré pour {name} (PID {pid}), appel TerminateProcess.");
            }
            if terminate_pid(pid) {
                forced_any = true;
            }
        } else if verbose {
            println!(
                "[VERBOSE] {name} (PID {pid}) est toujours actif mais force_kill=false : ignoré."
            );
        }
    }

    if forced_any {
        thread::sleep(Duration::from_millis(200));
        alive = running_pid_set();
    }

    safe_targets
        .into_iter()
        .filter(|(pid, _, _)| !alive.contains(pid))
        .map(|(pid, _, _)| pid)
        .collect()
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
fn close_target_processes_batch(
    _targets: &[(u32, String, &ProcessRule)],
    _graceful_timeout_secs: u64,
    _verbose: bool,
) -> HashSet<u32> {
    HashSet::new()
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
        for proc_info in processes {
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

/// Applique les optimisations configurées et persiste `state.json` de manière atomique
/// AVANT toute modification système (services / plan d'alimentation).
pub fn apply_optimization(
    config: &Config,
    state_path: &Path,
    reason: &str,
    verbose: bool,
) -> Result<ActivationSummary, String> {
    let mut summary = ActivationSummary::default();
    let mut session = SessionState::new(reason);
    let elevated = win_utils::is_elevated();

    // 1. Sélection et capture des chemins de relance des processus cibles (hors denylist/whitelist)
    let running = detect::enumerate_processes().unwrap_or_default();
    let mut seen_apps = HashSet::new();
    let mut targets: Vec<(u32, String, &ProcessRule)> = Vec::new();

    for proc_info in running {
        if let Some(rule) = match_allowed_rule(&proc_info.name, proc_info.pid, config) {
            if should_relaunch_rule(rule, config) {
                let app_key = safety::normalize_process_name(&proc_info.name);
                if !seen_apps.contains(&app_key) {
                    if let Some(exe_path) = query_process_image_path(proc_info.pid) {
                        seen_apps.insert(app_key);
                        session.relaunch_processes.push(RelaunchEntry {
                            name: proc_info.name.clone(),
                            executable_path: exe_path,
                        });
                    }
                }
            }
            targets.push((proc_info.pid, proc_info.name, rule));
        }
    }

    // Sauvegarde atomique initiale AVANT toute action destructive/système
    state::save_atomic(state_path, &session)?;

    // 2. Fermeture douce groupée (WM_CLOSE à tous puis attente unique ; TerminateProcess si force_kill)
    let closed_pids =
        close_target_processes_batch(&targets, config.graceful_timeout_secs, verbose);
    let mut closed_app_keys: HashSet<String> = HashSet::new();
    for (pid, name, rule) in &targets {
        if closed_pids.contains(pid) {
            closed_app_keys.insert(safety::normalize_process_name(name));
            match rule.category {
                ResourceCategory::Ram => summary.counts.processes_ram += 1,
                ResourceCategory::Cpu => summary.counts.processes_cpu += 1,
                ResourceCategory::Gpu => summary.counts.processes_gpu += 1,
            }
        }
    }

    // Ne conserve dans state.json que les applis dont au moins un processus s'est réellement fermé
    let before_relaunch_len = session.relaunch_processes.len();
    session
        .relaunch_processes
        .retain(|entry| closed_app_keys.contains(&safety::normalize_process_name(&entry.name)));
    if session.relaunch_processes.len() != before_relaunch_len {
        session.touch();
        state::save_atomic(state_path, &session)?;
    }

    // 3. Services et plan d'alimentation (privilèges administrateur requis)
    if !elevated {
        eprintln!(
            "[AVERTISSEMENT] Privilèges administrateur absents : arrêt des services et changement de plan d'alimentation ignorés."
        );
        summary.power_plan_summary = Some("ignoré (droits administrateur requis)".to_string());
    } else {
        // 3a. Services SCM
        for rule in &config.stop_services {
            if !rule.enabled {
                continue;
            }
            if safety::is_service_denied(&rule.name) {
                if verbose {
                    eprintln!("[SECURITE] Service '{}' ignoré (denylist).", rule.name);
                }
                continue;
            }

            let was_running = match is_service_running_win32(&rule.name) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("[AVERTISSEMENT] Impossible d'interroger '{}' : {e}", rule.name);
                    continue;
                }
            };
            if !was_running {
                if verbose {
                    println!("[VERBOSE] Service '{}' déjà arrêté (ignoré).", rule.name);
                }
                continue;
            }

            // Enregistrer atomiquement avant l'arrêt pour permettre un rollback après crash
            if !session
                .stopped_services
                .iter()
                .any(|s| s.eq_ignore_ascii_case(&rule.name))
            {
                session.stopped_services.push(rule.name.clone());
                session.touch();
                state::save_atomic(state_path, &session)?;
            }

            match stop_service_win32(&rule.name) {
                Ok(true) => {
                    summary.counts.services_stopped += 1;
                    if verbose {
                        println!("[VERBOSE] Service '{}' arrêté.", rule.name);
                    }
                }
                Ok(false) => {
                    session
                        .stopped_services
                        .retain(|s| !s.eq_ignore_ascii_case(&rule.name));
                    session.touch();
                    state::save_atomic(state_path, &session)?;
                }
                Err(e) => {
                    eprintln!("[AVERTISSEMENT] Échec de l'arrêt de '{}' : {e}", rule.name);
                    if let Ok(true) = is_service_running_win32(&rule.name) {
                        session
                            .stopped_services
                            .retain(|s| !s.eq_ignore_ascii_case(&rule.name));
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
        let target_norm = safety::normalize_process_name(&entry.name);
        if let Ok(running) = detect::enumerate_processes() {
            if running
                .iter()
                .any(|p| safety::normalize_process_name(&p.name) == target_norm)
            {
                return Ok(());
            }
        }
        win_utils::spawn_detached(&entry.executable_path)
    }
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
    fn should_relaunch_rule_respects_global_and_per_rule_flags() {
        let mut cfg = Config::default();
        let discord = ProcessRule {
            name: "Discord.exe".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: false,
            note: String::new(),
        };
        let widgets = ProcessRule {
            name: "Widgets.exe".to_string(),
            category: ResourceCategory::Gpu,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: false,
            note: String::new(),
        };

        // Avec relaunch_all_closed_apps = true (défaut) : Discord relancé, Widgets non (helper OS)
        assert!(should_relaunch_rule(&discord, &cfg));
        assert!(!should_relaunch_rule(&widgets, &cfg));

        // Si relaunch_all_closed_apps = false : seul relaunch_on_exit = true est relancé
        cfg.relaunch_all_closed_apps = false;
        assert!(!should_relaunch_rule(&discord, &cfg));
        let mut discord_explicit = discord.clone();
        discord_explicit.relaunch_on_exit = true;
        assert!(should_relaunch_rule(&discord_explicit, &cfg));
    }
}
