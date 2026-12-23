//! Contrôleur d'arrière-plan indépendant de l'UI pour `gamemode-gui`.
//!
//! Toutes les opérations potentiellement bloquantes (analyse PDH, snapshot processus,
//! delta CPU 500 ms, fermeture d'applis, services SCM, `powercfg`, rollback)
//! s'exécutent dans un thread dédié.

use crate::analyzer::{AnalyzedApp, ProcessAnalyzer};
use crate::config::{self, Config, ProcessRule, ResourceCategory, ValidationReport};
use crate::detect::{self, DebounceAction, DebounceMachine};
use crate::gui::GuiOptions;
use crate::metrics::{self, ActionCounts, SystemMetrics};
use crate::optimizer::{self, WindowsSystemRestorer};
use crate::safety;
use crate::state;
use crate::win_utils;
use std::collections::VecDeque;
use std::path::Path;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_LOG_LINES: usize = 200;

/// Commande envoyée par la fenêtre Win32 / l'icône systray au thread de fond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCommand {
    SetWatching(bool),
    ActivateNow,
    RestoreNow,
    RunDryRun,
    ToggleProcess(usize),
    ToggleForceKill(usize),
    ToggleRelaunch(usize),
    ToggleAutoRelaunchAll,
    RemoveKillProcess(usize),
    ToggleKillByName {
        name: String,
        category: ResourceCategory,
    },
    AddToWhitelist {
        name: String,
    },
    RemoveFromWhitelist {
        name: String,
    },
    ToggleService(usize),
    TogglePowerPlan,
    ReloadConfig,
    Shutdown,
}

/// État instantané consommé en lecture par le rendu GDI.
#[derive(Debug, Clone)]
pub struct UiSnapshot {
    pub elevated: bool,
    pub watching: bool,
    pub active: bool,
    pub debounce_state: &'static str,
    pub detected_game: String,
    pub metrics: SystemMetrics,
    pub baseline_ram_used_mb: Option<u64>,
    pub last_counts: ActionCounts,
    pub last_power_plan: Option<String>,
    pub config: Config,
    pub blocked_warnings: Vec<String>,
    pub analyzed_apps: Vec<AnalyzedApp>,
    pub logs: VecDeque<String>,
}

impl UiSnapshot {
    fn new(config: Config, elevated: bool) -> Self {
        Self {
            elevated,
            watching: true,
            active: false,
            debounce_state: "idle",
            detected_game: "Aucun jeu détecté".to_string(),
            metrics: SystemMetrics::default(),
            baseline_ram_used_mb: None,
            last_counts: ActionCounts::default(),
            last_power_plan: None,
            config,
            blocked_warnings: Vec::new(),
            analyzed_apps: Vec::new(),
            logs: VecDeque::with_capacity(MAX_LOG_LINES),
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        let secs = win_utils::unix_timestamp_secs();
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let line = format!("[{h:02}:{m:02}:{s:02}] {}", msg.into());
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.logs.push_back(line);
    }

    pub fn formatted_logs_crlf(&self) -> String {
        let mut out = String::new();
        for (idx, line) in self.logs.iter().enumerate() {
            if idx > 0 {
                out.push_str("\r\n");
            }
            out.push_str(line);
        }
        out
    }

    pub fn ram_freed_mb(&self) -> Option<i64> {
        self.baseline_ram_used_mb
            .map(|base| base as i64 - self.metrics.ram_used_mb as i64)
    }
}

/// Handle vers le contrôleur de fond possédé par la boucle UI.
pub struct GuiController {
    tx: Sender<WorkerCommand>,
    shared: Arc<Mutex<UiSnapshot>>,
    handle: Option<JoinHandle<()>>,
}

impl GuiController {
    pub fn spawn(opts: GuiOptions, notify: Box<dyn Fn() + Send + 'static>) -> Self {
        let (tx, rx) = mpsc::channel();
        let elevated = win_utils::is_elevated();
        let initial_config = ensure_and_load_config(&opts.config_path)
            .map(|(cfg, _)| cfg)
            .unwrap_or_default();
        let shared = Arc::new(Mutex::new(UiSnapshot::new(initial_config, elevated)));
        let worker_shared = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("gamemode-gui-worker".to_string())
            .spawn(move || {
                worker_loop(opts, rx, worker_shared, notify);
            })
            .expect("Impossible de démarrer le thread de fond gamemode-gui");

        Self {
            tx,
            shared,
            handle: Some(handle),
        }
    }

    pub fn send(&self, cmd: WorkerCommand) {
        let _ = self.tx.send(cmd);
    }

    pub fn snapshot(&self) -> UiSnapshot {
        self.shared.lock().unwrap().clone()
    }

    /// Demande un arrêt propre (restauration système incluse) et attend la fin du thread.
    pub fn shutdown(&mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for GuiController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn ensure_and_load_config(path: &Path) -> Result<(Config, ValidationReport), String> {
    if !path.exists() {
        config::init_config_file(path, false)?;
    }
    Config::load_from_path(path)
}

fn warnings_from_report(report: &ValidationReport) -> Vec<String> {
    let mut warnings = Vec::new();
    for entry in &report.blocked_processes {
        warnings.push(format!(
            "Processus '{}' bloqué par la denylist ({}).",
            entry.name, entry.reason
        ));
    }
    for entry in &report.blocked_services {
        warnings.push(format!(
            "Service '{}' bloqué par la denylist ({}).",
            entry.name, entry.reason
        ));
    }
    warnings
}

fn update_and_notify(
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
    f: impl FnOnce(&mut UiSnapshot),
) {
    {
        let mut guard = shared.lock().unwrap();
        f(&mut guard);
    }
    notify();
}

/// Applique une commande de modification de configuration en mémoire.
/// Retourne `Ok(Some(message))` si la config a été modifiée, `Ok(None)` si ignorée,
/// ou `Err(message)` si refusée par la sécurité / la whitelist.
pub fn apply_config_command(cfg: &mut Config, cmd: &WorkerCommand) -> Result<Option<String>, String> {
    match cmd {
        WorkerCommand::ToggleProcess(idx) => {
            let Some(rule) = cfg.kill_processes.get_mut(*idx) else {
                return Ok(None);
            };
            if !rule.enabled {
                if let Some(reason) = safety::denylist_reason_process(&rule.name) {
                    return Err(format!("'{}' protégé ({reason}).", rule.name));
                }
                if safety::is_whitelisted_process(&rule.name, &cfg.whitelist_processes) {
                    return Err(format!(
                        "'{}' est dans la whitelist. Retirez-le d'abord de la whitelist.",
                        rule.name
                    ));
                }
            }
            rule.enabled = !rule.enabled;
            Ok(Some(format!(
                "Processus '{}' : {}",
                rule.name,
                if rule.enabled { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleForceKill(idx) => {
            let Some(rule) = cfg.kill_processes.get_mut(*idx) else {
                return Ok(None);
            };
            rule.force_kill = !rule.force_kill;
            Ok(Some(format!(
                "Processus '{}' force_kill : {}",
                rule.name,
                if rule.force_kill { "oui" } else { "non (doux)" }
            )))
        }
        WorkerCommand::ToggleRelaunch(idx) => {
            let Some(rule) = cfg.kill_processes.get_mut(*idx) else {
                return Ok(None);
            };
            rule.relaunch_on_exit = !rule.relaunch_on_exit;
            Ok(Some(format!(
                "Processus '{}' relance à la fin : {}",
                rule.name,
                if rule.relaunch_on_exit { "oui" } else { "non" }
            )))
        }
        WorkerCommand::ToggleAutoRelaunchAll => {
            cfg.relaunch_all_closed_apps = !cfg.relaunch_all_closed_apps;
            Ok(Some(format!(
                "Relance automatique de toutes les apps fermées : {}",
                if cfg.relaunch_all_closed_apps {
                    "activée"
                } else {
                    "désactivée (selon chaque règle)"
                }
            )))
        }
        WorkerCommand::RemoveKillProcess(idx) => {
            if *idx >= cfg.kill_processes.len() {
                return Ok(None);
            }
            let removed = cfg.kill_processes.remove(*idx);
            Ok(Some(format!(
                "Processus '{}' retiré de kill_processes.",
                removed.name
            )))
        }
        WorkerCommand::ToggleKillByName { name, category } => {
            if let Some(reason) = safety::denylist_reason_process(name) {
                return Err(format!("'{name}' est protégé ({reason})."));
            }
            if safety::is_watched_process(name, &cfg.watch_processes) {
                return Err(format!("'{name}' est un jeu surveillé (watch_processes)."));
            }
            if safety::is_whitelisted_process(name, &cfg.whitelist_processes) {
                return Err(format!(
                    "'{name}' est dans la whitelist. Retirez-le d'abord pour l'arrêter."
                ));
            }
            let target_norm = safety::normalize_process_name(name);
            if let Some(rule) = cfg
                .kill_processes
                .iter_mut()
                .find(|r| safety::normalize_process_name(&r.name) == target_norm)
            {
                rule.enabled = !rule.enabled;
                Ok(Some(format!(
                    "Processus '{}' : {}",
                    rule.name,
                    if rule.enabled { "Kill ON" } else { "Kill OFF" }
                )))
            } else {
                let relaunch = !safety::is_os_auto_respawn_helper(name);
                cfg.kill_processes.push(ProcessRule {
                    name: name.clone(),
                    category: *category,
                    enabled: true,
                    force_kill: false,
                    relaunch_on_exit: relaunch,
                    note: "Ajouté depuis l'analyseur temps réel GUI.".to_string(),
                });
                Ok(Some(format!(
                    "Processus '{name}' ajouté à kill_processes ({category}, Kill ON, relance: {}).",
                    if relaunch { "oui" } else { "non" }
                )))
            }
        }
        WorkerCommand::AddToWhitelist { name } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Nom de processus vide.".to_string());
            }
            let target_norm = safety::normalize_process_name(trimmed);
            if !cfg
                .whitelist_processes
                .iter()
                .any(|w| safety::normalize_process_name(w) == target_norm)
            {
                cfg.whitelist_processes.push(trimmed.to_string());
            }
            // Désactive automatiquement toute règle kill correspondante
            let mut disabled_rule = false;
            for rule in &mut cfg.kill_processes {
                if safety::normalize_process_name(&rule.name) == target_norm && rule.enabled {
                    rule.enabled = false;
                    disabled_rule = true;
                }
            }
            let suffix = if disabled_rule {
                " (règle kill désactivée)"
            } else {
                ""
            };
            Ok(Some(format!(
                "'{trimmed}' ajouté à la whitelist{suffix}."
            )))
        }
        WorkerCommand::RemoveFromWhitelist { name } => {
            let target_norm = safety::normalize_process_name(name);
            let before = cfg.whitelist_processes.len();
            cfg.whitelist_processes
                .retain(|w| safety::normalize_process_name(w) != target_norm);
            if cfg.whitelist_processes.len() < before {
                Ok(Some(format!("'{name}' retiré de la whitelist.")))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::ToggleService(idx) => {
            let Some(rule) = cfg.stop_services.get_mut(*idx) else {
                return Ok(None);
            };
            if !rule.enabled {
                if let Some(reason) = safety::denylist_reason_service(&rule.name) {
                    return Err(format!("Service '{}' protégé ({reason}).", rule.name));
                }
            }
            rule.enabled = !rule.enabled;
            Ok(Some(format!(
                "Service '{}' : {}",
                rule.name,
                if rule.enabled { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::TogglePowerPlan => {
            cfg.manage_power_plan = !cfg.manage_power_plan;
            Ok(Some(format!(
                "Plan d'alimentation Performances élevées : {}",
                if cfg.manage_power_plan {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        _ => Ok(None),
    }
}

fn run_activation(
    cfg: &Config,
    state_path: &Path,
    reason: &str,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
) {
    let before = metrics::capture_metrics();
    update_and_notify(shared, notify, |s| {
        s.metrics = before.clone();
        s.baseline_ram_used_mb = Some(before.ram_used_mb);
        s.push_log(format!("Activation en cours ({reason})..."));
    });

    match optimizer::apply_optimization(cfg, state_path, reason, false) {
        Ok(summary) => {
            let after = metrics::capture_metrics();
            let line = metrics::format_compact_delta(
                &before,
                &after,
                &summary.counts,
                summary.power_plan_summary.as_deref(),
            );
            update_and_notify(shared, notify, |s| {
                s.active = true;
                s.metrics = after;
                s.last_counts = summary.counts;
                s.last_power_plan = summary.power_plan_summary;
                s.push_log(format!("Mode jeu ACTIF : {line}"));
            });
        }
        Err(err) => {
            update_and_notify(shared, notify, |s| {
                s.push_log(format!("[ERREUR] Activation : {err}"));
            });
        }
    }
}

fn run_restore(
    state_path: &Path,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
    label: &str,
) {
    let restorer = WindowsSystemRestorer;
    match state::restore_from_state(state_path, &restorer, false) {
        Ok(Some(report)) => {
            let summary = report.format_summary();
            let after = metrics::capture_metrics();
            update_and_notify(shared, notify, |s| {
                s.active = !report.failures.is_empty();
                if report.failures.is_empty() {
                    s.baseline_ram_used_mb = None;
                }
                s.metrics = after;
                for line in summary.lines() {
                    s.push_log(line);
                }
            });
        }
        Ok(None) => {
            update_and_notify(shared, notify, |s| {
                s.active = false;
                s.baseline_ram_used_mb = None;
                s.push_log(format!("{label} : aucun state.json actif à restaurer."));
            });
        }
        Err(err) => {
            update_and_notify(shared, notify, |s| {
                s.push_log(format!("[ERREUR] {label} : {err}"));
            });
        }
    }
}

fn worker_loop(
    opts: GuiOptions,
    rx: Receiver<WorkerCommand>,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Box<dyn Fn() + Send + 'static>,
) {
    let mut analyzer = ProcessAnalyzer::new();
    let mut active_config = match ensure_and_load_config(&opts.config_path) {
        Ok((cfg, report)) => {
            let warnings = warnings_from_report(&report);
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.config = cfg.clone();
                s.blocked_warnings = warnings.clone();
                s.push_log(format!(
                    "Configuration chargée : {}",
                    opts.config_path.display()
                ));
                for w in warnings {
                    s.push_log(format!("[SECURITE] {w}"));
                }
            });
            cfg
        }
        Err(err) => {
            let fallback = Config::default();
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.push_log(format!("[ERREUR] Configuration : {err}"));
            });
            fallback
        }
    };

    if !win_utils::is_elevated() {
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.push_log(
                "[AVERTISSEMENT] Mode non-administrateur : services et plan d'alimentation ignorés.",
            );
        });
    }

    // Récupération d'un state.json orphelin éventuel au démarrage
    if opts.state_path.exists() {
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.push_log("state.json orphelin détecté : restauration automatique...");
        });
        run_restore(&opts.state_path, &shared, notify.as_ref(), "Récupération");
    } else {
        let initial_metrics = metrics::capture_metrics();
        let initial_apps = analyzer.sample(&active_config);
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.metrics = initial_metrics;
            s.analyzed_apps = initial_apps;
            s.push_log("Surveillance passive et analyseur temps réel prêts.");
        });
    }

    let mut watching = true;
    let mut manual_active = false;
    let mut debounce = DebounceMachine::new(
        active_config.start_delay_secs,
        active_config.stop_grace_secs,
    );

    loop {
        let wait = Duration::from_secs(active_config.poll_interval_secs.max(1));
        match rx.recv_timeout(wait) {
            Ok(cmd) => match cmd {
                WorkerCommand::Shutdown => {
                    if manual_active || debounce.is_active() || opts.state_path.exists() {
                        run_restore(&opts.state_path, &shared, notify.as_ref(), "Fermeture");
                    }
                    break;
                }
                WorkerCommand::SetWatching(enabled) => {
                    watching = enabled;
                    if !watching {
                        debounce = DebounceMachine::new(
                            active_config.start_delay_secs,
                            active_config.stop_grace_secs,
                        );
                    }
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.watching = watching;
                        s.debounce_state = if watching {
                            debounce.state_label()
                        } else {
                            "paused"
                        };
                        s.push_log(if watching {
                            "Surveillance automatique activée."
                        } else {
                            "Surveillance automatique mise en pause."
                        });
                    });
                }
                WorkerCommand::ActivateNow => {
                    run_activation(
                        &active_config,
                        &opts.state_path,
                        "manuel (GUI)",
                        &shared,
                        notify.as_ref(),
                    );
                    manual_active = true;
                    let refreshed = analyzer.sample(&active_config);
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.analyzed_apps = refreshed;
                    });
                }
                WorkerCommand::RestoreNow => {
                    run_restore(&opts.state_path, &shared, notify.as_ref(), "Restauration");
                    manual_active = false;
                    debounce = DebounceMachine::new(
                        active_config.start_delay_secs,
                        active_config.stop_grace_secs,
                    );
                    let refreshed = analyzer.sample(&active_config);
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.analyzed_apps = refreshed;
                        s.debounce_state = if watching {
                            debounce.state_label()
                        } else {
                            "paused"
                        };
                    });
                }
                WorkerCommand::RunDryRun => {
                    let sim = optimizer::simulate_dry_run(&active_config, false);
                    let text = sim.format_report();
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        for line in text.lines() {
                            s.push_log(line);
                        }
                    });
                }
                WorkerCommand::ToggleProcess(_)
                | WorkerCommand::ToggleForceKill(_)
                | WorkerCommand::ToggleRelaunch(_)
                | WorkerCommand::ToggleAutoRelaunchAll
                | WorkerCommand::RemoveKillProcess(_)
                | WorkerCommand::ToggleKillByName { .. }
                | WorkerCommand::AddToWhitelist { .. }
                | WorkerCommand::RemoveFromWhitelist { .. }
                | WorkerCommand::ToggleService(_)
                | WorkerCommand::TogglePowerPlan => {
                    match apply_config_command(&mut active_config, &cmd) {
                        Ok(Some(note)) => match active_config.save_to_path(&opts.config_path) {
                            Ok(()) => {
                                let warnings = active_config
                                    .validate()
                                    .map(|r| warnings_from_report(&r))
                                    .unwrap_or_default();
                                let refreshed = analyzer.sample(&active_config);
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.config = active_config.clone();
                                    s.blocked_warnings = warnings;
                                    s.analyzed_apps = refreshed;
                                    s.push_log(format!("Config enregistrée — {note}"));
                                });
                            }
                            Err(err) => {
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.push_log(format!("[ERREUR] Sauvegarde config : {err}"));
                                });
                            }
                        },
                        Ok(None) => {}
                        Err(reason) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[SECURITE] {reason}"));
                            });
                        }
                    }
                }
                WorkerCommand::ReloadConfig => match Config::load_from_path(&opts.config_path) {
                    Ok((cfg, report)) => {
                        active_config = cfg;
                        debounce = DebounceMachine::new(
                            active_config.start_delay_secs,
                            active_config.stop_grace_secs,
                        );
                        let warnings = warnings_from_report(&report);
                        let refreshed = analyzer.sample(&active_config);
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.config = active_config.clone();
                            s.blocked_warnings = warnings.clone();
                            s.analyzed_apps = refreshed;
                            s.push_log("Configuration rechargée depuis le disque.");
                            for w in warnings {
                                s.push_log(format!("[SECURITE] {w}"));
                            }
                        });
                    }
                    Err(err) => {
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.push_log(format!("[ERREUR] Rechargement : {err}"));
                        });
                    }
                },
            },
            Err(RecvTimeoutError::Timeout) => {
                let detection = detect::detect_game(&active_config.watch_processes);
                let detected_label = if detection.is_detected() {
                    detection.describe()
                } else {
                    "Aucun jeu détecté".to_string()
                };
                let signal = if detection.is_detected() {
                    Some(detection)
                } else {
                    None
                };

                if watching && !manual_active {
                    match debounce.update(signal, Instant::now()) {
                        DebounceAction::None => {}
                        DebounceAction::Activate(sig) => {
                            let reason = sig.describe();
                            run_activation(
                                &active_config,
                                &opts.state_path,
                                &reason,
                                &shared,
                                notify.as_ref(),
                            );
                        }
                        DebounceAction::Deactivate(sig) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!(
                                    "Jeu fermé ({}) : restauration automatique...",
                                    sig.describe()
                                ));
                            });
                            run_restore(
                                &opts.state_path,
                                &shared,
                                notify.as_ref(),
                                "Fin de session",
                            );
                        }
                    }
                }

                let live_metrics = metrics::capture_metrics();
                let live_apps = analyzer.sample(&active_config);
                update_and_notify(&shared, notify.as_ref(), |s| {
                    s.detected_game = detected_label;
                    s.debounce_state = if manual_active {
                        "manual"
                    } else if watching {
                        debounce.state_label()
                    } else {
                        "paused"
                    };
                    s.metrics = live_metrics;
                    s.analyzed_apps = live_apps;
                });
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toggle_commands_mutate_config_rules_and_whitelist() {
        let mut cfg = Config::default();
        assert!(cfg.kill_processes[0].enabled);

        let msg = apply_config_command(&mut cfg, &WorkerCommand::ToggleProcess(0))
            .unwrap()
            .unwrap();
        assert!(!cfg.kill_processes[0].enabled);
        assert!(msg.contains("désactivé"));

        // ToggleKillByName ajoute une nouvelle app
        let add_msg = apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleKillByName {
                name: "Notion.exe".to_string(),
                category: ResourceCategory::Ram,
            },
        )
        .unwrap()
        .unwrap();
        assert!(add_msg.contains("ajouté"));
        assert!(cfg.kill_processes.iter().any(|r| r.name == "Notion.exe" && r.enabled));

        // Refuse un processus en denylist
        let err = apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleKillByName {
                name: "MsMpEng.exe".to_string(),
                category: ResourceCategory::Cpu,
            },
        );
        assert!(err.is_err());

        // Whitelist désactive la règle kill existante et bloque la réactivation
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddToWhitelist {
                name: "Notion.exe".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert!(safety::is_whitelisted_process("notion", &cfg.whitelist_processes));
        assert!(!cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Notion.exe")
            .unwrap()
            .enabled);
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleKillByName {
                name: "Notion.exe".to_string(),
                category: ResourceCategory::Ram,
            },
        )
        .is_err());

        // Retrait de la whitelist
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveFromWhitelist {
                name: "notion".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert!(!safety::is_whitelisted_process("Notion.exe", &cfg.whitelist_processes));

        // force_kill, relaunch et suppression
        let notion_idx = cfg
            .kill_processes
            .iter()
            .position(|r| r.name == "Notion.exe")
            .unwrap();
        assert!(
            cfg.kill_processes[notion_idx].relaunch_on_exit,
            "les applis ajoutées depuis la GUI doivent être relancées par défaut"
        );
        apply_config_command(&mut cfg, &WorkerCommand::ToggleRelaunch(notion_idx))
            .unwrap()
            .unwrap();
        assert!(!cfg.kill_processes[notion_idx].relaunch_on_exit);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleForceKill(notion_idx))
            .unwrap()
            .unwrap();
        assert!(cfg.kill_processes[notion_idx].force_kill);
        apply_config_command(&mut cfg, &WorkerCommand::RemoveKillProcess(notion_idx))
            .unwrap()
            .unwrap();
        assert!(!cfg.kill_processes.iter().any(|r| r.name == "Notion.exe"));

        assert!(cfg.relaunch_all_closed_apps);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleAutoRelaunchAll)
            .unwrap()
            .unwrap();
        assert!(!cfg.relaunch_all_closed_apps);

        // Service & plan d'alimentation
        assert!(cfg.stop_services[0].enabled);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleService(0))
            .unwrap()
            .unwrap();
        assert!(!cfg.stop_services[0].enabled);

        assert!(cfg.manage_power_plan);
        apply_config_command(&mut cfg, &WorkerCommand::TogglePowerPlan)
            .unwrap()
            .unwrap();
        assert!(!cfg.manage_power_plan);
    }

    #[test]
    fn snapshot_caps_log_buffer_and_formats_crlf() {
        let mut snap = UiSnapshot::new(Config::default(), false);
        for i in 0..(MAX_LOG_LINES + 15) {
            snap.push_log(format!("ligne {i}"));
        }
        assert_eq!(snap.logs.len(), MAX_LOG_LINES);
        assert!(snap.logs.front().unwrap().contains("ligne 15"));
        assert!(snap.formatted_logs_crlf().contains("\r\n"));
    }
}
