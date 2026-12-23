//! Contrôleur d'arrière-plan indépendant de l'UI pour `gamemode-gui`.
//!
//! Toutes les opérations potentiellement bloquantes (snapshot processus, delta CPU 500 ms,
//! fermeture d'applis, services SCM, `powercfg`, rollback) s'exécutent dans un thread dédié.

use crate::config::{self, Config, ValidationReport};
use crate::detect::{self, DebounceAction, DebounceMachine};
use crate::gui::GuiOptions;
use crate::metrics::{self, ActionCounts, SystemMetrics};
use crate::optimizer::{self, WindowsSystemRestorer};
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

/// Applique un toggle de configuration en mémoire, revalide et sauvegarde atomiquement.
pub fn apply_config_toggle(cfg: &mut Config, cmd: &WorkerCommand) -> Option<String> {
    match cmd {
        WorkerCommand::ToggleProcess(idx) => {
            let rule = cfg.kill_processes.get_mut(*idx)?;
            rule.enabled = !rule.enabled;
            Some(format!(
                "Processus '{}' : {}",
                rule.name,
                if rule.enabled { "activé" } else { "désactivé" }
            ))
        }
        WorkerCommand::ToggleService(idx) => {
            let rule = cfg.stop_services.get_mut(*idx)?;
            rule.enabled = !rule.enabled;
            Some(format!(
                "Service '{}' : {}",
                rule.name,
                if rule.enabled { "activé" } else { "désactivé" }
            ))
        }
        WorkerCommand::TogglePowerPlan => {
            cfg.manage_power_plan = !cfg.manage_power_plan;
            Some(format!(
                "Plan d'alimentation Performances élevées : {}",
                if cfg.manage_power_plan {
                    "activé"
                } else {
                    "désactivé"
                }
            ))
        }
        _ => None,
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
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.metrics = initial_metrics;
            s.push_log("Surveillance passive prête (Steam + watch_processes).");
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
                }
                WorkerCommand::RestoreNow => {
                    run_restore(&opts.state_path, &shared, notify.as_ref(), "Restauration");
                    manual_active = false;
                    debounce = DebounceMachine::new(
                        active_config.start_delay_secs,
                        active_config.stop_grace_secs,
                    );
                    update_and_notify(&shared, notify.as_ref(), |s| {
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
                | WorkerCommand::ToggleService(_)
                | WorkerCommand::TogglePowerPlan => {
                    if let Some(note) = apply_config_toggle(&mut active_config, &cmd) {
                        match active_config.save_to_path(&opts.config_path) {
                            Ok(()) => {
                                let warnings = active_config
                                    .validate()
                                    .map(|r| warnings_from_report(&r))
                                    .unwrap_or_default();
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.config = active_config.clone();
                                    s.blocked_warnings = warnings;
                                    s.push_log(format!("Config enregistrée — {note}"));
                                });
                            }
                            Err(err) => {
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.push_log(format!("[ERREUR] Sauvegarde config : {err}"));
                                });
                            }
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
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.config = active_config.clone();
                            s.blocked_warnings = warnings.clone();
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
    fn toggle_commands_mutate_config_rules() {
        let mut cfg = Config::default();
        assert!(cfg.kill_processes[0].enabled);
        let msg = apply_config_toggle(&mut cfg, &WorkerCommand::ToggleProcess(0)).unwrap();
        assert!(!cfg.kill_processes[0].enabled);
        assert!(msg.contains("désactivé"));

        assert!(cfg.stop_services[0].enabled);
        let svc_msg = apply_config_toggle(&mut cfg, &WorkerCommand::ToggleService(0)).unwrap();
        assert!(!cfg.stop_services[0].enabled);
        assert!(svc_msg.contains("désactivé"));

        assert!(cfg.manage_power_plan);
        let plan_msg = apply_config_toggle(&mut cfg, &WorkerCommand::TogglePowerPlan).unwrap();
        assert!(!cfg.manage_power_plan);
        assert!(plan_msg.contains("désactivé"));

        assert!(apply_config_toggle(&mut cfg, &WorkerCommand::ToggleProcess(999)).is_none());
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
