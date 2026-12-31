//! Contrôleur d'arrière-plan indépendant de l'UI pour `DFWOptimizer`.
//!
//! Toutes les opérations potentiellement bloquantes (analyse PDH, snapshot processus,
//! delta CPU 500 ms, fermeture d'applis, services SCM, `powercfg`, rollback)
//! s'exécutent dans un thread dédié.

use crate::analyzer::{AnalyzedApp, ProcessAnalyzer};
use crate::config::{self, Config, ProcessRule, ResourceCategory, ValidationReport};
use crate::detect::{self, DebounceAction, DebounceMachine};
use crate::disk_cleaner::{self, CleanerEntry, ScanResult};
use crate::gamer_check::{self, GamerCheckReport};
use crate::games_library::{self, InstalledGame};
use crate::gui::GuiOptions;
use crate::i18n::{tr, Lang};
use crate::memory_cleaner::{self, MemoryArea, MemoryCleanReport};
use crate::metrics::{self, ActionCounts, SystemMetrics};
use crate::network::{self, DnsPreset, NetworkAnalysisReport, NetworkRoutingMode, NetworkRuntime};
use crate::optimizer::{self, WindowsSystemRestorer};
use crate::safety;
use crate::state;
use crate::updater::{self, ReleaseInfo, UpdateCheckResult};
use crate::win_utils;
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_LOG_LINES: usize = 120;
/// Nombre maximal de notifications conservées dans la file du snapshot.
const MAX_NOTICES: usize = 24;

/// Ton d'une notification utilisateur (toast in-app ou ballon tray).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NoticeTone {
    #[default]
    Info,
    Success,
    Warning,
    Error,
}

/// Notification destinée à l'utilisateur, affichée en toast in-app (fenêtre ouverte)
/// ou en ballon dans la zone de notification (application en arrière-plan).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UiNotice {
    pub seq: u64,
    pub tone: NoticeTone,
    pub title: String,
    pub body: String,
}

/// Commande envoyée par la fenêtre Win32 / l'icône systray au thread de fond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCommand {
    SetWatching(bool),
    UpdateUiFocus {
        hwnd: u64,
        foreground: bool,
    },
    ActivateNow,
    RestoreNow,
    DismissPendingRestore,
    OptimizeAll,
    RunDryRun,
    ToggleAutoOptimizeOnGameStart,
    ToggleAutoCheckUpdates,
    SetLanguage(Lang),
    SetOnboardingCompleted(bool),
    PreviewAutoConfigure,
    ApplyAutoConfigure(crate::auto_config::AutoConfigureRequest),
    ApplyOptiPreset(crate::auto_config::OptiPreset),
    ArmRecommendedServices,
    ProtectCompanionsForGame(String),
    ToggleStartWithWindows,
    ToggleMinimizeToTrayOnGameMode,
    CheckForUpdates {
        manual: bool,
    },
    InstallUpdateAndRestart,
    CancelUpdateDownload,
    ToggleProcess(usize),
    ToggleForceKill(usize),
    ToggleRelaunch(usize),
    ToggleAutoRelaunchAll,
    SetAllRelaunch(bool),
    AddRelaunchExclusion(String),
    RemoveRelaunchExclusion(String),
    RemoveKillProcess(usize),
    ToggleKillByName {
        name: String,
        category: ResourceCategory,
    },
    ArmAllStk {
        skip_voice_and_overlays: bool,
    },
    TestRelaunch(String),
    AddToWhitelist {
        name: String,
    },
    RemoveFromWhitelist {
        name: String,
    },
    AddGameWhitelist {
        game: String,
        process: String,
    },
    RemoveGameWhitelist {
        game: String,
        process: String,
    },
    AddGameKill {
        game: String,
        process: String,
    },
    RemoveGameKill {
        game: String,
        process: String,
    },
    ScanInstalledGames,
    UpsertGameProfile(config::GameProfile),
    RemoveGameProfile(String),
    RemoveDetectedGame(String),
    RunGamerDiagnostics,
    ApplyGamerCheckFix(String),
    ReleaseUiMemory,
    ClearSessionHistory,
    ExportConfigToPath(std::path::PathBuf),
    ImportConfigFromPath(std::path::PathBuf),
    ToggleService(usize),
    ToggleServiceByName {
        name: String,
        note: String,
    },
    TogglePowerPlan,
    CleanMemoryNow(String),
    ToggleMemoryArea(MemoryArea),
    ToggleCleanOnGameStart,
    ToggleCleanWhileGaming,
    CycleAutoCleanInterval,
    CycleAutoCleanBelowPercent,
    SetAutoCleanInterval(u32),
    SetAutoCleanBelowPercent(u8),
    ToggleMemoryHotkey,
    ToggleMemoryNotifications,
    ToggleProtectGamesInCleaner,
    AddMemoryExclusion(String),
    RemoveMemoryExclusion(String),
    LoadDiskEntries,
    ScanDiskNow,
    CleanDiskNow,
    CancelDiskOp,
    ToggleDiskEntry(String),
    ApplyDiskPreset(disk_cleaner::DiskCleanPreset),
    DeselectAllDiskEntries,
    AnalyzeNetworkNow,
    ApplyNetworkNow,
    RestoreNetworkNow,
    SetNetworkRoutingMode(NetworkRoutingMode),
    SetNetworkDnsPreset(DnsPreset),
    ToggleNetworkOnGameStart,
    ToggleNetworkNagle,
    ToggleNetworkThrottling,
    ToggleNetworkQos,
    ToggleNetworkNicPower,
    ToggleNetworkLso,
    ToggleNetworkWlanAutoconfig,
    ToggleNetworkMtu,
    ToggleNetworkRelay,
    ReloadConfig,
    PollDetectionNow,
    SetActiveView {
        needs_apps: bool,
        needs_services: bool,
    },
    Shutdown,
}

/// Vue légère d'une entrée du nettoyeur disque affichée dans la GUI.
#[derive(Debug, Clone)]
pub struct DiskEntryView {
    pub name: String,
    pub category: String,
    pub category_order: u16,
    pub warning: Option<String>,
    pub source_label: String,
    pub is_volume_cache: bool,
    pub is_windows: bool,
    pub is_browser: bool,
    pub search_haystack_lower: String,
    pub default_checked: bool,
    pub safe_default: bool,
    pub summary_fr: String,
    pub caution_reason: Option<String>,
    pub target_preview: Vec<String>,
    pub selected: bool,
    pub scanned: bool,
    pub file_count: usize,
    pub reg_count: usize,
    pub bytes: u64,
}

#[derive(Clone)]
struct CachedDiskMeta {
    category: String,
    category_order: u16,
    desc: disk_cleaner::EntryDescription,
}

#[derive(Default)]
struct DiskRuntimeCache {
    entries: Vec<CleanerEntry>,
    meta: Vec<CachedDiskMeta>,
    scans: HashMap<String, ScanResult>,
}

impl DiskRuntimeCache {
    fn set_entries(&mut self, entries: Vec<CleanerEntry>) {
        self.meta = entries
            .iter()
            .map(|entry| {
                let (category, category_order) = disk_cleaner::resolve_category(entry);
                let desc = disk_cleaner::describe_entry(entry);
                CachedDiskMeta {
                    category,
                    category_order,
                    desc,
                }
            })
            .collect();
        self.entries = entries;
        self.scans.clear();
    }
}

/// État courant de la recherche / du téléchargement de mise à jour.
#[derive(Debug, Clone, Default)]
pub enum UpdateStatus {
    #[default]
    Idle,
    Checking,
    UpToDate {
        checked_version: String,
    },
    Available(ReleaseInfo),
    Downloading {
        version: String,
        downloaded_bytes: u64,
        total_bytes: u64,
    },
    Applying {
        version: String,
    },
    Error(String),
}

/// État instantané consommé en lecture par le rendu natif.
#[derive(Debug, Clone)]
pub struct UiSnapshot {
    pub elevated: bool,
    pub watching: bool,
    pub active: bool,
    pub optimize_in_progress: bool,
    pub debounce_state: &'static str,
    pub detected_game: String,
    /// Nom du processus du jeu actuellement détecté (s'il est connu), pour les suggestions.
    pub detected_game_process: Option<String>,
    pub metrics: SystemMetrics,
    pub baseline_ram_used_mb: Option<u64>,
    pub last_counts: ActionCounts,
    pub last_power_plan: Option<String>,
    pub config: Arc<Config>,
    pub config_rev: u64,
    pub apps_rev: u64,
    pub services_rev: u64,
    pub games_rev: u64,
    pub blocked_warnings: Arc<Vec<String>>,
    pub analyzed_apps: Arc<Vec<AnalyzedApp>>,
    pub auto_config_plan: Option<Arc<crate::auto_config::AutoConfigurePlan>>,
    pub last_auto_config_summary: Option<crate::auto_config::AutoConfigureSummary>,
    pub last_memory_clean: Option<Arc<MemoryCleanReport>>,
    pub memory_clean_in_progress: bool,
    pub disk_entries: Arc<Vec<DiskEntryView>>,
    /// Incrémenté à chaque modification de `disk_entries` pour limiter la taille des payloads IPC.
    pub disk_version: u64,
    /// Préréglage dont la sélection courante correspond exactement (None = personnalisée).
    pub disk_active_preset: Option<disk_cleaner::DiskCleanPreset>,
    pub disk_loaded: bool,
    pub disk_busy: bool,
    pub disk_status: String,
    pub disk_source_summary: String,
    pub disk_reclaimable_bytes: u64,
    pub disk_last_freed_bytes: Option<u64>,
    pub lifetime_stats: state::LifetimeStats,
    pub net_busy: bool,
    pub net_active: bool,
    pub net_status: String,
    pub net_analysis: Option<Arc<NetworkAnalysisReport>>,
    pub live_services: Arc<Vec<optimizer::LiveWindowsService>>,
    pub active_snapshot: Option<state::SessionSnapshot>,
    pub pending_restore_failures: Vec<String>,
    pub session_history: Arc<Vec<state::SessionHistoryEntry>>,
    pub gamer_report: Option<Arc<GamerCheckReport>>,
    pub gamer_busy: bool,
    pub installed_games: Arc<Vec<InstalledGame>>,
    pub games_scanning: bool,
    pub notification_seq: u64,
    /// File ordonnée des notifications émises depuis le dernier rafraîchissement UI.
    pub notices: Arc<VecDeque<UiNotice>>,
    pub update_status: UpdateStatus,
    pub update_restart_pending: bool,
    pub logs: Arc<VecDeque<String>>,
}

impl UiSnapshot {
    fn new(config: Config, elevated: bool) -> Self {
        Self {
            elevated,
            watching: true,
            active: false,
            optimize_in_progress: false,
            debounce_state: "idle",
            detected_game: "Aucun jeu détecté".to_string(),
            detected_game_process: None,
            metrics: SystemMetrics::default(),
            baseline_ram_used_mb: None,
            last_counts: ActionCounts::default(),
            last_power_plan: None,
            config: Arc::new(config),
            config_rev: 0,
            apps_rev: 0,
            services_rev: 0,
            games_rev: 0,
            blocked_warnings: Arc::new(Vec::new()),
            analyzed_apps: Arc::new(Vec::new()),
            auto_config_plan: None,
            last_auto_config_summary: None,
            last_memory_clean: None,
            memory_clean_in_progress: false,
            disk_entries: Arc::new(Vec::new()),
            disk_version: 0,
            disk_active_preset: None,
            disk_loaded: false,
            disk_busy: false,
            disk_status: "Ouvrez cet onglet pour charger les règles Winapp2 / Winsys.".to_string(),
            disk_source_summary: String::new(),
            disk_reclaimable_bytes: 0,
            disk_last_freed_bytes: None,
            lifetime_stats: state::LifetimeStats::default(),
            net_busy: false,
            net_active: false,
            net_status: "Cliquez sur « Analyser » pour tester les liens, DNS, serveurs de jeu et MTU.".to_string(),
            net_analysis: None,
            live_services: Arc::new(Vec::new()),
            active_snapshot: None,
            pending_restore_failures: Vec::new(),
            session_history: Arc::new(Vec::new()),
            gamer_report: None,
            gamer_busy: false,
            installed_games: Arc::new(Vec::new()),
            games_scanning: false,
            notification_seq: 0,
            notices: Arc::new(VecDeque::new()),
            update_status: UpdateStatus::Idle,
            update_restart_pending: false,
            logs: Arc::new(VecDeque::with_capacity(MAX_LOG_LINES)),
        }
    }

    pub fn push_log(&mut self, msg: impl Into<String>) {
        let secs = win_utils::unix_timestamp_secs();
        let h = (secs / 3600) % 24;
        let m = (secs / 60) % 60;
        let s = secs % 60;
        let line = format!("[{h:02}:{m:02}:{s:02}] {}", msg.into());
        let logs = Arc::make_mut(&mut self.logs);
        if logs.len() >= MAX_LOG_LINES {
            logs.pop_front();
        }
        logs.push_back(line);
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
    pub fn spawn(opts: GuiOptions, notify: Box<dyn Fn() + Send + Sync + 'static>) -> Self {
        let (tx, rx) = mpsc::channel();
        let elevated = win_utils::is_elevated();
        let initial_load = ensure_and_load_config(&opts.config_path);
        let initial_config = initial_load
            .as_ref()
            .map(|(cfg, _)| cfg.clone())
            .unwrap_or_default();
        let shared = Arc::new(Mutex::new(UiSnapshot::new(initial_config, elevated)));
        let worker_shared = Arc::clone(&shared);
        let notify_arc: Arc<dyn Fn() + Send + Sync + 'static> = Arc::from(notify);

        let handle = thread::Builder::new()
            .name("dfw-optimizer-worker".to_string())
            .spawn(move || {
                worker_loop(opts, initial_load, rx, worker_shared, notify_arc);
            })
            .expect("Impossible de démarrer le thread de fond DFWOptimizer");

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

/// Ajoute une notification utilisateur à la file du snapshot (à appeler sous verrou).
fn notify_user(
    s: &mut UiSnapshot,
    tone: NoticeTone,
    title: impl Into<String>,
    body: impl Into<String>,
) {
    s.notification_seq = s.notification_seq.saturating_add(1);
    let notice = UiNotice {
        seq: s.notification_seq,
        tone,
        title: title.into(),
        body: body.into(),
    };
    let notices = Arc::make_mut(&mut s.notices);
    if notices.len() >= MAX_NOTICES {
        notices.pop_front();
    }
    notices.push_back(notice);
}

/// Met à jour les statistiques cumulées dans le snapshot et les persiste sur disque.
fn record_lifetime(
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
    stats_path: &Path,
    f: impl FnOnce(&mut state::LifetimeStats),
) {
    let snapshot = {
        let mut s = shared.lock().unwrap();
        f(&mut s.lifetime_stats);
        s.lifetime_stats.clone()
    };
    if let Err(err) = state::save_lifetime_atomic(stats_path, &snapshot) {
        update_and_notify(shared, notify, |s| {
            s.push_log(format!("[ERREUR] Statistiques : {err}"));
        });
    } else {
        notify();
    }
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
                if safety::is_windows_service_backed_process(&rule.name) {
                    return Err(format!(
                        "'{}' est un service Windows : gérez-le dans l'onglet Système → Services.",
                        rule.name
                    ));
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
            if safety::is_os_auto_respawn_helper(&rule.name)
                || safety::is_non_relaunchable_console_or_helper(&rule.name)
            {
                return Err(format!(
                    "'{}' est une console/helper système : relance automatique impossible.",
                    rule.name
                ));
            }
            let norm = safety::normalize_process_name(&rule.name);
            let was_excluded = cfg
                .relaunch_exclusions
                .iter()
                .any(|e| safety::normalize_process_name(e) == norm);
            if was_excluded {
                cfg.relaunch_exclusions
                    .retain(|e| safety::normalize_process_name(e) != norm);
                rule.relaunch_on_exit = true;
                Ok(Some(format!(
                    "Processus '{}' : relancé automatiquement à la fin du jeu.",
                    rule.name
                )))
            } else {
                cfg.relaunch_exclusions.push(rule.name.clone());
                rule.relaunch_on_exit = false;
                Ok(Some(format!(
                    "Processus '{}' : ne sera PAS relancé à la fin du jeu (exclusion ajoutée).",
                    rule.name
                )))
            }
        }
        WorkerCommand::ToggleAutoRelaunchAll => {
            cfg.relaunch_all_closed_apps = !cfg.relaunch_all_closed_apps;
            Ok(Some(format!(
                "Relancer auto à la fin : {}",
                if cfg.relaunch_all_closed_apps {
                    "activé (toutes les apps fermées sont relancées sauf exclusions)"
                } else {
                    "désactivé (aucune app ne sera relancée)"
                }
            )))
        }
        WorkerCommand::SetAllRelaunch(enable) => {
            let mut count = 0usize;
            if *enable {
                cfg.relaunch_all_closed_apps = true;
                cfg.relaunch_exclusions.clear();
            } else {
                cfg.relaunch_all_closed_apps = false;
            }
            for rule in &mut cfg.kill_processes {
                let eligible = !safety::is_os_auto_respawn_helper(&rule.name)
                    && !safety::is_non_relaunchable_console_or_helper(&rule.name);
                if *enable && eligible {
                    rule.relaunch_on_exit = true;
                    count += 1;
                } else {
                    rule.relaunch_on_exit = false;
                }
            }
            Ok(Some(if *enable {
                format!("Relance automatique activée sur {count} application(s) de bureau (consoles/helpers exclus).")
            } else {
                "Relance automatique désactivée sur toutes les applications.".to_string()
            }))
        }
        WorkerCommand::AddRelaunchExclusion(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Nom de processus vide.".to_string());
            }
            if safety::is_self_process(trimmed) {
                return Err(format!(
                    "'{trimmed}' est déjà protégé automatiquement par DFWOptimizer."
                ));
            }
            let norm = safety::normalize_process_name(trimmed);
            if !cfg
                .relaunch_exclusions
                .iter()
                .any(|e| safety::normalize_process_name(e) == norm)
            {
                cfg.relaunch_exclusions.push(trimmed.to_string());
            }
            for rule in &mut cfg.kill_processes {
                if safety::normalize_process_name(&rule.name) == norm {
                    rule.relaunch_on_exit = false;
                }
            }
            Ok(Some(format!(
                "'{trimmed}' ne sera pas relancé à la fin du jeu."
            )))
        }
        WorkerCommand::RemoveRelaunchExclusion(name) => {
            let norm = safety::normalize_process_name(name);
            let before = cfg.relaunch_exclusions.len();
            cfg.relaunch_exclusions
                .retain(|e| safety::normalize_process_name(e) != norm);
            for rule in &mut cfg.kill_processes {
                if safety::normalize_process_name(&rule.name) == norm {
                    rule.relaunch_on_exit = true;
                }
            }
            if cfg.relaunch_exclusions.len() < before {
                Ok(Some(format!(
                    "'{name}' sera de nouveau relancé à la fin du jeu."
                )))
            } else {
                Ok(None)
            }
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
            if safety::is_windows_service_backed_process(name) {
                return Err(format!(
                    "'{name}' est un service Windows : gérez-le dans l'onglet Système → Services."
                ));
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
                let relaunch = !safety::is_os_auto_respawn_helper(name)
                    && !safety::is_non_relaunchable_console_or_helper(name);
                let norm_new = safety::normalize_process_name(name);
                let default_force = matches!(
                    norm_new.as_str(),
                    "spotify"
                        | "discord"
                        | "discordptb"
                        | "discordcanary"
                        | "widgets"
                        | "widgetservice"
                        | "phoneexperiencehost"
                        | "crossdeviceservice"
                        | "wallpaper64"
                        | "wallpaper32"
                        | "lively"
                        | "rainmeter"
                        | "translucenttb"
                        | "onedrive"
                        | "msedgewebview2"
                );
                cfg.kill_processes.push(ProcessRule {
                    name: name.clone(),
                    category: *category,
                    enabled: true,
                    force_kill: default_force,
                    relaunch_on_exit: relaunch,
                    note: "Ajouté depuis l'analyseur temps réel GUI.".to_string(),
                });
                Ok(Some(format!(
                    "Processus '{name}' ajouté à kill_processes ({category}, Kill ON, {}, relance: {}).",
                    if default_force { "Force" } else { "Doux" },
                    if relaunch { "oui" } else { "non" }
                )))
            }
        }
        WorkerCommand::ArmAllStk {
            skip_voice_and_overlays,
        } => {
            let mut added = 0usize;
            let mut reenabled = 0usize;
            let mut skipped_voice = 0usize;
            for stk in safety::SAFE_TO_KILL_PROCESSES {
                if safety::is_process_denied(stk.exe_name)
                    || safety::is_watched_process(stk.exe_name, &cfg.watch_processes)
                    || safety::is_whitelisted_process(stk.exe_name, &cfg.whitelist_processes)
                {
                    continue;
                }
                if *skip_voice_and_overlays && safety::is_voice_overlay_or_music_app(stk.exe_name) {
                    skipped_voice += 1;
                    continue;
                }
                let target_norm = safety::normalize_process_name(stk.exe_name);
                if let Some(existing) = cfg
                    .kill_processes
                    .iter_mut()
                    .find(|r| safety::normalize_process_name(&r.name) == target_norm)
                {
                    if !existing.enabled {
                        existing.enabled = true;
                        reenabled += 1;
                    }
                } else {
                    let relaunch = !safety::is_os_auto_respawn_helper(stk.exe_name)
                        && !safety::is_non_relaunchable_console_or_helper(stk.exe_name);
                    cfg.kill_processes.push(ProcessRule {
                        name: stk.exe_name.to_string(),
                        category: stk.category,
                        enabled: true,
                        force_kill: stk.force_kill,
                        relaunch_on_exit: relaunch,
                        note: format!("STK : {}", stk.reason_fr),
                    });
                    added += 1;
                }
            }
            let total = added + reenabled;
            if total == 0 {
                Ok(Some(if skipped_voice > 0 {
                    format!("Toutes les apps STK éligibles sont déjà armées ({skipped_voice} vocal/overlay préservé(s)).")
                } else {
                    "Toutes les apps STK éligibles sont déjà armées.".to_string()
                }))
            } else {
                Ok(Some(format!(
                    "Armement STK : {added} ajoutée(s), {reenabled} réactivée(s) ({skipped_voice} vocal/overlay préservé(s))."
                )))
            }
        }
        WorkerCommand::UpsertGameProfile(profile) => {
            let game_trimmed = profile.game.trim();
            if game_trimmed.is_empty() {
                return Err("Nom du jeu vide pour le profil.".to_string());
            }
            if detect::is_game_launcher_or_non_game(game_trimmed) {
                return Err(format!(
                    "'{game_trimmed}' est un launcher ou outil, pas un jeu."
                ));
            }
            let game_norm = safety::normalize_process_name(game_trimmed);
            if profile.is_empty() {
                let before = cfg.game_profiles.len();
                cfg.game_profiles
                    .retain(|p| safety::normalize_process_name(&p.game) != game_norm);
                return if cfg.game_profiles.len() < before {
                    Ok(Some(format!(
                        "Profil personnalisé de '{game_trimmed}' réinitialisé."
                    )))
                } else {
                    Ok(None)
                };
            }
            let mut normalized = profile.clone();
            normalized.game = game_trimmed.to_string();
            let before_extra = normalized.extra_kill_processes.len();
            normalized.extra_kill_processes.retain(|p| {
                let t = p.trim();
                !t.is_empty() && !safety::is_self_process(t) && !safety::is_process_denied(t)
            });
            if before_extra > 0
                && normalized.extra_kill_processes.is_empty()
                && profile.extra_kill_processes.iter().any(|p| safety::is_self_process(p))
                && normalized.is_empty()
            {
                return Err("DFWOptimizer ne peut pas être fermé par un profil de jeu.".to_string());
            }
            if let Some(existing) = cfg
                .game_profiles
                .iter_mut()
                .find(|p| safety::normalize_process_name(&p.game) == game_norm)
            {
                *existing = normalized;
            } else {
                cfg.game_profiles.push(normalized);
            }
            Ok(Some(format!(
                "Profil d'optimisation enregistré pour '{game_trimmed}'."
            )))
        }
        WorkerCommand::RemoveGameProfile(game) => {
            let game_norm = safety::normalize_process_name(game);
            let before = cfg.game_profiles.len();
            cfg.game_profiles
                .retain(|p| safety::normalize_process_name(&p.game) != game_norm);
            if cfg.game_profiles.len() < before {
                Ok(Some(format!(
                    "Profil personnalisé de '{}' supprimé.",
                    game.trim()
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::AddGameWhitelist { game, process } => {
            let game_trimmed = game.trim();
            let proc_trimmed = process.trim();
            if game_trimmed.is_empty() {
                return Err("Nom du jeu vide.".to_string());
            }
            if proc_trimmed.is_empty() {
                return Err("Nom d'application vide.".to_string());
            }
            if safety::is_self_process(proc_trimmed) {
                return Err(format!(
                    "'{proc_trimmed}' est déjà protégé automatiquement par DFWOptimizer."
                ));
            }
            if detect::is_game_launcher_or_non_game(game_trimmed) {
                return Err(format!(
                    "'{game_trimmed}' est un launcher ou outil, pas un jeu. Ajoutez le processus du jeu réel (ex: nom_du_jeu.exe)."
                ));
            }
            let game_norm = safety::normalize_process_name(game_trimmed);
            let proc_norm = safety::normalize_process_name(proc_trimmed);
            let entry = match cfg
                .game_whitelists
                .iter_mut()
                .find(|e| safety::normalize_process_name(&e.game) == game_norm)
            {
                Some(existing) => existing,
                None => {
                    cfg.game_whitelists.push(config::GameWhitelist {
                        game: game_trimmed.to_string(),
                        processes: Vec::new(),
                    });
                    cfg.game_whitelists.last_mut().unwrap()
                }
            };
            if !entry
                .processes
                .iter()
                .any(|p| safety::normalize_process_name(p) == proc_norm)
            {
                entry.processes.push(proc_trimmed.to_string());
            }
            if let Some(prof) = cfg
                .game_profiles
                .iter_mut()
                .find(|p| safety::normalize_process_name(&p.game) == game_norm)
            {
                prof.extra_kill_processes
                    .retain(|p| safety::normalize_process_name(p) != proc_norm);
            }
            cfg.game_profiles
                .retain(|p| !(safety::normalize_process_name(&p.game) == game_norm && p.is_empty()));
            Ok(Some(format!(
                "'{proc_trimmed}' préservé pour '{}' uniquement.",
                entry.game
            )))
        }
        WorkerCommand::AddGameKill { game, process } => {
            let game_trimmed = game.trim();
            let proc_trimmed = process.trim();
            if game_trimmed.is_empty() {
                return Err("Nom du jeu vide.".to_string());
            }
            if proc_trimmed.is_empty() {
                return Err("Nom d'application vide.".to_string());
            }
            if safety::is_self_process(proc_trimmed) {
                return Err(format!(
                    "'{proc_trimmed}' est déjà protégé automatiquement par DFWOptimizer."
                ));
            }
            if detect::is_game_launcher_or_non_game(game_trimmed) {
                return Err(format!(
                    "'{game_trimmed}' est un launcher ou outil, pas un jeu."
                ));
            }
            if let Some(reason) = safety::denylist_reason_process(proc_trimmed) {
                return Err(format!("'{proc_trimmed}' est protégé ({reason})."));
            }
            if safety::is_windows_service_backed_process(proc_trimmed) {
                return Err(format!(
                    "'{proc_trimmed}' est un service Windows : gérez-le dans Système → Services."
                ));
            }
            let game_norm = safety::normalize_process_name(game_trimmed);
            let proc_norm = safety::normalize_process_name(proc_trimmed);
            let prof = match cfg
                .game_profiles
                .iter_mut()
                .find(|p| safety::normalize_process_name(&p.game) == game_norm)
            {
                Some(existing) => existing,
                None => {
                    cfg.game_profiles
                        .push(config::GameProfile::empty_for(game_trimmed));
                    cfg.game_profiles.last_mut().unwrap()
                }
            };
            if !prof
                .extra_kill_processes
                .iter()
                .any(|p| safety::normalize_process_name(p) == proc_norm)
            {
                prof.extra_kill_processes.push(proc_trimmed.to_string());
            }
            cfg.game_whitelists.retain_mut(|gw| {
                if safety::normalize_process_name(&gw.game) == game_norm {
                    gw.processes
                        .retain(|p| safety::normalize_process_name(p) != proc_norm);
                }
                !gw.processes.is_empty()
            });
            Ok(Some(format!(
                "'{proc_trimmed}' sera fermé uniquement pour '{game_trimmed}'."
            )))
        }
        WorkerCommand::RemoveGameKill { game, process } => {
            let game_norm = safety::normalize_process_name(game);
            let proc_norm = safety::normalize_process_name(process);
            let mut changed = false;
            cfg.game_profiles.retain_mut(|prof| {
                if safety::normalize_process_name(&prof.game) != game_norm {
                    return true;
                }
                let before = prof.extra_kill_processes.len();
                prof.extra_kill_processes
                    .retain(|p| safety::normalize_process_name(p) != proc_norm);
                if prof.extra_kill_processes.len() < before {
                    changed = true;
                }
                !prof.is_empty()
            });
            if changed {
                Ok(Some(format!(
                    "'{}' retiré des apps à fermer pour '{}'.",
                    process.trim(),
                    game.trim()
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::RemoveGameWhitelist { game, process } => {
            let game_norm = safety::normalize_process_name(game);
            let proc_norm = safety::normalize_process_name(process);
            let mut changed = false;
            cfg.game_whitelists.retain_mut(|entry| {
                if safety::normalize_process_name(&entry.game) != game_norm {
                    return true;
                }
                let before = entry.processes.len();
                entry
                    .processes
                    .retain(|p| safety::normalize_process_name(p) != proc_norm);
                if entry.processes.len() < before {
                    changed = true;
                }
                !entry.processes.is_empty()
            });
            if changed {
                Ok(Some(format!(
                    "'{}' retiré de la whitelist de '{}'.",
                    process.trim(),
                    game.trim()
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::RemoveDetectedGame(game) => {
            let game_norm = safety::normalize_process_name(game);
            let before_games = cfg.detected_games.len();
            cfg.detected_games
                .retain(|g| safety::normalize_process_name(g) != game_norm);
            let before_obs = cfg.observed_game_apps.len();
            cfg.observed_game_apps
                .retain(|e| safety::normalize_process_name(&e.game) != game_norm);
            if cfg.detected_games.len() != before_games || cfg.observed_game_apps.len() != before_obs
            {
                Ok(Some(format!(
                    "Jeu '{}' retiré de l'historique de détection.",
                    game.trim()
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::AddToWhitelist { name } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Nom de processus vide.".to_string());
            }
            if safety::is_self_process(trimmed) {
                return Err(format!(
                    "'{trimmed}' est déjà protégé automatiquement par DFWOptimizer."
                ));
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
        WorkerCommand::ToggleServiceByName { name, note } => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Nom de service vide.".to_string());
            }
            if let Some(reason) = safety::denylist_reason_service(trimmed) {
                return Err(format!("Service '{trimmed}' protégé ({reason})."));
            }
            if !safety::is_safe_to_kill_service(trimmed)
                && !optimizer::is_windows_service_by_name(trimmed)
            {
                return Err(format!(
                    "'{trimmed}' est un service tiers : gérez-le dans l'onglet Applications."
                ));
            }
            let norm = safety::normalize_service_name(trimmed);
            if let Some(rule) = cfg
                .stop_services
                .iter_mut()
                .find(|r| safety::normalize_service_name(&r.name) == norm)
            {
                rule.enabled = !rule.enabled;
                Ok(Some(format!(
                    "Service '{}' : {}",
                    rule.name,
                    if rule.enabled { "activé" } else { "désactivé" }
                )))
            } else {
                let rule_note = if !note.trim().is_empty() {
                    note.trim().to_string()
                } else {
                    safety::safe_to_kill_service_info(trimmed)
                        .map(|s| s.reason_fr.to_string())
                        .unwrap_or_else(|| "Ajouté depuis l'onglet Services GUI.".to_string())
                };
                cfg.stop_services.push(crate::config::ServiceRule {
                    name: trimmed.to_string(),
                    enabled: true,
                    note: rule_note,
                });
                Ok(Some(format!(
                    "Service '{trimmed}' ajouté et activé pour l'arrêt en mode jeu."
                )))
            }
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
        WorkerCommand::ToggleMemoryArea(area) => {
            cfg.memory_cleaner.areas.toggle(*area);
            let state = if cfg.memory_cleaner.areas.is_enabled(*area) {
                "activée"
            } else {
                "désactivée"
            };
            Ok(Some(format!("Zone mémoire '{}' : {state}.", area.label_fr())))
        }
        WorkerCommand::ToggleAutoOptimizeOnGameStart => {
            cfg.auto_optimize_on_game_start = !cfg.auto_optimize_on_game_start;
            Ok(Some(format!(
                "Mode jeu automatique au lancement d'un jeu : {}",
                if cfg.auto_optimize_on_game_start {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::ToggleAutoCheckUpdates => {
            cfg.auto_check_updates = !cfg.auto_check_updates;
            Ok(Some(format!(
                "Vérification auto des mises à jour : {}",
                if cfg.auto_check_updates {
                    "activée"
                } else {
                    "désactivée"
                }
            )))
        }
        WorkerCommand::SetLanguage(lang) => {
            cfg.language = *lang;
            Ok(Some(match lang {
                Lang::Fr => "Langue : Français.".to_string(),
                Lang::En => "Language: English.".to_string(),
            }))
        }
        WorkerCommand::SetOnboardingCompleted(done) => {
            cfg.onboarding_completed = *done;
            Ok(Some(if *done {
                "Tutoriel Opti terminé.".to_string()
            } else {
                "Tutoriel Opti réinitialisé.".to_string()
            }))
        }
        WorkerCommand::ToggleStartWithWindows => {
            cfg.start_with_windows = !cfg.start_with_windows;
            Ok(Some(format!(
                "Démarrer minimisé avec Windows : {}",
                if cfg.start_with_windows {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::ToggleMinimizeToTrayOnGameMode => {
            cfg.minimize_to_tray_on_game_mode = !cfg.minimize_to_tray_on_game_mode;
            Ok(Some(format!(
                "Réduire dans la zone de notification au mode jeu : {}",
                if cfg.minimize_to_tray_on_game_mode {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::ToggleCleanOnGameStart => {
            cfg.memory_cleaner.clean_on_game_start = !cfg.memory_cleaner.clean_on_game_start;
            Ok(Some(format!(
                "Nettoyage RAM au lancement d'un jeu : {}",
                if cfg.memory_cleaner.clean_on_game_start {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::ToggleCleanWhileGaming => {
            cfg.memory_cleaner.clean_while_gaming = !cfg.memory_cleaner.clean_while_gaming;
            Ok(Some(format!(
                "Anti-stutter RAM en jeu (Standby < 20%) : {}",
                if cfg.memory_cleaner.clean_while_gaming {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::CycleAutoCleanInterval => {
            let next = match cfg.memory_cleaner.auto_clean_interval_mins {
                0 => 15,
                15 => 30,
                30 => 60,
                60 => 120,
                120 => 240,
                _ => 0,
            };
            cfg.memory_cleaner.auto_clean_interval_mins = next;
            Ok(Some(if next == 0 {
                "Nettoyage RAM périodique : désactivé.".to_string()
            } else {
                format!("Nettoyage RAM périodique : toutes les {next} min.")
            }))
        }
        WorkerCommand::CycleAutoCleanBelowPercent => {
            let next = match cfg.memory_cleaner.auto_clean_below_free_percent {
                0 => 10,
                10 => 15,
                15 => 20,
                20 => 25,
                25 => 30,
                _ => 0,
            };
            cfg.memory_cleaner.auto_clean_below_free_percent = next;
            Ok(Some(if next == 0 {
                "Nettoyage RAM sur seuil libre : désactivé.".to_string()
            } else {
                format!("Nettoyage RAM auto si RAM libre < {next}%.")
            }))
        }
        WorkerCommand::SetAutoCleanInterval(mins) => {
            let clamped = (*mins).min(1440);
            cfg.memory_cleaner.auto_clean_interval_mins = clamped;
            Ok(Some(if clamped == 0 {
                "Nettoyage RAM périodique (arrière-plan) : désactivé.".to_string()
            } else {
                format!("Nettoyage RAM périodique (arrière-plan) : toutes les {clamped} min.")
            }))
        }
        WorkerCommand::SetAutoCleanBelowPercent(percent) => {
            let clamped = (*percent).min(95);
            cfg.memory_cleaner.auto_clean_below_free_percent = clamped;
            Ok(Some(if clamped == 0 {
                "Nettoyage RAM sur seuil libre : désactivé.".to_string()
            } else {
                format!("Nettoyage RAM auto (arrière-plan) dès qu'il reste moins de {clamped}% de RAM libre.")
            }))
        }
        WorkerCommand::ToggleMemoryHotkey => {
            cfg.memory_cleaner.enable_hotkey = !cfg.memory_cleaner.enable_hotkey;
            Ok(Some(format!(
                "Raccourci global Ctrl+Shift+M : {}",
                if cfg.memory_cleaner.enable_hotkey {
                    "activé"
                } else {
                    "désactivé"
                }
            )))
        }
        WorkerCommand::ToggleMemoryNotifications => {
            cfg.memory_cleaner.show_notifications = !cfg.memory_cleaner.show_notifications;
            Ok(Some(format!(
                "Notifications automatiques (RAM, mode jeu) : {} — les actions manuelles notifient toujours",
                if cfg.memory_cleaner.show_notifications {
                    "activées"
                } else {
                    "désactivées"
                }
            )))
        }
        WorkerCommand::ToggleProtectGamesInCleaner => {
            cfg.memory_cleaner.protect_games_and_whitelist =
                !cfg.memory_cleaner.protect_games_and_whitelist;
            Ok(Some(format!(
                "Protection jeux & whitelist dans Working Set : {}",
                if cfg.memory_cleaner.protect_games_and_whitelist {
                    "activée"
                } else {
                    "désactivée"
                }
            )))
        }
        WorkerCommand::AddMemoryExclusion(name) => {
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return Err("Nom de processus vide.".to_string());
            }
            if safety::is_self_process(trimmed) {
                return Err(format!(
                    "'{trimmed}' est déjà protégé automatiquement par DFWOptimizer."
                ));
            }
            let norm = safety::normalize_process_name(trimmed);
            if !cfg
                .memory_cleaner
                .excluded_processes
                .iter()
                .any(|p| safety::normalize_process_name(p) == norm)
            {
                cfg.memory_cleaner.excluded_processes.push(trimmed.to_string());
                Ok(Some(format!(
                    "'{trimmed}' exclu du nettoyage Working Set."
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::RemoveMemoryExclusion(name) => {
            let norm = safety::normalize_process_name(name);
            let before = cfg.memory_cleaner.excluded_processes.len();
            cfg.memory_cleaner
                .excluded_processes
                .retain(|p| safety::normalize_process_name(p) != norm);
            if cfg.memory_cleaner.excluded_processes.len() < before {
                Ok(Some(format!(
                    "'{name}' retiré des exclusions Working Set."
                )))
            } else {
                Ok(None)
            }
        }
        WorkerCommand::SetNetworkRoutingMode(mode) => {
            cfg.network.routing_mode = *mode;
            Ok(Some(format!("Mode de routage réseau : {}.", mode.label_fr())))
        }
        WorkerCommand::SetNetworkDnsPreset(preset) => {
            cfg.network.dns_preset = *preset;
            Ok(Some(format!("Préréglage DNS : {}.", preset.label_fr())))
        }
        WorkerCommand::ToggleNetworkOnGameStart => {
            cfg.network.optimize_on_game_start = !cfg.network.optimize_on_game_start;
            Ok(Some(format!(
                "Optimisation réseau au lancement d'un jeu : {}",
                if cfg.network.optimize_on_game_start {
                    "activée"
                } else {
                    "désactivée"
                }
            )))
        }
        WorkerCommand::ToggleNetworkNagle => {
            cfg.network.disable_nagle = !cfg.network.disable_nagle;
            Ok(Some(format!(
                "Désactivation Nagle (TCPNoDelay) : {}",
                if cfg.network.disable_nagle { "activée" } else { "désactivée" }
            )))
        }
        WorkerCommand::ToggleNetworkThrottling => {
            cfg.network.disable_network_throttling = !cfg.network.disable_network_throttling;
            Ok(Some(format!(
                "MMCSS sans bridage réseau : {}",
                if cfg.network.disable_network_throttling { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleNetworkQos => {
            cfg.network.qos_dscp_games = !cfg.network.qos_dscp_games;
            Ok(Some(format!(
                "QoS DSCP 46 (jeux UDP) : {}",
                if cfg.network.qos_dscp_games { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleNetworkNicPower => {
            cfg.network.disable_nic_power_saving = !cfg.network.disable_nic_power_saving;
            Ok(Some(format!(
                "Couper économie d'énergie NIC : {}",
                if cfg.network.disable_nic_power_saving { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleNetworkLso => {
            cfg.network.disable_lso_ipv4 = !cfg.network.disable_lso_ipv4;
            Ok(Some(format!(
                "Désactiver LSO IPv4 : {}",
                if cfg.network.disable_lso_ipv4 { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleNetworkWlanAutoconfig => {
            cfg.network.disable_wlan_autoconfig = !cfg.network.disable_wlan_autoconfig;
            Ok(Some(format!(
                "Couper scan Wi-Fi en arrière-plan : {}",
                if cfg.network.disable_wlan_autoconfig { "activé" } else { "désactivé" }
            )))
        }
        WorkerCommand::ToggleNetworkMtu => {
            cfg.network.optimize_mtu = !cfg.network.optimize_mtu;
            Ok(Some(format!(
                "Optimisation MTU automatique : {}",
                if cfg.network.optimize_mtu { "activée" } else { "désactivée" }
            )))
        }
        WorkerCommand::ToggleNetworkRelay => {
            cfg.network.relay.enabled = !cfg.network.relay.enabled;
            Ok(Some(format!(
                "Relais transparent DNS/TLS (Wi-Fi) : {}",
                if cfg.network.relay.enabled { "activé" } else { "désactivé" }
            )))
        }
        _ => Ok(None),
    }
}

fn run_memory_clean(
    cfg: &Config,
    game_active: bool,
    reason: &str,
    manual: bool,
    stats_path: &Path,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
) {
    update_and_notify(shared, notify, |s| {
        s.memory_clean_in_progress = true;
        s.push_log(format!("Nettoyage mémoire en cours ({reason})..."));
        if manual {
            notify_user(
                s,
                NoticeTone::Info,
                "DFWOptimizer — Nettoyage RAM",
                "Nettoyage de la RAM en cours…",
            );
        }
    });

    let report = memory_cleaner::clean_memory(&cfg.memory_cleaner.areas, cfg, game_active, reason);
    let summary_line = report.format_compact_summary();
    let freed_mb = report.physical_freed_mb().max(0) as u64;
    let after_metrics = live_sampler.sample_live();
    let all_failed =
        !report.outcomes.is_empty() && report.failed_count() == report.outcomes.len();
    let notif_body = if all_failed {
        format!(
            "Échec : {}",
            report.outcomes[0].error.as_deref().unwrap_or("erreur inconnue")
        )
    } else {
        summary_line.clone()
    };
    // Les actions manuelles (bouton, raccourci, menu tray) notifient toujours ;
    // le réglage `show_notifications` ne filtre que les nettoyages automatiques.
    let send_notif = manual || cfg.memory_cleaner.show_notifications;

    update_and_notify(shared, notify, |s| {
        s.memory_clean_in_progress = false;
        s.metrics = after_metrics;
        s.push_log(format!("[RAM] {summary_line}"));
        for outcome in &report.outcomes {
            if let Some(ref err) = outcome.error {
                s.push_log(format!("[RAM ERR] {} : {err}", outcome.area.label_fr()));
            }
        }
        s.last_memory_clean = Some(Arc::new(report));
        if send_notif {
            if all_failed {
                notify_user(s, NoticeTone::Error, "DFWOptimizer — Nettoyage RAM", notif_body);
            } else {
                notify_user(s, NoticeTone::Success, "DFWOptimizer — RAM nettoyée", notif_body);
            }
        }
    });
    if freed_mb > 0 {
        record_lifetime(shared, notify, stats_path, |st| {
            st.ram_mb_freed = st.ram_mb_freed.saturating_add(freed_mb);
        });
    }
}

fn run_in_game_standby_clean(
    cfg: &Config,
    reason: &str,
    stats_path: &Path,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
) {
    let report = memory_cleaner::clean_memory_in_game_standby(cfg, reason);
    let summary_line = report.format_compact_summary();
    let freed_mb = report.physical_freed_mb().max(0) as u64;
    let after_metrics = live_sampler.sample_live();
    let send_notif = cfg.memory_cleaner.show_notifications;

    update_and_notify(shared, notify, |s| {
        s.metrics = after_metrics;
        s.push_log(format!("[RAM] {summary_line}"));
        for outcome in &report.outcomes {
            if let Some(ref err) = outcome.error {
                s.push_log(format!("[RAM ERR] {} : {err}", outcome.area.label_fr()));
            }
        }
        s.last_memory_clean = Some(Arc::new(report));
        if send_notif {
            notify_user(
                s,
                NoticeTone::Success,
                "DFWOptimizer — Anti-stutter RAM",
                summary_line,
            );
        }
    });
    if freed_mb > 0 {
        record_lifetime(shared, notify, stats_path, |st| {
            st.ram_mb_freed = st.ram_mb_freed.saturating_add(freed_mb);
        });
    }
}

/// Métadonnées temporaires de la session active pour alimenter `session_history.json`.
#[derive(Debug, Clone)]
struct ActiveSessionMeta {
    started_at_unix: u64,
    reason: String,
    game_name: Option<String>,
    profile_applied: Option<String>,
    ram_freed_mb: u64,
    apps_closed: usize,
    services_stopped: usize,
}

/// Applique les optimisations (services, alimentation, RAM, VRAM, et fermeture des apps
/// si `close_apps`). Le réseau principal est appliqué séparément via `spawn_network_apply`.
/// Retourne `(ram_freed_mb, apps_closed, services_stopped)`.
fn run_activation_with(
    cfg: &Config,
    state_path: &Path,
    reason: &str,
    close_apps: bool,
    manual: bool,
    stats_path: &Path,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
) -> (u64, usize, usize) {
    let start_title = if close_apps {
        "DFWOptimizer — Mode Jeu"
    } else {
        "DFWOptimizer — Optimisation"
    };
    let done_title = if close_apps {
        "DFWOptimizer — Mode Jeu activé"
    } else {
        "DFWOptimizer — Optimisé"
    };
    let before = live_sampler.sample_live();
    update_and_notify(shared, notify, |s| {
        s.optimize_in_progress = true;
        s.metrics = before.clone();
        s.baseline_ram_used_mb = Some(before.ram_used_mb);
        s.push_log(format!("Activation en cours ({reason})..."));
        if manual {
            notify_user(
                s,
                NoticeTone::Info,
                start_title,
                if close_apps {
                    "Activation du mode jeu en cours…"
                } else {
                    "Optimisation en cours…"
                },
            );
        }
    });

    match optimizer::apply_optimization_with_options(cfg, state_path, reason, false, close_apps) {
        Ok(summary) => {
            let after = live_sampler.sample_live();
            let line = metrics::format_compact_delta(
                &before,
                &after,
                &summary.counts,
                summary.power_plan_summary.as_deref(),
            );
            let mc_report = summary.memory_clean_report;
            let ram_freed = mc_report
                .as_ref()
                .map(|r| r.physical_freed_mb().max(0) as u64)
                .unwrap_or(0);
            let apps_closed = summary.counts.total_processes();
            let services_stopped = summary.counts.services_stopped;
            let notes = summary.notes;
            // Manuel : toujours notifier. Automatique : uniquement si l'utilisateur a
            // activé les notifications du nettoyeur mémoire.
            let send_notif =
                manual || (cfg.memory_cleaner.show_notifications && mc_report.is_some());
            let done_label = if close_apps {
                "Mode jeu ACTIF"
            } else {
                "Optimisation terminée"
            };
            update_and_notify(shared, notify, |s| {
                // Seul le mode jeu (fermeture des apps + optimisations) active cet état.
                // « Optimiser » ne doit jamais afficher « Mode jeu actif ».
                if close_apps {
                    s.active = true;
                    s.pending_restore_failures.clear();
                    s.active_snapshot = state::load(state_path)
                        .ok()
                        .flatten()
                        .and_then(|st| st.snapshot);
                }
                s.optimize_in_progress = false;
                s.metrics = after;
                s.last_counts = summary.counts;
                s.last_power_plan = summary.power_plan_summary;
                s.push_log(format!("{done_label} : {line}"));
                for note in notes {
                    s.push_log(format!("[INFO] {note}"));
                }
                let mut notif_body = line.clone();
                if let Some(mc) = mc_report {
                    let mc_line = mc.format_compact_summary();
                    s.push_log(format!("[RAM] {mc_line}"));
                    for outcome in &mc.outcomes {
                        if let Some(ref err) = outcome.error {
                            s.push_log(format!("[RAM ERR] {} : {err}", outcome.area.label_fr()));
                        }
                    }
                    notif_body = mc_line;
                    s.last_memory_clean = Some(Arc::new(mc));
                }
                if send_notif {
                    notify_user(s, NoticeTone::Success, done_title, notif_body);
                }
            });
            if apps_closed > 0 {
                record_lifetime(shared, notify, stats_path, |st| {
                    st.apps_closed = st.apps_closed.saturating_add(apps_closed as u64);
                });
            }
            if ram_freed > 0 {
                record_lifetime(shared, notify, stats_path, |st| {
                    st.ram_mb_freed = st.ram_mb_freed.saturating_add(ram_freed);
                });
            }
            (ram_freed, apps_closed, services_stopped)
        }
        Err(err) => {
            let send_notif = manual || cfg.memory_cleaner.show_notifications;
            update_and_notify(shared, notify, |s| {
                s.optimize_in_progress = false;
                s.push_log(format!("[ERREUR] Activation : {err}"));
                if send_notif {
                    notify_user(
                        s,
                        NoticeTone::Error,
                        start_title,
                        format!("Échec : {err}"),
                    );
                }
            });
            (0, 0, 0)
        }
    }
}

/// « Activer le mode jeu » : ferme les apps armées et applique toutes les optimisations
/// (services, alimentation, RAM, VRAM, réseau avec runtime) SANS nettoyer le disque.
fn has_active_network_options(net: &network::NetworkConfig) -> bool {
    net.routing_mode != NetworkRoutingMode::Off
        || net.dns_preset != DnsPreset::System
        || net.disable_nagle
        || net.disable_network_throttling
        || net.qos_dscp_games
        || net.disable_nic_power_saving
        || net.disable_lso_ipv4
        || net.disable_wlan_autoconfig
        || net.optimize_mtu
        || net.relay.enabled
}

/// « Activer le mode jeu » : ferme les apps armées et applique toutes les optimisations
/// (services, alimentation, RAM, VRAM, et réseau selon le déclencheur) SANS nettoyer le disque.
fn run_game_mode(
    cfg: &Config,
    state_path: &Path,
    stats_path: &Path,
    net_runtime: &Arc<Mutex<NetworkRuntime>>,
    reason: &str,
    auto_trigger: bool,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &Arc<dyn Fn() + Send + Sync + 'static>,
) -> ActiveSessionMeta {
    let started_at_unix = win_utils::unix_timestamp_secs();
    let running = detect::enumerate_processes().unwrap_or_default();
    let (profile_game, eff_cfg) = cfg.effective_config_for_running_games(&running);
    let profile_obj = profile_game
        .as_deref()
        .and_then(|g| cfg.find_game_profile(g));

    if let Some(ref pg) = profile_game {
        update_and_notify(shared, notify.as_ref(), |s| {
            s.push_log(format!("[PROFIL JEU] Profil appliqué pour « {pg} »."));
        });
    }

    // Force le nettoyage RAM au lancement sauf si le profil de jeu le désactive explicitement.
    let mut session_cfg = eff_cfg.clone();
    session_cfg.memory_cleaner.clean_on_game_start = match profile_obj.and_then(|p| p.clean_ram_on_start) {
        Some(v) => v,
        None => true,
    };
    session_cfg.network.optimize_on_game_start = false;
    let (ram_freed_mb, apps_closed, services_stopped) = run_activation_with(
        &session_cfg,
        state_path,
        reason,
        true,
        !auto_trigger,
        stats_path,
        live_sampler,
        shared,
        notify.as_ref(),
    );

    let should_apply_net = match profile_obj.and_then(|p| p.optimize_network) {
        Some(v) => v,
        None => {
            if auto_trigger {
                eff_cfg.network.optimize_on_game_start
            } else {
                has_active_network_options(&eff_cfg.network)
            }
        }
    };
    if should_apply_net {
        spawn_network_apply(
            eff_cfg.clone(),
            state_path.to_path_buf(),
            Arc::clone(net_runtime),
            Arc::clone(shared),
            Arc::clone(notify),
            !auto_trigger,
        );
    }

    let game_name = {
        let s = shared.lock().unwrap();
        s.detected_game_process.clone()
    };

    update_and_notify(shared, notify.as_ref(), |s| {
        if should_apply_net {
            s.push_log(
                "[MODE JEU] Fermeture des apps + services, alimentation, RAM, VRAM et réseau (disque non nettoyé).",
            );
        } else {
            s.push_log(
                "[MODE JEU] Fermeture des apps + services, alimentation, RAM et VRAM (réseau inchangé, disque non nettoyé).",
            );
        }
    });

    ActiveSessionMeta {
        started_at_unix,
        reason: reason.to_string(),
        game_name,
        profile_applied: profile_game,
        ram_freed_mb,
        apps_closed,
        services_stopped,
    }
}

/// « Optimiser » sans fermer d'application : optimise RAM, VRAM, CPU (services + plan
/// d'alimentation) et réseau, puis le nettoyage disque est lancé séparément en arrière-plan.
fn run_optimize_system(
    cfg: &Config,
    state_path: &Path,
    stats_path: &Path,
    net_runtime: &Arc<Mutex<NetworkRuntime>>,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &Arc<dyn Fn() + Send + Sync + 'static>,
) {
    let mut session_cfg = cfg.clone();
    session_cfg.memory_cleaner.clean_on_game_start = true;
    session_cfg.network.optimize_on_game_start = false;
    let _ = run_activation_with(
        &session_cfg,
        state_path,
        "optimisation sans fermeture (GUI)",
        false,
        true,
        stats_path,
        live_sampler,
        shared,
        notify.as_ref(),
    );

    spawn_network_apply(
        cfg.clone(),
        state_path.to_path_buf(),
        Arc::clone(net_runtime),
        Arc::clone(shared),
        Arc::clone(notify),
        true,
    );

    update_and_notify(shared, notify.as_ref(), |s| {
        s.push_log(
            "[OPTIMISER] Optimisation lancée sans fermer d'app : RAM, VRAM, CPU, réseau et nettoyage disque.",
        );
    });
}

fn run_restore(
    state_path: &Path,
    history_path: &Path,
    session_meta: Option<ActiveSessionMeta>,
    cfg: &Config,
    live_sampler: &mut metrics::LiveMetricsSampler,
    shared: &Arc<Mutex<UiSnapshot>>,
    notify: &(dyn Fn() + Send + 'static),
    label: &str,
    manual: bool,
) {
    let pre_state = state::load(state_path).ok().flatten();
    let restorer = WindowsSystemRestorer::new_from_config(cfg);
    match state::restore_from_state(state_path, &restorer, false) {
        Ok(Some(report)) => {
            let summary = report.format_summary();
            let relaunched_names = report.relaunched_names.clone();
            let after = live_sampler.sample_live();
            let failures = report.failures.len();
            let failure_lines: Vec<String> = report
                .failures
                .iter()
                .map(|f| format!("{} ({}) : {}", f.target, f.kind, f.error))
                .collect();
            let ended_at_unix = win_utils::unix_timestamp_secs();
            let (started_at_unix, reason, game_name, profile_applied, ram_freed_mb, apps_closed, services_stopped) =
                match session_meta {
                    Some(m) => (
                        m.started_at_unix,
                        m.reason,
                        m.game_name,
                        m.profile_applied,
                        m.ram_freed_mb,
                        m.apps_closed,
                        m.services_stopped,
                    ),
                    None => {
                        let st = pre_state.as_ref();
                        let started = st.map(|s| s.created_at_unix).unwrap_or(ended_at_unix);
                        let reason = st
                            .map(|s| s.reason.clone())
                            .unwrap_or_else(|| label.to_string());
                        let apps_closed = st.map(|s| s.relaunch_processes.len()).unwrap_or(0);
                        let services_stopped = st.map(|s| s.stopped_services.len()).unwrap_or(0);
                        (started, reason, None, None, 0, apps_closed, services_stopped)
                    }
                };
            let entry = state::SessionHistoryEntry {
                started_at_unix,
                ended_at_unix,
                duration_secs: ended_at_unix.saturating_sub(started_at_unix),
                reason,
                game_name,
                profile_applied,
                ram_freed_mb,
                apps_closed,
                apps_relaunched: report.processes_relaunched,
                services_stopped,
                restore_failures: failures,
            };
            let updated_history = state::append_session_history_atomic(history_path, entry).ok();
            let send_notif = manual || (cfg.memory_cleaner.show_notifications && failures > 0);
            update_and_notify(shared, notify, |s| {
                s.active = false;
                s.active_snapshot = None;
                s.baseline_ram_used_mb = None;
                s.net_active = false;
                s.pending_restore_failures = failure_lines;
                if let Some(hist) = updated_history {
                    s.session_history = Arc::new(hist);
                }
                s.metrics = after;
                for line in summary.lines() {
                    s.push_log(line);
                }
                if !relaunched_names.is_empty() {
                    s.push_log(format!(
                        "[RELANCE] Applications relancées ({}) : {}",
                        relaunched_names.len(),
                        relaunched_names.join(", ")
                    ));
                }
                if send_notif {
                    if failures == 0 {
                        notify_user(
                            s,
                            NoticeTone::Success,
                            "DFWOptimizer — Système restauré",
                            format!("{label} : système restauré."),
                        );
                    } else {
                        notify_user(
                            s,
                            NoticeTone::Warning,
                            "DFWOptimizer — Restauration partielle",
                            format!("{failures} échec(s) lors de la restauration."),
                        );
                    }
                }
            });
        }
        Ok(None) => {
            update_and_notify(shared, notify, |s| {
                s.active = false;
                s.active_snapshot = None;
                s.baseline_ram_used_mb = None;
                s.net_active = false;
                s.pending_restore_failures.clear();
                s.push_log(format!("{label} : aucun state.json actif à restaurer."));
                if manual {
                    notify_user(
                        s,
                        NoticeTone::Info,
                        "DFWOptimizer — Restauration",
                        format!("{label} : aucun état actif à restaurer."),
                    );
                }
            });
        }
        Err(err) => {
            update_and_notify(shared, notify, |s| {
                s.active = false;
                s.active_snapshot = None;
                s.baseline_ram_used_mb = None;
                s.net_active = false;
                s.pending_restore_failures = vec![err.clone()];
                s.push_log(format!("[ERREUR] {label} : {err}"));
                if manual {
                    notify_user(
                        s,
                        NoticeTone::Error,
                        "DFWOptimizer — Restauration",
                        format!("Échec : {err}"),
                    );
                }
            });
        }
    }
}

fn build_disk_views(
    cache: &DiskRuntimeCache,
    cfg: &Config,
) -> (
    Vec<DiskEntryView>,
    u64,
    Option<disk_cleaner::DiskCleanPreset>,
) {
    let active_preset = cfg.disk_cleaner.active_preset(&cache.entries);
    let mut views = Vec::with_capacity(cache.entries.len());
    let mut total = 0u64;
    for (idx, entry) in cache.entries.iter().enumerate() {
        let (category, category_order, desc) = match cache.meta.get(idx) {
            Some(m) => (m.category.clone(), m.category_order, m.desc.clone()),
            None => {
                let (cat, order) = disk_cleaner::resolve_category(entry);
                let d = disk_cleaner::describe_entry(entry);
                (cat, order, d)
            }
        };
        let selected = cfg.disk_cleaner.is_selected(entry);
        let scan = cache.scans.get(&entry.name.to_ascii_lowercase());
        let (scanned, file_count, reg_count, bytes) = match scan {
            Some(sr) => (
                true,
                sr.files_to_delete.len(),
                sr.registry_to_delete.len(),
                sr.total_bytes,
            ),
            None => (false, 0, 0, 0),
        };
        if selected {
            total = total.saturating_add(bytes);
        }
        let cat_lower = category.to_ascii_lowercase();
        let is_windows = cat_lower == "windows" || cat_lower.contains("storage (by windows)");
        let is_browser = ["chrome", "edge", "firefox", "brave", "opera", "vivaldi", "arc", "safari"]
            .iter()
            .any(|k| cat_lower.contains(k));
        let mut search_haystack_lower = String::with_capacity(
            entry.name.len() + category.len() + desc.summary_fr.len() + 2,
        );
        search_haystack_lower.push_str(&entry.name);
        search_haystack_lower.push('\0');
        search_haystack_lower.push_str(&category);
        search_haystack_lower.push('\0');
        search_haystack_lower.push_str(&desc.summary_fr);
        search_haystack_lower.make_ascii_lowercase();
        views.push(DiskEntryView {
            name: entry.name.clone(),
            category,
            category_order,
            warning: entry.warning.clone(),
            source_label: entry.source_label.clone(),
            is_volume_cache: entry.volume_cache.is_some(),
            is_windows,
            is_browser,
            search_haystack_lower,
            default_checked: desc.safe_default,
            safe_default: desc.safe_default,
            summary_fr: desc.summary_fr,
            caution_reason: desc.caution_reason,
            target_preview: desc.target_preview,
            selected,
            scanned,
            file_count,
            reg_count,
            bytes,
        });
    }
    (views, total, active_preset)
}

fn spawn_disk_load(
    cfg: Config,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
    cache: Arc<Mutex<DiskRuntimeCache>>,
) {
    {
        let mut s = shared.lock().unwrap();
        if s.disk_busy {
            return;
        }
        s.disk_busy = true;
        s.disk_status = "Chargement des règles Winapp2 / Winsys...".to_string();
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-disk-load".to_string())
        .spawn(move || {
            let db = disk_cleaner::load_installed_entries(&cfg.disk_cleaner, win_utils::is_elevated());
            let (views, total, active_preset) = {
                let mut c = cache.lock().unwrap();
                c.set_entries(db.entries);
                build_disk_views(&c, &cfg)
            };
            let count = views.len();
            let parsed = db.total_rules_parsed;
            let status_line = if count == 0 {
                "Aucune règle disque trouvée (Winapp2.ini / Winsys.ini absents ou illisibles)."
                    .to_string()
            } else {
                format!("{count} règle(s) détectée(s) sur ce PC ({parsed} parsées).")
            };
            {
                let mut s = shared.lock().unwrap();
                s.disk_entries = Arc::new(views);
                s.disk_version = s.disk_version.wrapping_add(1);
                s.disk_active_preset = active_preset;
                s.disk_loaded = true;
                s.disk_busy = false;
                s.disk_reclaimable_bytes = total;
                s.disk_source_summary = db.source_summary.clone();
                s.disk_status = status_line.clone();
                s.push_log(format!(
                    "[DISQUE] Base chargée : {} ({count} règle(s) applicables).",
                    db.source_summary
                ));
                notify_user(
                    &mut s,
                    if count == 0 {
                        NoticeTone::Warning
                    } else {
                        NoticeTone::Success
                    },
                    "DFWOptimizer — Nettoyeur disque",
                    status_line,
                );
            }
            notify();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.disk_busy = false;
            s.disk_status = format!("Erreur interne : impossible de charger les règles ({err}).");
            s.push_log(format!("[ERREUR] Chargement disque : {err}"));
            notify_user(
                s,
                NoticeTone::Error,
                "DFWOptimizer — Nettoyeur disque",
                format!("Échec du chargement des règles : {err}"),
            );
        });
    }
}

fn spawn_disk_scan(
    cfg: Config,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
    cache: Arc<Mutex<DiskRuntimeCache>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::SeqCst);
    {
        let mut s = shared.lock().unwrap();
        if s.disk_busy {
            return;
        }
        s.disk_busy = true;
        s.disk_status = "Préparation de l'analyse disque...".to_string();
        notify_user(
            &mut s,
            NoticeTone::Info,
            "DFWOptimizer — Analyse disque",
            "Analyse des règles sélectionnées en cours…",
        );
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-disk-scan".to_string())
        .spawn(move || {
            let entries = {
                let mut c = cache.lock().unwrap();
                if c.entries.is_empty() {
                    let db = disk_cleaner::load_installed_entries(
                        &cfg.disk_cleaner,
                        win_utils::is_elevated(),
                    );
                    c.set_entries(db.entries);
                    let mut s = shared.lock().unwrap();
                    s.disk_loaded = true;
                    s.disk_source_summary = db.source_summary;
                }
                c.scans.clear();
                c.entries
                    .iter()
                    .filter(|e| cfg.disk_cleaner.is_selected(e))
                    .cloned()
                    .collect::<Vec<_>>()
            };

            let total_entries = entries.len();
            if total_entries == 0 {
                let (views, total_bytes, active_preset) = {
                    let c = cache.lock().unwrap();
                    build_disk_views(&c, &cfg)
                };
                {
                    let mut s = shared.lock().unwrap();
                    s.disk_entries = Arc::new(views);
                    s.disk_version = s.disk_version.wrapping_add(1);
                    s.disk_active_preset = active_preset;
                    s.disk_busy = false;
                    s.disk_reclaimable_bytes = total_bytes;
                    s.disk_status = "Aucune règle disque sélectionnée.".to_string();
                    s.push_log("[DISQUE] Analyse : aucune règle sélectionnée.");
                    notify_user(
                        &mut s,
                        NoticeTone::Warning,
                        "DFWOptimizer — Analyse disque",
                        "Aucune règle disque sélectionnée. Cochez au moins une règle.",
                    );
                }
                notify();
                return;
            }
            let last_notify = Mutex::new(Instant::now() - Duration::from_millis(100));
            let shared_prog = Arc::clone(&shared);
            let notify_prog = Arc::clone(&notify);
            let results = disk_cleaner::analyze_entries_parallel(
                &entries,
                &cfg.disk_cleaner.global_exclusions,
                &cancel,
                |done, total, name| {
                    let should_notify = {
                        if let Ok(mut last) = last_notify.lock() {
                            if done >= total || last.elapsed() >= Duration::from_millis(80) {
                                *last = Instant::now();
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_notify {
                        if let Ok(mut s) = shared_prog.lock() {
                            s.disk_status = format!("Analyse ({done}/{total}) : {name}");
                        }
                        notify_prog();
                    }
                },
            );
            let processed = results.len();
            {
                let mut c = cache.lock().unwrap();
                for (name_lower, sr) in results {
                    c.scans.insert(name_lower, sr);
                }
            }

            let cancelled = cancel.load(Ordering::Relaxed);
            let (views, total_bytes, active_preset) = {
                let c = cache.lock().unwrap();
                build_disk_views(&c, &cfg)
            };
            {
                let mut s = shared.lock().unwrap();
                s.disk_entries = Arc::new(views);
                s.disk_version = s.disk_version.wrapping_add(1);
                s.disk_active_preset = active_preset;
                s.disk_busy = false;
                s.disk_reclaimable_bytes = total_bytes;
                let status_line = if cancelled {
                    format!(
                        "Analyse annulée ({processed}/{total_entries}). Récupérable : {}.",
                        disk_cleaner::format_bytes(total_bytes)
                    )
                } else {
                    format!(
                        "Analyse terminée ({total_entries} règle(s)). Récupérable : {}.",
                        disk_cleaner::format_bytes(total_bytes)
                    )
                };
                s.disk_status = status_line.clone();
                s.push_log(format!("[DISQUE] {status_line}"));
                if cancelled {
                    notify_user(
                        &mut s,
                        NoticeTone::Warning,
                        "DFWOptimizer — Analyse annulée",
                        status_line,
                    );
                } else {
                    notify_user(
                        &mut s,
                        NoticeTone::Success,
                        "DFWOptimizer — Analyse terminée",
                        status_line,
                    );
                }
            }
            notify();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.disk_busy = false;
            s.disk_status = format!("Erreur interne : impossible de lancer l'analyse ({err}).");
            s.push_log(format!("[ERREUR] Analyse disque : {err}"));
            notify_user(
                s,
                NoticeTone::Error,
                "DFWOptimizer — Analyse disque",
                format!("Échec de l'analyse : {err}"),
            );
        });
    }
}

fn spawn_disk_clean(
    cfg: Config,
    stats_path: &Path,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
    cache: Arc<Mutex<DiskRuntimeCache>>,
    cancel: Arc<AtomicBool>,
) {
    cancel.store(false, Ordering::SeqCst);
    {
        let mut s = shared.lock().unwrap();
        if s.disk_busy {
            return;
        }
        s.disk_busy = true;
        s.disk_status = "Préparation du nettoyage disque...".to_string();
        notify_user(
            &mut s,
            NoticeTone::Info,
            "DFWOptimizer — Nettoyage disque",
            "Nettoyage du disque en cours…",
        );
    }
    notify();

    let stats_path = stats_path.to_path_buf();
    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-disk-clean".to_string())
        .spawn(move || {
            // Si la base n'a pas encore été chargée (ex. bouton « Optimiser » sans ouvrir
            // l'onglet Disque), on la charge ici avant de nettoyer les règles sélectionnées.
            let needs_load = { cache.lock().unwrap().entries.is_empty() };
            if needs_load {
                {
                    let mut s = shared.lock().unwrap();
                    s.disk_status = "Chargement des règles Winapp2 / Winsys...".to_string();
                }
                notify();
                let db = disk_cleaner::load_installed_entries(
                    &cfg.disk_cleaner,
                    win_utils::is_elevated(),
                );
                let (views, total, active_preset) = {
                    let mut c = cache.lock().unwrap();
                    c.set_entries(db.entries);
                    build_disk_views(&c, &cfg)
                };
                let count = views.len();
                {
                    let mut s = shared.lock().unwrap();
                    s.disk_entries = Arc::new(views);
                    s.disk_version = s.disk_version.wrapping_add(1);
                    s.disk_active_preset = active_preset;
                    s.disk_loaded = true;
                    s.disk_reclaimable_bytes = total;
                    s.disk_source_summary = db.source_summary.clone();
                    s.disk_status = if count == 0 {
                        "Aucune règle disque trouvée (Winapp2.ini / Winsys.ini absents ou illisibles)."
                            .to_string()
                    } else {
                        format!("{count} règle(s) détectée(s) sur ce PC.")
                    };
                    s.push_log(format!(
                        "[DISQUE] Base chargée : {} ({count} règle(s) applicables).",
                        db.source_summary
                    ));
                }
                notify();
            }

            let targets = {
                let c = cache.lock().unwrap();
                c.entries
                    .iter()
                    .filter(|e| cfg.disk_cleaner.is_selected(e))
                    .map(|e| (e.clone(), c.scans.get(&e.name.to_ascii_lowercase()).cloned()))
                    .collect::<Vec<_>>()
            };

            let total_targets = targets.len();
            if total_targets == 0 {
                let (views, remaining_bytes, active_preset) = {
                    let c = cache.lock().unwrap();
                    build_disk_views(&c, &cfg)
                };
                {
                    let mut s = shared.lock().unwrap();
                    s.disk_entries = Arc::new(views);
                    s.disk_version = s.disk_version.wrapping_add(1);
                    s.disk_active_preset = active_preset;
                    s.disk_busy = false;
                    s.disk_reclaimable_bytes = remaining_bytes;
                    s.disk_last_freed_bytes = Some(0);
                    s.disk_status = "Aucune règle disque sélectionnée.".to_string();
                    s.push_log("[DISQUE] Nettoyage : aucune règle sélectionnée.");
                    notify_user(
                        &mut s,
                        NoticeTone::Warning,
                        "DFWOptimizer — Nettoyage disque",
                        "Aucune règle disque sélectionnée. Cochez au moins une règle.",
                    );
                }
                notify();
                return;
            }
            let last_notify = Mutex::new(Instant::now() - Duration::from_millis(100));
            let shared_prog = Arc::clone(&shared);
            let notify_prog = Arc::clone(&notify);
            let (outcome, cleaned_names) = disk_cleaner::clean_entries_parallel(
                &targets,
                &cfg.disk_cleaner.global_exclusions,
                &cfg.disk_cleaner.cookie_domains_to_keep,
                &cancel,
                |done, total, name| {
                    let should_notify = {
                        if let Ok(mut last) = last_notify.lock() {
                            if done >= total || last.elapsed() >= Duration::from_millis(80) {
                                *last = Instant::now();
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        }
                    };
                    if should_notify {
                        if let Ok(mut s) = shared_prog.lock() {
                            s.disk_status = format!("Nettoyage ({done}/{total}) : {name}");
                        }
                        notify_prog();
                    }
                },
            );
            let freed_total = outcome.bytes_freed;
            let files_total = outcome.files_deleted;
            let regs_total = outcome.registry_deleted;
            {
                let mut c = cache.lock().unwrap();
                for name_lower in cleaned_names {
                    c.scans.remove(&name_lower);
                }
            }

            let cancelled = cancel.load(Ordering::Relaxed);
            let (views, remaining_bytes, active_preset) = {
                let c = cache.lock().unwrap();
                build_disk_views(&c, &cfg)
            };
            let freed_label = disk_cleaner::format_bytes(freed_total);
            let status_msg = if cancelled {
                format!("Nettoyage annulé — {freed_label} libérés ({files_total} élément(s)).")
            } else {
                format!("Nettoyage terminé — {freed_label} libérés ({files_total} fich., {regs_total} rég.).")
            };
            {
                let mut s = shared.lock().unwrap();
                s.disk_entries = Arc::new(views);
                s.disk_version = s.disk_version.wrapping_add(1);
                s.disk_active_preset = active_preset;
                s.disk_busy = false;
                s.disk_reclaimable_bytes = remaining_bytes;
                s.disk_last_freed_bytes = Some(freed_total);
                s.disk_status = status_msg.clone();
                s.push_log(format!("[DISQUE] {status_msg}"));
                // Nettoyage disque toujours déclenché par une action utilisateur
                // (bouton « Nettoyer » ou « Optimiser ») : notification systématique.
                if cancelled {
                    notify_user(
                        &mut s,
                        NoticeTone::Warning,
                        "DFWOptimizer — Nettoyage annulé",
                        status_msg,
                    );
                } else if freed_total > 0 {
                    notify_user(
                        &mut s,
                        NoticeTone::Success,
                        "DFWOptimizer — Disque nettoyé",
                        status_msg,
                    );
                } else {
                    notify_user(
                        &mut s,
                        NoticeTone::Info,
                        "DFWOptimizer — Nettoyage terminé",
                        status_msg,
                    );
                }
            }
            notify();
            if freed_total > 0 {
                record_lifetime(&shared, notify.as_ref(), &stats_path, |st| {
                    st.disk_bytes_freed = st.disk_bytes_freed.saturating_add(freed_total);
                });
            }
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.disk_busy = false;
            s.disk_status = format!("Erreur interne : impossible de lancer le nettoyage ({err}).");
            s.push_log(format!("[ERREUR] Nettoyage disque : {err}"));
            notify_user(
                s,
                NoticeTone::Error,
                "DFWOptimizer — Nettoyage disque",
                format!("Échec du nettoyage : {err}"),
            );
        });
    }
}

fn spawn_network_analyze(
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    {
        let mut s = shared.lock().unwrap();
        if s.net_busy {
            return;
        }
        s.net_busy = true;
        s.net_status = "Analyse réseau en cours (ICMP Win32, DNS, serveurs de jeu, MTU)...".to_string();
        notify_user(
            &mut s,
            NoticeTone::Info,
            "DFWOptimizer — Réseau",
            "Analyse réseau en cours (liens, DNS, serveurs de jeu, MTU)…",
        );
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-net-analyze".to_string())
        .spawn(move || {
            let report = network::run_full_network_analysis();
            let status_line = format!(
                "Score {}/100 ({}) • {} • MTU : {}",
                report.quality_score,
                report.quality_label_fr,
                report.links.recommendation_fr,
                report
                    .discovered_mtu
                    .map(|m| format!("{m} o"))
                    .unwrap_or_else(|| "n/a".to_string())
            );
            let score = report.quality_score;
            {
                let mut s = shared.lock().unwrap();
                s.net_busy = false;
                s.net_status = status_line.clone();
                if let Some(cf) = report
                    .dns_results
                    .iter()
                    .find(|d| d.target == "1.1.1.1" && d.received > 0)
                {
                    s.metrics.net.ping_ms = Some(cf.avg_ms);
                } else if let Some(ref st) = report.links.eth_stats {
                    if st.received > 0 {
                        s.metrics.net.ping_ms = Some(st.avg_ms);
                    }
                } else if let Some(ref st) = report.links.wifi_stats {
                    if st.received > 0 {
                        s.metrics.net.ping_ms = Some(st.avg_ms);
                    }
                }
                s.push_log(format!("[RÉSEAU] {status_line}"));
                s.net_analysis = Some(Arc::new(report));
                notify_user(
                    &mut s,
                    if score >= 60 {
                        NoticeTone::Success
                    } else {
                        NoticeTone::Warning
                    },
                    "DFWOptimizer — Réseau analysé",
                    status_line,
                );
            }
            notify();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.net_busy = false;
            s.net_status = format!("Erreur interne : analyse réseau impossible ({err}).");
            s.push_log(format!("[ERREUR] Analyse réseau : {err}"));
            notify_user(
                s,
                NoticeTone::Error,
                "DFWOptimizer — Réseau",
                format!("Échec de l'analyse réseau : {err}"),
            );
        });
    }
}

fn spawn_network_apply(
    cfg: Config,
    state_path: std::path::PathBuf,
    runtime: Arc<Mutex<NetworkRuntime>>,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
    always_notify: bool,
) {
    let send_notif = always_notify || cfg.memory_cleaner.show_notifications;
    {
        let mut s = shared.lock().unwrap();
        if s.net_busy {
            return;
        }
        s.net_busy = true;
        s.net_status = "Application des optimisations réseau...".to_string();
        if always_notify {
            notify_user(
                &mut s,
                NoticeTone::Info,
                "DFWOptimizer — Réseau",
                "Application des optimisations réseau en cours…",
            );
        }
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-net-apply".to_string())
        .spawn(move || {
            if !win_utils::is_elevated() {
                let mut s = shared.lock().unwrap();
                s.net_busy = false;
                s.net_status = "Droits administrateur requis pour optimiser le réseau.".to_string();
                s.push_log("[RÉSEAU] Échec : droits administrateur requis.");
                if send_notif {
                    notify_user(
                        &mut s,
                        NoticeTone::Error,
                        "DFWOptimizer — Réseau",
                        "Droits administrateur requis pour optimiser le réseau.",
                    );
                }
                drop(s);
                notify();
                return;
            }
            let log_shared = Arc::clone(&shared);
            let log_notify = Arc::clone(&notify);
            let sp = state_path.clone();
            let persist = move |rb: &network::NetworkRollbackState| {
                let _ = network::persist_network_rollback_in_state(&sp, rb, "manuel (GUI réseau)");
            };
            match network::apply_network_optimization(
                &cfg.network,
                &cfg.watch_processes,
                move |msg| {
                    {
                        let mut s = log_shared.lock().unwrap();
                        s.push_log(msg);
                    }
                    log_notify();
                },
                Some(&persist),
            ) {
                Ok(outcome) => {
                    let is_active = !outcome.rollback.is_empty()
                        || outcome.sniffer.is_some()
                        || outcome.relay.is_some();
                    if let Ok(mut rt) = runtime.lock() {
                        rt.install(outcome.sniffer, outcome.relay);
                    }
                    let mut s = shared.lock().unwrap();
                    s.net_busy = false;
                    s.net_active = is_active;
                    s.net_status = if is_active {
                        "Optimisations réseau actives (rollback enregistré dans state.json).".to_string()
                    } else {
                        "Aucune modification réseau n'a été appliquée.".to_string()
                    };
                    for note in outcome.notes {
                        s.push_log(note);
                    }
                    if send_notif {
                        if is_active {
                            notify_user(
                                &mut s,
                                NoticeTone::Success,
                                "DFWOptimizer — Réseau optimisé",
                                "Optimisations réseau actives (rollback enregistré).",
                            );
                        } else {
                            notify_user(
                                &mut s,
                                NoticeTone::Info,
                                "DFWOptimizer — Réseau",
                                "Aucune modification réseau n'a été appliquée.",
                            );
                        }
                    }
                }
                Err(err) => {
                    let mut s = shared.lock().unwrap();
                    s.net_busy = false;
                    s.net_status = format!("Erreur réseau : {err}");
                    s.push_log(format!("[RÉSEAU ERR] {err}"));
                    if send_notif {
                        notify_user(
                            &mut s,
                            NoticeTone::Error,
                            "DFWOptimizer — Réseau",
                            format!("Échec : {err}"),
                        );
                    }
                }
            }
            notify();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.net_busy = false;
            s.net_status = format!("Erreur interne : application réseau impossible ({err}).");
            s.push_log(format!("[ERREUR] Réseau : {err}"));
            if always_notify {
                notify_user(
                    s,
                    NoticeTone::Error,
                    "DFWOptimizer — Réseau",
                    format!("Échec de l'application réseau : {err}"),
                );
            }
        });
    }
}

/// Retourne `true` uniquement si la fenêtre principale existe, est visible,
/// non minimisée et actuellement au premier plan OS.
pub fn is_window_open_and_foreground(hwnd: u64, focused_hint: bool) -> bool {
    if hwnd == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            GetForegroundWindow, IsIconic, IsWindow, IsWindowVisible,
        };
        let _ = focused_hint;
        let h = hwnd as HWND;
        unsafe {
            IsWindow(h) != 0
                && IsWindowVisible(h) != 0
                && IsIconic(h) == 0
                && GetForegroundWindow() == h
        }
    }
    #[cfg(not(windows))]
    {
        focused_hint
    }
}

fn worker_loop(
    opts: GuiOptions,
    initial_load: Result<(Config, ValidationReport), String>,
    rx: Receiver<WorkerCommand>,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    let stats_path = opts.state_path.with_file_name("lifetime_stats.json");
    let history_path = opts.state_path.with_file_name("session_history.json");
    {
        let loaded = state::load_lifetime(&stats_path);
        let history = state::load_session_history(&history_path);
        if let Ok(mut s) = shared.lock() {
            s.lifetime_stats = loaded;
            s.session_history = Arc::new(history);
        }
    }
    let disk_cache = Arc::new(Mutex::new(DiskRuntimeCache::default()));
    let disk_cancel = Arc::new(AtomicBool::new(false));
    let update_busy = Arc::new(AtomicBool::new(false));
    let update_cancel = Arc::new(AtomicBool::new(false));
    let startup_at = Instant::now();
    let auto_update_delay = if opts.start_minimized {
        Duration::from_secs(30)
    } else {
        Duration::from_secs(4)
    };
    let mut auto_update_checked = false;
    let mut startup_os_synced = false;
    let net_runtime = Arc::new(Mutex::new(NetworkRuntime::default()));
    let mut live_sampler = metrics::LiveMetricsSampler::new();
    let mut ui_hwnd: u64 = 0;
    let mut ui_focused_hint: bool = !opts.start_minimized;
    let mut ui_needs_apps: bool = false;
    let mut ui_needs_services: bool = false;
    let mut was_foreground = false;
    let mut last_live_tick = Instant::now();
    let mut last_analyzer_tick = Instant::now();
    let mut last_services_tick = Instant::now();
    let mut last_bg_poll = Instant::now();
    let mut last_fg_detection_poll: Option<Instant> = None;
    let mut last_observed_game: Option<String> = None;
    let mut analyzer = ProcessAnalyzer::new_lazy();
    let mut active_config = match initial_load {
        Ok((mut cfg, report)) => {
            if cfg.sanitize_detected_games()
                | cfg.sanitize_system_vs_app_separation()
                | cfg.sanitize_self_protection()
            {
                let _ = cfg.save_to_path(&opts.config_path);
            }
            let warnings = warnings_from_report(&report);
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.config = Arc::new(cfg.clone());
                s.config_rev = s.config_rev.wrapping_add(1);
                s.blocked_warnings = Arc::new(warnings.clone());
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
                "[AVERTISSEMENT] Mode non-administrateur : nettoyeur RAM, services et plan d'alimentation ignorés.",
            );
        });
    }

    // Récupération d'un state.json orphelin éventuel au démarrage
    if opts.state_path.exists() {
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.push_log("state.json orphelin détecté : restauration automatique...");
        });
        run_restore(
            &opts.state_path,
            &history_path,
            None,
            &active_config,
            &mut live_sampler,
            &shared,
            notify.as_ref(),
            "Récupération",
            false,
        );
    } else if opts.start_minimized {
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.push_log("Démarrage en zone de notification (télémétrie en pause).");
        });
        win_utils::trim_current_process_working_set();
    } else {
        let initial_metrics = live_sampler.sample_live();
        last_live_tick = Instant::now();
        update_and_notify(&shared, notify.as_ref(), |s| {
            s.metrics = initial_metrics;
            s.push_log("Surveillance passive et analyseur temps réel prêts.");
        });
    }

    let mut watching = true;
    let mut manual_active = false;
    let mut auto_session_active = false;
    let mut active_session_meta: Option<ActiveSessionMeta> = None;
    let mut debounce = DebounceMachine::new(
        active_config.start_delay_secs,
        active_config.stop_grace_secs,
    );
    let mut last_auto_clean_interval = Instant::now();
    let mut last_interval_setting = active_config.memory_cleaner.auto_clean_interval_mins;
    let mut last_auto_clean_low_ram: Option<Instant> = None;
    let mut last_in_game_standby_clean: Option<Instant> = None;
    let mut last_cleaned_game_key: Option<String> = None;

    loop {
        let is_fg = is_window_open_and_foreground(ui_hwnd, ui_focused_hint);
        if !is_fg && was_foreground {
            was_foreground = false;
            live_sampler.reset_baselines();
        }
        let bg_interval = Duration::from_secs(active_config.poll_interval_secs.max(1));
        let wait = if is_fg {
            Duration::from_secs(1)
                .saturating_sub(last_live_tick.elapsed())
                .max(Duration::from_millis(50))
        } else {
            bg_interval
                .saturating_sub(last_bg_poll.elapsed())
                .max(Duration::from_millis(100))
        };
        match rx.recv_timeout(wait) {
            Ok(cmd) => match cmd {
                WorkerCommand::UpdateUiFocus { hwnd, foreground } => {
                    ui_hwnd = hwnd;
                    ui_focused_hint = foreground;
                    let now_fg = is_window_open_and_foreground(ui_hwnd, ui_focused_hint);
                    if now_fg && !was_foreground {
                        was_foreground = true;
                        let live_metrics = live_sampler.sample_live();
                        last_live_tick = Instant::now();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.metrics = live_metrics;
                        });
                        if ui_needs_apps || ui_needs_services {
                            let need_services = ui_needs_services && {
                                let s = shared.lock().unwrap();
                                s.live_services.is_empty()
                            };
                            let live_apps = if ui_needs_apps {
                                last_analyzer_tick = Instant::now();
                                Some(analyzer.sample(&active_config))
                            } else {
                                None
                            };
                            let live_svcs = if need_services {
                                last_services_tick = Instant::now();
                                Some(Arc::new(optimizer::enumerate_windows_services()))
                            } else {
                                None
                            };
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                if let Some(apps) = live_apps {
                                    s.analyzed_apps = Arc::new(apps);
                                    s.apps_rev = s.apps_rev.wrapping_add(1);
                                }
                                if let Some(svcs) = live_svcs {
                                    s.live_services = svcs;
                                    s.services_rev = s.services_rev.wrapping_add(1);
                                }
                            });
                        }
                    } else if !now_fg && was_foreground {
                        was_foreground = false;
                        live_sampler.reset_baselines();
                    }
                }
                WorkerCommand::SetActiveView {
                    needs_apps,
                    needs_services,
                } => {
                    ui_needs_apps = needs_apps;
                    ui_needs_services = needs_services;
                    let now_fg = is_window_open_and_foreground(ui_hwnd, ui_focused_hint);
                    if now_fg {
                        let (apps_empty, svcs_empty) = {
                            let s = shared.lock().unwrap();
                            (s.analyzed_apps.is_empty(), s.live_services.is_empty())
                        };
                        let do_apps = needs_apps
                            && (apps_empty || last_analyzer_tick.elapsed() >= Duration::from_secs(2));
                        let do_svcs = needs_services
                            && (svcs_empty || last_services_tick.elapsed() >= Duration::from_secs(5));
                        if do_apps || do_svcs {
                            let live_apps = if do_apps {
                                last_analyzer_tick = Instant::now();
                                Some(analyzer.sample(&active_config))
                            } else {
                                None
                            };
                            let live_svcs = if do_svcs {
                                last_services_tick = Instant::now();
                                Some(Arc::new(optimizer::enumerate_windows_services()))
                            } else {
                                None
                            };
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                if let Some(apps) = live_apps {
                                    s.analyzed_apps = Arc::new(apps);
                                    s.apps_rev = s.apps_rev.wrapping_add(1);
                                }
                                if let Some(svcs) = live_svcs {
                                    s.live_services = svcs;
                                    s.services_rev = s.services_rev.wrapping_add(1);
                                }
                            });
                        }
                    }
                }
                WorkerCommand::PollDetectionNow => {
                    if !watching || manual_active {
                        continue;
                    }
                    let rate_ok = last_fg_detection_poll
                        .map(|t| t.elapsed() >= Duration::from_millis(300))
                        .unwrap_or(true);
                    if !rate_ok {
                        continue;
                    }
                    last_fg_detection_poll = Some(Instant::now());
                    let detection = detect::detect_game_with_options(
                        &active_config.watch_processes,
                        active_config.detect_known_games,
                        active_config.detect_fullscreen_d3d,
                    );
                    let current_session_key = if detection.is_detected() {
                        Some(detection.session_key())
                    } else {
                        None
                    };
                    let detected_label = if detection.is_detected() {
                        detection.describe()
                    } else {
                        "Aucun jeu détecté".to_string()
                    };
                    let detected_process = detection
                        .matched_process
                        .clone()
                        .or_else(|| detection.fullscreen_game.clone());
                    let signal = if detection.is_detected() {
                        Some(detection)
                    } else {
                        None
                    };
                    match debounce.update(signal, Instant::now()) {
                        DebounceAction::None => {
                            if debounce.is_active() {
                                if let Some(ref key) = current_session_key {
                                    if last_cleaned_game_key.as_deref() != Some(key.as_str()) {
                                        last_cleaned_game_key = Some(key.clone());
                                        if win_utils::is_elevated()
                                            && active_config.memory_cleaner.clean_on_game_start
                                            && active_config.memory_cleaner.areas.any_enabled()
                                        {
                                            run_memory_clean(
                                                &active_config,
                                                true,
                                                &format!("lancement jeu : {detected_label}"),
                                                false,
                                                &stats_path,
                                                &mut live_sampler,
                                                &shared,
                                                notify.as_ref(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        DebounceAction::Activate(sig) => {
                            let reason = sig.describe();
                            last_cleaned_game_key = Some(sig.session_key());
                            if active_config.auto_optimize_on_game_start {
                                active_session_meta = Some(run_game_mode(
                                    &active_config,
                                    &opts.state_path,
                                    &stats_path,
                                    &net_runtime,
                                    &reason,
                                    true,
                                    &mut live_sampler,
                                    &shared,
                                    &notify,
                                ));
                                auto_session_active = true;
                            } else {
                                auto_session_active = false;
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.push_log(format!(
                                        "Jeu détecté ({reason}) : mode jeu automatique désactivé dans Paramètres."
                                    ));
                                });
                            }
                        }
                        DebounceAction::Deactivate(sig) => {
                            last_cleaned_game_key = None;
                            if auto_session_active {
                                auto_session_active = false;
                                if let Ok(mut rt) = net_runtime.lock() {
                                    rt.stop_all();
                                }
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.net_active = false;
                                    s.push_log(format!(
                                        "Jeu fermé ({}) : restauration automatique...",
                                        sig.describe()
                                    ));
                                });
                                run_restore(
                                    &opts.state_path,
                                    &history_path,
                                    active_session_meta.take(),
                                    &active_config,
                                    &mut live_sampler,
                                    &shared,
                                    notify.as_ref(),
                                    "Fin de session",
                                    false,
                                );
                            }
                        }
                    }
                    let next_debounce = debounce.state_label();
                    let mut changed = false;
                    {
                        let mut s = shared.lock().unwrap();
                        if s.detected_game != detected_label {
                            s.detected_game = detected_label;
                            changed = true;
                        }
                        if s.detected_game_process != detected_process {
                            s.detected_game_process = detected_process;
                            changed = true;
                        }
                        if s.debounce_state != next_debounce {
                            s.debounce_state = next_debounce;
                            changed = true;
                        }
                    }
                    if changed {
                        notify();
                    }
                }
                WorkerCommand::Shutdown => {
                    disk_cancel.store(true, Ordering::SeqCst);
                    update_cancel.store(true, Ordering::SeqCst);
                    if let Ok(mut rt) = net_runtime.lock() {
                        rt.stop_all();
                    }
                    let has_unacknowledged_partial = !shared
                        .lock()
                        .unwrap()
                        .pending_restore_failures
                        .is_empty();
                    if manual_active
                        || auto_session_active
                        || debounce.is_active()
                        || (opts.state_path.exists() && !has_unacknowledged_partial)
                    {
                        run_restore(
                            &opts.state_path,
                            &history_path,
                            active_session_meta.take(),
                            &active_config,
                            &mut live_sampler,
                            &shared,
                            notify.as_ref(),
                            "Fermeture",
                            false,
                        );
                    }
                    break;
                }
                WorkerCommand::AnalyzeNetworkNow => {
                    spawn_network_analyze(Arc::clone(&shared), Arc::clone(&notify));
                }
                WorkerCommand::ApplyNetworkNow => {
                    spawn_network_apply(
                        active_config.clone(),
                        opts.state_path.clone(),
                        Arc::clone(&net_runtime),
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                        true,
                    );
                }
                WorkerCommand::RestoreNetworkNow => {
                    let notes = if let Ok(mut rt) = net_runtime.lock() {
                        optimizer::restore_network_with_runtime(&mut rt, &opts.state_path)
                    } else {
                        Err("Verrou réseau indisponible.".to_string())
                    };
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        match notes {
                            Ok(list) => {
                                s.net_active = false;
                                s.net_status = "Configuration réseau restaurée.".to_string();
                                let count = list.len();
                                for n in list {
                                    s.push_log(format!("[RÉSEAU] {n}"));
                                }
                                notify_user(
                                    s,
                                    NoticeTone::Success,
                                    "DFWOptimizer — Réseau restauré",
                                    if count == 0 {
                                        "Configuration réseau restaurée.".to_string()
                                    } else {
                                        format!("Configuration réseau restaurée ({count} réglage(s)).")
                                    },
                                );
                            }
                            Err(e) => {
                                s.net_status = format!("Erreur restauration réseau : {e}");
                                s.push_log(format!("[RÉSEAU ERR] {e}"));
                                notify_user(
                                    s,
                                    NoticeTone::Error,
                                    "DFWOptimizer — Réseau",
                                    format!("Échec de la restauration : {e}"),
                                );
                            }
                        }
                    });
                }
                WorkerCommand::LoadDiskEntries => {
                    spawn_disk_load(
                        active_config.clone(),
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                        Arc::clone(&disk_cache),
                    );
                }
                WorkerCommand::ScanDiskNow => {
                    spawn_disk_scan(
                        active_config.clone(),
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                        Arc::clone(&disk_cache),
                        Arc::clone(&disk_cancel),
                    );
                }
                WorkerCommand::CleanDiskNow => {
                    spawn_disk_clean(
                        active_config.clone(),
                        &stats_path,
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                        Arc::clone(&disk_cache),
                        Arc::clone(&disk_cancel),
                    );
                }
                WorkerCommand::CancelDiskOp => {
                    disk_cancel.store(true, Ordering::SeqCst);
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.disk_status = "Annulation en cours...".to_string();
                    });
                }
                WorkerCommand::ToggleDiskEntry(name) => {
                    let toggle_res = {
                        let c = disk_cache.lock().unwrap();
                        c.entries
                            .iter()
                            .position(|e| e.name.eq_ignore_ascii_case(&name))
                            .map(|idx| {
                                let entry_name = c.entries[idx].name.clone();
                                let next_sel = active_config.disk_cleaner.toggle_entry(&c.entries[idx]);
                                let active_preset = active_config.disk_cleaner.active_preset(&c.entries);
                                (idx, entry_name, next_sel, active_preset)
                            })
                    };
                    if let Some((idx, entry_name, next_sel, active_preset)) = toggle_res {
                        let _ = active_config.save_to_path(&opts.config_path);
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.config = Arc::new(active_config.clone());
                            s.config_rev = s.config_rev.wrapping_add(1);
                            let entries_mut = Arc::make_mut(&mut s.disk_entries);
                            if let Some(view) = entries_mut.get_mut(idx) {
                                if view.selected != next_sel {
                                    view.selected = next_sel;
                                    if next_sel {
                                        s.disk_reclaimable_bytes =
                                            s.disk_reclaimable_bytes.saturating_add(view.bytes);
                                    } else {
                                        s.disk_reclaimable_bytes =
                                            s.disk_reclaimable_bytes.saturating_sub(view.bytes);
                                    }
                                }
                            }
                            s.disk_version = s.disk_version.wrapping_add(1);
                            s.disk_active_preset = active_preset;
                            s.push_log(format!(
                                "[DISQUE] '{}' : {}",
                                entry_name,
                                if next_sel { "sélectionné" } else { "désélectionné" }
                            ));
                        });
                    }
                }
                WorkerCommand::ApplyDiskPreset(preset) => {
                    let entries = {
                        let c = disk_cache.lock().unwrap();
                        c.entries.clone()
                    };
                    if entries.is_empty() {
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.push_log("[DISQUE] Base non chargée : ouvrez l'onglet Disque d'abord.");
                        });
                    } else {
                        active_config.disk_cleaner.apply_preset(&entries, preset);
                        let _ = active_config.save_to_path(&opts.config_path);
                        let (views, total, active_preset) = {
                            let c = disk_cache.lock().unwrap();
                            build_disk_views(&c, &active_config)
                        };
                        let selected = views.iter().filter(|v| v.selected).count();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.config = Arc::new(active_config.clone());
                            s.config_rev = s.config_rev.wrapping_add(1);
                            s.disk_entries = Arc::new(views);
                            s.disk_version = s.disk_version.wrapping_add(1);
                            s.disk_active_preset = active_preset;
                            s.disk_reclaimable_bytes = total;
                            s.push_log(format!(
                                "[DISQUE] Préréglage « {} » appliqué ({selected}/{} règles cochées).",
                                preset.label_fr(),
                                s.disk_entries.len()
                            ));
                        });
                    }
                }
                WorkerCommand::DeselectAllDiskEntries => {
                    let entries = {
                        let c = disk_cache.lock().unwrap();
                        c.entries.clone()
                    };
                    for e in &entries {
                        active_config.disk_cleaner.set_entry_selected(e, false);
                    }
                    let _ = active_config.save_to_path(&opts.config_path);
                    let (views, total, active_preset) = {
                        let c = disk_cache.lock().unwrap();
                        build_disk_views(&c, &active_config)
                    };
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.config = Arc::new(active_config.clone());
                        s.config_rev = s.config_rev.wrapping_add(1);
                        s.disk_entries = Arc::new(views);
                        s.disk_version = s.disk_version.wrapping_add(1);
                        s.disk_active_preset = active_preset;
                        s.disk_reclaimable_bytes = total;
                        s.push_log("[DISQUE] Toutes les règles disque décochées.");
                    });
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
                    active_session_meta = Some(run_game_mode(
                        &active_config,
                        &opts.state_path,
                        &stats_path,
                        &net_runtime,
                        "mode jeu manuel (GUI)",
                        false,
                        &mut live_sampler,
                        &shared,
                        &notify,
                    ));
                    manual_active = true;
                    auto_session_active = false;
                    if ui_hwnd != 0 {
                        let refreshed = analyzer.sample(&active_config);
                        let refreshed_svcs = Arc::new(optimizer::enumerate_windows_services());
                        last_services_tick = Instant::now();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.analyzed_apps = Arc::new(refreshed);
                            s.apps_rev = s.apps_rev.wrapping_add(1);
                            s.live_services = refreshed_svcs;
                            s.services_rev = s.services_rev.wrapping_add(1);
                        });
                    }
                }
                WorkerCommand::OptimizeAll => {
                    // Optimisation SANS fermer d'app : RAM, VRAM, CPU (services + alim.),
                    // réseau, puis nettoyage disque en arrière-plan.
                    run_optimize_system(
                        &active_config,
                        &opts.state_path,
                        &stats_path,
                        &net_runtime,
                        &mut live_sampler,
                        &shared,
                        &notify,
                    );
                    spawn_disk_clean(
                        active_config.clone(),
                        &stats_path,
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                        Arc::clone(&disk_cache),
                        Arc::clone(&disk_cancel),
                    );
                    if ui_hwnd != 0 {
                        let refreshed = analyzer.sample(&active_config);
                        let refreshed_svcs = Arc::new(optimizer::enumerate_windows_services());
                        last_services_tick = Instant::now();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.analyzed_apps = Arc::new(refreshed);
                            s.apps_rev = s.apps_rev.wrapping_add(1);
                            s.live_services = refreshed_svcs;
                            s.services_rev = s.services_rev.wrapping_add(1);
                        });
                    }
                }
                WorkerCommand::RestoreNow => {
                    if let Ok(mut rt) = net_runtime.lock() {
                        rt.stop_all();
                    }
                    run_restore(
                        &opts.state_path,
                        &history_path,
                        active_session_meta.take(),
                        &active_config,
                        &mut live_sampler,
                        &shared,
                        notify.as_ref(),
                        "Restauration",
                        true,
                    );
                    manual_active = false;
                    auto_session_active = false;
                    debounce = DebounceMachine::new(
                        active_config.start_delay_secs,
                        active_config.stop_grace_secs,
                    );
                    if ui_hwnd != 0 {
                        let refreshed = analyzer.sample(&active_config);
                        let refreshed_svcs = Arc::new(optimizer::enumerate_windows_services());
                        last_services_tick = Instant::now();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.net_active = false;
                            s.analyzed_apps = Arc::new(refreshed);
                            s.apps_rev = s.apps_rev.wrapping_add(1);
                            s.live_services = refreshed_svcs;
                            s.services_rev = s.services_rev.wrapping_add(1);
                            s.debounce_state = if watching {
                                debounce.state_label()
                            } else {
                                "paused"
                            };
                        });
                    } else {
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.net_active = false;
                            s.debounce_state = if watching {
                                debounce.state_label()
                            } else {
                                "paused"
                            };
                        });
                    }
                }
                WorkerCommand::DismissPendingRestore => {
                    if !manual_active && !auto_session_active {
                        let _ = state::remove_if_exists(&opts.state_path);
                    }
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.pending_restore_failures.clear();
                        s.push_log("Avertissement de restauration partielle ignoré.");
                    });
                }
                WorkerCommand::RunDryRun => {
                    let sim = optimizer::simulate_dry_run(&active_config, false);
                    let text = sim.format_report();
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        for line in text.lines() {
                            s.push_log(line);
                        }
                        notify_user(
                            s,
                            NoticeTone::Info,
                            "DFWOptimizer — Simulation",
                            "Simulation terminée : rapport détaillé dans le journal.",
                        );
                    });
                }
                WorkerCommand::CleanMemoryNow(reason) => {
                    run_memory_clean(
                        &active_config,
                        manual_active || debounce.is_active(),
                        &reason,
                        true,
                        &stats_path,
                        &mut live_sampler,
                        &shared,
                        notify.as_ref(),
                    );
                }
                WorkerCommand::CheckForUpdates { manual } => {
                    spawn_update_check(
                        manual,
                        Arc::clone(&update_busy),
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                    );
                }
                WorkerCommand::InstallUpdateAndRestart => {
                    let release = {
                        let s = shared.lock().unwrap();
                        match &s.update_status {
                            UpdateStatus::Available(r) => Some(r.clone()),
                            _ => None,
                        }
                    };
                    if let Some(rel) = release {
                        spawn_update_install(
                            rel,
                            opts.config_path.clone(),
                            ui_hwnd == 0,
                            Arc::clone(&update_busy),
                            Arc::clone(&update_cancel),
                            Arc::clone(&shared),
                            Arc::clone(&notify),
                        );
                    }
                }
                WorkerCommand::CancelUpdateDownload => {
                    update_cancel.store(true, Ordering::SeqCst);
                }
                WorkerCommand::TestRelaunch(name) => {
                    let diag = optimizer::diagnose_relaunch(&name, &active_config);
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.push_log(format!("[TEST RELANCE] {} — {}", diag.app_name, diag.summary_fr));
                        notify_user(
                            s,
                            if diag.ok {
                                NoticeTone::Success
                            } else {
                                NoticeTone::Warning
                            },
                            format!("Test relance — {}", diag.app_name),
                            diag.summary_fr,
                        );
                    });
                }
                WorkerCommand::ScanInstalledGames => {
                    spawn_installed_games_scan(Arc::clone(&shared), Arc::clone(&notify));
                }
                WorkerCommand::RunGamerDiagnostics => {
                    spawn_gamer_diagnostics(
                        active_config.language,
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                    );
                }
                WorkerCommand::ApplyGamerCheckFix(id) => {
                    spawn_gamer_fix(
                        id,
                        active_config.language,
                        Arc::clone(&shared),
                        Arc::clone(&notify),
                    );
                }
                WorkerCommand::PreviewAutoConfigure => {
                    let apps = analyzer.sample(&active_config);
                    let svcs = optimizer::enumerate_windows_services();
                    let plan = crate::auto_config::build_plan(&active_config, &apps, &svcs);
                    let svcs_arc = Arc::new(svcs);
                    last_services_tick = Instant::now();
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.analyzed_apps = Arc::new(apps);
                        s.apps_rev = s.apps_rev.wrapping_add(1);
                        s.live_services = svcs_arc;
                        s.services_rev = s.services_rev.wrapping_add(1);
                        s.auto_config_plan = Some(Arc::new(plan));
                    });
                }
                WorkerCommand::ApplyAutoConfigure(req) => {
                    let summary = crate::auto_config::apply_plan(&mut active_config, &req);
                    match active_config.save_to_path(&opts.config_path) {
                        Ok(()) => {
                            let warnings = active_config
                                .validate()
                                .map(|r| warnings_from_report(&r))
                                .unwrap_or_default();
                            let apps = analyzer.sample(&active_config);
                            let svcs = optimizer::enumerate_windows_services();
                            let plan = crate::auto_config::build_plan(&active_config, &apps, &svcs);
                            let svcs_arc = Arc::new(svcs);
                            last_services_tick = Instant::now();
                            let is_en = active_config.language == Lang::En;
                            let msg = if is_en {
                                format!(
                                    "{} added, {} re-enabled, {} service(s) armed, {} companion(s) preserved.",
                                    summary.apps_added,
                                    summary.apps_reenabled,
                                    summary.services_enabled,
                                    summary.companions_preserved
                                )
                            } else {
                                format!(
                                    "{} ajoutée(s), {} réactivée(s), {} service(s) armé(s), {} compagnon(s) protégé(s).",
                                    summary.apps_added,
                                    summary.apps_reenabled,
                                    summary.services_enabled,
                                    summary.companions_preserved
                                )
                            };
                            let title = tr(
                                active_config.language,
                                "Opti — Configuration automatique appliquée",
                                "Opti — Auto configuration applied",
                            )
                            .to_string();
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.config = Arc::new(active_config.clone());
                                s.config_rev = s.config_rev.wrapping_add(1);
                                s.blocked_warnings = Arc::new(warnings);
                                s.analyzed_apps = Arc::new(apps);
                                s.apps_rev = s.apps_rev.wrapping_add(1);
                                s.live_services = svcs_arc;
                                s.services_rev = s.services_rev.wrapping_add(1);
                                s.auto_config_plan = Some(Arc::new(plan));
                                s.last_auto_config_summary = Some(summary);
                                s.push_log(format!("[OPTI] {msg}"));
                                notify_user(s, NoticeTone::Success, title, msg);
                            });
                        }
                        Err(err) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[ERREUR] Sauvegarde auto-config : {err}"));
                                notify_user(
                                    s,
                                    NoticeTone::Error,
                                    "Opti — Erreur",
                                    format!("Sauvegarde impossible : {err}"),
                                );
                            });
                        }
                    }
                }
                WorkerCommand::ApplyOptiPreset(preset) => {
                    let apps = analyzer.sample(&active_config);
                    let svcs = optimizer::enumerate_windows_services();
                    let plan = crate::auto_config::build_plan(&active_config, &apps, &svcs);
                    let req = crate::auto_config::request_for_preset(preset, &plan);
                    let summary = crate::auto_config::apply_plan(&mut active_config, &req);
                    if preset == crate::auto_config::OptiPreset::Competitive {
                        active_config.network.optimize_on_game_start = true;
                        active_config.minimize_to_tray_on_game_mode = true;
                    }
                    match active_config.save_to_path(&opts.config_path) {
                        Ok(()) => {
                            let warnings = active_config
                                .validate()
                                .map(|r| warnings_from_report(&r))
                                .unwrap_or_default();
                            let refreshed_apps = analyzer.sample(&active_config);
                            let refreshed_plan =
                                crate::auto_config::build_plan(&active_config, &refreshed_apps, &svcs);
                            let svcs_arc = Arc::new(svcs);
                            last_services_tick = Instant::now();
                            let is_en = active_config.language == Lang::En;
                            let preset_name = match preset {
                                crate::auto_config::OptiPreset::Soft => {
                                    if is_en { "Soft" } else { "Doux" }
                                }
                                crate::auto_config::OptiPreset::Balanced => {
                                    if is_en { "Balanced" } else { "Équilibré" }
                                }
                                crate::auto_config::OptiPreset::Competitive => {
                                    if is_en { "Competitive" } else { "Compétitif" }
                                }
                            };
                            let title = tr(
                                active_config.language,
                                "Opti — Profil appliqué",
                                "Opti — Profile applied",
                            )
                            .to_string();
                            let msg = if is_en {
                                format!(
                                    "{preset_name}: {} added, {} re-enabled, {} service(s) armed, companions preserved.",
                                    summary.apps_added,
                                    summary.apps_reenabled,
                                    summary.services_enabled,
                                )
                            } else {
                                format!(
                                    "{preset_name} : {} ajoutée(s), {} réactivée(s), {} service(s) armé(s), compagnons protégés.",
                                    summary.apps_added,
                                    summary.apps_reenabled,
                                    summary.services_enabled,
                                )
                            };
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.config = Arc::new(active_config.clone());
                                s.config_rev = s.config_rev.wrapping_add(1);
                                s.blocked_warnings = Arc::new(warnings);
                                s.analyzed_apps = Arc::new(refreshed_apps);
                                s.apps_rev = s.apps_rev.wrapping_add(1);
                                s.live_services = svcs_arc;
                                s.services_rev = s.services_rev.wrapping_add(1);
                                s.auto_config_plan = Some(Arc::new(refreshed_plan));
                                s.last_auto_config_summary = Some(summary);
                                s.push_log(format!("[OPTI] {msg}"));
                                notify_user(s, NoticeTone::Success, title, msg);
                            });
                        }
                        Err(err) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[ERREUR] Sauvegarde profil Opti : {err}"));
                                notify_user(
                                    s,
                                    NoticeTone::Error,
                                    "Opti — Erreur",
                                    format!("Sauvegarde impossible : {err}"),
                                );
                            });
                        }
                    }
                }
                WorkerCommand::ArmRecommendedServices => {
                    let svcs = optimizer::enumerate_windows_services();
                    let plan = crate::auto_config::build_plan(&active_config, &[], &svcs);
                    let mut armed_count = 0usize;
                    for svc in &plan.services {
                        if !svc.recommended || safety::is_service_denied(&svc.name) {
                            continue;
                        }
                        let norm = safety::normalize_service_name(&svc.name);
                        if let Some(existing) = active_config
                            .stop_services
                            .iter_mut()
                            .find(|s| safety::normalize_service_name(&s.name) == norm)
                        {
                            if !existing.enabled {
                                existing.enabled = true;
                                armed_count += 1;
                            }
                        } else {
                            active_config.stop_services.push(config::ServiceRule {
                                name: svc.name.clone(),
                                enabled: true,
                                note: format!("Auto-config (Opti) : {}", svc.reason_fr),
                            });
                            armed_count += 1;
                        }
                    }
                    match active_config.save_to_path(&opts.config_path) {
                        Ok(()) => {
                            let svcs_arc = Arc::new(svcs);
                            last_services_tick = Instant::now();
                            let is_en = active_config.language == Lang::En;
                            let title = tr(
                                active_config.language,
                                "Opti — Services sûrs armés",
                                "Opti — Safe services armed",
                            )
                            .to_string();
                            let msg = if is_en {
                                if armed_count == 0 {
                                    "All recommended safe Windows services are already armed."
                                        .to_string()
                                } else {
                                    format!("{armed_count} safe Windows service(s) armed for gaming.")
                                }
                            } else if armed_count == 0 {
                                "Tous les services Windows sûrs recommandés sont déjà armés."
                                    .to_string()
                            } else {
                                format!("{armed_count} service(s) Windows sûr(s) armé(s) pour le jeu.")
                            };
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.config = Arc::new(active_config.clone());
                                s.config_rev = s.config_rev.wrapping_add(1);
                                s.live_services = svcs_arc;
                                s.services_rev = s.services_rev.wrapping_add(1);
                                s.push_log(format!("[OPTI] {msg}"));
                                notify_user(s, NoticeTone::Success, title, msg);
                            });
                        }
                        Err(err) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[ERREUR] Sauvegarde services Opti : {err}"));
                                notify_user(
                                    s,
                                    NoticeTone::Error,
                                    "Opti — Erreur",
                                    format!("Sauvegarde impossible : {err}"),
                                );
                            });
                        }
                    }
                }
                WorkerCommand::ProtectCompanionsForGame(game) => {
                    let game_trimmed = game.trim().to_string();
                    if game_trimmed.is_empty() || detect::is_game_launcher_or_non_game(&game_trimmed)
                    {
                        let title = tr(
                            active_config.language,
                            "Opti — Compagnons protégés",
                            "Opti — Companions protected",
                        )
                        .to_string();
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            notify_user(
                                s,
                                NoticeTone::Warning,
                                title,
                                tr(
                                    active_config.language,
                                    "Sélectionne d'abord un jeu valide.",
                                    "Please select a valid game first.",
                                ),
                            );
                        });
                    } else {
                        let apps = analyzer.sample(&active_config);
                        let mut candidates: Vec<String> = Vec::new();
                        let mut seen = std::collections::HashSet::new();
                        for app in &apps {
                            if safety::is_in_game_companion_app(&app.name) {
                                let norm = safety::normalize_process_name(&app.name);
                                if seen.insert(norm) {
                                    candidates.push(app.name.clone());
                                }
                            }
                        }
                        if candidates.is_empty() {
                            for fallback in [
                                "Discord.exe",
                                "Spotify.exe",
                                "Blitz.exe",
                                "Overwolf.exe",
                                "Valorant Tracker.exe",
                            ] {
                                candidates.push(fallback.to_string());
                            }
                        }
                        let game_norm = safety::normalize_process_name(&game_trimmed);
                        let entry = match active_config
                            .game_whitelists
                            .iter_mut()
                            .find(|e| safety::normalize_process_name(&e.game) == game_norm)
                        {
                            Some(e) => e,
                            None => {
                                active_config.game_whitelists.push(config::GameWhitelist {
                                    game: game_trimmed.clone(),
                                    processes: Vec::new(),
                                });
                                active_config.game_whitelists.last_mut().unwrap()
                            }
                        };
                        let mut added = 0usize;
                        let mut removed_from_kill = 0usize;
                        for proc_name in candidates {
                            let pnorm = safety::normalize_process_name(&proc_name);
                            if !entry
                                .processes
                                .iter()
                                .any(|p| safety::normalize_process_name(p) == pnorm)
                            {
                                entry.processes.push(proc_name);
                                added += 1;
                            }
                            if let Some(prof) = active_config
                                .game_profiles
                                .iter_mut()
                                .find(|p| safety::normalize_process_name(&p.game) == game_norm)
                            {
                                let before = prof.extra_kill_processes.len();
                                prof.extra_kill_processes
                                    .retain(|p| safety::normalize_process_name(p) != pnorm);
                                removed_from_kill += before - prof.extra_kill_processes.len();
                            }
                        }
                        active_config
                            .game_profiles
                            .retain(|p| !p.is_empty());
                        match active_config.save_to_path(&opts.config_path) {
                            Ok(()) => {
                                let is_en = active_config.language == Lang::En;
                                let title = tr(
                                    active_config.language,
                                    "Opti — Compagnons protégés",
                                    "Opti — Companions protected",
                                )
                                .to_string();
                                let msg = if is_en {
                                    format!(
                                        "{added} companion(s) protected for {game_trimmed} ({removed_from_kill} removed from kill list)."
                                    )
                                } else {
                                    format!(
                                        "{added} compagnon(s) protégé(s) pour {game_trimmed} ({removed_from_kill} retiré(s) des fermetures)."
                                    )
                                };
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.config = Arc::new(active_config.clone());
                                    s.config_rev = s.config_rev.wrapping_add(1);
                                    s.push_log(format!("[OPTI] {msg}"));
                                    notify_user(s, NoticeTone::Success, title, msg);
                                });
                            }
                            Err(err) => {
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.push_log(format!(
                                        "[ERREUR] Sauvegarde compagnons Opti : {err}"
                                    ));
                                    notify_user(
                                        s,
                                        NoticeTone::Error,
                                        "Opti — Erreur",
                                        format!("Sauvegarde impossible : {err}"),
                                    );
                                });
                            }
                        }
                    }
                }
                WorkerCommand::ReleaseUiMemory => {
                    analyzer.release_resources();
                    live_sampler.release_resources();
                    let released_disk = {
                        let s = shared.lock().unwrap();
                        !s.disk_busy
                    };
                    if released_disk {
                        let mut c = disk_cache.lock().unwrap();
                        c.entries.clear();
                        c.entries.shrink_to_fit();
                        c.meta.clear();
                        c.meta.shrink_to_fit();
                        c.scans.clear();
                        c.scans.shrink_to_fit();
                    }
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.analyzed_apps = Arc::new(Vec::new());
                        s.apps_rev = s.apps_rev.wrapping_add(1);
                        s.live_services = Arc::new(Vec::new());
                        s.services_rev = s.services_rev.wrapping_add(1);
                        s.auto_config_plan = None;
                        if released_disk {
                            s.disk_entries = Arc::new(Vec::new());
                            s.disk_loaded = false;
                        }
                    });
                    win_utils::trim_current_process_working_set();
                }
                WorkerCommand::ClearSessionHistory => {
                    let res = state::clear_session_history(&history_path);
                    update_and_notify(&shared, notify.as_ref(), |s| match res {
                        Ok(()) => {
                            s.session_history = Arc::new(Vec::new());
                            s.push_log("[HISTORIQUE] Historique des sessions effacé.");
                            notify_user(
                                s,
                                NoticeTone::Success,
                                "DFWOptimizer — Historique",
                                "Historique des sessions effacé.",
                            );
                        }
                        Err(err) => {
                            s.push_log(format!("[ERREUR] Historique : {err}"));
                            notify_user(
                                s,
                                NoticeTone::Error,
                                "DFWOptimizer — Historique",
                                format!("Échec : {err}"),
                            );
                        }
                    });
                }
                WorkerCommand::ExportConfigToPath(dest) => {
                    match active_config.save_to_path(&dest) {
                        Ok(()) => {
                            let label = dest.display().to_string();
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[CONFIG] Exportée vers {label}"));
                                notify_user(
                                    s,
                                    NoticeTone::Success,
                                    "DFWOptimizer — Export config",
                                    format!("Configuration exportée vers {label}"),
                                );
                            });
                        }
                        Err(err) => {
                            update_and_notify(&shared, notify.as_ref(), |s| {
                                s.push_log(format!("[ERREUR] Export config : {err}"));
                                notify_user(
                                    s,
                                    NoticeTone::Error,
                                    "DFWOptimizer — Export config",
                                    format!("Échec : {err}"),
                                );
                            });
                        }
                    }
                }
                WorkerCommand::ImportConfigFromPath(src) => match Config::load_from_path(&src) {
                    Ok((mut imported, report)) => {
                        imported.sanitize_detected_games();
                        imported.sanitize_system_vs_app_separation();
                        imported.sanitize_self_protection();
                        match imported.save_to_path(&opts.config_path) {
                            Ok(()) => {
                                active_config = imported;
                                debounce = DebounceMachine::new(
                                    active_config.start_delay_secs,
                                    active_config.stop_grace_secs,
                                );
                                let warnings = warnings_from_report(&report);
                                let refreshed = analyzer.sample(&active_config);
                                let label = src.display().to_string();
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.config = Arc::new(active_config.clone());
                                    s.config_rev = s.config_rev.wrapping_add(1);
                                    s.blocked_warnings = Arc::new(warnings.clone());
                                    s.analyzed_apps = Arc::new(refreshed);
                                    s.apps_rev = s.apps_rev.wrapping_add(1);
                                    s.push_log(format!("[CONFIG] Importée depuis {label}"));
                                    for w in warnings {
                                        s.push_log(format!("[SECURITE] {w}"));
                                    }
                                    notify_user(
                                        s,
                                        NoticeTone::Success,
                                        "DFWOptimizer — Import config",
                                        "Configuration importée, validée et appliquée.",
                                    );
                                });
                            }
                            Err(err) => {
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.push_log(format!("[ERREUR] Sauvegarde import : {err}"));
                                    notify_user(
                                        s,
                                        NoticeTone::Error,
                                        "DFWOptimizer — Import config",
                                        format!("Échec de sauvegarde : {err}"),
                                    );
                                });
                            }
                        }
                    }
                    Err(err) => {
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.push_log(format!("[ERREUR] Import config refusé : {err}"));
                            notify_user(
                                s,
                                NoticeTone::Error,
                                "DFWOptimizer — Import invalide",
                                format!("Fichier refusé (config active conservée) : {err}"),
                            );
                        });
                    }
                },
                WorkerCommand::ToggleAutoOptimizeOnGameStart
                | WorkerCommand::ToggleAutoCheckUpdates
                | WorkerCommand::SetLanguage(_)
                | WorkerCommand::SetOnboardingCompleted(_)
                | WorkerCommand::ToggleStartWithWindows
                | WorkerCommand::ToggleMinimizeToTrayOnGameMode
                | WorkerCommand::ToggleProcess(_)
                | WorkerCommand::ToggleForceKill(_)
                | WorkerCommand::ToggleRelaunch(_)
                | WorkerCommand::ToggleAutoRelaunchAll
                | WorkerCommand::SetAllRelaunch(_)
                | WorkerCommand::AddRelaunchExclusion(_)
                | WorkerCommand::RemoveRelaunchExclusion(_)
                | WorkerCommand::RemoveKillProcess(_)
                | WorkerCommand::ToggleKillByName { .. }
                | WorkerCommand::ArmAllStk { .. }
                | WorkerCommand::AddToWhitelist { .. }
                | WorkerCommand::RemoveFromWhitelist { .. }
                | WorkerCommand::AddGameWhitelist { .. }
                | WorkerCommand::RemoveGameWhitelist { .. }
                | WorkerCommand::AddGameKill { .. }
                | WorkerCommand::RemoveGameKill { .. }
                | WorkerCommand::UpsertGameProfile(_)
                | WorkerCommand::RemoveGameProfile(_)
                | WorkerCommand::RemoveDetectedGame(_)
                | WorkerCommand::ToggleService(_)
                | WorkerCommand::ToggleServiceByName { .. }
                | WorkerCommand::TogglePowerPlan
                | WorkerCommand::ToggleMemoryArea(_)
                | WorkerCommand::ToggleCleanOnGameStart
                | WorkerCommand::ToggleCleanWhileGaming
                | WorkerCommand::CycleAutoCleanInterval
                | WorkerCommand::CycleAutoCleanBelowPercent
                | WorkerCommand::SetAutoCleanInterval(_)
                | WorkerCommand::SetAutoCleanBelowPercent(_)
                | WorkerCommand::ToggleMemoryHotkey
                | WorkerCommand::ToggleMemoryNotifications
                | WorkerCommand::ToggleProtectGamesInCleaner
                | WorkerCommand::AddMemoryExclusion(_)
                | WorkerCommand::RemoveMemoryExclusion(_)
                | WorkerCommand::SetNetworkRoutingMode(_)
                | WorkerCommand::SetNetworkDnsPreset(_)
                | WorkerCommand::ToggleNetworkOnGameStart
                | WorkerCommand::ToggleNetworkNagle
                | WorkerCommand::ToggleNetworkThrottling
                | WorkerCommand::ToggleNetworkQos
                | WorkerCommand::ToggleNetworkNicPower
                | WorkerCommand::ToggleNetworkLso
                | WorkerCommand::ToggleNetworkWlanAutoconfig
                | WorkerCommand::ToggleNetworkMtu
                | WorkerCommand::ToggleNetworkRelay => {
                    match apply_config_command(&mut active_config, &cmd) {
                        Ok(Some(note)) => match active_config.save_to_path(&opts.config_path) {
                            Ok(()) => {
                                let warnings = active_config
                                    .validate()
                                    .map(|r| warnings_from_report(&r))
                                    .unwrap_or_default();
                                let needs_reclassify = matches!(
                                    cmd,
                                    WorkerCommand::ToggleProcess(_)
                                        | WorkerCommand::ToggleForceKill(_)
                                        | WorkerCommand::ToggleRelaunch(_)
                                        | WorkerCommand::ToggleAutoRelaunchAll
                                        | WorkerCommand::SetAllRelaunch(_)
                                        | WorkerCommand::AddRelaunchExclusion(_)
                                        | WorkerCommand::RemoveRelaunchExclusion(_)
                                        | WorkerCommand::RemoveKillProcess(_)
                                        | WorkerCommand::ToggleKillByName { .. }
                                        | WorkerCommand::ArmAllStk { .. }
                                        | WorkerCommand::AddToWhitelist { .. }
                                        | WorkerCommand::RemoveFromWhitelist { .. }
                                        | WorkerCommand::AddGameWhitelist { .. }
                                        | WorkerCommand::RemoveGameWhitelist { .. }
                                        | WorkerCommand::AddGameKill { .. }
                                        | WorkerCommand::RemoveGameKill { .. }
                                );
                                let is_arm_stk = matches!(cmd, WorkerCommand::ArmAllStk { .. });
                                let is_toggle_startup =
                                    matches!(cmd, WorkerCommand::ToggleStartWithWindows);
                                let should_refresh_gamer = matches!(cmd, WorkerCommand::SetLanguage(_))
                                    && {
                                        let s = shared.lock().unwrap();
                                        s.gamer_report.is_some() && !s.gamer_busy
                                    };
                                update_and_notify(&shared, notify.as_ref(), |s| {
                                    s.config = Arc::new(active_config.clone());
                                    s.config_rev = s.config_rev.wrapping_add(1);
                                    s.blocked_warnings = Arc::new(warnings);
                                    if needs_reclassify && !s.analyzed_apps.is_empty() {
                                        let reclassified = crate::analyzer::reclassify_apps(
                                            &s.analyzed_apps,
                                            &active_config,
                                        );
                                        s.analyzed_apps = Arc::new(reclassified);
                                        s.apps_rev = s.apps_rev.wrapping_add(1);
                                    }
                                    s.push_log(format!("Config enregistrée — {note}"));
                                    if is_arm_stk {
                                        notify_user(
                                            s,
                                            NoticeTone::Success,
                                            "DFWOptimizer — STK armés",
                                            note,
                                        );
                                    }
                                });
                                if is_toggle_startup && opts.sync_os_startup {
                                    spawn_startup_sync(
                                        active_config.start_with_windows,
                                        false,
                                        Arc::clone(&shared),
                                        Arc::clone(&notify),
                                    );
                                }
                                if should_refresh_gamer {
                                    spawn_gamer_diagnostics(
                                        active_config.language,
                                        Arc::clone(&shared),
                                        Arc::clone(&notify),
                                    );
                                }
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
                    Ok((mut cfg, report)) => {
                        if cfg.sanitize_detected_games()
                            | cfg.sanitize_system_vs_app_separation()
                            | cfg.sanitize_self_protection()
                        {
                            let _ = cfg.save_to_path(&opts.config_path);
                        }
                        active_config = cfg;
                        debounce = DebounceMachine::new(
                            active_config.start_delay_secs,
                            active_config.stop_grace_secs,
                        );
                        let warnings = warnings_from_report(&report);
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.config = Arc::new(active_config.clone());
                            s.config_rev = s.config_rev.wrapping_add(1);
                            s.blocked_warnings = Arc::new(warnings.clone());
                            if !s.analyzed_apps.is_empty() {
                                let reclassified = crate::analyzer::reclassify_apps(
                                    &s.analyzed_apps,
                                    &active_config,
                                );
                                s.analyzed_apps = Arc::new(reclassified);
                                s.apps_rev = s.apps_rev.wrapping_add(1);
                            }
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
                if last_bg_poll.elapsed() >= bg_interval {
                    last_bg_poll = Instant::now();
                    if !startup_os_synced
                        && opts.sync_os_startup
                        && startup_at.elapsed() >= Duration::from_secs(2)
                    {
                        startup_os_synced = true;
                        if active_config.start_with_windows {
                            spawn_startup_sync(
                                true,
                                true,
                                Arc::clone(&shared),
                                Arc::clone(&notify),
                            );
                        }
                    }
                    if !auto_update_checked
                        && active_config.auto_check_updates
                        && startup_at.elapsed() >= auto_update_delay
                    {
                        auto_update_checked = true;
                        spawn_update_check(
                            false,
                            Arc::clone(&update_busy),
                            Arc::clone(&shared),
                            Arc::clone(&notify),
                        );
                    }
                    let detection = detect::detect_game_with_options(
                        &active_config.watch_processes,
                        active_config.detect_known_games,
                        active_config.detect_fullscreen_d3d,
                    );
                    let current_session_key = if detection.is_detected() {
                        Some(detection.session_key())
                    } else {
                        None
                    };
                    let detected_label = if detection.is_detected() {
                        detection.describe()
                    } else {
                        "Aucun jeu détecté".to_string()
                    };
                    let detected_process = detection
                        .matched_process
                        .clone()
                        .or_else(|| detection.fullscreen_game.clone());
                    let signal = if detection.is_detected() {
                        Some(detection)
                    } else {
                        None
                    };

                    if watching && !manual_active {
                        match debounce.update(signal, Instant::now()) {
                            DebounceAction::None => {
                                if debounce.is_active() {
                                    if let Some(ref key) = current_session_key {
                                        if last_cleaned_game_key.as_deref() != Some(key.as_str()) {
                                            last_cleaned_game_key = Some(key.clone());
                                            if win_utils::is_elevated()
                                                && active_config.memory_cleaner.clean_on_game_start
                                                && active_config.memory_cleaner.areas.any_enabled()
                                            {
                                                run_memory_clean(
                                                    &active_config,
                                                    true,
                                                    &format!("lancement jeu : {detected_label}"),
                                                    false,
                                                    &stats_path,
                                                    &mut live_sampler,
                                                    &shared,
                                                    notify.as_ref(),
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                            DebounceAction::Activate(sig) => {
                                let reason = sig.describe();
                                last_cleaned_game_key = Some(sig.session_key());
                                if active_config.auto_optimize_on_game_start {
                                    active_session_meta = Some(run_game_mode(
                                        &active_config,
                                        &opts.state_path,
                                        &stats_path,
                                        &net_runtime,
                                        &reason,
                                        true,
                                        &mut live_sampler,
                                        &shared,
                                        &notify,
                                    ));
                                    auto_session_active = true;
                                } else {
                                    auto_session_active = false;
                                    update_and_notify(&shared, notify.as_ref(), |s| {
                                        s.push_log(format!(
                                            "Jeu détecté ({reason}) : mode jeu automatique désactivé dans Paramètres."
                                        ));
                                    });
                                }
                            }
                            DebounceAction::Deactivate(sig) => {
                                last_cleaned_game_key = None;
                                if auto_session_active {
                                    auto_session_active = false;
                                    if let Ok(mut rt) = net_runtime.lock() {
                                        rt.stop_all();
                                    }
                                    update_and_notify(&shared, notify.as_ref(), |s| {
                                        s.net_active = false;
                                        s.push_log(format!(
                                            "Jeu fermé ({}) : restauration automatique...",
                                            sig.describe()
                                        ));
                                    });
                                    run_restore(
                                        &opts.state_path,
                                        &history_path,
                                        active_session_meta.take(),
                                        &active_config,
                                        &mut live_sampler,
                                        &shared,
                                        notify.as_ref(),
                                        "Fin de session",
                                        false,
                                    );
                                }
                            }
                        }
                    }

                    if win_utils::is_elevated() && active_config.memory_cleaner.areas.any_enabled() {
                        let now = Instant::now();
                        let in_game = manual_active || auto_session_active || debounce.is_active();
                        let mem = metrics::read_memory_snapshot();
                        let free_pct = if mem.ram_total_mb > 0 {
                            (mem.ram_free_mb as f64 / mem.ram_total_mb as f64) * 100.0
                        } else {
                            100.0
                        };

                        let interval_mins = active_config.memory_cleaner.auto_clean_interval_mins;
                        if interval_mins != last_interval_setting || in_game {
                            last_interval_setting = interval_mins;
                            last_auto_clean_interval = now;
                        }
                        let in_game_cooldown_ok = last_in_game_standby_clean
                            .map(|t| now.saturating_duration_since(t) >= Duration::from_secs(180))
                            .unwrap_or(true);
                        let threshold =
                            active_config.memory_cleaner.auto_clean_below_free_percent;
                        let cooldown = Duration::from_secs(
                            active_config.memory_cleaner.low_memory_cooldown_mins.max(1) as u64 * 60,
                        );
                        let low_ram_cooldown_ok = last_auto_clean_low_ram
                            .map(|t| now.saturating_duration_since(t) >= cooldown)
                            .unwrap_or(true);
                        let interval_due = interval_mins > 0
                            && now.saturating_duration_since(last_auto_clean_interval)
                                >= Duration::from_secs(interval_mins as u64 * 60);

                        match decide_auto_ram_clean(
                            in_game,
                            active_config.memory_cleaner.clean_while_gaming,
                            free_pct,
                            in_game_cooldown_ok,
                            interval_due,
                            threshold,
                            low_ram_cooldown_ok,
                        ) {
                            AutoRamCleanDecision::InGameStandby => {
                                run_in_game_standby_clean(
                                    &active_config,
                                    &format!("anti-stutter en jeu (RAM libre {free_pct:.0}%)"),
                                    &stats_path,
                                    &mut live_sampler,
                                    &shared,
                                    notify.as_ref(),
                                );
                                last_in_game_standby_clean = Some(now);
                            }
                            AutoRamCleanDecision::PeriodicInterval => {
                                run_memory_clean(
                                    &active_config,
                                    false,
                                    "auto (intervalle)",
                                    false,
                                    &stats_path,
                                    &mut live_sampler,
                                    &shared,
                                    notify.as_ref(),
                                );
                                last_auto_clean_interval = now;
                            }
                            AutoRamCleanDecision::LowRamThreshold => {
                                run_memory_clean(
                                    &active_config,
                                    false,
                                    &format!("auto (RAM libre {free_pct:.0}% < {threshold}%)"),
                                    false,
                                    &stats_path,
                                    &mut live_sampler,
                                    &shared,
                                    notify.as_ref(),
                                );
                                last_auto_clean_low_ram = Some(now);
                            }
                            AutoRamCleanDecision::None => {}
                        }
                    }

                    // Apprentissage dynamique : un seul scan à l'apparition d'un jeu.
                    let mut learned_config_changed = false;
                    if let Some(ref game_name) = detected_process {
                        if last_observed_game.as_deref() != Some(game_name.as_str()) {
                            let sample_apps = analyzer.sample(&active_config);
                            if active_config.record_detected_game(game_name) {
                                learned_config_changed = true;
                            }
                            let observed: Vec<String> = sample_apps
                                .iter()
                                .filter(|a| !a.is_windows_internal)
                                .filter(|a| {
                                    !matches!(a.status, crate::analyzer::AppStopStatus::Protected(_))
                                })
                                .filter(|a| {
                                    a.normalized_name != safety::normalize_process_name(game_name)
                                        && !detect::is_known_game_process(&a.name)
                                })
                                .take(64)
                                .map(|a| a.name.clone())
                                .collect();
                            if active_config.record_observed_apps(game_name, &observed) {
                                learned_config_changed = true;
                            }
                            last_observed_game = Some(game_name.clone());
                        }
                    } else {
                        last_observed_game = None;
                    }
                    if learned_config_changed {
                        let _ = active_config.save_to_path(&opts.config_path);
                    }
                    let learned_snapshot = if learned_config_changed {
                        Some(active_config.clone())
                    } else {
                        None
                    };
                    let next_debounce = if manual_active {
                        "manual"
                    } else if watching {
                        debounce.state_label()
                    } else {
                        "paused"
                    };

                    let mut bg_changed = false;
                    {
                        let mut s = shared.lock().unwrap();
                        if s.detected_game != detected_label {
                            s.detected_game = detected_label;
                            bg_changed = true;
                        }
                        if s.detected_game_process != detected_process {
                            s.detected_game_process = detected_process;
                            bg_changed = true;
                        }
                        if s.debounce_state != next_debounce {
                            s.debounce_state = next_debounce;
                            bg_changed = true;
                        }
                        if let Some(ref cfg_snapshot) = learned_snapshot {
                            s.config = Arc::new(cfg_snapshot.clone());
                            s.config_rev = s.config_rev.wrapping_add(1);
                            bg_changed = true;
                        }
                    }
                    if bg_changed {
                        notify();
                    }
                }

                // Télémétrie live : EXCLUSIVEMENT quand la fenêtre est ouverte ET au premier plan.
                let is_fg_now = is_window_open_and_foreground(ui_hwnd, ui_focused_hint);
                if is_fg_now && (!was_foreground || last_live_tick.elapsed() >= Duration::from_secs(1)) {
                    let live_metrics = live_sampler.sample_live();
                    let refresh_apps = ui_needs_apps
                        && (!was_foreground || last_analyzer_tick.elapsed() >= Duration::from_secs(2));
                    let refresh_svcs = ui_needs_services
                        && (!was_foreground || last_services_tick.elapsed() >= Duration::from_secs(5));
                    if refresh_apps || refresh_svcs {
                        let live_apps = if refresh_apps {
                            last_analyzer_tick = Instant::now();
                            Some(analyzer.sample(&active_config))
                        } else {
                            None
                        };
                        let live_svcs = if refresh_svcs {
                            last_services_tick = Instant::now();
                            Some(Arc::new(optimizer::enumerate_windows_services()))
                        } else {
                            None
                        };
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.metrics = live_metrics;
                            if let Some(apps) = live_apps {
                                s.analyzed_apps = Arc::new(apps);
                                s.apps_rev = s.apps_rev.wrapping_add(1);
                            }
                            if let Some(svcs) = live_svcs {
                                s.live_services = svcs;
                                s.services_rev = s.services_rev.wrapping_add(1);
                            }
                        });
                    } else {
                        update_and_notify(&shared, notify.as_ref(), |s| {
                            s.metrics = live_metrics;
                        });
                    }
                    was_foreground = true;
                    last_live_tick = Instant::now();
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

/// Décision pure de nettoyage RAM automatique.
/// Pendant le mode jeu, seuls les nettoyages Anti-stutter sont autorisés :
/// les nettoyages périodiques et sur seuil % sont suspendus.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoRamCleanDecision {
    None,
    InGameStandby,
    PeriodicInterval,
    LowRamThreshold,
}

pub fn decide_auto_ram_clean(
    in_game: bool,
    clean_while_gaming: bool,
    free_pct: f64,
    in_game_cooldown_ok: bool,
    interval_due: bool,
    low_ram_threshold_pct: u8,
    low_ram_cooldown_ok: bool,
) -> AutoRamCleanDecision {
    if in_game {
        if clean_while_gaming && free_pct < 20.0 && in_game_cooldown_ok {
            AutoRamCleanDecision::InGameStandby
        } else {
            AutoRamCleanDecision::None
        }
    } else if interval_due {
        AutoRamCleanDecision::PeriodicInterval
    } else if low_ram_threshold_pct > 0
        && low_ram_cooldown_ok
        && free_pct < low_ram_threshold_pct as f64
    {
        AutoRamCleanDecision::LowRamThreshold
    } else {
        AutoRamCleanDecision::None
    }
}

fn spawn_startup_sync(
    enabled: bool,
    only_if_missing: bool,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    let _ = thread::Builder::new()
        .name("dfw-optimizer-startup-sync".to_string())
        .spawn(move || {
            let Ok(exe) = std::env::current_exe() else {
                if !only_if_missing {
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.push_log("[DÉMARRAGE] Impossible de localiser l'exécutable courant.");
                        notify_user(
                            s,
                            NoticeTone::Error,
                            "DFWOptimizer — Démarrage",
                            "Impossible de localiser l'exécutable courant.",
                        );
                    });
                }
                return;
            };
            if only_if_missing && win_utils::is_windows_startup_registered_for(&exe) {
                return;
            }
            match win_utils::sync_windows_startup(enabled, &exe) {
                Ok(msg) => {
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.push_log(format!("[DÉMARRAGE] {msg}"));
                        if !only_if_missing {
                            notify_user(
                                s,
                                NoticeTone::Success,
                                "DFWOptimizer — Démarrage",
                                msg,
                            );
                        }
                    });
                }
                Err(err) => {
                    update_and_notify(&shared, notify.as_ref(), |s| {
                        s.push_log(format!("[DÉMARRAGE ERR] {err}"));
                        if !only_if_missing {
                            notify_user(
                                s,
                                NoticeTone::Warning,
                                "DFWOptimizer — Démarrage",
                                err,
                            );
                        }
                    });
                }
            }
        });
}

fn spawn_installed_games_scan(
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    {
        let mut s = shared.lock().unwrap();
        if s.games_scanning {
            return;
        }
        s.games_scanning = true;
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-games-scan".to_string())
        .spawn(move || {
            let list = games_library::scan_installed_games();
            let count = list.len();
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.games_scanning = false;
                s.installed_games = Arc::new(list);
                s.games_rev = s.games_rev.wrapping_add(1);
                s.push_log(format!("[JEUX] {count} jeu(x) détecté(s) sur ce PC."));
            });
            win_utils::trim_current_process_working_set();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.games_scanning = false;
            s.push_log(format!("[ERREUR] Scan jeux : {err}"));
        });
    }
}

fn spawn_gamer_diagnostics(
    lang: Lang,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    {
        let mut s = shared.lock().unwrap();
        if s.gamer_busy {
            return;
        }
        s.gamer_busy = true;
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-gamer-check".to_string())
        .spawn(move || {
            let report = gamer_check::run_gamer_diagnostics_lang(lang);
            let score = report.score;
            let attention = report.attention_count;
            let summary = if attention == 0 {
                format!(
                    "{} {score}/100 — {}",
                    tr(lang, "Score", "Score"),
                    tr(lang, "aucun point à vérifier.", "nothing to check.")
                )
            } else {
                format!(
                    "{} {score}/100 — {attention} {}",
                    tr(lang, "Score", "Score"),
                    tr(lang, "point(s) à vérifier.", "item(s) to check.")
                )
            };
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.gamer_busy = false;
                s.gamer_report = Some(Arc::new(report));
                s.push_log(format!("[DIAGNOSTIC] {summary}"));
                notify_user(
                    s,
                    if attention == 0 {
                        NoticeTone::Success
                    } else {
                        NoticeTone::Warning
                    },
                    tr(lang, "Diagnostic Gamer", "Gaming Diagnostics"),
                    summary,
                );
            });
            win_utils::trim_current_process_working_set();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.gamer_busy = false;
            s.push_log(format!("[ERREUR] Diagnostic Gamer : {err}"));
        });
    }
}

fn spawn_gamer_fix(
    id: String,
    lang: Lang,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    {
        let mut s = shared.lock().unwrap();
        if s.gamer_busy {
            return;
        }
        s.gamer_busy = true;
    }
    notify();

    let shared_err = Arc::clone(&shared);
    let notify_err = Arc::clone(&notify);
    let id_thread = id.clone();
    let spawn_res = thread::Builder::new()
        .name("dfw-optimizer-gamer-fix".to_string())
        .spawn(move || {
            let outcome = gamer_check::apply_single_gamer_fix(&id_thread, lang);
            let report = gamer_check::run_gamer_diagnostics_lang(lang);
            update_and_notify(&shared, notify.as_ref(), |s| {
                s.gamer_busy = false;
                s.gamer_report = Some(Arc::new(report));
                s.push_log(format!("[DIAGNOSTIC] ({id_thread}) {}", outcome.message));
                notify_user(
                    s,
                    if outcome.ok {
                        NoticeTone::Success
                    } else {
                        NoticeTone::Warning
                    },
                    tr(lang, "Diagnostic Gamer", "Gaming Diagnostics"),
                    outcome.message,
                );
            });
            win_utils::trim_current_process_working_set();
        });
    if let Err(err) = spawn_res {
        update_and_notify(&shared_err, notify_err.as_ref(), |s| {
            s.gamer_busy = false;
            s.push_log(format!("[ERREUR] Correction Gamer ({id}) : {err}"));
        });
    }
}

fn spawn_update_check(
    manual: bool,
    busy: Arc<AtomicBool>,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    if busy.swap(true, Ordering::SeqCst) {
        return;
    }
    update_and_notify(&shared, notify.as_ref(), |s| {
        s.update_status = UpdateStatus::Checking;
        if manual {
            s.push_log("[MAJ] Recherche de mise à jour sur GitHub Releases...");
        }
    });

    thread::spawn(move || {
        let res = updater::check_for_updates();
        busy.store(false, Ordering::SeqCst);
        update_and_notify(&shared, notify.as_ref(), |s| match res {
            Ok(UpdateCheckResult::UpToDate { latest }) => {
                s.update_status = UpdateStatus::UpToDate {
                    checked_version: latest.display_version.clone(),
                };
                if manual {
                    s.push_log(format!(
                        "[MAJ] DFWOptimizer est à jour ({}).",
                        latest.display_version
                    ));
                    notify_user(
                        s,
                        NoticeTone::Success,
                        "DFWOptimizer — Mise à jour",
                        format!("Vous utilisez déjà la dernière version ({}).", latest.display_version),
                    );
                }
            }
            Ok(UpdateCheckResult::UpdateAvailable(rel)) => {
                let ver = rel.display_version.clone();
                s.push_log(format!(
                    "[MAJ] Mise à jour disponible : {ver} ({:.2} Mo).",
                    rel.gui_size as f64 / (1024.0 * 1024.0)
                ));
                notify_user(
                    s,
                    NoticeTone::Info,
                    "Mise à jour disponible",
                    format!("Version {ver} prête à installer."),
                );
                s.update_status = UpdateStatus::Available(rel);
            }
            Err(err) => {
                if manual {
                    s.update_status = UpdateStatus::Error(err.clone());
                    s.push_log(format!("[MAJ ERR] {err}"));
                    notify_user(
                        s,
                        NoticeTone::Error,
                        "DFWOptimizer — Mise à jour",
                        format!("Échec de la vérification : {err}"),
                    );
                } else {
                    // Silencieux si la vérification automatique échoue (hors-ligne, DNS, etc.)
                    s.update_status = UpdateStatus::Idle;
                }
            }
        });
    });
}

fn spawn_update_install(
    release: ReleaseInfo,
    config_path: std::path::PathBuf,
    start_minimized: bool,
    busy: Arc<AtomicBool>,
    cancel: Arc<AtomicBool>,
    shared: Arc<Mutex<UiSnapshot>>,
    notify: Arc<dyn Fn() + Send + Sync + 'static>,
) {
    if busy.swap(true, Ordering::SeqCst) {
        return;
    }
    cancel.store(false, Ordering::SeqCst);
    let version = release.display_version.clone();
    let total_est = release.gui_size;
    update_and_notify(&shared, notify.as_ref(), |s| {
        s.update_status = UpdateStatus::Downloading {
            version: version.clone(),
            downloaded_bytes: 0,
            total_bytes: total_est,
        };
        s.push_log(format!(
            "[MAJ] Téléchargement et vérification SHA-256 de {version}..."
        ));
    });

    thread::spawn(move || {
        let mut last_tick = Instant::now();
        let stage_res = updater::download_and_stage_update(&release, &cancel, &mut |done, total| {
            if last_tick.elapsed() >= Duration::from_millis(100) || (total > 0 && done >= total) {
                last_tick = Instant::now();
                update_and_notify(&shared, notify.as_ref(), |s| {
                    s.update_status = UpdateStatus::Downloading {
                        version: version.clone(),
                        downloaded_bytes: done,
                        total_bytes: total,
                    };
                });
            }
        });

        let staged = match stage_res {
            Ok(st) => st,
            Err(err) => {
                busy.store(false, Ordering::SeqCst);
                let cancelled = err.to_ascii_lowercase().contains("annul");
                update_and_notify(&shared, notify.as_ref(), |s| {
                    if cancelled {
                        s.update_status = UpdateStatus::Available(release);
                        s.push_log("[MAJ] Téléchargement annulé.");
                    } else {
                        s.update_status = UpdateStatus::Error(err.clone());
                        s.push_log(format!("[MAJ ERR] {err}"));
                    }
                });
                return;
            }
        };

        update_and_notify(&shared, notify.as_ref(), |s| {
            s.update_status = UpdateStatus::Applying {
                version: version.clone(),
            };
            s.push_log("[MAJ] Vérification SHA-256 OK — lancement du remplacement et redémarrage...");
        });

        let default_cfg = crate::cli::default_config_path();
        let custom_cfg = (config_path != default_cfg).then_some(config_path.as_path());
        let spawn_res = updater::spawn_apply_update_and_restart(&staged, custom_cfg, start_minimized);
        busy.store(false, Ordering::SeqCst);

        match spawn_res {
            Ok(()) => {
                update_and_notify(&shared, notify.as_ref(), |s| {
                    s.update_restart_pending = true;
                });
            }
            Err(err) => {
                let _ = std::fs::remove_dir_all(&staged.staging_dir);
                update_and_notify(&shared, notify.as_ref(), |s| {
                    s.update_status = UpdateStatus::Error(err.clone());
                    s.push_log(format!("[MAJ ERR] {err}"));
                });
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn game_whitelist_commands_add_dedupe_and_remove() {
        let mut cfg = Config::default();
        assert!(cfg.game_whitelists.is_empty());

        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: " League of Legends.exe ".to_string(),
                process: " Blitz.exe ".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "league of legends".to_string(),
                process: "spotify".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        // Doublon ignoré (casse/extension ignorées)
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "League of Legends.exe".to_string(),
                process: "BLITZ.EXE".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.game_whitelists.len(), 1);
        assert_eq!(cfg.game_whitelists[0].game, "League of Legends.exe");
        assert_eq!(cfg.game_whitelists[0].processes.len(), 2);

        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "VALORANT-Win64-Shipping.exe".to_string(),
                process: "Medal.exe".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.game_whitelists.len(), 2);

        // Refus des entrées vides
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "  ".to_string(),
                process: "Spotify.exe".to_string(),
            },
        )
        .is_err());
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "League of Legends.exe".to_string(),
                process: "   ".to_string(),
            },
        )
        .is_err());

        // Retrait d'une app ; l'entrée jeu reste tant qu'il y a des apps
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveGameWhitelist {
                game: "League of Legends.exe".to_string(),
                process: "spotify".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.game_whitelists[0].processes, vec!["Blitz.exe".to_string()]);
        // Retrait de la dernière app : l'entrée jeu est supprimée
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveGameWhitelist {
                game: "League of Legends.exe".to_string(),
                process: "Blitz.exe".to_string(),
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.game_whitelists.len(), 1);
        assert_eq!(cfg.game_whitelists[0].game, "VALORANT-Win64-Shipping.exe");
        assert!(cfg.validate().is_ok());
    }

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

        // SetAllRelaunch(true) arme toutes les apps bureau et exclut consoles/helpers
        cfg.kill_processes.push(ProcessRule {
            name: "python.exe".to_string(),
            category: ResourceCategory::Ram,
            enabled: true,
            force_kill: false,
            relaunch_on_exit: true,
            note: String::new(),
        });
        apply_config_command(&mut cfg, &WorkerCommand::SetAllRelaunch(true))
            .unwrap()
            .unwrap();
        assert!(cfg.relaunch_all_closed_apps);
        assert!(cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Spotify.exe")
            .unwrap()
            .relaunch_on_exit);
        assert!(cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "chrome.exe")
            .unwrap()
            .relaunch_on_exit);
        assert!(!cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Widgets.exe")
            .unwrap()
            .relaunch_on_exit);
        assert!(!cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "python.exe")
            .unwrap()
            .relaunch_on_exit);

        // Exclusions de relance (Paramètres → Ne pas relancer)
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddRelaunchExclusion("Discord.exe".to_string()),
        )
        .unwrap()
        .unwrap();
        assert!(optimizer::is_relaunch_excluded("discord", &cfg));
        assert!(!cfg
            .kill_processes
            .iter()
            .find(|r| r.name == "Discord.exe")
            .unwrap()
            .relaunch_on_exit);
        // "Toutes ✓" remet toutes les apps relançables (vide les exclusions)
        apply_config_command(&mut cfg, &WorkerCommand::SetAllRelaunch(true))
            .unwrap()
            .unwrap();
        assert!(cfg.relaunch_exclusions.is_empty());
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddRelaunchExclusion("Discord.exe".to_string()),
        )
        .unwrap()
        .unwrap();
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveRelaunchExclusion("discord".to_string()),
        )
        .unwrap()
        .unwrap();
        assert!(!optimizer::is_relaunch_excluded("Discord.exe", &cfg));

        // Réglages RAM périodique directs (X minutes / X% libre)
        apply_config_command(&mut cfg, &WorkerCommand::SetAutoCleanInterval(45))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.memory_cleaner.auto_clean_interval_mins, 45);
        apply_config_command(&mut cfg, &WorkerCommand::SetAutoCleanBelowPercent(12))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.memory_cleaner.auto_clean_below_free_percent, 12);
        apply_config_command(&mut cfg, &WorkerCommand::SetAutoCleanInterval(0))
            .unwrap()
            .unwrap();
        apply_config_command(&mut cfg, &WorkerCommand::SetAutoCleanBelowPercent(0))
            .unwrap()
            .unwrap();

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

        // Commandes Nettoyeur RAM
        assert!(cfg.memory_cleaner.areas.standby_list);
        apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleMemoryArea(MemoryArea::StandbyListLowPriority),
        )
        .unwrap()
        .unwrap();
        assert!(cfg.memory_cleaner.areas.standby_list_low_priority);
        assert!(!cfg.memory_cleaner.areas.standby_list);

        apply_config_command(&mut cfg, &WorkerCommand::CycleAutoCleanInterval)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.memory_cleaner.auto_clean_interval_mins, 15);

        apply_config_command(&mut cfg, &WorkerCommand::CycleAutoCleanBelowPercent)
            .unwrap()
            .unwrap();
        assert_eq!(cfg.memory_cleaner.auto_clean_below_free_percent, 10);

        apply_config_command(&mut cfg, &WorkerCommand::ToggleCleanOnGameStart)
            .unwrap()
            .unwrap();
        assert!(!cfg.memory_cleaner.clean_on_game_start);

        assert!(cfg.memory_cleaner.clean_while_gaming);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleCleanWhileGaming)
            .unwrap()
            .unwrap();
        assert!(!cfg.memory_cleaner.clean_while_gaming);

        apply_config_command(&mut cfg, &WorkerCommand::ToggleMemoryHotkey)
            .unwrap()
            .unwrap();
        assert!(!cfg.memory_cleaner.enable_hotkey);

        apply_config_command(&mut cfg, &WorkerCommand::ToggleMemoryNotifications)
            .unwrap()
            .unwrap();
        assert!(!cfg.memory_cleaner.show_notifications);

        apply_config_command(&mut cfg, &WorkerCommand::ToggleProtectGamesInCleaner)
            .unwrap()
            .unwrap();
        assert!(!cfg.memory_cleaner.protect_games_and_whitelist);

        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddMemoryExclusion("obs64.exe".to_string()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.memory_cleaner.excluded_processes.len(), 1);
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveMemoryExclusion("obs64".to_string()),
        )
        .unwrap()
        .unwrap();
        assert!(cfg.memory_cleaner.excluded_processes.is_empty());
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

    #[test]
    fn rejects_launcher_as_game_whitelist_target() {
        let mut cfg = Config::default();
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "steam.exe".to_string(),
                process: "Overwolf.exe".to_string(),
            },
        )
        .is_err());
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "RiotClientUx.exe".to_string(),
                process: "Medal.exe".to_string(),
            },
        )
        .is_err());
        assert!(cfg.game_whitelists.is_empty());

        // Par contre, protéger Overwolf ou Steam pour un vrai jeu fonctionne parfaitement
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "League of Legends.exe".to_string(),
                process: "Overwolf.exe".to_string(),
            },
        )
        .is_ok());
        assert_eq!(cfg.game_whitelists.len(), 1);
        assert_eq!(cfg.game_whitelists[0].processes, vec!["Overwolf.exe".to_string()]);
    }

    #[test]
    fn closed_window_is_never_foreground() {
        assert!(!is_window_open_and_foreground(0, true));
        assert!(!is_window_open_and_foreground(0, false));
    }

    #[test]
    fn notices_keep_order_tone_and_are_capped() {
        let mut snap = UiSnapshot::new(Config::default(), false);
        assert!(snap.notices.is_empty());
        assert_eq!(snap.notification_seq, 0);

        notify_user(&mut snap, NoticeTone::Info, "Titre A", "Corps A");
        notify_user(&mut snap, NoticeTone::Success, "Titre B", "Corps B");
        assert_eq!(snap.notification_seq, 2);
        assert_eq!(snap.notices.len(), 2);
        assert_eq!(snap.notices[0].seq, 1);
        assert_eq!(snap.notices[0].tone, NoticeTone::Info);
        assert_eq!(snap.notices[0].title, "Titre A");
        assert_eq!(snap.notices[0].body, "Corps A");
        assert_eq!(snap.notices[1].seq, 2);
        assert_eq!(snap.notices[1].tone, NoticeTone::Success);

        for i in 0..(MAX_NOTICES + 5) {
            notify_user(&mut snap, NoticeTone::Warning, "T", format!("Corps {i}"));
        }
        assert_eq!(snap.notices.len(), MAX_NOTICES);
        // La file conserve les notifications les plus récentes, avec des seq croissants.
        let seqs: Vec<u64> = snap.notices.iter().map(|n| n.seq).collect();
        let mut sorted = seqs.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(seqs, sorted);
        assert_eq!(
            snap.notices.back().unwrap().seq,
            snap.notification_seq
        );
    }

    #[test]
    fn toggle_service_by_name_adds_toggles_and_blocks_denylist() {
        let mut cfg = Config::default();
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleServiceByName {
                name: "WinDefend".to_string(),
                note: String::new(),
            },
        )
        .is_err());
        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleServiceByName {
                name: "vgc".to_string(),
                note: String::new(),
            },
        )
        .is_err());

        assert!(apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleServiceByName {
                name: "nordsec-threatprotection-service".to_string(),
                note: String::new(),
            },
        )
        .is_err());

        apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleServiceByName {
                name: "UsoSvc".to_string(),
                note: String::new(),
            },
        )
        .unwrap()
        .unwrap();
        let entry = cfg
            .stop_services
            .iter()
            .find(|s| s.name == "UsoSvc")
            .unwrap();
        assert!(entry.enabled);

        apply_config_command(
            &mut cfg,
            &WorkerCommand::ToggleServiceByName {
                name: "USOSVC".to_string(),
                note: String::new(),
            },
        )
        .unwrap()
        .unwrap();
        assert!(!cfg
            .stop_services
            .iter()
            .find(|s| s.name == "UsoSvc")
            .unwrap()
            .enabled);
    }

    #[test]
    fn arm_all_stk_respects_whitelist_denylist_and_voice_skip() {
        let mut cfg = Config::default();
        cfg.whitelist_processes.push("brave.exe".to_string());
        cfg.kill_processes.retain(|r| r.name != "Discord.exe");

        let msg = apply_config_command(
            &mut cfg,
            &WorkerCommand::ArmAllStk {
                skip_voice_and_overlays: true,
            },
        )
        .unwrap()
        .unwrap();
        assert!(msg.contains("Armement STK"));
        assert!(!cfg
            .kill_processes
            .iter()
            .any(|r| safety::normalize_process_name(&r.name) == "discord"));
        assert!(cfg
            .kill_processes
            .iter()
            .find(|r| safety::normalize_process_name(&r.name) == "spotify")
            .map(|r| !r.enabled)
            .unwrap_or(true));
        assert!(cfg
            .kill_processes
            .iter()
            .find(|r| safety::normalize_process_name(&r.name) == "brave")
            .map(|r| !r.enabled)
            .unwrap_or(true));
        assert!(cfg
            .kill_processes
            .iter()
            .any(|r| r.name == "RustDesk.exe" && r.enabled));
        assert!(!cfg
            .kill_processes
            .iter()
            .any(|r| r.name.eq_ignore_ascii_case("SearchIndexer.exe")));
    }

    #[test]
    fn upsert_and_remove_game_profile_validates_launchers() {
        let mut cfg = Config::default();
        let bad = config::GameProfile {
            game: "steam.exe".to_string(),
            manage_power_plan: Some(true),
            clean_ram_on_start: None,
            optimize_network: None,
            dns_preset: None,
            routing_mode: None,
            extra_kill_processes: Vec::new(),
        };
        assert!(apply_config_command(&mut cfg, &WorkerCommand::UpsertGameProfile(bad)).is_err());

        let good = config::GameProfile {
            game: "VALORANT-Win64-Shipping.exe".to_string(),
            manage_power_plan: Some(true),
            clean_ram_on_start: Some(false),
            optimize_network: Some(true),
            dns_preset: Some(DnsPreset::Cloudflare),
            routing_mode: Some(NetworkRoutingMode::SplitRoute),
            extra_kill_processes: Vec::new(),
        };
        apply_config_command(&mut cfg, &WorkerCommand::UpsertGameProfile(good.clone()))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.game_profiles.len(), 1);
        assert_eq!(cfg.game_profiles[0], good);

        // Profil vide -> supprime l'entrée
        let empty = config::GameProfile::empty_for("VALORANT-Win64-Shipping.exe");
        apply_config_command(&mut cfg, &WorkerCommand::UpsertGameProfile(empty))
            .unwrap()
            .unwrap();
        assert!(cfg.game_profiles.is_empty());

        // Suppression explicite
        apply_config_command(&mut cfg, &WorkerCommand::UpsertGameProfile(good))
            .unwrap()
            .unwrap();
        apply_config_command(
            &mut cfg,
            &WorkerCommand::RemoveGameProfile("valorant-win64-shipping".to_string()),
        )
        .unwrap()
        .unwrap();
        assert!(cfg.game_profiles.is_empty());
    }

    #[test]
    fn auto_ram_clean_disables_periodic_and_threshold_during_game_mode() {
        assert_eq!(
            decide_auto_ram_clean(true, true, 15.0, true, true, 30, true),
            AutoRamCleanDecision::InGameStandby
        );
        assert_eq!(
            decide_auto_ram_clean(true, true, 45.0, true, true, 60, true),
            AutoRamCleanDecision::None
        );
        assert_eq!(
            decide_auto_ram_clean(true, false, 10.0, true, true, 30, true),
            AutoRamCleanDecision::None
        );
        assert_eq!(
            decide_auto_ram_clean(false, true, 50.0, true, true, 30, true),
            AutoRamCleanDecision::PeriodicInterval
        );
        assert_eq!(
            decide_auto_ram_clean(false, true, 15.0, true, false, 30, true),
            AutoRamCleanDecision::LowRamThreshold
        );
    }

    #[test]
    fn per_game_kill_and_whitelist_stay_mutually_exclusive() {
        let mut cfg = Config::default();
        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "VALORANT-Win64-Shipping.exe".to_string(),
                process: "dfw-audio.exe".to_string(),
            },
        )
        .unwrap();
        assert!(cfg.game_whitelists[0]
            .processes
            .iter()
            .any(|p| p == "dfw-audio.exe"));

        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameKill {
                game: "VALORANT-Win64-Shipping.exe".to_string(),
                process: "dfw-audio.exe".to_string(),
            },
        )
        .unwrap();
        assert!(cfg.game_whitelists.is_empty());
        assert_eq!(
            cfg.game_profiles[0].extra_kill_processes,
            vec!["dfw-audio.exe".to_string()]
        );

        apply_config_command(
            &mut cfg,
            &WorkerCommand::AddGameWhitelist {
                game: "VALORANT-Win64-Shipping.exe".to_string(),
                process: "dfw-audio.exe".to_string(),
            },
        )
        .unwrap();
        assert!(cfg.game_profiles.is_empty());
        assert_eq!(
            cfg.game_whitelists[0].processes,
            vec!["dfw-audio.exe".to_string()]
        );
    }

    #[test]
    fn language_and_minimize_to_tray_toggles_work() {
        let mut cfg = Config::default();
        assert_eq!(cfg.language, Lang::Fr);
        assert!(!cfg.minimize_to_tray_on_game_mode);

        apply_config_command(&mut cfg, &WorkerCommand::SetLanguage(Lang::En))
            .unwrap()
            .unwrap();
        assert_eq!(cfg.language, Lang::En);

        apply_config_command(&mut cfg, &WorkerCommand::ToggleMinimizeToTrayOnGameMode)
            .unwrap()
            .unwrap();
        assert!(cfg.minimize_to_tray_on_game_mode);

        assert!(cfg.start_with_windows);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleStartWithWindows)
            .unwrap()
            .unwrap();
        assert!(!cfg.start_with_windows);
        apply_config_command(&mut cfg, &WorkerCommand::ToggleStartWithWindows)
            .unwrap()
            .unwrap();
        assert!(cfg.start_with_windows);
    }

    #[test]
    fn partial_restore_still_deactivates_game_mode_and_records_failures() {
        let dir = std::env::temp_dir().join(format!(
            "dfw_ctrl_partial_restore_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");
        let history_path = dir.join("history.json");

        let st = state::SessionState {
            created_at_unix: 100,
            updated_at_unix: 100,
            reason: "test".to_string(),
            stopped_services: Vec::new(),
            original_power_plan_guid: None,
            relaunch_processes: vec![state::RelaunchEntry {
                name: "MissingApp.exe".to_string(),
                executable_path: r"Z:\nonexistent_dfw_test_xyz\missing.exe".to_string(),
                aumid: None,
                args: Vec::new(),
            }],
            network_rollback: None,
            snapshot: Some(state::SessionSnapshot::default()),
        };
        state::save_atomic(&state_path, &st).unwrap();

        let cfg = Config::default();
        let mut snap = UiSnapshot::new(cfg.clone(), false);
        snap.active = true;
        snap.baseline_ram_used_mb = Some(8000);
        snap.net_active = true;
        snap.active_snapshot = Some(state::SessionSnapshot::default());
        let shared = Arc::new(Mutex::new(snap));

        let mut live_sampler = metrics::LiveMetricsSampler::new();
        run_restore(
            &state_path,
            &history_path,
            None,
            &cfg,
            &mut live_sampler,
            &shared,
            &|| {},
            "Test",
            false,
        );

        let after = shared.lock().unwrap();
        assert!(!after.active);
        assert!(after.active_snapshot.is_none());
        assert!(after.baseline_ram_used_mb.is_none());
        assert!(!after.net_active);
        assert_eq!(after.pending_restore_failures.len(), 1);
        assert!(after.pending_restore_failures[0].contains("MissingApp.exe"));

        drop(after);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn self_protection_blocks_kill_whitelist_and_profile_commands() {
        let mut cfg = Config::default();
        for self_name in ["DFWOptimizer.exe", "DFWOptimiser.exe", "DFWOptimizer-cli.exe"] {
            assert!(apply_config_command(
                &mut cfg,
                &WorkerCommand::ToggleKillByName {
                    name: self_name.to_string(),
                    category: ResourceCategory::Ram,
                },
            )
            .is_err());
            assert!(apply_config_command(
                &mut cfg,
                &WorkerCommand::AddGameKill {
                    game: "cs2.exe".to_string(),
                    process: self_name.to_string(),
                },
            )
            .is_err());
            assert!(apply_config_command(
                &mut cfg,
                &WorkerCommand::AddToWhitelist {
                    name: self_name.to_string(),
                },
            )
            .is_err());
            assert!(apply_config_command(
                &mut cfg,
                &WorkerCommand::UpsertGameProfile(config::GameProfile {
                    game: "cs2.exe".to_string(),
                    manage_power_plan: None,
                    clean_ram_on_start: None,
                    optimize_network: None,
                    dns_preset: None,
                    routing_mode: None,
                    extra_kill_processes: vec![self_name.to_string()],
                }),
            )
            .is_err());
        }
    }

    #[test]
    fn onboarding_completed_command_toggles_config_flag() {
        let mut cfg = Config::default();
        assert!(!cfg.onboarding_completed);
        apply_config_command(&mut cfg, &WorkerCommand::SetOnboardingCompleted(true))
            .unwrap()
            .unwrap();
        assert!(cfg.onboarding_completed);
        apply_config_command(&mut cfg, &WorkerCommand::SetOnboardingCompleted(false))
            .unwrap()
            .unwrap();
        assert!(!cfg.onboarding_completed);
    }
}
