//! Application native pure-Rust `DFWOptimizer` bâtie sur `iced 0.14` (`wgpu` DirectX 12 + repli `tiny-skia`).
//!
//! - Zéro WebView2, zéro Chromium, zéro Electron.
//! - Mode `iced::daemon` : fermer la fenêtre la détruit proprement vers le System Tray
//!   sans interrompre la surveillance passive des jeux.
//! - Mise en page responsive native : sidebar (`>= 900px`), rail d'icônes (`660..899px`),
//!   barre supérieure compacte (`< 660px`, jusqu'à `480×520`).

use crate::analyzer::{AnalyzedApp, AppStopStatus};
use crate::config::{GameProfile, ResourceCategory};
use crate::disk_cleaner::DiskCleanPreset;
use crate::gamer_check::GamerCheckStatus;
use crate::gui::controller::{
    GuiController, NoticeTone, UiNotice, UiSnapshot, UpdateStatus, WorkerCommand,
};
use crate::gui::icon;
use crate::gui::theme::{self, Palette, Tone};
use crate::gui::tray::{self, TrayEvent, TrayHandle};
use crate::gui::view_model::{
    self, AnalyzerFilter, AnalyzerSort, AppsSubTab, CleanSubTab, DiskFilter, GameEntry,
    KillListFilter, KillRuleMeta, NavTab, ProtectableApp, ServiceFilter, ServiceRuleMeta,
    SystemSubTab, WlAppFilter,
};
use crate::gui::widgets::{self, IconHandles, ScoreRing, FONT_MONO};
use crate::gui::GuiOptions;
use crate::memory_cleaner::MemoryArea;
use crate::network::{DnsPreset, NetworkRoutingMode};
use crate::safety;
use crate::updater;
use crate::win_utils;
use iced::alignment::{Horizontal, Vertical};
use iced::clipboard;
use iced::futures::channel::mpsc::{self, UnboundedReceiver, UnboundedSender};
use iced::futures::Stream;
use iced::widget::{
    button, canvas, column, container, row, scrollable, stack, svg, text, text_input, tooltip,
    Space,
};
use iced::{window, Alignment, Element, Font, Length, Size, Subscription, Task, Theme};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MIN_WINDOW_SIZE: Size = Size::new(480.0, 520.0);
const DEFAULT_WINDOW_SIZE: Size = Size::new(1180.0, 780.0);
const MAX_CONTENT_WIDTH: f32 = 1200.0;

#[derive(Debug, Clone)]
enum AppEvent {
    StateUpdated,
    ExpireToasts,
    Tray(TrayEvent),
    ExportPathPicked(Option<PathBuf>),
    ImportPathPicked(Option<PathBuf>),
}

static EVENT_RX: OnceLock<Mutex<Option<UnboundedReceiver<AppEvent>>>> = OnceLock::new();
static BOOT_CONFIG: OnceLock<Mutex<Option<BootPayload>>> = OnceLock::new();

struct BootPayload {
    opts: GuiOptions,
    controller: GuiController,
    tray: TrayHandle,
    event_tx: UnboundedSender<AppEvent>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiPrefs {
    dark: bool,
}

fn prefs_path(config_path: &Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("ui_prefs.json"))
        .unwrap_or_else(|| PathBuf::from("ui_prefs.json"))
}

fn load_prefs(config_path: &Path) -> UiPrefs {
    let path = prefs_path(config_path);
    std::fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(UiPrefs { dark: true })
}

fn save_prefs(config_path: &Path, dark: bool) {
    let path = prefs_path(config_path);
    if let Ok(json) = serde_json::to_string_pretty(&UiPrefs { dark }) {
        let _ = std::fs::write(path, json);
    }
}

fn make_window_icon(active: bool) -> Option<window::Icon> {
    let rgba = icon::render_logo_rgba_top_down(32, active);
    window::icon::from_rgba(rgba, 32, 32).ok()
}

fn main_window_settings(active: bool) -> window::Settings {
    window::Settings {
        size: DEFAULT_WINDOW_SIZE,
        min_size: Some(MIN_WINDOW_SIZE),
        position: window::Position::Centered,
        exit_on_close_request: false,
        icon: make_window_icon(active),
        ..window::Settings::default()
    }
}

fn event_stream() -> impl Stream<Item = Message> {
    let rx = EVENT_RX
        .get()
        .and_then(|m| m.lock().ok().and_then(|mut g| g.take()));
    iced::futures::stream::unfold(rx, |mut maybe_rx| async move {
        use iced::futures::StreamExt;
        let rx = maybe_rx.as_mut()?;
        let ev = rx.next().await?;
        Some((Message::External(ev), maybe_rx))
    })
}

#[derive(Debug, Clone)]
struct Toast {
    text: String,
    tone: Tone,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
enum Message {
    External(AppEvent),
    WindowOpened(window::Id),
    RawWindowId(window::Id, u64),
    WindowFocusChanged(window::Id, bool),
    WindowClosed(window::Id),
    CloseRequested(window::Id),
    SelectTab(NavTab),
    SelectAppsSub(AppsSubTab),
    SelectCleanSub(CleanSubTab),
    SelectSystemSub(SystemSubTab),
    Goto(NavTab, Option<AppsSubTab>, Option<CleanSubTab>, Option<SystemSubTab>),
    SetTheme(bool),
    ToggleLogs,
    CopyLogs,
    OpenConfig,
    RelaunchAdmin,
    ToggleWatch,
    SendWorker(WorkerCommand),
    // Analyseur
    AnalyzerFilterChanged(AnalyzerFilter),
    AnalyzerSortChanged(AnalyzerSort),
    AnalyzerSearchChanged(String),
    ToggleAnalyzerOnlyRunning(bool),
    ResortAnalyzer,
    // À fermer
    KillFilterChanged(KillListFilter),
    ToggleKillOnlyRunning(bool),
    KillSearchChanged(String),
    // Services
    ServiceFilterChanged(ServiceFilter),
    ToggleServicesOnlyRunning(bool),
    ServiceSearchChanged(String),
    // Whitelist globale
    NewGlobalWlChanged(String),
    SubmitGlobalWl,
    // Whitelist par jeu
    SelectGameWl(String),
    RemoveDetectedGame(String),
    NewWlGameChanged(String),
    SubmitNewWlGame,
    WlAppSearchChanged(String),
    WlAppFilterChanged(WlAppFilter),
    ToggleGameWlApp(String, bool),
    NewWlProcChanged(String),
    SubmitNewWlProc,
    // RAM
    NewMemExclChanged(String),
    SubmitMemExcl,
    // Disque
    DiskFilterChanged(DiskFilter),
    DiskSearchChanged(String),
    // Paramètres
    NewRelaunchExclChanged(String),
    SubmitRelaunchExcl,
    StartExportConfig,
    StartImportConfig,
    // Profils par jeu
    UpdateGameProfilePower(String, Option<bool>),
    UpdateGameProfileRam(String, Option<bool>),
    UpdateGameProfileNet(String, Option<bool>),
    UpdateGameProfileDns(String, Option<DnsPreset>),
    UpdateGameProfileRouting(String, Option<NetworkRoutingMode>),
    ResetGameProfile(String),
}

struct DfwApp {
    opts: GuiOptions,
    controller: GuiController,
    tray: TrayHandle,
    event_tx: UnboundedSender<AppEvent>,
    snap: UiSnapshot,
    window_id: Option<window::Id>,
    window_raw_hwnd: u64,
    window_focused: bool,
    last_active_icon: bool,
    last_notif_seq: u64,
    logo_idle: svg::Handle,
    logo_active: svg::Handle,
    icons: IconHandles,
    cached_games: Vec<GameEntry>,
    cached_protectable: Vec<ProtectableApp>,
    cached_kill_rules: Vec<KillRuleMeta>,
    cached_service_rules: Vec<ServiceRuleMeta>,
    cached_analyzer_catalog: Vec<AnalyzedApp>,
    seen_apps: HashMap<String, AnalyzedApp>,
    cached_armed_kill: usize,
    dark: bool,
    tab: NavTab,
    sub_apps: AppsSubTab,
    sub_clean: CleanSubTab,
    sub_system: SystemSubTab,
    logs_expanded: bool,
    // États locaux UI
    analyzer_filter: AnalyzerFilter,
    analyzer_only_running: bool,
    analyzer_sort: AnalyzerSort,
    analyzer_search: String,
    pinned_order: Vec<String>,
    kill_filter: KillListFilter,
    kill_only_running: bool,
    kill_search: String,
    service_filter: ServiceFilter,
    services_only_running: bool,
    service_search: String,
    new_global_wl: String,
    selected_game_wl: String,
    draft_games: Vec<String>,
    new_wl_game: String,
    wl_app_search: String,
    wl_app_filter: WlAppFilter,
    new_wl_proc: String,
    new_mem_excl: String,
    disk_filter: DiskFilter,
    disk_search: String,
    disk_requested: bool,
    new_relaunch_excl: String,
    file_dialog_open: bool,
    toasts: Vec<Toast>,
    shutting_down: bool,
}

impl DfwApp {
    fn palette(&self) -> Palette {
        Palette::from_mode(self.dark, self.snap.active)
    }

    fn is_busy(&self) -> bool {
        self.snap.optimize_in_progress
            || self.snap.disk_busy
            || self.snap.net_busy
            || self.snap.memory_clean_in_progress
    }

    fn status_meta(&self) -> (&'static str, Tone) {
        if self.is_busy() {
            ("Optimisation en cours", Tone::Warning)
        } else if self.snap.active {
            ("Mode jeu activé", Tone::Success)
        } else {
            ("Mode jeu désactivé", Tone::Neutral)
        }
    }

    fn push_toast(&mut self, msg: impl Into<String>, tone: Tone) {
        self.toasts.push(Toast {
            text: msg.into(),
            tone,
            expires_at: Instant::now() + Duration::from_secs(4),
        });
        if self.toasts.len() > 4 {
            self.toasts.remove(0);
        }
        let tx = self.event_tx.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(4100));
            let _ = tx.unbounded_send(AppEvent::ExpireToasts);
        });
    }

    fn sync_tray(&self) {
        self.tray.update(
            self.snap.active,
            self.snap.watching,
            &self.snap.detected_game,
            self.snap.config.memory_cleaner.enable_hotkey,
        );
    }

    fn refresh_view_caches(&mut self) {
        for app in &self.snap.analyzed_apps {
            if !matches!(app.status, AppStopStatus::Protected(_)) {
                self.seen_apps
                    .insert(app.normalized_name.clone(), app.clone());
            }
        }
        self.cached_games = view_model::build_game_list(&self.snap, &self.draft_games);
        self.cached_protectable = view_model::build_protectable_apps(&self.snap);
        self.cached_kill_rules = view_model::build_kill_rules_meta(&self.snap);
        self.cached_service_rules = view_model::build_service_rules_meta(&self.snap);
        self.cached_analyzer_catalog =
            view_model::build_analyzer_catalog(&self.snap, &self.seen_apps);
        self.cached_armed_kill = self
            .cached_kill_rules
            .iter()
            .filter(|r| r.enabled && !r.denied && !r.whitelisted)
            .count();
    }

    fn ensure_selected_game(&mut self) -> Option<GameEntry> {
        let cur = safety::normalize_process_name(&self.selected_game_wl);
        if !cur.is_empty() {
            if let Some(found) = self.cached_games.iter().find(|g| g.norm == cur) {
                return Some(found.clone());
            }
        }
        if let Some(first) = self.cached_games.first() {
            self.selected_game_wl = first.name.clone();
            return Some(first.clone());
        }
        self.selected_game_wl.clear();
        None
    }

    fn current_selected_game_ref(&self) -> Option<GameEntry> {
        let cur = safety::normalize_process_name(&self.selected_game_wl);
        if !cur.is_empty() {
            if let Some(found) = self.cached_games.iter().find(|g| g.norm == cur) {
                return Some(found.clone());
            }
        }
        self.cached_games.first().cloned()
    }

    fn sync_pinned_order(&mut self, force_resort: bool) {
        let filtered: Vec<&AnalyzedApp> = self
            .cached_analyzer_catalog
            .iter()
            .filter(|a| {
                if self.analyzer_only_running && !a.running {
                    return false;
                }
                match self.analyzer_filter {
                    AnalyzerFilter::Armed => matches!(a.status, AppStopStatus::KillEnabled),
                    AnalyzerFilter::NotArmed => {
                        !matches!(a.status, AppStopStatus::KillEnabled | AppStopStatus::Protected(_))
                    }
                    AnalyzerFilter::All => true,
                    AnalyzerFilter::NonEssential => {
                        a.stoppable || matches!(a.status, AppStopStatus::Whitelisted)
                    }
                }
            })
            .collect();

        let cmp = |a: &&AnalyzedApp, b: &&AnalyzedApp| {
            let ord = b.running.cmp(&a.running).then_with(|| match self.analyzer_sort {
                AnalyzerSort::Ram => b.ram_mb.cmp(&a.ram_mb),
                AnalyzerSort::Cpu => b
                    .cpu_percent
                    .partial_cmp(&a.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal),
                AnalyzerSort::Gpu => b
                    .vram_mb
                    .cmp(&a.vram_mb)
                    .then_with(|| {
                        b.gpu_percent
                            .partial_cmp(&a.gpu_percent)
                            .unwrap_or(std::cmp::Ordering::Equal)
                    }),
                AnalyzerSort::Name => a
                    .display_name
                    .to_ascii_lowercase()
                    .cmp(&b.display_name.to_ascii_lowercase()),
                AnalyzerSort::Impact => b
                    .impact_score
                    .partial_cmp(&a.impact_score)
                    .unwrap_or(std::cmp::Ordering::Equal),
            });
            ord.then_with(|| b.safe_to_kill.cmp(&a.safe_to_kill))
                .then_with(|| a.normalized_name.cmp(&b.normalized_name))
        };

        if force_resort || self.pinned_order.is_empty() {
            let mut sorted = filtered;
            sorted.sort_by(cmp);
            self.pinned_order = sorted.into_iter().map(|a| a.normalized_name.clone()).collect();
        } else {
            let present: HashSet<&str> =
                filtered.iter().map(|a| a.normalized_name.as_str()).collect();
            let mut next: Vec<String> = self
                .pinned_order
                .iter()
                .filter(|k| present.contains(k.as_str()))
                .cloned()
                .collect();
            let kept: HashSet<&str> = next.iter().map(String::as_str).collect();
            let mut newcomers: Vec<&AnalyzedApp> = filtered
                .into_iter()
                .filter(|a| !kept.contains(a.normalized_name.as_str()))
                .collect();
            newcomers.sort_by(cmp);
            for app in newcomers {
                next.push(app.normalized_name.clone());
            }
            self.pinned_order = next;
        }
    }

    fn open_or_focus_window(&mut self) -> Task<Message> {
        if let Some(id) = self.window_id {
            return Task::batch([
                window::minimize(id, false),
                window::gain_focus(id),
            ]);
        }
        let (id, task) = window::open(main_window_settings(self.snap.active));
        self.window_id = Some(id);
        self.last_active_icon = self.snap.active;
        task.map(Message::WindowOpened)
    }

    fn maybe_load_disk(&mut self) {
        if self.tab == NavTab::Cleaning
            && self.sub_clean == CleanSubTab::Disk
            && !self.snap.disk_loaded
            && !self.snap.disk_busy
            && !self.disk_requested
        {
            self.disk_requested = true;
            self.controller.send(WorkerCommand::LoadDiskEntries);
        }
    }

    /// Affiche les notifications émises par le worker depuis le dernier rendu :
    /// toast dans la fenêtre si elle est ouverte, ballon tray sinon.
    fn drain_notices(&mut self) {
        let pending: Vec<UiNotice> = self
            .snap
            .notices
            .iter()
            .filter(|n| n.seq > self.last_notif_seq)
            .cloned()
            .collect();
        for notice in pending {
            self.last_notif_seq = notice.seq;
            if self.window_id.is_some() {
                self.push_toast(
                    format!("{} — {}", notice.title, notice.body),
                    tone_from_notice(notice.tone),
                );
            } else {
                self.tray.show_balloon(&notice.title, &notice.body);
            }
        }
    }

    fn shutdown_and_exit(&mut self) -> Task<Message> {
        if !self.shutting_down {
            self.shutting_down = true;
            self.controller.shutdown();
            self.tray.shutdown();
            // En iced 0.14, `iced::exit()` n'arrête pas toujours la boucle d'événements
            // (le daemon reste vivant et le processus avec lui). Après la restauration
            // effectuée par `controller.shutdown()`, on force donc la sortie du processus.
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                std::process::exit(0);
            });
        }
        iced::exit()
    }
}

fn tone_from_notice(tone: NoticeTone) -> Tone {
    match tone {
        NoticeTone::Info => Tone::Accent,
        NoticeTone::Success => Tone::Success,
        NoticeTone::Warning => Tone::Warning,
        NoticeTone::Error => Tone::Danger,
    }
}

fn boot() -> (DfwApp, Task<Message>) {
    let payload = BOOT_CONFIG
        .get()
        .and_then(|m| m.lock().ok().and_then(|mut g| g.take()))
        .expect("BootPayload manquant");
    let snap = payload.controller.snapshot();
    let initial_notif_seq = snap.notification_seq;
    let prefs = load_prefs(&payload.opts.config_path);
    let (logo_idle, logo_active) = widgets::build_logo_handles();

    let mut app = DfwApp {
        opts: payload.opts,
        controller: payload.controller,
        tray: payload.tray,
        event_tx: payload.event_tx,
        snap,
        window_id: None,
        window_raw_hwnd: 0,
        window_focused: false,
        last_active_icon: false,
        last_notif_seq: initial_notif_seq,
        logo_idle,
        logo_active,
        icons: IconHandles::new(),
        cached_games: Vec::new(),
        cached_protectable: Vec::new(),
        cached_kill_rules: Vec::new(),
        cached_service_rules: Vec::new(),
        cached_analyzer_catalog: Vec::new(),
        seen_apps: HashMap::new(),
        cached_armed_kill: 0,
        dark: prefs.dark,
        tab: NavTab::Dashboard,
        sub_apps: AppsSubTab::Analyze,
        sub_clean: CleanSubTab::Ram,
        sub_system: SystemSubTab::Services,
        logs_expanded: true,
        analyzer_filter: AnalyzerFilter::NonEssential,
        analyzer_only_running: false,
        analyzer_sort: AnalyzerSort::Impact,
        analyzer_search: String::new(),
        pinned_order: Vec::new(),
        kill_filter: KillListFilter::All,
        kill_only_running: false,
        kill_search: String::new(),
        service_filter: ServiceFilter::Recommended,
        services_only_running: false,
        service_search: String::new(),
        new_global_wl: String::new(),
        selected_game_wl: String::new(),
        draft_games: Vec::new(),
        new_wl_game: String::new(),
        wl_app_search: String::new(),
        wl_app_filter: WlAppFilter::All,
        new_wl_proc: String::new(),
        new_mem_excl: String::new(),
        disk_filter: DiskFilter::All,
        disk_search: String::new(),
        disk_requested: false,
        new_relaunch_excl: String::new(),
        file_dialog_open: false,
        toasts: Vec::new(),
        shutting_down: false,
    };
    app.sync_tray();
    app.refresh_view_caches();
    app.sync_pinned_order(true);
    if let Some(ver) = app.opts.updated_to.clone() {
        app.push_toast(format!("DFWOptimizer mis à jour vers {ver} !"), Tone::Success);
    }

    let init_task = if app.opts.start_minimized {
        Task::none()
    } else {
        app.open_or_focus_window()
    };
    (app, init_task)
}

fn title(_app: &DfwApp, _id: window::Id) -> String {
    "DFWOptimizer".to_string()
}

fn theme(app: &DfwApp, _id: window::Id) -> Theme {
    app.palette().to_iced_theme()
}

fn subscription(_app: &DfwApp) -> Subscription<Message> {
    Subscription::batch([
        Subscription::run(event_stream),
        iced::event::listen_with(|event, _status, id| match event {
            iced::Event::Window(window::Event::CloseRequested) => Some(Message::CloseRequested(id)),
            iced::Event::Window(window::Event::Focused) => {
                Some(Message::WindowFocusChanged(id, true))
            }
            iced::Event::Window(window::Event::Unfocused) => {
                Some(Message::WindowFocusChanged(id, false))
            }
            iced::Event::Window(window::Event::Closed) => Some(Message::WindowClosed(id)),
            _ => None,
        }),
    ])
}

fn update(app: &mut DfwApp, message: Message) -> Task<Message> {
    match message {
        Message::External(AppEvent::ExpireToasts) => {
            let now = Instant::now();
            app.toasts.retain(|t| t.expires_at > now);
            Task::none()
        }
        Message::External(AppEvent::ExportPathPicked(maybe_path)) => {
            app.file_dialog_open = false;
            if let Some(path) = maybe_path {
                app.controller.send(WorkerCommand::ExportConfigToPath(path));
            }
            Task::none()
        }
        Message::External(AppEvent::ImportPathPicked(maybe_path)) => {
            app.file_dialog_open = false;
            if let Some(path) = maybe_path {
                app.controller.send(WorkerCommand::ImportConfigFromPath(path));
            }
            Task::none()
        }
        Message::External(AppEvent::StateUpdated) => {
            let now = Instant::now();
            app.toasts.retain(|t| t.expires_at > now);
            app.snap = app.controller.snapshot();
            if app.snap.update_restart_pending {
                return app.shutdown_and_exit();
            }
            app.sync_tray();
            app.refresh_view_caches();
            app.sync_pinned_order(false);
            app.drain_notices();
            // Acquitte la demande de chargement des règles disque dès que le worker
            // l'a prise en compte (disk_busy), pour pouvoir la réémettre si besoin.
            if app.snap.disk_busy {
                app.disk_requested = false;
            }
            if let Some(id) = app.window_id {
                if app.last_active_icon != app.snap.active {
                    app.last_active_icon = app.snap.active;
                    if let Some(ic) = make_window_icon(app.snap.active) {
                        return window::set_icon(id, ic);
                    }
                }
            }
            Task::none()
        }
        Message::External(AppEvent::Tray(ev)) => match ev {
            TrayEvent::ShowWindow => app.open_or_focus_window(),
            TrayEvent::ActivateNow => {
                app.controller.send(WorkerCommand::ActivateNow);
                Task::none()
            }
            TrayEvent::RestoreNow => {
                app.controller.send(WorkerCommand::RestoreNow);
                Task::none()
            }
            TrayEvent::CleanMemory(reason) => {
                app.controller.send(WorkerCommand::CleanMemoryNow(reason));
                Task::none()
            }
            TrayEvent::ToggleWatching => {
                app.controller
                    .send(WorkerCommand::SetWatching(!app.snap.watching));
                Task::none()
            }
            TrayEvent::OpenConfig => Task::none(),
            TrayEvent::Quit => app.shutdown_and_exit(),
        },
        Message::WindowOpened(id) => {
            app.window_id = Some(id);
            window::raw_id::<u64>(id).map(move |raw| Message::RawWindowId(id, raw))
        }
        Message::RawWindowId(_id, raw) => {
            app.window_raw_hwnd = raw;
            app.window_focused = true;
            tray::apply_dwm_dark_mode(raw, app.dark);
            app.controller.send(WorkerCommand::UpdateUiFocus {
                hwnd: raw,
                foreground: true,
            });
            Task::none()
        }
        Message::WindowFocusChanged(id, focused) => {
            if app.window_id == Some(id) {
                app.window_focused = focused;
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: app.window_raw_hwnd,
                    foreground: focused,
                });
            }
            Task::none()
        }
        Message::WindowClosed(id) => {
            if app.window_id == Some(id) {
                app.window_id = None;
                app.window_raw_hwnd = 0;
                app.window_focused = false;
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: 0,
                    foreground: false,
                });
            }
            Task::none()
        }
        Message::CloseRequested(id) => {
            if app.window_id == Some(id) {
                app.window_id = None;
                app.window_raw_hwnd = 0;
                app.window_focused = false;
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: 0,
                    foreground: false,
                });
            }
            window::close(id)
        }
        Message::SelectTab(tab) => {
            app.tab = tab;
            app.maybe_load_disk();
            Task::none()
        }
        Message::SelectAppsSub(sub) => {
            app.sub_apps = sub;
            if sub == AppsSubTab::GameWhitelist {
                let _ = app.ensure_selected_game();
            }
            Task::none()
        }
        Message::SelectCleanSub(sub) => {
            app.sub_clean = sub;
            app.maybe_load_disk();
            Task::none()
        }
        Message::SelectSystemSub(sub) => {
            app.sub_system = sub;
            if sub == SystemSubTab::GamerCheck
                && app.snap.gamer_report.is_none()
                && !app.snap.gamer_busy
            {
                app.controller.send(WorkerCommand::RunGamerDiagnostics);
            }
            Task::none()
        }
        Message::Goto(tab, sa, sc, ss) => {
            app.tab = tab;
            if let Some(v) = sa {
                app.sub_apps = v;
            }
            if let Some(v) = sc {
                app.sub_clean = v;
            }
            if let Some(v) = ss {
                app.sub_system = v;
            }
            if tab == NavTab::Apps && app.sub_apps == AppsSubTab::GameWhitelist {
                let _ = app.ensure_selected_game();
            }
            if tab == NavTab::System
                && app.sub_system == SystemSubTab::GamerCheck
                && app.snap.gamer_report.is_none()
                && !app.snap.gamer_busy
            {
                app.controller.send(WorkerCommand::RunGamerDiagnostics);
            }
            app.maybe_load_disk();
            Task::none()
        }
        Message::SetTheme(dark) => {
            if app.dark != dark {
                app.dark = dark;
                save_prefs(&app.opts.config_path, dark);
                if app.window_raw_hwnd != 0 {
                    tray::apply_dwm_dark_mode(app.window_raw_hwnd, dark);
                }
            }
            Task::none()
        }
        Message::ToggleLogs => {
            app.logs_expanded = !app.logs_expanded;
            Task::none()
        }
        Message::CopyLogs => {
            let txt = app.snap.formatted_logs_crlf();
            app.push_toast("Journal copié dans le presse-papiers.", Tone::Success);
            clipboard::write(txt)
        }
        Message::OpenConfig => {
            tray::open_config_file(&app.opts.config_path);
            Task::none()
        }
        Message::RelaunchAdmin => {
            if tray::relaunch_elevated() {
                app.shutdown_and_exit()
            } else {
                app.push_toast("Relance administrateur annulée.", Tone::Warning);
                Task::none()
            }
        }
        Message::ToggleWatch => {
            app.controller
                .send(WorkerCommand::SetWatching(!app.snap.watching));
            Task::none()
        }
        Message::SendWorker(cmd) => {
            app.controller.send(cmd);
            Task::none()
        }
        Message::AnalyzerFilterChanged(f) => {
            app.analyzer_filter = f;
            app.sync_pinned_order(true);
            Task::none()
        }
        Message::ToggleAnalyzerOnlyRunning(only) => {
            app.analyzer_only_running = only;
            app.sync_pinned_order(true);
            Task::none()
        }
        Message::AnalyzerSortChanged(s) => {
            app.analyzer_sort = s;
            app.sync_pinned_order(true);
            Task::none()
        }
        Message::AnalyzerSearchChanged(v) => {
            app.analyzer_search = v;
            Task::none()
        }
        Message::ResortAnalyzer => {
            app.sync_pinned_order(true);
            Task::none()
        }
        Message::KillFilterChanged(f) => {
            app.kill_filter = f;
            Task::none()
        }
        Message::ToggleKillOnlyRunning(only) => {
            app.kill_only_running = only;
            Task::none()
        }
        Message::KillSearchChanged(v) => {
            app.kill_search = v;
            Task::none()
        }
        Message::ServiceFilterChanged(f) => {
            app.service_filter = f;
            Task::none()
        }
        Message::ToggleServicesOnlyRunning(only) => {
            app.services_only_running = only;
            Task::none()
        }
        Message::ServiceSearchChanged(v) => {
            app.service_search = v;
            Task::none()
        }
        Message::NewGlobalWlChanged(v) => {
            app.new_global_wl = v;
            Task::none()
        }
        Message::SubmitGlobalWl => {
            let name = app.new_global_wl.trim().to_string();
            if !name.is_empty() {
                app.controller.send(WorkerCommand::AddToWhitelist { name });
                app.new_global_wl.clear();
            }
            Task::none()
        }
        Message::SelectGameWl(g) => {
            app.selected_game_wl = g;
            Task::none()
        }
        Message::RemoveDetectedGame(g) => {
            let norm = safety::normalize_process_name(&g);
            app.draft_games
                .retain(|d| safety::normalize_process_name(d) != norm);
            if safety::normalize_process_name(&app.selected_game_wl) == norm {
                app.selected_game_wl.clear();
            }
            app.refresh_view_caches();
            app.controller.send(WorkerCommand::RemoveDetectedGame(g));
            Task::none()
        }
        Message::NewWlGameChanged(v) => {
            app.new_wl_game = v;
            Task::none()
        }
        Message::SubmitNewWlGame => {
            let raw = app.new_wl_game.trim().to_string();
            if raw.is_empty() {
                return Task::none();
            }
            if view_model::is_blocked_launcher_input(&raw) {
                app.push_toast(
                    format!("« {raw} » est un launcher ou outil, pas un jeu."),
                    Tone::Warning,
                );
                return Task::none();
            }
            let norm = safety::normalize_process_name(&raw);
            if !app
                .draft_games
                .iter()
                .any(|g| safety::normalize_process_name(g) == norm)
            {
                app.draft_games.push(raw.clone());
            }
            app.selected_game_wl = raw.clone();
            app.new_wl_game.clear();
            app.refresh_view_caches();
            app.push_toast(
                format!(
                    "Jeu « {} » sélectionné — choisissez les apps à protéger.",
                    view_model::pretty_game_name(&raw)
                ),
                Tone::Accent,
            );
            Task::none()
        }
        Message::WlAppSearchChanged(v) => {
            app.wl_app_search = v;
            Task::none()
        }
        Message::WlAppFilterChanged(f) => {
            app.wl_app_filter = f;
            Task::none()
        }
        Message::ToggleGameWlApp(proc_name, currently_protected) => {
            if let Some(selected) = app.ensure_selected_game() {
                if currently_protected {
                    app.controller.send(WorkerCommand::RemoveGameWhitelist {
                        game: selected.name,
                        process: proc_name,
                    });
                } else {
                    app.controller.send(WorkerCommand::AddGameWhitelist {
                        game: selected.name,
                        process: proc_name,
                    });
                }
            }
            Task::none()
        }
        Message::NewWlProcChanged(v) => {
            app.new_wl_proc = v;
            Task::none()
        }
        Message::SubmitNewWlProc => {
            let proc_name = app.new_wl_proc.trim().to_string();
            if !proc_name.is_empty() {
                if let Some(selected) = app.ensure_selected_game() {
                    app.controller.send(WorkerCommand::AddGameWhitelist {
                        game: selected.name,
                        process: proc_name,
                    });
                    app.new_wl_proc.clear();
                }
            }
            Task::none()
        }
        Message::NewMemExclChanged(v) => {
            app.new_mem_excl = v;
            Task::none()
        }
        Message::SubmitMemExcl => {
            let name = app.new_mem_excl.trim().to_string();
            if !name.is_empty() {
                app.controller.send(WorkerCommand::AddMemoryExclusion(name));
                app.new_mem_excl.clear();
            }
            Task::none()
        }
        Message::DiskFilterChanged(f) => {
            app.disk_filter = f;
            Task::none()
        }
        Message::DiskSearchChanged(v) => {
            app.disk_search = v;
            Task::none()
        }
        Message::NewRelaunchExclChanged(v) => {
            app.new_relaunch_excl = v;
            Task::none()
        }
        Message::SubmitRelaunchExcl => {
            let name = app.new_relaunch_excl.trim().to_string();
            if !name.is_empty() {
                app.controller
                    .send(WorkerCommand::AddRelaunchExclusion(name));
                app.new_relaunch_excl.clear();
            }
            Task::none()
        }
        Message::StartExportConfig => {
            if !app.file_dialog_open {
                app.file_dialog_open = true;
                let tx = app.event_tx.clone();
                std::thread::spawn(move || {
                    let picked = win_utils::pick_export_json_path("dfw-optimizer-config.json");
                    let _ = tx.unbounded_send(AppEvent::ExportPathPicked(picked));
                });
            }
            Task::none()
        }
        Message::StartImportConfig => {
            if !app.file_dialog_open {
                app.file_dialog_open = true;
                let tx = app.event_tx.clone();
                std::thread::spawn(move || {
                    let picked = win_utils::pick_import_json_path();
                    let _ = tx.unbounded_send(AppEvent::ImportPathPicked(picked));
                });
            }
            Task::none()
        }
        Message::UpdateGameProfilePower(game, val) => {
            let mut prof = app
                .snap
                .config
                .find_game_profile(&game)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(game));
            prof.manage_power_plan = val;
            app.controller.send(WorkerCommand::UpsertGameProfile(prof));
            Task::none()
        }
        Message::UpdateGameProfileRam(game, val) => {
            let mut prof = app
                .snap
                .config
                .find_game_profile(&game)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(game));
            prof.clean_ram_on_start = val;
            app.controller.send(WorkerCommand::UpsertGameProfile(prof));
            Task::none()
        }
        Message::UpdateGameProfileNet(game, val) => {
            let mut prof = app
                .snap
                .config
                .find_game_profile(&game)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(game));
            prof.optimize_network = val;
            app.controller.send(WorkerCommand::UpsertGameProfile(prof));
            Task::none()
        }
        Message::UpdateGameProfileDns(game, val) => {
            let mut prof = app
                .snap
                .config
                .find_game_profile(&game)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(game));
            prof.dns_preset = val;
            app.controller.send(WorkerCommand::UpsertGameProfile(prof));
            Task::none()
        }
        Message::UpdateGameProfileRouting(game, val) => {
            let mut prof = app
                .snap
                .config
                .find_game_profile(&game)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(game));
            prof.routing_mode = val;
            app.controller.send(WorkerCommand::UpsertGameProfile(prof));
            Task::none()
        }
        Message::ResetGameProfile(game) => {
            app.controller.send(WorkerCommand::RemoveGameProfile(game));
            Task::none()
        }
    }
}

// -------- Rendu responsive --------

fn view<'a>(app: &'a DfwApp, _id: window::Id) -> Element<'a, Message> {
    let p = app.palette();
    let root = iced::widget::responsive(move |size| view_for_size(app, p, size));
    let base = container(root)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| theme::app_bg(p));

    if app.toasts.is_empty() {
        base.into()
    } else {
        let mut toast_col = column![].spacing(8).align_x(Alignment::End);
        for t in &app.toasts {
            let tone = t.tone;
            toast_col = toast_col.push(
                container(text(t.text.clone()).size(12).color(p.text))
                    .padding([10, 14])
                    .max_width(360)
                    .style(move |_| theme::toast(p, tone)),
            );
        }
        let overlay = container(toast_col)
            .width(Length::Fill)
            .height(Length::Fill)
            .align_x(Horizontal::Right)
            .align_y(Vertical::Bottom)
            .padding(iced::Padding {
                top: 0.0,
                right: 16.0,
                bottom: 16.0,
                left: 16.0,
            });
        stack![base, overlay].into()
    }
}

fn view_for_size<'a>(app: &'a DfwApp, p: Palette, size: Size) -> Element<'a, Message> {
    let narrow = size.width < 660.0;
    let rail = size.width >= 660.0 && size.width < 900.0;
    let content_w = if narrow {
        size.width
    } else if rail {
        size.width - 65.0
    } else {
        size.width - 225.0
    };

    let main_col = column![
        view_telemetry_bar(app, p, content_w),
        widgets::hairline_h(p),
        view_workspace(app, p, content_w),
    ]
    .width(Length::Fill)
    .height(Length::Fill);

    if narrow {
        column![view_topbar(app, p), widgets::hairline_h(p), main_col]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    } else {
        row![
            view_sidebar(app, p, rail),
            widgets::hairline_v(p),
            main_col,
        ]
        .width(Length::Fill)
        .height(Length::Fill)
        .into()
    }
}

fn logo_widget<'a>(app: &'a DfwApp, size: f32) -> Element<'a, Message> {
    let handle = if app.snap.active {
        app.logo_active.clone()
    } else {
        app.logo_idle.clone()
    };
    svg(handle).width(size).height(size).into()
}

// -------- Helpers boutons auto-adaptatifs & tooltips --------

#[derive(Debug, Clone, Copy)]
enum BtnKind {
    Secondary,
    Outline,
    Ghost,
    Danger,
    Kill,
    KillActive,
    Protect,
    ProtectActive,
    Optimize,
    Clean,
    CleanSoft,
    Analyze,
    AnalyzeSoft,
    Restore,
    Pill(bool),
    Seg(bool),
}

#[derive(Debug, Clone, Copy)]
enum BtnSize {
    Compact,
    Regular,
    Large,
}

impl BtnSize {
    fn metrics(self) -> (f32, [f32; 2], f32) {
        match self {
            BtnSize::Compact => (11.5, [5.0, 10.0], 12.0),
            BtnSize::Regular => (12.0, [6.0, 12.0], 13.0),
            BtnSize::Large => (13.0, [11.0, 16.0], 15.0),
        }
    }
}

fn btn_icon_color(p: Palette, kind: BtnKind) -> iced::Color {
    match kind {
        BtnKind::Pill(true) => p.on_accent,
        BtnKind::Danger | BtnKind::Kill => p.danger,
        BtnKind::KillActive => iced::Color::WHITE,
        BtnKind::Protect => p.protect,
        BtnKind::ProtectActive => iced::Color::WHITE,
        BtnKind::Optimize => iced::Color::from_rgb8(4, 19, 9),
        BtnKind::Clean => iced::Color::from_rgb8(26, 16, 4),
        BtnKind::CleanSoft => p.clean,
        BtnKind::Analyze => iced::Color::WHITE,
        BtnKind::AnalyzeSoft => p.analyze,
        BtnKind::Restore => p.restore,
        BtnKind::Ghost => p.text_dim,
        BtnKind::Secondary | BtnKind::Outline | BtnKind::Pill(false) | BtnKind::Seg(_) => p.text,
    }
}

fn btn_style(p: Palette, kind: BtnKind) -> impl Fn(&Theme, button::Status) -> button::Style {
    move |t, s| match kind {
        BtnKind::Secondary => theme::btn_secondary(p)(t, s),
        BtnKind::Outline => theme::btn_outline(p)(t, s),
        BtnKind::Ghost => theme::btn_ghost(p)(t, s),
        BtnKind::Danger | BtnKind::Kill => {
            theme::btn_semantic_soft(p.danger_soft, p.danger, p.danger_border, p.danger, iced::Color::WHITE, 8.0)(t, s)
        }
        BtnKind::KillActive => theme::btn_semantic_solid(p.danger, iced::Color::WHITE, 8.0)(t, s),
        BtnKind::Protect => {
            theme::btn_semantic_soft(p.protect_soft, p.protect, p.protect_border, p.protect, iced::Color::WHITE, 8.0)(t, s)
        }
        BtnKind::ProtectActive => theme::btn_semantic_solid(p.protect, iced::Color::WHITE, 8.0)(t, s),
        BtnKind::Optimize => {
            theme::btn_semantic_solid(p.success, iced::Color::from_rgb8(4, 19, 9), 8.0)(t, s)
        }
        BtnKind::Clean => {
            theme::btn_semantic_solid(p.clean, iced::Color::from_rgb8(26, 16, 4), 8.0)(t, s)
        }
        BtnKind::CleanSoft => theme::btn_semantic_soft(
            p.clean_soft,
            p.clean,
            p.clean_border,
            p.clean,
            iced::Color::from_rgb8(26, 16, 4),
            8.0,
        )(t, s),
        BtnKind::Analyze => theme::btn_semantic_solid(p.analyze, iced::Color::WHITE, 8.0)(t, s),
        BtnKind::AnalyzeSoft => theme::btn_semantic_soft(
            p.analyze_soft,
            p.analyze,
            p.analyze_border,
            p.analyze,
            iced::Color::WHITE,
            8.0,
        )(t, s),
        BtnKind::Restore => theme::btn_semantic_soft(
            p.restore_soft,
            p.restore,
            p.restore_border,
            p.restore,
            iced::Color::from_rgb8(4, 18, 22),
            8.0,
        )(t, s),
        BtnKind::Pill(active) => theme::btn_pill(p, active)(t, s),
        BtnKind::Seg(active) => theme::btn_seg(p, active)(t, s),
    }
}

fn with_tooltip<'a>(
    p: Palette,
    content: impl Into<Element<'a, Message>>,
    tip: impl Into<String>,
    pos: tooltip::Position,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(tip.into()).size(11.5).color(p.text))
            .padding([6, 10])
            .max_width(280.0)
            .style(move |_| theme::tooltip_box(p)),
        pos,
    )
    .gap(6.0)
    .padding(8.0)
    .delay(Duration::from_millis(350))
    .into()
}

#[allow(clippy::too_many_arguments)]
fn text_btn<'a>(
    p: Palette,
    label: impl Into<String>,
    icon_opt: Option<&svg::Handle>,
    kind: BtnKind,
    size: BtnSize,
    fill_width: bool,
    msg: Option<Message>,
    tip: impl Into<String>,
) -> Element<'a, Message> {
    let (font_sz, [py, px], ic_sz) = size.metrics();
    let label_el = text(label.into())
        .size(font_sz)
        .wrapping(text::Wrapping::None)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center);
    let inner: Element<'a, Message> = if let Some(ic) = icon_opt {
        row![
            widgets::icon(ic, ic_sz, btn_icon_color(p, kind)),
            label_el,
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into()
    } else {
        label_el.into()
    };
    let mut box_el = container(inner)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center);
    if fill_width {
        box_el = box_el.width(Length::Fill);
    }
    let btn = button(box_el)
        .width(if fill_width {
            Length::Fill
        } else {
            Length::Shrink
        })
        .height(Length::Shrink)
        .padding([py, px])
        .on_press_maybe(msg)
        .style(btn_style(p, kind));
    let tip_str = tip.into();
    if tip_str.is_empty() {
        btn.into()
    } else {
        with_tooltip(p, btn, tip_str, tooltip::Position::Top)
    }
}

fn icon_square_btn<'a>(
    p: Palette,
    content: impl Into<Element<'a, Message>>,
    size_px: f32,
    danger_icon: bool,
    kind: BtnKind,
    msg: Option<Message>,
    tip: impl Into<String>,
    pos: tooltip::Position,
) -> Element<'a, Message> {
    let centered = container(content)
        .width(Length::Fill)
        .height(Length::Fill)
        .align_x(Horizontal::Center)
        .align_y(Vertical::Center);
    let btn = button(centered)
        .width(size_px)
        .height(size_px)
        .padding(0)
        .on_press_maybe(msg)
        .style(move |t, s| {
            if danger_icon {
                theme::btn_icon_danger(p)(t, s)
            } else {
                btn_style(p, kind)(t, s)
            }
        });
    let tip_str = tip.into();
    if tip_str.is_empty() {
        btn.into()
    } else {
        with_tooltip(p, btn, tip_str, pos)
    }
}

fn nav_items<'a>(
    icons: &'a IconHandles,
) -> [(NavTab, &'a svg::Handle, &'static str, &'static str); 5] {
    [
        (
            NavTab::Dashboard,
            &icons.home,
            "Accueil",
            "Vue d'ensemble, lancement rapide du mode jeu et compteurs globaux.",
        ),
        (
            NavTab::Apps,
            &icons.apps,
            "Applications",
            "Analyser les processus actifs et gérer les listes À fermer et Whitelist.",
        ),
        (
            NavTab::Cleaning,
            &icons.bolt,
            "Nettoyage",
            "Purger la mémoire RAM et nettoyer les fichiers temporaires sur disque.",
        ),
        (
            NavTab::System,
            &icons.chart,
            "Système",
            "Configurer les services Windows, l'alimentation et le réseau.",
        ),
        (
            NavTab::Settings,
            &icons.settings,
            "Paramètres",
            "Thème, privilèges administrateur, mises à jour, relance auto et journal.",
        ),
    ]
}

fn view_sidebar<'a>(app: &'a DfwApp, p: Palette, rail: bool) -> Element<'a, Message> {
    let (status_lbl, status_tone) = app.status_meta();
    let dot_color = match status_tone {
        Tone::Success => p.success,
        Tone::Warning => p.warning,
        _ => p.text_faint,
    };

    let brand: Element<'a, Message> = if rail {
        container(logo_widget(app, 32.0))
            .width(Length::Fill)
            .align_x(Horizontal::Center)
            .into()
    } else {
        row![
            logo_widget(app, 32.0),
            column![
                text("DFWOptimizer").size(14.5).color(p.text),
                row![
                    container(Space::new().width(7).height(7))
                        .style(move |_| theme::dot_box(dot_color)),
                    text(status_lbl).size(11).color(p.text_dim),
                ]
                .spacing(5)
                .align_y(Alignment::Center),
            ]
            .spacing(1),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .padding([2, 4])
        .into()
    };

    let armed = app.cached_armed_kill;

    let mut nav = column![].spacing(4).width(Length::Fill);
    for (tab, ic_handle, label, nav_tip) in nav_items(&app.icons) {
        let active = app.tab == tab;
        let fg = if active { p.accent } else { p.text_dim };
        let content: Element<'a, Message> = if rail {
            container(widgets::icon(ic_handle, 18.0, fg))
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center)
                .into()
        } else {
            let mut r = row![
                widgets::icon(ic_handle, 18.0, fg),
                text(label).size(13).color(fg).width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);
            if tab == NavTab::Apps && armed > 0 {
                r = r.push(widgets::pill_badge(
                    p,
                    armed.to_string(),
                    if active { Tone::Accent } else { Tone::Neutral },
                    false,
                ));
            } else if tab == NavTab::Settings
                && matches!(app.snap.update_status, UpdateStatus::Available(_))
            {
                r = r.push(widgets::pill_badge(
                    p,
                    "MAJ".to_string(),
                    Tone::Accent,
                    false,
                ));
            }
            container(r)
                .width(Length::Fill)
                .align_y(Vertical::Center)
                .into()
        };
        let btn = button(content)
            .width(if rail {
                Length::Fixed(44.0)
            } else {
                Length::Fill
            })
            .height(if rail {
                Length::Fixed(38.0)
            } else {
                Length::Shrink
            })
            .padding(if rail { [0, 0] } else { [9, 11] })
            .on_press(Message::SelectTab(tab))
            .style(theme::btn_nav(p, active));
        nav = nav.push(with_tooltip(
            p,
            btn,
            if rail {
                format!("{label} — {nav_tip}")
            } else {
                nav_tip.to_string()
            },
            tooltip::Position::Right,
        ));
    }

    let has_game = app.snap.detected_game_process.is_some()
        || !app
            .snap
            .detected_game
            .to_ascii_lowercase()
            .contains("aucun jeu");
    let game_fg = if has_game { p.success } else { p.text_dim };
    let game_pill: Element<'a, Message> = if rail {
        with_tooltip(
            p,
            container(widgets::icon(&app.icons.gamepad, 15.0, game_fg))
                .width(44)
                .height(34)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center)
                .style(move |_| theme::game_pill(p, has_game)),
            app.snap.detected_game.clone(),
            tooltip::Position::Right,
        )
    } else {
        let short_game = view_model::truncate_ellipsis(&app.snap.detected_game, 18);
        with_tooltip(
            p,
            container(
                row![
                    widgets::icon(&app.icons.gamepad, 15.0, game_fg),
                    text(short_game)
                        .size(11.5)
                        .color(game_fg)
                        .wrapping(text::Wrapping::None)
                        .width(Length::Fill),
                ]
                .spacing(7)
                .align_y(Alignment::Center),
            )
            .padding([7, 10])
            .width(Length::Fill)
            .clip(true)
            .style(move |_| theme::game_pill(p, has_game)),
            format!("Jeu détecté actuellement : {}", app.snap.detected_game),
            tooltip::Position::Right,
        )
    };

    let watch_pill = widgets::pill_badge(
        p,
        if app.snap.watching { "ON" } else { "OFF" }.to_string(),
        if app.snap.watching {
            Tone::Success
        } else {
            Tone::Neutral
        },
        false,
    );
    let watch_btn = with_tooltip(
        p,
        button(if rail {
            container(watch_pill)
                .width(Length::Fill)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center)
                .into()
        } else {
            Element::from(
                row![
                    text("Surveillance").size(12).color(p.text).width(Length::Fill),
                    watch_pill,
                ]
                .align_y(Alignment::Center),
            )
        })
        .width(if rail {
            Length::Fixed(44.0)
        } else {
            Length::Fill
        })
        .height(Length::Shrink)
        .padding(if rail { [6, 2] } else { [6, 10] })
        .on_press(Message::ToggleWatch)
        .style(theme::btn_secondary(p)),
        if app.snap.watching {
            "Mettre en pause la surveillance passive des jeux."
        } else {
            "Reprendre la surveillance passive des jeux."
        },
        tooltip::Position::Right,
    );

    let cfg_btn = icon_square_btn(
        p,
        widgets::icon(&app.icons.file, 15.0, p.text_dim),
        30.0,
        false,
        BtnKind::Ghost,
        Some(Message::OpenConfig),
        "Ouvrir le fichier config.json dans votre éditeur.",
        tooltip::Position::Right,
    );

    let footer_admin: Element<'a, Message> = if rail {
        let mut col = column![cfg_btn].spacing(4).align_x(Alignment::Center);
        if !app.snap.elevated {
            col = col.push(icon_square_btn(
                p,
                widgets::icon(&app.icons.shield, 15.0, p.warning),
                30.0,
                false,
                BtnKind::Ghost,
                Some(Message::RelaunchAdmin),
                "Relancer DFWOptimizer en administrateur pour activer toutes les fonctions.",
                tooltip::Position::Right,
            ));
        }
        col.into()
    } else {
        let mut r = row![
            text(if app.snap.elevated {
                "Admin actif"
            } else {
                "Non-Admin"
            })
            .size(11)
            .color(if app.snap.elevated {
                p.success
            } else {
                p.warning
            })
            .width(Length::Fill),
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        if !app.snap.elevated {
            r = r.push(icon_square_btn(
                p,
                widgets::icon(&app.icons.shield, 15.0, p.warning),
                30.0,
                false,
                BtnKind::Ghost,
                Some(Message::RelaunchAdmin),
                "Relancer DFWOptimizer en administrateur pour activer toutes les fonctions.",
                tooltip::Position::Top,
            ));
        }
        r.push(cfg_btn).into()
    };

    let footer = column![
        widgets::hairline_h(p),
        game_pill,
        watch_btn,
        footer_admin,
    ]
    .spacing(8)
    .align_x(if rail {
        Alignment::Center
    } else {
        Alignment::Start
    })
    .width(Length::Fill);

    container(
        column![
            brand,
            nav,
            Space::new().height(Length::Fill),
            footer,
        ]
        .spacing(16)
        .align_x(if rail {
            Alignment::Center
        } else {
            Alignment::Start
        })
        .height(Length::Fill),
    )
    .width(if rail { 64 } else { 224 })
    .height(Length::Fill)
    .padding(if rail { [12, 8] } else { [16, 12] })
    .style(move |_| theme::sidebar(p))
    .into()
}

fn view_topbar<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let mut nav = row![].spacing(3).align_y(Alignment::Center);
    for (tab, ic_handle, label, nav_tip) in nav_items(&app.icons) {
        let active = app.tab == tab;
        let fg = if active { p.accent } else { p.text_dim };
        let inner: Element<'a, Message> = if active {
            row![
                widgets::icon(ic_handle, 16.0, fg),
                text(label)
                    .size(12)
                    .color(fg)
                    .wrapping(text::Wrapping::None)
                    .align_x(Horizontal::Center)
                    .align_y(Vertical::Center),
            ]
            .spacing(5)
            .align_y(Alignment::Center)
            .into()
        } else {
            widgets::icon(ic_handle, 16.0, fg)
        };
        let btn = button(
            container(inner)
                .align_x(Horizontal::Center)
                .align_y(Vertical::Center),
        )
        .height(Length::Shrink)
        .padding(if active { [7, 10] } else { [7, 8] })
        .on_press(Message::SelectTab(tab))
        .style(theme::btn_nav(p, active));
        nav = nav.push(with_tooltip(
            p,
            btn,
            format!("{label} — {nav_tip}"),
            tooltip::Position::Bottom,
        ));
    }

    let mut right = row![].spacing(4).align_y(Alignment::Center);
    if !app.snap.elevated {
        right = right.push(icon_square_btn(
            p,
            widgets::icon(&app.icons.shield, 15.0, p.warning),
            30.0,
            false,
            BtnKind::Ghost,
            Some(Message::RelaunchAdmin),
            "Relancer DFWOptimizer en administrateur.",
            tooltip::Position::Bottom,
        ));
    }
    right = right.push(icon_square_btn(
        p,
        widgets::icon(&app.icons.file, 15.0, p.text_dim),
        30.0,
        false,
        BtnKind::Ghost,
        Some(Message::OpenConfig),
        "Ouvrir le fichier config.json.",
        tooltip::Position::Bottom,
    ));

    container(
        row![
            logo_widget(app, 28.0),
            nav,
            Space::new().width(Length::Fill),
            right,
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill),
    )
    .padding([8, 10])
    .width(Length::Fill)
    .style(move |_| theme::elevated_bar(p))
    .into()
}

fn view_telemetry_bar<'a>(app: &'a DfwApp, p: Palette, content_w: f32) -> Element<'a, Message> {
    let m = &app.snap.metrics;
    let ram_pct = m.ram_load_percent.min(100) as f32;
    let ram_val = if m.ram_total_mb > 0 {
        format!("{}%", m.ram_load_percent)
    } else {
        "—".to_string()
    };
    let freed_tag = app
        .snap
        .ram_freed_mb()
        .filter(|&v| v > 0)
        .map(|v| format!(" · +{v} Mo"))
        .unwrap_or_default();
    let ram_sub = if m.ram_total_mb > 0 {
        format!("{} Mo libres{freed_tag}", m.ram_free_mb)
    } else {
        "—".to_string()
    };
    let ram_chip = metric_chip(
        p,
        "RAM".to_string(),
        ram_val,
        ram_pct,
        if m.ram_load_percent > 85 {
            p.warning
        } else {
            p.accent
        },
        ram_sub,
    );

    let cpu_pct = (m.cpu_percent as f32).clamp(0.0, 100.0);
    let cpu_chip = metric_chip(
        p,
        "CPU".to_string(),
        format!("{:.1}%", m.cpu_percent),
        cpu_pct,
        if cpu_pct > 80.0 { p.warning } else { p.success },
        format!("État : {}", app.snap.debounce_state),
    );

    let non_ess = app
        .snap
        .analyzed_apps
        .iter()
        .filter(|a| a.stoppable)
        .count();
    let vram_chip = metric_chip(
        p,
        "VRAM".to_string(),
        m.vram_used_mb
            .map(view_model::format_mb_fr)
            .unwrap_or_else(|| "N/A".to_string()),
        if m.vram_used_mb.is_some() { 35.0 } else { 0.0 },
        p.accent,
        format!("{} · {non_ess} non ess.", m.vram_source),
    );

    let net = &m.net;
    let mut net_lbl = match net.link_type {
        "Ethernet" => "ETH".to_string(),
        "Wi-Fi" => "WI-FI".to_string(),
        _ => "RÉSEAU".to_string(),
    };
    if app.snap.net_active {
        net_lbl.push_str(" · ACTIF");
    }
    let (net_val, net_pct, net_color) = match net.ping_ms {
        Some(ms) => {
            let pct = (((120.0 - ms) / 120.0) * 100.0).clamp(12.0, 100.0) as f32;
            let c = if ms <= 35.0 {
                p.success
            } else if ms <= 75.0 {
                p.accent
            } else {
                p.warning
            };
            (format!("{:.0} ms", ms), pct, c)
        }
        None => (
            if net.link_type == "Hors ligne" {
                "Hors ligne".to_string()
            } else {
                "—".to_string()
            },
            0.0,
            p.accent,
        ),
    };
    let net_sub = format!(
        "↓ {}  ↑ {}",
        view_model::format_rate_fr(net.rx_bytes_per_sec),
        view_model::format_rate_fr(net.tx_bytes_per_sec)
    );
    let net_chip_btn = with_tooltip(
        p,
        button(
            column![
                row![
                    text(net_lbl).size(10.5).color(p.text_faint).width(Length::Fill),
                    text(net_val).size(13.5).color(p.text),
                ]
                .align_y(Alignment::Center),
                widgets::meter_bar(p, net_pct, net_color),
                text(net_sub).size(11).color(p.text_dim).wrapping(text::Wrapping::None),
            ]
            .spacing(4),
        )
        .padding([8, 12])
        .width(Length::Fill)
        .on_press(Message::Goto(NavTab::System, None, None, Some(SystemSubTab::Network)))
        .style(theme::btn_metric_chip(p)),
        "Ouvrir le diagnostic Réseau & Ping.",
        tooltip::Position::Bottom,
    );

    let grid: Element<'a, Message> = if content_w >= 640.0 {
        row![ram_chip, cpu_chip, vram_chip, net_chip_btn]
            .spacing(10)
            .width(Length::Fill)
            .into()
    } else {
        column![
            row![ram_chip, cpu_chip].spacing(8).width(Length::Fill),
            row![vram_chip, net_chip_btn].spacing(8).width(Length::Fill),
        ]
        .spacing(8)
        .width(Length::Fill)
        .into()
    };

    container(container(grid).max_width(MAX_CONTENT_WIDTH).width(Length::Fill))
        .padding(if content_w < 640.0 {
            [8, 10]
        } else {
            [12, 20]
        })
        .width(Length::Fill)
        .align_x(Horizontal::Center)
        .style(move |_| theme::elevated_bar(p))
        .into()
}

fn metric_chip<'a>(
    p: Palette,
    label: String,
    value: String,
    pct: f32,
    fill: iced::Color,
    sub: String,
) -> Element<'a, Message> {
    container(
        column![
            row![
                text(label).size(10.5).color(p.text_faint).width(Length::Fill),
                text(value).size(13.5).color(p.text),
            ]
            .align_y(Alignment::Center),
            widgets::meter_bar(p, pct, fill),
            text(sub).size(11).color(p.text_dim).wrapping(text::Wrapping::None),
        ]
        .spacing(4),
    )
    .padding([8, 12])
    .width(Length::Fill)
    .style(move |_| theme::stat_card(p))
    .into()
}

fn view_workspace<'a>(app: &'a DfwApp, p: Palette, content_w: f32) -> Element<'a, Message> {
    let inner_w = (content_w - 40.0).min(MAX_CONTENT_WIDTH).max(260.0);
    let page = match app.tab {
        NavTab::Dashboard => view_dashboard(app, p, inner_w),
        NavTab::Apps => view_apps_page(app, p, inner_w),
        NavTab::Cleaning => view_cleaning_page(app, p, inner_w),
        NavTab::System => view_system_page(app, p, inner_w),
        NavTab::Settings => view_settings_page(app, p, inner_w),
    };
    let centered = container(container(page).max_width(MAX_CONTENT_WIDTH).width(Length::Fill))
        .padding(if content_w < 640.0 {
            [12, 10]
        } else {
            [20, 20]
        })
        .width(Length::Fill)
        .align_x(Horizontal::Center);

    scrollable(centered)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(theme::scrollable_style(p))
        .into()
}

// -------- Page 1 : Accueil --------

fn view_dashboard<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let (status_lbl, status_tone) = app.status_meta();
    let busy = app.is_busy();
    let stats = &app.snap.lifetime_stats;
    let free_pct = 100u32.saturating_sub(app.snap.metrics.ram_load_percent);
    let kill_count = app.cached_armed_kill;
    let wl_global = app.snap.config.whitelist_processes.len();
    let wl_game = app.snap.config.game_whitelists.len();
    let excl = app.snap.config.relaunch_exclusions.len();

    let hero_copy = column![
        widgets::pill_badge(p, status_lbl.to_string(), status_tone, true),
        text(if app.snap.active {
            "Votre PC est optimisé pour le jeu"
        } else {
            "Prêt à optimiser votre session"
        })
        .size(21)
        .color(p.text),
        row![
            text(format!("Détection : {}", app.snap.detected_game)).size(12).color(p.text_dim),
            text(format!(
                "Mode auto : {}",
                if app.snap.config.auto_optimize_on_game_start {
                    "activé"
                } else {
                    "désactivé"
                }
            ))
            .size(12)
            .color(p.text_dim),
            text(format!(
                "Relance : {}",
                if app.snap.config.relaunch_all_closed_apps {
                    format!("ON ({excl} excl.)")
                } else {
                    "OFF".to_string()
                }
            ))
            .size(12)
            .color(p.text_dim),
        ]
        .spacing(14)
        .wrap(),
    ]
    .spacing(8)
    .width(Length::Fill);

    let primary_btn = if app.snap.active {
        text_btn(
            p,
            "Désactiver & Restaurer",
            Some(&app.icons.stop),
            BtnKind::KillActive,
            BtnSize::Large,
            true,
            Some(Message::SendWorker(WorkerCommand::RestoreNow)),
            "Ferme le mode jeu, relance les apps du snapshot et restaure Windows.",
        )
    } else {
        text_btn(
            p,
            "Activer le mode jeu",
            Some(&app.icons.play),
            BtnKind::Optimize,
            BtnSize::Large,
            true,
            Some(Message::SendWorker(WorkerCommand::ActivateNow)),
            "Capture un snapshot exact, ferme les apps armées, stoppe les services et applique le mode jeu.",
        )
    };

    let optimize_btn = text_btn(
        p,
        "Optimiser sans fermer d'app",
        Some(&app.icons.bolt),
        BtnKind::CleanSoft,
        BtnSize::Large,
        true,
        (!busy).then_some(Message::SendWorker(WorkerCommand::OptimizeAll)),
        "Nettoie RAM, VRAM, réseau et disque sans fermer aucune application.",
    );

    let hero_actions = column![primary_btn, optimize_btn]
        .spacing(10)
        .width(if inner_w >= 680.0 {
            Length::Fixed(284.0)
        } else {
            Length::Fill
        });

    let hero_inner: Element<'a, Message> = if inner_w >= 680.0 {
        row![hero_copy, hero_actions]
            .spacing(20)
            .align_y(Alignment::Center)
            .into()
    } else {
        column![hero_copy, hero_actions].spacing(16).into()
    };

    let active_flag = app.snap.active;
    let hero = container(hero_inner)
        .padding(if inner_w < 540.0 { 16 } else { 22 })
        .width(Length::Fill)
        .style(move |_| theme::hero_card(p, active_flag));

    // KPI grid (4 -> 2 -> 1)
    let c1 = widgets::stat_card(
        p,
        "STOCKAGE LIBÉRÉ",
        view_model::format_bytes_fr(stats.disk_bytes_freed),
        app.snap
            .disk_last_freed_bytes
            .filter(|&b| b > 0)
            .map(|b| format!("Dernier : {}", view_model::format_bytes_fr(b)))
            .unwrap_or_else(|| "Depuis le début".to_string()),
    );
    let c2 = widgets::stat_card(
        p,
        "RAM LIBÉRÉE",
        view_model::format_mb_fr(stats.ram_mb_freed),
        "Depuis le début".to_string(),
    );
    let c3 = widgets::stat_card(
        p,
        "APPS FERMÉES",
        stats.apps_closed.to_string(),
        "Depuis le début".to_string(),
    );
    let c4 = widgets::stat_card(
        p,
        "RAM LIBRE ACTUELLE",
        format!("{free_pct}%"),
        format!(
            "{} / {} Mo",
            app.snap.metrics.ram_free_mb, app.snap.metrics.ram_total_mb
        ),
    );
    let kpis: Element<'a, Message> = if inner_w >= 820.0 {
        row![c1, c2, c3, c4].spacing(12).width(Length::Fill).into()
    } else if inner_w >= 430.0 {
        column![
            row![c1, c2].spacing(10).width(Length::Fill),
            row![c3, c4].spacing(10).width(Length::Fill),
        ]
        .spacing(10)
        .into()
    } else {
        column![c1, c2, c3, c4].spacing(10).into()
    };

    // Protection & règles actives
    let quick_tile = |val: usize, lbl: &'static str, tip: &'static str, msg: Message| -> Element<'a, Message> {
        with_tooltip(
            p,
            button(
                column![
                    text(val.to_string()).size(17).color(p.text),
                    text(lbl).size(11.5).color(p.text_dim),
                ]
                .spacing(3),
            )
            .padding([11, 12])
            .width(Length::Fill)
            .on_press(msg)
            .style(theme::btn_quick_tile(p)),
            tip,
            tooltip::Position::Top,
        )
    };

    let prot_card = container(
        column![
            text("Protection & règles actives").size(14).color(p.text),
            row![
                quick_tile(
                    kill_count,
                    "Apps armées à fermer",
                    "Ouvrir la liste des applications fermées pendant le mode jeu.",
                    Message::Goto(NavTab::Apps, Some(AppsSubTab::Kill), None, None)
                ),
                quick_tile(
                    wl_game,
                    "Whitelists par jeu",
                    "Choisir quelles applications garder ouvertes pour chaque jeu.",
                    Message::Goto(NavTab::Apps, Some(AppsSubTab::GameWhitelist), None, None)
                ),
            ]
            .spacing(8),
            row![
                quick_tile(
                    wl_global,
                    "Whitelist globale",
                    "Ouvrir la liste des applications protégées pour tous les jeux.",
                    Message::Goto(NavTab::Apps, Some(AppsSubTab::Whitelist), None, None)
                ),
                quick_tile(
                    excl,
                    "Exclusions de relance",
                    "Gérer les applications qui ne seront jamais relancées en fin de session.",
                    Message::Goto(NavTab::Settings, None, None, None)
                ),
            ]
            .spacing(8),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let quick_card = container(
        column![
            row![
                text("Actions rapides").size(14).color(p.text).width(Length::Fill),
                container(text("Ctrl+Shift+M").size(10.5).font(FONT_MONO).color(p.text_dim))
                    .padding([2, 6])
                    .style(move |_| theme::segmented_wrap(p)),
            ]
            .align_y(Alignment::Center),
            text("« Activer le mode jeu » ferme les apps armées (sans nettoyer le disque). « Optimiser » nettoie RAM, VRAM, réseau et disque sans fermer d'application.")
                .size(12)
                .color(p.text_dim),
            row![
                text_btn(
                    p,
                    "Nettoyer RAM",
                    Some(&app.icons.bolt),
                    BtnKind::CleanSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.memory_clean_in_progress).then_some(Message::SendWorker(
                        WorkerCommand::CleanMemoryNow("manuel (GUI)".to_string())
                    )),
                    "Purge immédiatement les zones mémoire activées (Ctrl+Shift+M).",
                ),
                text_btn(
                    p,
                    "Nettoyeur disque",
                    None,
                    BtnKind::CleanSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::Goto(NavTab::Cleaning, None, Some(CleanSubTab::Disk), None)),
                    "Ouvrir le nettoyeur disque Winapp2 / Windows COM.",
                ),
                text_btn(
                    p,
                    "Tester réseau",
                    Some(&app.icons.search),
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::AnalyzeNetworkNow)),
                    "Mesurer la latence, la perte de paquets, les DNS et le Path MTU.",
                ),
                text_btn(
                    p,
                    "Simulation",
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RunDryRun)),
                    "Simuler le mode jeu sans fermer aucun processus ni service (résultat dans le journal).",
                ),
                small_btn(
                    p,
                    "config.json",
                    Some(Message::OpenConfig),
                    "Ouvrir le fichier de configuration config.json.",
                ),
            ]
            .spacing(8)
            .wrap(),
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let bottom: Element<'a, Message> = if inner_w >= 720.0 {
        row![prot_card, quick_card].spacing(14).width(Length::Fill).into()
    } else {
        column![prot_card, quick_card].spacing(14).into()
    };

    let snapshot_card: Option<Element<'a, Message>> = app.snap.active_snapshot.as_ref().map(|snap| {
        let mut chips = row![].spacing(6);
        for a in &snap.apps {
            let (tag, tone) = if a.excluded_from_relaunch {
                ("exclu relance", Tone::Warning)
            } else if a.had_visible_window {
                ("fenêtre", Tone::Success)
            } else {
                ("arrière-plan", Tone::Restore)
            };
            chips = chips.push(widgets::pill_badge(
                p,
                format!("{} · {tag}", a.display_name),
                tone,
                false,
            ));
        }
        for svc in &snap.services {
            chips = chips.push(widgets::pill_badge(
                p,
                format!("svc:{svc}"),
                Tone::Neutral,
                false,
            ));
        }
        container(
            column![
                row![
                    text("Snapshot de session active").size(14).color(p.text).width(Length::Fill),
                    widgets::pill_badge(
                        p,
                        format!("{} app(s) · {} service(s)", snap.apps.len(), snap.services.len()),
                        Tone::Success,
                        true,
                    ),
                ]
                .align_y(Alignment::Center),
                text("Tout ce qui était ouvert ou actif avant le mode jeu est figé ici et sera restauré exactement à l'arrêt (hors exclusions « Ne pas relancer »).")
                    .size(11.5)
                    .color(p.text_dim),
                chips.wrap(),
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
    });

    let mut page = column![].spacing(14).width(Length::Fill);
    if let Some(banner) = view_update_banner(app, p) {
        page = page.push(banner);
    }
    page = page.push(hero).push(kpis);
    if let Some(sc) = snapshot_card {
        page = page.push(sc);
    }
    page.push(bottom)
        .push(view_session_history_card(app, p))
        .into()
}

fn view_session_history_card<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let count = app.snap.session_history.len();
    let header = row![
        row![
            text("Historique des sessions").size(14).color(p.text),
            widgets::pill_badge(p, count.to_string(), Tone::Neutral, false),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        text_btn(
            p,
            "Effacer",
            Some(&app.icons.trash),
            BtnKind::Ghost,
            BtnSize::Compact,
            false,
            (count > 0).then_some(Message::SendWorker(WorkerCommand::ClearSessionHistory)),
            "Supprimer toutes les sessions enregistrées dans session_history.json.",
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body: Element<'a, Message> = if app.snap.session_history.is_empty() {
        widgets::empty_state(
            p,
            "Aucune session enregistrée. Les sessions terminées du mode jeu apparaîtront ici."
                .to_string(),
        )
    } else {
        let mut col = column![].spacing(6).width(Length::Fill);
        for entry in app.snap.session_history.iter().take(5) {
            let label = entry
                .game_name
                .as_deref()
                .map(view_model::pretty_game_name)
                .unwrap_or_else(|| entry.reason.clone());
            let mut left = row![
                text(label).size(12.5).color(p.text),
                widgets::pill_badge(
                    p,
                    view_model::format_duration_fr(entry.duration_secs),
                    Tone::Neutral,
                    false,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center);
            if let Some(ref prof) = entry.profile_applied {
                left = left.push(widgets::pill_badge(
                    p,
                    format!("Profil {}", view_model::pretty_game_name(prof)),
                    Tone::Analyze,
                    false,
                ));
            }
            let status_badge = if entry.restore_failures == 0 {
                widgets::pill_badge(p, "OK".to_string(), Tone::Success, false)
            } else {
                widgets::pill_badge(
                    p,
                    format!("{} échec(s)", entry.restore_failures),
                    Tone::Warning,
                    false,
                )
            };
            let stats_line = format!(
                "+{} Mo · {} fermée(s) · {} relancée(s) · {} svc",
                entry.ram_freed_mb,
                entry.apps_closed,
                entry.apps_relaunched,
                entry.services_stopped
            );
            col = col.push(
                container(
                    row![
                        left.width(Length::Fill).wrap(),
                        text(stats_line).size(11.5).color(p.text_dim),
                        status_badge,
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([8, 12])
                .width(Length::Fill)
                .style(move |_| theme::list_row(p, false, entry.restore_failures > 0)),
            );
        }
        col.into()
    };

    container(column![header, body].spacing(10))
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

fn view_update_banner<'a>(app: &'a DfwApp, p: Palette) -> Option<Element<'a, Message>> {
    match &app.snap.update_status {
        UpdateStatus::Available(rel) => {
            let size_mb = rel.gui_size as f64 / (1024.0 * 1024.0);
            Some(
                container(
                    row![
                        column![
                            row![
                                widgets::pill_badge(p, "MAJ disponible".to_string(), Tone::Accent, true),
                                text(format!("Version {} ({size_mb:.2} Mo)", rel.display_version))
                                    .size(13)
                                    .color(p.text),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center)
                            .wrap(),
                            text(if rel.notes_summary.is_empty() {
                                "Téléchargement HTTPS sécurisé + vérification SHA-256 + remplacement atomique."
                                    .to_string()
                            } else {
                                rel.notes_summary.clone()
                            })
                            .size(11.5)
                            .color(p.text_dim),
                        ]
                        .spacing(4)
                        .width(Length::Fill),
                        text_btn(
                            p,
                            "Installer et redémarrer",
                            None,
                            BtnKind::Analyze,
                            BtnSize::Regular,
                            false,
                            Some(Message::SendWorker(WorkerCommand::InstallUpdateAndRestart)),
                            "Télécharge, vérifie le SHA-256, remplace l'exécutable et relance l'app.",
                        ),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                )
                .padding([12, 16])
                .width(Length::Fill)
                .style(move |_| theme::alert(p, Tone::Accent))
                .into(),
            )
        }
        UpdateStatus::Downloading {
            version,
            downloaded_bytes,
            total_bytes,
        } => {
            let pct = if *total_bytes > 0 {
                ((*downloaded_bytes as f64 / *total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };
            Some(
                container(
                    column![
                        row![
                            text(format!(
                                "Téléchargement de la mise à jour {version} ({:.0}%)",
                                pct
                            ))
                            .size(12.5)
                            .color(p.text)
                            .width(Length::Fill),
                            text(format!(
                                "{} / {}",
                                view_model::format_bytes_fr(*downloaded_bytes),
                                view_model::format_bytes_fr(*total_bytes)
                            ))
                            .size(11.5)
                            .color(p.text_dim),
                            text_btn(
                                p,
                                "Annuler",
                                None,
                                BtnKind::Outline,
                                BtnSize::Compact,
                                false,
                                Some(Message::SendWorker(WorkerCommand::CancelUpdateDownload)),
                                "Interrompre le téléchargement de la mise à jour.",
                            ),
                        ]
                        .spacing(10)
                        .align_y(Alignment::Center),
                        widgets::meter_bar(p, pct, p.accent),
                    ]
                    .spacing(8),
                )
                .padding([12, 16])
                .width(Length::Fill)
                .style(move |_| theme::alert(p, Tone::Accent))
                .into(),
            )
        }
        UpdateStatus::Applying { version } => Some(
            container(
                text(format!(
                    "Application de la mise à jour {version} et redémarrage automatique…"
                ))
                .size(12.5)
                .color(p.accent),
            )
            .padding([12, 16])
            .width(Length::Fill)
            .style(move |_| theme::alert(p, Tone::Accent))
            .into(),
        ),
        _ => None,
    }
}

fn small_btn<'a>(
    p: Palette,
    label: &'static str,
    msg: Option<Message>,
    tip: &'static str,
) -> Element<'a, Message> {
    text_btn(p, label, None, BtnKind::Secondary, BtnSize::Regular, false, msg, tip)
}

fn small_btn_icon<'a>(
    p: Palette,
    ic: &svg::Handle,
    label: &'static str,
    msg: Option<Message>,
    tip: &'static str,
) -> Element<'a, Message> {
    text_btn(
        p,
        label,
        Some(ic),
        BtnKind::Secondary,
        BtnSize::Regular,
        false,
        msg,
        tip,
    )
}

fn seg_button<'a>(
    p: Palette,
    label: String,
    active: bool,
    msg: Message,
    tip: &'static str,
) -> Element<'a, Message> {
    text_btn(
        p,
        label,
        None,
        BtnKind::Seg(active),
        BtnSize::Compact,
        false,
        Some(msg),
        tip,
    )
}

// -------- Page 2 : Applications --------

fn view_apps_page<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let header = column![
        text("Applications").size(19).color(p.text),
        text("Contrôlez passivement vos applications, la liste à fermer et les protections par jeu.")
            .size(12.5)
            .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                "Analyse".to_string(),
                app.sub_apps == AppsSubTab::Analyze,
                Message::SelectAppsSub(AppsSubTab::Analyze),
                "Inspecter les applications en cours et leur consommation RAM / CPU / VRAM.",
            ),
            seg_button(
                p,
                format!("À fermer ({})", app.snap.config.kill_processes.len()),
                app.sub_apps == AppsSubTab::Kill,
                Message::SelectAppsSub(AppsSubTab::Kill),
                "Gérer les applications fermées automatiquement pendant le mode jeu.",
            ),
            seg_button(
                p,
                format!("Whitelist ({})", app.snap.config.whitelist_processes.len()),
                app.sub_apps == AppsSubTab::Whitelist,
                Message::SelectAppsSub(AppsSubTab::Whitelist),
                "Applications protégées pour tous les jeux (ne seront jamais fermées).",
            ),
            seg_button(
                p,
                format!(
                    "Profils & Whitelist ({})",
                    app.snap
                        .config
                        .game_whitelists
                        .iter()
                        .map(|g| safety::normalize_process_name(&g.game))
                        .chain(
                            app.snap
                                .config
                                .game_profiles
                                .iter()
                                .map(|g| safety::normalize_process_name(&g.game))
                        )
                        .collect::<HashSet<_>>()
                        .len()
                ),
                app.sub_apps == AppsSubTab::GameWhitelist,
                Message::SelectAppsSub(AppsSubTab::GameWhitelist),
                "Configurer le profil d'optimisation et les applications protégées pour chaque jeu.",
            ),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let body = match app.sub_apps {
        AppsSubTab::Analyze => view_analyzer(app, p, inner_w),
        AppsSubTab::Kill => view_kill_list(app, p, inner_w),
        AppsSubTab::Whitelist => view_global_whitelist(app, p),
        AppsSubTab::GameWhitelist => view_game_whitelist(app, p, inner_w),
    };

    column![header, subtabs, body].spacing(14).width(Length::Fill).into()
}

fn view_analyzer<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let filters = container(
        row![
            seg_button(
                p,
                "Non ess.".to_string(),
                app.analyzer_filter == AnalyzerFilter::NonEssential,
                Message::AnalyzerFilterChanged(AnalyzerFilter::NonEssential),
                "Afficher les applications non essentielles, STK et suivies (même inactives).",
            ),
            seg_button(
                p,
                "Kill ON".to_string(),
                app.analyzer_filter == AnalyzerFilter::Armed,
                Message::AnalyzerFilterChanged(AnalyzerFilter::Armed),
                "Afficher uniquement les applications actuellement armées à fermer.",
            ),
            seg_button(
                p,
                "Sans Kill".to_string(),
                app.analyzer_filter == AnalyzerFilter::NotArmed,
                Message::AnalyzerFilterChanged(AnalyzerFilter::NotArmed),
                "Afficher toutes les applications non protégées qui n'ont pas Kill ON.",
            ),
            seg_button(
                p,
                "Toutes".to_string(),
                app.analyzer_filter == AnalyzerFilter::All,
                Message::AnalyzerFilterChanged(AnalyzerFilter::All),
                "Afficher tous les processus connus et détectés sur la machine.",
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let sorts = container(
        row![
            seg_button(p, "Impact".to_string(), app.analyzer_sort == AnalyzerSort::Impact, Message::AnalyzerSortChanged(AnalyzerSort::Impact), "Trier par score d'impact global (RAM, CPU et VRAM)."),
            seg_button(p, "RAM".to_string(), app.analyzer_sort == AnalyzerSort::Ram, Message::AnalyzerSortChanged(AnalyzerSort::Ram), "Trier par mémoire RAM utilisée décroissante."),
            seg_button(p, "CPU".to_string(), app.analyzer_sort == AnalyzerSort::Cpu, Message::AnalyzerSortChanged(AnalyzerSort::Cpu), "Trier par utilisation CPU décroissante."),
            seg_button(p, "GPU".to_string(), app.analyzer_sort == AnalyzerSort::Gpu, Message::AnalyzerSortChanged(AnalyzerSort::Gpu), "Trier par VRAM et GPU décroissants."),
            seg_button(p, "Nom".to_string(), app.analyzer_sort == AnalyzerSort::Name, Message::AnalyzerSortChanged(AnalyzerSort::Name), "Trier par ordre alphabétique."),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let search = text_input("Filtrer...", &app.analyzer_search)
        .on_input(Message::AnalyzerSearchChanged)
        .padding([6, 10])
        .size(12)
        .width(Length::Fixed(180.0))
        .style(theme::text_input_style(p));

    let only_running_toggle = with_tooltip(
        p,
        iced::widget::toggler(app.analyzer_only_running)
            .size(18)
            .label("Afficher seulement les processus en cours")
            .text_size(11.5)
            .on_toggle(Message::ToggleAnalyzerOnlyRunning)
            .style(theme::toggler_style(p)),
        "Décoché par défaut : garde toutes les applications STK, vues et configurées visibles même fermées.",
        tooltip::Position::Top,
    );

    let toolbar = column![
        row![
            filters,
            sorts,
            search,
            text_btn(
                p,
                "Réordonner",
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::ResortAnalyzer),
                "Réappliquer le tri sélectionné sur la liste figée.",
            ),
            text_btn(
                p,
                "Armer tous les STK",
                Some(&app.icons.bolt),
                BtnKind::Kill,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ArmAllStk {
                    skip_voice_and_overlays: true,
                })),
                "Active automatiquement tous les processus Safe To Kill (hors Whitelist, Discord, Spotify et overlays).",
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        only_running_toggle,
    ]
    .spacing(8);

    let q = app.analyzer_search.trim().to_ascii_lowercase();
    let mut rows = column![].spacing(6).width(Length::Fill);
    let mut count = 0usize;
    for key in &app.pinned_order {
        let Some(a) = app
            .cached_analyzer_catalog
            .iter()
            .find(|x| &x.normalized_name == key)
        else {
            continue;
        };
        if !q.is_empty()
            && !a.display_name.to_ascii_lowercase().contains(&q)
            && !a.name.to_ascii_lowercase().contains(&q)
            && !a.app_role.to_ascii_lowercase().contains(&q)
        {
            continue;
        }
        count += 1;
        let is_protected = matches!(a.status, AppStopStatus::Protected(_));
        let tone = match a.status {
            AppStopStatus::KillEnabled => Tone::Danger,
            AppStopStatus::Whitelisted => Tone::Protect,
            AppStopStatus::StoppableCandidate => Tone::Warning,
            AppStopStatus::Protected(_) => Tone::Danger,
            _ => Tone::Neutral,
        };
        let title = if a.running && a.instance_count > 1 {
            format!("{} ({})", a.display_name, a.instance_count)
        } else {
            a.display_name.clone()
        };
        let sub = format!("{} · {}", a.app_role, a.name);
        let vram_str = if a.vram_mb > 0 {
            format!("{} Mo VRAM", a.vram_mb)
        } else {
            "—".to_string()
        };
        let mut actions = row![].spacing(6).align_y(Alignment::Center);
        if !is_protected {
            if matches!(a.status, AppStopStatus::Whitelisted) {
                actions = actions.push(text_btn(
                    p,
                    "Retirer WL",
                    None,
                    BtnKind::ProtectActive,
                    BtnSize::Compact,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RemoveFromWhitelist {
                        name: a.name.clone(),
                    })),
                    "Retirer cette application de la whitelist globale.",
                ));
            } else {
                let kill_on = matches!(a.status, AppStopStatus::KillEnabled);
                actions = actions
                    .push(text_btn(
                        p,
                        if kill_on { "Kill ON" } else { "+ Kill" },
                        None,
                        if kill_on {
                            BtnKind::KillActive
                        } else {
                            BtnKind::Kill
                        },
                        BtnSize::Compact,
                        false,
                        Some(Message::SendWorker(WorkerCommand::ToggleKillByName {
                            name: a.name.clone(),
                            category: a.suggested_category,
                        })),
                        if kill_on {
                            "Désactiver la fermeture automatique de cette application."
                        } else {
                            "Ajouter ou activer la fermeture de cette application pendant le mode jeu."
                        },
                    ))
                    .push(text_btn(
                        p,
                        "+ WL",
                        None,
                        BtnKind::Protect,
                        BtnSize::Compact,
                        false,
                        Some(Message::SendWorker(WorkerCommand::AddToWhitelist {
                            name: a.name.clone(),
                        })),
                        "Protéger cette application dans la whitelist globale (ne jamais fermer).",
                    ));
            }
        }

        let mut badges_row = row![
            text(title).size(12.5).color(p.text),
            widgets::pill_badge(p, a.status.short_label().to_string(), tone, false),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if let Some(stk) = safety::safe_to_kill_process_info(&a.name) {
            badges_row = badges_row.push(with_tooltip(
                p,
                widgets::pill_badge(p, "STK".to_string(), Tone::Success, false),
                format!("Safe To Kill (Valorant / Steam) : {}", stk.reason_fr),
                tooltip::Position::Top,
            ));
        }

        let main_info = row![
            widgets::avatar_tile(&a.name, &a.display_name, 28.0),
            column![
                badges_row,
                text(sub).size(11).font(FONT_MONO).color(p.text_dim),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let metrics_row: Element<'a, Message> = if a.running {
            row![
                text(format!("{} Mo", a.ram_mb)).size(11.5).color(p.text),
                text(format!("{:.1}% CPU", a.cpu_percent))
                    .size(11.5)
                    .color(p.text_dim),
                text(vram_str).size(11.5).color(p.text_dim),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .into()
        } else {
            widgets::pill_badge(p, "Inactif".to_string(), Tone::Neutral, false)
        };

        let line: Element<'a, Message> = if inner_w >= 760.0 {
            row![main_info, metrics_row, actions]
                .spacing(10)
                .align_y(Alignment::Center)
                .into()
        } else {
            column![
                main_info,
                row![metrics_row, Space::new().width(Length::Fill), actions]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .wrap(),
            ]
            .spacing(8)
            .into()
        };

        rows = rows.push(
            container(line)
                .padding([9, 12])
                .width(Length::Fill)
                .style(move |_| theme::list_row(p, false, is_protected)),
        );
    }

    let list_el: Element<'a, Message> = if count == 0 {
        widgets::empty_state(
            p,
            if q.is_empty() {
                "Aucune application à afficher pour ce filtre.".to_string()
            } else {
                "Aucune application ne correspond à la recherche.".to_string()
            },
        )
    } else {
        rows.into()
    };

    container(column![toolbar, list_el].spacing(12))
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

fn view_kill_list<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let rules = &app.cached_kill_rules;
    let excl_count = rules
        .iter()
        .filter(|r| !r.non_relaunchable && r.relaunch_excluded)
        .count();

    let kill_filters = container(
        row![
            seg_button(
                p,
                "Toutes".to_string(),
                app.kill_filter == KillListFilter::All,
                Message::KillFilterChanged(KillListFilter::All),
                "Afficher toutes les règles de la liste À fermer.",
            ),
            seg_button(
                p,
                "Kill ON".to_string(),
                app.kill_filter == KillListFilter::Armed,
                Message::KillFilterChanged(KillListFilter::Armed),
                "Afficher uniquement les applications armées à fermer.",
            ),
            seg_button(
                p,
                format!("Ne pas relancer ({excl_count})"),
                app.kill_filter == KillListFilter::ExcludedRelaunch,
                Message::KillFilterChanged(KillListFilter::ExcludedRelaunch),
                "Afficher uniquement les applications exclues de la relance automatique.",
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let toolbar = column![
        row![
            with_tooltip(
                p,
                iced::widget::toggler(app.snap.config.relaunch_all_closed_apps)
                    .size(20)
                    .label("Relancer le snapshot auto")
                    .on_toggle(|_| Message::SendWorker(WorkerCommand::ToggleAutoRelaunchAll))
                    .style(theme::toggler_style(p)),
                "Quand activé, tout ce qui était lancé avant le mode jeu (premier plan ou arrière-plan) est relancé à la fin sauf « Ne pas relancer ».",
                tooltip::Position::Top,
            ),
            kill_filters,
            text_btn(
                p,
                "Tout relancer",
                Some(&app.icons.check),
                BtnKind::Restore,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::SetAllRelaunch(true))),
                "Vide la liste « Ne pas relancer » pour tout relancer automatiquement.",
            ),
            text_btn(
                p,
                "Armer tous les STK",
                Some(&app.icons.bolt),
                BtnKind::Kill,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ArmAllStk {
                    skip_voice_and_overlays: true,
                })),
                "Active automatiquement tous les processus Safe To Kill (hors Whitelist, Discord, Spotify et overlays).",
            ),
            text_input("Rechercher une app...", &app.kill_search)
                .on_input(Message::KillSearchChanged)
                .padding([6, 10])
                .size(12)
                .width(Length::Fixed(190.0))
                .style(theme::text_input_style(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        with_tooltip(
            p,
            iced::widget::toggler(app.kill_only_running)
                .size(18)
                .label("Afficher seulement les applications en cours")
                .text_size(11.5)
                .on_toggle(Message::ToggleKillOnlyRunning)
                .style(theme::toggler_style(p)),
            "Décoché par défaut : conserve toutes vos règles visibles même fermées.",
            tooltip::Position::Top,
        ),
    ]
    .spacing(8);

    let q = app.kill_search.trim().to_ascii_lowercase();
    let mut list = column![].spacing(6).width(Length::Fill);
    let mut count = 0usize;
    for r in rules {
        if app.kill_only_running && !r.running {
            continue;
        }
        match app.kill_filter {
            KillListFilter::Armed if !(r.enabled && !r.denied && !r.whitelisted) => continue,
            KillListFilter::ExcludedRelaunch if !(!r.non_relaunchable && r.relaunch_excluded) => {
                continue
            }
            _ => {}
        }
        if !q.is_empty()
            && !r.name.to_ascii_lowercase().contains(&q)
            && !r.display_name.to_ascii_lowercase().contains(&q)
        {
            continue;
        }
        count += 1;
        let sw_on = r.enabled && !r.denied && !r.whitelisted;
        let sw = iced::widget::toggler(sw_on)
            .size(20)
            .on_toggle_maybe(
                (!r.denied && !r.whitelisted)
                    .then_some(move |_| Message::SendWorker(WorkerCommand::ToggleProcess(r.idx))),
            )
            .style(theme::toggler_style(p));
        let sub = if let Some(reason) = r.denied_reason {
            format!("{} · Protégé : {reason}", r.name)
        } else if r.whitelisted {
            format!("{} · Dans la whitelist globale", r.name)
        } else if r.running {
            let v = if r.vram_mb > 0 {
                format!(" · {} Mo VRAM", r.vram_mb)
            } else {
                String::new()
            };
            format!("{} · En cours · {} Mo RAM{v}", r.name, r.ram_mb)
        } else {
            format!("{} · Inactif", r.name)
        };
        let cat = match r.category {
            ResourceCategory::Ram => "RAM",
            ResourceCategory::Cpu => "CPU",
            ResourceCategory::Gpu => "GPU",
        };
        let rel_el: Element<'a, Message> = if r.non_relaunchable {
            widgets::pill_badge(p, "Helper / OS".to_string(), Tone::Neutral, false)
        } else if !app.snap.config.relaunch_all_closed_apps {
            widgets::pill_badge(p, "Relance OFF".to_string(), Tone::Neutral, false)
        } else if r.relaunch_excluded {
            text_btn(
                p,
                "Exclu relance",
                None,
                BtnKind::CleanSoft,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::ToggleRelaunch(r.idx))),
                "Cette app est exclue de la relance. Cliquer pour la relancer automatiquement si ouverte avant le mode jeu.",
            )
        } else {
            text_btn(
                p,
                "Ne pas relancer",
                None,
                BtnKind::Outline,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::ToggleRelaunch(r.idx))),
                "Par défaut tout ce qui était ouvert est relancé. Cliquer pour ne PAS relancer cette app.",
            )
        };

        let mut title_row = row![
            text(r.display_name.clone()).size(12.5).color(p.text),
            widgets::pill_badge(p, cat.to_string(), Tone::Neutral, false),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if r.safe_to_kill {
            title_row = title_row.push(with_tooltip(
                p,
                widgets::pill_badge(p, "STK".to_string(), Tone::Success, false),
                format!(
                    "Safe To Kill (Valorant / Steam) : {}",
                    r.stk_reason.unwrap_or("Sans risque à fermer en jeu.")
                ),
                tooltip::Position::Top,
            ));
        }

        let left = row![
            sw,
            widgets::avatar_tile(&r.name, &r.display_name, 28.0),
            column![
                title_row,
                text(sub).size(11).color(p.text_dim),
            ]
            .spacing(2)
            .width(Length::Fill),
        ]
        .spacing(10)
        .align_y(Alignment::Center)
        .width(Length::Fill);

        let wl_name = r.name.clone();
        let wl_cmd = if r.whitelisted {
            WorkerCommand::RemoveFromWhitelist { name: wl_name }
        } else {
            WorkerCommand::AddToWhitelist { name: wl_name }
        };
        let mut actions = row![
            text_btn(
                p,
                if r.force_kill { "Force" } else { "Doux" },
                None,
                if r.force_kill {
                    BtnKind::Kill
                } else {
                    BtnKind::Secondary
                },
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::ToggleForceKill(r.idx))),
                if r.force_kill {
                    "Mode forcé actif : passer en fermeture douce (WM_CLOSE)."
                } else {
                    "Mode doux actif : passer en arrêt forcé si l'application refuse de se fermer."
                },
            ),
            rel_el,
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if !r.non_relaunchable {
            actions = actions.push(text_btn(
                p,
                "Tester",
                None,
                BtnKind::Restore,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::TestRelaunch(
                    r.name.clone(),
                ))),
                "Vérifie sans fermer l'application que sa cible de relance (exe / AUMID / Squirrel / App Paths) est valide.",
            ));
        }
        let actions = actions
            .push(text_btn(
                p,
                if r.whitelisted { "WL ON" } else { "+ WL" },
                None,
                if r.whitelisted {
                    BtnKind::ProtectActive
                } else {
                    BtnKind::Protect
                },
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(wl_cmd)),
                if r.whitelisted {
                    "Retirer cette application de la whitelist globale."
                } else {
                    "Protéger cette application dans la whitelist globale (ne jamais fermer)."
                },
            ))
            .push(icon_square_btn(
                p,
                widgets::icon(&app.icons.trash, 13.0, p.danger),
                28.0,
                true,
                BtnKind::Kill,
                Some(Message::SendWorker(WorkerCommand::RemoveKillProcess(r.idx))),
                "Supprimer cette règle de la liste À fermer.",
                tooltip::Position::Top,
            ))
            .wrap();

        let line: Element<'a, Message> = if inner_w >= 760.0 {
            row![left, actions].spacing(10).align_y(Alignment::Center).into()
        } else {
            column![left, actions].spacing(8).into()
        };
        let is_wl = r.whitelisted;
        let is_denied = r.denied;
        list = list.push(
            container(line)
                .padding([9, 12])
                .width(Length::Fill)
                .style(move |_| theme::list_row(p, is_wl, is_denied)),
        );
    }

    let body: Element<'a, Message> = if count == 0 {
        widgets::empty_state(
            p,
            "Aucune règle trouvée. Ajoutez des apps depuis l'onglet « Analyse ».".to_string(),
        )
    } else {
        list.into()
    };

    container(column![toolbar, body].spacing(12))
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

fn view_global_whitelist<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let banner = widgets::alert_banner(
        p,
        &app.icons.shield,
        "Windows, Defender, pilotes GPU, Steam, Riot, Vanguard, EAC, BattlEye et DFWOptimizer sont toujours protégés automatiquement.".to_string(),
        Tone::Neutral,
    );
    let form = row![
        text_input("Ajouter un processus à protéger (ex: obs64.exe)", &app.new_global_wl)
            .on_input(Message::NewGlobalWlChanged)
            .on_submit(Message::SubmitGlobalWl)
            .padding([7, 11])
            .size(12.5)
            .width(Length::Fill)
            .style(theme::text_input_style(p)),
        text_btn(
            p,
            "Ajouter",
            Some(&app.icons.plus),
            BtnKind::ProtectActive,
            BtnSize::Regular,
            false,
            Some(Message::SubmitGlobalWl),
            "Ajouter le processus saisi à la whitelist globale.",
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let list_el: Element<'a, Message> = if app.snap.config.whitelist_processes.is_empty() {
        widgets::empty_state(p, "Aucune application dans votre whitelist globale.".to_string())
    } else {
        let mut col = column![].spacing(6).width(Length::Fill);
        for name in &app.snap.config.whitelist_processes {
            let pretty = view_model::prettify_exe(name);
            col = col.push(
                container(
                    row![
                        widgets::avatar_tile(name, &pretty, 28.0),
                        column![
                            text(pretty).size(12.5).color(p.text),
                            text(name.clone()).size(11).font(FONT_MONO).color(p.text_dim),
                        ]
                        .spacing(1)
                        .width(Length::Fill),
                        text_btn(
                            p,
                            "Retirer",
                            None,
                            BtnKind::Kill,
                            BtnSize::Compact,
                            false,
                            Some(Message::SendWorker(WorkerCommand::RemoveFromWhitelist {
                                name: name.clone(),
                            })),
                            "Retirer cette application de la whitelist globale.",
                        ),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .padding([9, 12])
                .width(Length::Fill)
                .style(move |_| theme::list_row(p, true, false)),
            );
        }
        col.into()
    };

    column![
        banner,
        container(column![form, list_el].spacing(12))
            .padding(16)
            .width(Length::Fill)
            .style(move |_| theme::card(p)),
    ]
    .spacing(12)
    .into()
}

fn view_game_whitelist<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let games = &app.cached_games;
    let selected = app.current_selected_game_ref();

    let mut game_rows = column![].spacing(6).width(Length::Fill);
    if games.is_empty() {
        game_rows = game_rows.push(widgets::empty_state(
            p,
            "Aucun jeu détecté.\nLancez un jeu ou ajoutez son .exe ci-dessous.".to_string(),
        ));
    } else {
        for g in games {
            let count = app
                .snap
                .config
                .game_whitelists
                .iter()
                .find(|e| safety::normalize_process_name(&e.game) == g.norm)
                .map(|e| e.processes.len())
                .unwrap_or(0);
            let detected = app
                .snap
                .detected_game_process
                .as_deref()
                .map(|d| safety::normalize_process_name(d) == g.norm)
                .unwrap_or(false);
            let active = selected.as_ref().map(|s| s.norm == g.norm).unwrap_or(false);

            let mut item_row = row![
                widgets::avatar_tile(&g.name, &g.label, 28.0),
                column![
                    text(g.label.clone()).size(12.5).color(p.text),
                    text(format!(
                        "{}{}",
                        g.name,
                        if detected { " · détecté" } else { "" }
                    ))
                    .size(10.5)
                    .font(FONT_MONO)
                    .color(p.text_dim),
                ]
                .spacing(1)
                .width(Length::Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            let has_profile = app
                .snap
                .config
                .find_game_profile(&g.name)
                .map(|prof| !prof.is_empty())
                .unwrap_or(false);
            if has_profile {
                item_row = item_row.push(widgets::pill_badge(
                    p,
                    "Profil".to_string(),
                    Tone::Analyze,
                    false,
                ));
            }
            if count > 0 {
                item_row = item_row.push(widgets::pill_badge(
                    p,
                    count.to_string(),
                    Tone::Accent,
                    false,
                ));
            }
            let sel_btn = with_tooltip(
                p,
                button(item_row)
                    .width(Length::Fill)
                    .padding([6, 8])
                    .on_press(Message::SelectGameWl(g.name.clone()))
                    .style(theme::btn_ghost(p)),
                format!("Afficher et modifier la whitelist pour « {} ».", g.label),
                tooltip::Position::Right,
            );
            let rm_btn = icon_square_btn(
                p,
                widgets::icon(&app.icons.x, 12.0, p.text_dim),
                26.0,
                true,
                BtnKind::Ghost,
                Some(Message::RemoveDetectedGame(g.name.clone())),
                format!("Retirer « {} » de l'historique des jeux.", g.label),
                tooltip::Position::Top,
            );

            game_rows = game_rows.push(
                container(row![sel_btn, rm_btn].spacing(4).align_y(Alignment::Center))
                    .padding([2, 4])
                    .width(Length::Fill)
                    .style(move |_| theme::list_row(p, active, false)),
            );
        }
    }

    let left_panel = container(
        column![
            text("Jeux").size(14).color(p.text),
            text("Les launchers (Steam, Riot Client, Epic, Battle.net…) sont exclus automatiquement.")
                .size(11.5)
                .color(p.text_dim),
            game_rows,
            widgets::hairline_h(p),
            row![
                text_input("Ajouter (ex: cs2.exe)", &app.new_wl_game)
                    .on_input(Message::NewWlGameChanged)
                    .on_submit(Message::SubmitNewWlGame)
                    .padding([6, 9])
                    .size(12)
                    .width(Length::Fill)
                    .style(theme::text_input_style(p)),
                text_btn(
                    p,
                    "Jeu",
                    Some(&app.icons.plus),
                    BtnKind::Secondary,
                    BtnSize::Regular,
                    false,
                    Some(Message::SubmitNewWlGame),
                    "Ajouter ce processus de jeu (les launchers sont refusés automatiquement).",
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    )
    .padding(14)
    .width(if inner_w >= 860.0 {
        Length::Fixed(288.0)
    } else {
        Length::Fill
    })
    .style(move |_| theme::card(p));

    let right_panel: Element<'a, Message> = match selected {
        None => container(widgets::empty_state(
            p,
            "Sélectionnez ou ajoutez un jeu (ex: League of Legends.exe, VALORANT-Win64-Shipping.exe) pour choisir les apps à protéger.".to_string(),
        ))
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into(),
        Some(sel) => {
            let protectable = &app.cached_protectable;
            let existing: HashSet<String> = app
                .snap
                .config
                .game_whitelists
                .iter()
                .find(|e| safety::normalize_process_name(&e.game) == sel.norm)
                .map(|e| {
                    e.processes
                        .iter()
                        .map(|p| safety::normalize_process_name(p))
                        .collect()
                })
                .unwrap_or_default();

            let q = app.wl_app_search.trim().to_ascii_lowercase();
            let filtered: Vec<&ProtectableApp> = protectable
                .iter()
                .filter(|a| {
                    let is_prot = existing.contains(&a.normalized_name);
                    match app.wl_app_filter {
                        WlAppFilter::Protected if !is_prot => return false,
                        WlAppFilter::Kill if !a.in_kill_list => return false,
                        WlAppFilter::Running if !a.running => return false,
                        _ => {}
                    }
                    q.is_empty()
                        || a.display_name.to_ascii_lowercase().contains(&q)
                        || a.name.to_ascii_lowercase().contains(&q)
                        || a.role.to_ascii_lowercase().contains(&q)
                })
                .collect();

            let right_w = if inner_w >= 860.0 {
                inner_w - 304.0 - 32.0
            } else {
                inner_w - 32.0
            };
            let cols = if right_w >= 720.0 {
                3
            } else if right_w >= 460.0 {
                2
            } else {
                1
            };

            let grid_el: Element<'a, Message> = if filtered.is_empty() {
                widgets::empty_state(
                    p,
                    "Aucune application ne correspond. Utilisez l'ajout manuel ci-dessous pour saisir n'importe quel .exe.".to_string(),
                )
            } else {
                let mut gcol = column![].spacing(8).width(Length::Fill);
                for chunk in filtered.chunks(cols) {
                    let mut r = row![].spacing(8).width(Length::Fill);
                    for a in chunk {
                        let is_prot = existing.contains(&a.normalized_name);
                        let mut parts = vec![a.role.clone()];
                        if a.running {
                            parts.push(format!("{} Mo", a.ram_mb));
                        } else {
                            parts.push("Fermée".to_string());
                        }
                        if a.kill_enabled {
                            parts.push("À fermer".to_string());
                        }
                        if a.globally_whitelisted {
                            parts.push("WL globale".to_string());
                        }
                        let meta = parts.join(" · ");
                        let chk = container(widgets::icon(
                            &app.icons.check,
                            11.0,
                            if is_prot {
                                p.on_accent
                            } else {
                                iced::Color::TRANSPARENT
                            },
                        ))
                        .width(18)
                        .height(18)
                        .align_x(Horizontal::Center)
                        .align_y(Vertical::Center)
                        .style(move |_| theme::check_box_visual(p, is_prot));

                        r = r.push(with_tooltip(
                            p,
                            button(
                                row![
                                    chk,
                                    widgets::avatar_tile(&a.name, &a.display_name, 26.0),
                                    column![
                                        text(a.display_name.clone()).size(12).color(p.text),
                                        text(meta).size(10.5).color(p.text_dim),
                                    ]
                                    .spacing(1)
                                    .width(Length::Fill),
                                ]
                                .spacing(8)
                                .align_y(Alignment::Center),
                            )
                            .padding([8, 10])
                            .width(Length::Fill)
                            .on_press(Message::ToggleGameWlApp(a.name.clone(), is_prot))
                            .style(theme::btn_card(p, is_prot, 10.0)),
                            if is_prot {
                                format!("{} — Cliquer pour retirer de la whitelist de « {} ».", a.name, sel.label)
                            } else {
                                format!("{} — Cliquer pour protéger pendant « {} ».", a.name, sel.label)
                            },
                            tooltip::Position::Top,
                        ));
                    }
                    for _ in chunk.len()..cols {
                        r = r.push(Space::new().width(Length::Fill));
                    }
                    gcol = gcol.push(r);
                }
                gcol.into()
            };

            let filters = container(
                row![
                    seg_button(p, "Toutes".to_string(), app.wl_app_filter == WlAppFilter::All, Message::WlAppFilterChanged(WlAppFilter::All), "Afficher toutes les applications protégeables."),
                    seg_button(p, "Protégées".to_string(), app.wl_app_filter == WlAppFilter::Protected, Message::WlAppFilterChanged(WlAppFilter::Protected), "Afficher uniquement les applications déjà protégées pour ce jeu."),
                    seg_button(p, "À fermer".to_string(), app.wl_app_filter == WlAppFilter::Kill, Message::WlAppFilterChanged(WlAppFilter::Kill), "Afficher uniquement les applications présentes dans la liste À fermer."),
                    seg_button(p, "En cours".to_string(), app.wl_app_filter == WlAppFilter::Running, Message::WlAppFilterChanged(WlAppFilter::Running), "Afficher uniquement les applications en cours d'exécution."),
                ]
                .spacing(2),
            )
            .padding(3)
            .style(move |_| theme::segmented_wrap(p));

            let current_profile = app
                .snap
                .config
                .find_game_profile(&sel.name)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(sel.name.clone()));
            let has_custom_profile = !current_profile.is_empty();
            let g_power = sel.name.clone();
            let g_ram = sel.name.clone();
            let g_net = sel.name.clone();
            let g_dns = sel.name.clone();
            let g_route = sel.name.clone();
            let g_reset = sel.name.clone();

            let tri_seg = |label: &'static str,
                           cur: Option<bool>,
                           make_msg: Box<dyn Fn(Option<bool>) -> Message>|
             -> Element<'a, Message> {
                row![
                    text(label).size(11.5).color(p.text_dim).width(Length::Fixed(132.0)),
                    container(
                        row![
                            seg_button(p, "Défaut".to_string(), cur.is_none(), make_msg(None), "Conserver le réglage global."),
                            seg_button(p, "ON".to_string(), cur == Some(true), make_msg(Some(true)), "Forcer activé pour ce jeu."),
                            seg_button(p, "OFF".to_string(), cur == Some(false), make_msg(Some(false)), "Forcer désactivé pour ce jeu."),
                        ]
                        .spacing(2),
                    )
                    .padding(2)
                    .style(move |_| theme::segmented_wrap(p)),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .into()
            };

            let dns_seg = container(
                row![
                    seg_button(p, "Défaut".to_string(), current_profile.dns_preset.is_none(), Message::UpdateGameProfileDns(g_dns.clone(), None), "Utiliser le DNS global."),
                    seg_button(p, "Système".to_string(), current_profile.dns_preset == Some(DnsPreset::System), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::System)), "Garder les DNS Windows."),
                    seg_button(p, "1.1.1.1".to_string(), current_profile.dns_preset == Some(DnsPreset::Cloudflare), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Cloudflare)), "Forcer Cloudflare DNS pour ce jeu."),
                    seg_button(p, "8.8.8.8".to_string(), current_profile.dns_preset == Some(DnsPreset::Google), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Google)), "Forcer Google DNS pour ce jeu."),
                    seg_button(p, "9.9.9.9".to_string(), current_profile.dns_preset == Some(DnsPreset::Quad9), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Quad9)), "Forcer Quad9 DNS pour ce jeu."),
                ]
                .spacing(2)
                .wrap(),
            )
            .padding(2)
            .style(move |_| theme::segmented_wrap(p));

            let route_seg = container(
                row![
                    seg_button(p, "Défaut".to_string(), current_profile.routing_mode.is_none(), Message::UpdateGameProfileRouting(g_route.clone(), None), "Utiliser le mode de routage global."),
                    seg_button(p, "OFF".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::Off), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::Off)), "Ne pas modifier le routage pour ce jeu."),
                    seg_button(p, "Split".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::SplitRoute), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::SplitRoute)), "Split Route pour ce jeu."),
                    seg_button(p, "Wi-Fi".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::WifiOnly), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::WifiOnly)), "Priorité Wi-Fi pour ce jeu."),
                    seg_button(p, "Eth/USB".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::EthernetOnly), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::EthernetOnly)), "Priorité Ethernet / USB pour ce jeu."),
                ]
                .spacing(2)
                .wrap(),
            )
            .padding(2)
            .style(move |_| theme::segmented_wrap(p));

            let mut prof_header = row![
                text(format!("Profil d'optimisation pour « {} »", sel.label))
                    .size(13.5)
                    .color(p.text)
                    .width(Length::Fill),
            ]
            .spacing(8)
            .align_y(Alignment::Center);
            if has_custom_profile {
                prof_header = prof_header
                    .push(widgets::pill_badge(
                        p,
                        "Personnalisé".to_string(),
                        Tone::Analyze,
                        false,
                    ))
                    .push(text_btn(
                        p,
                        "Réinitialiser profil",
                        None,
                        BtnKind::Ghost,
                        BtnSize::Compact,
                        false,
                        Some(Message::ResetGameProfile(g_reset)),
                        "Supprimer les surcharges personnalisées et revenir aux réglages globaux.",
                    ));
            }

            let profile_section = column![
                prof_header,
                tri_seg(
                    "Plan d'alimentation",
                    current_profile.manage_power_plan,
                    Box::new(move |v| Message::UpdateGameProfilePower(g_power.clone(), v)),
                ),
                tri_seg(
                    "Purge RAM au lancement",
                    current_profile.clean_ram_on_start,
                    Box::new(move |v| Message::UpdateGameProfileRam(g_ram.clone(), v)),
                ),
                tri_seg(
                    "Optimisation réseau",
                    current_profile.optimize_network,
                    Box::new(move |v| Message::UpdateGameProfileNet(g_net.clone(), v)),
                ),
                row![
                    text("DNS").size(11.5).color(p.text_dim).width(Length::Fixed(132.0)),
                    dns_seg,
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text("Routage").size(11.5).color(p.text_dim).width(Length::Fixed(132.0)),
                    route_seg,
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8);

            container(
                column![
                    profile_section,
                    widgets::hairline_h(p),
                    row![
                        column![
                            text(format!("Applications protégées pendant « {} »", sel.label))
                                .size(14)
                                .color(p.text),
                            text("Les processus enfants (ex: OverwolfBrowser.exe avec Overwolf.exe) sont protégés automatiquement.")
                                .size(11.5)
                                .color(p.text_dim),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        widgets::pill_badge(
                            p,
                            format!("{} apps disponibles", protectable.len()),
                            Tone::Accent,
                            false,
                        ),
                    ]
                    .spacing(12)
                    .align_y(Alignment::Center),
                    row![
                        text_input("Chercher Overwolf, Medal, Spotify, Discord...", &app.wl_app_search)
                            .on_input(Message::WlAppSearchChanged)
                            .padding([6, 10])
                            .size(12)
                            .width(Length::Fill)
                            .style(theme::text_input_style(p)),
                        filters,
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .wrap(),
                    grid_el,
                    widgets::hairline_h(p),
                    row![
                        text_input("Ajouter une app manuellement (ex: Overwolf.exe)", &app.new_wl_proc)
                            .on_input(Message::NewWlProcChanged)
                            .on_submit(Message::SubmitNewWlProc)
                            .padding([6, 10])
                            .size(12)
                            .width(Length::Fill)
                            .style(theme::text_input_style(p)),
                        text_btn(
                            p,
                            "Protéger",
                            Some(&app.icons.plus),
                            BtnKind::ProtectActive,
                            BtnSize::Regular,
                            false,
                            Some(Message::SubmitNewWlProc),
                            "Protéger manuellement cet exécutable pour le jeu sélectionné.",
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(12),
            )
            .padding(16)
            .width(Length::Fill)
            .style(move |_| theme::card(p))
            .into()
        }
    };

    if inner_w >= 860.0 {
        row![left_panel, right_panel]
            .spacing(14)
            .align_y(Alignment::Start)
            .width(Length::Fill)
            .into()
    } else {
        column![left_panel, right_panel]
            .spacing(14)
            .width(Length::Fill)
            .into()
    }
}

// -------- Page 3 : Nettoyage --------

fn view_cleaning_page<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let header = column![
        text("Nettoyage").size(19).color(p.text),
        text("Purge mémoire native Windows et nettoyage disque sécurisé Winapp2 / COM.")
            .size(12.5)
            .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                "Mémoire RAM".to_string(),
                app.sub_clean == CleanSubTab::Ram,
                Message::SelectCleanSub(CleanSubTab::Ram),
                "Purger Working Set, Standby List et caches mémoire Windows.",
            ),
            seg_button(
                p,
                "Nettoyeur Disque".to_string(),
                app.sub_clean == CleanSubTab::Disk,
                Message::SelectCleanSub(CleanSubTab::Disk),
                "Analyser et supprimer les fichiers temporaires via Winapp2 / Windows COM.",
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let body = match app.sub_clean {
        CleanSubTab::Ram => view_ram(app, p, inner_w),
        CleanSubTab::Disk => view_disk(app, p),
    };

    column![header, subtabs, body].spacing(14).width(Length::Fill).into()
}

fn view_ram<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let mc = &app.snap.config.memory_cleaner;
    let sub = if let Some(ref last) = app.snap.last_memory_clean {
        format!("Dernier : {}", last.format_compact_summary())
    } else if !app.snap.elevated {
        "Privilèges administrateur requis pour purger la mémoire noyau.".to_string()
    } else {
        "Portage natif Rust · Raccourci global Ctrl+Shift+M".to_string()
    };

    let head = container(
        row![
            column![
                text(format!(
                    "Physique : {} / {} Mo libres · Virtuelle : {} / {} Mo libres",
                    app.snap.metrics.ram_free_mb,
                    app.snap.metrics.ram_total_mb,
                    app.snap.metrics.virtual_free_mb,
                    app.snap.metrics.virtual_total_mb
                ))
                .size(13.5)
                .color(p.text),
                text(sub).size(12).color(p.text_dim),
            ]
            .spacing(3)
            .width(Length::Fill),
            text_btn(
                p,
                if app.snap.memory_clean_in_progress {
                    "Nettoyage…"
                } else {
                    "Nettoyer la RAM"
                },
                Some(&app.icons.bolt),
                BtnKind::Clean,
                BtnSize::Regular,
                false,
                (!app.snap.memory_clean_in_progress).then_some(Message::SendWorker(
                    WorkerCommand::CleanMemoryNow("manuel (GUI)".to_string())
                )),
                "Purge immédiatement les zones mémoire activées ci-dessous.",
            ),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let mut areas_col = column![text("Zones mémoire").size(14).color(p.text)].spacing(10);
    for &area in MemoryArea::ALL {
        let on = mc.areas.is_enabled(area);
        areas_col = areas_col.push(widgets::setting_row(
            p,
            area.label_fr().to_string(),
            Some(area.description_fr().to_string()),
            on,
            Some(move |_| Message::SendWorker(WorkerCommand::ToggleMemoryArea(area))),
        ));
    }
    let areas_card = container(areas_col)
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p));

    let interval = mc.auto_clean_interval_mins;
    let thresh = mc.auto_clean_below_free_percent;
    let interval_lbl = if interval == 0 {
        "Désactivé".to_string()
    } else if interval >= 60 && interval % 60 == 0 {
        format!("{} h", interval / 60)
    } else {
        format!("{interval} min")
    };
    let thresh_lbl = if thresh == 0 {
        "Désactivé".to_string()
    } else {
        format!("< {thresh}% libre")
    };

    let mut excl_chips = row![].spacing(6);
    if mc.excluded_processes.is_empty() {
        excl_chips = excl_chips.push(text("Aucune exclusion perso.").size(11.5).color(p.text_dim));
    } else {
        for ex in &mc.excluded_processes {
            let ex_c = ex.clone();
            excl_chips = excl_chips.push(
                container(
                    row![
                        text(ex.clone()).size(11).color(p.text_dim),
                        icon_square_btn(
                            p,
                            widgets::icon(&app.icons.x, 10.0, p.text_dim),
                            18.0,
                            false,
                            BtnKind::Ghost,
                            Some(Message::SendWorker(WorkerCommand::RemoveMemoryExclusion(ex_c))),
                            "Retirer cette exclusion du nettoyeur RAM.",
                            tooltip::Position::Top,
                        ),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                )
                .padding([2, 7])
                .style(move |_| theme::badge(p, Tone::Neutral)),
            );
        }
    }
    let excl_chips = excl_chips.wrap();

    let auto_card = container(
        column![
            text("Automatisation & exclusions").size(14).color(p.text),
            widgets::setting_row(p, "Nettoyer au lancement d'un jeu".to_string(), None, mc.clean_on_game_start, Some(|_| Message::SendWorker(WorkerCommand::ToggleCleanOnGameStart))),
            widgets::setting_row(p, "Anti-stutter en jeu (Standby < 20%)".to_string(), None, mc.clean_while_gaming, Some(|_| Message::SendWorker(WorkerCommand::ToggleCleanWhileGaming))),
            widgets::setting_row(p, "Raccourci global Ctrl+Shift+M".to_string(), None, mc.enable_hotkey, Some(|_| Message::SendWorker(WorkerCommand::ToggleMemoryHotkey))),
            widgets::setting_row(p, "Notifications auto (RAM, mode jeu)".to_string(), None, mc.show_notifications, Some(|_| Message::SendWorker(WorkerCommand::ToggleMemoryNotifications))),
            widgets::setting_row(p, "Protéger jeux & Whitelist (Working Set)".to_string(), None, mc.protect_games_and_whitelist, Some(|_| Message::SendWorker(WorkerCommand::ToggleProtectGamesInCleaner))),
            widgets::hairline_h(p),
            row![
                text("Toutes les X minutes").size(12.5).color(p.text).width(Length::Fill),
                icon_square_btn(
                    p,
                    text("-").size(14).align_x(Horizontal::Center).align_y(Vertical::Center),
                    28.0,
                    false,
                    BtnKind::Secondary,
                    (interval > 0).then_some(Message::SendWorker(WorkerCommand::SetAutoCleanInterval(interval.saturating_sub(15)))),
                    "Diminuer l'intervalle de nettoyage automatique (-15 min).",
                    tooltip::Position::Top,
                ),
                text(interval_lbl).size(12).color(p.text).width(78).align_x(Horizontal::Center),
                icon_square_btn(
                    p,
                    text("+").size(14).align_x(Horizontal::Center).align_y(Vertical::Center),
                    28.0,
                    false,
                    BtnKind::Secondary,
                    (interval < 1440).then_some(Message::SendWorker(WorkerCommand::SetAutoCleanInterval((interval + 15).min(1440)))),
                    "Augmenter l'intervalle de nettoyage automatique (+15 min).",
                    tooltip::Position::Top,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            row![
                text("Seuil RAM libre auto").size(12.5).color(p.text).width(Length::Fill),
                icon_square_btn(
                    p,
                    text("-").size(14).align_x(Horizontal::Center).align_y(Vertical::Center),
                    28.0,
                    false,
                    BtnKind::Secondary,
                    (thresh > 0).then_some(Message::SendWorker(WorkerCommand::SetAutoCleanBelowPercent(thresh.saturating_sub(5)))),
                    "Abaisser le seuil de RAM libre déclenchant un nettoyage (-5%).",
                    tooltip::Position::Top,
                ),
                text(thresh_lbl).size(12).color(p.text).width(78).align_x(Horizontal::Center),
                icon_square_btn(
                    p,
                    text("+").size(14).align_x(Horizontal::Center).align_y(Vertical::Center),
                    28.0,
                    false,
                    BtnKind::Secondary,
                    (thresh < 95).then_some(Message::SendWorker(WorkerCommand::SetAutoCleanBelowPercent((thresh + 5).min(95)))),
                    "Relever le seuil de RAM libre déclenchant un nettoyage (+5%).",
                    tooltip::Position::Top,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            row![
                text_input("Exclusion Working Set (ex: obs64.exe)", &app.new_mem_excl)
                    .on_input(Message::NewMemExclChanged)
                    .on_submit(Message::SubmitMemExcl)
                    .padding([6, 9])
                    .size(12)
                    .width(Length::Fill)
                    .style(theme::text_input_style(p)),
                small_btn(
                    p,
                    "Ajouter",
                    Some(Message::SubmitMemExcl),
                    "Exclure ce processus du nettoyage Working Set.",
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
            excl_chips,
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let grid: Element<'a, Message> = if inner_w >= 760.0 {
        row![areas_card, auto_card].spacing(14).width(Length::Fill).into()
    } else {
        column![areas_card, auto_card].spacing(14).into()
    };

    column![head, grid].spacing(14).width(Length::Fill).into()
}

fn view_disk<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let title = if app.snap.disk_reclaimable_bytes > 0 {
        format!(
            "Récupérable : {}",
            view_model::format_bytes_fr(app.snap.disk_reclaimable_bytes)
        )
    } else if !app.snap.disk_source_summary.is_empty() {
        app.snap.disk_source_summary.clone()
    } else {
        "Nettoyeur Disque — Winapp2.ini & Windows COM".to_string()
    };

    let actions: Element<'a, Message> = if app.snap.disk_busy {
        text_btn(
            p,
            "Annuler",
            None,
            BtnKind::Danger,
            BtnSize::Regular,
            false,
            Some(Message::SendWorker(WorkerCommand::CancelDiskOp)),
            "Interrompre l'analyse ou le nettoyage disque en cours.",
        )
    } else {
        row![
            text_btn(
                p,
                "Analyser",
                Some(&app.icons.search),
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ScanDiskNow)),
                "Scanner les règles disque sélectionnées pour estimer l'espace récupérable.",
            ),
            text_btn(
                p,
                "Nettoyer",
                Some(&app.icons.bolt),
                BtnKind::Clean,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CleanDiskNow)),
                "Supprimer les fichiers et clés de registre des règles cochées.",
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    };

    let presets = [
        (DiskCleanPreset::Default, "Défaut", "Sélection équilibrée recommandée sans perte de session."),
        (DiskCleanPreset::Safe, "Safe", "Nettoyage prudent limité aux caches et fichiers temporaires sûrs."),
        (DiskCleanPreset::LogoffRisk, "Logoff risk", "Inclut des caches pouvant déconnecter certains sites ou launchers."),
        (DiskCleanPreset::Aggressive, "Agressif", "Nettoyage maximal incluant caches profonds et historiques."),
        (DiskCleanPreset::All, "Tout", "Coche toutes les règles disque chargées."),
    ];
    let mut preset_row = row![].spacing(6).align_y(Alignment::Center);
    for (preset, lbl, tip) in presets {
        let active = app.snap.disk_active_preset == Some(preset);
        preset_row = preset_row.push(text_btn(
            p,
            lbl,
            None,
            BtnKind::Pill(active),
            BtnSize::Compact,
            false,
            Some(Message::SendWorker(WorkerCommand::ApplyDiskPreset(preset))),
            tip,
        ));
    }
    let selected_count = app.snap.disk_entries.iter().filter(|e| e.selected).count();
    let preset_label = app
        .snap
        .disk_active_preset
        .and_then(|ap| presets.iter().find(|(k, _, _)| *k == ap).map(|(_, l, _)| *l))
        .unwrap_or("Personnalisée");
    let preset_row = preset_row
        .push(widgets::pill_badge(
            p,
            format!("{preset_label} · {selected_count}/{}", app.snap.disk_entries.len()),
            if app.snap.disk_active_preset.is_some() {
                Tone::Accent
            } else {
                Tone::Neutral
            },
            false,
        ))
        .wrap();

    let filters = container(
        row![
            seg_button(p, "Toutes".to_string(), app.disk_filter == DiskFilter::All, Message::DiskFilterChanged(DiskFilter::All), "Afficher toutes les règles disque."),
            seg_button(p, "Cochées".to_string(), app.disk_filter == DiskFilter::Selected, Message::DiskFilterChanged(DiskFilter::Selected), "Afficher uniquement les règles actuellement cochées."),
            seg_button(p, "Résultats".to_string(), app.disk_filter == DiskFilter::Results, Message::DiskFilterChanged(DiskFilter::Results), "Afficher uniquement les règles ayant trouvé des fichiers ou clés."),
            seg_button(p, "Windows".to_string(), app.disk_filter == DiskFilter::Windows, Message::DiskFilterChanged(DiskFilter::Windows), "Filtrer sur les caches et composants Windows."),
            seg_button(p, "Navig.".to_string(), app.disk_filter == DiskFilter::Browsers, Message::DiskFilterChanged(DiskFilter::Browsers), "Filtrer sur les navigateurs web."),
            seg_button(p, "Apps".to_string(), app.disk_filter == DiskFilter::Apps, Message::DiskFilterChanged(DiskFilter::Apps), "Filtrer sur les applications tierces."),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let is_win = |cat: &str| {
        let l = cat.to_ascii_lowercase();
        l == "windows" || l.contains("storage (by windows)")
    };
    let is_browser = |cat: &str| {
        let l = cat.to_ascii_lowercase();
        ["chrome", "edge", "firefox", "brave", "opera", "vivaldi", "arc", "safari"]
            .iter()
            .any(|k| l.contains(k))
    };

    let q = app.disk_search.trim().to_ascii_lowercase();
    let list_el: Element<'a, Message> = if !app.snap.disk_loaded && app.snap.disk_busy {
        widgets::empty_state(p, "Chargement des règles Winapp2 / Winsys…".to_string())
    } else if !app.snap.disk_loaded {
        widgets::empty_state(
            p,
            "Cliquez sur « Analyser » pour charger et scanner les règles disque.".to_string(),
        )
    } else {
        let mut col = column![].spacing(6).width(Length::Fill);
        let mut count = 0usize;
        for e in app.snap.disk_entries.iter() {
            match app.disk_filter {
                DiskFilter::Selected if !e.selected => continue,
                DiskFilter::Results
                    if !(e.scanned && (e.bytes > 0 || e.file_count + e.reg_count > 0)) =>
                {
                    continue
                }
                DiskFilter::Windows if !is_win(&e.category) => continue,
                DiskFilter::Browsers if !is_browser(&e.category) => continue,
                DiskFilter::Apps if is_win(&e.category) || is_browser(&e.category) => continue,
                _ => {}
            }
            if !q.is_empty()
                && !e.name.to_ascii_lowercase().contains(&q)
                && !e.category.to_ascii_lowercase().contains(&q)
                && !e.summary_fr.to_ascii_lowercase().contains(&q)
            {
                continue;
            }
            count += 1;
            if count > 180 {
                col = col.push(
                    text("Affichage limité aux 180 premières règles filtrées — affinez la recherche pour voir le reste.")
                        .size(11.5)
                        .color(p.text_dim),
                );
                break;
            }
            let risky = !e.safe_default && e.selected;
            let right_lbl = if e.scanned {
                if e.bytes > 0 {
                    format!(
                        "{} ({})",
                        view_model::format_bytes_fr(e.bytes),
                        e.file_count + e.reg_count
                    )
                } else if e.reg_count > 0 {
                    format!("{} clé(s) rég.", e.reg_count)
                } else {
                    "0 o".to_string()
                }
            } else if !e.safe_default {
                "Optionnel".to_string()
            } else {
                e.source_label.clone()
            };
            let right_color = if e.scanned && e.bytes > 0 {
                p.success
            } else {
                p.text_dim
            };
            let entry_name = e.name.clone();
            let mut title_row = row![].spacing(6).align_y(Alignment::Center);
            if e.warning.is_some() || risky {
                title_row = title_row.push(widgets::icon(&app.icons.warn, 13.0, p.warning));
            }
            title_row = title_row
                .push(text(e.name.clone()).size(12.5).color(p.text))
                .push(widgets::pill_badge(
                    p,
                    e.category.clone(),
                    if e.is_volume_cache {
                        Tone::Accent
                    } else {
                        Tone::Neutral
                    },
                    false,
                ));

            let sw = iced::widget::toggler(e.selected)
                .size(18)
                .on_toggle({
                    let n = entry_name.clone();
                    move |_| Message::SendWorker(WorkerCommand::ToggleDiskEntry(n.clone()))
                })
                .style(theme::toggler_style(p));

            col = col.push(
                button(
                    row![
                        sw,
                        column![
                            title_row,
                            text(format!("Nettoie : {}", e.summary_fr))
                                .size(11.5)
                                .color(p.text_dim),
                        ]
                        .spacing(2)
                        .width(Length::Fill),
                        text(right_lbl).size(12).color(right_color),
                    ]
                    .spacing(10)
                    .align_y(Alignment::Center),
                )
                .width(Length::Fill)
                .padding([8, 12])
                .on_press(Message::SendWorker(WorkerCommand::ToggleDiskEntry(entry_name)))
                .style(theme::btn_row_clickable(p, e.selected, risky)),
            );
        }
        if count == 0 {
            widgets::empty_state(p, "Aucune règle ne correspond à ce filtre.".to_string())
        } else {
            col.into()
        }
    };

    container(
        column![
            row![
                column![
                    text(title).size(14).color(p.text),
                    text(app.snap.disk_status.clone()).size(12).color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                actions,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            preset_row,
            row![
                filters,
                text_input("Rechercher une règle...", &app.disk_search)
                    .on_input(Message::DiskSearchChanged)
                    .padding([6, 10])
                    .size(12)
                    .width(Length::Fixed(200.0))
                    .style(theme::text_input_style(p)),
                text_btn(
                    p,
                    "Tout décocher",
                    None,
                    BtnKind::Ghost,
                    BtnSize::Compact,
                    false,
                    Some(Message::SendWorker(WorkerCommand::DeselectAllDiskEntries)),
                    "Désélectionner toutes les règles de nettoyage disque.",
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center)
            .wrap(),
            list_el,
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p))
    .into()
}

// -------- Page 4 : Système --------

fn view_system_page<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let header = column![
        text("Système").size(19).color(p.text),
        text("Services Windows temporaires, plan d'alimentation et optimisations réseau réversibles.")
            .size(12.5)
            .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                "Services & Alimentation".to_string(),
                app.sub_system == SystemSubTab::Services,
                Message::SelectSystemSub(SystemSubTab::Services),
                "Gérer les services Windows temporaires et le plan Performances élevées.",
            ),
            seg_button(
                p,
                "Réseau & Ping".to_string(),
                app.sub_system == SystemSubTab::Network,
                Message::SelectSystemSub(SystemSubTab::Network),
                "Diagnostiquer la latence et activer des optimisations réseau réversibles.",
            ),
            seg_button(
                p,
                "Diagnostic Gamer".to_string(),
                app.sub_system == SystemSubTab::GamerCheck,
                Message::SelectSystemSub(SystemSubTab::GamerCheck),
                "Audit Windows Gamer 100 % lecture seule (HAGS, Hz, souris, HVCI/Vanguard, Discord, Brave).",
            ),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let body = match app.sub_system {
        SystemSubTab::Services => view_services(app, p),
        SystemSubTab::Network => view_network(app, p, inner_w),
        SystemSubTab::GamerCheck => view_gamer_check(app, p),
    };

    column![header, subtabs, body].spacing(14).width(Length::Fill).into()
}

fn view_gamer_check<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let rep = app.snap.gamer_report.as_ref();
    let score = rep.map(|r| r.score);
    let ring_color = match score {
        None => p.border_strong,
        Some(s) if s >= 80 => p.success,
        Some(s) if s >= 50 => p.warning,
        Some(_) => p.danger,
    };
    let ring = canvas(ScoreRing {
        score,
        track_color: p.surface_hover,
        ring_color,
        text_color: p.text,
    })
    .width(56)
    .height(56);

    let title_str = match rep {
        Some(r) => format!("Score Windows Gamer : {}/100", r.score),
        None if app.snap.gamer_busy => "Analyse Windows en cours…".to_string(),
        None => "Diagnostic Windows Gamer".to_string(),
    };
    let subtitle = match rep {
        Some(r) => format!(
            "{} optimal · {} à vérifier · {} info (aucune modification automatique)",
            r.optimal_count, r.attention_count, r.info_count
        ),
        None => "Inspection 100 % lecture seule de Windows, de l'écran, de la souris et de Discord/Brave.".to_string(),
    };

    let head = container(
        row![
            row![
                ring,
                column![
                    row![
                        text(title_str).size(14).color(p.text),
                        widgets::pill_badge(p, "Lecture seule".to_string(), Tone::Analyze, true),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .wrap(),
                    text(subtitle).size(12).color(p.text_dim),
                ]
                .spacing(3)
                .width(Length::Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Length::Fill),
            text_btn(
                p,
                if app.snap.gamer_busy {
                    "Analyse…"
                } else {
                    "Actualiser"
                },
                Some(&app.icons.search),
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                (!app.snap.gamer_busy)
                    .then_some(Message::SendWorker(WorkerCommand::RunGamerDiagnostics)),
                "Relancer l'audit Windows Gamer en lecture seule.",
            ),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let items_el: Element<'a, Message> = match rep {
        None if app.snap.gamer_busy => {
            widgets::empty_state(p, "Lecture des réglages Windows en cours…".to_string())
        }
        None => widgets::empty_state(
            p,
            "Cliquez sur « Actualiser » pour lancer le diagnostic Gamer (100 % lecture seule)."
                .to_string(),
        ),
        Some(r) => {
            let mut list = column![].spacing(8).width(Length::Fill);
            for item in &r.items {
                let (tone, is_warn) = match item.status {
                    GamerCheckStatus::Optimal => (Tone::Success, false),
                    GamerCheckStatus::Attention => (Tone::Warning, true),
                    GamerCheckStatus::Info => (Tone::Analyze, false),
                };
                list = list.push(
                    container(
                        column![
                            row![
                                widgets::pill_badge(
                                    p,
                                    item.category.to_string(),
                                    Tone::Neutral,
                                    false,
                                ),
                                text(item.title.clone()).size(12.5).color(p.text),
                                Space::new().width(Length::Fill),
                                text(item.current_value.clone())
                                    .size(11.5)
                                    .font(FONT_MONO)
                                    .color(p.text_dim),
                                widgets::pill_badge(
                                    p,
                                    item.status.label_fr().to_string(),
                                    tone,
                                    false,
                                ),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center)
                            .wrap(),
                            text(item.recommendation.clone()).size(11.5).color(p.text_dim),
                        ]
                        .spacing(5),
                    )
                    .padding([10, 12])
                    .width(Length::Fill)
                    .style(move |_| theme::list_row(p, false, is_warn)),
                );
            }
            list.into()
        }
    };

    column![
        head,
        container(items_el)
            .padding(16)
            .width(Length::Fill)
            .style(move |_| theme::card(p)),
    ]
    .spacing(14)
    .width(Length::Fill)
    .into()
}

fn view_services<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let plan_card = container(widgets::setting_row(
        p,
        "Plan d'alimentation Performances élevées".to_string(),
        Some(format!("GUID cible : {}", app.snap.config.game_power_plan_guid)),
        app.snap.config.manage_power_plan,
        Some(|_| Message::SendWorker(WorkerCommand::TogglePowerPlan)),
    ))
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let filters = container(
        row![
            seg_button(
                p,
                "STK & Configurés".to_string(),
                app.service_filter == ServiceFilter::Recommended,
                Message::ServiceFilterChanged(ServiceFilter::Recommended),
                "Afficher les services sûrs à arrêter (STK) et ceux déjà configurés.",
            ),
            seg_button(
                p,
                "Actifs".to_string(),
                app.service_filter == ServiceFilter::Enabled,
                Message::ServiceFilterChanged(ServiceFilter::Enabled),
                "Afficher uniquement les services activés pour l'arrêt en mode jeu.",
            ),
            seg_button(
                p,
                "Tous".to_string(),
                app.service_filter == ServiceFilter::All,
                Message::ServiceFilterChanged(ServiceFilter::All),
                "Afficher tous les services Windows et tiers détectés via SCM.",
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let toolbar = column![
        row![
            filters,
            text_input("Rechercher un service...", &app.service_search)
                .on_input(Message::ServiceSearchChanged)
                .padding([6, 10])
                .size(12)
                .width(Length::Fixed(220.0))
                .style(theme::text_input_style(p)),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .wrap(),
        with_tooltip(
            p,
            iced::widget::toggler(app.services_only_running)
                .size(18)
                .label("Afficher seulement les services en cours")
                .text_size(11.5)
                .on_toggle(Message::ToggleServicesOnlyRunning)
                .style(theme::toggler_style(p)),
            "Décoché par défaut : conserve tous les services STK et configurés visibles même arrêtés.",
            tooltip::Position::Top,
        ),
    ]
    .spacing(8);

    let q = app.service_search.trim().to_ascii_lowercase();
    let mut list = column![].spacing(6).width(Length::Fill);
    let mut shown = 0usize;
    for r in &app.cached_service_rules {
        if app.services_only_running && !r.running {
            continue;
        }
        match app.service_filter {
            ServiceFilter::Recommended
                if !(r.safe_to_kill || r.configured_idx.is_some() || r.enabled) =>
            {
                continue
            }
            ServiceFilter::Enabled if !r.enabled => continue,
            _ => {}
        }
        if !q.is_empty()
            && !r.name.to_ascii_lowercase().contains(&q)
            && !r.display_name.to_ascii_lowercase().contains(&q)
            && !r.note.to_ascii_lowercase().contains(&q)
        {
            continue;
        }
        shown += 1;
        if shown > 180 {
            list = list.push(
                text("Affichage limité aux 180 premiers services filtrés — affinez la recherche pour voir le reste.")
                    .size(11.5)
                    .color(p.text_dim),
            );
            break;
        }
        let svc_name = r.name.clone();
        let svc_note = r.note.clone();
        let sw = iced::widget::toggler(r.enabled && !r.denied)
            .size(20)
            .on_toggle_maybe((!r.denied).then_some(move |_| {
                Message::SendWorker(WorkerCommand::ToggleServiceByName {
                    name: svc_name.clone(),
                    note: svc_note.clone(),
                })
            }))
            .style(theme::toggler_style(p));
        let desc = if let Some(reason) = r.denied_reason {
            reason.to_string()
        } else if !r.note.is_empty() {
            r.note.clone()
        } else {
            "Arrêté pendant le jeu puis relancé automatiquement.".to_string()
        };
        let is_denied = r.denied;
        let mut title_row = row![
            text(r.name.clone()).size(12.5).font(FONT_MONO).color(p.text),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if r.safe_to_kill {
            title_row = title_row.push(with_tooltip(
                p,
                widgets::pill_badge(p, "STK".to_string(), Tone::Success, false),
                format!(
                    "Safe To Kill (Valorant / Steam) : {}",
                    r.stk_reason.unwrap_or("Sans risque à arrêter temporairement.")
                ),
                tooltip::Position::Top,
            ));
        }
        title_row = title_row.push(if is_denied {
            widgets::pill_badge(p, "BLOQUÉ".to_string(), Tone::Warning, false)
        } else if r.running {
            widgets::pill_badge(p, "En cours".to_string(), Tone::Success, false)
        } else {
            widgets::pill_badge(p, "Arrêté".to_string(), Tone::Neutral, false)
        });
        let display_line = if r.display_name.eq_ignore_ascii_case(&r.name) {
            desc
        } else {
            format!("{} — {desc}", r.display_name)
        };
        list = list.push(
            container(
                row![
                    sw,
                    column![title_row.wrap(), text(display_line).size(11.5).color(p.text_dim)]
                        .spacing(2)
                        .width(Length::Fill),
                ]
                .spacing(10)
                .align_y(Alignment::Center),
            )
            .padding([9, 12])
            .width(Length::Fill)
            .style(move |_| theme::list_row(p, r.enabled, is_denied)),
        );
    }

    let list_el: Element<'a, Message> = if shown == 0 {
        widgets::empty_state(p, "Aucun service ne correspond à ce filtre.".to_string())
    } else {
        list.into()
    };

    let svc_card = container(
        column![
            row![
                text("Services Windows & tiers temporaires")
                    .size(14)
                    .color(p.text)
                    .width(Length::Fill),
                widgets::pill_badge(p, "StartType jamais modifié".to_string(), Tone::Neutral, false),
            ]
            .align_y(Alignment::Center),
            toolbar,
            list_el,
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    column![plan_card, svc_card].spacing(14).width(Length::Fill).into()
}

fn view_network<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let n = &app.snap.config.network;
    let rep = app.snap.net_analysis.as_ref();
    let score = rep.map(|r| r.quality_score);
    let ring_color = match score {
        None => p.border_strong,
        Some(s) if s >= 80 => p.success,
        Some(s) if s >= 50 => p.warning,
        Some(_) => p.danger,
    };

    let ring = canvas(ScoreRing {
        score,
        track_color: p.surface_hover,
        ring_color,
        text_color: p.text,
    })
    .width(56)
    .height(56);

    let net_head_title = if let Some(r) = rep {
        format!("Qualité réseau : {}/100 ({})", r.quality_score, r.quality_label_fr)
    } else if app.snap.net_active {
        "Optimisations réseau ACTIVES".to_string()
    } else {
        "Réseau & Ping — Diagnostic ICMP natif".to_string()
    };

    let head = container(
        row![
            row![
                ring,
                column![
                    text(net_head_title).size(14).color(p.text),
                    text(app.snap.net_status.clone()).size(12).color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
            .width(Length::Fill),
            row![
                text_btn(
                    p,
                    "Analyser",
                    Some(&app.icons.search),
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::AnalyzeNetworkNow)),
                    "Tester les interfaces Wi-Fi/Ethernet, les DNS, les serveurs de jeu et le MTU.",
                ),
                text_btn(
                    p,
                    "Optimiser",
                    None,
                    BtnKind::Optimize,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::ApplyNetworkNow)),
                    "Appliquer les optimisations réseau sélectionnées avec sauvegarde rollback.",
                ),
                text_btn(
                    p,
                    "Restaurer",
                    None,
                    if app.snap.net_active {
                        BtnKind::Restore
                    } else {
                        BtnKind::Ghost
                    },
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RestoreNetworkNow)),
                    "Restaurer exactement la configuration réseau d'origine.",
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let routes = container(
        row![
            seg_button(p, "OFF".to_string(), n.routing_mode == NetworkRoutingMode::Off, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::Off)), "Ne pas modifier le routage entre Wi-Fi et Ethernet."),
            seg_button(p, "Split Route".to_string(), n.routing_mode == NetworkRoutingMode::SplitRoute, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::SplitRoute)), "Diriger le trafic du jeu sur le lien le plus stable et le reste sur l'autre."),
            seg_button(p, "Wi-Fi".to_string(), n.routing_mode == NetworkRoutingMode::WifiOnly, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::WifiOnly)), "Forcer le routage prioritaire sur l'interface Wi-Fi."),
            seg_button(p, "Eth/USB".to_string(), n.routing_mode == NetworkRoutingMode::EthernetOnly, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::EthernetOnly)), "Forcer le routage prioritaire sur Ethernet / partage USB."),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .width(Length::Fill)
    .style(move |_| theme::segmented_wrap(p));

    let dns = container(
        row![
            seg_button(p, "Système".to_string(), n.dns_preset == DnsPreset::System, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::System)), "Conserver les serveurs DNS configurés par Windows / votre box."),
            seg_button(p, "1.1.1.1".to_string(), n.dns_preset == DnsPreset::Cloudflare, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Cloudflare)), "Utiliser Cloudflare DNS (1.1.1.1) pendant le mode jeu."),
            seg_button(p, "8.8.8.8".to_string(), n.dns_preset == DnsPreset::Google, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Google)), "Utiliser Google DNS (8.8.8.8) pendant le mode jeu."),
            seg_button(p, "9.9.9.9".to_string(), n.dns_preset == DnsPreset::Quad9, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Quad9)), "Utiliser Quad9 DNS (9.9.9.9) pendant le mode jeu."),
            seg_button(p, "OpenDNS".to_string(), n.dns_preset == DnsPreset::OpenDns, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::OpenDns)), "Utiliser OpenDNS pendant le mode jeu."),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .width(Length::Fill)
    .style(move |_| theme::segmented_wrap(p));

    let relay_lbl = if n.relay.protected_key_hex.is_empty() {
        "Relais DNS/TLS Wi-Fi (CLI --set-relay)"
    } else {
        "Relais transparent DNS/TLS Wi-Fi"
    };

    let options_card = container(
        column![
            text("Routage & DNS").size(14).color(p.text),
            routes,
            dns,
            widgets::hairline_h(p),
            widgets::setting_row(p, "Appliquer auto au lancement d'un jeu".to_string(), None, n.optimize_on_game_start, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkOnGameStart))),
            widgets::setting_row(p, "Désactiver Nagle (TCPNoDelay)".to_string(), None, n.disable_nagle, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkNagle))),
            widgets::setting_row(p, "MMCSS sans bridage réseau".to_string(), None, n.disable_network_throttling, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkThrottling))),
            widgets::setting_row(p, "QoS DSCP 46 (jeux UDP)".to_string(), None, n.qos_dscp_games, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkQos))),
            widgets::setting_row(p, "Couper économie d'énergie NIC".to_string(), None, n.disable_nic_power_saving, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkNicPower))),
            widgets::setting_row(p, "Désactiver LSO IPv4".to_string(), None, n.disable_lso_ipv4, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkLso))),
            widgets::setting_row(p, "Couper scan Wi-Fi en arrière-plan".to_string(), None, n.disable_wlan_autoconfig, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkWlanAutoconfig))),
            widgets::setting_row(p, "Ajuster MTU optimal automatiquement".to_string(), None, n.optimize_mtu, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkMtu))),
            widgets::setting_row(p, relay_lbl.to_string(), None, n.relay.enabled, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkRelay))),
        ]
        .spacing(10),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let link_card = |title: &'static str,
                     label: Option<&str>,
                     stats: Option<&crate::network::PingStats>|
     -> Element<'a, Message> {
        let (val, col) = match stats {
            Some(s) if s.received > 0 => (
                format!(
                    "{:.0} ms · {:.0}% perte · j {:.0}",
                    s.avg_ms, s.loss_percent, s.jitter_ms
                ),
                if s.loss_percent == 0.0 && s.avg_ms <= 50.0 {
                    p.success
                } else if s.loss_percent <= 5.0 {
                    p.warning
                } else {
                    p.danger
                },
            ),
            Some(_) => ("Hors ligne / timeout".to_string(), p.danger),
            None => ("Non testé".to_string(), p.text_dim),
        };
        container(
            column![
                text(title).size(10.5).color(p.text_faint),
                text(label.unwrap_or("En attente").to_string())
                    .size(11.5)
                    .color(p.text_dim),
                text(val).size(12.5).color(col),
            ]
            .spacing(3),
        )
        .padding(12)
        .width(Length::Fill)
        .style(move |_| theme::stat_card(p))
        .into()
    };

    let table_el: Element<'a, Message> = match rep {
        None => widgets::empty_state(
            p,
            "Lancez « Analyser » pour mesurer vos liens, DNS, serveurs de jeu et Path MTU.".to_string(),
        ),
        Some(r) => {
            let mut t = column![].spacing(4).width(Length::Fill);
            for (idx, row_stat) in r.dns_results.iter().chain(r.game_servers.iter()).enumerate() {
                let ok = row_stat.received > 0;
                let col = if !ok {
                    p.text_faint
                } else if row_stat.avg_ms <= 35.0 && row_stat.loss_percent == 0.0 {
                    p.success
                } else if row_stat.avg_ms <= 75.0 {
                    p.warning
                } else {
                    p.danger
                };
                let val = if ok {
                    format!("{:.1} ms ({:.0}%)", row_stat.avg_ms, row_stat.loss_percent)
                } else {
                    "timeout".to_string()
                };
                let odd = idx % 2 == 0;
                t = t.push(
                    container(
                        row![
                            row![
                                text(row_stat.label.clone()).size(12).color(p.text),
                                text(format!("({})", row_stat.target))
                                    .size(11)
                                    .font(FONT_MONO)
                                    .color(p.text_faint),
                            ]
                            .spacing(6)
                            .width(Length::Fill),
                            text(val).size(12).color(col),
                        ]
                        .align_y(Alignment::Center),
                    )
                    .padding([6, 8])
                    .width(Length::Fill)
                    .style(move |_| {
                        if odd {
                            theme::list_row(p, false, false)
                        } else {
                            iced::widget::container::Style::default()
                        }
                    }),
                );
            }
            t.into()
        }
    };

    let right_col = column![
        row![
            link_card(
                "WI-FI",
                rep.map(|r| r.links.wifi_label.as_str()),
                rep.and_then(|r| r.links.wifi_stats.as_ref()),
            ),
            link_card(
                "ETHERNET / USB",
                rep.map(|r| r.links.eth_label.as_str()),
                rep.and_then(|r| r.links.eth_stats.as_ref()),
            ),
        ]
        .spacing(10),
        container(
            column![
                row![
                    text("DNS & serveurs de jeu").size(14).color(p.text).width(Length::Fill),
                    widgets::pill_badge(
                        p,
                        rep.and_then(|r| r.discovered_mtu)
                            .map(|m| format!("MTU {m} o"))
                            .unwrap_or_else(|| "MTU n/a".to_string()),
                        Tone::Accent,
                        false,
                    ),
                ]
                .align_y(Alignment::Center),
                table_el,
            ]
            .spacing(10),
        )
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p)),
    ]
    .spacing(14)
    .width(Length::Fill);

    let grid: Element<'a, Message> = if inner_w >= 760.0 {
        row![options_card, right_col].spacing(14).width(Length::Fill).into()
    } else {
        column![options_card, right_col].spacing(14).into()
    };

    column![head, grid].spacing(14).width(Length::Fill).into()
}

// -------- Page 5 : Paramètres --------

fn view_settings_page<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let header = column![
        text("Paramètres").size(19).color(p.text),
        text("Thème, privilèges, mises à jour, automatisation, relance et journal d'activité.")
            .size(12.5)
            .color(p.text_dim),
    ]
    .spacing(2);

    let admin_action: Element<'a, Message> = if app.snap.elevated {
        widgets::pill_badge(p, "Admin".to_string(), Tone::Success, true)
    } else {
        text_btn(
            p,
            "Relancer",
            Some(&app.icons.shield),
            BtnKind::Restore,
            BtnSize::Regular,
            false,
            Some(Message::RelaunchAdmin),
            "Relancer DFWOptimizer avec les droits administrateur (UAC).",
        )
    };

    let theme_picker = container(
        row![
            text_btn(
                p,
                "Sombre",
                Some(&app.icons.moon),
                BtnKind::Seg(app.dark),
                BtnSize::Compact,
                false,
                Some(Message::SetTheme(true)),
                "Activer le thème Obsidian sombre.",
            ),
            text_btn(
                p,
                "Clair",
                Some(&app.icons.sun),
                BtnKind::Seg(!app.dark),
                BtnSize::Compact,
                false,
                Some(Message::SetTheme(false)),
                "Activer le thème clair Crisp Light.",
            ),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let look_card = container(
        column![
            text("Apparence & Privilèges").size(14).color(p.text),
            row![
                column![
                    text("Thème de l'interface").size(12.5).color(p.text),
                    text("Synchronisé avec la barre de titre Windows.")
                        .size(11.5)
                        .color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                theme_picker,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            row![
                column![
                    text("Privilèges administrateur").size(12.5).color(p.text),
                    text(if app.snap.elevated {
                        "Nettoyeur RAM, services, alimentation et réseau actifs."
                    } else {
                        "Relancez en administrateur pour activer toutes les fonctions."
                    })
                    .size(11.5)
                    .color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                admin_action,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            row![
                small_btn(
                    p,
                    "Ouvrir config.json",
                    Some(Message::OpenConfig),
                    "Ouvrir le fichier de configuration dans votre éditeur par défaut.",
                ),
                text_btn(
                    p,
                    "Recharger",
                    None,
                    BtnKind::Restore,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::ReloadConfig)),
                    "Recharger config.json depuis le disque sans redémarrer.",
                ),
                text_btn(
                    p,
                    "Exporter",
                    None,
                    BtnKind::Restore,
                    BtnSize::Regular,
                    false,
                    (!app.file_dialog_open).then_some(Message::StartExportConfig),
                    "Exporter toute la configuration (règles, whitelists, profils) vers un fichier .json.",
                ),
                text_btn(
                    p,
                    "Importer",
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.file_dialog_open).then_some(Message::StartImportConfig),
                    "Importer et valider un fichier config.json existant avant application.",
                ),
                text_btn(
                    p,
                    "Simulation",
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RunDryRun)),
                    "Simuler les actions du mode jeu sans modifier le système.",
                ),
            ]
            .spacing(8)
            .wrap(),
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let auto_card = container(
        column![
            text("Automatisation & Jeux").size(14).color(p.text),
            widgets::setting_row(
                p,
                "Surveillance passive".to_string(),
                Some("Détecte les jeux sans OpenProcess ni injection.".to_string()),
                app.snap.watching,
                Some(|_| Message::ToggleWatch),
            ),
            widgets::setting_row(
                p,
                "Activer le mode jeu automatiquement".to_string(),
                Some("Ferme les apps armées et applique les optimisations au lancement d'un jeu.".to_string()),
                app.snap.config.auto_optimize_on_game_start,
                Some(|_| Message::SendWorker(WorkerCommand::ToggleAutoOptimizeOnGameStart)),
            ),
            widgets::hairline_h(p),
            text_btn(
                p,
                format!(
                    "Configurer la whitelist par jeu ({})",
                    app.snap.config.game_whitelists.len()
                ),
                Some(&app.icons.shield),
                BtnKind::Protect,
                BtnSize::Regular,
                true,
                Some(Message::Goto(NavTab::Apps, Some(AppsSubTab::GameWhitelist), None, None)),
                "Ouvrir la configuration des applications à garder ouvertes pour chaque jeu.",
            ),
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let top_grid: Element<'a, Message> = if inner_w >= 720.0 {
        row![look_card, auto_card].spacing(14).width(Length::Fill).into()
    } else {
        column![look_card, auto_card].spacing(14).into()
    };

    let mut excl_chips = row![].spacing(6);
    if app.snap.config.relaunch_exclusions.is_empty() {
        excl_chips = excl_chips.push(
            text("Aucune exclusion de relance.")
                .size(11.5)
                .color(p.text_dim),
        );
    } else {
        for ex in &app.snap.config.relaunch_exclusions {
            let ex_c = ex.clone();
            excl_chips = excl_chips.push(
                container(
                    row![
                        text(ex.clone()).size(11).color(p.text_dim),
                        icon_square_btn(
                            p,
                            widgets::icon(&app.icons.x, 10.0, p.text_dim),
                            18.0,
                            false,
                            BtnKind::Ghost,
                            Some(Message::SendWorker(WorkerCommand::RemoveRelaunchExclusion(ex_c))),
                            "Autoriser de nouveau la relance automatique de cette application.",
                            tooltip::Position::Top,
                        ),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                )
                .padding([2, 7])
                .style(move |_| theme::badge(p, Tone::Neutral)),
            );
        }
    }
    let excl_chips = excl_chips.wrap();

    let relaunch_card = container(
        column![
            row![
                column![
                    text("Relance automatique à la fin").size(14).color(p.text),
                    text("Un snapshot exact capture tout ce qui tournait avant l'optimisation (premier plan ou arrière-plan). Tout est relancé à la fin sauf les exclusions ci-dessous.")
                        .size(12)
                        .color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                iced::widget::toggler(app.snap.config.relaunch_all_closed_apps)
                    .size(20)
                    .on_toggle(|_| Message::SendWorker(WorkerCommand::ToggleAutoRelaunchAll))
                    .style(theme::toggler_style(p)),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            row![
                text_input("Ne pas relancer cette application (ex: Discord.exe)", &app.new_relaunch_excl)
                    .on_input(Message::NewRelaunchExclChanged)
                    .on_submit(Message::SubmitRelaunchExcl)
                    .padding([6, 10])
                    .size(12)
                    .width(Length::Fill)
                    .style(theme::text_input_style(p)),
                small_btn_icon(
                    p,
                    &app.icons.plus,
                    "Exclure",
                    Some(Message::SubmitRelaunchExcl),
                    "Empêcher la relance automatique de cette application à la fin du jeu.",
                ),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
            excl_chips,
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let updates_card = view_updates_card(app, p);
    let logs_card = view_logs_card(app, p);

    column![header, top_grid, updates_card, relaunch_card, logs_card]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_updates_card<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let (badge_label, badge_tone, detail, progress, primary_action): (
        String,
        Tone,
        String,
        Option<f32>,
        Element<'a, Message>,
    ) = match &app.snap.update_status {
        UpdateStatus::Idle => (
            "Prêt".to_string(),
            Tone::Neutral,
            "Aucune vérification effectuée depuis le démarrage.".to_string(),
            None,
            text_btn(
                p,
                "Rechercher une mise à jour",
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                "Interroger GitHub Releases pour vérifier si une nouvelle version existe.",
            ),
        ),
        UpdateStatus::Checking => (
            "Vérification…".to_string(),
            Tone::Accent,
            "Interrogation sécurisée de GitHub Releases…".to_string(),
            None,
            text_btn(
                p,
                "Vérification…",
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                None,
                "Vérification en cours auprès de GitHub Releases.",
            ),
        ),
        UpdateStatus::UpToDate { checked_version } => (
            "À jour".to_string(),
            Tone::Success,
            format!("Vous utilisez la dernière version publiée ({checked_version})."),
            None,
            text_btn(
                p,
                "Revérifier",
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                "Lancer une nouvelle vérification de mise à jour sur GitHub Releases.",
            ),
        ),
        UpdateStatus::Available(rel) => {
            let mb = rel.gui_size as f64 / (1024.0 * 1024.0);
            let desc = if rel.notes_summary.is_empty() {
                format!(
                    "Nouvelle version {} ({mb:.2} Mo) prête à être installée sans retélécharger l'installeur.",
                    rel.display_version
                )
            } else {
                format!(
                    "Version {} ({mb:.2} Mo) — {}",
                    rel.display_version, rel.notes_summary
                )
            };
            (
                "Mise à jour disponible".to_string(),
                Tone::Accent,
                desc,
                None,
                text_btn(
                    p,
                    "Installer et redémarrer",
                    None,
                    BtnKind::Analyze,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::InstallUpdateAndRestart)),
                    "Télécharger, vérifier le SHA-256, remplacer l'exécutable et redémarrer.",
                ),
            )
        }
        UpdateStatus::Downloading {
            version,
            downloaded_bytes,
            total_bytes,
        } => {
            let pct = if *total_bytes > 0 {
                ((*downloaded_bytes as f64 / *total_bytes as f64) * 100.0).clamp(0.0, 100.0) as f32
            } else {
                0.0
            };
            (
                format!("Téléchargement ({pct:.0}%)"),
                Tone::Accent,
                format!(
                    "{version} — {} / {} (vérification SHA-256 à la fin)",
                    view_model::format_bytes_fr(*downloaded_bytes),
                    view_model::format_bytes_fr(*total_bytes)
                ),
                Some(pct),
                text_btn(
                    p,
                    "Annuler",
                    None,
                    BtnKind::Kill,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::CancelUpdateDownload)),
                    "Interrompre le téléchargement en cours.",
                ),
            )
        }
        UpdateStatus::Applying { version } => (
            "Installation…".to_string(),
            Tone::Warning,
            format!("Remplacement atomique de {version} et redémarrage automatique…"),
            Some(100.0),
            text_btn(
                p,
                "Redémarrage…",
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                None,
                "L'application va redémarrer automatiquement après le remplacement.",
            ),
        ),
        UpdateStatus::Error(err) => (
            "Erreur".to_string(),
            Tone::Danger,
            err.clone(),
            None,
            text_btn(
                p,
                "Réessayer",
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                "Relancer la recherche de mise à jour.",
            ),
        ),
    };

    let mut content = column![
        row![
            column![
                row![
                    text("Mises à jour").size(14).color(p.text),
                    widgets::pill_badge(p, badge_label, badge_tone, true),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .wrap(),
                text(format!(
                    "Version installée : {}",
                    updater::current_display_version()
                ))
                .size(11.5)
                .color(p.text_dim),
            ]
            .spacing(2)
            .width(Length::Fill),
            primary_action,
        ]
        .spacing(12)
        .align_y(Alignment::Center),
        text(detail).size(12).color(p.text_dim),
    ]
    .spacing(10);

    if let Some(pct) = progress {
        content = content.push(widgets::meter_bar(p, pct, p.accent));
    }

    content = content.push(widgets::hairline_h(p)).push(widgets::setting_row(
        p,
        "Vérifier automatiquement au démarrage".to_string(),
        Some("Compare l'empreinte SHA-256 et la version via GitHub Releases sans rien installer sans votre accord.".to_string()),
        app.snap.config.auto_check_updates,
        Some(|_| Message::SendWorker(WorkerCommand::ToggleAutoCheckUpdates)),
    ));

    container(content)
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into()
}

// -------- Carte Journal d'activité (Paramètres) --------

fn view_logs_card<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let preview = app
        .snap
        .logs
        .back()
        .map(String::as_str)
        .unwrap_or("Prêt.");
    let chev = if app.logs_expanded {
        &app.icons.chevron_up
    } else {
        &app.icons.chevron_down
    };

    let header = row![
        row![
            text("Journal d'activité").size(14).color(p.text),
            widgets::pill_badge(p, app.snap.logs.len().to_string(), Tone::Neutral, false),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        text_btn(
            p,
            if app.logs_expanded { "Replier" } else { "Déplier" },
            Some(chev),
            BtnKind::Secondary,
            BtnSize::Compact,
            false,
            Some(Message::ToggleLogs),
            if app.logs_expanded {
                "Masquer les lignes détaillées du journal."
            } else {
                "Afficher toutes les lignes récentes du journal."
            },
        ),
        text_btn(
            p,
            "Copier",
            Some(&app.icons.copy),
            BtnKind::Outline,
            BtnSize::Compact,
            false,
            Some(Message::CopyLogs),
            "Copier tout le journal dans le presse-papiers.",
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body: Element<'a, Message> = if app.logs_expanded {
        let mut lines = column![].spacing(3).width(Length::Fill);
        if app.snap.logs.is_empty() {
            lines = lines.push(
                text("Aucune entrée dans le journal pour le moment.")
                    .size(11.5)
                    .font(FONT_MONO)
                    .color(p.text_faint),
            );
        } else {
            for line in &app.snap.logs {
                let color = if line.contains("[ERREUR]") || line.contains(" ERR]") {
                    p.danger
                } else if line.contains("[SECURITE]") || line.contains("[AVERTISSEMENT]") {
                    p.warning
                } else if line.contains("[RAM]")
                    || line.contains("[DISQUE]")
                    || line.contains("[RÉSEAU]")
                    || line.contains("ACTIF")
                {
                    p.success
                } else {
                    p.text_dim
                };
                lines = lines.push(text(line.clone()).size(11).font(FONT_MONO).color(color));
            }
        }
        container(
            scrollable(container(lines).padding([10, 12]).width(Length::Fill))
                .height(Length::Fixed(220.0))
                .width(Length::Fill)
                .style(theme::scrollable_style(p)),
        )
        .width(Length::Fill)
        .style(move |_| theme::log_body(p))
        .into()
    } else {
        container(
            text(preview)
                .size(11.5)
                .font(FONT_MONO)
                .color(p.text_faint)
                .wrapping(text::Wrapping::None),
        )
        .padding([8, 12])
        .width(Length::Fill)
        .style(move |_| theme::log_body(p))
        .into()
    };

    container(
        column![header, body]
            .spacing(10)
            .width(Length::Fill),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p))
    .into()
}

pub fn run(opts: GuiOptions) -> Result<(), String> {
    let (event_tx, event_rx) = mpsc::unbounded();
    let _ = EVENT_RX.set(Mutex::new(Some(event_rx)));

    let notify_tx = event_tx.clone();
    let controller = GuiController::spawn(
        opts.clone(),
        Box::new(move || {
            let _ = notify_tx.unbounded_send(AppEvent::StateUpdated);
        }),
    );

    let initial_hotkey = controller.snapshot().config.memory_cleaner.enable_hotkey;
    let tray_tx = event_tx.clone();
    let Some(tray) = TrayHandle::spawn(opts.config_path.clone(), initial_hotkey, move |ev| {
        let _ = tray_tx.unbounded_send(AppEvent::Tray(ev));
    })?
    else {
        // Une autre instance est déjà lancée et vient d'être réveillée.
        return Ok(());
    };

    let _ = BOOT_CONFIG.set(Mutex::new(Some(BootPayload {
        opts,
        controller,
        tray,
        event_tx,
    })));

    iced::daemon(boot, update, view)
        .title(title)
        .theme(theme)
        .subscription(subscription)
        .default_font(Font::with_name("Segoe UI"))
        .antialiasing(true)
        .run()
        .map_err(|e| format!("Échec d'exécution iced : {e}"))
}
