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
use crate::games_library;
use crate::gui::controller::{
    GuiController, NoticeTone, UiNotice, UiSnapshot, UpdateStatus, WorkerCommand,
};
use crate::gui::icon;
use crate::auto_config::{self, OptiPreset};
use crate::gui::opti::chat::ChatSender;
use crate::gui::opti::{
    self, ContextStripProps, GamePresetKind, HubModalProps, OnboardingProps, OptiAction,
    OptiAdvisorContext, OptiAnimState, OptiCardProps, OptiChatMessage, OptiHubTab, OptiMood,
    OptiReaction,
};
use crate::gui::theme::{self, Palette, Tone};
use crate::gui::tray::{self, TrayEvent, TrayHandle};
use crate::gui::view_model::{
    self, AnalyzerFilter, AnalyzerSort, AppsSubTab, CleanSubTab, DiskFilter, GameEntry,
    KillListFilter, KillRuleMeta, NavTab, ProtectableApp, ServiceFilter, ServiceRuleMeta,
    SystemSubTab, WlAppFilter,
};
use crate::gui::widgets::{self, IconHandles, ScoreRing, FONT_MONO};
use crate::gui::GuiOptions;
use crate::i18n::{tr, Lang};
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
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const MIN_WINDOW_SIZE: Size = Size::new(480.0, 520.0);
const DEFAULT_WINDOW_SIZE: Size = Size::new(1180.0, 780.0);
const MAX_CONTENT_WIDTH: f32 = 1200.0;

#[derive(Debug, Clone)]
enum AppEvent {
    StateUpdated,
    ExpireToasts,
    OptiTick,
    GameIconsLoaded(Vec<(String, Option<Vec<u8>>)>),
    Tray(TrayEvent),
    ExportPathPicked(Option<PathBuf>),
    ImportPathPicked(Option<PathBuf>),
}

struct OptiAnimTimerState {
    interval_ms: Option<u64>,
    shutdown: bool,
}

struct OptiAnimTimer {
    shared: Arc<(Mutex<OptiAnimTimerState>, Condvar)>,
}

impl OptiAnimTimer {
    fn new(tx: UnboundedSender<AppEvent>) -> Self {
        let shared = Arc::new((
            Mutex::new(OptiAnimTimerState {
                interval_ms: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let shared_thread = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("dfw-opti-anim".to_string())
            .spawn(move || {
                let (lock, cvar) = &*shared_thread;
                let mut guard = lock.lock().unwrap();
                loop {
                    if guard.shutdown {
                        break;
                    }
                    let Some(ms) = guard.interval_ms else {
                        guard = cvar.wait(guard).unwrap();
                        continue;
                    };
                    let (next_guard, res) =
                        cvar.wait_timeout(guard, Duration::from_millis(ms)).unwrap();
                    guard = next_guard;
                    if guard.shutdown {
                        break;
                    }
                    if res.timed_out() && guard.interval_ms.is_some() {
                        let _ = tx.unbounded_send(AppEvent::OptiTick);
                    }
                }
            });
        Self { shared }
    }

    fn schedule(&self, interval_ms: Option<u64>) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            if guard.interval_ms != interval_ms {
                guard.interval_ms = interval_ms;
                cvar.notify_one();
            }
        }
    }
}

impl Drop for OptiAnimTimer {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            guard.interval_ms = None;
            cvar.notify_one();
        }
    }
}

struct ToastTimerState {
    next_deadline: Option<Instant>,
    shutdown: bool,
}

struct ToastTimer {
    shared: Arc<(Mutex<ToastTimerState>, Condvar)>,
}

impl ToastTimer {
    fn new(tx: UnboundedSender<AppEvent>) -> Self {
        let shared = Arc::new((
            Mutex::new(ToastTimerState {
                next_deadline: None,
                shutdown: false,
            }),
            Condvar::new(),
        ));
        let shared_thread = Arc::clone(&shared);
        let _ = std::thread::Builder::new()
            .name("dfw-toast-timer".to_string())
            .spawn(move || {
                let (lock, cvar) = &*shared_thread;
                let mut guard = lock.lock().unwrap();
                loop {
                    if guard.shutdown {
                        break;
                    }
                    let Some(deadline) = guard.next_deadline else {
                        guard = cvar.wait(guard).unwrap();
                        continue;
                    };
                    let now = Instant::now();
                    if now >= deadline {
                        guard.next_deadline = None;
                        drop(guard);
                        let _ = tx.unbounded_send(AppEvent::ExpireToasts);
                        guard = lock.lock().unwrap();
                        continue;
                    }
                    let wait = deadline.saturating_duration_since(now);
                    let (next_guard, _) = cvar.wait_timeout(guard, wait).unwrap();
                    guard = next_guard;
                }
            });
        Self { shared }
    }

    fn schedule(&self, deadline: Option<Instant>) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            if guard.next_deadline != deadline {
                guard.next_deadline = deadline;
                cvar.notify_one();
            }
        }
    }
}

impl Drop for ToastTimer {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            cvar.notify_one();
        }
    }
}

static EVENT_RX: OnceLock<Mutex<Option<UnboundedReceiver<AppEvent>>>> = OnceLock::new();
static BOOT_CONFIG: OnceLock<Mutex<Option<BootPayload>>> = OnceLock::new();

struct BootPayload {
    opts: GuiOptions,
    controller: GuiController,
    tray: TrayHandle,
    event_tx: UnboundedSender<AppEvent>,
    initial_notif_seq: u64,
}

enum EventSink {
    Headless(std::sync::mpsc::Sender<AppEvent>),
    Iced(UnboundedSender<AppEvent>),
}

fn push_event(sink: &Arc<Mutex<EventSink>>, ev: AppEvent) {
    if let Ok(guard) = sink.lock() {
        match &*guard {
            EventSink::Headless(tx) => {
                let _ = tx.send(ev);
            }
            EventSink::Iced(tx) => {
                let _ = tx.unbounded_send(ev);
            }
        }
    }
}

fn default_pref_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct UiPrefs {
    dark: bool,
    #[serde(default = "default_pref_true")]
    opti_animations: bool,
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
        .unwrap_or(UiPrefs {
            dark: true,
            opti_animations: true,
        })
}

fn save_prefs(config_path: &Path, prefs: &UiPrefs) {
    let path = prefs_path(config_path);
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = std::fs::write(path, json);
    }
}

fn make_window_icon(active: bool) -> Option<window::Icon> {
    let rgba = icon::render_logo_rgba_top_down_cached(32, active).to_vec();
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
    iced::futures::stream::unfold((rx, None::<AppEvent>), |(mut maybe_rx, mut pending)| async move {
        use iced::futures::StreamExt;
        if let Some(ev) = pending.take() {
            return Some((Message::External(ev), (maybe_rx, None)));
        }
        let rx = maybe_rx.as_mut()?;
        let ev = rx.next().await?;
        if matches!(ev, AppEvent::StateUpdated) {
            while let Ok(next_ev) = rx.try_recv() {
                if !matches!(next_ev, AppEvent::StateUpdated) {
                    pending = Some(next_ev);
                    break;
                }
            }
        } else if matches!(ev, AppEvent::OptiTick) {
            while let Ok(next_ev) = rx.try_recv() {
                if !matches!(next_ev, AppEvent::OptiTick) {
                    pending = Some(next_ev);
                    break;
                }
            }
        }
        Some((Message::External(ev), (maybe_rx, pending)))
    })
}

#[derive(Debug, Clone)]
struct Toast {
    text: String,
    tone: Tone,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GamesAppsMode {
    Protect,
    Kill,
}

#[derive(Debug, Clone)]
enum Message {
    External(AppEvent),
    WindowOpened(window::Id),
    RawWindowId(window::Id, u64),
    WindowFocusChanged(window::Id, bool),
    WindowResized(Size),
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
    // Profils & Jeux
    GamesSearchChanged(String),
    GamesAppsModeChanged(GamesAppsMode),
    UpdateGameProfilePower(String, Option<bool>),
    UpdateGameProfileRam(String, Option<bool>),
    UpdateGameProfileNet(String, Option<bool>),
    UpdateGameProfileDns(String, Option<DnsPreset>),
    UpdateGameProfileRouting(String, Option<NetworkRoutingMode>),
    ResetGameProfile(String),
    // Opti & Onboarding
    OpenOnboarding(usize),
    OnboardingPrev,
    OnboardingNext,
    OnboardingSkip,
    OnboardingFinish,
    OnboardingRefineApps,
    OnboardingRescan,
    OnboardingToggleApp(String),
    OnboardingToggleService(String),
    OnboardingToggleDefaults(bool),
    OnboardingSelectPreset(OptiPreset),
    OnboardingApplyPlan,
    OptiPoke,
    OptiOpenHub(OptiHubTab),
    OptiCloseHub,
    OptiHubTabChanged(OptiHubTab),
    OptiChatInputChanged(String),
    OptiChatSend,
    OptiChatSendPrompt(String),
    OptiChatClear,
    OptiToggleTabGuide,
    OptiSetAnimations(bool),
    OptiExecuteAction(OptiAction),
    EscapePressed,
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
    window_size: Size,
    last_view_needs: (bool, bool),
    last_active_icon: bool,
    last_notif_seq: u64,
    logo_idle: svg::Handle,
    logo_active: svg::Handle,
    icons: IconHandles,
    opti_anim: OptiAnimState,
    opti_last_tick: Instant,
    opti_anim_timer: Option<OptiAnimTimer>,
    opti_animations: bool,
    opti_tab_guide_open: bool,
    opti_hub_open: bool,
    opti_hub_tab: OptiHubTab,
    opti_chat_input: String,
    opti_chat_messages: Vec<OptiChatMessage>,
    opti_chat_mood: Option<OptiMood>,
    opti_poke_index: usize,
    onboarding_open: bool,
    onboarding_dismissed_session: bool,
    onboarding_step: usize,
    onboarding_selected_apps: HashSet<String>,
    onboarding_selected_services: HashSet<String>,
    onboarding_apply_defaults: bool,
    onboarding_applied_now: bool,
    onboarding_plan_synced: bool,
    opti_tip_index: usize,
    cached_games: Vec<GameEntry>,
    cached_protectable: Vec<ProtectableApp>,
    cached_kill_rules: Vec<KillRuleMeta>,
    cached_service_rules: Vec<ServiceRuleMeta>,
    cached_analyzer_catalog: Vec<AnalyzedApp>,
    seen_apps: HashMap<String, AnalyzedApp>,
    game_icons: HashMap<String, Option<iced::widget::image::Handle>>,
    game_icons_in_flight: HashSet<String>,
    draft_games_rev: u64,
    cache_games_key: Option<(u64, u64, u64)>,
    cache_protectable_key: Option<(u64, u64, u64)>,
    cache_kill_key: Option<(u64, u64)>,
    cache_services_key: Option<(u64, u64)>,
    cache_analyzer_key: Option<(u64, u64, u64)>,
    last_built_tab: Option<NavTab>,
    toast_timer: Option<ToastTimer>,
    games_scan_requested: bool,
    games_search: String,
    games_apps_mode: GamesAppsMode,
    was_game_active: bool,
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

    fn lang(&self) -> Lang {
        self.snap.config.language
    }

    fn status_meta(&self) -> (&'static str, Tone) {
        let lang = self.lang();
        if self.is_busy() {
            (tr(lang, "Optimisation en cours", "Optimizing"), Tone::Warning)
        } else if self.snap.active {
            (tr(lang, "Mode jeu activé", "Game Mode active"), Tone::Success)
        } else {
            (tr(lang, "Mode jeu désactivé", "Game Mode off"), Tone::Neutral)
        }
    }

    fn sync_toast_timer(&mut self) {
        let next_deadline = self.toasts.iter().map(|t| t.expires_at).min();
        if next_deadline.is_some() && self.toast_timer.is_none() {
            self.toast_timer = Some(ToastTimer::new(self.event_tx.clone()));
        }
        if let Some(ref timer) = self.toast_timer {
            timer.schedule(next_deadline);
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
        self.sync_toast_timer();
    }

    fn sync_tray(&self) {
        self.tray.update(
            self.snap.active,
            self.snap.watching,
            &self.snap.detected_game,
            self.snap.config.memory_cleaner.enable_hotkey,
            self.lang(),
        );
    }

    fn sync_game_icons(&mut self) {
        if self.tab != NavTab::Games {
            return;
        }
        let mut pending: Vec<(String, Option<String>)> = Vec::new();
        for g in &self.cached_games {
            if self.game_icons.contains_key(&g.norm)
                || self.game_icons_in_flight.contains(&g.norm)
            {
                continue;
            }
            if g.icon_source.is_none() {
                self.game_icons.insert(g.norm.clone(), None);
                continue;
            }
            self.game_icons_in_flight.insert(g.norm.clone());
            pending.push((g.norm.clone(), g.icon_source.clone()));
        }
        if pending.is_empty() {
            return;
        }
        let tx = self.event_tx.clone();
        let _ = std::thread::Builder::new()
            .name("dfw-game-icons".to_string())
            .spawn(move || {
                let mut results = Vec::with_capacity(pending.len());
                for (norm, src) in pending {
                    let rgba = src
                        .as_deref()
                        .and_then(games_library::extract_icon_rgba_32)
                        .filter(|b| b.len() == 32 * 32 * 4);
                    results.push((norm, rgba));
                }
                let _ = tx.unbounded_send(AppEvent::GameIconsLoaded(results));
            });
    }

    fn release_hidden_ui_caches(&mut self) {
        self.seen_apps.clear();
        self.seen_apps.shrink_to_fit();
        self.cached_analyzer_catalog.clear();
        self.cached_analyzer_catalog.shrink_to_fit();
        self.cached_protectable.clear();
        self.cached_protectable.shrink_to_fit();
        self.pinned_order.clear();
        self.pinned_order.shrink_to_fit();
        self.game_icons.clear();
        self.game_icons.shrink_to_fit();
        self.game_icons_in_flight.clear();
        self.cache_games_key = None;
        self.cache_protectable_key = None;
        self.cache_kill_key = None;
        self.cache_services_key = None;
        self.cache_analyzer_key = None;
        self.last_built_tab = None;
        self.disk_requested = false;
        if !self.onboarding_open {
            self.onboarding_selected_apps.clear();
            self.onboarding_selected_apps.shrink_to_fit();
            self.onboarding_selected_services.clear();
            self.onboarding_selected_services.shrink_to_fit();
        }
    }

    fn sync_onboarding_selection_from_plan(&mut self) {
        if self.onboarding_plan_synced {
            return;
        }
        if let Some(plan) = self.snap.auto_config_plan.as_ref() {
            self.onboarding_selected_apps = plan
                .apps
                .iter()
                .filter(|a| a.recommended)
                .map(|a| a.normalized_name.clone())
                .collect();
            self.onboarding_selected_services = plan
                .services
                .iter()
                .filter(|s| s.recommended)
                .map(|s| s.name.clone())
                .collect();
            self.onboarding_plan_synced = true;
        }
    }

    fn sync_active_view_needs(&mut self) {
        let needs_apps = self.tab == NavTab::Apps
            || self.tab == NavTab::Games
            || self.onboarding_open
            || self.opti_hub_open;
        let needs_services = (self.tab == NavTab::System
            && self.sub_system == SystemSubTab::Services)
            || self.onboarding_open
            || self.opti_hub_open;
        let pair = (needs_apps, needs_services);
        if pair != self.last_view_needs {
            self.last_view_needs = pair;
            self.controller.send(WorkerCommand::SetActiveView {
                needs_apps,
                needs_services,
            });
        }
    }

    fn sync_opti_timer(&mut self) {
        let should_run = !self.shutting_down
            && self.window_id.is_some()
            && self.window_focused
            && self.opti_animations;
        if !should_run {
            if let Some(ref timer) = self.opti_anim_timer {
                timer.schedule(None);
            }
            return;
        }
        if self.opti_anim_timer.is_none() {
            self.opti_anim_timer = Some(OptiAnimTimer::new(self.event_tx.clone()));
            self.opti_last_tick = Instant::now();
        }
        let mood = self.current_opti_mood();
        let interval = if self.opti_anim.is_high_rate(mood)
            || self.opti_hub_open
            || self.onboarding_open
        {
            33
        } else {
            50
        };
        if let Some(ref timer) = self.opti_anim_timer {
            timer.schedule(Some(interval));
        }
    }

    fn current_opti_mood(&self) -> OptiMood {
        if self.is_busy() {
            OptiMood::Scanning
        } else if self.snap.active {
            OptiMood::Gaming
        } else if !self.snap.watching {
            OptiMood::Sleepy
        } else if !self.snap.elevated
            || self.snap.metrics.ram_load_percent > 80
            || !self.snap.pending_restore_failures.is_empty()
        {
            OptiMood::Alert
        } else if self.cached_armed_kill >= 3 {
            OptiMood::Proud
        } else {
            OptiMood::Happy
        }
    }

    fn save_ui_prefs(&self) {
        let prefs = UiPrefs {
            dark: self.dark,
            opti_animations: self.opti_animations,
        };
        save_prefs(&self.opts.config_path, &prefs);
    }

    fn show_background_opti(&self) -> bool {
        !self.opti_hub_open && !self.onboarding_open
    }

    fn ensure_chat_welcome(&mut self) {
        if self.opti_chat_messages.is_empty() {
            self.opti_chat_messages
                .push(opti::welcome_message(&self.snap, self.lang()));
        }
    }

    fn opti_advisor_ctx<'a>(&'a self, selected_game: Option<&'a GameEntry>) -> OptiAdvisorContext<'a> {
        OptiAdvisorContext {
            snap: &self.snap,
            armed_kill: self.cached_armed_kill,
            selected_game,
            tip_index: self.opti_tip_index,
            busy: self.is_busy(),
        }
    }

    fn render_opti_strip<'a>(
        &'a self,
        p: Palette,
        inner_w: f32,
        selected_game: Option<&GameEntry>,
    ) -> Element<'a, Message> {
        let ctx = self.opti_advisor_ctx(selected_game);
        let banner = opti::build_context_banner(
            self.tab,
            self.sub_apps,
            self.sub_clean,
            self.sub_system,
            &ctx,
        );
        let guide = opti::tab_mini_guide(
            self.tab,
            self.sub_apps,
            self.sub_clean,
            self.sub_system,
            self.lang(),
        );
        opti::view_context_strip(
            p,
            ContextStripProps {
                banner,
                guide,
                guide_open: self.opti_tab_guide_open,
                show_avatar: self.show_background_opti(),
                anim: self.opti_anim.clone(),
                dark: self.dark,
                lang: self.lang(),
                inner_w,
                on_poke: Message::OptiPoke,
                on_toggle_guide: Message::OptiToggleTabGuide,
                on_action: Message::OptiExecuteAction,
            },
        )
    }

    fn open_onboarding_at(&mut self, step: usize) {
        self.onboarding_open = true;
        self.onboarding_step = step.min(opti::onboarding_step_count().saturating_sub(1));
        self.onboarding_applied_now = false;
        self.onboarding_plan_synced = false;
        self.sync_active_view_needs();
        self.sync_opti_timer();
        self.controller.send(WorkerCommand::PreviewAutoConfigure);
    }

    fn refresh_view_caches(&mut self) -> bool {
        if self.window_id.is_none() {
            return false;
        }
        let cfg_rev = self.snap.config_rev;
        let apps_rev = self.snap.apps_rev;
        let svcs_rev = self.snap.services_rev;
        let games_rev = self.snap.games_rev;
        let draft_rev = self.draft_games_rev;
        self.last_built_tab = Some(self.tab);

        let mut analyzer_changed = false;

        // Kill rules + compteur armé (toujours tenu à jour sur config_rev pour le Dashboard)
        let want_kill_key = (cfg_rev, apps_rev);
        let kill_cfg_changed = self
            .cache_kill_key
            .map(|(c, _)| c != cfg_rev)
            .unwrap_or(true);
        let kill_apps_needed = self.tab == NavTab::Apps && self.sub_apps == AppsSubTab::Kill;
        if kill_cfg_changed || (kill_apps_needed && self.cache_kill_key != Some(want_kill_key)) {
            self.cached_kill_rules = view_model::build_kill_rules_meta(&self.snap);
            self.cached_armed_kill = self
                .cached_kill_rules
                .iter()
                .filter(|r| r.enabled && !r.denied && !r.whitelisted)
                .count();
            self.cache_kill_key = Some(want_kill_key);
        }

        // Jeux installés / configurés (onglet Jeux ou premier chargement)
        let games_key = (games_rev, cfg_rev, draft_rev);
        if (self.tab == NavTab::Games || self.cache_games_key.is_none())
            && self.cache_games_key != Some(games_key)
        {
            self.cached_games = view_model::build_game_list(&self.snap, &self.draft_games);
            self.cache_games_key = Some(games_key);
            self.sync_game_icons();
        } else if self.tab == NavTab::Games {
            self.sync_game_icons();
        }

        // Applications protégeables (onglet Jeux)
        let prot_key = (apps_rev, cfg_rev, svcs_rev);
        if self.tab == NavTab::Games && self.cache_protectable_key != Some(prot_key) {
            self.cached_protectable = view_model::build_protectable_apps(&self.snap);
            self.cache_protectable_key = Some(prot_key);
        }

        // Services Windows (onglet Système -> Services)
        let svc_key = (svcs_rev, cfg_rev);
        if self.tab == NavTab::System
            && self.sub_system == SystemSubTab::Services
            && self.cache_services_key != Some(svc_key)
        {
            self.cached_service_rules = view_model::build_service_rules_meta(&self.snap);
            self.cache_services_key = Some(svc_key);
        }

        // Catalogue Analyseur temps réel (onglet Apps -> Analyse)
        let an_key = (apps_rev, cfg_rev, svcs_rev);
        if self.tab == NavTab::Apps
            && self.sub_apps == AppsSubTab::Analyze
            && self.cache_analyzer_key != Some(an_key)
        {
            for app in self.snap.analyzed_apps.iter() {
                if !matches!(app.status, AppStopStatus::Protected(_)) {
                    self.seen_apps
                        .insert(app.normalized_name.clone(), app.clone());
                }
            }
            self.cached_analyzer_catalog =
                view_model::build_analyzer_catalog(&self.snap, &self.seen_apps);
            self.cache_analyzer_key = Some(an_key);
            analyzer_changed = true;
        }

        analyzer_changed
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
            #[cfg(windows)]
            tray::bring_window_to_front(self.window_raw_hwnd);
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
                if notice.tone == NoticeTone::Success {
                    self.opti_anim.trigger(OptiReaction::Celebrate);
                    self.sync_opti_timer();
                }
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
            if let Some(ref timer) = self.opti_anim_timer {
                timer.schedule(None);
            }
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
        window_size: DEFAULT_WINDOW_SIZE,
        last_view_needs: (false, false),
        last_active_icon: false,
        last_notif_seq: payload.initial_notif_seq.max(initial_notif_seq),
        logo_idle,
        logo_active,
        icons: IconHandles::new(),
        opti_anim: OptiAnimState::new(prefs.opti_animations),
        opti_last_tick: Instant::now(),
        opti_anim_timer: None,
        opti_animations: prefs.opti_animations,
        opti_tab_guide_open: false,
        opti_hub_open: false,
        opti_hub_tab: OptiHubTab::Chat,
        opti_chat_input: String::new(),
        opti_chat_messages: Vec::new(),
        opti_chat_mood: None,
        opti_poke_index: 0,
        onboarding_open: false,
        onboarding_dismissed_session: false,
        onboarding_step: 0,
        onboarding_selected_apps: HashSet::new(),
        onboarding_selected_services: HashSet::new(),
        onboarding_apply_defaults: true,
        onboarding_applied_now: false,
        onboarding_plan_synced: false,
        opti_tip_index: 0,
        cached_games: Vec::new(),
        cached_protectable: Vec::new(),
        cached_kill_rules: Vec::new(),
        cached_service_rules: Vec::new(),
        cached_analyzer_catalog: Vec::new(),
        seen_apps: HashMap::new(),
        game_icons: HashMap::new(),
        game_icons_in_flight: HashSet::new(),
        draft_games_rev: 0,
        cache_games_key: None,
        cache_protectable_key: None,
        cache_kill_key: None,
        cache_services_key: None,
        cache_analyzer_key: None,
        last_built_tab: None,
        toast_timer: None,
        games_scan_requested: false,
        games_search: String::new(),
        games_apps_mode: GamesAppsMode::Protect,
        was_game_active: false,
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
        if !app.snap.config.onboarding_completed && !app.onboarding_dismissed_session {
            app.open_onboarding_at(0);
        }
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
            iced::Event::Window(window::Event::Resized(size)) => {
                Some(Message::WindowResized(size))
            }
            iced::Event::Window(window::Event::Closed) => Some(Message::WindowClosed(id)),
            iced::Event::Keyboard(iced::keyboard::Event::KeyPressed {
                key: iced::keyboard::Key::Named(iced::keyboard::key::Named::Escape),
                ..
            }) => Some(Message::EscapePressed),
            _ => None,
        }),
    ])
}

fn update(app: &mut DfwApp, message: Message) -> Task<Message> {
    match message {
        Message::External(AppEvent::OptiTick) => {
            let now = Instant::now();
            let dt = now
                .saturating_duration_since(app.opti_last_tick)
                .as_secs_f32()
                .min(0.1);
            app.opti_last_tick = now;
            if app.window_id.is_some() && app.window_focused && app.opti_animations {
                app.opti_anim.advance(dt);
                app.sync_opti_timer();
            } else {
                app.sync_opti_timer();
            }
            Task::none()
        }
        Message::External(AppEvent::ExpireToasts) => {
            let now = Instant::now();
            app.toasts.retain(|t| t.expires_at > now);
            app.sync_toast_timer();
            Task::none()
        }
        Message::External(AppEvent::GameIconsLoaded(results)) => {
            for (norm, maybe_rgba) in results {
                app.game_icons_in_flight.remove(&norm);
                let handle = maybe_rgba
                    .map(|rgba| iced::widget::image::Handle::from_rgba(32, 32, rgba));
                app.game_icons.insert(norm, handle);
            }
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
            let prev_toasts = app.toasts.len();
            app.toasts.retain(|t| t.expires_at > now);
            if app.toasts.len() != prev_toasts {
                app.sync_toast_timer();
            }
            app.snap = app.controller.snapshot();
            if app.snap.update_restart_pending {
                return app.shutdown_and_exit();
            }
            let entering_game_mode = !app.was_game_active && app.snap.active;
            app.was_game_active = app.snap.active;
            app.sync_tray();
            app.drain_notices();
            if app.snap.disk_busy {
                app.disk_requested = false;
            }
            if entering_game_mode && app.snap.config.minimize_to_tray_on_game_mode {
                if let Some(id) = app.window_id.take() {
                    app.window_raw_hwnd = 0;
                    app.window_focused = false;
                    app.release_hidden_ui_caches();
                    app.sync_opti_timer();
                    app.controller.send(WorkerCommand::UpdateUiFocus {
                        hwnd: 0,
                        foreground: false,
                    });
                    app.controller.send(WorkerCommand::ReleaseUiMemory);
                    return window::close(id);
                }
            }
            if app.refresh_view_caches() {
                app.sync_pinned_order(false);
            }
            if app.onboarding_open {
                app.sync_onboarding_selection_from_plan();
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
            TrayEvent::ForegroundChanged => {
                app.controller.send(WorkerCommand::PollDetectionNow);
                Task::none()
            }
            TrayEvent::Quit => app.shutdown_and_exit(),
        },
        Message::WindowOpened(id) => {
            app.window_id = Some(id);
            app.snap = app.controller.snapshot();
            app.was_game_active = app.snap.active;
            app.sync_tray();
            app.refresh_view_caches();
            app.sync_pinned_order(true);
            app.sync_active_view_needs();
            if !app.snap.config.onboarding_completed && !app.onboarding_dismissed_session {
                app.open_onboarding_at(0);
            }
            window::raw_id::<u64>(id).map(move |raw| Message::RawWindowId(id, raw))
        }
        Message::RawWindowId(_id, raw) => {
            app.window_raw_hwnd = raw;
            app.window_focused = true;
            tray::apply_dwm_dark_mode(raw, app.dark);
            tray::bring_window_to_front(raw);
            app.sync_opti_timer();
            app.controller.send(WorkerCommand::UpdateUiFocus {
                hwnd: raw,
                foreground: true,
            });
            Task::none()
        }
        Message::WindowFocusChanged(id, focused) => {
            if app.window_id == Some(id) {
                app.window_focused = focused;
                app.sync_opti_timer();
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: app.window_raw_hwnd,
                    foreground: focused,
                });
            }
            Task::none()
        }
        Message::WindowResized(size) => {
            if (size.width - app.window_size.width).abs() > 0.5
                || (size.height - app.window_size.height).abs() > 0.5
            {
                app.window_size = size;
            }
            Task::none()
        }
        Message::WindowClosed(id) => {
            if app.window_id == Some(id) {
                app.window_id = None;
                app.window_raw_hwnd = 0;
                app.window_focused = false;
                app.release_hidden_ui_caches();
                app.sync_opti_timer();
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: 0,
                    foreground: false,
                });
                app.controller.send(WorkerCommand::ReleaseUiMemory);
            }
            Task::none()
        }
        Message::CloseRequested(id) => {
            if app.window_id == Some(id) {
                app.window_id = None;
                app.window_raw_hwnd = 0;
                app.window_focused = false;
                app.release_hidden_ui_caches();
                app.sync_opti_timer();
                app.controller.send(WorkerCommand::UpdateUiFocus {
                    hwnd: 0,
                    foreground: false,
                });
                app.controller.send(WorkerCommand::ReleaseUiMemory);
            }
            window::close(id)
        }
        Message::SelectTab(tab) => {
            if app.tab != tab {
                app.opti_tab_guide_open = false;
                if app.opti_anim.reaction == OptiReaction::None {
                    app.opti_anim.trigger(OptiReaction::Nudge);
                }
            }
            app.tab = tab;
            app.sync_active_view_needs();
            app.sync_opti_timer();
            if app.refresh_view_caches() {
                app.sync_pinned_order(false);
            }
            if tab == NavTab::Games {
                let _ = app.ensure_selected_game();
                app.sync_game_icons();
                if app.snap.installed_games.is_empty()
                    && !app.snap.games_scanning
                    && !app.games_scan_requested
                {
                    app.games_scan_requested = true;
                    app.controller.send(WorkerCommand::ScanInstalledGames);
                }
            }
            app.maybe_load_disk();
            Task::none()
        }
        Message::SelectAppsSub(sub) => {
            app.sub_apps = sub;
            app.sync_active_view_needs();
            if app.refresh_view_caches() {
                app.sync_pinned_order(false);
            }
            Task::none()
        }
        Message::SelectCleanSub(sub) => {
            app.sub_clean = sub;
            app.sync_active_view_needs();
            app.maybe_load_disk();
            Task::none()
        }
        Message::SelectSystemSub(sub) => {
            app.sub_system = sub;
            app.sync_active_view_needs();
            let _ = app.refresh_view_caches();
            if sub == SystemSubTab::GamerCheck
                && app.snap.gamer_report.is_none()
                && !app.snap.gamer_busy
            {
                app.controller.send(WorkerCommand::RunGamerDiagnostics);
            }
            Task::none()
        }
        Message::Goto(tab, sa, sc, ss) => {
            if app.tab != tab || sa.is_some() || sc.is_some() || ss.is_some() {
                app.opti_tab_guide_open = false;
            }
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
            app.sync_active_view_needs();
            if app.refresh_view_caches() {
                app.sync_pinned_order(false);
            }
            if tab == NavTab::Games {
                let _ = app.ensure_selected_game();
                app.sync_game_icons();
                if app.snap.installed_games.is_empty()
                    && !app.snap.games_scanning
                    && !app.games_scan_requested
                {
                    app.games_scan_requested = true;
                    app.controller.send(WorkerCommand::ScanInstalledGames);
                }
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
                app.save_ui_prefs();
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
            if matches!(cmd, WorkerCommand::ScanInstalledGames) {
                app.game_icons.clear();
                app.game_icons_in_flight.clear();
            }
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
            app.draft_games_rev = app.draft_games_rev.wrapping_add(1);
            if safety::normalize_process_name(&app.selected_game_wl) == norm {
                app.selected_game_wl.clear();
            }
            let _ = app.refresh_view_caches();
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
                app.draft_games_rev = app.draft_games_rev.wrapping_add(1);
            }
            app.selected_game_wl = raw.clone();
            app.new_wl_game.clear();
            let _ = app.refresh_view_caches();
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
        Message::ToggleGameWlApp(proc_name, currently_active) => {
            if let Some(selected) = app.ensure_selected_game() {
                match app.games_apps_mode {
                    GamesAppsMode::Protect => {
                        if currently_active {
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
                    GamesAppsMode::Kill => {
                        if currently_active {
                            app.controller.send(WorkerCommand::RemoveGameKill {
                                game: selected.name,
                                process: proc_name,
                            });
                        } else {
                            app.controller.send(WorkerCommand::AddGameKill {
                                game: selected.name,
                                process: proc_name,
                            });
                        }
                    }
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
                    match app.games_apps_mode {
                        GamesAppsMode::Protect => {
                            app.controller.send(WorkerCommand::AddGameWhitelist {
                                game: selected.name,
                                process: proc_name,
                            });
                        }
                        GamesAppsMode::Kill => {
                            app.controller.send(WorkerCommand::AddGameKill {
                                game: selected.name,
                                process: proc_name,
                            });
                        }
                    }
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
        Message::GamesSearchChanged(v) => {
            app.games_search = v;
            Task::none()
        }
        Message::GamesAppsModeChanged(m) => {
            app.games_apps_mode = m;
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
        Message::OpenOnboarding(step) => {
            app.open_onboarding_at(step);
            Task::none()
        }
        Message::OnboardingPrev => {
            app.onboarding_step = app.onboarding_step.saturating_sub(1);
            Task::none()
        }
        Message::OnboardingNext => {
            let max_step = opti::onboarding_step_count().saturating_sub(1);
            app.onboarding_step = (app.onboarding_step + 1).min(max_step);
            if app.onboarding_step == 2 && app.snap.auto_config_plan.is_none() {
                app.controller.send(WorkerCommand::PreviewAutoConfigure);
            }
            Task::none()
        }
        Message::OnboardingSkip => {
            app.onboarding_open = false;
            app.onboarding_dismissed_session = true;
            app.onboarding_selected_apps.clear();
            app.onboarding_selected_apps.shrink_to_fit();
            app.onboarding_selected_services.clear();
            app.onboarding_selected_services.shrink_to_fit();
            app.sync_active_view_needs();
            app.controller.send(WorkerCommand::SetOnboardingCompleted(true));
            Task::none()
        }
        Message::OnboardingFinish => {
            app.onboarding_open = false;
            app.onboarding_dismissed_session = true;
            app.onboarding_selected_apps.clear();
            app.onboarding_selected_apps.shrink_to_fit();
            app.onboarding_selected_services.clear();
            app.onboarding_selected_services.shrink_to_fit();
            app.sync_active_view_needs();
            app.controller.send(WorkerCommand::SetOnboardingCompleted(true));
            Task::none()
        }
        Message::OnboardingRefineApps => {
            app.onboarding_open = false;
            app.onboarding_dismissed_session = true;
            app.onboarding_selected_apps.clear();
            app.onboarding_selected_apps.shrink_to_fit();
            app.onboarding_selected_services.clear();
            app.onboarding_selected_services.shrink_to_fit();
            app.controller.send(WorkerCommand::SetOnboardingCompleted(true));
            app.tab = NavTab::Apps;
            app.sub_apps = AppsSubTab::Analyze;
            app.sync_active_view_needs();
            Task::none()
        }
        Message::OnboardingRescan => {
            app.onboarding_plan_synced = false;
            app.onboarding_applied_now = false;
            app.controller.send(WorkerCommand::PreviewAutoConfigure);
            Task::none()
        }
        Message::OnboardingToggleApp(norm) => {
            if !app.onboarding_selected_apps.remove(&norm) {
                app.onboarding_selected_apps.insert(norm);
            }
            app.onboarding_applied_now = false;
            Task::none()
        }
        Message::OnboardingToggleService(name) => {
            if !app.onboarding_selected_services.remove(&name) {
                app.onboarding_selected_services.insert(name);
            }
            app.onboarding_applied_now = false;
            Task::none()
        }
        Message::OnboardingToggleDefaults(enabled) => {
            app.onboarding_apply_defaults = enabled;
            app.onboarding_applied_now = false;
            Task::none()
        }
        Message::OnboardingSelectPreset(preset) => {
            if let Some(plan) = app.snap.auto_config_plan.as_ref() {
                let req = auto_config::request_for_preset(preset, plan);
                app.onboarding_selected_apps = req
                    .selected_apps
                    .iter()
                    .map(|n| safety::normalize_process_name(n))
                    .collect();
                app.onboarding_selected_services = req.selected_services.into_iter().collect();
                app.onboarding_apply_defaults = true;
                app.onboarding_applied_now = false;
                app.opti_anim.trigger(OptiReaction::Nudge);
                app.sync_opti_timer();
            }
            Task::none()
        }
        Message::OnboardingApplyPlan => {
            let selected_apps = if let Some(plan) = app.snap.auto_config_plan.as_ref() {
                plan.apps
                    .iter()
                    .filter(|a| app.onboarding_selected_apps.contains(&a.normalized_name))
                    .map(|a| a.exe_name.clone())
                    .collect()
            } else {
                Vec::new()
            };
            let selected_services: Vec<String> =
                app.onboarding_selected_services.iter().cloned().collect();
            let req = crate::auto_config::AutoConfigureRequest {
                selected_apps,
                selected_services,
                apply_recommended_settings: app.onboarding_apply_defaults,
            };
            app.onboarding_applied_now = true;
            app.controller.send(WorkerCommand::ApplyAutoConfigure(req));
            Task::none()
        }
        Message::OptiPoke => {
            app.opti_anim.trigger(OptiReaction::Poke);
            app.sync_opti_timer();
            let quip = opti::poke_quip(app.lang(), app.opti_poke_index);
            app.opti_poke_index = app.opti_poke_index.wrapping_add(1);
            app.push_toast(quip, Tone::Accent);
            Task::none()
        }
        Message::OptiOpenHub(tab) => {
            app.opti_hub_open = true;
            app.opti_hub_tab = tab;
            app.ensure_chat_welcome();
            app.opti_anim.trigger(OptiReaction::Poke);
            app.sync_active_view_needs();
            app.sync_opti_timer();
            if app.snap.auto_config_plan.is_none() || app.snap.analyzed_apps.is_empty() {
                app.controller.send(WorkerCommand::PreviewAutoConfigure);
            }
            Task::none()
        }
        Message::OptiCloseHub => {
            app.opti_hub_open = false;
            app.sync_active_view_needs();
            app.sync_opti_timer();
            Task::none()
        }
        Message::OptiHubTabChanged(tab) => {
            app.opti_hub_tab = tab;
            if tab == OptiHubTab::Chat {
                app.ensure_chat_welcome();
            } else if tab == OptiHubTab::Presets && app.snap.auto_config_plan.is_none() {
                app.controller.send(WorkerCommand::PreviewAutoConfigure);
            }
            app.sync_opti_timer();
            Task::none()
        }
        Message::OptiChatInputChanged(q) => {
            app.opti_chat_input = q;
            Task::none()
        }
        Message::OptiChatSend => {
            let text = app.opti_chat_input.trim().to_string();
            if text.is_empty() {
                return Task::none();
            }
            app.opti_chat_input.clear();
            handle_opti_chat_prompt(app, text)
        }
        Message::OptiChatSendPrompt(text) => {
            let trimmed = text.trim().to_string();
            if trimmed.is_empty() {
                return Task::none();
            }
            handle_opti_chat_prompt(app, trimmed)
        }
        Message::OptiChatClear => {
            app.opti_chat_messages.clear();
            app.opti_chat_input.clear();
            app.opti_chat_mood = None;
            app.ensure_chat_welcome();
            Task::none()
        }
        Message::OptiToggleTabGuide => {
            app.opti_tab_guide_open = !app.opti_tab_guide_open;
            Task::none()
        }
        Message::OptiSetAnimations(enabled) => {
            app.opti_animations = enabled;
            app.opti_anim.enabled = enabled;
            if !enabled {
                app.opti_anim.blink_amount = 0.0;
                app.opti_anim.reaction = OptiReaction::None;
                app.opti_anim.reaction_progress = 0.0;
            }
            app.save_ui_prefs();
            app.sync_opti_timer();
            Task::none()
        }
        Message::EscapePressed => {
            if app.opti_hub_open {
                app.opti_hub_open = false;
                app.sync_active_view_needs();
                app.sync_opti_timer();
            } else if app.onboarding_open {
                app.onboarding_open = false;
                app.onboarding_dismissed_session = true;
                app.sync_active_view_needs();
                app.sync_opti_timer();
            }
            Task::none()
        }
        Message::OptiExecuteAction(action) => {
            match action {
                OptiAction::OpenHub(tab) => {
                    app.opti_hub_open = true;
                    app.opti_hub_tab = tab;
                    if tab == OptiHubTab::Chat {
                        app.ensure_chat_welcome();
                    }
                    app.sync_active_view_needs();
                    if app.snap.auto_config_plan.is_none() || app.snap.analyzed_apps.is_empty() {
                        app.controller.send(WorkerCommand::PreviewAutoConfigure);
                    }
                    app.sync_opti_timer();
                }
                OptiAction::OpenOnboarding(step) => {
                    app.opti_hub_open = false;
                    app.open_onboarding_at(step);
                    app.sync_active_view_needs();
                }
                OptiAction::Goto(tab, sa, sc, ss) => {
                    app.opti_hub_open = false;
                    app.opti_tab_guide_open = false;
                    app.sync_opti_timer();
                    return update(app, Message::Goto(tab, sa, sc, ss));
                }
                OptiAction::RelaunchAdmin => {
                    return update(app, Message::RelaunchAdmin);
                }
                OptiAction::ActivateGameMode => {
                    app.controller.send(WorkerCommand::ActivateNow);
                }
                OptiAction::RestoreGameMode => {
                    app.controller.send(WorkerCommand::RestoreNow);
                }
                OptiAction::OptimizeWithoutClosing => {
                    app.controller.send(WorkerCommand::OptimizeAll);
                }
                OptiAction::CleanRamNow => {
                    app.controller
                        .send(WorkerCommand::CleanMemoryNow("Opti (GUI)".to_string()));
                }
                OptiAction::SetRamAntiStutter(enable) => {
                    if app.snap.config.memory_cleaner.clean_while_gaming != enable {
                        app.controller.send(WorkerCommand::ToggleCleanWhileGaming);
                    }
                }
                OptiAction::LoadDisk => {
                    app.disk_requested = true;
                    app.controller.send(WorkerCommand::LoadDiskEntries);
                }
                OptiAction::ScanDiskSafe => {
                    app.controller
                        .send(WorkerCommand::ApplyDiskPreset(DiskCleanPreset::Default));
                    app.controller.send(WorkerCommand::ScanDiskNow);
                }
                OptiAction::CleanDiskNow => {
                    app.controller.send(WorkerCommand::CleanDiskNow);
                }
                OptiAction::ResetDiskPresetDefault => {
                    app.controller
                        .send(WorkerCommand::ApplyDiskPreset(DiskCleanPreset::Default));
                }
                OptiAction::AnalyzeNetwork => {
                    app.controller.send(WorkerCommand::AnalyzeNetworkNow);
                }
                OptiAction::ApplyNetwork => {
                    app.controller.send(WorkerCommand::ApplyNetworkNow);
                }
                OptiAction::RestoreNetwork => {
                    app.controller.send(WorkerCommand::RestoreNetworkNow);
                }
                OptiAction::SetDnsPreset(preset) => {
                    app.controller
                        .send(WorkerCommand::SetNetworkDnsPreset(preset));
                }
                OptiAction::RunGamerDiagnostics => {
                    app.controller.send(WorkerCommand::RunGamerDiagnostics);
                }
                OptiAction::ApplyGamerFix(id) => {
                    app.controller.send(WorkerCommand::ApplyGamerCheckFix(id));
                }
                OptiAction::ArmApp { name, category } => {
                    app.controller
                        .send(WorkerCommand::ToggleKillByName { name, category });
                }
                OptiAction::SetAppArmed {
                    name,
                    category,
                    armed,
                } => {
                    let norm = crate::safety::normalize_process_name(&name);
                    let currently_armed = app
                        .snap
                        .config
                        .kill_processes
                        .iter()
                        .any(|r| r.enabled && crate::safety::normalize_process_name(&r.name) == norm);
                    if currently_armed != armed {
                        app.controller
                            .send(WorkerCommand::ToggleKillByName { name, category });
                    }
                }
                OptiAction::ArmAllStkSafe => {
                    app.controller.send(WorkerCommand::ArmAllStk {
                        skip_voice_and_overlays: true,
                    });
                }
                OptiAction::WhitelistApp(name) => {
                    app.controller.send(WorkerCommand::AddToWhitelist { name });
                }
                OptiAction::UnwhitelistApp(name) => {
                    app.controller
                        .send(WorkerCommand::RemoveFromWhitelist { name });
                }
                OptiAction::AddGameWhitelist { game, process } => {
                    app.controller
                        .send(WorkerCommand::AddGameWhitelist { game, process });
                }
                OptiAction::RemoveGameWhitelist { game, process } => {
                    app.controller
                        .send(WorkerCommand::RemoveGameWhitelist { game, process });
                }
                OptiAction::AddGameKill { game, process } => {
                    app.controller
                        .send(WorkerCommand::AddGameKill { game, process });
                }
                OptiAction::RemoveGameKill { game, process } => {
                    app.controller
                        .send(WorkerCommand::RemoveGameKill { game, process });
                }
                OptiAction::AddRelaunchExclusion(name) => {
                    app.controller
                        .send(WorkerCommand::AddRelaunchExclusion(name));
                }
                OptiAction::RemoveRelaunchExclusion(name) => {
                    app.controller
                        .send(WorkerCommand::RemoveRelaunchExclusion(name));
                }
                OptiAction::SetRoutingMode(mode) => {
                    app.controller
                        .send(WorkerCommand::SetNetworkRoutingMode(mode));
                }
                OptiAction::CheckForUpdates => {
                    app.controller
                        .send(WorkerCommand::CheckForUpdates { manual: true });
                }
                OptiAction::InstallUpdate => {
                    app.controller.send(WorkerCommand::InstallUpdateAndRestart);
                }
                OptiAction::RunDryRun => {
                    app.controller.send(WorkerCommand::RunDryRun);
                }
                OptiAction::ClearSessionHistory => {
                    app.controller.send(WorkerCommand::ClearSessionHistory);
                }
                OptiAction::SetStartWithWindows(enable) => {
                    if app.snap.config.start_with_windows != enable {
                        app.controller.send(WorkerCommand::ToggleStartWithWindows);
                    }
                }
                OptiAction::SetAutoOptimizeOnGameStart(enable) => {
                    if app.snap.config.auto_optimize_on_game_start != enable {
                        app.controller
                            .send(WorkerCommand::ToggleAutoOptimizeOnGameStart);
                    }
                }
                OptiAction::SetMinimizeToTray(enable) => {
                    if app.snap.config.minimize_to_tray_on_game_mode != enable {
                        app.controller
                            .send(WorkerCommand::ToggleMinimizeToTrayOnGameMode);
                    }
                }
                OptiAction::RefreshAppsScan => {
                    app.controller.send(WorkerCommand::PreviewAutoConfigure);
                }
                OptiAction::OpenConfigFile => {
                    return update(app, Message::OpenConfig);
                }
                OptiAction::CopyLogs => {
                    return update(app, Message::CopyLogs);
                }
                OptiAction::ArmRecommendedServices => {
                    app.controller.send(WorkerCommand::ArmRecommendedServices);
                }
                OptiAction::TogglePowerPlan => {
                    app.controller.send(WorkerCommand::TogglePowerPlan);
                }
                OptiAction::ScanInstalledGames => {
                    app.game_icons.clear();
                    app.game_icons_in_flight.clear();
                    app.controller.send(WorkerCommand::ScanInstalledGames);
                }
                OptiAction::ProtectCompanionsForGame(game) => {
                    app.controller
                        .send(WorkerCommand::ProtectCompanionsForGame(game));
                }
                OptiAction::ApplyGamePreset { game, kind } => {
                    let mut prof = app
                        .snap
                        .config
                        .find_game_profile(&game)
                        .cloned()
                        .unwrap_or_else(|| GameProfile::empty_for(game));
                    match kind {
                        GamePresetKind::Competitive => {
                            prof.manage_power_plan = Some(true);
                            prof.clean_ram_on_start = Some(true);
                            prof.optimize_network = Some(true);
                        }
                        GamePresetKind::Balanced => {
                            prof.manage_power_plan = Some(true);
                            prof.clean_ram_on_start = Some(true);
                            prof.optimize_network = Some(false);
                        }
                    }
                    app.controller.send(WorkerCommand::UpsertGameProfile(prof));
                }
                OptiAction::ApplyOptiPreset(preset) => {
                    app.controller.send(WorkerCommand::ApplyOptiPreset(preset));
                }
                OptiAction::SafeOptimizeBundle => {
                    app.controller
                        .send(WorkerCommand::ApplyOptiPreset(OptiPreset::Balanced));
                    if app.snap.elevated {
                        app.controller
                            .send(WorkerCommand::CleanMemoryNow("Bilan Opti".to_string()));
                    }
                }
                OptiAction::SetWatching(watching) => {
                    app.controller.send(WorkerCommand::SetWatching(watching));
                }
                OptiAction::SetTheme(dark) => {
                    return update(app, Message::SetTheme(dark));
                }
                OptiAction::SetLanguage(lang) => {
                    app.controller.send(WorkerCommand::SetLanguage(lang));
                }
                OptiAction::SetOptiAnimations(enabled) => {
                    return update(app, Message::OptiSetAnimations(enabled));
                }
                OptiAction::NextTip => {
                    app.opti_tip_index = app.opti_tip_index.wrapping_add(1);
                    app.opti_anim.trigger(OptiReaction::Nudge);
                    app.sync_opti_timer();
                }
            }
            Task::none()
        }
    }
}

fn handle_opti_chat_prompt(app: &mut DfwApp, prompt: String) -> Task<Message> {
    app.ensure_chat_welcome();
    let reply = opti::process_chat_message(
        &prompt,
        &app.opti_chat_messages,
        &app.snap,
        app.cached_armed_kill,
        app.dark,
        app.opti_animations,
        app.lang(),
    );
    app.opti_chat_messages.push(OptiChatMessage {
        sender: ChatSender::User,
        text: prompt,
        executed_badge: None,
        actions: Vec::new(),
        turn_ctx: None,
    });
    app.opti_chat_mood = Some(reply.mood);
    let has_auto = !reply.auto_actions.is_empty();
    app.opti_chat_messages.push(OptiChatMessage {
        sender: ChatSender::Opti,
        text: reply.text,
        executed_badge: reply.executed_badge,
        actions: reply.suggested_buttons,
        turn_ctx: reply.turn_ctx,
    });
    if app.opti_chat_messages.len() > 40 {
        let drop_n = app.opti_chat_messages.len() - 40;
        app.opti_chat_messages.drain(0..drop_n);
    }
    if has_auto {
        app.opti_anim.trigger(OptiReaction::Celebrate);
    } else {
        app.opti_anim.trigger(OptiReaction::Nudge);
    }
    app.sync_opti_timer();

    let mut tasks = Vec::new();
    for act in reply.auto_actions {
        tasks.push(update(app, Message::OptiExecuteAction(act)));
    }
    Task::batch(tasks)
}

// -------- Rendu responsive --------

fn view<'a>(app: &'a DfwApp, _id: window::Id) -> Element<'a, Message> {
    let p = app.palette();
    let root = view_for_size(app, p, app.window_size);
    let base = container(root)
        .width(Length::Fill)
        .height(Length::Fill)
        .style(move |_| theme::app_bg(p));

    let toast_layer: Option<Element<'a, Message>> = if app.toasts.is_empty() {
        None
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
        Some(
            container(toast_col)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(Horizontal::Right)
                .align_y(Vertical::Bottom)
                .padding(iced::Padding {
                    top: 0.0,
                    right: 16.0,
                    bottom: 16.0,
                    left: 16.0,
                })
                .into(),
        )
    };

    if app.onboarding_open {
        let armed_apps = app.cached_armed_kill;
        let armed_services = app
            .snap
            .config
            .stop_services
            .iter()
            .filter(|s| s.enabled)
            .count();
        let modal = opti::view_onboarding_modal(
            p,
            OnboardingProps {
                icons: &app.icons,
                anim: app.opti_anim.clone(),
                dark: app.dark,
                lang: app.lang(),
                step: app.onboarding_step,
                elevated: app.snap.elevated,
                plan: app.snap.auto_config_plan.as_deref(),
                selected_apps: &app.onboarding_selected_apps,
                selected_services: &app.onboarding_selected_services,
                apply_defaults: app.onboarding_apply_defaults,
                applied_now: app.onboarding_applied_now,
                armed_apps_count: armed_apps,
                armed_services_count: armed_services,
                auto_mode: app.snap.config.auto_optimize_on_game_start,
                on_poke: Message::OptiPoke,
                on_set_lang: |l| Message::SendWorker(WorkerCommand::SetLanguage(l)),
                on_set_dark: Message::SetTheme,
                on_toggle_app: Message::OnboardingToggleApp,
                on_toggle_service: Message::OnboardingToggleService,
                on_toggle_defaults: Message::OnboardingToggleDefaults,
                on_select_preset: Message::OnboardingSelectPreset,
                on_rescan: Message::OnboardingRescan,
                on_apply_plan: Message::OnboardingApplyPlan,
                on_relaunch_admin: Message::RelaunchAdmin,
                on_prev: Message::OnboardingPrev,
                on_next: Message::OnboardingNext,
                on_skip: Message::OnboardingSkip,
                on_finish: Message::OnboardingFinish,
                on_refine_apps: Message::OnboardingRefineApps,
            },
        );
        let modal_overlay = iced::widget::opaque(modal);
        if let Some(toasts) = toast_layer {
            stack![base, modal_overlay, toasts].into()
        } else {
            stack![base, modal_overlay].into()
        }
    } else if app.opti_hub_open {
        let health =
            opti::compute_health_report(&app.snap, app.cached_armed_kill, app.lang());
        let modal = opti::view_hub_modal(
            p,
            HubModalProps {
                icons: &app.icons,
                anim: app.opti_anim.clone(),
                dark: app.dark,
                lang: app.lang(),
                tab: app.opti_hub_tab,
                chat_mood: app.opti_chat_mood,
                health,
                chat_input: &app.opti_chat_input,
                chat_messages: &app.opti_chat_messages,
                plan: app.snap.auto_config_plan.as_deref(),
                on_close: Message::OptiCloseHub,
                on_poke: Message::OptiPoke,
                on_tab: Message::OptiHubTabChanged,
                on_chat_input: Message::OptiChatInputChanged,
                on_chat_send: Message::OptiChatSend,
                on_chat_prompt: Message::OptiChatSendPrompt,
                on_chat_clear: Message::OptiChatClear,
                on_action: Message::OptiExecuteAction,
            },
        );
        let modal_overlay = iced::widget::opaque(modal);
        if let Some(toasts) = toast_layer {
            stack![base, modal_overlay, toasts].into()
        } else {
            stack![base, modal_overlay].into()
        }
    } else if let Some(toasts) = toast_layer {
        stack![base, toasts].into()
    } else {
        base.into()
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
        BtnKind::Optimize => {
            if p.dark {
                iced::Color::from_rgb8(4, 19, 9)
            } else {
                iced::Color::WHITE
            }
        }
        BtnKind::Clean => {
            if p.dark {
                iced::Color::from_rgb8(26, 16, 4)
            } else {
                iced::Color::WHITE
            }
        }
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
            let fg = if p.dark {
                iced::Color::from_rgb8(4, 19, 9)
            } else {
                iced::Color::WHITE
            };
            theme::btn_semantic_solid(p.success, fg, 8.0)(t, s)
        }
        BtnKind::Clean => {
            let fg = if p.dark {
                iced::Color::from_rgb8(26, 16, 4)
            } else {
                iced::Color::WHITE
            };
            theme::btn_semantic_solid(p.clean, fg, 8.0)(t, s)
        }
        BtnKind::CleanSoft => {
            let hover_fg = if p.dark {
                iced::Color::from_rgb8(26, 16, 4)
            } else {
                iced::Color::WHITE
            };
            theme::btn_semantic_soft(
                p.clean_soft,
                p.clean,
                p.clean_border,
                p.clean,
                hover_fg,
                8.0,
            )(t, s)
        }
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
    lang: Lang,
) -> [(NavTab, &'a svg::Handle, &'static str, &'static str); 6] {
    [
        (
            NavTab::Dashboard,
            &icons.home,
            tr(lang, "Accueil", "Home"),
            tr(lang, "Vue d'ensemble et actions rapides.", "Overview and quick actions."),
        ),
        (
            NavTab::Games,
            &icons.gamepad,
            tr(lang, "Mes Jeux", "My Games"),
            tr(
                lang,
                "Jeux installés, profils, apps à protéger et à fermer par jeu.",
                "Installed games, profiles, per-game protect and close rules.",
            ),
        ),
        (
            NavTab::Apps,
            &icons.apps,
            tr(lang, "Applications", "Apps"),
            tr(
                lang,
                "Analyser les apps actives et gérer les listes globales.",
                "Analyze active apps and manage global lists.",
            ),
        ),
        (
            NavTab::Cleaning,
            &icons.bolt,
            tr(lang, "Nettoyage", "Cleaning"),
            tr(
                lang,
                "Purger la RAM et nettoyer les fichiers temporaires.",
                "Purge RAM and clean temporary disk files.",
            ),
        ),
        (
            NavTab::System,
            &icons.chart,
            tr(lang, "Système", "System"),
            tr(
                lang,
                "Services Windows, alimentation, réseau et diagnostic.",
                "Windows services, power plan, network, and diagnostics.",
            ),
        ),
        (
            NavTab::Settings,
            &icons.settings,
            tr(lang, "Paramètres", "Settings"),
            tr(
                lang,
                "Thème, langue, privilèges, mises à jour et journal.",
                "Theme, language, privileges, updates, and log.",
            ),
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

    let lang = app.lang();
    let mut nav = column![].spacing(4).width(Length::Fill);
    for (tab, ic_handle, label, nav_tip) in nav_items(&app.icons, lang) {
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

    let lang = app.lang();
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
                    text(tr(lang, "Surveillance", "Monitoring")).size(12).color(p.text).width(Length::Fill),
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
            tr(lang, "Mettre en pause la détection automatique.", "Pause automatic game detection.")
        } else {
            tr(lang, "Reprendre la détection automatique.", "Resume automatic game detection.")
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
        tr(lang, "Ouvrir config.json.", "Open config.json."),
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
                tr(lang, "Relancer en administrateur.", "Relaunch as administrator."),
                tooltip::Position::Right,
            ));
        }
        col.into()
    } else {
        let mut r = row![
            text(if app.snap.elevated {
                tr(lang, "Admin actif", "Admin active")
            } else {
                tr(lang, "Non-Admin", "Standard")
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
                tr(lang, "Relancer en administrateur.", "Relaunch as administrator."),
                tooltip::Position::Top,
            ));
        }
        r.push(cfg_btn).into()
    };

    let health = opti::compute_health_report(&app.snap, armed, lang);
    let opti_widget = opti::view_sidebar_widget(
        p,
        &app.icons,
        health.score,
        health.urgent_count,
        rail,
        lang,
        Message::OptiOpenHub(OptiHubTab::Chat),
    );

    let footer = column![
        widgets::hairline_h(p),
        opti_widget,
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
    let lang = app.lang();
    let mut nav = row![].spacing(3).align_y(Alignment::Center);
    for (tab, ic_handle, label, nav_tip) in nav_items(&app.icons, lang) {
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

    let health = opti::compute_health_report(&app.snap, app.cached_armed_kill, lang);
    let mut right = row![opti::view_topbar_button(
        p,
        &app.icons,
        health.score,
        health.urgent_count,
        lang,
        Message::OptiOpenHub(OptiHubTab::Chat),
    )]
    .spacing(4)
    .align_y(Alignment::Center);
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
    let lang = app.lang();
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
        .map(|v| format!(" · +{v} {}", tr(lang, "Mo", "MB")))
        .unwrap_or_default();
    let ram_sub = if m.ram_total_mb > 0 {
        format!(
            "{} {} {}{freed_tag}",
            m.ram_free_mb,
            tr(lang, "Mo", "MB"),
            tr(lang, "libres", "free")
        )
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
        format!("{}: {}", tr(lang, "État", "State"), app.snap.debounce_state),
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
            .map(|v| view_model::format_mb(v, lang))
            .unwrap_or_else(|| "N/A".to_string()),
        if m.vram_used_mb.is_some() { 35.0 } else { 0.0 },
        p.accent,
        format!("{} · {non_ess} {}", m.vram_source, tr(lang, "non ess.", "non-ess.")),
    );

    let net = &m.net;
    let mut net_lbl = match net.link_type {
        "Ethernet" => "ETH".to_string(),
        "Wi-Fi" => "WI-FI".to_string(),
        _ => tr(lang, "RÉSEAU", "NETWORK").to_string(),
    };
    if app.snap.net_active {
        net_lbl.push_str(tr(lang, " · ACTIF", " · ACTIVE"));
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
                tr(lang, "Hors ligne", "Offline").to_string()
            } else {
                "—".to_string()
            },
            0.0,
            p.accent,
        ),
    };
    let net_sub = format!(
        "↓ {}  ↑ {}",
        view_model::format_rate(net.rx_bytes_per_sec, lang),
        view_model::format_rate(net.tx_bytes_per_sec, lang)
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
        NavTab::Games => view_games_page(app, p, inner_w),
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
    let lang = app.lang();
    let (status_lbl, status_tone) = app.status_meta();
    let busy = app.is_busy();
    let stats = &app.snap.lifetime_stats;
    let free_pct = 100u32.saturating_sub(app.snap.metrics.ram_load_percent);
    let kill_count = app.cached_armed_kill;
    let wl_global = app.snap.config.whitelist_processes.len();
    let wl_game = app.cached_games.len();
    let excl = app.snap.config.relaunch_exclusions.len();

    let hero_copy = column![
        widgets::pill_badge(p, status_lbl.to_string(), status_tone, true),
        text(if app.snap.active {
            tr(lang, "Votre PC est optimisé pour le jeu", "Your PC is optimized for gaming")
        } else {
            tr(lang, "Prêt à optimiser votre session", "Ready to optimize your session")
        })
        .size(21)
        .color(p.text),
        row![
            text(format!(
                "{}: {}",
                tr(lang, "Détection", "Detection"),
                app.snap.detected_game
            ))
            .size(12)
            .color(p.text_dim),
            text(format!(
                "{}: {}",
                tr(lang, "Mode auto", "Auto mode"),
                if app.snap.config.auto_optimize_on_game_start {
                    tr(lang, "activé", "on")
                } else {
                    tr(lang, "désactivé", "off")
                }
            ))
            .size(12)
            .color(p.text_dim),
            text(format!(
                "{}: {}",
                tr(lang, "Relance", "Relaunch"),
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
            tr(lang, "Désactiver & Restaurer", "Disable & Restore"),
            Some(&app.icons.stop),
            BtnKind::KillActive,
            BtnSize::Large,
            true,
            Some(Message::SendWorker(WorkerCommand::RestoreNow)),
            tr(
                lang,
                "Arrête le mode jeu, relance les apps du snapshot et restaure Windows.",
                "Stops Game Mode, relaunches snapshot apps, and restores Windows.",
            ),
        )
    } else {
        text_btn(
            p,
            tr(lang, "Activer le mode jeu", "Enable Game Mode"),
            Some(&app.icons.play),
            BtnKind::Optimize,
            BtnSize::Large,
            true,
            Some(Message::SendWorker(WorkerCommand::ActivateNow)),
            tr(
                lang,
                "Capture un snapshot, ferme les apps armées, stoppe les services Windows et optimise le PC.",
                "Captures a snapshot, closes armed apps, stops Windows services, and optimizes the PC.",
            ),
        )
    };

    let optimize_btn = text_btn(
        p,
        tr(lang, "Optimiser sans fermer d'app", "Optimize without closing apps"),
        Some(&app.icons.bolt),
        BtnKind::CleanSoft,
        BtnSize::Large,
        true,
        (!busy).then_some(Message::SendWorker(WorkerCommand::OptimizeAll)),
        tr(
            lang,
            "Nettoie RAM, VRAM, réseau et disque sans fermer aucune application.",
            "Cleans RAM, VRAM, network, and disk without closing any application.",
        ),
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
        tr(lang, "STOCKAGE LIBÉRÉ", "STORAGE FREED"),
        view_model::format_bytes(stats.disk_bytes_freed, lang),
        app.snap
            .disk_last_freed_bytes
            .filter(|&b| b > 0)
            .map(|b| format!("{}: {}", tr(lang, "Dernier", "Last"), view_model::format_bytes(b, lang)))
            .unwrap_or_else(|| tr(lang, "Depuis le début", "All time").to_string()),
    );
    let c2 = widgets::stat_card(
        p,
        tr(lang, "RAM LIBÉRÉE", "RAM FREED"),
        view_model::format_mb(stats.ram_mb_freed, lang),
        tr(lang, "Depuis le début", "All time").to_string(),
    );
    let c3 = widgets::stat_card(
        p,
        tr(lang, "APPS FERMÉES", "APPS CLOSED"),
        stats.apps_closed.to_string(),
        tr(lang, "Depuis le début", "All time").to_string(),
    );
    let c4 = widgets::stat_card(
        p,
        tr(lang, "RAM LIBRE ACTUELLE", "CURRENT FREE RAM"),
        format!("{free_pct}%"),
        format!(
            "{} / {} {}",
            app.snap.metrics.ram_free_mb,
            app.snap.metrics.ram_total_mb,
            tr(lang, "Mo", "MB")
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
            text(tr(lang, "Protection & règles actives", "Protection & active rules")).size(14).color(p.text),
            row![
                quick_tile(
                    kill_count,
                    tr(lang, "Apps armées à fermer", "Armed apps to close"),
                    tr(lang, "Ouvrir la liste des applications à fermer.", "Open the apps to close list."),
                    Message::Goto(NavTab::Apps, Some(AppsSubTab::Kill), None, None)
                ),
                quick_tile(
                    wl_game,
                    tr(lang, "Mes Jeux", "My Games"),
                    tr(lang, "Gérer les profils et règles par jeu.", "Manage per-game profiles and rules."),
                    Message::Goto(NavTab::Games, None, None, None)
                ),
            ]
            .spacing(8),
            row![
                quick_tile(
                    wl_global,
                    tr(lang, "Whitelist globale", "Global whitelist"),
                    tr(lang, "Applications protégées pour tous les jeux.", "Apps protected across all games."),
                    Message::Goto(NavTab::Apps, Some(AppsSubTab::Whitelist), None, None)
                ),
                quick_tile(
                    excl,
                    tr(lang, "Exclusions de relance", "Relaunch exclusions"),
                    tr(lang, "Applications jamais relancées à la fin.", "Apps never relaunched on exit."),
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
                text(tr(lang, "Actions rapides", "Quick actions")).size(14).color(p.text).width(Length::Fill),
                container(text("Ctrl+Shift+M").size(10.5).font(FONT_MONO).color(p.text_dim))
                    .padding([2, 6])
                    .style(move |_| theme::segmented_wrap(p)),
            ]
            .align_y(Alignment::Center),
            text(tr(
                lang,
                "« Activer le mode jeu » ferme les apps armées sans nettoyer le disque. « Optimiser » nettoie RAM, VRAM, réseau et disque sans fermer d'app.",
                "\"Enable Game Mode\" closes armed apps without disk cleanup. \"Optimize\" cleans RAM, VRAM, network, and disk without closing apps.",
            ))
            .size(12)
            .color(p.text_dim),
            row![
                text_btn(
                    p,
                    tr(lang, "Nettoyer RAM", "Clean RAM"),
                    Some(&app.icons.bolt),
                    BtnKind::CleanSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.memory_clean_in_progress).then_some(Message::SendWorker(
                        WorkerCommand::CleanMemoryNow("manuel (GUI)".to_string())
                    )),
                    tr(lang, "Purge immédiatement les zones mémoire activées.", "Immediately purges enabled memory areas."),
                ),
                text_btn(
                    p,
                    tr(lang, "Nettoyeur disque", "Disk Cleaner"),
                    None,
                    BtnKind::CleanSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::Goto(NavTab::Cleaning, None, Some(CleanSubTab::Disk), None)),
                    tr(lang, "Ouvrir le nettoyeur disque.", "Open the disk cleaner."),
                ),
                text_btn(
                    p,
                    tr(lang, "Tester réseau", "Test network"),
                    Some(&app.icons.search),
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::AnalyzeNetworkNow)),
                    tr(lang, "Mesurer la latence, perte de paquets, DNS et MTU.", "Measure latency, packet loss, DNS, and MTU."),
                ),
                text_btn(
                    p,
                    tr(lang, "Simulation", "Dry run"),
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RunDryRun)),
                    tr(lang, "Simuler le mode jeu sans rien modifier.", "Simulate Game Mode without making changes."),
                ),
                small_btn(
                    p,
                    "config.json",
                    Some(Message::OpenConfig),
                    tr(lang, "Ouvrir config.json.", "Open config.json."),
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

    let partial_restore_banner: Option<Element<'a, Message>> =
        (!app.snap.active && !app.snap.pending_restore_failures.is_empty()).then(|| {
            let count = app.snap.pending_restore_failures.len();
            let mut details = column![].spacing(2);
            for line in app.snap.pending_restore_failures.iter().take(3) {
                details = details.push(text(line.clone()).size(11.5).color(p.text_dim));
            }
            if count > 3 {
                details = details.push(
                    text(format!(
                        "+{} {}",
                        count - 3,
                        tr(lang, "autre(s) élément(s)", "more item(s)")
                    ))
                    .size(11.5)
                    .color(p.text_dim),
                );
            }
            container(
                row![
                    column![
                        row![
                            widgets::pill_badge(
                                p,
                                tr(lang, "Restauration partielle", "Partial restore").to_string(),
                                Tone::Warning,
                                true,
                            ),
                            text(if lang == Lang::En {
                                format!(
                                    "Game Mode is off, but {count} item(s) could not be restored."
                                )
                            } else {
                                format!(
                                    "Le mode jeu est désactivé, mais {count} élément(s) n'ont pas pu être restaurés."
                                )
                            })
                            .size(12.5)
                            .color(p.text),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center)
                        .wrap(),
                        details,
                    ]
                    .spacing(4)
                    .width(Length::Fill),
                    row![
                        text_btn(
                            p,
                            tr(lang, "Réessayer", "Retry"),
                            None,
                            BtnKind::Restore,
                            BtnSize::Regular,
                            false,
                            Some(Message::SendWorker(WorkerCommand::RestoreNow)),
                            tr(
                                lang,
                                "Relancer la restauration des éléments restants.",
                                "Retry restoring the remaining items.",
                            ),
                        ),
                        text_btn(
                            p,
                            tr(lang, "Ignorer", "Dismiss"),
                            None,
                            BtnKind::Ghost,
                            BtnSize::Regular,
                            false,
                            Some(Message::SendWorker(WorkerCommand::DismissPendingRestore)),
                            tr(
                                lang,
                                "Masquer cet avertissement et nettoyer l'état résiduel.",
                                "Hide this warning and clear the residual state.",
                            ),
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            )
            .padding([12, 16])
            .width(Length::Fill)
            .style(move |_| theme::alert(p, Tone::Warning))
            .into()
        });

    let snapshot_card: Option<Element<'a, Message>> = app.snap.active_snapshot.as_ref().map(|snap| {
        let mut chips = row![].spacing(6);
        for a in &snap.apps {
            let (tag, tone) = if a.excluded_from_relaunch {
                (tr(lang, "exclu relance", "no relaunch"), Tone::Warning)
            } else if a.had_visible_window {
                (tr(lang, "fenêtre", "window"), Tone::Success)
            } else {
                (tr(lang, "arrière-plan", "background"), Tone::Restore)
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
                    text(tr(lang, "Snapshot de session active", "Active session snapshot"))
                        .size(14)
                        .color(p.text)
                        .width(Length::Fill),
                    widgets::pill_badge(
                        p,
                        format!(
                            "{} {} · {} {}",
                            snap.apps.len(),
                            tr(lang, "app(s)", "app(s)"),
                            snap.services.len(),
                            tr(lang, "service(s)", "service(s)")
                        ),
                        Tone::Success,
                        true,
                    ),
                ]
                .align_y(Alignment::Center),
                text(tr(
                    lang,
                    "Tout ce qui était ouvert ou actif avant le mode jeu est figé ici et sera restauré exactement à l'arrêt (hors exclusions « Ne pas relancer »).",
                    "Everything running before Game Mode is captured here and will be restored when it ends (except \"Do not relaunch\" exclusions).",
                ))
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

    let health = opti::compute_health_report(&app.snap, kill_count, lang);
    let ctx = app.opti_advisor_ctx(None);
    let banner = opti::build_context_banner(
        NavTab::Dashboard,
        app.sub_apps,
        app.sub_clean,
        app.sub_system,
        &ctx,
    );
    let opti_home_card = opti::view_home_card(
        p,
        OptiCardProps {
            banner,
            anim: app.opti_anim.clone(),
            dark: app.dark,
            show_avatar: app.show_background_opti(),
            health_score: health.score,
            lang,
            inner_w,
            on_poke: Message::OptiPoke,
            on_open_hub: Message::OptiOpenHub(OptiHubTab::Checkup),
            on_action: Message::OptiExecuteAction,
        },
    );

    let mut page = column![].spacing(14).width(Length::Fill);
    if let Some(banner) = view_update_banner(app, p) {
        page = page.push(banner);
    }
    page = page.push(hero).push(opti_home_card);
    if let Some(warn) = partial_restore_banner {
        page = page.push(warn);
    }
    page = page.push(kpis);
    if let Some(sc) = snapshot_card {
        page = page.push(sc);
    }
    page.push(bottom)
        .push(view_session_history_card(app, p))
        .into()
}

fn view_session_history_card<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang();
    let count = app.snap.session_history.len();
    let header = row![
        row![
            text(tr(lang, "Historique des sessions", "Session history")).size(14).color(p.text),
            widgets::pill_badge(p, count.to_string(), Tone::Neutral, false),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        text_btn(
            p,
            tr(lang, "Effacer", "Clear"),
            Some(&app.icons.trash),
            BtnKind::Ghost,
            BtnSize::Compact,
            false,
            (count > 0).then_some(Message::SendWorker(WorkerCommand::ClearSessionHistory)),
            tr(lang, "Effacer l'historique des sessions.", "Clear recorded session history."),
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body: Element<'a, Message> = if app.snap.session_history.is_empty() {
        widgets::empty_state(
            p,
            tr(
                lang,
                "Aucune session enregistrée.",
                "No sessions recorded yet.",
            )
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
                    view_model::format_duration(entry.duration_secs, lang),
                    Tone::Neutral,
                    false,
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center);
            if let Some(ref prof) = entry.profile_applied {
                left = left.push(widgets::pill_badge(
                    p,
                    format!(
                        "{} {}",
                        tr(lang, "Profil", "Profile"),
                        view_model::pretty_game_name(prof)
                    ),
                    Tone::Analyze,
                    false,
                ));
            }
            let status_badge = if entry.restore_failures == 0 {
                widgets::pill_badge(p, "OK".to_string(), Tone::Success, false)
            } else {
                widgets::pill_badge(
                    p,
                    format!("{} {}", entry.restore_failures, tr(lang, "échec(s)", "failed")),
                    Tone::Warning,
                    false,
                )
            };
            let stats_line = format!(
                "+{} {} · {} {} · {} {} · {} svc",
                entry.ram_freed_mb,
                tr(lang, "Mo", "MB"),
                entry.apps_closed,
                tr(lang, "fermée(s)", "closed"),
                entry.apps_relaunched,
                tr(lang, "relancée(s)", "relaunched"),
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
    let lang = app.lang();
    match &app.snap.update_status {
        UpdateStatus::Available(rel) => {
            let size_mb = rel.gui_size as f64 / (1024.0 * 1024.0);
            Some(
                container(
                    row![
                        column![
                            row![
                                widgets::pill_badge(
                                    p,
                                    tr(lang, "MAJ disponible", "Update available").to_string(),
                                    Tone::Accent,
                                    true,
                                ),
                                text(format!(
                                    "Version {} ({size_mb:.2} {})",
                                    rel.display_version,
                                    tr(lang, "Mo", "MB")
                                ))
                                .size(13)
                                .color(p.text),
                            ]
                            .spacing(8)
                            .align_y(Alignment::Center)
                            .wrap(),
                            text(if rel.notes_summary.is_empty() {
                                tr(
                                    lang,
                                    "Téléchargement HTTPS sécurisé + vérification SHA-256 + remplacement atomique.",
                                    "Secure HTTPS download + SHA-256 check + atomic replacement.",
                                )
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
                            tr(lang, "Installer et redémarrer", "Install & restart"),
                            None,
                            BtnKind::Analyze,
                            BtnSize::Regular,
                            false,
                            Some(Message::SendWorker(WorkerCommand::InstallUpdateAndRestart)),
                            tr(
                                lang,
                                "Télécharge, vérifie le SHA-256, remplace l'exécutable et relance l'app.",
                                "Downloads, verifies SHA-256, replaces the binary, and restarts.",
                            ),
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
                                "{} {version} ({:.0}%)",
                                tr(lang, "Téléchargement de la mise à jour", "Downloading update"),
                                pct
                            ))
                            .size(12.5)
                            .color(p.text)
                            .width(Length::Fill),
                            text(format!(
                                "{} / {}",
                                view_model::format_bytes(*downloaded_bytes, lang),
                                view_model::format_bytes(*total_bytes, lang)
                            ))
                            .size(11.5)
                            .color(p.text_dim),
                            text_btn(
                                p,
                                tr(lang, "Annuler", "Cancel"),
                                None,
                                BtnKind::Outline,
                                BtnSize::Compact,
                                false,
                                Some(Message::SendWorker(WorkerCommand::CancelUpdateDownload)),
                                tr(lang, "Interrompre le téléchargement de la mise à jour.", "Cancel the update download."),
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
                    "{} {version} {}",
                    tr(lang, "Application de la mise à jour", "Applying update"),
                    tr(lang, "et redémarrage automatique…", "and restarting automatically…")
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
    let lang = app.lang();
    let header = column![
        text(tr(lang, "Applications", "Apps")).size(19).color(p.text),
        text(tr(
            lang,
            "Analysez vos applications et gérez les listes globales à fermer et à protéger.",
            "Analyze active apps and manage global close and protection lists.",
        ))
        .size(12.5)
        .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                tr(lang, "Analyse", "Analyze").to_string(),
                app.sub_apps == AppsSubTab::Analyze,
                Message::SelectAppsSub(AppsSubTab::Analyze),
                tr(lang, "Inspecter les applications actives et leur consommation.", "Inspect active apps and resource usage."),
            ),
            seg_button(
                p,
                format!("{} ({})", tr(lang, "À fermer", "To close"), app.snap.config.kill_processes.len()),
                app.sub_apps == AppsSubTab::Kill,
                Message::SelectAppsSub(AppsSubTab::Kill),
                tr(lang, "Gérer les applications fermées pendant le mode jeu.", "Manage apps closed during Game Mode."),
            ),
            seg_button(
                p,
                format!("{} ({})", tr(lang, "Whitelist", "Whitelist"), app.snap.config.whitelist_processes.len()),
                app.sub_apps == AppsSubTab::Whitelist,
                Message::SelectAppsSub(AppsSubTab::Whitelist),
                tr(lang, "Applications protégées pour tous les jeux.", "Apps protected for all games."),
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
    };

    let strip = app.render_opti_strip(p, inner_w, None);
    column![header, subtabs, strip, body]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_analyzer<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let lang = app.lang();
    let filters = container(
        row![
            seg_button(
                p,
                tr(lang, "Non ess.", "Non-ess.").to_string(),
                app.analyzer_filter == AnalyzerFilter::NonEssential,
                Message::AnalyzerFilterChanged(AnalyzerFilter::NonEssential),
                tr(lang, "Afficher les applications non essentielles, STK et suivies (même inactives).", "Show non-essential, STK, and tracked apps (even when stopped)."),
            ),
            seg_button(
                p,
                "Kill ON".to_string(),
                app.analyzer_filter == AnalyzerFilter::Armed,
                Message::AnalyzerFilterChanged(AnalyzerFilter::Armed),
                tr(lang, "Afficher uniquement les applications actuellement armées à fermer.", "Show only apps currently armed to close."),
            ),
            seg_button(
                p,
                tr(lang, "Sans Kill", "No Kill").to_string(),
                app.analyzer_filter == AnalyzerFilter::NotArmed,
                Message::AnalyzerFilterChanged(AnalyzerFilter::NotArmed),
                tr(lang, "Afficher toutes les applications non protégées qui n'ont pas Kill ON.", "Show unprotected apps without Kill ON."),
            ),
            seg_button(
                p,
                tr(lang, "Toutes", "All").to_string(),
                app.analyzer_filter == AnalyzerFilter::All,
                Message::AnalyzerFilterChanged(AnalyzerFilter::All),
                tr(lang, "Afficher tous les processus connus et détectés sur la machine.", "Show all known and detected processes."),
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let sorts = container(
        row![
            seg_button(p, "Impact".to_string(), app.analyzer_sort == AnalyzerSort::Impact, Message::AnalyzerSortChanged(AnalyzerSort::Impact), tr(lang, "Trier par score d'impact global (RAM, CPU et VRAM).", "Sort by overall impact score (RAM, CPU, and VRAM).")),
            seg_button(p, "RAM".to_string(), app.analyzer_sort == AnalyzerSort::Ram, Message::AnalyzerSortChanged(AnalyzerSort::Ram), tr(lang, "Trier par mémoire RAM utilisée décroissante.", "Sort by descending RAM usage.")),
            seg_button(p, "CPU".to_string(), app.analyzer_sort == AnalyzerSort::Cpu, Message::AnalyzerSortChanged(AnalyzerSort::Cpu), tr(lang, "Trier par utilisation CPU décroissante.", "Sort by descending CPU usage.")),
            seg_button(p, "GPU".to_string(), app.analyzer_sort == AnalyzerSort::Gpu, Message::AnalyzerSortChanged(AnalyzerSort::Gpu), tr(lang, "Trier par VRAM et GPU décroissants.", "Sort by descending VRAM and GPU usage.")),
            seg_button(p, tr(lang, "Nom", "Name").to_string(), app.analyzer_sort == AnalyzerSort::Name, Message::AnalyzerSortChanged(AnalyzerSort::Name), tr(lang, "Trier par ordre alphabétique.", "Sort alphabetically.")),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let search = text_input(tr(lang, "Filtrer...", "Filter..."), &app.analyzer_search)
        .on_input(Message::AnalyzerSearchChanged)
        .padding([6, 10])
        .size(12)
        .width(Length::Fixed(180.0))
        .style(theme::text_input_style(p));

    let only_running_toggle = with_tooltip(
        p,
        iced::widget::toggler(app.analyzer_only_running)
            .size(18)
            .label(tr(lang, "Afficher seulement les processus en cours", "Show running processes only"))
            .text_size(11.5)
            .on_toggle(Message::ToggleAnalyzerOnlyRunning)
            .style(theme::toggler_style(p)),
        tr(lang, "Décoché par défaut : garde toutes les applications STK, vues et configurées visibles même fermées.", "Off by default: keeps all STK, seen, and configured apps visible even when closed."),
        tooltip::Position::Top,
    );

    let toolbar = column![
        row![
            filters,
            sorts,
            search,
            text_btn(
                p,
                tr(lang, "Réordonner", "Re-sort"),
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::ResortAnalyzer),
                tr(lang, "Réappliquer le tri sélectionné sur la liste figée.", "Re-apply the selected sort order to the frozen list."),
            ),
            text_btn(
                p,
                tr(lang, "Armer tous les STK", "Arm all STK"),
                Some(&app.icons.bolt),
                BtnKind::Kill,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ArmAllStk {
                    skip_voice_and_overlays: true,
                })),
                tr(lang, "Active automatiquement tous les processus Safe To Kill (hors Whitelist, Discord, Spotify et overlays).", "Automatically arms all Safe To Kill processes (excluding Whitelist, Discord, Spotify, and overlays)."),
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
            format!("{} {} VRAM", a.vram_mb, tr(lang, "Mo", "MB"))
        } else {
            "—".to_string()
        };
        let mut actions = row![].spacing(6).align_y(Alignment::Center);
        if !is_protected {
            if matches!(a.status, AppStopStatus::Whitelisted) {
                actions = actions.push(text_btn(
                    p,
                    tr(lang, "Retirer WL", "Remove WL"),
                    None,
                    BtnKind::ProtectActive,
                    BtnSize::Compact,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RemoveFromWhitelist {
                        name: a.name.clone(),
                    })),
                    tr(lang, "Retirer cette application de la whitelist globale.", "Remove this app from the global whitelist."),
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
                            tr(lang, "Désactiver la fermeture automatique de cette application.", "Disable auto-closing for this app.")
                        } else {
                            tr(lang, "Ajouter ou activer la fermeture de cette application pendant le mode jeu.", "Add or enable closing this app during Game Mode.")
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
                        tr(lang, "Protéger cette application dans la whitelist globale (ne jamais fermer).", "Protect this app in the global whitelist (never close)."),
                    ));
            }
        }

        let mut badges_row = row![
            text(title).size(12.5).color(p.text),
            widgets::pill_badge(p, a.status.short_label_lang(lang).to_string(), tone, false),
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if let Some(stk) = safety::safe_to_kill_process_info(&a.name) {
            badges_row = badges_row.push(with_tooltip(
                p,
                widgets::pill_badge(p, "STK".to_string(), Tone::Success, false),
                format!("Safe To Kill : {}", stk.reason_fr),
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
                text(format!("{} {}", a.ram_mb, tr(lang, "Mo", "MB"))).size(11.5).color(p.text),
                text(format!("{:.1}% CPU", a.cpu_percent))
                    .size(11.5)
                    .color(p.text_dim),
                text(vram_str).size(11.5).color(p.text_dim),
            ]
            .spacing(10)
            .align_y(Alignment::Center)
            .into()
        } else {
            widgets::pill_badge(p, tr(lang, "Inactif", "Idle").to_string(), Tone::Neutral, false)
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
                tr(lang, "Aucune application à afficher pour ce filtre.", "No apps to display for this filter.").to_string()
            } else {
                tr(lang, "Aucune application ne correspond à la recherche.", "No app matches your search.").to_string()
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
    let lang = app.lang();
    let rules = &app.cached_kill_rules;
    let excl_count = rules
        .iter()
        .filter(|r| !r.non_relaunchable && r.relaunch_excluded)
        .count();

    let kill_filters = container(
        row![
            seg_button(
                p,
                tr(lang, "Toutes", "All").to_string(),
                app.kill_filter == KillListFilter::All,
                Message::KillFilterChanged(KillListFilter::All),
                tr(lang, "Afficher toutes les règles de la liste À fermer.", "Show all rules in the close list."),
            ),
            seg_button(
                p,
                "Kill ON".to_string(),
                app.kill_filter == KillListFilter::Armed,
                Message::KillFilterChanged(KillListFilter::Armed),
                tr(lang, "Afficher uniquement les applications armées à fermer.", "Show only apps armed to close."),
            ),
            seg_button(
                p,
                format!("{} ({excl_count})", tr(lang, "Ne pas relancer", "Do not relaunch")),
                app.kill_filter == KillListFilter::ExcludedRelaunch,
                Message::KillFilterChanged(KillListFilter::ExcludedRelaunch),
                tr(lang, "Afficher uniquement les applications exclues de la relance automatique.", "Show only apps excluded from auto-relaunch."),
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
                    .label(tr(lang, "Relancer le snapshot auto", "Auto-relaunch snapshot"))
                    .on_toggle(|_| Message::SendWorker(WorkerCommand::ToggleAutoRelaunchAll))
                    .style(theme::toggler_style(p)),
                tr(lang, "Quand activé, tout ce qui était lancé avant le mode jeu (premier plan ou arrière-plan) est relancé à la fin sauf « Ne pas relancer ».", "When enabled, everything running before Game Mode is relaunched at the end except items marked 'Do not relaunch'."),
                tooltip::Position::Top,
            ),
            kill_filters,
            text_btn(
                p,
                tr(lang, "Tout relancer", "Relaunch all"),
                Some(&app.icons.check),
                BtnKind::Restore,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::SetAllRelaunch(true))),
                tr(lang, "Vide la liste « Ne pas relancer » pour tout relancer automatiquement.", "Clears the 'Do not relaunch' list so everything relaunches automatically."),
            ),
            text_btn(
                p,
                tr(lang, "Armer tous les STK", "Arm all STK"),
                Some(&app.icons.bolt),
                BtnKind::Kill,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ArmAllStk {
                    skip_voice_and_overlays: true,
                })),
                tr(lang, "Active automatiquement tous les processus Safe To Kill (hors Whitelist, Discord, Spotify et overlays).", "Automatically arms all Safe To Kill processes (excluding Whitelist, Discord, Spotify, and overlays)."),
            ),
            text_input(tr(lang, "Rechercher une app...", "Search an app..."), &app.kill_search)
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
                .label(tr(lang, "Afficher seulement les applications en cours", "Show running apps only"))
                .text_size(11.5)
                .on_toggle(Message::ToggleKillOnlyRunning)
                .style(theme::toggler_style(p)),
            tr(lang, "Décoché par défaut : conserve toutes vos règles visibles même fermées.", "Off by default: keeps all rules visible even when closed."),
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
            format!("{} · {} : {reason}", r.name, tr(lang, "Protégé", "Protected"))
        } else if r.whitelisted {
            format!("{} · {}", r.name, tr(lang, "Dans la whitelist globale", "In global whitelist"))
        } else if r.running {
            let v = if r.vram_mb > 0 {
                format!(" · {} {} VRAM", r.vram_mb, tr(lang, "Mo", "MB"))
            } else {
                String::new()
            };
            format!(
                "{} · {} · {} {} RAM{v}",
                r.name,
                tr(lang, "En cours", "Running"),
                r.ram_mb,
                tr(lang, "Mo", "MB")
            )
        } else {
            format!("{} · {}", r.name, tr(lang, "Inactif", "Idle"))
        };
        let cat = match r.category {
            ResourceCategory::Ram => "RAM",
            ResourceCategory::Cpu => "CPU",
            ResourceCategory::Gpu => "GPU",
        };
        let rel_el: Element<'a, Message> = if r.non_relaunchable {
            widgets::pill_badge(p, "Helper / OS".to_string(), Tone::Neutral, false)
        } else if !app.snap.config.relaunch_all_closed_apps {
            widgets::pill_badge(p, tr(lang, "Relance OFF", "Relaunch OFF").to_string(), Tone::Neutral, false)
        } else if r.relaunch_excluded {
            text_btn(
                p,
                tr(lang, "Exclu relance", "Relaunch off"),
                None,
                BtnKind::CleanSoft,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::ToggleRelaunch(r.idx))),
                tr(lang, "Cette app est exclue de la relance. Cliquer pour la relancer automatiquement si ouverte avant le mode jeu.", "Excluded from relaunch. Click to auto-relaunch if it was running before Game Mode."),
            )
        } else {
            text_btn(
                p,
                tr(lang, "Ne pas relancer", "Do not relaunch"),
                None,
                BtnKind::Outline,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::ToggleRelaunch(r.idx))),
                tr(lang, "Par défaut tout ce qui était ouvert est relancé. Cliquer pour ne PAS relancer cette app.", "By default everything running is relaunched. Click to skip relaunching this app."),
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
                    "Safe To Kill : {}",
                    r.stk_reason.unwrap_or(tr(lang, "Sans risque à fermer en jeu.", "Safe to close while playing."))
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
                if r.force_kill {
                    tr(lang, "Force", "Force")
                } else {
                    tr(lang, "Doux", "Soft")
                },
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
                    tr(lang, "Mode forcé actif : passer en fermeture douce (WM_CLOSE).", "Force kill active: switch to graceful close (WM_CLOSE).")
                } else {
                    tr(lang, "Mode doux actif : passer en arrêt forcé si l'application refuse de se fermer.", "Graceful close active: switch to force kill if the app refuses to exit.")
                },
            ),
            rel_el,
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        if !r.non_relaunchable {
            actions = actions.push(text_btn(
                p,
                tr(lang, "Tester", "Test"),
                None,
                BtnKind::Restore,
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::TestRelaunch(
                    r.name.clone(),
                ))),
                tr(lang, "Vérifie sans fermer l'application que sa cible de relance est valide.", "Checks without closing the app that its relaunch target is valid."),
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
                    tr(lang, "Retirer cette application de la whitelist globale.", "Remove this app from the global whitelist.")
                } else {
                    tr(lang, "Protéger cette application dans la whitelist globale (ne jamais fermer).", "Protect this app in the global whitelist (never close).")
                },
            ))
            .push(icon_square_btn(
                p,
                widgets::icon(&app.icons.trash, 13.0, p.danger),
                28.0,
                true,
                BtnKind::Kill,
                Some(Message::SendWorker(WorkerCommand::RemoveKillProcess(r.idx))),
                tr(lang, "Supprimer cette règle de la liste À fermer.", "Remove this rule from the close list."),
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
            tr(
                lang,
                "Aucune règle trouvée. Ajoutez des apps depuis l'onglet « Analyse ».",
                "No rule found. Add apps from the 'Analyze' tab.",
            )
            .to_string(),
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
    let lang = app.lang();
    let banner = widgets::alert_banner(
        p,
        &app.icons.shield,
        tr(
            lang,
            "Windows, Defender, pilotes GPU, launchers de jeux, anti-cheats (Vanguard, EAC, BattlEye…) et DFWOptimizer sont toujours protégés automatiquement.",
            "Windows, Defender, GPU drivers, game launchers, anti-cheats (Vanguard, EAC, BattlEye…), and DFWOptimizer are always protected automatically.",
        )
        .to_string(),
        Tone::Neutral,
    );
    let form = row![
        text_input(
            tr(lang, "Ajouter un processus à protéger (ex: obs64.exe)", "Add a process to protect (e.g. obs64.exe)"),
            &app.new_global_wl,
        )
        .on_input(Message::NewGlobalWlChanged)
        .on_submit(Message::SubmitGlobalWl)
        .padding([7, 11])
        .size(12.5)
        .width(Length::Fill)
        .style(theme::text_input_style(p)),
        text_btn(
            p,
            tr(lang, "Ajouter", "Add"),
            Some(&app.icons.plus),
            BtnKind::ProtectActive,
            BtnSize::Regular,
            false,
            Some(Message::SubmitGlobalWl),
            tr(lang, "Ajouter le processus saisi à la whitelist globale.", "Add the entered process to the global whitelist."),
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let list_el: Element<'a, Message> = if app.snap.config.whitelist_processes.is_empty() {
        widgets::empty_state(
            p,
            tr(lang, "Aucune application dans votre whitelist globale.", "No app in your global whitelist.").to_string(),
        )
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
                            tr(lang, "Retirer", "Remove"),
                            None,
                            BtnKind::Kill,
                            BtnSize::Compact,
                            false,
                            Some(Message::SendWorker(WorkerCommand::RemoveFromWhitelist {
                                name: name.clone(),
                            })),
                            tr(lang, "Retirer cette application de la whitelist globale.", "Remove this app from the global whitelist."),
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

fn view_games_page<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let lang = app.lang();
    let header = row![
        column![
            text(tr(lang, "Mes Jeux", "My Games")).size(19).color(p.text),
            text(tr(
                lang,
                "Profils par jeu, applications à protéger et applications à fermer uniquement pour un jeu.",
                "Per-game profiles, apps to protect, and apps to close only for a specific game.",
            ))
            .size(12.5)
            .color(p.text_dim),
        ]
        .spacing(2)
        .width(Length::Fill),
        text_btn(
            p,
            if app.snap.games_scanning {
                tr(lang, "Scan…", "Scanning…")
            } else {
                tr(lang, "Actualiser", "Refresh")
            },
            Some(&app.icons.search),
            BtnKind::AnalyzeSoft,
            BtnSize::Regular,
            false,
            (!app.snap.games_scanning)
                .then_some(Message::SendWorker(WorkerCommand::ScanInstalledGames)),
            tr(
                lang,
                "Rescanner les jeux installés (Steam, Epic, Riot, Minecraft, Roblox, Xbox…).",
                "Rescan installed games (Steam, Epic, Riot, Minecraft, Roblox, Xbox…).",
            ),
        ),
    ]
    .spacing(12)
    .align_y(Alignment::Center);

    let selected_game = app.current_selected_game_ref();
    let strip = app.render_opti_strip(p, inner_w, selected_game.as_ref());
    let body = view_game_whitelist(app, p, inner_w);
    column![header, strip, body]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_game_whitelist<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let lang = app.lang();
    let games = &app.cached_games;
    let selected = app.current_selected_game_ref();
    let gq = app.games_search.trim().to_ascii_lowercase();

    let mut game_rows = column![].spacing(6).width(Length::Fill);
    let mut shown_games = 0usize;
    for g in games {
        if !gq.is_empty()
            && !g.label.to_ascii_lowercase().contains(&gq)
            && !g.name.to_ascii_lowercase().contains(&gq)
            && !g.source.to_ascii_lowercase().contains(&gq)
        {
            continue;
        }
        shown_games += 1;
        let wl_count = app
            .snap
            .config
            .game_whitelists
            .iter()
            .find(|e| safety::normalize_process_name(&e.game) == g.norm)
            .map(|e| e.processes.len())
            .unwrap_or(0);
        let prof_opt = app.snap.config.find_game_profile(&g.name);
        let kill_count = prof_opt
            .map(|pr| pr.extra_kill_processes.len())
            .unwrap_or(0);
        let has_profile = prof_opt.map(|pr| !pr.is_empty()).unwrap_or(false);
        let detected = app
            .snap
            .detected_game_process
            .as_deref()
            .map(|d| safety::normalize_process_name(d) == g.norm)
            .unwrap_or(false);
        let active = selected.as_ref().map(|s| s.norm == g.norm).unwrap_or(false);
        let icon_handle = app.game_icons.get(&g.norm).and_then(Option::as_ref);

        let mut badges = row![
            widgets::pill_badge(p, g.source.to_string(), Tone::Neutral, false),
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        if has_profile {
            badges = badges.push(widgets::pill_badge(
                p,
                tr(lang, "Profil", "Profile").to_string(),
                Tone::Analyze,
                false,
            ));
        }
        if wl_count > 0 {
            badges = badges.push(widgets::pill_badge(
                p,
                format!("WL {wl_count}"),
                Tone::Protect,
                false,
            ));
        }
        if kill_count > 0 {
            badges = badges.push(widgets::pill_badge(
                p,
                format!("Kill {kill_count}"),
                Tone::Danger,
                false,
            ));
        }
        if detected {
            badges = badges.push(widgets::pill_badge(
                p,
                tr(lang, "En cours", "Running").to_string(),
                Tone::Success,
                false,
            ));
        }

        let item_row = row![
            widgets::game_icon_tile(icon_handle, &g.name, &g.label, 32.0),
            column![
                text(g.label.clone()).size(12.5).color(p.text),
                badges.wrap(),
            ]
            .spacing(3)
            .width(Length::Fill),
        ]
        .spacing(9)
        .align_y(Alignment::Center);

        let sel_btn = with_tooltip(
            p,
            button(item_row)
                .width(Length::Fill)
                .padding([6, 8])
                .on_press(Message::SelectGameWl(g.name.clone()))
                .style(theme::btn_ghost(p)),
            format!("{} ({})", g.label, g.name),
            tooltip::Position::Right,
        );
        let rm_btn = icon_square_btn(
            p,
            widgets::icon(&app.icons.x, 12.0, p.text_dim),
            24.0,
            true,
            BtnKind::Ghost,
            Some(Message::RemoveDetectedGame(g.name.clone())),
            tr(lang, "Retirer de la liste.", "Remove from list."),
            tooltip::Position::Top,
        );

        game_rows = game_rows.push(
            container(row![sel_btn, rm_btn].spacing(2).align_y(Alignment::Center))
                .padding([2, 4])
                .width(Length::Fill)
                .style(move |_| theme::list_row(p, active, false)),
        );
    }
    if shown_games == 0 {
        game_rows = game_rows.push(widgets::empty_state(
            p,
            if app.snap.games_scanning {
                tr(lang, "Recherche des jeux installés…", "Scanning installed games…").to_string()
            } else {
                tr(
                    lang,
                    "Aucun jeu trouvé. Cliquez sur Actualiser ou ajoutez un .exe ci-dessous.",
                    "No games found. Click Refresh or add an .exe below.",
                )
                .to_string()
            },
        ));
    }

    let left_panel = container(
        column![
            row![
                text(tr(lang, "Bibliothèque", "Library")).size(14).color(p.text).width(Length::Fill),
                widgets::pill_badge(p, shown_games.to_string(), Tone::Neutral, false),
            ]
            .align_y(Alignment::Center),
            text_input(
                tr(lang, "Chercher un jeu…", "Search games…"),
                &app.games_search,
            )
            .on_input(Message::GamesSearchChanged)
            .padding([6, 9])
            .size(12)
            .width(Length::Fill)
            .style(theme::text_input_style(p)),
            scrollable(game_rows)
                .height(Length::Fixed(420.0))
                .width(Length::Fill)
                .style(theme::scrollable_style(p)),
            widgets::hairline_h(p),
            row![
                text_input(
                    tr(lang, "Ajouter (ex: jeu.exe)", "Add (e.g. game.exe)"),
                    &app.new_wl_game,
                )
                .on_input(Message::NewWlGameChanged)
                .on_submit(Message::SubmitNewWlGame)
                .padding([6, 9])
                .size(12)
                .width(Length::Fill)
                .style(theme::text_input_style(p)),
                text_btn(
                    p,
                    tr(lang, "Jeu", "Game"),
                    Some(&app.icons.plus),
                    BtnKind::Secondary,
                    BtnSize::Regular,
                    false,
                    Some(Message::SubmitNewWlGame),
                    tr(lang, "Ajouter un jeu manuellement.", "Manually add a game executable."),
                ),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        ]
        .spacing(10),
    )
    .padding(14)
    .width(if inner_w >= 860.0 {
        Length::Fixed(308.0)
    } else {
        Length::Fill
    })
    .style(move |_| theme::card(p));

    let right_panel: Element<'a, Message> = match selected {
        None => container(widgets::empty_state(
            p,
            tr(
                lang,
                "Sélectionnez un jeu pour configurer son profil, ses apps protégées et ses apps à fermer.",
                "Select a game to configure its profile, protected apps, and apps to close.",
            )
            .to_string(),
        ))
        .padding(16)
        .width(Length::Fill)
        .style(move |_| theme::card(p))
        .into(),
        Some(sel) => {
            let sel_icon = app.game_icons.get(&sel.norm).and_then(Option::as_ref);
            let protectable = &app.cached_protectable;
            let wl_set: HashSet<String> = app
                .snap
                .config
                .game_whitelists
                .iter()
                .find(|e| safety::normalize_process_name(&e.game) == sel.norm)
                .map(|e| {
                    e.processes
                        .iter()
                        .map(|pr| safety::normalize_process_name(pr))
                        .collect()
                })
                .unwrap_or_default();

            let current_profile = app
                .snap
                .config
                .find_game_profile(&sel.name)
                .cloned()
                .unwrap_or_else(|| GameProfile::empty_for(sel.name.clone()));
            let kill_set: HashSet<String> = current_profile
                .extra_kill_processes
                .iter()
                .map(|pr| safety::normalize_process_name(pr))
                .collect();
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
                    text(label).size(11.5).color(p.text_dim).width(Length::Fixed(148.0)),
                    container(
                        row![
                            seg_button(p, tr(lang, "Défaut", "Default").to_string(), cur.is_none(), make_msg(None), tr(lang, "Utiliser le réglage global.", "Use global setting.")),
                            seg_button(p, "ON".to_string(), cur == Some(true), make_msg(Some(true)), tr(lang, "Forcer ON pour ce jeu.", "Force ON for this game.")),
                            seg_button(p, "OFF".to_string(), cur == Some(false), make_msg(Some(false)), tr(lang, "Forcer OFF pour ce jeu.", "Force OFF for this game.")),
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
                    seg_button(p, tr(lang, "Défaut", "Default").to_string(), current_profile.dns_preset.is_none(), Message::UpdateGameProfileDns(g_dns.clone(), None), tr(lang, "DNS global.", "Global DNS.")),
                    seg_button(p, tr(lang, "Système", "System").to_string(), current_profile.dns_preset == Some(DnsPreset::System), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::System)), "Windows DNS"),
                    seg_button(p, "1.1.1.1".to_string(), current_profile.dns_preset == Some(DnsPreset::Cloudflare), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Cloudflare)), "Cloudflare"),
                    seg_button(p, "8.8.8.8".to_string(), current_profile.dns_preset == Some(DnsPreset::Google), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Google)), "Google"),
                    seg_button(p, "9.9.9.9".to_string(), current_profile.dns_preset == Some(DnsPreset::Quad9), Message::UpdateGameProfileDns(g_dns.clone(), Some(DnsPreset::Quad9)), "Quad9"),
                ]
                .spacing(2)
                .wrap(),
            )
            .padding(2)
            .style(move |_| theme::segmented_wrap(p));

            let route_seg = container(
                row![
                    seg_button(p, tr(lang, "Défaut", "Default").to_string(), current_profile.routing_mode.is_none(), Message::UpdateGameProfileRouting(g_route.clone(), None), tr(lang, "Routage global.", "Global routing.")),
                    seg_button(p, "OFF".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::Off), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::Off)), "OFF"),
                    seg_button(p, "Split".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::SplitRoute), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::SplitRoute)), "Split Route"),
                    seg_button(p, "Wi-Fi".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::WifiOnly), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::WifiOnly)), "Wi-Fi"),
                    seg_button(p, "Eth/USB".to_string(), current_profile.routing_mode == Some(NetworkRoutingMode::EthernetOnly), Message::UpdateGameProfileRouting(g_route.clone(), Some(NetworkRoutingMode::EthernetOnly)), "Eth/USB"),
                ]
                .spacing(2)
                .wrap(),
            )
            .padding(2)
            .style(move |_| theme::segmented_wrap(p));

            let mut prof_header = row![
                widgets::game_icon_tile(sel_icon, &sel.name, &sel.label, 36.0),
                column![
                    row![
                        text(sel.label.clone()).size(15).color(p.text),
                        widgets::pill_badge(p, sel.source.to_string(), Tone::Neutral, false),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                    text(sel.name.clone()).size(11).font(FONT_MONO).color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
            ]
            .spacing(10)
            .align_y(Alignment::Center);

            if has_custom_profile {
                prof_header = prof_header
                    .push(widgets::pill_badge(
                        p,
                        tr(lang, "Personnalisé", "Custom").to_string(),
                        Tone::Analyze,
                        false,
                    ))
                    .push(text_btn(
                        p,
                        tr(lang, "Réinitialiser", "Reset"),
                        None,
                        BtnKind::Ghost,
                        BtnSize::Compact,
                        false,
                        Some(Message::ResetGameProfile(g_reset)),
                        tr(lang, "Revenir aux réglages globaux pour ce jeu.", "Reset this game profile to global defaults."),
                    ));
            }

            let profile_section = column![
                prof_header,
                tri_seg(
                    tr(lang, "Plan d'alimentation", "Power plan"),
                    current_profile.manage_power_plan,
                    Box::new(move |v| Message::UpdateGameProfilePower(g_power.clone(), v)),
                ),
                tri_seg(
                    tr(lang, "Purge RAM au lancement", "Clean RAM on start"),
                    current_profile.clean_ram_on_start,
                    Box::new(move |v| Message::UpdateGameProfileRam(g_ram.clone(), v)),
                ),
                tri_seg(
                    tr(lang, "Optimisation réseau", "Network optimization"),
                    current_profile.optimize_network,
                    Box::new(move |v| Message::UpdateGameProfileNet(g_net.clone(), v)),
                ),
                row![
                    text("DNS").size(11.5).color(p.text_dim).width(Length::Fixed(148.0)),
                    dns_seg,
                ]
                .spacing(8)
                .align_y(Alignment::Center),
                row![
                    text(tr(lang, "Routage", "Routing")).size(11.5).color(p.text_dim).width(Length::Fixed(148.0)),
                    route_seg,
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            ]
            .spacing(8);

            let mode_is_protect = app.games_apps_mode == GamesAppsMode::Protect;
            let active_set = if mode_is_protect { &wl_set } else { &kill_set };

            let mode_switch = container(
                row![
                    seg_button(
                        p,
                        format!("{} ({})", tr(lang, "Protéger pour ce jeu", "Protect for this game"), wl_set.len()),
                        mode_is_protect,
                        Message::GamesAppsModeChanged(GamesAppsMode::Protect),
                        tr(lang, "Applications à garder ouvertes pendant ce jeu.", "Apps kept open while this game runs."),
                    ),
                    seg_button(
                        p,
                        format!("{} ({})", tr(lang, "Fermer pour ce jeu", "Close for this game"), kill_set.len()),
                        !mode_is_protect,
                        Message::GamesAppsModeChanged(GamesAppsMode::Kill),
                        tr(lang, "Applications à fermer uniquement pendant ce jeu (prime sur la whitelist globale).", "Apps closed only for this game (overrides global whitelist)."),
                    ),
                ]
                .spacing(2)
                .wrap(),
            )
            .padding(3)
            .style(move |_| theme::segmented_wrap(p));

            let q = app.wl_app_search.trim().to_ascii_lowercase();
            let filtered: Vec<&ProtectableApp> = protectable
                .iter()
                .filter(|a| {
                    let is_sel = active_set.contains(&a.normalized_name);
                    match app.wl_app_filter {
                        WlAppFilter::Protected if !is_sel => return false,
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
                inner_w - 324.0 - 32.0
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
                    tr(
                        lang,
                        "Aucune application trouvée. Ajoutez n'importe quel .exe manuellement ci-dessous.",
                        "No apps matched. Add any .exe manually below.",
                    )
                    .to_string(),
                )
            } else {
                let mut gcol = column![].spacing(8).width(Length::Fill);
                for chunk in filtered.chunks(cols) {
                    let mut r = row![].spacing(8).width(Length::Fill);
                    for a in chunk {
                        let is_sel = active_set.contains(&a.normalized_name);
                        let mut parts = vec![a.role.clone()];
                        if a.running {
                            parts.push(format!("{} {}", a.ram_mb, tr(lang, "Mo", "MB")));
                        } else {
                            parts.push(tr(lang, "Fermée", "Closed").to_string());
                        }
                        let meta = parts.join(" · ");
                        let chk_bg = if mode_is_protect { p.protect } else { p.danger };
                        let chk = container(widgets::icon(
                            &app.icons.check,
                            11.0,
                            if is_sel {
                                iced::Color::WHITE
                            } else {
                                iced::Color::TRANSPARENT
                            },
                        ))
                        .width(18)
                        .height(18)
                        .align_x(Horizontal::Center)
                        .align_y(Vertical::Center)
                        .style(move |_| {
                            if is_sel {
                                iced::widget::container::Style {
                                    background: Some(iced::Background::Color(chk_bg)),
                                    border: iced::Border {
                                        color: chk_bg,
                                        width: 1.0,
                                        radius: 5.0.into(),
                                    },
                                    ..Default::default()
                                }
                            } else {
                                theme::check_box_visual(p, false)
                            }
                        });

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
                            .on_press(Message::ToggleGameWlApp(a.name.clone(), is_sel))
                            .style(theme::btn_card(p, is_sel, 10.0)),
                            a.name.clone(),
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
                    seg_button(p, tr(lang, "Toutes", "All").to_string(), app.wl_app_filter == WlAppFilter::All, Message::WlAppFilterChanged(WlAppFilter::All), tr(lang, "Toutes les apps.", "All apps.")),
                    seg_button(p, tr(lang, "Actives", "Selected").to_string(), app.wl_app_filter == WlAppFilter::Protected, Message::WlAppFilterChanged(WlAppFilter::Protected), tr(lang, "Apps sélectionnées pour ce jeu.", "Apps selected for this game.")),
                    seg_button(p, tr(lang, "À fermer", "Kill list").to_string(), app.wl_app_filter == WlAppFilter::Kill, Message::WlAppFilterChanged(WlAppFilter::Kill), tr(lang, "Apps de la liste globale.", "Apps from global kill list.")),
                    seg_button(p, tr(lang, "En cours", "Running").to_string(), app.wl_app_filter == WlAppFilter::Running, Message::WlAppFilterChanged(WlAppFilter::Running), tr(lang, "Apps actives actuellement.", "Currently running apps.")),
                ]
                .spacing(2),
            )
            .padding(3)
            .style(move |_| theme::segmented_wrap(p));

            container(
                column![
                    profile_section,
                    widgets::hairline_h(p),
                    mode_switch,
                    row![
                        text_input(
                            if mode_is_protect {
                                tr(lang, "Chercher une app à protéger…", "Search app to protect…")
                            } else {
                                tr(lang, "Chercher une app à fermer (ex: dfw-audio)…", "Search app to close (e.g. dfw-audio)…")
                            },
                            &app.wl_app_search,
                        )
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
                        text_input(
                            if mode_is_protect {
                                tr(lang, "Ajouter une app à protéger (ex: Overwolf.exe)", "Add app to protect (e.g. Overwolf.exe)")
                            } else {
                                tr(lang, "Ajouter une app à fermer (ex: dfw-audio.exe)", "Add app to close (e.g. dfw-audio.exe)")
                            },
                            &app.new_wl_proc,
                        )
                        .on_input(Message::NewWlProcChanged)
                        .on_submit(Message::SubmitNewWlProc)
                        .padding([6, 10])
                        .size(12)
                        .width(Length::Fill)
                        .style(theme::text_input_style(p)),
                        text_btn(
                            p,
                            if mode_is_protect {
                                tr(lang, "Protéger", "Protect")
                            } else {
                                tr(lang, "Fermer", "Close")
                            },
                            Some(&app.icons.plus),
                            if mode_is_protect {
                                BtnKind::ProtectActive
                            } else {
                                BtnKind::KillActive
                            },
                            BtnSize::Regular,
                            false,
                            Some(Message::SubmitNewWlProc),
                            if mode_is_protect {
                                tr(lang, "Protéger cet exécutable pour ce jeu.", "Protect this executable for this game.")
                            } else {
                                tr(lang, "Fermer cet exécutable uniquement pour ce jeu.", "Close this executable only for this game.")
                            },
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
    let lang = app.lang();
    let header = column![
        text(tr(lang, "Nettoyage", "Cleaning")).size(19).color(p.text),
        text(tr(
            lang,
            "Libérez la mémoire vive et les fichiers temporaires.",
            "Free memory and temporary disk files.",
        ))
        .size(12.5)
        .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                tr(lang, "Mémoire RAM", "RAM Memory").to_string(),
                app.sub_clean == CleanSubTab::Ram,
                Message::SelectCleanSub(CleanSubTab::Ram),
                tr(lang, "Purger Working Set, Standby List et caches mémoire.", "Purge Working Set, Standby List, and memory caches."),
            ),
            seg_button(
                p,
                tr(lang, "Nettoyeur Disque", "Disk Cleaner").to_string(),
                app.sub_clean == CleanSubTab::Disk,
                Message::SelectCleanSub(CleanSubTab::Disk),
                tr(lang, "Analyser et nettoyer les fichiers temporaires.", "Scan and clean temporary files."),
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

    let strip = app.render_opti_strip(p, inner_w, None);
    column![header, subtabs, strip, body]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_ram<'a>(app: &'a DfwApp, p: Palette, inner_w: f32) -> Element<'a, Message> {
    let lang = app.lang();
    let mc = &app.snap.config.memory_cleaner;
    let sub = if let Some(ref last) = app.snap.last_memory_clean {
        format!("{}: {}", tr(lang, "Dernier", "Last"), last.format_compact_summary())
    } else if !app.snap.elevated {
        tr(lang, "Droits administrateur requis.", "Administrator privileges required.").to_string()
    } else {
        tr(lang, "Raccourci global Ctrl+Shift+M", "Global shortcut Ctrl+Shift+M").to_string()
    };

    let head = container(
        row![
            column![
                text(format!(
                    "{}: {} / {} {} {} · {}: {} / {} {} {}",
                    tr(lang, "Physique", "Physical"),
                    app.snap.metrics.ram_free_mb,
                    app.snap.metrics.ram_total_mb,
                    tr(lang, "Mo", "MB"),
                    tr(lang, "libres", "free"),
                    tr(lang, "Virtuelle", "Virtual"),
                    app.snap.metrics.virtual_free_mb,
                    app.snap.metrics.virtual_total_mb,
                    tr(lang, "Mo", "MB"),
                    tr(lang, "libres", "free"),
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
                    tr(lang, "Nettoyage…", "Cleaning…")
                } else {
                    tr(lang, "Nettoyer la RAM", "Clean RAM")
                },
                Some(&app.icons.bolt),
                BtnKind::Clean,
                BtnSize::Regular,
                false,
                (!app.snap.memory_clean_in_progress).then_some(Message::SendWorker(
                    WorkerCommand::CleanMemoryNow("manuel (GUI)".to_string())
                )),
                tr(lang, "Purge les zones mémoire activées.", "Purges enabled memory areas."),
            ),
        ]
        .spacing(12)
        .align_y(Alignment::Center),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::card(p));

    let mut areas_col = column![text(tr(lang, "Zones mémoire", "Memory areas")).size(14).color(p.text)].spacing(10);
    for &area in MemoryArea::ALL {
        let on = mc.areas.is_enabled(area);
        areas_col = areas_col.push(widgets::setting_row(
            p,
            area.label(lang).to_string(),
            Some(area.description(lang).to_string()),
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
            text(tr(lang, "Automatisation & exclusions", "Automation & exclusions")).size(14).color(p.text),
            widgets::setting_row(p, tr(lang, "Nettoyer au lancement d'un jeu", "Clean when a game starts").to_string(), None, mc.clean_on_game_start, Some(|_| Message::SendWorker(WorkerCommand::ToggleCleanOnGameStart))),
            widgets::setting_row(p, tr(lang, "Anti-stutter en jeu (Standby < 20%)", "In-game anti-stutter (Standby < 20%)").to_string(), None, mc.clean_while_gaming, Some(|_| Message::SendWorker(WorkerCommand::ToggleCleanWhileGaming))),
            widgets::setting_row(p, tr(lang, "Raccourci global Ctrl+Shift+M", "Global shortcut Ctrl+Shift+M").to_string(), None, mc.enable_hotkey, Some(|_| Message::SendWorker(WorkerCommand::ToggleMemoryHotkey))),
            widgets::setting_row(p, tr(lang, "Notifications auto", "Auto notifications").to_string(), None, mc.show_notifications, Some(|_| Message::SendWorker(WorkerCommand::ToggleMemoryNotifications))),
            widgets::setting_row(p, tr(lang, "Protéger jeux & Whitelist (Working Set)", "Protect games & Whitelist (Working Set)").to_string(), None, mc.protect_games_and_whitelist, Some(|_| Message::SendWorker(WorkerCommand::ToggleProtectGamesInCleaner))),
            widgets::hairline_h(p),
            text(tr(
                lang,
                "Le nettoyage périodique et sur seuil % se mettent en pause pendant le mode jeu au profit d'Anti-stutter.",
                "Periodic and threshold cleaning pause automatically during Game Mode so Anti-stutter takes over.",
            ))
            .size(11)
            .color(p.text_dim),
            row![
                text(tr(lang, "Toutes les X minutes", "Every X minutes")).size(12.5).color(p.text).width(Length::Fill),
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
    let lang = app.lang();
    let title = if app.snap.disk_reclaimable_bytes > 0 {
        format!(
            "{} : {}",
            tr(lang, "Récupérable", "Reclaimable"),
            view_model::format_bytes(app.snap.disk_reclaimable_bytes, lang)
        )
    } else if !app.snap.disk_source_summary.is_empty() {
        app.snap.disk_source_summary.clone()
    } else {
        tr(lang, "Nettoyeur Disque", "Disk Cleaner").to_string()
    };

    let actions: Element<'a, Message> = if app.snap.disk_busy {
        text_btn(
            p,
            tr(lang, "Annuler", "Cancel"),
            None,
            BtnKind::Danger,
            BtnSize::Regular,
            false,
            Some(Message::SendWorker(WorkerCommand::CancelDiskOp)),
            tr(lang, "Interrompre l'analyse ou le nettoyage disque en cours.", "Cancel the current disk scan or cleanup."),
        )
    } else {
        row![
            text_btn(
                p,
                tr(lang, "Analyser", "Scan"),
                Some(&app.icons.search),
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::ScanDiskNow)),
                tr(lang, "Scanner les règles disque sélectionnées pour estimer l'espace récupérable.", "Scan selected disk rules to estimate reclaimable space."),
            ),
            text_btn(
                p,
                tr(lang, "Nettoyer", "Clean"),
                Some(&app.icons.bolt),
                BtnKind::Clean,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CleanDiskNow)),
                tr(lang, "Supprimer les fichiers et clés de registre des règles cochées.", "Delete files and registry keys for checked rules."),
            ),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .into()
    };

    let presets = [
        DiskCleanPreset::Default,
        DiskCleanPreset::Safe,
        DiskCleanPreset::LogoffRisk,
        DiskCleanPreset::Aggressive,
        DiskCleanPreset::All,
    ];
    let mut preset_row = row![].spacing(6).align_y(Alignment::Center);
    for preset in presets {
        let active = app.snap.disk_active_preset == Some(preset);
        preset_row = preset_row.push(text_btn(
            p,
            preset.label(lang),
            None,
            BtnKind::Pill(active),
            BtnSize::Compact,
            false,
            Some(Message::SendWorker(WorkerCommand::ApplyDiskPreset(preset))),
            preset.hint(lang),
        ));
    }
    let selected_count = app.snap.disk_entries.iter().filter(|e| e.selected).count();
    let preset_label = app
        .snap
        .disk_active_preset
        .map(|ap| ap.label(lang))
        .unwrap_or(tr(lang, "Personnalisée", "Custom"));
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
            seg_button(p, tr(lang, "Toutes", "All").to_string(), app.disk_filter == DiskFilter::All, Message::DiskFilterChanged(DiskFilter::All), tr(lang, "Afficher toutes les règles disque.", "Show all disk rules.")),
            seg_button(p, tr(lang, "Cochées", "Selected").to_string(), app.disk_filter == DiskFilter::Selected, Message::DiskFilterChanged(DiskFilter::Selected), tr(lang, "Afficher uniquement les règles actuellement cochées.", "Show only selected rules.")),
            seg_button(p, tr(lang, "Résultats", "Results").to_string(), app.disk_filter == DiskFilter::Results, Message::DiskFilterChanged(DiskFilter::Results), tr(lang, "Afficher uniquement les règles ayant trouvé des fichiers ou clés.", "Show only rules with found items.")),
            seg_button(p, "Windows".to_string(), app.disk_filter == DiskFilter::Windows, Message::DiskFilterChanged(DiskFilter::Windows), tr(lang, "Filtrer sur les caches et composants Windows.", "Filter to Windows caches and components.")),
            seg_button(p, tr(lang, "Navig.", "Browsers").to_string(), app.disk_filter == DiskFilter::Browsers, Message::DiskFilterChanged(DiskFilter::Browsers), tr(lang, "Filtrer sur les navigateurs web.", "Filter to web browsers.")),
            seg_button(p, "Apps".to_string(), app.disk_filter == DiskFilter::Apps, Message::DiskFilterChanged(DiskFilter::Apps), tr(lang, "Filtrer sur les applications tierces.", "Filter to third-party apps.")),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let q = app.disk_search.trim().to_ascii_lowercase();
    let list_el: Element<'a, Message> = if !app.snap.disk_loaded && app.snap.disk_busy {
        widgets::empty_state(
            p,
            tr(lang, "Chargement des règles de nettoyage…", "Loading cleanup rules…").to_string(),
        )
    } else if !app.snap.disk_loaded {
        widgets::empty_state(
            p,
            tr(
                lang,
                "Cliquez sur « Analyser » pour charger et scanner les règles disque.",
                "Click 'Scan' to load and scan disk cleanup rules.",
            )
            .to_string(),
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
                DiskFilter::Windows if !e.is_windows => continue,
                DiskFilter::Browsers if !e.is_browser => continue,
                DiskFilter::Apps if e.is_windows || e.is_browser => continue,
                _ => {}
            }
            if !q.is_empty() && !e.search_haystack_lower.contains(&q) {
                continue;
            }
            count += 1;
            if count > 180 {
                col = col.push(
                    text(tr(
                        lang,
                        "Affichage limité aux 180 premières règles filtrées — affinez la recherche pour voir le reste.",
                        "Display capped at the first 180 filtered rules — refine your search to see more.",
                    ))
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
                        view_model::format_bytes(e.bytes, lang),
                        e.file_count + e.reg_count
                    )
                } else if e.reg_count > 0 {
                    format!("{} {}", e.reg_count, tr(lang, "clé(s) rég.", "reg key(s)"))
                } else {
                    tr(lang, "0 o", "0 B").to_string()
                }
            } else if !e.safe_default {
                tr(lang, "Optionnel", "Optional").to_string()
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
                            text(format!("{} : {}", tr(lang, "Nettoie", "Cleans"), e.summary_fr))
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
            widgets::empty_state(
                p,
                tr(lang, "Aucune règle ne correspond à ce filtre.", "No rule matches this filter.").to_string(),
            )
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
                text_input(tr(lang, "Rechercher une règle...", "Search a rule..."), &app.disk_search)
                    .on_input(Message::DiskSearchChanged)
                    .padding([6, 10])
                    .size(12)
                    .width(Length::Fixed(200.0))
                    .style(theme::text_input_style(p)),
                text_btn(
                    p,
                    tr(lang, "Tout décocher", "Uncheck all"),
                    None,
                    BtnKind::Ghost,
                    BtnSize::Compact,
                    false,
                    Some(Message::SendWorker(WorkerCommand::DeselectAllDiskEntries)),
                    tr(lang, "Désélectionner toutes les règles de nettoyage disque.", "Unselect all disk cleanup rules."),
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
    let lang = app.lang();
    let header = column![
        text(tr(lang, "Système", "System")).size(19).color(p.text),
        text(tr(
            lang,
            "Services Windows, alimentation, réseau et diagnostic.",
            "Windows services, power plan, network, and diagnostics.",
        ))
        .size(12.5)
        .color(p.text_dim),
    ]
    .spacing(2);

    let subtabs = container(
        row![
            seg_button(
                p,
                tr(lang, "Services & Alimentation", "Services & Power").to_string(),
                app.sub_system == SystemSubTab::Services,
                Message::SelectSystemSub(SystemSubTab::Services),
                tr(lang, "Gérer les services Windows temporaires et le plan d'alimentation.", "Manage temporary Windows services and power plan."),
            ),
            seg_button(
                p,
                tr(lang, "Réseau & Ping", "Network & Ping").to_string(),
                app.sub_system == SystemSubTab::Network,
                Message::SelectSystemSub(SystemSubTab::Network),
                tr(lang, "Diagnostiquer et optimiser le réseau.", "Diagnose and optimize network settings."),
            ),
            seg_button(
                p,
                tr(lang, "Diagnostic Gamer", "Gaming Diagnostics").to_string(),
                app.sub_system == SystemSubTab::GamerCheck,
                Message::SelectSystemSub(SystemSubTab::GamerCheck),
                tr(lang, "Contrôle des réglages Windows avec actions individuelles.", "Check Windows gaming settings with one-by-one actions."),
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

    let strip = app.render_opti_strip(p, inner_w, None);
    column![header, subtabs, strip, body]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_gamer_check<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang();
    let rep = app.snap.gamer_report.as_deref();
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
        Some(r) => format!("{} : {}/100", tr(lang, "Score Windows Gamer", "Windows Gaming Score"), r.score),
        None if app.snap.gamer_busy => tr(lang, "Analyse en cours…", "Scanning…").to_string(),
        None => tr(lang, "Diagnostic Windows Gamer", "Windows Gaming Diagnostics").to_string(),
    };
    let subtitle = match rep {
        Some(r) => format!(
            "{} {} · {} {} · {} info",
            r.optimal_count,
            tr(lang, "optimal", "optimal"),
            r.attention_count,
            tr(lang, "à vérifier", "to check"),
            r.info_count,
        ),
        None => tr(
            lang,
            "Vérifiez et corrigez chaque réglage Windows un par un.",
            "Review and fix each Windows setting individually.",
        )
        .to_string(),
    };

    let head = container(
        row![
            row![
                ring,
                column![
                    row![
                        text(title_str).size(14).color(p.text),
                        widgets::pill_badge(
                            p,
                            tr(lang, "Actions individuelles", "One-by-one fixes").to_string(),
                            Tone::Analyze,
                            true,
                        ),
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
                    tr(lang, "Analyse…", "Scanning…")
                } else {
                    tr(lang, "Actualiser", "Refresh")
                },
                Some(&app.icons.search),
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                (!app.snap.gamer_busy)
                    .then_some(Message::SendWorker(WorkerCommand::RunGamerDiagnostics)),
                tr(lang, "Relancer l'analyse des réglages Windows.", "Rescan Windows gaming settings."),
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
            widgets::empty_state(p, tr(lang, "Lecture des réglages Windows…", "Reading Windows settings…").to_string())
        }
        None => widgets::empty_state(
            p,
            tr(lang, "Cliquez sur « Actualiser » pour lancer le diagnostic.", "Click \"Refresh\" to run diagnostics.").to_string(),
        ),
        Some(r) => {
            let mut list = column![].spacing(8).width(Length::Fill);
            for item in &r.items {
                let (tone, is_warn) = match item.status {
                    GamerCheckStatus::Optimal => (Tone::Success, false),
                    GamerCheckStatus::Attention => (Tone::Warning, true),
                    GamerCheckStatus::Info => (Tone::Analyze, false),
                };
                let mut top_row = row![
                    widgets::pill_badge(p, item.category.to_string(), Tone::Neutral, false),
                    text(item.title.clone()).size(12.5).color(p.text),
                    Space::new().width(Length::Fill),
                    text(item.current_value.clone())
                        .size(11.5)
                        .font(FONT_MONO)
                        .color(p.text_dim),
                    widgets::pill_badge(p, item.status.label(lang).to_string(), tone, false),
                ]
                .spacing(8)
                .align_y(Alignment::Center);
                if item.can_apply {
                    let fix_id = item.id.to_string();
                    top_row = top_row.push(text_btn(
                        p,
                        tr(lang, "Appliquer", "Apply"),
                        Some(&app.icons.check),
                        BtnKind::Optimize,
                        BtnSize::Compact,
                        false,
                        (!app.snap.gamer_busy).then_some(Message::SendWorker(
                            WorkerCommand::ApplyGamerCheckFix(fix_id),
                        )),
                        tr(lang, "Appliquer uniquement ce réglage.", "Apply only this setting."),
                    ));
                }
                list = list.push(
                    container(
                        column![
                            top_row.wrap(),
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
    let lang = app.lang();
    let plan_card = container(widgets::setting_row(
        p,
        tr(lang, "Plan d'alimentation Performances élevées", "High Performance power plan").to_string(),
        Some(format!("{} : {}", tr(lang, "GUID cible", "Target GUID"), app.snap.config.game_power_plan_guid)),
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
                tr(lang, "STK & Configurés", "STK & Configured").to_string(),
                app.service_filter == ServiceFilter::Recommended,
                Message::ServiceFilterChanged(ServiceFilter::Recommended),
                tr(lang, "Afficher les services sûrs à arrêter (STK) et ceux déjà configurés.", "Show safe-to-stop (STK) and configured services."),
            ),
            seg_button(
                p,
                tr(lang, "Actifs", "Enabled").to_string(),
                app.service_filter == ServiceFilter::Enabled,
                Message::ServiceFilterChanged(ServiceFilter::Enabled),
                tr(lang, "Afficher uniquement les services activés pour l'arrêt en mode jeu.", "Show only services enabled to stop in Game Mode."),
            ),
            seg_button(
                p,
                tr(lang, "Tous", "All").to_string(),
                app.service_filter == ServiceFilter::All,
                Message::ServiceFilterChanged(ServiceFilter::All),
                tr(lang, "Afficher tous les services Windows détectés.", "Show all detected Windows services."),
            ),
        ]
        .spacing(2),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let toolbar = column![
        row![
            filters,
            text_input(tr(lang, "Rechercher un service...", "Search a service..."), &app.service_search)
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
                .label(tr(lang, "Afficher seulement les services en cours", "Show running services only"))
                .text_size(11.5)
                .on_toggle(Message::ToggleServicesOnlyRunning)
                .style(theme::toggler_style(p)),
            tr(lang, "Décoché par défaut : conserve tous les services STK et configurés visibles même arrêtés.", "Off by default: keeps all STK and configured services visible even when stopped."),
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
                text(tr(
                    lang,
                    "Affichage limité aux 180 premiers services filtrés — affinez la recherche pour voir le reste.",
                    "Display capped at the first 180 filtered services — refine your search to see more.",
                ))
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
            tr(
                lang,
                "Arrêté pendant le jeu puis relancé automatiquement.",
                "Stopped while playing and restarted automatically.",
            )
            .to_string()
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
                    "Safe To Kill : {}",
                    r.stk_reason.unwrap_or(tr(lang, "Sans risque à arrêter temporairement.", "Safe to stop temporarily."))
                ),
                tooltip::Position::Top,
            ));
        }
        title_row = title_row.push(if is_denied {
            widgets::pill_badge(p, tr(lang, "BLOQUÉ", "LOCKED").to_string(), Tone::Warning, false)
        } else if r.running {
            widgets::pill_badge(p, tr(lang, "En cours", "Running").to_string(), Tone::Success, false)
        } else {
            widgets::pill_badge(p, tr(lang, "Arrêté", "Stopped").to_string(), Tone::Neutral, false)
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
        widgets::empty_state(
            p,
            tr(lang, "Aucun service ne correspond à ce filtre.", "No service matches this filter.").to_string(),
        )
    } else {
        list.into()
    };

    let svc_card = container(
        column![
            row![
                text(tr(lang, "Services Windows temporaires", "Temporary Windows services"))
                    .size(14)
                    .color(p.text)
                    .width(Length::Fill),
                widgets::pill_badge(p, tr(lang, "Services Windows uniquement", "Windows services only").to_string(), Tone::Neutral, false),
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
    let lang = app.lang();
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
        format!(
            "{} : {}/100 ({})",
            tr(lang, "Qualité réseau", "Network quality"),
            r.quality_score,
            r.quality_label_fr
        )
    } else if app.snap.net_active {
        tr(lang, "Optimisations réseau ACTIVES", "Network optimizations ACTIVE").to_string()
    } else {
        tr(lang, "Réseau & Ping", "Network & Ping").to_string()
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
                    tr(lang, "Analyser", "Analyze"),
                    Some(&app.icons.search),
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::AnalyzeNetworkNow)),
                    tr(lang, "Tester les interfaces Wi-Fi/Ethernet, les DNS, les serveurs de jeu et le MTU.", "Test Wi-Fi/Ethernet links, DNS, game servers, and MTU."),
                ),
                text_btn(
                    p,
                    tr(lang, "Optimiser", "Optimize"),
                    None,
                    BtnKind::Optimize,
                    BtnSize::Regular,
                    false,
                    (!app.snap.net_busy).then_some(Message::SendWorker(WorkerCommand::ApplyNetworkNow)),
                    tr(lang, "Appliquer les optimisations réseau sélectionnées avec sauvegarde rollback.", "Apply selected network tweaks with rollback backup."),
                ),
                text_btn(
                    p,
                    tr(lang, "Restaurer", "Restore"),
                    None,
                    if app.snap.net_active {
                        BtnKind::Restore
                    } else {
                        BtnKind::Ghost
                    },
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RestoreNetworkNow)),
                    tr(lang, "Restaurer exactement la configuration réseau d'origine.", "Restore the exact original network configuration."),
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
            seg_button(p, NetworkRoutingMode::Off.label(lang).to_string(), n.routing_mode == NetworkRoutingMode::Off, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::Off)), tr(lang, "Ne pas modifier le routage entre Wi-Fi et Ethernet.", "Do not alter routing between Wi-Fi and Ethernet.")),
            seg_button(p, NetworkRoutingMode::SplitRoute.label(lang).to_string(), n.routing_mode == NetworkRoutingMode::SplitRoute, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::SplitRoute)), tr(lang, "Diriger le trafic du jeu sur le lien le plus stable et le reste sur l'autre.", "Route game traffic over the most stable link and other traffic over the other.")),
            seg_button(p, NetworkRoutingMode::WifiOnly.label(lang).to_string(), n.routing_mode == NetworkRoutingMode::WifiOnly, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::WifiOnly)), tr(lang, "Forcer le routage prioritaire sur l'interface Wi-Fi.", "Prefer routing over Wi-Fi.")),
            seg_button(p, NetworkRoutingMode::EthernetOnly.label(lang).to_string(), n.routing_mode == NetworkRoutingMode::EthernetOnly, Message::SendWorker(WorkerCommand::SetNetworkRoutingMode(NetworkRoutingMode::EthernetOnly)), tr(lang, "Forcer le routage prioritaire sur Ethernet / partage USB.", "Prefer routing over Ethernet / USB tethering.")),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .width(Length::Fill)
    .style(move |_| theme::segmented_wrap(p));

    let dns = container(
        row![
            seg_button(p, DnsPreset::System.label(lang).to_string(), n.dns_preset == DnsPreset::System, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::System)), tr(lang, "Conserver les serveurs DNS configurés par Windows / votre box.", "Keep system/router DNS servers.")),
            seg_button(p, DnsPreset::Cloudflare.label(lang).to_string(), n.dns_preset == DnsPreset::Cloudflare, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Cloudflare)), tr(lang, "Utiliser Cloudflare DNS (1.1.1.1) pendant le mode jeu.", "Use Cloudflare DNS (1.1.1.1) during Game Mode.")),
            seg_button(p, DnsPreset::Google.label(lang).to_string(), n.dns_preset == DnsPreset::Google, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Google)), tr(lang, "Utiliser Google DNS (8.8.8.8) pendant le mode jeu.", "Use Google DNS (8.8.8.8) during Game Mode.")),
            seg_button(p, DnsPreset::Quad9.label(lang).to_string(), n.dns_preset == DnsPreset::Quad9, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::Quad9)), tr(lang, "Utiliser Quad9 DNS (9.9.9.9) pendant le mode jeu.", "Use Quad9 DNS (9.9.9.9) during Game Mode.")),
            seg_button(p, DnsPreset::OpenDns.label(lang).to_string(), n.dns_preset == DnsPreset::OpenDns, Message::SendWorker(WorkerCommand::SetNetworkDnsPreset(DnsPreset::OpenDns)), tr(lang, "Utiliser OpenDNS pendant le mode jeu.", "Use OpenDNS during Game Mode.")),
        ]
        .spacing(2)
        .wrap(),
    )
    .padding(3)
    .width(Length::Fill)
    .style(move |_| theme::segmented_wrap(p));

    let relay_lbl = if n.relay.protected_key_hex.is_empty() {
        tr(lang, "Relais DNS/TLS Wi-Fi (CLI --set-relay)", "Wi-Fi DNS/TLS relay (CLI --set-relay)")
    } else {
        tr(lang, "Relais transparent DNS/TLS Wi-Fi", "Transparent Wi-Fi DNS/TLS relay")
    };

    let options_card = container(
        column![
            text(tr(lang, "Routage & DNS", "Routing & DNS")).size(14).color(p.text),
            routes,
            dns,
            widgets::hairline_h(p),
            widgets::setting_row(p, tr(lang, "Appliquer auto au lancement d'un jeu", "Auto-apply on game launch").to_string(), None, n.optimize_on_game_start, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkOnGameStart))),
            widgets::setting_row(p, tr(lang, "Désactiver Nagle (TCPNoDelay)", "Disable Nagle (TCPNoDelay)").to_string(), None, n.disable_nagle, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkNagle))),
            widgets::setting_row(p, tr(lang, "MMCSS sans bridage réseau", "Disable MMCSS network throttling").to_string(), None, n.disable_network_throttling, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkThrottling))),
            widgets::setting_row(p, tr(lang, "QoS DSCP 46 (jeux UDP)", "QoS DSCP 46 (UDP games)").to_string(), None, n.qos_dscp_games, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkQos))),
            widgets::setting_row(p, tr(lang, "Couper économie d'énergie NIC", "Disable NIC power saving").to_string(), None, n.disable_nic_power_saving, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkNicPower))),
            widgets::setting_row(p, tr(lang, "Désactiver LSO IPv4", "Disable IPv4 LSO").to_string(), None, n.disable_lso_ipv4, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkLso))),
            widgets::setting_row(p, tr(lang, "Couper scan Wi-Fi en arrière-plan", "Pause background Wi-Fi scanning").to_string(), None, n.disable_wlan_autoconfig, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkWlanAutoconfig))),
            widgets::setting_row(p, tr(lang, "Ajuster MTU optimal automatiquement", "Auto-tune optimal MTU").to_string(), None, n.optimize_mtu, Some(|_| Message::SendWorker(WorkerCommand::ToggleNetworkMtu))),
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
                    "{:.0} ms · {:.0}% {} · j {:.0}",
                    s.avg_ms,
                    s.loss_percent,
                    tr(lang, "perte", "loss"),
                    s.jitter_ms
                ),
                if s.loss_percent == 0.0 && s.avg_ms <= 50.0 {
                    p.success
                } else if s.loss_percent <= 5.0 {
                    p.warning
                } else {
                    p.danger
                },
            ),
            Some(_) => (tr(lang, "Hors ligne / timeout", "Offline / timeout").to_string(), p.danger),
            None => (tr(lang, "Non testé", "Not tested").to_string(), p.text_dim),
        };
        container(
            column![
                text(title).size(10.5).color(p.text_faint),
                text(label.unwrap_or(tr(lang, "En attente", "Waiting")).to_string())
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
            tr(
                lang,
                "Lancez « Analyser » pour mesurer vos liens, DNS, serveurs de jeu et Path MTU.",
                "Run 'Analyze' to measure your links, DNS, game servers, and Path MTU.",
            )
            .to_string(),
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
                    text(tr(lang, "DNS & serveurs de jeu", "DNS & game servers")).size(14).color(p.text).width(Length::Fill),
                    widgets::pill_badge(
                        p,
                        rep.and_then(|r| r.discovered_mtu)
                            .map(|m| format!("MTU {m} {}", tr(lang, "o", "B")))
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
    let lang = app.lang();
    let header = column![
        text(tr(lang, "Paramètres", "Settings")).size(19).color(p.text),
        text(tr(
            lang,
            "Langue, thème, privilèges, mises à jour, automatisation, relance et journal d'activité.",
            "Language, theme, privileges, updates, automation, relaunch, and activity log.",
        ))
        .size(12.5)
        .color(p.text_dim),
    ]
    .spacing(2);

    let admin_action: Element<'a, Message> = if app.snap.elevated {
        widgets::pill_badge(p, "Admin".to_string(), Tone::Success, true)
    } else {
        text_btn(
            p,
            tr(lang, "Relancer", "Relaunch"),
            Some(&app.icons.shield),
            BtnKind::Restore,
            BtnSize::Regular,
            false,
            Some(Message::RelaunchAdmin),
            tr(
                lang,
                "Relancer DFWOptimizer avec les droits administrateur (UAC).",
                "Relaunch DFWOptimizer with administrator privileges (UAC).",
            ),
        )
    };

    let lang_picker = container(
        row![
            text_btn(
                p,
                "Français",
                None,
                BtnKind::Seg(lang == Lang::Fr),
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::SetLanguage(Lang::Fr))),
                "Afficher l'interface et la zone de notification en français.",
            ),
            text_btn(
                p,
                "English",
                None,
                BtnKind::Seg(lang == Lang::En),
                BtnSize::Compact,
                false,
                Some(Message::SendWorker(WorkerCommand::SetLanguage(Lang::En))),
                "Display the interface and system tray in English.",
            ),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let theme_picker = container(
        row![
            text_btn(
                p,
                tr(lang, "Sombre", "Dark"),
                Some(&app.icons.moon),
                BtnKind::Seg(app.dark),
                BtnSize::Compact,
                false,
                Some(Message::SetTheme(true)),
                tr(lang, "Activer le thème sombre.", "Enable dark theme."),
            ),
            text_btn(
                p,
                tr(lang, "Clair", "Light"),
                Some(&app.icons.sun),
                BtnKind::Seg(!app.dark),
                BtnSize::Compact,
                false,
                Some(Message::SetTheme(false)),
                tr(lang, "Activer le thème clair.", "Enable light theme."),
            ),
        ]
        .spacing(2)
        .align_y(Alignment::Center),
    )
    .padding(3)
    .style(move |_| theme::segmented_wrap(p));

    let look_card = container(
        column![
            text(tr(lang, "Apparence & Privilèges", "Appearance & Privileges")).size(14).color(p.text),
            row![
                column![
                    text(tr(lang, "Langue", "Language")).size(12.5).color(p.text),
                    text(tr(lang, "Interface et menu de la zone de notification.", "Interface and system tray menu."))
                        .size(11.5)
                        .color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                lang_picker,
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            row![
                column![
                    text(tr(lang, "Thème de l'interface", "Interface theme")).size(12.5).color(p.text),
                    text(tr(lang, "Synchronisé avec la barre de titre Windows.", "Synced with the Windows title bar."))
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
                    text(tr(lang, "Privilèges administrateur", "Administrator privileges")).size(12.5).color(p.text),
                    text(if app.snap.elevated {
                        tr(lang, "Nettoyeur RAM, services, alimentation et réseau actifs.", "RAM cleaner, services, power plan, and network tools active.")
                    } else {
                        tr(lang, "Relancez en administrateur pour activer toutes les fonctions.", "Relaunch as administrator to enable all features.")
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
                    tr(lang, "Ouvrir config.json", "Open config.json"),
                    Some(Message::OpenConfig),
                    tr(lang, "Ouvrir le fichier de configuration dans votre éditeur par défaut.", "Open config.json in your default editor."),
                ),
                text_btn(
                    p,
                    tr(lang, "Recharger", "Reload"),
                    None,
                    BtnKind::Restore,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::ReloadConfig)),
                    tr(lang, "Recharger config.json depuis le disque sans redémarrer.", "Reload config.json from disk without restarting."),
                ),
                text_btn(
                    p,
                    tr(lang, "Exporter", "Export"),
                    None,
                    BtnKind::Restore,
                    BtnSize::Regular,
                    false,
                    (!app.file_dialog_open).then_some(Message::StartExportConfig),
                    tr(lang, "Exporter toute la configuration (règles, whitelists, profils) vers un fichier .json.", "Export full configuration (rules, whitelists, profiles) to a .json file."),
                ),
                text_btn(
                    p,
                    tr(lang, "Importer", "Import"),
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    (!app.file_dialog_open).then_some(Message::StartImportConfig),
                    tr(lang, "Importer et valider un fichier config.json existant avant application.", "Import and validate an existing config.json file before applying."),
                ),
                text_btn(
                    p,
                    tr(lang, "Simulation", "Dry run"),
                    None,
                    BtnKind::AnalyzeSoft,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::RunDryRun)),
                    tr(lang, "Simuler les actions du mode jeu sans modifier le système.", "Simulate Game Mode actions without changing the system."),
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
            text(tr(lang, "Automatisation & Jeux", "Automation & Games")).size(14).color(p.text),
            widgets::setting_row(
                p,
                tr(lang, "Démarrer minimisé avec Windows", "Start minimized with Windows").to_string(),
                Some(tr(
                    lang,
                    "Lance DFWOptimizer en arrière-plan dès l'ouverture de session, sans fenêtre ni surcharge GPU/RAM.",
                    "Launches DFWOptimizer in the background at Windows logon with no window or GPU/RAM overhead.",
                ).to_string()),
                app.snap.config.start_with_windows,
                Some(|_| Message::SendWorker(WorkerCommand::ToggleStartWithWindows)),
            ),
            widgets::setting_row(
                p,
                tr(lang, "Surveillance passive", "Passive monitoring").to_string(),
                Some(tr(lang, "Détecte automatiquement vos jeux lancés.", "Automatically detects running games.").to_string()),
                app.snap.watching,
                Some(|_| Message::ToggleWatch),
            ),
            widgets::setting_row(
                p,
                tr(lang, "Activer le mode jeu automatiquement", "Auto-enable Game Mode").to_string(),
                Some(tr(lang, "Ferme les apps armées et applique les optimisations au lancement d'un jeu.", "Closes armed apps and applies optimizations when a game starts.").to_string()),
                app.snap.config.auto_optimize_on_game_start,
                Some(|_| Message::SendWorker(WorkerCommand::ToggleAutoOptimizeOnGameStart)),
            ),
            widgets::setting_row(
                p,
                tr(lang, "Réduire dans les icônes cachées au mode jeu", "Minimize to system tray on Game Mode").to_string(),
                Some(tr(lang, "Masque la fenêtre et libère la mémoire UI dès que le mode jeu s'active.", "Hides the window and frees UI memory as soon as Game Mode activates.").to_string()),
                app.snap.config.minimize_to_tray_on_game_mode,
                Some(|_| Message::SendWorker(WorkerCommand::ToggleMinimizeToTrayOnGameMode)),
            ),
            widgets::hairline_h(p),
            text_btn(
                p,
                format!(
                    "{} ({})",
                    tr(lang, "Ouvrir Mes Jeux", "Open My Games"),
                    app.snap.config.game_whitelists.len()
                ),
                Some(&app.icons.gamepad),
                BtnKind::Protect,
                BtnSize::Regular,
                true,
                Some(Message::Goto(NavTab::Games, None, None, None)),
                tr(lang, "Configurer les jeux installés, profils et règles par jeu.", "Configure installed games, profiles, and per-game rules."),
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
            text(tr(lang, "Aucune exclusion de relance.", "No relaunch exclusions."))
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
                            tr(lang, "Autoriser de nouveau la relance automatique de cette application.", "Allow auto-relaunch for this app again."),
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
                    text(tr(lang, "Relance automatique à la fin", "Auto-relaunch when done")).size(14).color(p.text),
                    text(tr(
                        lang,
                        "Un snapshot capture tout ce qui tournait avant l'optimisation (premier plan ou arrière-plan). Tout est relancé à la fin sauf les exclusions ci-dessous.",
                        "A snapshot captures everything running before optimization (foreground or background). Everything is relaunched afterward except the exclusions below.",
                    ))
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
                text_input(
                    tr(lang, "Ne pas relancer cette application (ex: Discord.exe)", "Do not relaunch this app (e.g. Discord.exe)"),
                    &app.new_relaunch_excl,
                )
                .on_input(Message::NewRelaunchExclChanged)
                .on_submit(Message::SubmitRelaunchExcl)
                .padding([6, 10])
                .size(12)
                .width(Length::Fill)
                .style(theme::text_input_style(p)),
                small_btn_icon(
                    p,
                    &app.icons.plus,
                    tr(lang, "Exclure", "Exclude"),
                    Some(Message::SubmitRelaunchExcl),
                    tr(lang, "Empêcher la relance automatique de cette application à la fin du jeu.", "Prevent this app from relaunching automatically after the game closes."),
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

    // Une seule carte Opti unifiée dans Paramètres (pas de double bandeau)
    let opti_settings_card = container(
        column![
            row![
                opti::views::avatar_slot(
                    app.show_background_opti(),
                    app.current_opti_mood(),
                    app.opti_anim.clone(),
                    app.dark,
                    54.0,
                    Some(Message::OptiPoke),
                ),
                column![
                    text(tr(
                        lang,
                        "Assistant Opti & Configuration guidée",
                        "Opti Assistant & Guided Setup",
                    ))
                    .size(14)
                    .color(p.text),
                    text(tr(
                        lang,
                        "Anime Opti, ouvre le Chat pour agir sur demande, ou relance le scan automatique (compagnons protégés).",
                        "Toggle Opti animations, open Chat to act on requests, or relaunch auto scan (companions protected).",
                    ))
                    .size(11.8)
                    .color(p.text_dim),
                ]
                .spacing(2)
                .width(Length::Fill),
                row![
                    text_btn(
                        p,
                        tr(lang, "Discuter avec Opti", "Chat with Opti"),
                        Some(&app.icons.sparkles),
                        BtnKind::Secondary,
                        BtnSize::Regular,
                        false,
                        Some(Message::OptiOpenHub(OptiHubTab::Chat)),
                        tr(lang, "Ouvrir le Chat Opti interactif, le bilan santé et les profils.", "Open interactive Opti Chat, health checkup, and presets."),
                    ),
                    text_btn(
                        p,
                        tr(lang, "Relancer le tutoriel", "Relaunch tutorial"),
                        None,
                        BtnKind::Secondary,
                        BtnSize::Regular,
                        false,
                        Some(Message::OpenOnboarding(0)),
                        tr(
                            lang,
                            "Revoir le tutoriel de bienvenue étape par étape.",
                            "Replay the step-by-step welcome tutorial.",
                        ),
                    ),
                    text_btn(
                        p,
                        tr(lang, "Configurateur auto", "Auto configurator"),
                        Some(&app.icons.bolt),
                        BtnKind::Restore,
                        BtnSize::Regular,
                        false,
                        Some(Message::OpenOnboarding(2)),
                        tr(
                            lang,
                            "Ouvrir directement le scan automatique d'Opti.",
                            "Open Opti's automatic PC scan directly.",
                        ),
                    ),
                ]
                .spacing(8)
                .wrap(),
            ]
            .spacing(12)
            .align_y(Alignment::Center),
            widgets::hairline_h(p),
            widgets::setting_row(
                p,
                tr(lang, "Animations d'Opti", "Opti animations").to_string(),
                Some(
                    tr(
                        lang,
                        "Respiration, clignement, suivi des yeux et célébrations (coupées automatiquement à 0 Hz quand la fenêtre est fermée ou sans focus).",
                        "Breathing, blinking, eye-tracking, and celebrations (automatically paused at 0 Hz when closed or unfocused).",
                    )
                    .to_string(),
                ),
                app.opti_animations,
                Some(Message::OptiSetAnimations),
            ),
        ]
        .spacing(12),
    )
    .padding(16)
    .width(Length::Fill)
    .style(move |_| theme::opti_card(p, app.snap.active));

    let updates_card = view_updates_card(app, p);
    let logs_card = view_logs_card(app, p);

    column![header, opti_settings_card, top_grid, updates_card, relaunch_card, logs_card]
        .spacing(14)
        .width(Length::Fill)
        .into()
}

fn view_updates_card<'a>(app: &'a DfwApp, p: Palette) -> Element<'a, Message> {
    let lang = app.lang();
    let (badge_label, badge_tone, detail, progress, primary_action): (
        String,
        Tone,
        String,
        Option<f32>,
        Element<'a, Message>,
    ) = match &app.snap.update_status {
        UpdateStatus::Idle => (
            tr(lang, "Prêt", "Ready").to_string(),
            Tone::Neutral,
            tr(lang, "Aucune vérification effectuée depuis le démarrage.", "Not checked since startup.").to_string(),
            None,
            text_btn(
                p,
                tr(lang, "Rechercher une mise à jour", "Check for updates"),
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                tr(lang, "Interroger GitHub Releases pour vérifier si une nouvelle version existe.", "Query GitHub Releases to check for a newer version."),
            ),
        ),
        UpdateStatus::Checking => (
            tr(lang, "Vérification…", "Checking…").to_string(),
            Tone::Accent,
            tr(lang, "Interrogation sécurisée de GitHub Releases…", "Checking GitHub Releases…").to_string(),
            None,
            text_btn(
                p,
                tr(lang, "Vérification…", "Checking…"),
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                None,
                tr(lang, "Vérification en cours auprès de GitHub Releases.", "Checking GitHub Releases."),
            ),
        ),
        UpdateStatus::UpToDate { checked_version } => (
            tr(lang, "À jour", "Up to date").to_string(),
            Tone::Success,
            if lang == Lang::En {
                format!("You are running the latest published version ({checked_version}).")
            } else {
                format!("Vous utilisez la dernière version publiée ({checked_version}).")
            },
            None,
            text_btn(
                p,
                tr(lang, "Revérifier", "Check again"),
                None,
                BtnKind::AnalyzeSoft,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                tr(lang, "Lancer une nouvelle vérification de mise à jour sur GitHub Releases.", "Run another update check on GitHub Releases."),
            ),
        ),
        UpdateStatus::Available(rel) => {
            let mb = rel.gui_size as f64 / (1024.0 * 1024.0);
            let unit = tr(lang, "Mo", "MB");
            let desc = if rel.notes_summary.is_empty() {
                if lang == Lang::En {
                    format!(
                        "New version {} ({mb:.2} {unit}) ready to install without re-downloading the installer.",
                        rel.display_version
                    )
                } else {
                    format!(
                        "Nouvelle version {} ({mb:.2} {unit}) prête à être installée sans retélécharger l'installeur.",
                        rel.display_version
                    )
                }
            } else {
                format!(
                    "Version {} ({mb:.2} {unit}) — {}",
                    rel.display_version, rel.notes_summary
                )
            };
            (
                tr(lang, "Mise à jour disponible", "Update available").to_string(),
                Tone::Accent,
                desc,
                None,
                text_btn(
                    p,
                    tr(lang, "Installer et redémarrer", "Install & restart"),
                    None,
                    BtnKind::Analyze,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::InstallUpdateAndRestart)),
                    tr(
                        lang,
                        "Télécharger, vérifier le SHA-256, remplacer l'exécutable et redémarrer.",
                        "Download, verify SHA-256, replace the executable, and restart.",
                    ),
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
                format!("{} ({pct:.0}%)", tr(lang, "Téléchargement", "Downloading")),
                Tone::Accent,
                format!(
                    "{version} — {} / {} ({})",
                    view_model::format_bytes(*downloaded_bytes, lang),
                    view_model::format_bytes(*total_bytes, lang),
                    tr(lang, "vérification SHA-256 à la fin", "SHA-256 verified on completion")
                ),
                Some(pct),
                text_btn(
                    p,
                    tr(lang, "Annuler", "Cancel"),
                    None,
                    BtnKind::Kill,
                    BtnSize::Regular,
                    false,
                    Some(Message::SendWorker(WorkerCommand::CancelUpdateDownload)),
                    tr(lang, "Interrompre le téléchargement en cours.", "Cancel the current download."),
                ),
            )
        }
        UpdateStatus::Applying { version } => (
            tr(lang, "Installation…", "Installing…").to_string(),
            Tone::Warning,
            if lang == Lang::En {
                format!("Atomically replacing {version} and restarting automatically…")
            } else {
                format!("Remplacement atomique de {version} et redémarrage automatique…")
            },
            Some(100.0),
            text_btn(
                p,
                tr(lang, "Redémarrage…", "Restarting…"),
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                None,
                tr(lang, "L'application va redémarrer automatiquement après le remplacement.", "The app will restart automatically once replaced."),
            ),
        ),
        UpdateStatus::Error(err) => (
            tr(lang, "Erreur", "Error").to_string(),
            Tone::Danger,
            err.clone(),
            None,
            text_btn(
                p,
                tr(lang, "Réessayer", "Retry"),
                None,
                BtnKind::Secondary,
                BtnSize::Regular,
                false,
                Some(Message::SendWorker(WorkerCommand::CheckForUpdates {
                    manual: true,
                })),
                tr(lang, "Relancer la recherche de mise à jour.", "Retry checking for updates."),
            ),
        ),
    };

    let mut content = column![
        row![
            column![
                row![
                    text(tr(lang, "Mises à jour", "Updates")).size(14).color(p.text),
                    widgets::pill_badge(p, badge_label, badge_tone, true),
                ]
                .spacing(8)
                .align_y(Alignment::Center)
                .wrap(),
                text(format!(
                    "{} : {}",
                    tr(lang, "Version installée", "Installed version"),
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
        tr(lang, "Vérifier automatiquement au démarrage", "Check automatically at startup").to_string(),
        Some(tr(
            lang,
            "Vérifie l'empreinte SHA-256 et la version sans rien installer sans votre accord.",
            "Verifies SHA-256 and version without installing anything automatically.",
        ).to_string()),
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
    let lang = app.lang();
    let preview = app
        .snap
        .logs
        .back()
        .map(String::as_str)
        .unwrap_or(tr(lang, "Prêt.", "Ready."));
    let chev = if app.logs_expanded {
        &app.icons.chevron_up
    } else {
        &app.icons.chevron_down
    };

    let header = row![
        row![
            text(tr(lang, "Journal d'activité", "Activity log")).size(14).color(p.text),
            widgets::pill_badge(p, app.snap.logs.len().to_string(), Tone::Neutral, false),
        ]
        .spacing(8)
        .align_y(Alignment::Center)
        .width(Length::Fill),
        text_btn(
            p,
            if app.logs_expanded {
                tr(lang, "Replier", "Collapse")
            } else {
                tr(lang, "Déplier", "Expand")
            },
            Some(chev),
            BtnKind::Secondary,
            BtnSize::Compact,
            false,
            Some(Message::ToggleLogs),
            if app.logs_expanded {
                tr(lang, "Masquer les lignes détaillées du journal.", "Hide detailed log entries.")
            } else {
                tr(lang, "Afficher toutes les lignes récentes du journal.", "Show all recent log entries.")
            },
        ),
        text_btn(
            p,
            tr(lang, "Copier", "Copy"),
            Some(&app.icons.copy),
            BtnKind::Outline,
            BtnSize::Compact,
            false,
            Some(Message::CopyLogs),
            tr(lang, "Copier tout le journal dans le presse-papiers.", "Copy the full log to the clipboard."),
        ),
    ]
    .spacing(8)
    .align_y(Alignment::Center);

    let body: Element<'a, Message> = if app.logs_expanded {
        let mut lines = column![].spacing(3).width(Length::Fill);
        if app.snap.logs.is_empty() {
            lines = lines.push(
                text(tr(lang, "Aucune entrée dans le journal pour le moment.", "No log entries yet."))
                    .size(11.5)
                    .font(FONT_MONO)
                    .color(p.text_faint),
            );
        } else {
            for line in app.snap.logs.iter() {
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

pub fn run(mut opts: GuiOptions) -> Result<(), String> {
    // Doit être appelé avant de démarrer le moindre thread (garantie sound de set_var).
    if std::env::var_os("ICED_BACKEND").is_none() && std::env::var_os("WGPU_BACKEND").is_none() {
        std::env::set_var("WGPU_BACKEND", "dx12");
    }

    let (sink, headless_rx, initial_iced): (
        Arc<Mutex<EventSink>>,
        Option<std::sync::mpsc::Receiver<AppEvent>>,
        Option<(UnboundedSender<AppEvent>, UnboundedReceiver<AppEvent>)>,
    ) = if opts.start_minimized {
        let (h_tx, h_rx) = std::sync::mpsc::channel();
        (Arc::new(Mutex::new(EventSink::Headless(h_tx))), Some(h_rx), None)
    } else {
        let (i_tx, i_rx) = mpsc::unbounded();
        (
            Arc::new(Mutex::new(EventSink::Iced(i_tx.clone()))),
            None,
            Some((i_tx, i_rx)),
        )
    };

    // Vérifie l'instance unique et affiche l'icône systray AVANT de charger config.json ou iced.
    let tray_sink = Arc::clone(&sink);
    let wake_existing = !opts.start_minimized;
    let Some(tray) = TrayHandle::spawn(opts.config_path.clone(), true, wake_existing, move |ev| {
        push_event(&tray_sink, AppEvent::Tray(ev));
    })?
    else {
        return Ok(());
    };

    let notify_sink = Arc::clone(&sink);
    let mut controller = GuiController::spawn(
        opts.clone(),
        Box::new(move || {
            push_event(&notify_sink, AppEvent::StateUpdated);
        }),
    );

    let init_snap = controller.snapshot();
    tray.update(
        init_snap.active,
        init_snap.watching,
        &init_snap.detected_game,
        init_snap.config.memory_cleaner.enable_hotkey,
        init_snap.config.language,
    );

    let mut initial_notif_seq: u64 = 0;
    let (event_tx, event_rx) = if let Some(h_rx) = headless_rx {
        let mut tray = tray;
        let drain_notices = |snap: &UiSnapshot, last_seq: &mut u64| {
            let min_seq = *last_seq;
            for notice in snap.notices.iter().filter(|n| n.seq > min_seq) {
                *last_seq = notice.seq;
                tray.show_balloon(&notice.title, &notice.body);
            }
        };
        drain_notices(&init_snap, &mut initial_notif_seq);
        win_utils::trim_current_process_working_set();

        let mut launch_gui = false;
        while let Ok(ev) = h_rx.recv() {
            match ev {
                AppEvent::StateUpdated => {
                    let snap = controller.snapshot();
                    tray.update(
                        snap.active,
                        snap.watching,
                        &snap.detected_game,
                        snap.config.memory_cleaner.enable_hotkey,
                        snap.config.language,
                    );
                    drain_notices(&snap, &mut initial_notif_seq);
                    if snap.update_restart_pending {
                        controller.shutdown();
                        tray.shutdown();
                        return Ok(());
                    }
                }
                AppEvent::Tray(TrayEvent::ShowWindow) => {
                    launch_gui = true;
                    break;
                }
                AppEvent::Tray(TrayEvent::ActivateNow) => {
                    controller.send(WorkerCommand::ActivateNow);
                }
                AppEvent::Tray(TrayEvent::RestoreNow) => {
                    controller.send(WorkerCommand::RestoreNow);
                }
                AppEvent::Tray(TrayEvent::CleanMemory(reason)) => {
                    controller.send(WorkerCommand::CleanMemoryNow(reason));
                }
                AppEvent::Tray(TrayEvent::ToggleWatching) => {
                    let watching = controller.snapshot().watching;
                    controller.send(WorkerCommand::SetWatching(!watching));
                }
                AppEvent::Tray(TrayEvent::OpenConfig) => {}
                AppEvent::Tray(TrayEvent::ForegroundChanged) => {
                    controller.send(WorkerCommand::PollDetectionNow);
                }
                AppEvent::Tray(TrayEvent::Quit) => {
                    controller.shutdown();
                    tray.shutdown();
                    return Ok(());
                }
                AppEvent::ExpireToasts
                | AppEvent::OptiTick
                | AppEvent::GameIconsLoaded(_)
                | AppEvent::ExportPathPicked(_)
                | AppEvent::ImportPathPicked(_) => {}
            }
        }

        if !launch_gui {
            controller.shutdown();
            tray.shutdown();
            return Ok(());
        }

        let (i_tx, i_rx) = mpsc::unbounded();
        if let Ok(mut guard) = sink.lock() {
            *guard = EventSink::Iced(i_tx.clone());
        }
        while let Ok(pending) = h_rx.try_recv() {
            if !matches!(pending, AppEvent::Tray(TrayEvent::ShowWindow)) {
                let _ = i_tx.unbounded_send(pending);
            }
        }
        opts.start_minimized = false;

        let _ = EVENT_RX.set(Mutex::new(Some(i_rx)));
        let _ = BOOT_CONFIG.set(Mutex::new(Some(BootPayload {
            opts,
            controller,
            tray,
            event_tx: i_tx,
            initial_notif_seq,
        })));

        return iced::daemon(boot, update, view)
            .title(title)
            .theme(theme)
            .subscription(subscription)
            .default_font(Font::with_name("Segoe UI"))
            .antialiasing(true)
            .run()
            .map_err(|e| format!("Échec d'exécution iced : {e}"));
    } else {
        initial_iced.expect("canal iced initial manquant")
    };

    let _ = EVENT_RX.set(Mutex::new(Some(event_rx)));
    let _ = BOOT_CONFIG.set(Mutex::new(Some(BootPayload {
        opts,
        controller,
        tray,
        event_tx,
        initial_notif_seq,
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
