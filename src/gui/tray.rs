//! Hôte Win32 léger en arrière-plan pour la zone de notification (System Tray),
//! le raccourci global `Ctrl+Shift+M`, l'instance unique, DWM Dark Mode et `WM_ENDSESSION`.
//!
//! Tourne sur un thread Win32 dédié avec une fenêtre cachée régulière (`WS_OVERLAPPED`,
//! non-`HWND_MESSAGE`) afin de recevoir `TaskbarCreated` et les événements de fin de session.

use crate::gui::icon;
use crate::win_utils::to_wide_null;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::Instant;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM,
    LRESULT, POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_USE_IMMERSIVE_DARK_MODE};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::HiDpi::{
    GetDpiForSystem, GetSystemMetricsForDpi, SetProcessDpiAwarenessContext,
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    RegisterHotKey, UnregisterHotKey, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT,
};
use windows_sys::Win32::UI::Shell::{
    SetCurrentProcessExplicitAppUserModelID, ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_INFO,
    NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu,
    CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW,
    FindWindowW, GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, IsIconic,
    IsWindowVisible, KillTimer, PostMessageW, PostQuitMessage, RegisterClassExW,
    RegisterWindowMessageW, SetForegroundWindow, SetTimer, SetWindowLongPtrW, ShowWindow,
    TrackPopupMenu, TranslateMessage, EVENT_SYSTEM_FOREGROUND, GWLP_USERDATA, HICON, MF_CHECKED,
    MF_SEPARATOR, MF_STRING, MSG, MSGFLT_ALLOW, SM_CXSMICON, SM_CYSMICON, SW_RESTORE, SW_SHOW,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WINEVENT_OUTOFCONTEXT,
    WINEVENT_SKIPOWNPROCESS, WM_APP, WM_COMMAND, WM_DESTROY, WM_ENDSESSION, WM_HOTKEY,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_MBUTTONUP, WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP,
    WM_TIMER, WNDCLASSEXW, WS_OVERLAPPED,
};

type HWineEventHook = *mut c_void;
type WinEventProc = Option<
    unsafe extern "system" fn(
        h_win_event_hook: HWineEventHook,
        event: u32,
        hwnd: HWND,
        id_object: i32,
        id_child: i32,
        id_event_thread: u32,
        dwms_event_time: u32,
    ),
>;
type SetWinEventHookFn = unsafe extern "system" fn(
    event_min: u32,
    event_max: u32,
    hmod_win_event_proc: *mut c_void,
    pfn_win_event_proc: WinEventProc,
    id_process: u32,
    id_thread: u32,
    dw_flags: u32,
) -> HWineEventHook;
type UnhookWinEventFn = unsafe extern "system" fn(h_win_event_hook: HWineEventHook) -> i32;

const FG_EVENT_MIN_INTERVAL_MS: u64 = 250;

static FG_HOOK_ORIGIN: OnceLock<Instant> = OnceLock::new();
static FG_HOOK_LAST_MS: AtomicU64 = AtomicU64::new(0);
static FG_HOOK_CB: OnceLock<Mutex<Option<Arc<dyn Fn(TrayEvent) + Send + Sync + 'static>>>> =
    OnceLock::new();

#[inline]
fn fg_hook_should_emit(now_ms: u64, last_ms: u64) -> bool {
    last_ms == 0 || now_ms.saturating_sub(last_ms) >= FG_EVENT_MIN_INTERVAL_MS
}

unsafe extern "system" fn win_event_proc(
    _h_win_event_hook: HWineEventHook,
    event: u32,
    hwnd: HWND,
    id_object: i32,
    _id_child: i32,
    _id_event_thread: u32,
    _dwms_event_time: u32,
) {
    if event != EVENT_SYSTEM_FOREGROUND || id_object != 0 || hwnd.is_null() {
        return;
    }
    let origin = FG_HOOK_ORIGIN.get_or_init(Instant::now);
    let now_ms = origin.elapsed().as_millis() as u64 + 1;
    let last = FG_HOOK_LAST_MS.load(Ordering::Relaxed);
    if !fg_hook_should_emit(now_ms, last) {
        return;
    }
    if FG_HOOK_LAST_MS
        .compare_exchange(last, now_ms, Ordering::AcqRel, Ordering::Relaxed)
        .is_err()
    {
        return;
    }
    let cb = FG_HOOK_CB
        .get()
        .and_then(|m| m.lock().ok().and_then(|g| g.clone()));
    if let Some(cb) = cb {
        cb(TrayEvent::ForegroundChanged);
    }
}

fn load_win_event_fns() -> Option<(SetWinEventHookFn, UnhookWinEventFn)> {
    unsafe {
        let user32 = GetModuleHandleW(to_wide_null("user32.dll").as_ptr());
        if user32.is_null() {
            return None;
        }
        let set_proc = GetProcAddress(user32, b"SetWinEventHook\0".as_ptr())?;
        let unhook_proc = GetProcAddress(user32, b"UnhookWinEvent\0".as_ptr())?;
        let set_fn: SetWinEventHookFn = std::mem::transmute(set_proc);
        let unhook_fn: UnhookWinEventFn = std::mem::transmute(unhook_proc);
        Some((set_fn, unhook_fn))
    }
}

const TRAY_WINDOW_CLASS: &str = "DFWOptimizerTrayClass";
const APP_USER_MODEL_ID: &str = "DualsFWShield.DFWOptimizer.3";
/// Nom du mutex d'instance unique. Peut être surchargé à la compilation via
/// `DFWOPTIMIZER_INSTANCE_MUTEX` pour isoler une instance de test d'une installation réelle.
const SINGLE_INSTANCE_MUTEX: &str = match option_env!("DFWOPTIMIZER_INSTANCE_MUTEX") {
    Some(name) => name,
    None => "Local\\dfw-optimizer-gui-instance",
};

const WM_APP_TRAY: u32 = WM_APP + 10;
const WM_APP_UPDATE: u32 = WM_APP + 11;
const WM_APP_BALLOON: u32 = WM_APP + 12;
const WM_APP_QUIT_THREAD: u32 = WM_APP + 13;
const WM_APP_WAKE_EXISTING: u32 = WM_APP + 14;

const TRAY_ICON_ID: u32 = 1;
const TIMER_RETRY_TRAY_ICON: usize = 1;
const MENU_OPEN: usize = 1001;
const MENU_ACTIVATE: usize = 1002;
const MENU_RESTORE: usize = 1003;
const MENU_CLEAN_RAM: usize = 1007;
const MENU_WATCH: usize = 1004;
const MENU_CONFIG: usize = 1005;
const MENU_QUIT: usize = 1006;

const HOTKEY_CLEAN_RAM_ID: i32 = 1;
const VK_M: u32 = 0x4D;

#[derive(Debug, Clone)]
pub enum TrayEvent {
    ShowWindow,
    ActivateNow,
    RestoreNow,
    CleanMemory(String),
    ToggleWatching,
    OpenConfig,
    ForegroundChanged,
    Quit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TraySnapshot {
    active: bool,
    watching: bool,
    detected_game: String,
    hotkey_enabled: bool,
    lang: crate::i18n::Lang,
}

impl TraySnapshot {
    fn matches(
        &self,
        active: bool,
        watching: bool,
        detected_game: &str,
        hotkey_enabled: bool,
        lang: crate::i18n::Lang,
    ) -> bool {
        self.active == active
            && self.watching == watching
            && self.detected_game == detected_game
            && self.hotkey_enabled == hotkey_enabled
            && self.lang == lang
    }
}

struct TrayShared {
    snapshot: TraySnapshot,
    pending_balloon: Option<(String, String)>,
}

#[inline]
fn is_existing_instance_mutex(mutex_is_null: bool, last_error: u32) -> bool {
    last_error == ERROR_ALREADY_EXISTS || (mutex_is_null && last_error == ERROR_ACCESS_DENIED)
}

struct TrayWndState {
    hwnd: HWND,
    msg_taskbar_created: u32,
    icon_size: i32,
    icon_idle: HICON,
    icon_active: HICON,
    icon_added: bool,
    win_event_hook: HWineEventHook,
    unhook_win_event: Option<UnhookWinEventFn>,
    active_state: bool,
    hotkey_registered: bool,
    config_path: PathBuf,
    shared: Arc<Mutex<TrayShared>>,
    callback: Arc<dyn Fn(TrayEvent) + Send + Sync + 'static>,
}

impl TrayWndState {
    fn ensure_active_icon(&mut self) -> HICON {
        if self.icon_active.is_null() {
            self.icon_active = icon::create_hicon(self.icon_size, true);
        }
        if self.icon_active.is_null() {
            self.icon_idle
        } else {
            self.icon_active
        }
    }

    fn add_icon(&mut self) -> bool {
        let icon = if self.active_state {
            self.ensure_active_icon()
        } else {
            self.icon_idle
        };
        let tip = to_wide_null("DFWOptimizer — Surveillance passive");
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = icon;
        let len = (nid.szTip.len() - 1).min(tip.len());
        nid.szTip[..len].copy_from_slice(&tip[..len]);
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 };
        self.icon_added = ok;
        ok
    }

    fn apply_update(&mut self) {
        let snap = self.shared.lock().unwrap().snapshot.clone();
        self.active_state = snap.active;
        let icon = if snap.active {
            self.ensure_active_icon()
        } else {
            self.icon_idle
        };
        let status = match (snap.lang, snap.active, snap.watching) {
            (crate::i18n::Lang::Fr, true, _) => "Mode Jeu ACTIF",
            (crate::i18n::Lang::Fr, false, true) => "Surveillance active",
            (crate::i18n::Lang::Fr, false, false) => "En pause",
            (crate::i18n::Lang::En, true, _) => "Game Mode ACTIVE",
            (crate::i18n::Lang::En, false, true) => "Watching",
            (crate::i18n::Lang::En, false, false) => "Paused",
        };
        let tip = format!("DFWOptimizer — {status} ({})", snap.detected_game);
        let tip_wide = to_wide_null(&tip);
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.hIcon = icon;
        let len = (nid.szTip.len() - 1).min(tip_wide.len());
        nid.szTip[..len].copy_from_slice(&tip_wide[..len]);
        unsafe {
            if !self.icon_added {
                nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = WM_APP_TRAY;
                let added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
                self.icon_added = added;
                if added {
                    KillTimer(self.hwnd, TIMER_RETRY_TRAY_ICON);
                } else {
                    SetTimer(self.hwnd, TIMER_RETRY_TRAY_ICON, 1000, None);
                }
            } else {
                nid.uFlags = NIF_ICON | NIF_TIP;
                if Shell_NotifyIconW(NIM_MODIFY, &nid) == 0 {
                    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    nid.uCallbackMessage = WM_APP_TRAY;
                    let added = Shell_NotifyIconW(NIM_ADD, &nid) != 0;
                    self.icon_added = added;
                    if added {
                        KillTimer(self.hwnd, TIMER_RETRY_TRAY_ICON);
                    } else {
                        SetTimer(self.hwnd, TIMER_RETRY_TRAY_ICON, 1000, None);
                    }
                }
            }
        }
        self.sync_hotkey(snap.hotkey_enabled);
    }

    fn sync_hotkey(&mut self, enabled: bool) {
        if enabled && !self.hotkey_registered {
            let ok = unsafe {
                RegisterHotKey(
                    self.hwnd,
                    HOTKEY_CLEAN_RAM_ID,
                    MOD_CONTROL | MOD_SHIFT | MOD_NOREPEAT,
                    VK_M,
                )
            };
            self.hotkey_registered = ok != 0;
        } else if !enabled && self.hotkey_registered {
            unsafe {
                UnregisterHotKey(self.hwnd, HOTKEY_CLEAN_RAM_ID);
            }
            self.hotkey_registered = false;
        }
    }

    fn show_balloon(&self) {
        let Some((title, body)) = self.shared.lock().unwrap().pending_balloon.take() else {
            return;
        };
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        let tw = to_wide_null(&title);
        let t_len = (nid.szInfoTitle.len() - 1).min(tw.len());
        nid.szInfoTitle[..t_len].copy_from_slice(&tw[..t_len]);
        let bw = to_wide_null(&body);
        let b_len = (nid.szInfo.len() - 1).min(bw.len());
        nid.szInfo[..b_len].copy_from_slice(&bw[..b_len]);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_menu(&self) {
        let (watching, lang) = {
            let g = self.shared.lock().unwrap();
            (g.snapshot.watching, g.snapshot.lang)
        };
        let tr = crate::i18n::tr;
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open_lbl = to_wide_null(tr(lang, "Ouvrir DFWOptimizer", "Open DFWOptimizer"));
            let act_lbl = to_wide_null(tr(lang, "Activer le mode jeu", "Enable Game Mode"));
            let res_lbl = to_wide_null(tr(lang, "Restaurer", "Restore"));
            let clean_lbl = to_wide_null(tr(lang, "Nettoyer la RAM maintenant", "Clean RAM now"));
            let watch_lbl = to_wide_null(tr(lang, "Surveillance auto", "Auto-watch"));
            let cfg_lbl = to_wide_null(tr(lang, "Ouvrir config.json", "Open config.json"));
            let quit_lbl = to_wide_null(tr(lang, "Quitter (et restaurer)", "Quit (and restore)"));

            AppendMenuW(menu, MF_STRING, MENU_OPEN, open_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_ACTIVATE, act_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_RESTORE, res_lbl.as_ptr());
            AppendMenuW(menu, MF_STRING, MENU_CLEAN_RAM, clean_lbl.as_ptr());
            let wf = if watching {
                MF_STRING | MF_CHECKED
            } else {
                MF_STRING
            };
            AppendMenuW(menu, wf, MENU_WATCH, watch_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_CONFIG, cfg_lbl.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, null());
            AppendMenuW(menu, MF_STRING, MENU_QUIT, quit_lbl.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            windows_sys::Win32::UI::WindowsAndMessaging::GetCursorPos(&mut pt);
            SetForegroundWindow(self.hwnd);
            TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                self.hwnd,
                null(),
            );
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
        }
    }

    fn remove_icon(&self) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = self.hwnd;
        nid.uID = TRAY_ICON_ID;
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }
}

impl Drop for TrayWndState {
    fn drop(&mut self) {
        if !self.win_event_hook.is_null() {
            if let Some(unhook) = self.unhook_win_event {
                unsafe {
                    unhook(self.win_event_hook);
                }
            }
            self.win_event_hook = null_mut();
        }
        if let Some(slot) = FG_HOOK_CB.get() {
            if let Ok(mut guard) = slot.lock() {
                *guard = None;
            }
        }
        if self.hotkey_registered {
            unsafe { UnregisterHotKey(self.hwnd, HOTKEY_CLEAN_RAM_ID) };
            self.hotkey_registered = false;
        }
        unsafe {
            KillTimer(self.hwnd, TIMER_RETRY_TRAY_ICON);
        }
        self.remove_icon();
        if !self.icon_idle.is_null() {
            unsafe { DestroyIcon(self.icon_idle) };
        }
        if !self.icon_active.is_null() {
            unsafe { DestroyIcon(self.icon_active) };
        }
    }
}

unsafe fn tray_state<'a>(hwnd: HWND) -> Option<&'a mut TrayWndState> {
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWndState;
    if ptr.is_null() {
        None
    } else {
        Some(&mut *ptr)
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if let Some(state) = tray_state(hwnd) {
        if state.msg_taskbar_created != 0 && msg == state.msg_taskbar_created {
            if state.add_icon() {
                KillTimer(hwnd, TIMER_RETRY_TRAY_ICON);
                state.apply_update();
            } else {
                SetTimer(hwnd, TIMER_RETRY_TRAY_ICON, 1000, None);
            }
            return 0;
        }
    }

    match msg {
        WM_TIMER => {
            if wparam == TIMER_RETRY_TRAY_ICON {
                if let Some(state) = tray_state(hwnd) {
                    if state.add_icon() {
                        KillTimer(hwnd, TIMER_RETRY_TRAY_ICON);
                        state.apply_update();
                    }
                }
            }
            0
        }
        WM_APP_UPDATE => {
            if let Some(state) = tray_state(hwnd) {
                state.apply_update();
            }
            0
        }
        WM_APP_BALLOON => {
            if let Some(state) = tray_state(hwnd) {
                state.show_balloon();
            }
            0
        }
        WM_APP_WAKE_EXISTING => {
            if let Some(state) = tray_state(hwnd) {
                (state.callback)(TrayEvent::ShowWindow);
            }
            0
        }
        WM_APP_QUIT_THREAD => {
            DestroyWindow(hwnd);
            0
        }
        WM_HOTKEY => {
            if wparam as i32 == HOTKEY_CLEAN_RAM_ID {
                if let Some(state) = tray_state(hwnd) {
                    (state.callback)(TrayEvent::CleanMemory("raccourci Ctrl+Shift+M".to_string()));
                }
            }
            0
        }
        WM_APP_TRAY => {
            let ev = (lparam & 0xFFFF) as u32;
            if let Some(state) = tray_state(hwnd) {
                if ev == WM_LBUTTONUP || ev == WM_LBUTTONDBLCLK {
                    (state.callback)(TrayEvent::ShowWindow);
                } else if ev == WM_MBUTTONUP {
                    (state.callback)(TrayEvent::CleanMemory("clic molette tray".to_string()));
                } else if ev == WM_RBUTTONUP {
                    state.show_menu();
                }
            }
            0
        }
        WM_COMMAND => {
            if let Some(state) = tray_state(hwnd) {
                match wparam & 0xFFFF {
                    MENU_OPEN => (state.callback)(TrayEvent::ShowWindow),
                    MENU_ACTIVATE => (state.callback)(TrayEvent::ActivateNow),
                    MENU_RESTORE => (state.callback)(TrayEvent::RestoreNow),
                    MENU_CLEAN_RAM => (state.callback)(TrayEvent::CleanMemory("menu tray".to_string())),
                    MENU_WATCH => (state.callback)(TrayEvent::ToggleWatching),
                    MENU_CONFIG => {
                        open_config_file(&state.config_path);
                        (state.callback)(TrayEvent::OpenConfig);
                    }
                    MENU_QUIT => (state.callback)(TrayEvent::Quit),
                    _ => {}
                }
            }
            0
        }
        WM_QUERYENDSESSION => 1,
        WM_ENDSESSION => {
            if wparam != 0 {
                if let Some(state) = tray_state(hwnd) {
                    (state.callback)(TrayEvent::Quit);
                }
            }
            0
        }
        WM_DESTROY => {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut TrayWndState;
            if !ptr.is_null() {
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                drop(Box::from_raw(ptr));
            }
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Handle thread-safe vers la fenêtre de notification Win32.
pub struct TrayHandle {
    hwnd_raw: usize,
    shared: Arc<Mutex<TrayShared>>,
    thread: Option<JoinHandle<()>>,
    mutex_raw: usize,
}

impl TrayHandle {
    /// Initialise le processus (DPI, AppUserModelID, instance unique) et démarre le thread tray.
    /// Retourne `Ok(None)` si une autre instance est déjà active (elle est réveillée si `wake_existing` vaut `true`).
    pub fn spawn(
        config_path: PathBuf,
        initial_hotkey: bool,
        wake_existing: bool,
        callback: impl Fn(TrayEvent) + Send + Sync + 'static,
    ) -> Result<Option<Self>, String> {
        unsafe {
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            let app_id = to_wide_null(APP_USER_MODEL_ID);
            let _ = SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr());

            let mutex_name = to_wide_null(SINGLE_INSTANCE_MUTEX);
            let mutex = CreateMutexW(null(), 0, mutex_name.as_ptr());
            let last_err = GetLastError();
            if is_existing_instance_mutex(mutex.is_null(), last_err) {
                if wake_existing {
                    let cls = to_wide_null(TRAY_WINDOW_CLASS);
                    let mut existing = FindWindowW(cls.as_ptr(), null());
                    if existing.is_null() {
                        for _ in 0..10 {
                            thread::sleep(std::time::Duration::from_millis(50));
                            existing = FindWindowW(cls.as_ptr(), null());
                            if !existing.is_null() {
                                break;
                            }
                        }
                    }
                    if !existing.is_null() {
                        let mut existing_pid: u32 = 0;
                        GetWindowThreadProcessId(existing, &mut existing_pid);
                        let target = if existing_pid != 0 {
                            existing_pid
                        } else {
                            u32::MAX
                        };
                        let _ = AllowSetForegroundWindow(target);
                        PostMessageW(existing, WM_APP_WAKE_EXISTING, 0, 0);
                    }
                }
                if !mutex.is_null() {
                    CloseHandle(mutex);
                }
                return Ok(None);
            }

            let shared = Arc::new(Mutex::new(TrayShared {
                snapshot: TraySnapshot {
                    active: false,
                    watching: true,
                    detected_game: "Aucun jeu détecté".to_string(),
                    hotkey_enabled: initial_hotkey,
                    lang: crate::i18n::Lang::Fr,
                },
                pending_balloon: None,
            }));
            let shared_thread = Arc::clone(&shared);
            let cb_arc: Arc<dyn Fn(TrayEvent) + Send + Sync + 'static> = Arc::from(callback);
            let (ready_tx, ready_rx) = mpsc::channel::<Result<usize, String>>();

            let handle = thread::Builder::new()
                .name("dfw-optimizer-tray".to_string())
                .spawn(move || {
                    let hinstance = GetModuleHandleW(null());
                    let cls = to_wide_null(TRAY_WINDOW_CLASS);
                    let wc = WNDCLASSEXW {
                        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                        style: 0,
                        lpfnWndProc: Some(tray_wnd_proc),
                        cbClsExtra: 0,
                        cbWndExtra: 0,
                        hInstance: hinstance,
                        hIcon: null_mut(),
                        hCursor: null_mut(),
                        hbrBackground: null_mut(),
                        lpszMenuName: null(),
                        lpszClassName: cls.as_ptr(),
                        hIconSm: null_mut(),
                    };
                    RegisterClassExW(&wc);

                    let title = to_wide_null("DFWOptimizerTray");
                    let hwnd = CreateWindowExW(
                        0,
                        cls.as_ptr(),
                        title.as_ptr(),
                        WS_OVERLAPPED,
                        0,
                        0,
                        0,
                        0,
                        null_mut(),
                        null_mut(),
                        hinstance,
                        null(),
                    );
                    if hwnd.is_null() {
                        let _ = ready_tx.send(Err("Impossible de créer la fenêtre tray Win32.".to_string()));
                        return;
                    }

                    let dpi = GetDpiForSystem().max(96);
                    let sm_size = GetSystemMetricsForDpi(SM_CXSMICON, dpi)
                        .max(GetSystemMetricsForDpi(SM_CYSMICON, dpi))
                        .max(20);
                    let icon_idle = icon::create_hicon(sm_size, false);
                    let msg_taskbar_created =
                        RegisterWindowMessageW(to_wide_null("TaskbarCreated").as_ptr());
                    if msg_taskbar_created != 0 {
                        let _ = ChangeWindowMessageFilterEx(
                            hwnd,
                            msg_taskbar_created,
                            MSGFLT_ALLOW,
                            null_mut(),
                        );
                    }
                    let _ = ChangeWindowMessageFilterEx(
                        hwnd,
                        WM_APP_WAKE_EXISTING,
                        MSGFLT_ALLOW,
                        null_mut(),
                    );

                    let (win_event_hook, unhook_win_event) =
                        if let Some((set_hook, unhook)) = load_win_event_fns() {
                            let cb_slot = FG_HOOK_CB.get_or_init(|| Mutex::new(None));
                            if let Ok(mut g) = cb_slot.lock() {
                                *g = Some(Arc::clone(&cb_arc));
                            }
                            let hook = set_hook(
                                EVENT_SYSTEM_FOREGROUND,
                                EVENT_SYSTEM_FOREGROUND,
                                null_mut(),
                                Some(win_event_proc),
                                0,
                                0,
                                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
                            );
                            if hook.is_null() {
                                (null_mut(), None)
                            } else {
                                (hook, Some(unhook))
                            }
                        } else {
                            (null_mut(), None)
                        };

                    let mut st = Box::new(TrayWndState {
                        hwnd,
                        msg_taskbar_created,
                        icon_size: sm_size,
                        icon_idle,
                        icon_active: null_mut(),
                        icon_added: false,
                        win_event_hook,
                        unhook_win_event,
                        active_state: false,
                        hotkey_registered: false,
                        config_path,
                        shared: shared_thread,
                        callback: cb_arc,
                    });
                    if !st.add_icon() {
                        SetTimer(hwnd, TIMER_RETRY_TRAY_ICON, 1000, None);
                    }
                    st.sync_hotkey(initial_hotkey);

                    let raw_ptr = Box::into_raw(st);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw_ptr as isize);
                    let _ = ready_tx.send(Ok(hwnd as usize));

                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                })
                .map_err(|e| format!("Impossible de démarrer le thread tray : {e}"))?;

            let hwnd_raw = match ready_rx.recv() {
                Ok(Ok(h)) => h,
                Ok(Err(e)) => {
                    if !mutex.is_null() {
                        CloseHandle(mutex);
                    }
                    let _ = handle.join();
                    return Err(e);
                }
                Err(_) => {
                    if !mutex.is_null() {
                        CloseHandle(mutex);
                    }
                    let _ = handle.join();
                    return Err("Le thread tray s'est arrêté prématurément.".to_string());
                }
            };

            Ok(Some(Self {
                hwnd_raw,
                shared,
                thread: Some(handle),
                mutex_raw: mutex as usize,
            }))
        }
    }

    pub fn update(
        &self,
        active: bool,
        watching: bool,
        detected_game: &str,
        hotkey_enabled: bool,
        lang: crate::i18n::Lang,
    ) {
        let changed = {
            let mut guard = self.shared.lock().unwrap();
            if guard
                .snapshot
                .matches(active, watching, detected_game, hotkey_enabled, lang)
            {
                false
            } else {
                guard.snapshot.active = active;
                guard.snapshot.watching = watching;
                if guard.snapshot.detected_game != detected_game {
                    guard.snapshot.detected_game.clear();
                    guard.snapshot.detected_game.push_str(detected_game);
                }
                guard.snapshot.hotkey_enabled = hotkey_enabled;
                guard.snapshot.lang = lang;
                true
            }
        };
        if changed && self.hwnd_raw != 0 {
            unsafe {
                PostMessageW(self.hwnd_raw as HWND, WM_APP_UPDATE, 0, 0);
            }
        }
    }

    pub fn show_balloon(&self, title: &str, body: &str) {
        {
            let mut guard = self.shared.lock().unwrap();
            guard.pending_balloon = Some((title.to_string(), body.to_string()));
        }
        unsafe {
            PostMessageW(self.hwnd_raw as HWND, WM_APP_BALLOON, 0, 0);
        }
    }

    pub fn shutdown(&mut self) {
        if self.hwnd_raw != 0 {
            unsafe {
                PostMessageW(self.hwnd_raw as HWND, WM_APP_QUIT_THREAD, 0, 0);
            }
            self.hwnd_raw = 0;
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if self.mutex_raw != 0 {
            unsafe {
                CloseHandle(self.mutex_raw as HANDLE);
            }
            self.mutex_raw = 0;
        }
    }
}

impl Drop for TrayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Restaure et place une fenêtre au premier plan sous Windows.
pub fn bring_window_to_front(hwnd_raw: u64) {
    if hwnd_raw == 0 {
        return;
    }
    unsafe {
        let hwnd = hwnd_raw as HWND;
        if IsIconic(hwnd) != 0 || IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_RESTORE);
        }
        SetForegroundWindow(hwnd);
    }
}

/// Synchronise la barre de titre Windows (DWM) avec le thème sombre/clair.
pub fn apply_dwm_dark_mode(hwnd_raw: u64, dark: bool) {
    if hwnd_raw == 0 {
        return;
    }
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SetWindowPos, SWP_FRAMECHANGED, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER,
    };
    const DWMWA_CAPTION_COLOR: u32 = 35;
    const DWMWA_TEXT_COLOR: u32 = 36;
    let dark_val: i32 = if dark { 1 } else { 0 };
    // COLORREF = 0x00BBGGRR assorti à bg_elevated (#0F141E / #CCD7E5) et text (#F1F5F9 / #0C1420)
    let caption_color: u32 = if dark { 0x001E_140F } else { 0x00E5_D7CC };
    let text_color: u32 = if dark { 0x00F9_F5F1 } else { 0x0020_140C };
    unsafe {
        let hwnd = hwnd_raw as HWND;
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&dark_val as *const i32).cast::<c_void>(),
            std::mem::size_of::<i32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_CAPTION_COLOR,
            (&caption_color as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_TEXT_COLOR,
            (&text_color as *const u32).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
        );
        let _ = SetWindowPos(
            hwnd,
            null_mut(),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_FRAMECHANGED,
        );
    }
}

pub fn open_config_file(path: &Path) {
    let op = to_wide_null("open");
    let file = to_wide_null(&path.display().to_string());
    unsafe {
        ShellExecuteW(
            null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            SW_SHOW,
        );
    }
}

pub fn relaunch_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let op = to_wide_null("runas");
    let file = to_wide_null(&exe.display().to_string());
    let res = unsafe {
        ShellExecuteW(
            null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            null(),
            null(),
            SW_SHOW,
        )
    };
    (res as isize) > 32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tray_snapshot_dedup_matches_all_fields() {
        let snap = TraySnapshot {
            active: false,
            watching: true,
            detected_game: "Aucun jeu détecté".to_string(),
            hotkey_enabled: true,
            lang: crate::i18n::Lang::Fr,
        };
        assert!(snap.matches(false, true, "Aucun jeu détecté", true, crate::i18n::Lang::Fr));
        assert!(!snap.matches(true, true, "Aucun jeu détecté", true, crate::i18n::Lang::Fr));
        assert!(!snap.matches(false, false, "Aucun jeu détecté", true, crate::i18n::Lang::Fr));
        assert!(!snap.matches(false, true, "cs2.exe", true, crate::i18n::Lang::Fr));
        assert!(!snap.matches(false, true, "Aucun jeu détecté", false, crate::i18n::Lang::Fr));
        assert!(!snap.matches(false, true, "Aucun jeu détecté", true, crate::i18n::Lang::En));
    }

    #[test]
    fn fg_hook_rate_limiter_enforces_250ms_window() {
        assert!(fg_hook_should_emit(1, 0));
        assert!(!fg_hook_should_emit(100, 1));
        assert!(!fg_hook_should_emit(250, 1));
        assert!(fg_hook_should_emit(251, 1));
    }

    #[test]
    fn is_mutex_already_running_handles_exists_and_access_denied() {
        assert!(is_existing_instance_mutex(false, ERROR_ALREADY_EXISTS));
        assert!(is_existing_instance_mutex(true, ERROR_ALREADY_EXISTS));
        assert!(is_existing_instance_mutex(true, ERROR_ACCESS_DENIED));
        assert!(!is_existing_instance_mutex(false, ERROR_ACCESS_DENIED));
        assert!(!is_existing_instance_mutex(false, 0));
    }
}
